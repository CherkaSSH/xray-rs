//! Independent simulated DNS infrastructure (UDP, DoT RFC 7858, DoH RFC 8484, multi-resolver
//! failover) and STUN/TURN/RTP/DTLS relay (RFC 5389 / 5766 / 3550 / 6347, including active
//! packet drops & reordering) verifying ALL 6 DNS tunnel protocols and ALL 7 WebRTC/VK/TURN
//! tunnel protocols.

use std::{sync::atomic::Ordering, time::Duration};

use anyhow::{Context, Result, ensure};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tokio::time::timeout;
use x25519_dalek::{PublicKey, StaticSecret};
use xray_tests::{
    config_builders::{LocalCert, config, dokodemo, dokodemo_tagged, freedom},
    harness::{
        RustInstanceHandle, assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip, loopback,
        pick_free_port,
    },
    mock_servers::{MockTcpServer, MockUdpServer},
    sim_backends::{MockDnsForwarder, MockStunTurnRelay},
};

const LOOPBACK: &str = "127.0.0.1";

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| ((i as u32).wrapping_mul(37).wrapping_add(u32::from(seed))) as u8)
        .collect()
}

async fn finish(res: Result<()>, handles: Vec<RustInstanceHandle>) -> Result<()> {
    let mut err = None;
    for h in handles {
        if let Err(e) = h.shutdown().await {
            err = Some(e);
        }
    }
    res?;
    if let Some(e) = err {
        return Err(e);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. All 6 DNS Tunnels via Simulated Recursive DNS Forwarder (UDP, DoT, DoH, Failover)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_dns_tunnels_via_udp_dot_doh_and_failover() -> Result<()> {
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;
    let cert = LocalCert::generate()?;

    let sec = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let pubk = PublicKey::from(&sec);
    let sec_hex = hex::encode(sec.to_bytes());
    let pub_hex = hex::encode(pubk.as_bytes());

    let ed_seed = [0x42u8; 32];
    let ed_kp = Ed25519KeyPair::from_seed_unchecked(&ed_seed)
        .map_err(|_| anyhow::anyhow!("ed25519 seed"))?;
    let ed_priv_hex = hex::encode(ed_seed);
    let ed_pub_hex = hex::encode(ed_kp.public_key().as_ref());

    // Case 1: dnstt over DoT (RFC 7858) recursive forwarder
    {
        let auth_port = pick_free_port()?;
        let fwd = MockDnsForwarder::start(loopback(auth_port), &cert).await?;
        let tcp_in = pick_free_port()?;
        let udp_in = pick_free_port()?;

        let srv_cfg = config(
            json!({
                "tag": "dnstt-srv",
                "listen": LOOPBACK,
                "port": auth_port,
                "protocol": "dnstt",
                "settings": { "domain": "t.dnstt.sim", "privateKey": sec_hex }
            }),
            freedom(),
        );
        let cli_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                dokodemo_tagged("in-tcp", tcp_in, origin_tcp.addr(), "tcp"),
                dokodemo_tagged("in-udp", udp_in, origin_udp.addr(), "udp"),
            ],
            "outbounds": [{
                "tag": "dnstt-out",
                "protocol": "dnstt",
                "settings": {
                    "domain": "t.dnstt.sim",
                    "pubkey": pub_hex,
                    "resolvers": [fwd.dot_url()],
                    "tls": { "serverName": "localhost", "allowInsecure": true }
                }
            }]
        });
        let server = RustInstanceHandle::start(&srv_cfg).await?;
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(3072, 1)).await?;
            assert_udp_xor_roundtrip(loopback(udp_in), &payload(256, 2)).await
        })
        .await
        .context("dnstt over DoT timed out")?;
        finish(res, vec![client, server]).await?;
        ensure!(fwd.dot_count() >= 4, "expected DoT DNS queries >= 4, got {}", fwd.dot_count());
    }

    // Case 2: vaydns over DoH (RFC 8484) recursive forwarder with NULL RR type
    {
        let auth_port = pick_free_port()?;
        let fwd = MockDnsForwarder::start(loopback(auth_port), &cert).await?;
        let tcp_in = pick_free_port()?;

        let srv_cfg = config(
            json!({
                "tag": "vaydns-srv",
                "listen": LOOPBACK,
                "port": auth_port,
                "protocol": "vaydns",
                "settings": { "domain": "v.vaydns.sim", "privateKey": sec_hex, "recordType": "NULL" }
            }),
            freedom(),
        );
        let cli_cfg = config(
            dokodemo(tcp_in, origin_tcp.addr(), "tcp"),
            json!({
                "tag": "vaydns-out",
                "protocol": "vaydns",
                "settings": {
                    "domain": "v.vaydns.sim",
                    "pubkey": pub_hex,
                    "recordType": "NULL",
                    "resolvers": [fwd.doh_url()],
                    "tls": { "serverName": "localhost", "allowInsecure": true }
                }
            }),
        );
        let server = RustInstanceHandle::start(&srv_cfg).await?;
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(2048, 3)).await
        })
        .await
        .context("vaydns over DoH timed out")?;
        finish(res, vec![client, server]).await?;
        ensure!(fwd.doh_count() >= 4, "expected DoH DNS queries >= 4, got {}", fwd.doh_count());
    }

    // Case 3: slipstream with Multi-Resolver Failover (primary blackholed -> secondary UDP answers!)
    {
        let auth_port = pick_free_port()?;
        let dead_fwd = MockDnsForwarder::start(loopback(auth_port), &cert).await?;
        dead_fwd.set_blackhole(true);
        let live_fwd = MockDnsForwarder::start(loopback(auth_port), &cert).await?;
        let tcp_in = pick_free_port()?;

        let srv_cfg = config(
            json!({
                "tag": "slip-srv",
                "listen": LOOPBACK,
                "port": auth_port,
                "protocol": "slipstream",
                "settings": { "domain": "s.slip.sim", "privateKey": sec_hex }
            }),
            freedom(),
        );
        let cli_cfg = config(
            dokodemo(tcp_in, origin_tcp.addr(), "tcp"),
            json!({
                "tag": "slip-out",
                "protocol": "slipstream",
                "settings": {
                    "domain": "s.slip.sim",
                    "pubkey": pub_hex,
                    "resolvers": [dead_fwd.udp_addr().to_string(), live_fwd.udp_addr().to_string()]
                }
            }),
        );
        let server = RustInstanceHandle::start(&srv_cfg).await?;
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(2048, 4)).await
        })
        .await
        .context("slipstream multi-resolver failover timed out")?;
        finish(res, vec![client, server]).await?;
        ensure!(
            live_fwd.udp_count() >= 4,
            "expected failover to secondary resolver >= 4 queries, got {}",
            live_fwd.udp_count()
        );
    }

    // Case 4: masterdns & cottendns across ALL 6 encryption modes (0..=5) & RR types via UDP forwarder
    let mode_cases: [(&str, u8, &str); 6] = [
        ("masterdns", 0, "TXT"),
        ("masterdns", 1, "CNAME"),
        ("masterdns", 2, "AAAA"),
        ("cottendns", 3, "MX"),
        ("cottendns", 4, "A"),
        ("cottendns", 5, "TXT"),
    ];
    for (idx, (proto, enc_mode, rtype)) in mode_cases.iter().enumerate() {
        let auth_port = pick_free_port()?;
        let fwd = MockDnsForwarder::start(loopback(auth_port), &cert).await?;
        let tcp_in = pick_free_port()?;
        let mkey = format!("mkey-mode-{enc_mode}");
        let dom = format!("m{enc_mode}.dns.sim");

        let srv_cfg = config(
            json!({
                "tag": format!("{proto}-srv-{idx}"),
                "listen": LOOPBACK,
                "port": auth_port,
                "protocol": proto,
                "settings": {
                    "domains": [dom],
                    "mkey": mkey,
                    "encryption": enc_mode,
                    "recordType": rtype
                }
            }),
            freedom(),
        );
        let cli_cfg = config(
            dokodemo(tcp_in, origin_tcp.addr(), "tcp"),
            json!({
                "tag": format!("{proto}-out-{idx}"),
                "protocol": proto,
                "settings": {
                    "domains": [dom],
                    "mkey": mkey,
                    "encryption": enc_mode,
                    "recordType": rtype,
                    "resolvers": [fwd.udp_addr().to_string()]
                }
            }),
        );
        let server = RustInstanceHandle::start(&srv_cfg).await?;
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(1024, 10 + idx as u8)).await
        })
        .await
        .with_context(|| format!("{proto} mode={enc_mode} rtype={rtype} timed out"))?;
        finish(res, vec![client, server]).await?;
        ensure!(fwd.udp_count() >= 3);
    }

    // Case 5: soar with Ed25519 signature verification (valid succeeds, wrong pubkey rejected!)
    {
        let auth_port = pick_free_port()?;
        let fwd = MockDnsForwarder::start(loopback(auth_port), &cert).await?;
        let tcp_in = pick_free_port()?;

        let srv_cfg = config(
            json!({
                "tag": "soar-srv",
                "listen": LOOPBACK,
                "port": auth_port,
                "protocol": "soar",
                "settings": {
                    "domain": "z.soar.sim",
                    "privateKey": ed_priv_hex
                }
            }),
            freedom(),
        );
        let cli_cfg = config(
            dokodemo(tcp_in, origin_tcp.addr(), "tcp"),
            json!({
                "tag": "soar-out",
                "protocol": "soar",
                "settings": {
                    "domain": "z.soar.sim",
                    "pubkey": ed_pub_hex,
                    "resolvers": [fwd.udp_addr().to_string()]
                }
            }),
        );
        let server = RustInstanceHandle::start(&srv_cfg).await?;
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(2048, 25)).await
        })
        .await
        .context("soar valid Ed25519 timed out")?;
        finish(res, vec![client]).await?;
        ensure!(fwd.udp_count() >= 4);

        // Wrong Ed25519 public key MUST fail authentication!
        let bad_in = pick_free_port()?;
        let wrong_ed_pub = hex::encode([0xABu8; 32]);
        let bad_cli_cfg = config(
            dokodemo(bad_in, origin_tcp.addr(), "tcp"),
            json!({
                "tag": "soar-bad",
                "protocol": "soar",
                "settings": {
                    "domain": "z.soar.sim",
                    "pubkey": wrong_ed_pub,
                    "resolvers": [fwd.udp_addr().to_string()]
                }
            }),
        );
        let bad_cli = RustInstanceHandle::start(&bad_cli_cfg).await?;
        let bad_attempt = timeout(
            Duration::from_secs(4),
            assert_tcp_xor_roundtrip(loopback(bad_in), b"should-fail"),
        )
        .await;
        let failed_as_expected = matches!(bad_attempt, Err(_) | Ok(Err(_)));
        finish(Ok(()), vec![bad_cli, server]).await?;
        ensure!(
            failed_as_expected,
            "soar client with wrong Ed25519 public key unexpectedly succeeded"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. All 7 WebRTC / VK / TURN Tunnels via Simulated STUN/TURN/RTP/DTLS Relay
//    (including active packet loss & reordering simulation + password rejection)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_rtc_turn_tunnels_via_stun_turn_relay_with_loss_and_reorder() -> Result<()> {
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;

    // (protocol, transport, expected_outer_kind, drop_every_n, reorder_every_n)
    let cases: [(&str, &str, &str, usize, usize); 8] = [
        ("mrtt", "udp", "rtp", 0, 0),
        ("mrtt", "tcp", "rtp", 0, 0),
        ("qwdtt", "udp", "rtp", 0, 0),
        ("wdtt-plus", "udp", "rtp", 15, 7), // Active loss + reordering proves ARQ recovery!
        ("csqtt", "udp", "dtls", 0, 0),
        ("freeturn", "udp", "turn", 0, 0),
        ("olcrtc", "udp", "dtls", 0, 0),
        ("openflux", "udp", "dtls", 0, 0),
    ];

    for (idx, (proto, transport, outer_kind, drop_n, reorder_n)) in cases.iter().enumerate() {
        let srv_port = pick_free_port()?;
        let relay = if *transport == "tcp" {
            MockStunTurnRelay::start(None, Some(loopback(srv_port)), *drop_n, *reorder_n).await?
        } else {
            MockStunTurnRelay::start(Some(loopback(srv_port)), None, *drop_n, *reorder_n).await?
        };
        let relay_port = if *transport == "tcp" {
            relay.tcp_addr().port()
        } else {
            relay.udp_addr().port()
        };

        let tcp_in = pick_free_port()?;
        let udp_in = pick_free_port()?;
        let pw = format!("rtc-sim-pw-{idx}");

        let srv_settings: Value = json!({
            "password": pw,
            "transport": transport,
            "stun": true
        });
        let cli_settings: Value = json!({
            "address": LOOPBACK,
            "port": relay_port,
            "password": pw,
            "transport": transport,
            "stun": true
        });

        let srv_cfg = config(
            json!({
                "tag": format!("{proto}-srv-{idx}"),
                "listen": LOOPBACK,
                "port": srv_port,
                "protocol": proto,
                "settings": srv_settings
            }),
            freedom(),
        );
        let cli_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                dokodemo_tagged("in-tcp", tcp_in, origin_tcp.addr(), "tcp"),
                dokodemo_tagged("in-udp", udp_in, origin_udp.addr(), "udp"),
            ],
            "outbounds": [{
                "tag": format!("{proto}-out-{idx}"),
                "protocol": proto,
                "settings": cli_settings
            }]
        });

        let server = RustInstanceHandle::start(&srv_cfg).await?;
        let client = RustInstanceHandle::start(&cli_cfg).await?;

        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(16 * 1024, 60 + idx as u8)).await?;
            assert_udp_xor_roundtrip(loopback(udp_in), &payload(512, 70 + idx as u8)).await
        })
        .await
        .with_context(|| format!("RTC {proto}/{transport} via MockStunTurnRelay timed out"))?;
        finish(res, vec![client, server]).await?;

        let st = relay.stats();
        ensure!(
            st.unknown_packets.load(Ordering::Relaxed) == 0,
            "{proto}/{transport}: observed {} non-RFC outer packets",
            st.unknown_packets.load(Ordering::Relaxed)
        );
        let outer_cnt = match *outer_kind {
            "rtp" => st.rtp_packets.load(Ordering::Relaxed),
            "dtls" => st.dtls_packets.load(Ordering::Relaxed),
            "turn" => st.turn_channel_packets.load(Ordering::Relaxed),
            _ => 0,
        };
        ensure!(
            outer_cnt >= 4,
            "{proto}/{transport}: expected >= 4 {outer_kind} packets on relay, got {outer_cnt}"
        );
        if *drop_n > 0 {
            ensure!(
                st.dropped_packets.load(Ordering::Relaxed) >= 1
                    || st.reordered_packets.load(Ordering::Relaxed) >= 1,
                "{proto}: simulated network impairments never fired"
            );
        }
    }

    // Negative test: csqtt wrong password must fail authentication!
    {
        let srv_port = pick_free_port()?;
        let relay = MockStunTurnRelay::start(Some(loopback(srv_port)), None, 0, 0).await?;
        let bad_in = pick_free_port()?;

        let srv_cfg = config(
            json!({
                "tag": "csqtt-srv-auth",
                "listen": LOOPBACK,
                "port": srv_port,
                "protocol": "csqtt",
                "settings": { "password": "right-password", "transport": "udp" }
            }),
            freedom(),
        );
        let cli_cfg = config(
            dokodemo(bad_in, origin_tcp.addr(), "tcp"),
            json!({
                "tag": "csqtt-out-bad",
                "protocol": "csqtt",
                "settings": {
                    "address": LOOPBACK,
                    "port": relay.udp_addr().port(),
                    "password": "wrong-password",
                    "transport": "udp"
                }
            }),
        );
        let server = RustInstanceHandle::start(&srv_cfg).await?;
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let attempt = timeout(
            Duration::from_secs(4),
            assert_tcp_xor_roundtrip(loopback(bad_in), b"must-reject"),
        )
        .await;
        finish(Ok(()), vec![client, server]).await?;
        ensure!(
            matches!(attempt, Err(_) | Ok(Err(_))),
            "csqtt wrong password unexpectedly succeeded"
        );
    }

    Ok(())
}
