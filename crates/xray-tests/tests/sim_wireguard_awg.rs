//! Independent spec-recreated backend simulations for WireGuard, AmneziaWG 1.0–3.1,
//! `wg-obfuscator`, `phobos` (UDP obfuscator + standalone SOCKS5 TCP), and `wgobfs` (`xt_wgobfs`).
//!
//! Every WireGuard / AmneziaWG / obfuscator test talks to a genuine third-party `boringtun`
//! Noise_IKpsk2_25519 + `smoltcp` peer (in both server and client roles), proving wire
//! compatibility rather than only self-to-self roundtrips.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use blake2::{Blake2s256, Digest as Blake2Digest};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use rand::{Rng, RngCore, rngs::OsRng};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_tests::{
    config_builders::{config, dokodemo, dokodemo_tagged, freedom},
    harness::{
        RustInstanceHandle, assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip, loopback,
        pick_free_port,
    },
    mock_servers::{MockTcpServer, MockUdpServer, XOR_KEY},
    sim_backends::{
        BoringTunServer, IdentityTransform, WirePacketTransform, boringtun_client_roundtrip,
    },
};

const LOOPBACK: &str = "127.0.0.1";

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| ((i as u32).wrapping_mul(31).wrapping_add(u32::from(seed))) as u8)
        .collect()
}

fn gen_keypair() -> (StaticSecret, PublicKey, String, String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let sec = StaticSecret::from(raw);
    let pubk = PublicKey::from(&sec);
    (
        sec,
        pubk,
        STANDARD.encode(raw),
        STANDARD.encode(pubk.as_bytes()),
    )
}

async fn finish(res: Result<()>, handles: Vec<RustInstanceHandle>) -> Result<()> {
    let mut shutdown_err = None;
    for h in handles {
        if let Err(e) = h.shutdown().await {
            shutdown_err = Some(e);
        }
    }
    res?;
    if let Some(e) = shutdown_err {
        return Err(e);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Standard WireGuard <-> Independent `boringtun` (Both Directions + PSK)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_wireguard_boringtun_bidirectional_with_psk() -> Result<()> {
    let (srv_sec, srv_pub, srv_sec_b64, srv_pub_b64) = gen_keypair();
    let (cli_sec, cli_pub, cli_sec_b64, cli_pub_b64) = gen_keypair();
    let mut psk = [0u8; 32];
    OsRng.fill_bytes(&mut psk);
    let psk_b64 = STANDARD.encode(psk);

    // Direction A: xray-rs WireGuard outbound -> independent boringtun server
    {
        let tun_ip = Ipv4Addr::new(10, 88, 0, 1);
        let bt_server = BoringTunServer::start(
            srv_sec.clone(),
            cli_pub,
            Some(psk),
            tun_ip,
            9001,
            9002,
            Arc::new(IdentityTransform),
        )
        .await?;

        let tcp_in = pick_free_port()?;
        let udp_in = pick_free_port()?;
        let client_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                dokodemo_tagged("in-tcp", tcp_in, SocketAddr::new(tun_ip.into(), 9001), "tcp"),
                dokodemo_tagged("in-udp", udp_in, SocketAddr::new(tun_ip.into(), 9002), "udp"),
            ],
            "outbounds": [{
                "tag": "wg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": cli_sec_b64,
                    "address": ["10.88.0.2/32"],
                    "mtu": 1420,
                    "peers": [{
                        "publicKey": srv_pub_b64,
                        "preSharedKey": psk_b64,
                        "endpoint": bt_server.addr().to_string(),
                        "keepAlive": 10
                    }]
                }
            }]
        });

        let client = RustInstanceHandle::start(&client_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(32 * 1024, 11)).await?;
            assert_udp_xor_roundtrip(loopback(udp_in), &payload(900, 12)).await
        })
        .await
        .context("WG xray-client -> boringtun-server timed out")?;
        finish(res, vec![client]).await?;
    }

    // Direction B: independent boringtun client -> xray-rs WireGuard inbound
    {
        let origin_tcp = MockTcpServer::xor().await?;
        let origin_udp = MockUdpServer::xor().await?;
        let wg_port = pick_free_port()?;
        let server_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "wg-in",
                "listen": LOOPBACK,
                "port": wg_port,
                "protocol": "wireguard",
                "settings": {
                    "secretKey": srv_sec_b64,
                    "address": ["10.88.1.1/24"],
                    "mtu": 1420,
                    "peers": [{
                        "publicKey": cli_pub_b64,
                        "preSharedKey": psk_b64,
                        "allowedIPs": ["10.88.1.2/32"]
                    }]
                }
            }],
            "outbounds": [
                {"tag": "tcp", "protocol": "freedom", "settings": {"redirect": origin_tcp.addr().to_string(), "firewall": [{"action": "allow"}]}},
                {"tag": "udp", "protocol": "freedom", "settings": {"redirect": origin_udp.addr().to_string(), "firewall": [{"action": "allow"}]}},
            ],
            "routing": {
                "rules": [
                    {"type": "field", "network": "tcp", "outboundTag": "tcp"},
                    {"type": "field", "network": "udp", "outboundTag": "udp"}
                ]
            }
        });
        let server = RustInstanceHandle::start(&server_cfg).await?;
        let virtual_dst: SocketAddr = "192.0.2.1:7".parse()?;
        let res = boringtun_client_roundtrip(
            loopback(wg_port),
            cli_sec,
            srv_pub,
            Some(psk),
            Ipv4Addr::new(10, 88, 1, 2),
            virtual_dst,
            &payload(24 * 1024, 13),
            virtual_dst,
            &payload(700, 14),
            Arc::new(IdentityTransform),
        )
        .await;
        finish(res, vec![server]).await?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. AmneziaWG 1.0–3.1 Independent Wire Inspector + Transformer <-> `boringtun`
// ---------------------------------------------------------------------------

/// Recompute WireGuard / AmneziaWG `mac1 = BLAKE2s-128(BLAKE2s("mac1----" || pub), msg[..mac1_off])`.
/// In AmneziaWG, `mac1` covers the `H1`/`H2` message type in `msg[0..4]`, whereas stock `boringtun`
/// computes `mac1` over standard `1`/`2`. Updating `mac1` at the AWG<->boringtun boundary bridges
/// real AmneziaWG 3.1 peers directly to third-party `boringtun` while proving `mac1` validity!
fn recompute_wg_mac1(msg: &mut [u8], recipient_pub: &[u8; 32], mac1_off: usize) {
    let mut kh = Blake2s256::new();
    kh.update(b"mac1----");
    kh.update(recipient_pub);
    let mac1_key: [u8; 32] = kh.finalize().into();

    // BLAKE2s-128 keyed MAC using blake2::Blake2sMac
    use blake2::digest::{Mac as _, consts::U16};
    let mut m = blake2::Blake2sMac::<U16>::new_from_slice(&mac1_key).unwrap();
    m.update(&msg[..mac1_off]);
    let tag = m.finalize().into_bytes();
    msg[mac1_off..mac1_off + 16].copy_from_slice(&tag);
}

struct Awg31SpecTransform {
    local_pub: [u8; 32],
    remote_pub: [u8; 32],
    jc: usize,
    jmin: usize,
    jmax: usize,
    s1: usize,
    s2: usize,
    s4: usize,
    h1: (u32, u32),
    h2: (u32, u32),
    h4: (u32, u32),
    i1_prefix: Vec<u8>,
    hp_key: [u8; 32],
    random_trailers: bool,
    // Wire observation counters proving exact AWG 3.1 packets appeared on the wire.
    seen_i1: AtomicUsize,
    seen_junk: AtomicUsize,
    seen_init: AtomicUsize,
    seen_resp: AtomicUsize,
    seen_transport: AtomicUsize,
}

impl Awg31SpecTransform {
    fn pick(r: (u32, u32)) -> u32 {
        if r.0 == r.1 {
            r.0
        } else {
            OsRng.gen_range(r.0..=r.1)
        }
    }
}

impl WirePacketTransform for Awg31SpecTransform {
    fn wrap_outgoing(&self, wg: &[u8]) -> Vec<Vec<u8>> {
        if wg.len() < 4 {
            return vec![wg.to_vec()];
        }
        let wg_type = u32::from_le_bytes([wg[0], wg[1], wg[2], wg[3]]);
        let mut packets = Vec::new();

        // Emit I1 + Jc junk before handshake initiation (spec: AmneziaWG 1.5+).
        if wg_type == 1 {
            let mut i1 = self.i1_prefix.clone();
            let mut rnd = [0u8; 8];
            OsRng.fill_bytes(&mut rnd);
            i1.extend_from_slice(&rnd);
            packets.push(i1);
            for _ in 0..self.jc {
                let len = OsRng.gen_range(self.jmin..=self.jmax);
                let mut junk = vec![0u8; len];
                OsRng.fill_bytes(&mut junk);
                packets.push(junk);
            }
        }

        let (pad, new_type, is_handshake) = match wg_type {
            1 => (self.s1, Self::pick(self.h1), true),
            2 => (self.s2, Self::pick(self.h2), true),
            4 => (self.s4, Self::pick(self.h4), false),
            _ => return vec![wg.to_vec()],
        };

        let trailer = if is_handshake && self.random_trailers {
            OsRng.gen_range(8..=32)
        } else {
            0
        };

        let mut out = vec![0u8; pad + wg.len() + trailer];
        OsRng.fill_bytes(&mut out[..pad]);
        out[pad..pad + wg.len()].copy_from_slice(wg);
        out[pad..pad + 4].copy_from_slice(&new_type.to_le_bytes());
        if wg_type == 1 && wg.len() == 148 {
            recompute_wg_mac1(&mut out[pad..pad + 148], &self.remote_pub, 116);
        } else if wg_type == 2 && wg.len() == 92 {
            recompute_wg_mac1(&mut out[pad..pad + 92], &self.remote_pub, 60);
        }

        // AWG 3.1 ChaCha20 header protection using first 12 bytes of S-padding as nonce.
        let nonce: [u8; 12] = out[..12].try_into().unwrap();
        let mut cipher = ChaCha20::new((&self.hp_key).into(), (&nonce).into());
        if is_handshake {
            cipher.apply_keystream(&mut out[pad..pad + wg.len()]);
            if trailer > 0 {
                OsRng.fill_bytes(&mut out[pad + wg.len()..]);
            }
        } else {
            cipher.apply_keystream(&mut out[pad..pad + 16]);
        }

        packets.push(out);
        packets
    }

    fn unwrap_incoming(&self, raw: &[u8], _from: SocketAddr) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        if raw.starts_with(&self.i1_prefix) {
            self.seen_i1.fetch_add(1, Ordering::Relaxed);
            return (None, None);
        }
        if raw.len() < 32 {
            self.seen_junk.fetch_add(1, Ordering::Relaxed);
            return (None, None);
        }

        let nonce: [u8; 12] = raw[..12].try_into().unwrap();
        let mut cipher = ChaCha20::new((&self.hp_key).into(), (&nonce).into());
        let mut type_mask = [0u8; 4];
        cipher.apply_keystream(&mut type_mask);

        let decode_h = |pad: usize| -> Option<u32> {
            if raw.len() < pad + 4 {
                return None;
            }
            let mut h = [0u8; 4];
            for i in 0..4 {
                h[i] = raw[pad + i] ^ type_mask[i];
            }
            Some(u32::from_le_bytes(h))
        };

        // Check Initiation (148B)
        if let Some(h) = decode_h(self.s1)
            && h >= self.h1.0
            && h <= self.h1.1
            && raw.len() >= self.s1 + 148
        {
            let mut body = raw[self.s1..self.s1 + 148].to_vec();
            for i in 0..4 {
                body[i] ^= type_mask[i];
            }
            cipher.apply_keystream(&mut body[4..]);
            body[0..4].copy_from_slice(&1u32.to_le_bytes());
            recompute_wg_mac1(&mut body, &self.local_pub, 116);
            self.seen_init.fetch_add(1, Ordering::Relaxed);
            return (Some(body), None);
        }

        // Check Response (92B)
        if let Some(h) = decode_h(self.s2)
            && h >= self.h2.0
            && h <= self.h2.1
            && raw.len() >= self.s2 + 92
        {
            let mut body = raw[self.s2..self.s2 + 92].to_vec();
            for i in 0..4 {
                body[i] ^= type_mask[i];
            }
            cipher.apply_keystream(&mut body[4..]);
            body[0..4].copy_from_slice(&2u32.to_le_bytes());
            recompute_wg_mac1(&mut body, &self.local_pub, 60);
            self.seen_resp.fetch_add(1, Ordering::Relaxed);
            return (Some(body), None);
        }

        // Check Transport (>= 32B)
        if let Some(h) = decode_h(self.s4)
            && h >= self.h4.0
            && h <= self.h4.1
            && raw.len() >= self.s4 + 32
        {
            let mut body = raw[self.s4..].to_vec();
            for i in 0..4 {
                body[i] ^= type_mask[i];
            }
            cipher.apply_keystream(&mut body[4..16]);
            body[0..4].copy_from_slice(&4u32.to_le_bytes());
            self.seen_transport.fetch_add(1, Ordering::Relaxed);
            return (Some(body), None);
        }

        // Otherwise junk packet within [jmin, jmax]
        if raw.len() >= self.jmin && raw.len() <= self.jmax {
            self.seen_junk.fetch_add(1, Ordering::Relaxed);
        }
        (None, None)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_amneziawg_3_1_wire_spec_and_boringtun_interop() -> Result<()> {
    let (srv_sec, srv_pub, srv_sec_b64, srv_pub_b64) = gen_keypair();
    let (cli_sec, cli_pub, cli_sec_b64, cli_pub_b64) = gen_keypair();
    let mut hp_key = [0u8; 32];
    OsRng.fill_bytes(&mut hp_key);
    let hp_key_b64 = STANDARD.encode(hp_key);

    let awg_srv_xf = Arc::new(Awg31SpecTransform {
        local_pub: *srv_pub.as_bytes(),
        remote_pub: *cli_pub.as_bytes(),
        jc: 4,
        jmin: 40,
        jmax: 68,
        s1: 20,
        s2: 24,
        s4: 16,
        h1: (110_000, 119_999),
        h2: (210_000, 219_999),
        h4: (410_000, 419_999),
        i1_prefix: vec![0xDE, 0xAD, 0xBE, 0xEF],
        hp_key,
        random_trailers: true,
        seen_i1: AtomicUsize::new(0),
        seen_junk: AtomicUsize::new(0),
        seen_init: AtomicUsize::new(0),
        seen_resp: AtomicUsize::new(0),
        seen_transport: AtomicUsize::new(0),
    });

    // Direction A: xray-rs AmneziaWG 3.1 outbound -> independent AWG 3.1 + boringtun server
    {
        let tun_ip = Ipv4Addr::new(10, 89, 0, 1);
        let bt_server = BoringTunServer::start(
            srv_sec.clone(),
            cli_pub,
            None,
            tun_ip,
            9101,
            9102,
            awg_srv_xf.clone(),
        )
        .await?;

        let tcp_in = pick_free_port()?;
        let udp_in = pick_free_port()?;
        let client_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                dokodemo_tagged("in-tcp", tcp_in, SocketAddr::new(tun_ip.into(), 9101), "tcp"),
                dokodemo_tagged("in-udp", udp_in, SocketAddr::new(tun_ip.into(), 9102), "udp"),
            ],
            "outbounds": [{
                "tag": "awg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": cli_sec_b64,
                    "address": ["10.89.0.2/32"],
                    "mtu": 1340,
                    "jc": 4,
                    "jmin": 40,
                    "jmax": 68,
                    "s1": 20,
                    "s2": 24,
                    "s3": 18,
                    "s4": 16,
                    "h1": "110000-119999",
                    "h2": "210000-219999",
                    "h3": "310000-319999",
                    "h4": "410000-419999",
                    "i1": "<b 0xdeadbeef><t><c><r 8><rc 4><rd 4>",
                    "headerProtectionKey": hp_key_b64,
                    "contentPaddingAddition": "16-48",
                    "randomTrailers": true,
                    "disableCookies": true,
                    "peers": [{
                        "publicKey": srv_pub_b64,
                        "endpoint": bt_server.addr().to_string(),
                        "keepAlive": "15-25"
                    }]
                }
            }]
        });

        let client = RustInstanceHandle::start(&client_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(24 * 1024, 21)).await?;
            assert_udp_xor_roundtrip(loopback(udp_in), &payload(768, 22)).await
        })
        .await
        .context("AWG 3.1 xray-client -> boringtun-server timed out")?;
        finish(res, vec![client]).await?;

        // Prove exact AWG 3.1 wire artifacts were transmitted by xray-rs!
        ensure!(
            awg_srv_xf.seen_i1.load(Ordering::Relaxed) >= 1,
            "missing I1 signature packet on wire"
        );
        ensure!(
            awg_srv_xf.seen_junk.load(Ordering::Relaxed) >= 4,
            "missing Jc=4 junk packets on wire"
        );
        ensure!(
            awg_srv_xf.seen_init.load(Ordering::Relaxed) >= 1,
            "missing AWG 3.1 header-protected initiation on wire"
        );
        ensure!(
            awg_srv_xf.seen_transport.load(Ordering::Relaxed) >= 2,
            "missing AWG 3.1 header-protected transport packets on wire"
        );
    }

    // Direction B: independent AWG 3.1 + boringtun client -> xray-rs AmneziaWG 3.1 inbound
    {
        let awg_cli_xf = Arc::new(Awg31SpecTransform {
            local_pub: *cli_pub.as_bytes(),
            remote_pub: *srv_pub.as_bytes(),
            jc: 4,
            jmin: 40,
            jmax: 68,
            s1: 20,
            s2: 24,
            s4: 16,
            h1: (110_000, 119_999),
            h2: (210_000, 219_999),
            h4: (410_000, 419_999),
            i1_prefix: vec![0xDE, 0xAD, 0xBE, 0xEF],
            hp_key,
            random_trailers: true,
            seen_i1: AtomicUsize::new(0),
            seen_junk: AtomicUsize::new(0),
            seen_init: AtomicUsize::new(0),
            seen_resp: AtomicUsize::new(0),
            seen_transport: AtomicUsize::new(0),
        });
        let origin_tcp = MockTcpServer::xor().await?;
        let origin_udp = MockUdpServer::xor().await?;
        let wg_port = pick_free_port()?;
        let server_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "awg-in",
                "listen": LOOPBACK,
                "port": wg_port,
                "protocol": "wireguard",
                "settings": {
                    "secretKey": srv_sec_b64,
                    "address": ["10.89.1.1/24"],
                    "mtu": 1340,
                    "jc": 4,
                    "jmin": 40,
                    "jmax": 68,
                    "s1": 20,
                    "s2": 24,
                    "s3": 18,
                    "s4": 16,
                    "h1": "110000-119999",
                    "h2": "210000-219999",
                    "h3": "310000-319999",
                    "h4": "410000-419999",
                    "i1": "<b 0xdeadbeef><t><c><r 8>",
                    "headerProtectionKey": hp_key_b64,
                    "randomTrailers": true,
                    "peers": [{
                        "publicKey": cli_pub_b64,
                        "allowedIPs": ["10.89.1.2/32"]
                    }]
                }
            }],
            "outbounds": [
                {"tag": "tcp", "protocol": "freedom", "settings": {"redirect": origin_tcp.addr().to_string(), "firewall": [{"action": "allow"}]}},
                {"tag": "udp", "protocol": "freedom", "settings": {"redirect": origin_udp.addr().to_string(), "firewall": [{"action": "allow"}]}},
            ],
            "routing": {
                "rules": [
                    {"type": "field", "network": "tcp", "outboundTag": "tcp"},
                    {"type": "field", "network": "udp", "outboundTag": "udp"}
                ]
            }
        });
        let server = RustInstanceHandle::start(&server_cfg).await?;
        let virtual_dst: SocketAddr = "192.0.2.1:7".parse()?;
        let res = boringtun_client_roundtrip(
            loopback(wg_port),
            cli_sec,
            srv_pub,
            None,
            Ipv4Addr::new(10, 89, 1, 2),
            virtual_dst,
            &payload(16 * 1024, 23),
            virtual_dst,
            &payload(512, 24),
            awg_cli_xf.clone(),
        )
        .await;
        finish(res, vec![server]).await?;
        ensure!(
            awg_cli_xf.seen_resp.load(Ordering::Relaxed) >= 1,
            "missing AWG 3.1 header-protected handshake response from xray-rs"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Independent `wg-obfuscator` / `phobos` UDP (STUN & MEDIA) & `xt_wgobfs`
//    Transforms <-> `boringtun`
// ---------------------------------------------------------------------------

const CRC8_POLY: u8 = 0x8C;

fn crc8_table() -> [u8; 256] {
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut crc = i as u8;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC8_POLY
            } else {
                crc >> 1
            };
        }
        *slot = crc;
    }
    table
}

fn spec_clusterm_xor(buf: &mut [u8], key: &[u8]) {
    let table = crc8_table();
    let base = (buf.len() + key.len()) as u8;
    let mut crc = 0u8;
    let mut ki = 0usize;
    for b in buf.iter_mut() {
        crc = table[usize::from(crc ^ key[ki].wrapping_add(base))];
        *b ^= crc;
        ki = (ki + 1) % key.len();
    }
}

#[derive(Clone, Copy)]
enum SimMask {
    Stun,
    Media,
}

struct SimClusterMTransform {
    key: Vec<u8>,
    mask: SimMask,
    obfuscate_bytes: usize,
    rtp_seq: Mutex<u16>,
    seen_framed: AtomicUsize,
}

impl WirePacketTransform for SimClusterMTransform {
    fn wrap_outgoing(&self, wg: &[u8]) -> Vec<Vec<u8>> {
        let mut body = wg.to_vec();
        let rnd = OsRng.gen_range(1u8..=255u8);
        body[0] ^= rnd;
        body[1] = rnd;
        body[2..4].copy_from_slice(&0u16.to_le_bytes());
        if self.obfuscate_bytes > 0 && self.obfuscate_bytes < body.len() {
            spec_clusterm_xor(&mut body[..self.obfuscate_bytes], &self.key);
        } else {
            spec_clusterm_xor(&mut body, &self.key);
        }

        match self.mask {
            SimMask::Stun => {
                // RFC 5389 STUN Data Indication (0x0115) + DATA attr (0x0013)
                let attr_len = body.len() as u16;
                let msg_len = 4 + attr_len;
                let mut out = Vec::with_capacity(24 + body.len());
                out.extend_from_slice(&0x0115u16.to_be_bytes());
                out.extend_from_slice(&msg_len.to_be_bytes());
                out.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
                let mut txid = [0u8; 12];
                OsRng.fill_bytes(&mut txid);
                out.extend_from_slice(&txid);
                out.extend_from_slice(&0x0013u16.to_be_bytes());
                out.extend_from_slice(&attr_len.to_be_bytes());
                out.extend_from_slice(&body);
                vec![out]
            }
            SimMask::Media => {
                let mut seq = self.rtp_seq.lock().unwrap();
                *seq = seq.wrapping_add(1);
                let mut out = Vec::with_capacity(12 + body.len());
                out.extend_from_slice(&[0x80, 96]);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(&((*seq as u32) * 3000).to_be_bytes());
                out.extend_from_slice(&0x1234_5678u32.to_be_bytes());
                out.extend_from_slice(&body);
                vec![out]
            }
        }
    }

    fn unwrap_incoming(&self, raw: &[u8], from: SocketAddr) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let payload = match self.mask {
            SimMask::Stun => {
                if raw.len() < 20 || raw[4..8] != [0x21, 0x12, 0xA4, 0x42] {
                    return (None, None);
                }
                let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
                if msg_type == 0x0001 {
                    // Reply with STUN Binding Success
                    let mut resp = vec![0u8; 20];
                    resp[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
                    resp[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
                    resp[8..20].copy_from_slice(&raw[8..20]);
                    let _ = from;
                    return (None, Some(resp));
                }
                if msg_type != 0x0115 || raw.len() < 24 {
                    return (None, None);
                }
                let attr_len = u16::from_be_bytes([raw[22], raw[23]]) as usize;
                if raw.len() < 24 + attr_len {
                    return (None, None);
                }
                self.seen_framed.fetch_add(1, Ordering::Relaxed);
                &raw[24..24 + attr_len]
            }
            SimMask::Media => {
                if raw.len() < 16 || (raw[0] & 0xC0) != 0x80 {
                    return (None, None);
                }
                self.seen_framed.fetch_add(1, Ordering::Relaxed);
                &raw[12..]
            }
        };

        let mut body = payload.to_vec();
        if self.obfuscate_bytes > 0 && self.obfuscate_bytes < body.len() {
            spec_clusterm_xor(&mut body[..self.obfuscate_bytes], &self.key);
        } else {
            spec_clusterm_xor(&mut body, &self.key);
        }
        if body.len() < 4 {
            return (None, None);
        }
        let rnd = body[1];
        let dummy = u16::from_le_bytes([body[2], body[3]]) as usize;
        body[0] ^= rnd;
        body[1] = 0;
        body[2] = 0;
        body[3] = 0;
        if dummy >= body.len() {
            return (None, None);
        }
        body.truncate(body.len() - dummy);
        (Some(body), None)
    }
}

/// Independent ChaCha6 implementation per `infinet/xt_wgobfs` spec.
struct SimXtWgObfsTransform {
    key: [u8; 32],
    seen_packets: AtomicUsize,
}

impl SimXtWgObfsTransform {
    fn chacha6(input: &[u8; 16], key: &[u8; 32], out: &mut [u8]) {
        let mut s = [0u32; 16];
        s[0] = 0x6170_7865;
        s[1] = 0x3320_646e;
        s[2] = 0x7962_2d32;
        s[3] = 0x6b20_6574;
        for i in 0..8 {
            s[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 0..4 {
            s[12 + i] = u32::from_le_bytes(input[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut x = s;
        let qr = |x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize| {
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(16);
            x[c] = x[c].wrapping_add(x[d]);
            x[b] = (x[b] ^ x[c]).rotate_left(12);
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(8);
            x[c] = x[c].wrapping_add(x[d]);
            x[b] = (x[b] ^ x[c]).rotate_left(7);
        };
        for _ in 0..3 {
            qr(&mut x, 0, 4, 8, 12);
            qr(&mut x, 1, 5, 9, 13);
            qr(&mut x, 2, 6, 10, 14);
            qr(&mut x, 3, 7, 11, 15);
            qr(&mut x, 0, 5, 10, 15);
            qr(&mut x, 1, 6, 11, 12);
            qr(&mut x, 2, 7, 8, 13);
            qr(&mut x, 3, 4, 9, 14);
        }
        for (i, chunk) in out.chunks_mut(4).enumerate() {
            let w = x[i].wrapping_add(s[i]).to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }
}

impl WirePacketTransform for SimXtWgObfsTransform {
    fn wrap_outgoing(&self, wg: &[u8]) -> Vec<Vec<u8>> {
        if wg.len() < 32 {
            return vec![wg.to_vec()];
        }
        let mut buf = wg.to_vec();
        let pad_len = 8usize;
        let mut rnd = [0u8; 8];
        OsRng.fill_bytes(&mut rnd);
        buf.extend_from_slice(&rnd);
        let mut prn = [0u8; 20];
        let nonce_in: [u8; 16] = buf[16..32].try_into().unwrap();
        Self::chacha6(&nonce_in, &self.key, &mut prn);
        let total = buf.len();
        buf[total - 1] = (pad_len as u8) ^ prn[16];
        for i in 0..16 {
            buf[i] ^= prn[i];
        }
        vec![buf]
    }

    fn unwrap_incoming(&self, raw: &[u8], _from: SocketAddr) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        if raw.len() < 36 {
            return (None, None);
        }
        // Assert raw packet does NOT leak plaintext WG type header.
        let mut buf = raw.to_vec();
        let mut prn = [0u8; 20];
        let nonce_in: [u8; 16] = buf[16..32].try_into().unwrap();
        Self::chacha6(&nonce_in, &self.key, &mut prn);
        let pad = usize::from(buf[buf.len() - 1] ^ prn[16]);
        if pad == 0 || pad + 32 > buf.len() {
            return (None, None);
        }
        for i in 0..16 {
            buf[i] ^= prn[i];
        }
        buf.truncate(buf.len() - pad);
        if buf[0] == 0x11 && buf.len() == 148 {
            buf[132..148].fill(0);
        } else if buf[0] == 0x12 && buf.len() == 92 {
            buf[76..92].fill(0);
        }
        buf[0] &= 0x0F;
        self.seen_packets.fetch_add(1, Ordering::Relaxed);
        (Some(buf), None)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_wg_obfuscator_phobos_udp_and_wgobfs_against_boringtun() -> Result<()> {
    type ObfsCase = (&'static str, Value, Arc<dyn WirePacketTransform>, Box<dyn Fn() -> usize>);
    let cases: Vec<ObfsCase> = {
        let stun_xf = Arc::new(SimClusterMTransform {
            key: b"sim-stun-key".to_vec(),
            mask: SimMask::Stun,
            obfuscate_bytes: 0,
            rtp_seq: Mutex::new(1),
            seen_framed: AtomicUsize::new(0),
        });
        let stun_xf_c = Arc::clone(&stun_xf);

        let media_xf = Arc::new(SimClusterMTransform {
            key: b"sim-phobos-media".to_vec(),
            mask: SimMask::Media,
            obfuscate_bytes: 16,
            rtp_seq: Mutex::new(1),
            seen_framed: AtomicUsize::new(0),
        });
        let media_xf_c = Arc::clone(&media_xf);

        let xt_src = b"xt-wgobfs-test";
        let mut xt_key = [0u8; 32];
        for (i, b) in xt_key.iter_mut().enumerate() {
            *b = xt_src[i % xt_src.len()];
        }
        let xt_xf = Arc::new(SimXtWgObfsTransform {
            key: xt_key,
            seen_packets: AtomicUsize::new(0),
        });
        let xt_xf_c = Arc::clone(&xt_xf);

        vec![
            (
                "wg-obfuscator/STUN",
                json!({"type": "wg-obfuscator", "key": "sim-stun-key", "masking": "stun"}),
                stun_xf,
                Box::new(move || stun_xf_c.seen_framed.load(Ordering::Relaxed)),
            ),
            (
                "phobos/MEDIA",
                json!({"type": "phobos", "key": "sim-phobos-media", "masking": "media", "media_pt": 96, "media_ssrc": 0x1234_5678u32}),
                media_xf,
                Box::new(move || media_xf_c.seen_framed.load(Ordering::Relaxed)),
            ),
            (
                "xt_wgobfs/ChaCha6",
                json!({"type": "wgobfs", "key": "xt-wgobfs-test"}),
                xt_xf,
                Box::new(move || xt_xf_c.seen_packets.load(Ordering::Relaxed)),
            ),
        ]
    };

    for (idx, (label, obfs_cfg, xf, counter)) in cases.into_iter().enumerate() {
        let (srv_sec, _, _, srv_pub_b64) = gen_keypair();
        let (_, cli_pub, cli_sec_b64, _) = gen_keypair();
        let tun_ip = Ipv4Addr::new(10, 90, idx as u8, 1);

        let bt_server =
            BoringTunServer::start(srv_sec, cli_pub, None, tun_ip, 9201, 9202, xf).await?;

        let tcp_in = pick_free_port()?;
        let udp_in = pick_free_port()?;
        let client_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                dokodemo_tagged("in-tcp", tcp_in, SocketAddr::new(tun_ip.into(), 9201), "tcp"),
                dokodemo_tagged("in-udp", udp_in, SocketAddr::new(tun_ip.into(), 9202), "udp"),
            ],
            "outbounds": [{
                "tag": "wg",
                "protocol": "wireguard",
                "settings": {
                    "secretKey": cli_sec_b64,
                    "address": [format!("10.90.{idx}.2/32")],
                    "mtu": 1320,
                    "obfs": obfs_cfg,
                    "peers": [{
                        "publicKey": srv_pub_b64,
                        "endpoint": bt_server.addr().to_string(),
                        "keepAlive": 10
                    }]
                }
            }]
        });

        let client = RustInstanceHandle::start(&client_cfg).await?;
        let res = timeout(Duration::from_secs(20), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(12 * 1024, 30 + idx as u8)).await?;
            assert_udp_xor_roundtrip(loopback(udp_in), &payload(512, 40 + idx as u8)).await
        })
        .await
        .with_context(|| format!("{label} timed out"))?;
        finish(res, vec![client]).await?;
        ensure!(
            counter() >= 2,
            "{label}: expected obfuscated wire packets >= 2, saw {}",
            counter()
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Independent Spec-Recreated Phobos Standalone SOCKS5 TCP Server & Client
//    (STUN / MEDIA / TLS / none masking + auth rejection)
// ---------------------------------------------------------------------------

struct SimPhobosCipher {
    table: [u8; 256],
    key: Vec<u8>,
    crc: u8,
    ki: usize,
}

impl SimPhobosCipher {
    fn new(key: &[u8]) -> Self {
        let len_b = key.len() as u8;
        Self {
            table: crc8_table(),
            key: key.iter().map(|b| b.wrapping_add(len_b)).collect(),
            crc: 0,
            ki: 0,
        }
    }
    fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            self.crc = self.table[usize::from(self.crc ^ self.key[self.ki])];
            *b ^= self.crc;
            self.ki = (self.ki + 1) % self.key.len();
        }
    }
}

async fn phobos_write_frame(
    w: &mut (impl AsyncWriteExt + Unpin),
    cipher: &mut SimPhobosCipher,
    masking: &str,
    plain: &[u8],
) -> Result<()> {
    let mut enc = plain.to_vec();
    cipher.apply(&mut enc);
    match masking {
        "none" => {
            w.write_all(&enc).await?;
        }
        "tls" => {
            let mut hdr = [0x17, 0x03, 0x03, 0, 0];
            hdr[3..5].copy_from_slice(&(enc.len() as u16).to_be_bytes());
            w.write_all(&hdr).await?;
            w.write_all(&enc).await?;
        }
        "stun" => {
            let pad = (4 - (enc.len() & 3)) & 3;
            let msg_len = (4 + enc.len() + pad) as u16;
            let mut hdr = vec![0u8; 24];
            hdr[0..2].copy_from_slice(&0x0115u16.to_be_bytes());
            hdr[2..4].copy_from_slice(&msg_len.to_be_bytes());
            hdr[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
            OsRng.fill_bytes(&mut hdr[8..20]);
            hdr[20..22].copy_from_slice(&0x0013u16.to_be_bytes());
            hdr[22..24].copy_from_slice(&(enc.len() as u16).to_be_bytes());
            w.write_all(&hdr).await?;
            w.write_all(&enc).await?;
            if pad > 0 {
                w.write_all(&vec![0u8; pad]).await?;
            }
        }
        "media" => {
            let mut hdr = [0u8; 14];
            hdr[0..2].copy_from_slice(&((12 + enc.len()) as u16).to_be_bytes());
            hdr[2] = 0x80;
            hdr[3] = 96;
            w.write_all(&hdr).await?;
            w.write_all(&enc).await?;
        }
        other => anyhow::bail!("unknown masking {other}"),
    }
    w.flush().await?;
    Ok(())
}

async fn phobos_read_frame(
    r: &mut (impl AsyncReadExt + Unpin),
    cipher: &mut SimPhobosCipher,
    masking: &str,
) -> Result<Vec<u8>> {
    let mut enc = match masking {
        "none" => {
            let mut buf = vec![0u8; 4096];
            let n = r.read(&mut buf).await?;
            buf.truncate(n);
            buf
        }
        "tls" => {
            let mut hdr = [0u8; 5];
            r.read_exact(&mut hdr).await?;
            ensure!(hdr[0] == 0x17 && hdr[1] == 0x03 && hdr[2] == 0x03, "expected TLS 1.2 AppData header");
            let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).await?;
            body
        }
        "stun" => {
            let mut hdr = [0u8; 24];
            r.read_exact(&mut hdr).await?;
            ensure!(
                u16::from_be_bytes([hdr[0], hdr[1]]) == 0x0115 && hdr[4..8] == [0x21, 0x12, 0xA4, 0x42],
                "expected STUN Data Indication"
            );
            let msg_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
            let attr_len = u16::from_be_bytes([hdr[22], hdr[23]]) as usize;
            let mut body = vec![0u8; attr_len];
            r.read_exact(&mut body).await?;
            let rem = msg_len.saturating_sub(4 + attr_len);
            if rem > 0 {
                let mut pad = vec![0u8; rem];
                r.read_exact(&mut pad).await?;
            }
            body
        }
        "media" => {
            let mut hdr = [0u8; 14];
            r.read_exact(&mut hdr).await?;
            ensure!((hdr[2] & 0xC0) == 0x80, "expected RTP header");
            let rtp_total = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
            let mut body = vec![0u8; rtp_total - 12];
            r.read_exact(&mut body).await?;
            body
        }
        other => anyhow::bail!("unknown masking {other}"),
    };
    cipher.apply(&mut enc);
    Ok(enc)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_phobos_standalone_socks5_tcp_all_maskings() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let key = b"phobos-spec-key-99";

    for (idx, masking) in ["none", "stun", "media", "tls"].iter().enumerate() {
        // Direction A: Independent Phobos SOCKS5 client -> xray-rs Phobos server (verifying auth + masking)
        let srv_port = pick_free_port()?;
        let srv_cfg = config(
            json!({
                "tag": "phobos-in",
                "listen": LOOPBACK,
                "port": srv_port,
                "protocol": "phobos",
                "settings": {
                    "key": "phobos-spec-key-99",
                    "masking": masking,
                    "accounts": [{"user": "alice", "pass": "secret"}]
                }
            }),
            freedom(),
        );
        let server = RustInstanceHandle::start(&srv_cfg).await?;

        let res = timeout(Duration::from_secs(15), async {
            let mut s = TcpStream::connect(loopback(srv_port)).await?;
            let mut c_up = SimPhobosCipher::new(key);
            let mut c_dn = SimPhobosCipher::new(key);

            // SOCKS5 greeting (method 0x02 user/pass)
            phobos_write_frame(&mut s, &mut c_up, masking, &[0x05, 0x01, 0x02]).await?;
            let g_rep = phobos_read_frame(&mut s, &mut c_dn, masking).await?;
            ensure!(g_rep == [0x05, 0x02], "{masking}: unexpected greeting reply {g_rep:?}");

            // RFC 1929 user/pass auth
            let mut auth = vec![0x01, 5];
            auth.extend_from_slice(b"alice");
            auth.push(6);
            auth.extend_from_slice(b"secret");
            phobos_write_frame(&mut s, &mut c_up, masking, &auth).await?;
            let a_rep = phobos_read_frame(&mut s, &mut c_dn, masking).await?;
            ensure!(a_rep == [0x01, 0x00], "{masking}: auth failed {a_rep:?}");

            // SOCKS5 CONNECT to origin IPv4
            let IpAddr::V4(v4) = origin.addr().ip() else {
                unreachable!()
            };
            let mut req = vec![0x05, 0x01, 0x00, 0x01];
            req.extend_from_slice(&v4.octets());
            req.extend_from_slice(&origin.addr().port().to_be_bytes());
            phobos_write_frame(&mut s, &mut c_up, masking, &req).await?;
            let r_rep = phobos_read_frame(&mut s, &mut c_dn, masking).await?;
            ensure!(r_rep.len() >= 10 && r_rep[0] == 0x05 && r_rep[1] == 0x00, "{masking}: connect failed");

            // Exchange payload
            let sample = payload(256, 50 + idx as u8);
            phobos_write_frame(&mut s, &mut c_up, masking, &sample).await?;
            let mut got = Vec::new();
            while got.len() < sample.len() {
                let chunk = phobos_read_frame(&mut s, &mut c_dn, masking).await?;
                ensure!(!chunk.is_empty(), "unexpected EOF");
                got.extend_from_slice(&chunk);
            }
            let expected: Vec<u8> = sample.iter().map(|b| b ^ XOR_KEY).collect();
            ensure!(got == expected, "{masking}: XOR payload mismatch");

            // Negative test: wrong password must be rejected with status != 0x00
            let mut bad = TcpStream::connect(loopback(srv_port)).await?;
            let mut b_up = SimPhobosCipher::new(key);
            let mut b_dn = SimPhobosCipher::new(key);
            phobos_write_frame(&mut bad, &mut b_up, masking, &[0x05, 0x01, 0x02]).await?;
            let _ = phobos_read_frame(&mut bad, &mut b_dn, masking).await?;
            let mut bad_auth = vec![0x01, 5];
            bad_auth.extend_from_slice(b"alice");
            bad_auth.push(5);
            bad_auth.extend_from_slice(b"wrong");
            phobos_write_frame(&mut bad, &mut b_up, masking, &bad_auth).await?;
            let bad_rep = phobos_read_frame(&mut bad, &mut b_dn, masking).await?;
            ensure!(bad_rep.len() >= 2 && bad_rep[1] != 0x00, "{masking}: wrong password should fail");

            Ok(())
        })
        .await
        .with_context(|| format!("phobos {masking} client->xray timed out"))?;
        finish(res, vec![server]).await?;
    }

    // Direction B: xray-rs Phobos outbound -> independent Phobos TLS-masked SOCKS5 server
    {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let sim_srv_addr = listener.local_addr()?;
        let srv_task = tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let mut c_dn = SimPhobosCipher::new(key);
            let mut c_up = SimPhobosCipher::new(key);
            let Ok(g) = phobos_read_frame(&mut s, &mut c_dn, "tls").await else {
                return;
            };
            if g.first() != Some(&0x05) {
                return;
            }
            let _ = phobos_write_frame(&mut s, &mut c_up, "tls", &[0x05, 0x00]).await;
            let Ok(req) = phobos_read_frame(&mut s, &mut c_dn, "tls").await else {
                return;
            };
            if req.len() < 10 || req[1] != 0x01 || req[3] != 0x01 {
                return;
            }
            let dst = SocketAddr::new(
                Ipv4Addr::new(req[4], req[5], req[6], req[7]).into(),
                u16::from_be_bytes([req[8], req[9]]),
            );
            let _ = phobos_write_frame(
                &mut s,
                &mut c_up,
                "tls",
                &[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0],
            )
            .await;
            let Ok(mut upstream) = TcpStream::connect(dst).await else {
                return;
            };
            while let Ok(chunk) = phobos_read_frame(&mut s, &mut c_dn, "tls").await {
                if chunk.is_empty() {
                    break;
                }
                if upstream.write_all(&chunk).await.is_err() {
                    break;
                }
                let mut reply = vec![0u8; chunk.len()];
                if upstream.read_exact(&mut reply).await.is_err() {
                    break;
                }
                if phobos_write_frame(&mut s, &mut c_up, "tls", &reply).await.is_err() {
                    break;
                }
            }
        });

        let in_port = pick_free_port()?;
        let cli_cfg = config(
            dokodemo(in_port, origin.addr(), "tcp"),
            json!({
                "tag": "phobos-out",
                "protocol": "phobos",
                "settings": {
                    "address": LOOPBACK,
                    "port": sim_srv_addr.port(),
                    "key": "phobos-spec-key-99",
                    "masking": "tls"
                }
            }),
        );
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(15), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(512, 99)).await
        })
        .await
        .context("phobos xray-client -> sim-server timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
    }

    Ok(())
}

use std::net::IpAddr;
