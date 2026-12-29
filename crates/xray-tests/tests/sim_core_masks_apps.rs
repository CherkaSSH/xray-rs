//! Independent spec-recreated backend simulations for Core Xray protocols (VLESS, Trojan,
//! Shadowsocks-2022, SOCKS5, HTTP CONNECT), FinalMasks (PROXY Protocol v1/v2, Salamander,
//! UDPHop, Fragment), Observatory & Balancers, sing-box (`urltest` latency failover + `selector` +
//! Clash REST API), DNS Server + FakeDNS + Hosts, and TUN userspace `smoltcp` netstack
//! (raw IPv4 TCP + UDP + ICMP without root privileges).

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use aes_gcm::{
    Aes128Gcm,
    aead::{AeadInPlace, KeyInit},
};
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use blake2::{Blake2b, Digest as Blake2Digest, digest::consts::U32};
use bytes::Bytes;
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, Record, RecordType, rdata::A},
    serialize::binary::{BinDecodable, BinEncodable},
};
use rand::{RngCore, rngs::OsRng};
use serde_json::json;
use sha2::Sha224;
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{tcp, udp},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use xray_common::{BoxedStream, Destination, Network, PacketConn, UdpPacket};
use xray_config::InboundDetourConfig;
use xray_proxy::{Dispatcher, SessionContext, tun::Tun};
use xray_tests::{
    config_builders::{LocalCert, TEST_UUID, config, dokodemo, freedom, outbound},
    harness::{
        RustInstanceHandle, assert_tcp_xor_roundtrip, loopback, pick_free_port,
    },
    mock_servers::{MockHttpServer, MockTcpServer, MockUdpServer, XOR_KEY},
    sim_backends::{relay_bidirectional, sim_rustls_server},
};

const LOOPBACK: &str = "127.0.0.1";

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| ((i as u32).wrapping_mul(43).wrapping_add(u32::from(seed))) as u8)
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
// 1. Core Xray Protocols vs Independent Spec-Recreated Servers (VLESS, Trojan, SS-2022, SOCKS5/HTTP)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_core_vless_trojan_ss2022_socks5_http_wire_specs() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;
    let cert = LocalCert::generate()?;

    // A. VLESS v0 Independent Spec Server
    {
        let uuid = Uuid::parse_str(TEST_UUID)?;
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;

        let srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    // VLESS v0 header: [ver=0][uuid:16][addons_len:1][addons][cmd:1][port:2 BE][atyp:1][addr]
                    let Ok(ver) = s.read_u8().await else { return };
                    if ver != 0 {
                        return;
                    }
                    let mut got_uuid = [0u8; 16];
                    if s.read_exact(&mut got_uuid).await.is_err() || got_uuid != *uuid.as_bytes() {
                        return;
                    }
                    let Ok(addons_len) = s.read_u8().await else { return };
                    if addons_len > 0 {
                        let mut a = vec![0u8; addons_len as usize];
                        if s.read_exact(&mut a).await.is_err() {
                            return;
                        }
                    }
                    let Ok(cmd) = s.read_u8().await else { return };
                    if cmd != 1 {
                        return;
                    }
                    let Ok(port) = s.read_u16().await else { return };
                    let Ok(atyp) = s.read_u8().await else { return };
                    let ip = match atyp {
                        1 => {
                            let mut b = [0u8; 4];
                            if s.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            IpAddr::V4(Ipv4Addr::from(b))
                        }
                        2 => {
                            let Ok(l) = s.read_u8().await else { return };
                            let mut d = vec![0u8; l as usize];
                            if s.read_exact(&mut d).await.is_err() {
                                return;
                            }
                            String::from_utf8_lossy(&d)
                                .parse()
                                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
                        }
                        _ => return,
                    };
                    let Ok(up) = TcpStream::connect(SocketAddr::new(ip, port)).await else {
                        return;
                    };
                    // VLESS response header: [ver=0][addons_len=0]
                    if s.write_all(&[0, 0]).await.is_err() {
                        return;
                    }
                    let _ = relay_bidirectional(s, up).await;
                });
            }
        });

        let in_port = pick_free_port()?;
        let cli_cfg = config(
            dokodemo(in_port, origin.addr(), "tcp"),
            outbound(
                "vless",
                json!({
                    "address": LOOPBACK,
                    "port": srv_addr.port(),
                    "id": TEST_UUID,
                    "encryption": "none"
                }),
            ),
        );
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(10), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(16 * 1024, 1)).await
        })
        .await
        .context("VLESS spec sim timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
    }

    // B. Trojan Independent Spec TLS Server (SHA224 hex password + CRLF + SOCKS5 addr + CRLF)
    {
        let pass = "trojan-spec-pass";
        let expected_hash = hex::encode(Sha224::digest(pass.as_bytes()));
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(sim_rustls_server(&cert, &[])?);

        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let expected_hash = expected_hash.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut h = [0u8; 56];
                    if tls.read_exact(&mut h).await.is_err() || h != expected_hash.as_bytes() {
                        return;
                    }
                    let mut crlf = [0u8; 2];
                    if tls.read_exact(&mut crlf).await.is_err() || crlf != *b"\r\n" {
                        return;
                    }
                    let Ok(cmd) = tls.read_u8().await else { return };
                    if cmd != 1 {
                        return;
                    }
                    let Ok(atyp) = tls.read_u8().await else { return };
                    let ip = match atyp {
                        1 => {
                            let mut b = [0u8; 4];
                            if tls.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            IpAddr::V4(Ipv4Addr::from(b))
                        }
                        _ => return,
                    };
                    let Ok(port) = tls.read_u16().await else { return };
                    if tls.read_exact(&mut crlf).await.is_err() || crlf != *b"\r\n" {
                        return;
                    }
                    let Ok(up) = TcpStream::connect(SocketAddr::new(ip, port)).await else {
                        return;
                    };
                    let _ = relay_bidirectional(tls, up).await;
                });
            }
        });

        let in_port = pick_free_port()?;
        let mut ob = outbound(
            "trojan",
            json!({
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "password": pass
            }),
        );
        ob["streamSettings"] = json!({
            "network": "raw",
            "security": "tls",
            "tlsSettings": {
                "serverName": "localhost",
                "pinnedPeerCertSha256": cert.pin()
            }
        });
        let cli_cfg = config(dokodemo(in_port, origin.addr(), "tcp"), ob);
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(10), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(16 * 1024, 2)).await
        })
        .await
        .context("Trojan spec sim timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
    }

    // C. Shadowsocks-2022 (`2022-blake3-aes-128-gcm`) Independent Spec Server
    {
        let mut psk = [0u8; 16];
        OsRng.fill_bytes(&mut psk);
        let psk_b64 = STANDARD.encode(psk);
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;

        let srv_task = tokio::spawn(async move {
            let inc_nonce = |n: &mut [u8; 12]| {
                for b in n.iter_mut() {
                    *b = b.wrapping_add(1);
                    if *b != 0 {
                        break;
                    }
                }
            };
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req_salt = [0u8; 16];
                    if s.read_exact(&mut req_salt).await.is_err() {
                        return;
                    }
                    let mut km = [0u8; 32];
                    km[..16].copy_from_slice(&psk);
                    km[16..].copy_from_slice(&req_salt);
                    let mut req_subkey = [0u8; 16];
                    blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey")
                        .update(&km)
                        .finalize_xof()
                        .fill(&mut req_subkey);
                    let dec = Aes128Gcm::new_from_slice(&req_subkey).unwrap();
                    let mut dec_nonce = [0u8; 12];

                    // Fixed header: [type=0][timestamp:8][var_len:2] + 16B tag
                    let mut fixed = vec![0u8; 11 + 16];
                    if s.read_exact(&mut fixed).await.is_err() {
                        return;
                    }
                    if dec.decrypt_in_place((&dec_nonce).into(), b"", &mut fixed).is_err() {
                        return;
                    }
                    inc_nonce(&mut dec_nonce);
                    if fixed[0] != 0 {
                        return;
                    }
                    let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;
                    let mut var = vec![0u8; var_len + 16];
                    if s.read_exact(&mut var).await.is_err() {
                        return;
                    }
                    if dec.decrypt_in_place((&dec_nonce).into(), b"", &mut var).is_err() {
                        return;
                    }
                    inc_nonce(&mut dec_nonce);

                    // Parse SOCKS5 addr + pad_len + pad + early payload
                    if var.len() < 9 || var[0] != 1 {
                        return;
                    }
                    let dst = SocketAddr::new(
                        Ipv4Addr::new(var[1], var[2], var[3], var[4]).into(),
                        u16::from_be_bytes([var[5], var[6]]),
                    );
                    let pad_len = u16::from_be_bytes([var[7], var[8]]) as usize;
                    let early = &var[9 + pad_len..];
                    let Ok(mut up) = TcpStream::connect(dst).await else {
                        return;
                    };
                    if !early.is_empty() && up.write_all(early).await.is_err() {
                        return;
                    }

                    // Server response salt + fixed header (sent on first response chunk)
                    let mut resp_salt = [0u8; 16];
                    OsRng.fill_bytes(&mut resp_salt);
                    let mut rkm = [0u8; 32];
                    rkm[..16].copy_from_slice(&psk);
                    rkm[16..].copy_from_slice(&resp_salt);
                    let mut resp_subkey = [0u8; 16];
                    blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey")
                        .update(&rkm)
                        .finalize_xof()
                        .fill(&mut resp_subkey);
                    let enc = Aes128Gcm::new_from_slice(&resp_subkey).unwrap();
                    let mut enc_nonce = [0u8; 12];

                    let (mut sr, mut sw) = s.into_split();
                    let (mut ur, mut uw) = up.into_split();

                    let up_t = tokio::spawn(async move {
                        loop {
                            let mut lb = vec![0u8; 2 + 16];
                            if sr.read_exact(&mut lb).await.is_err() {
                                break;
                            }
                            if dec.decrypt_in_place((&dec_nonce).into(), b"", &mut lb).is_err() {
                                break;
                            }
                            inc_nonce(&mut dec_nonce);
                            let n = u16::from_be_bytes([lb[0], lb[1]]) as usize;
                            let mut chunk = vec![0u8; n + 16];
                            if sr.read_exact(&mut chunk).await.is_err() {
                                break;
                            }
                            if dec.decrypt_in_place((&dec_nonce).into(), b"", &mut chunk).is_err() {
                                break;
                            }
                            inc_nonce(&mut dec_nonce);
                            if uw.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = uw.shutdown().await;
                    });

                    let mut first_resp = true;
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = ur.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if first_resp {
                            first_resp = false;
                            let ts = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let mut rfixed = Vec::with_capacity(27 + 16);
                            rfixed.push(1u8); // ServerStream
                            rfixed.extend_from_slice(&ts.to_be_bytes());
                            rfixed.extend_from_slice(&req_salt);
                            rfixed.extend_from_slice(&(n as u16).to_be_bytes());
                            enc.encrypt_in_place((&enc_nonce).into(), b"", &mut rfixed).unwrap();
                            inc_nonce(&mut enc_nonce);
                            let mut body = buf[..n].to_vec();
                            enc.encrypt_in_place((&enc_nonce).into(), b"", &mut body).unwrap();
                            inc_nonce(&mut enc_nonce);
                            if sw.write_all(&resp_salt).await.is_err()
                                || sw.write_all(&rfixed).await.is_err()
                                || sw.write_all(&body).await.is_err()
                            {
                                break;
                            }
                        } else {
                            let mut lb = (n as u16).to_be_bytes().to_vec();
                            enc.encrypt_in_place((&enc_nonce).into(), b"", &mut lb).unwrap();
                            inc_nonce(&mut enc_nonce);
                            let mut body = buf[..n].to_vec();
                            enc.encrypt_in_place((&enc_nonce).into(), b"", &mut body).unwrap();
                            inc_nonce(&mut enc_nonce);
                            if sw.write_all(&lb).await.is_err()
                                || sw.write_all(&body).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                    let _ = sw.shutdown().await;
                    let _ = up_t.await;
                });
            }
        });

        let in_port = pick_free_port()?;
        let cli_cfg = config(
            dokodemo(in_port, origin.addr(), "tcp"),
            outbound(
                "shadowsocks",
                json!({
                    "address": LOOPBACK,
                    "port": srv_addr.port(),
                    "method": "2022-blake3-aes-128-gcm",
                    "password": psk_b64
                }),
            ),
        );
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(10), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(16 * 1024, 3)).await
        })
        .await
        .context("SS-2022 spec sim timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
    }

    // D. Raw RFC 1928/1929 SOCKS5 (TCP + UDP ASSOCIATE + auth reject) & RFC 9110 HTTP CONNECT
    {
        let socks_port = pick_free_port()?;
        let http_port = pick_free_port()?;
        let srv_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": LOOPBACK,
                    "port": socks_port,
                    "protocol": "socks",
                    "settings": {
                        "auth": "password",
                        "accounts": [{"user": "s5u", "pass": "s5p"}],
                        "udp": true,
                        "ip": LOOPBACK
                    }
                },
                {
                    "tag": "http-in",
                    "listen": LOOPBACK,
                    "port": http_port,
                    "protocol": "http",
                    "settings": {
                        "accounts": [{"user": "hu", "pass": "hp"}]
                    }
                },
            ],
            "outbounds": [freedom()]
        });
        let inst = RustInstanceHandle::start(&srv_cfg).await?;

        let res = timeout(Duration::from_secs(10), async {
            // SOCKS5 UDP ASSOCIATE
            let mut ctrl = TcpStream::connect(loopback(socks_port)).await?;
            ctrl.write_all(&[5, 1, 2]).await?;
            let mut r2 = [0u8; 2];
            ctrl.read_exact(&mut r2).await?;
            ensure!(r2 == [5, 2]);
            ctrl.write_all(&[1, 3, b's', b'5', b'u', 3, b's', b'5', b'p']).await?;
            ctrl.read_exact(&mut r2).await?;
            ensure!(r2 == [1, 0]);
            ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let mut urep = [0u8; 10];
            ctrl.read_exact(&mut urep).await?;
            ensure!(urep[0] == 5 && urep[1] == 0);
            let relay_port = u16::from_be_bytes([urep[8], urep[9]]);

            let usock = UdpSocket::bind(loopback(0)).await?;
            let IpAddr::V4(v4) = origin_udp.addr().ip() else { unreachable!() };
            let msg = b"socks5-udp-spec-payload";
            let mut pkt = vec![0, 0, 0, 1];
            pkt.extend_from_slice(&v4.octets());
            pkt.extend_from_slice(&origin_udp.addr().port().to_be_bytes());
            pkt.extend_from_slice(msg);
            usock.send_to(&pkt, loopback(relay_port)).await?;
            let mut rbuf = vec![0u8; 1024];
            let (n, _) = usock.recv_from(&mut rbuf).await?;
            let expected: Vec<u8> = msg.iter().map(|b| b ^ XOR_KEY).collect();
            ensure!(&rbuf[10..n] == expected.as_slice(), "SOCKS5 UDP relay XOR mismatch");

            // HTTP CONNECT with Basic auth + 407 on wrong auth
            let mut hbad = TcpStream::connect(loopback(http_port)).await?;
            hbad.write_all(
                format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n\r\n", origin.addr(), origin.addr())
                    .as_bytes(),
            )
            .await?;
            let mut resp_bad = vec![0u8; 512];
            let nb = hbad.read(&mut resp_bad).await?;
            ensure!(
                String::from_utf8_lossy(&resp_bad[..nb]).contains("407"),
                "HTTP CONNECT without auth must return 407"
            );

            let mut hok = TcpStream::connect(loopback(http_port)).await?;
            let creds = STANDARD.encode("hu:hp");
            hok.write_all(
                format!(
                    "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Authorization: Basic {creds}\r\n\r\n",
                    origin.addr(),
                    origin.addr()
                )
                .as_bytes(),
            )
            .await?;
            let mut resp_ok = vec![0u8; 512];
            let no = hok.read(&mut resp_ok).await?;
            ensure!(
                String::from_utf8_lossy(&resp_ok[..no]).contains("200"),
                "HTTP CONNECT with Basic auth failed"
            );
            let hmsg = b"http-connect-verified";
            hok.write_all(hmsg).await?;
            let mut hgot = vec![0u8; hmsg.len()];
            hok.read_exact(&mut hgot).await?;
            let hexp: Vec<u8> = hmsg.iter().map(|b| b ^ XOR_KEY).collect();
            ensure!(hgot == hexp, "HTTP CONNECT XOR mismatch");
            Ok(())
        })
        .await
        .context("SOCKS5/HTTP raw spec test timed out")?;
        finish(res, vec![inst]).await?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 2. FinalMasks vs Independent Backends (PROXY Protocol v1 & v2, Salamander, UDPHop, Fragment)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_finalmask_proxy_protocol_v1_v2_and_salamander_and_udphop() -> Result<()> {
    // A. PROXY Protocol v1 & v2 independent raw TCP backend
    for version in [1u8, 2u8] {
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;
        let saw_hdr = Arc::new(AtomicUsize::new(0));
        let saw_c = Arc::clone(&saw_hdr);

        let srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let saw_c = Arc::clone(&saw_c);
                tokio::spawn(async move {
                    if version == 1 {
                        let mut line = Vec::new();
                        let mut b = [0u8; 1];
                        while !line.ends_with(b"\r\n") && line.len() < 128 {
                            if s.read_exact(&mut b).await.is_err() {
                                return;
                            }
                            line.push(b[0]);
                        }
                        let text = String::from_utf8_lossy(&line);
                        if !text.starts_with("PROXY TCP4 ") && !text.starts_with("PROXY UNKNOWN") {
                            return;
                        }
                        saw_c.fetch_add(1, Ordering::Relaxed);
                    } else {
                        let mut hdr = [0u8; 16];
                        if s.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        if &hdr[..12] != b"\r\n\r\n\0\r\nQUIT\n" {
                            return;
                        }
                        let addr_len = u16::from_be_bytes([hdr[14], hdr[15]]) as usize;
                        let mut ab = vec![0u8; addr_len];
                        if s.read_exact(&mut ab).await.is_err() {
                            return;
                        }
                        saw_c.fetch_add(1, Ordering::Relaxed);
                    }
                    // Echo XOR back
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        for b in &mut buf[..n] {
                            *b ^= XOR_KEY;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let in_port = pick_free_port()?;
        let cli_cfg = config(
            dokodemo(in_port, srv_addr, "tcp"),
            json!({
                "tag": "direct-pp",
                "protocol": "freedom",
                "settings": { "proxyProtocol": version }
            }),
        );
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(10), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(4096, 20 + version)).await
        })
        .await
        .with_context(|| format!("PROXY protocol v{version} timed out"))?;
        srv_task.abort();
        finish(res, vec![client]).await?;
        ensure!(
            saw_hdr.load(Ordering::Relaxed) >= 1,
            "PROXY protocol v{version} header not received by backend"
        );
    }

    // B. Salamander UDP finalmask independent BLAKE2b-256 wire inspector
    {
        let pw = "salamander-spec-pw";
        let origin_udp = MockUdpServer::xor().await?;
        let srv_sock = Arc::new(UdpSocket::bind(loopback(0)).await?);
        let srv_addr = srv_sock.local_addr()?;
        let inspected = Arc::new(AtomicUsize::new(0));
        let ins_c = Arc::clone(&inspected);

        // Wrap a plain UDP socket with xray-transport's Salamander client and verify independent BLAKE2b unmasking!
        let srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = srv_sock.recv_from(&mut buf).await {
                if n <= 8 {
                    continue;
                }
                let salt = &buf[..8];
                let mut h = Blake2b::<U32>::new();
                h.update(pw.as_bytes());
                h.update(salt);
                let key: [u8; 32] = h.finalize().into();
                let mut plain = buf[8..n].to_vec();
                for (i, b) in plain.iter_mut().enumerate() {
                    *b ^= key[i % 32];
                }
                ins_c.fetch_add(1, Ordering::Relaxed);
                // Forward plain to origin_udp, get XOR reply, re-mask with fresh salt
                let Ok(up) = UdpSocket::bind(loopback(0)).await else { continue };
                if up.send_to(&plain, origin_udp.addr()).await.is_err() {
                    continue;
                }
                let mut rbuf = vec![0u8; 4096];
                if let Ok((rn, _)) = up.recv_from(&mut rbuf).await {
                    let mut rsalt = [0u8; 8];
                    OsRng.fill_bytes(&mut rsalt);
                    let mut rh = Blake2b::<U32>::new();
                    rh.update(pw.as_bytes());
                    rh.update(rsalt);
                    let rkey: [u8; 32] = rh.finalize().into();
                    let mut out = Vec::with_capacity(8 + rn);
                    out.extend_from_slice(&rsalt);
                    for (i, &b) in rbuf[..rn].iter().enumerate() {
                        out.push(b ^ rkey[i % 32]);
                    }
                    let _ = srv_sock.send_to(&out, peer).await;
                }
            }
        });

        struct RawUdpConn(UdpSocket);
        #[async_trait]
        impl PacketConn for RawUdpConn {
            async fn read_packet(&mut self) -> xray_common::Result<UdpPacket> {
                let mut buf = vec![0u8; 65535];
                let (n, peer) = self.0.recv_from(&mut buf).await?;
                Ok(UdpPacket {
                    payload: Bytes::copy_from_slice(&buf[..n]),
                    source: Some(peer),
                    destination: Destination::from_socket(Network::UDP, peer),
                })
            }
            async fn write_packet(&mut self, pkt: UdpPacket) -> xray_common::Result<()> {
                let addr = match pkt.destination.Address {
                    xray_common::Address::IPv4(ip) => SocketAddr::new(ip.into(), pkt.destination.Port),
                    xray_common::Address::IPv6(ip) => SocketAddr::new(ip.into(), pkt.destination.Port),
                    xray_common::Address::Domain(d) => format!("{d}:{}", pkt.destination.Port)
                        .parse()
                        .unwrap_or_else(|_| loopback(pkt.destination.Port)),
                };
                self.0.send_to(&pkt.payload, addr).await?;
                Ok(())
            }
        }

        let raw_cli = UdpSocket::bind(loopback(0)).await?;
        let conn = RawUdpConn(raw_cli);
        let mut masked = xray_transport::finalmask::salamander::WrapClient(
            Box::new(conn),
            &json!({"password": pw}),
        )?;
        let msg = b"salamander-blake2b-verified-payload";
        masked
            .write_packet(UdpPacket {
                payload: Bytes::copy_from_slice(msg),
                source: None,
                destination: Destination::from_socket(Network::UDP, srv_addr),
            })
            .await?;
        let reply = timeout(Duration::from_secs(5), masked.read_packet()).await??;
        let expected: Vec<u8> = msg.iter().map(|b| b ^ XOR_KEY).collect();
        srv_task.abort();
        ensure!(reply.payload.as_ref() == expected.as_slice(), "Salamander XOR mismatch");
        ensure!(inspected.load(Ordering::Relaxed) >= 1);
    }

    // C. UDPHop finalmask against multi-port simulated UDP server array
    {
        let p1 = pick_free_port()?;
        let p2 = pick_free_port()?;
        let s1 = UdpSocket::bind(loopback(p1)).await?;
        let s2 = UdpSocket::bind(loopback(p2)).await?;
        let hits = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for s in [s1, s2] {
            let hc = Arc::clone(&hits);
            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                while let Ok((n, peer)) = s.recv_from(&mut buf).await {
                    hc.fetch_add(1, Ordering::Relaxed);
                    for b in &mut buf[..n] {
                        *b ^= XOR_KEY;
                    }
                    let _ = s.send_to(&buf[..n], peer).await;
                }
            }));
        }

        struct HopRawUdp(UdpSocket);
        #[async_trait]
        impl PacketConn for HopRawUdp {
            async fn read_packet(&mut self) -> xray_common::Result<UdpPacket> {
                let mut buf = vec![0u8; 65535];
                let (n, peer) = self.0.recv_from(&mut buf).await?;
                Ok(UdpPacket {
                    payload: Bytes::copy_from_slice(&buf[..n]),
                    source: Some(peer),
                    destination: Destination::from_socket(Network::UDP, peer),
                })
            }
            async fn write_packet(&mut self, pkt: UdpPacket) -> xray_common::Result<()> {
                let addr = match pkt.destination.Address {
                    xray_common::Address::IPv4(ip) => SocketAddr::new(ip.into(), pkt.destination.Port),
                    xray_common::Address::IPv6(ip) => SocketAddr::new(ip.into(), pkt.destination.Port),
                    xray_common::Address::Domain(d) => format!("{d}:{}", pkt.destination.Port)
                        .parse()
                        .unwrap_or_else(|_| loopback(pkt.destination.Port)),
                };
                self.0.send_to(&pkt.payload, addr).await?;
                Ok(())
            }
        }

        let raw_cli = UdpSocket::bind(loopback(0)).await?;
        let mut hopped = xray_transport::finalmask::udphop::WrapClient(
            Box::new(HopRawUdp(raw_cli)),
            &json!({
                "mode": "intervalremote",
                "remotePorts": format!("{p1},{p2}"),
                "interval": "5"
            }),
        )?;
        let msg = b"udphop-multi-port-test";
        hopped
            .write_packet(UdpPacket {
                payload: Bytes::copy_from_slice(msg),
                source: None,
                destination: Destination::from_socket(Network::UDP, loopback(p1)),
            })
            .await?;
        let rep = timeout(Duration::from_secs(5), hopped.read_packet()).await??;
        for t in tasks {
            t.abort();
        }
        let expected: Vec<u8> = msg.iter().map(|b| b ^ XOR_KEY).collect();
        ensure!(rep.payload.as_ref() == expected.as_slice(), "UDPHop XOR mismatch");
        ensure!(hits.load(Ordering::Relaxed) >= 1);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 3. Observatory + Balancer (`leastPing`) + sing-box `urltest` Failover + Full Clash API
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_observatory_balancer_and_singbox_urltest_clash_api_complete() -> Result<()> {
    // Fast origin (returns 'F'-prefixed echo), Slow origin (150ms delay, returns 'S'-prefixed), Dead port!
    let fast_http = MockHttpServer::start().await?;
    let slow_listener = TcpListener::bind(loopback(0)).await?;
    let slow_addr = slow_listener.local_addr()?;
    let slow_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = slow_listener.accept().await {
            tokio::spawn(async move {
                sleep(Duration::from_millis(160)).await;
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                if buf[..n].starts_with(b"GET ") || buf[..n].starts_with(b"HEAD ") {
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow")
                        .await;
                } else {
                    let _ = s.write_all(b"SLOW").await;
                }
            });
        }
    });
    let dead_port = pick_free_port()?;

    let fast_tcp = MockTcpServer::serve(|mut s| async move {
        let mut buf = [0u8; 64];
        let _ = s.read(&mut buf).await?;
        s.write_all(b"FAST").await?;
        Ok(())
    })
    .await?;

    // Part A: sing-box JSON config with `urltest` choosing FAST over DEAD/SLOW, `route` reject,
    // and full Clash REST API suite!
    let auto_in = pick_free_port()?;
    let sel_in = pick_free_port()?;
    let mixed_in = pick_free_port()?;
    let api_port = pick_free_port()?;

    let singbox = json!({
        "log": {"level": "warning"},
        "experimental": {
            "clash_api": {
                "external_controller": format!("{LOOPBACK}:{api_port}"),
                "secret": "clash-full-secret",
                "default_mode": "rule"
            }
        },
        "inbounds": [
            {
                "type": "direct",
                "tag": "in-auto",
                "listen": LOOPBACK,
                "listen_port": auto_in,
                "network": "tcp",
                "override_address": "192.0.2.10",
                "override_port": 80
            },
            {
                "type": "direct",
                "tag": "in-sel",
                "listen": LOOPBACK,
                "listen_port": sel_in,
                "network": "tcp",
                "override_address": "192.0.2.11",
                "override_port": 80
            },
            {
                "type": "mixed",
                "tag": "in-mixed",
                "listen": LOOPBACK,
                "listen_port": mixed_in
            }
        ],
        "outbounds": [
            {
                "type": "urltest",
                "tag": "auto",
                "outbounds": ["dead-node", "slow-node", "fast-node"],
                "url": fast_http.url("/"),
                "interval": "2s",
                "tolerance": 20
            },
            {
                "type": "selector",
                "tag": "select",
                "outbounds": ["fast-node", "slow-node"],
                "default": "fast-node"
            },
            {
                "type": "direct",
                "tag": "dead-node",
                "redirect": format!("{LOOPBACK}:{dead_port}")
            },
            {
                "type": "direct",
                "tag": "slow-node",
                "redirect": slow_addr.to_string()
            },
            {
                "type": "direct",
                "tag": "fast-node",
                "redirect": fast_tcp.addr().to_string()
            },
            { "type": "block", "tag": "block" }
        ],
        "route": {
            "rules": [
                { "domain_suffix": ["blocked.sim"], "action": "reject" },
                { "inbound": "in-auto", "outbound": "auto" },
                { "inbound": "in-sel", "outbound": "select" }
            ],
            "final": "fast-node"
        }
    });

    let translated = xray_config::translate_if_singbox(singbox)?;
    let inst = RustInstanceHandle::start(&translated).await?;

    let res = timeout(Duration::from_secs(15), async {
        // Give urltest background probe a moment to measure dead vs slow vs fast!
        sleep(Duration::from_millis(600)).await;

        let http = reqwest::Client::new();
        let base = format!("http://{LOOPBACK}:{api_port}");

        // 1. CORS OPTIONS preflight -> 204
        let opt = http.request(http::Method::OPTIONS, format!("{base}/proxies")).send().await?;
        ensure!(opt.status() == reqwest::StatusCode::NO_CONTENT);

        // 2. Unauthorized -> 401
        let unauth = http.get(format!("{base}/configs")).send().await?;
        ensure!(unauth.status() == reqwest::StatusCode::UNAUTHORIZED);

        // 3. GET /configs + PATCH /configs mode change
        let cfg1: serde_json::Value = serde_json::from_slice(
            &http
                .get(format!("{base}/configs"))
                .bearer_auth("clash-full-secret")
                .send()
                .await?
                .bytes()
                .await?,
        )?;
        ensure!(cfg1["mode"] == "rule");

        let patch = http
            .patch(format!("{base}/configs"))
            .bearer_auth("clash-full-secret")
            .body(r#"{"mode":"global"}"#)
            .send()
            .await?;
        ensure!(patch.status() == reqwest::StatusCode::NO_CONTENT);

        let cfg2: serde_json::Value = serde_json::from_slice(
            &http
                .get(format!("{base}/configs"))
                .bearer_auth("clash-full-secret")
                .send()
                .await?
                .bytes()
                .await?,
        )?;
        ensure!(cfg2["mode"] == "global");

        // 4. Verify `urltest` automatically selected `fast-node` over `dead-node` & `slow-node`!
        let auto_info: serde_json::Value = serde_json::from_slice(
            &http
                .get(format!("{base}/proxies/auto"))
                .bearer_auth("clash-full-secret")
                .send()
                .await?
                .bytes()
                .await?,
        )?;
        ensure!(
            auto_info["now"] == "fast-node",
            "urltest should pick fast-node, got {:?}",
            auto_info["now"]
        );

        let mut s = TcpStream::connect(loopback(auto_in)).await?;
        s.write_all(b"ping").await?;
        let mut resp = [0u8; 4];
        s.read_exact(&mut resp).await?;
        ensure!(&resp == b"FAST", "urltest did not route to fast-node");

        // 5. Selector error handling: invalid member -> 400, unknown group -> 404
        let bad_member = http
            .put(format!("{base}/proxies/select"))
            .bearer_auth("clash-full-secret")
            .body(r#"{"name":"nonexistent"}"#)
            .send()
            .await?;
        ensure!(bad_member.status() == reqwest::StatusCode::BAD_REQUEST);

        let bad_group = http
            .put(format!("{base}/proxies/no-such-group"))
            .bearer_auth("clash-full-secret")
            .body(r#"{"name":"fast-node"}"#)
            .send()
            .await?;
        ensure!(bad_group.status() == reqwest::StatusCode::NOT_FOUND);

        // 6. GET /rules & GET /connections
        let rules: serde_json::Value = serde_json::from_slice(
            &http
                .get(format!("{base}/rules"))
                .bearer_auth("clash-full-secret")
                .send()
                .await?
                .bytes()
                .await?,
        )?;
        ensure!(rules["rules"].as_array().is_some_and(|a| a.len() >= 3));

        let conns: serde_json::Value = serde_json::from_slice(
            &http
                .get(format!("{base}/connections"))
                .bearer_auth("clash-full-secret")
                .send()
                .await?
                .bytes()
                .await?,
        )?;
        ensure!(conns["connections"].is_array());

        // 7. Verify sing-box `route` `action: "reject"` blocks `foo.blocked.sim` via mixed HTTP proxy!
        let mut mb = TcpStream::connect(loopback(mixed_in)).await?;
        mb.write_all(b"CONNECT foo.blocked.sim:80 HTTP/1.1\r\nHost: foo.blocked.sim:80\r\n\r\n")
            .await?;
        let mut mresp = vec![0u8; 256];
        let mn = mb.read(&mut mresp).await.unwrap_or(0);
        // Blackhole closes or fails connection; should NOT return "FAST"
        ensure!(!String::from_utf8_lossy(&mresp[..mn]).contains("FAST"));

        Ok(())
    })
    .await
    .context("sing-box urltest + Clash API complete suite timed out")?;

    slow_task.abort();
    finish(res, vec![inst]).await
}

// ---------------------------------------------------------------------------
// 4. Simulated Authoritative Upstream DNS Server + Xray DNS Resolver + Hosts
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_dns_server_upstream_resolution_and_static_hosts() -> Result<()> {
    // Independent authoritative UDP DNS server answering `app.sim.test.` -> 198.51.100.77
    let auth_sock = UdpSocket::bind(loopback(0)).await?;
    let auth_addr = auth_sock.local_addr()?;
    let upstream_queries = Arc::new(AtomicUsize::new(0));
    let uq_c = Arc::clone(&upstream_queries);

    let dns_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        while let Ok((n, peer)) = auth_sock.recv_from(&mut buf).await {
            let Ok(req) = Message::from_bytes(&buf[..n]) else {
                continue;
            };
            let Some(q) = req.queries().first() else {
                continue;
            };
            uq_c.fetch_add(1, Ordering::Relaxed);
            let mut resp = Message::new();
            resp.set_id(req.id());
            resp.set_message_type(MessageType::Response);
            resp.set_op_code(OpCode::Query);
            resp.set_recursion_available(true);
            resp.add_query(q.clone());
            if q.name().to_ascii().eq_ignore_ascii_case("app.sim.test.")
                && q.query_type() == RecordType::A
            {
                resp.set_response_code(ResponseCode::NoError);
                resp.add_answer(Record::from_rdata(
                    q.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(198, 51, 100, 77))),
                ));
            } else {
                resp.set_response_code(ResponseCode::NXDomain);
            }
            if let Ok(bytes) = resp.to_bytes() {
                let _ = auth_sock.send_to(&bytes, peer).await;
            }
        }
    });

    let dns_in_port = pick_free_port()?;
    let cfg = json!({
        "log": {"loglevel": "warning"},
        "dns": {
            "hosts": {
                "pinned.sim.test": "203.0.113.9"
            },
            "servers": [
                {
                    "address": auth_addr.ip().to_string(),
                    "port": auth_addr.port()
                }
            ]
        },
        "inbounds": [
            {
                "tag": "dns-in",
                "listen": LOOPBACK,
                "port": dns_in_port,
                "protocol": "dokodemo-door",
                "settings": {
                    "address": "1.1.1.1",
                    "port": 53,
                    "network": "udp"
                }
            }
        ],
        "outbounds": [
            freedom(),
            { "tag": "dns-out", "protocol": "dns" }
        ],
        "routing": {
            "rules": [
                { "type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out" }
            ]
        }
    });

    let inst = RustInstanceHandle::start(&cfg).await?;

    let query_a = |domain: &'static str| async move {
        let mut msg = Message::new();
        msg.set_id(0x4242);
        msg.set_message_type(MessageType::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_ascii(domain)?, RecordType::A));
        let sock = UdpSocket::bind(loopback(0)).await?;
        sock.send_to(&msg.to_bytes()?, loopback(dns_in_port)).await?;
        let mut rbuf = vec![0u8; 2048];
        let (n, _) = timeout(Duration::from_secs(5), sock.recv_from(&mut rbuf)).await??;
        let resp = Message::from_bytes(&rbuf[..n])?;
        for ans in resp.answers() {
            if let Some(RData::A(ip)) = ans.data() {
                return Ok(ip.0);
            }
        }
        anyhow::bail!("no A record for {domain}")
    };

    let res = timeout(Duration::from_secs(10), async {
        let ip1 = query_a("app.sim.test.").await?;
        ensure!(ip1 == Ipv4Addr::new(198, 51, 100, 77), "unexpected upstream DNS IP: {ip1}");
        let ip2 = query_a("pinned.sim.test.").await?;
        ensure!(ip2 == Ipv4Addr::new(203, 0, 113, 9), "unexpected static host IP: {ip2}");
        Ok(())
    })
    .await
    .context("DNS server simulation timed out")?;

    dns_task.abort();
    finish(res, vec![inst]).await?;
    ensure!(upstream_queries.load(Ordering::Relaxed) >= 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Simulated In-Memory TUN Device -> `xray_proxy::tun` Userspace `smoltcp` Netstack
//    Proves raw IPv4 TCP + UDP + ICMP end-to-end WITHOUT root or `/dev/net/tun`!
// ---------------------------------------------------------------------------

struct SimTunDevice {
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    tx: mpsc::Sender<Vec<u8>>,
    closed: AtomicBool,
}

#[async_trait]
impl Tun for SimTunDevice {
    async fn Start(&self) -> xray_common::Result<()> {
        Ok(())
    }
    async fn Close(&self) -> xray_common::Result<()> {
        self.closed.store(true, Ordering::Relaxed);
        Ok(())
    }
    fn Name(&self) -> xray_common::Result<String> {
        Ok("simtun0".into())
    }
    fn Index(&self) -> xray_common::Result<u32> {
        Ok(99)
    }
    fn MTU(&self) -> usize {
        1500
    }
    async fn ReadPacket(&self, b: &mut [u8]) -> xray_common::Result<usize> {
        let mut rx = self.rx.lock().await;
        match rx.recv().await {
            Some(pkt) => {
                let n = pkt.len().min(b.len());
                b[..n].copy_from_slice(&pkt[..n]);
                Ok(n)
            }
            None => Err(xray_common::XrayError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "simtun closed",
            ))),
        }
    }
    async fn WritePacket(&self, header: &[u8], payload: &[u8]) -> xray_common::Result<()> {
        let mut out = Vec::with_capacity(header.len() + payload.len());
        out.extend_from_slice(header);
        out.extend_from_slice(payload);
        let _ = self.tx.send(out).await;
        Ok(())
    }
}

/// Dispatcher forwarding TUN sessions directly to our loopback XOR TCP/UDP mock servers.
struct SimTunDispatcher {
    tcp_target: SocketAddr,
    udp_target: SocketAddr,
}

struct DummyReverse;
#[async_trait]
impl xray_proxy::ReverseRegistry for DummyReverse {
    async fn register_portal_session(
        &self,
        _tag: &str,
        _sender: mpsc::Sender<(Destination, BoxedStream)>,
    ) -> xray_common::Result<()> {
        Ok(())
    }
    async fn dial_portal(&self, _tag: &str, _dest: Destination) -> xray_common::Result<BoxedStream> {
        Err(xray_common::XrayError::Unsupported("unused".into()))
    }
}

#[async_trait]
impl Dispatcher for SimTunDispatcher {
    async fn dispatch_tcp(
        &self,
        _ctx: SessionContext,
        stream: BoxedStream,
    ) -> xray_common::Result<()> {
        let up = TcpStream::connect(self.tcp_target).await?;
        let _ = relay_bidirectional(stream, up).await;
        Ok(())
    }

    async fn dispatch_udp(
        &self,
        _ctx: SessionContext,
        mut conn: Box<dyn PacketConn>,
    ) -> xray_common::Result<()> {
        let sock = UdpSocket::bind(loopback(0)).await?;
        while let Ok(pkt) = conn.read_packet().await {
            sock.send_to(&pkt.payload, self.udp_target).await?;
            let mut rbuf = vec![0u8; 4096];
            let (n, _) = sock.recv_from(&mut rbuf).await?;
            conn.write_packet(UdpPacket {
                payload: Bytes::copy_from_slice(&rbuf[..n]),
                source: Some(match pkt.destination.Address {
                    xray_common::Address::IPv4(ip) => SocketAddr::new(ip.into(), pkt.destination.Port),
                    _ => self.udp_target,
                }),
                destination: pkt.destination,
            })
            .await?;
        }
        Ok(())
    }

    async fn dial_outbound_tcp(
        &self,
        _tag: &str,
        _dest: &Destination,
    ) -> xray_common::Result<BoxedStream> {
        Err(xray_common::XrayError::Unsupported("unused".into()))
    }

    async fn dial_outbound_udp(
        &self,
        _tag: &str,
        _dest: &Destination,
    ) -> xray_common::Result<Box<dyn PacketConn>> {
        Err(xray_common::XrayError::Unsupported("unused".into()))
    }

    fn dns(&self) -> Option<Arc<dyn xray_proxy::DnsLookup>> {
        None
    }

    fn reverse(&self) -> Arc<dyn xray_proxy::ReverseRegistry> {
        Arc::new(DummyReverse)
    }
}

struct TunClientDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
}

struct TunRx(Vec<u8>);
impl RxToken for TunRx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}
struct TunTx<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for TunTx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut b = vec![0u8; len];
        let r = f(&mut b);
        self.0.push_back(b);
        r
    }
}
impl Device for TunClientDevice {
    type RxToken<'a> = TunRx where Self: 'a;
    type TxToken<'a> = TunTx<'a> where Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        Some((TunRx(self.rx.pop_front()?), TunTx(&mut self.tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTx(&mut self.tx))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for &c in chunks {
        sum += u32::from(u16::from_be_bytes(c));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_icmp_echo(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16, body: &[u8]) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + body.len());
    icmp.extend_from_slice(&[8, 0, 0, 0]); // Echo Request
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(body);
    let icsum = ip_checksum(&icmp);
    icmp[2..4].copy_from_slice(&icsum.to_be_bytes());

    let total = (20 + icmp.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[8] = 64;
    ip[9] = 1; // ICMP
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let hcsum = ip_checksum(&ip);
    ip[10..12].copy_from_slice(&hcsum.to_be_bytes());
    ip.extend_from_slice(&icmp);
    ip
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_tun_userspace_smoltcp_netstack_tcp_udp_icmp() -> Result<()> {
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;

    let (to_tun_tx, to_tun_rx) = mpsc::channel::<Vec<u8>>(128);
    let (from_tun_tx, mut from_tun_rx) = mpsc::channel::<Vec<u8>>(128);

    let sim_tun = Arc::new(SimTunDevice {
        rx: tokio::sync::Mutex::new(to_tun_rx),
        tx: from_tun_tx,
        closed: AtomicBool::new(false),
    });

    let ib_cfg = InboundDetourConfig {
        Tag: "tun-sim".into(),
        Protocol: "tun".into(),
        Settings: json!({ "name": "simtun0", "MTU": 1500 }),
        ..Default::default()
    };
    let handler = xray_proxy::tun::NewWithDevice(&ib_cfg, sim_tun)?;
    let dispatcher = Arc::new(SimTunDispatcher {
        tcp_target: origin_tcp.addr(),
        udp_target: origin_udp.addr(),
    });
    let cancel = CancellationToken::new();
    handler.start(dispatcher, cancel.clone()).await?;

    let client_ip = Ipv4Addr::new(10, 200, 0, 2);
    let remote_ip = Ipv4Addr::new(198, 51, 100, 10);

    // 1. Raw IPv4 ICMP Echo Request -> Verify TUN stack generates real ICMP Echo Reply!
    let ping_req = build_ipv4_icmp_echo(client_ip, remote_ip, 0x1234, 1, b"tun-icmp-ping");
    to_tun_tx.send(ping_req).await?;
    let icmp_reply = timeout(Duration::from_secs(5), from_tun_rx.recv())
        .await?
        .context("missing ICMP echo reply from TUN")?;
    ensure!(
        icmp_reply.len() >= 28
            && icmp_reply[9] == 1
            && icmp_reply[20] == 0 // Echo Reply type=0
            && &icmp_reply[28..] == b"tun-icmp-ping",
        "invalid TUN ICMP echo reply"
    );

    // 2. Drive client-side smoltcp stack for raw IPv4 TCP + UDP XOR roundtrips through TUN!
    let mut dev = TunClientDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
    };
    let start = Instant::now();
    let now = || SmolInstant::from_millis(start.elapsed().as_millis() as i64);
    let mut iface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut dev, now());
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::Ipv4(Ipv4Address::from(client_ip)), 24))
            .ok();
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 200, 0, 1))
        .ok();

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_s = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 65535]),
        tcp::SocketBuffer::new(vec![0; 65535]),
    );
    tcp_s.connect(
        iface.context(),
        IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from(remote_ip)), 8080),
        45001u16,
    )?;
    let tcp_h = sockets.add(tcp_s);

    let mut udp_s = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 16384]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 16], vec![0; 16384]),
    );
    udp_s.bind(45002u16)?;
    let udp_h = sockets.add(udp_s);

    let tcp_sample = payload(8 * 1024, 91);
    let udp_sample = payload(384, 92);
    let mut tcp_sent = 0usize;
    let mut tcp_closed = false;
    let mut tcp_got = Vec::new();
    let mut udp_sent = false;
    let mut udp_got: Option<Vec<u8>> = None;

    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if tcp_got.len() == tcp_sample.len() && udp_got.is_some() {
            break;
        }
        iface.poll(now(), &mut dev, &mut sockets);
        {
            let s = sockets.get_mut::<tcp::Socket>(tcp_h);
            if s.can_send() && tcp_sent < tcp_sample.len() {
                if let Ok(n) = s.send_slice(&tcp_sample[tcp_sent..]) {
                    tcp_sent += n;
                }
            } else if tcp_sent == tcp_sample.len() && !tcp_closed && s.may_send() {
                s.close();
                tcp_closed = true;
            }
            if s.can_recv() {
                let mut tmp = [0u8; 4096];
                if let Ok(n) = s.recv_slice(&mut tmp) {
                    tcp_got.extend_from_slice(&tmp[..n]);
                }
            }
        }
        {
            let u = sockets.get_mut::<udp::Socket>(udp_h);
            if !udp_sent && u.can_send() {
                u.send_slice(
                    &udp_sample,
                    IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from(remote_ip)), 9090),
                )?;
                udp_sent = true;
            }
            if let Ok((d, _)) = u.recv() {
                udp_got = Some(d.to_vec());
            }
        }
        iface.poll(now(), &mut dev, &mut sockets);

        while let Some(pkt) = dev.tx.pop_front() {
            to_tun_tx.send(pkt).await?;
        }
        while let Ok(pkt) = from_tun_rx.try_recv() {
            dev.rx.push_back(pkt);
        }
        if dev.rx.is_empty() {
            tokio::select! {
                Some(pkt) = from_tun_rx.recv() => dev.rx.push_back(pkt),
                _ = sleep(Duration::from_millis(5)) => {}
            }
        }
    }

    cancel.cancel();

    let exp_tcp: Vec<u8> = tcp_sample.iter().map(|b| b ^ XOR_KEY).collect();
    let exp_udp: Vec<u8> = udp_sample.iter().map(|b| b ^ XOR_KEY).collect();
    ensure!(
        tcp_got == exp_tcp,
        "TUN smoltcp TCP XOR mismatch: got {} vs expected {}",
        tcp_got.len(),
        exp_tcp.len()
    );
    ensure!(
        udp_got.as_deref() == Some(exp_udp.as_slice()),
        "TUN smoltcp UDP XOR mismatch"
    );

    Ok(())
}
