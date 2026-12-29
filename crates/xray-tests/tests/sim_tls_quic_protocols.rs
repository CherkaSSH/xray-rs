//! Independent spec-recreated backend servers & clients for all 12 TLS / QUIC / TCP
//! proxy protocols:
//! TUIC v5, AnyTLS, ShadowTLS (v1/v2/v3 + decoy fallback), Hysteria v1 (XPlus),
//! Hysteria v2 (HTTP/3 auth 233 + 0x401 TCP), NaiveProxy (H2 CONNECT + Padding + 407),
//! TrustTunnel (H2 CONNECT + _udp2 + _check + H3->H2 fallback), Juicity (QUIC EKM),
//! Snell (HKDF-SHA1 ChaCha20-Poly1305 + HTTP obfs), ShadowsocksR (AES-CFB / ChaCha20 + HTTP obfs),
//! SSH-2.0 (RFC 4251-4254 curve25519-sha256 + Ed25519 + aes256-ctr + hmac-sha2-256 + direct-tcpip),
//! and Mieru (64-round SHA-256 + XChaCha20-Poly1305 mux).

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use aes::{
    Aes128, Aes256,
    cipher::{BlockEncrypt, KeyInit as BlockKeyInit, generic_array::GenericArray},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes};
use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use chacha20poly1305::{
    ChaCha20Poly1305, XChaCha20Poly1305, XNonce,
    aead::AeadInPlace,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use http::{Method, Response, StatusCode};
use md5::{Digest as Md5Digest, Md5};
use rand::{RngCore, rngs::OsRng};
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::ServerName;
use serde_json::json;
use sha1::Sha1;
use sha2::Sha256;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;
use x25519_dalek::{EphemeralSecret, PublicKey};
use xray_tests::{
    config_builders::{LocalCert, config, dokodemo, dokodemo_tagged, freedom},
    harness::{
        RustInstanceHandle, assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip, loopback,
        pick_free_port,
    },
    mock_servers::{MockHttpServer, MockTcpServer, MockUdpServer, XOR_KEY},
    sim_backends::{relay_bidirectional, sim_quic_server, sim_rustls_client, sim_rustls_server},
};

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

const LOOPBACK: &str = "127.0.0.1";

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|i| ((i as u32).wrapping_mul(41).wrapping_add(u32::from(seed))) as u8)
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

/// Parse a SOCKS5 address (`[atyp][addr][port BE]`) from any async reader.
async fn read_socks5_addr(r: &mut (impl AsyncReadExt + Unpin)) -> Result<SocketAddr> {
    let atyp = r.read_u8().await?;
    let ip = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x03 => {
            let len = r.read_u8().await? as usize;
            let mut host = vec![0u8; len];
            r.read_exact(&mut host).await?;
            let host_str = String::from_utf8(host)?;
            host_str
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        0x04 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            IpAddr::V6(Ipv6Addr::from(b))
        }
        other => anyhow::bail!("invalid SOCKS5 atyp {other}"),
    };
    let port = r.read_u16().await?;
    Ok(SocketAddr::new(ip, port))
}

fn encode_socks5_addr(addr: SocketAddr, out: &mut Vec<u8>) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

// ---------------------------------------------------------------------------
// 1. TUIC v5 — Independent QUIC Server (TLS 1.3 EKM Auth + Connect + Native UDP)
// ---------------------------------------------------------------------------

async fn read_tuic_addr(r: &mut (impl AsyncReadExt + Unpin)) -> Result<Option<SocketAddr>> {
    let typ = r.read_u8().await?;
    match typ {
        0xFF => Ok(None),
        0x00 => {
            let len = r.read_u8().await? as usize;
            let mut host = vec![0u8; len];
            r.read_exact(&mut host).await?;
            let port = r.read_u16().await?;
            let ip = String::from_utf8(host)?
                .parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            Ok(Some(SocketAddr::new(ip, port)))
        }
        0x01 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            let port = r.read_u16().await?;
            Ok(Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(b)), port)))
        }
        0x02 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            let port = r.read_u16().await?;
            Ok(Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(b)), port)))
        }
        other => anyhow::bail!("TUIC unknown atyp {other}"),
    }
}

fn parse_tuic_addr_slice(buf: &[u8]) -> Result<(Option<SocketAddr>, usize)> {
    ensure!(!buf.is_empty(), "empty TUIC addr");
    match buf[0] {
        0xFF => Ok((None, 1)),
        0x00 => {
            let len = buf[1] as usize;
            let host = std::str::from_utf8(&buf[2..2 + len])?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            let ip = host.parse().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
            Ok((Some(SocketAddr::new(ip, port)), 4 + len))
        }
        0x01 => {
            let ip = IpAddr::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]));
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((Some(SocketAddr::new(ip, port)), 7))
        }
        0x02 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(b)), port)), 19))
        }
        other => anyhow::bail!("TUIC unknown atyp {other}"),
    }
}

fn encode_tuic_addr(addr: SocketAddr, out: &mut Vec<u8>) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x02);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_tuic_v5_independent_quic_server() -> Result<()> {
    let cert = LocalCert::generate()?;
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;
    let uuid = Uuid::parse_str("11111111-2222-3333-4444-555555555555")?;
    let password = "tuic-spec-password";

    let server_cfg = sim_quic_server(&cert, &[b"h3"])?;
    let endpoint = quinn::Endpoint::server(server_cfg, loopback(0))?;
    let srv_addr = endpoint.local_addr()?;
    let authed_count = Arc::new(AtomicUsize::new(0));
    let auth_c = Arc::clone(&authed_count);

    let srv_task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let auth_c = Arc::clone(&auth_c);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                // 1. Accept Authenticate uni-stream
                let Ok(mut uni) = conn.accept_uni().await else {
                    return;
                };
                let mut hdr = [0u8; 50];
                if uni.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                if hdr[0] != 0x05 || hdr[1] != 0x00 || &hdr[2..18] != uuid.as_bytes() {
                    conn.close(1u32.into(), b"bad auth");
                    return;
                }
                let mut expected_token = [0u8; 32];
                if conn
                    .export_keying_material(&mut expected_token, uuid.as_bytes(), password.as_bytes())
                    .is_err()
                    || hdr[18..50] != expected_token
                {
                    conn.close(1u32.into(), b"bad ekm");
                    return;
                }
                auth_c.fetch_add(1, Ordering::Relaxed);

                // 2. Spawn UDP datagram loop
                let conn_u = conn.clone();
                tokio::spawn(async move {
                    while let Ok(dgram) = conn_u.read_datagram().await {
                        if dgram.len() < 10 || dgram[0] != 0x05 || dgram[1] != 0x02 {
                            continue;
                        }
                        let assoc_id = u16::from_be_bytes([dgram[2], dgram[3]]);
                        let pkt_id = u16::from_be_bytes([dgram[4], dgram[5]]);
                        let size = u16::from_be_bytes([dgram[8], dgram[9]]) as usize;
                        let Ok((Some(dst), consumed)) = parse_tuic_addr_slice(&dgram[10..]) else {
                            continue;
                        };
                        let body = &dgram[10 + consumed..10 + consumed + size];
                        let Ok(sock) = UdpSocket::bind(loopback(0)).await else {
                            continue;
                        };
                        if sock.send_to(body, dst).await.is_err() {
                            continue;
                        }
                        let mut rbuf = vec![0u8; 4096];
                        if let Ok((n, from)) = sock.recv_from(&mut rbuf).await {
                            let mut resp = Vec::with_capacity(32 + n);
                            resp.extend_from_slice(&[0x05, 0x02]);
                            resp.extend_from_slice(&assoc_id.to_be_bytes());
                            resp.extend_from_slice(&pkt_id.to_be_bytes());
                            resp.push(1);
                            resp.push(0);
                            resp.extend_from_slice(&(n as u16).to_be_bytes());
                            encode_tuic_addr(from, &mut resp);
                            resp.extend_from_slice(&rbuf[..n]);
                            let _ = conn_u.send_datagram(Bytes::from(resp));
                        }
                    }
                });

                // 3. Accept Connect bi-streams
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let mut cmd = [0u8; 2];
                        if recv.read_exact(&mut cmd).await.is_err()
                            || cmd[0] != 0x05
                            || cmd[1] != 0x01
                        {
                            return;
                        }
                        let Ok(Some(dst)) = read_tuic_addr(&mut recv).await else {
                            return;
                        };
                        let Ok(mut upstream) = TcpStream::connect(dst).await else {
                            return;
                        };
                        let (mut ur, mut uw) = upstream.split();
                        let c2s = tokio::io::copy(&mut recv, &mut uw);
                        let s2c = tokio::io::copy(&mut ur, &mut send);
                        let _ = tokio::join!(c2s, s2c);
                        let _ = send.finish();
                    });
                }
            });
        }
    });

    let tcp_in = pick_free_port()?;
    let udp_in = pick_free_port()?;
    let client_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            dokodemo_tagged("in-tcp", tcp_in, origin_tcp.addr(), "tcp"),
            dokodemo_tagged("in-udp", udp_in, origin_udp.addr(), "udp"),
        ],
        "outbounds": [{
            "tag": "tuic-out",
            "protocol": "tuic",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "uuid": uuid.to_string(),
                "password": password,
                "udpRelayMode": "native",
                "tls": { "serverName": "localhost", "allowInsecure": true }
            }
        }]
    });

    let client = RustInstanceHandle::start(&client_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(16 * 1024, 1)).await?;
        assert_udp_xor_roundtrip(loopback(udp_in), &payload(400, 2)).await
    })
    .await
    .context("TUIC v5 sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    ensure!(authed_count.load(Ordering::Relaxed) >= 1, "TUIC EKM auth not verified");
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. AnyTLS — Independent TLS Server (SHA256 Auth + Binary Mux 0..=10)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_anytls_independent_tls_server() -> Result<()> {
    let cert = LocalCert::generate()?;
    let origin = MockTcpServer::xor().await?;
    let password = "anytls-spec-secret";
    let expected_hash: [u8; 32] = Sha256::digest(password.as_bytes()).into();

    let listener = TcpListener::bind(loopback(0)).await?;
    let srv_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(sim_rustls_server(&cert, &[])?);
    let authed = Arc::new(AtomicUsize::new(0));
    let authed_c = Arc::clone(&authed);

    let srv_task = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let authed_c = Arc::clone(&authed_c);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                // Auth prefix: SHA256(password)[32] + pad_len(u16 BE) + padding
                let mut hash = [0u8; 32];
                if tls.read_exact(&mut hash).await.is_err() || hash != expected_hash {
                    return;
                }
                let Ok(pad_len) = tls.read_u16().await else {
                    return;
                };
                if pad_len > 0 {
                    let mut pad = vec![0u8; pad_len as usize];
                    if tls.read_exact(&mut pad).await.is_err() {
                        return;
                    }
                }
                authed_c.fetch_add(1, Ordering::Relaxed);

                let (mut r, mut w) = tokio::io::split(tls);
                let (frame_tx, mut frame_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
                tokio::spawn(async move {
                    while let Some(f) = frame_rx.recv().await {
                        if w.write_all(&f).await.is_err() {
                            break;
                        }
                        let _ = w.flush().await;
                    }
                });

                let encode_frame = |cmd: u8, sid: u32, data: &[u8]| -> Vec<u8> {
                    let mut b = Vec::with_capacity(7 + data.len());
                    b.push(cmd);
                    b.extend_from_slice(&sid.to_be_bytes());
                    b.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    b.extend_from_slice(data);
                    b
                };

                let mut streams: HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
                let mut hdr = [0u8; 7];
                while r.read_exact(&mut hdr).await.is_ok() {
                    let cmd = hdr[0];
                    let sid = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
                    let len = u16::from_be_bytes([hdr[5], hdr[6]]) as usize;
                    let mut body = vec![0u8; len];
                    if len > 0 && r.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    match cmd {
                        4 => {
                            // CMD_SETTINGS -> reply CMD_SERVER_SETTINGS (10)
                            let _ = frame_tx.send(encode_frame(10, 0, b"v=2\n")).await;
                        }
                        8 => {
                            // CMD_HEART_REQUEST -> CMD_HEART_RESPONSE (9)
                            let _ = frame_tx.send(encode_frame(9, sid, &body)).await;
                        }
                        1 => {
                            // CMD_SYN -> open stream, reply CMD_SYNACK (7)
                            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                            streams.insert(sid, tx);
                            let _ = frame_tx.send(encode_frame(7, sid, &[])).await;
                            let ftx = frame_tx.clone();
                            tokio::spawn(async move {
                                // First PSH carries SOCKS5 target addr + optional early payload
                                let Some(first) = rx.recv().await else { return };
                                let mut cur = io::Cursor::new(first.as_slice());
                                let Ok(dst) = read_socks5_addr(&mut cur).await else {
                                    return;
                                };
                                let Ok(mut upstream) = TcpStream::connect(dst).await else {
                                    let _ = ftx.send(encode_frame(3, sid, &[])).await;
                                    return;
                                };
                                let rem = &first[cur.position() as usize..];
                                if !rem.is_empty() && upstream.write_all(rem).await.is_err() {
                                    return;
                                }
                                let (mut ur, mut uw) = upstream.into_split();
                                let up_task = tokio::spawn(async move {
                                    while let Some(d) = rx.recv().await {
                                        if uw.write_all(&d).await.is_err() {
                                            break;
                                        }
                                    }
                                    let _ = uw.shutdown().await;
                                });
                                let mut buf = vec![0u8; 8192];
                                loop {
                                    match ur.read(&mut buf).await {
                                        Ok(0) | Err(_) => {
                                            let _ = ftx.send(encode_frame(3, sid, &[])).await;
                                            break;
                                        }
                                        Ok(n) => {
                                            if ftx.send(encode_frame(2, sid, &buf[..n])).await.is_err()
                                            {
                                                break;
                                            }
                                        }
                                    }
                                }
                                up_task.abort();
                            });
                        }
                        2 => {
                            // CMD_PSH
                            if let Some(ch) = streams.get(&sid) {
                                let _ = ch.send(body).await;
                            }
                        }
                        3 => {
                            // CMD_FIN
                            streams.remove(&sid);
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let in_port = pick_free_port()?;
    let client_cfg = config(
        dokodemo(in_port, origin.addr(), "tcp"),
        json!({
            "tag": "anytls-out",
            "protocol": "anytls",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "password": password,
                "tls": { "serverName": "localhost", "allowInsecure": true }
            }
        }),
    );

    let client = RustInstanceHandle::start(&client_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(12 * 1024, 3)).await
    })
    .await
    .context("AnyTLS sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    ensure!(authed.load(Ordering::Relaxed) >= 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. ShadowTLS v3 — Independent Decoy-Relaying Server + Real Unauthorized Decoy Fallback
// ---------------------------------------------------------------------------

fn shadowtls_hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
    let mut m = <HmacSha1 as Mac>::new_from_slice(key).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_shadowtls_v3_independent_server_and_decoy_fallback() -> Result<()> {
    let decoy = MockHttpServer::tls().await?;
    let origin = MockTcpServer::xor().await?;
    let password = b"shadowtls-v3-secret";

    // Part A: Independent ShadowTLS v3 server talking to xray-rs ShadowTLS v3 client
    let listener = TcpListener::bind(loopback(0)).await?;
    let srv_addr = listener.local_addr()?;
    let decoy_addr = decoy.addr();
    let v3_verified = Arc::new(AtomicUsize::new(0));
    let v3_c = Arc::clone(&v3_verified);

    let srv_task = tokio::spawn(async move {
        while let Ok((mut cli, _)) = listener.accept().await {
            let v3_c = Arc::clone(&v3_c);
            tokio::spawn(async move {
                let Ok(mut dec) = TcpStream::connect(decoy_addr).await else {
                    return;
                };
                // Relay TLS handshake records until ServerHello.random is captured & client finishes handshake.
                let mut srv_random = [0u8; 32];
                // 1. ClientHello -> Decoy
                let mut hdr = [0u8; 5];
                if cli.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut ch = vec![0u8; len];
                if cli.read_exact(&mut ch).await.is_err() {
                    return;
                }
                if dec.write_all(&hdr).await.is_err() || dec.write_all(&ch).await.is_err() {
                    return;
                }

                // 2. Relay decoy -> client until server flight finishes (captures ServerHello.random).
                // Use simultaneous polling: read records from decoy and forward to client; once client
                // sends Application Data (0x17) whose first 4 bytes match v3 HMAC, hijack stream!
                let mut c_buf = Vec::new();
                let mut send_seq = 0u64;
                let mut recv_seq = 0u64;

                let (mut cr, cw) = cli.into_split();
                let (mut dr, mut dw) = dec.into_split();

                let srv_rand_arc = Arc::new(std::sync::Mutex::new([0u8; 32]));
                let sr_d = Arc::clone(&srv_rand_arc);

                // Forward decoy -> client until stopped
                let stop_decoy = Arc::new(tokio::sync::Notify::new());
                let stop_d = Arc::clone(&stop_decoy);
                let cw_shared = Arc::new(tokio::sync::Mutex::new(cw));
                let cw_d = Arc::clone(&cw_shared);
                let decoy_pump = tokio::spawn(async move {
                    let mut h = [0u8; 5];
                    loop {
                        tokio::select! {
                            _ = stop_d.notified() => break,
                            res = dr.read_exact(&mut h) => {
                                if res.is_err() { break; }
                                let l = u16::from_be_bytes([h[3], h[4]]) as usize;
                                let mut b = vec![0u8; l];
                                if dr.read_exact(&mut b).await.is_err() { break; }
                                if h[0] == 0x16 && b.len() >= 38 && b[0] == 0x02 {
                                    sr_d.lock().unwrap().copy_from_slice(&b[6..38]);
                                }
                                let mut cw_g = cw_d.lock().await;
                                if cw_g.write_all(&h).await.is_err() || cw_g.write_all(&b).await.is_err() {
                                    break;
                                }
                                let _ = cw_g.flush().await;
                            }
                        }
                    }
                });

                // Read records from client: check AppData (0x17) for v3 HMAC tag!
                let mut authenticated = false;
                let mut h = [0u8; 5];
                while cr.read_exact(&mut h).await.is_ok() {
                    let l = u16::from_be_bytes([h[3], h[4]]) as usize;
                    let mut b = vec![0u8; l];
                    if cr.read_exact(&mut b).await.is_err() {
                        break;
                    }
                    if h[0] == 0x17 && b.len() >= 4 {
                        srv_random = *srv_rand_arc.lock().unwrap();
                        let tag = &b[..4];
                        let body = &b[4..];
                        let expected = shadowtls_hmac_sha1(
                            password,
                            &[&srv_random, &recv_seq.to_be_bytes(), body],
                        );
                        if tag == &expected[..4] {
                            authenticated = true;
                            recv_seq += 1;
                            c_buf.extend_from_slice(body);
                            break;
                        }
                    }
                    if dw.write_all(&h).await.is_err() || dw.write_all(&b).await.is_err() {
                        break;
                    }
                }
                if !authenticated {
                    return;
                }
                stop_decoy.notify_one();
                let _ = decoy_pump.await;
                v3_c.fetch_add(1, Ordering::Relaxed);

                // Parse SOCKS5 target header from authenticated payload
                let mut cur = io::Cursor::new(c_buf.as_slice());
                let Ok(dst) = read_socks5_addr(&mut cur).await else {
                    return;
                };
                let Ok(mut upstream) = TcpStream::connect(dst).await else {
                    return;
                };
                let rem = &c_buf[cur.position() as usize..];
                if !rem.is_empty() && upstream.write_all(rem).await.is_err() {
                    return;
                }

                let (mut ur, mut uw) = upstream.into_split();
                let cw_final = Arc::try_unwrap(cw_shared).unwrap().into_inner();
                let mut cw_final = cw_final;

                let s2c = tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    while let Ok(n) = ur.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let chunk = &buf[..n];
                        let tag = shadowtls_hmac_sha1(
                            password,
                            &[&srv_random, &send_seq.to_be_bytes(), chunk],
                        );
                        send_seq += 1;
                        let rec_len = (4 + n) as u16;
                        let mut rec = Vec::with_capacity(5 + 4 + n);
                        rec.extend_from_slice(&[0x17, 0x03, 0x03]);
                        rec.extend_from_slice(&rec_len.to_be_bytes());
                        rec.extend_from_slice(&tag[..4]);
                        rec.extend_from_slice(chunk);
                        if cw_final.write_all(&rec).await.is_err() {
                            break;
                        }
                    }
                    let _ = cw_final.shutdown().await;
                });

                let mut rh = [0u8; 5];
                while cr.read_exact(&mut rh).await.is_ok() {
                    let l = u16::from_be_bytes([rh[3], rh[4]]) as usize;
                    let mut b = vec![0u8; l];
                    if cr.read_exact(&mut b).await.is_err() {
                        break;
                    }
                    if rh[0] != 0x17 || b.len() < 4 {
                        continue;
                    }
                    let expected = shadowtls_hmac_sha1(
                        password,
                        &[&srv_random, &recv_seq.to_be_bytes(), &b[4..]],
                    );
                    if b[..4] != expected[..4] {
                        break;
                    }
                    recv_seq += 1;
                    if uw.write_all(&b[4..]).await.is_err() {
                        break;
                    }
                }
                let _ = uw.shutdown().await;
                let _ = s2c.await;
            });
        }
    });

    let in_port = pick_free_port()?;
    let client_cfg = config(
        dokodemo(in_port, origin.addr(), "tcp"),
        json!({
            "tag": "stls-out",
            "protocol": "shadowtls",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "version": 3,
                "password": "shadowtls-v3-secret",
                "tls": { "serverName": "localhost", "allowInsecure": true }
            }
        }),
    );

    let client = RustInstanceHandle::start(&client_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(10 * 1024, 4)).await
    })
    .await
    .context("ShadowTLS v3 sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    ensure!(v3_verified.load(Ordering::Relaxed) >= 1);

    // Part B: Verify xray-rs ShadowTLS v3 server transparently relays unauthorized HTTPS probes to decoy!
    let xray_stls_port = pick_free_port()?;
    let xray_srv_cfg = config(
        json!({
            "tag": "stls-in",
            "listen": LOOPBACK,
            "port": xray_stls_port,
            "protocol": "shadowtls",
            "settings": {
                "version": 3,
                "password": "shadowtls-v3-secret",
                "handshake": { "server": LOOPBACK, "server_port": decoy.addr().port() }
            }
        }),
        freedom(),
    );
    let xray_srv = RustInstanceHandle::start(&xray_srv_cfg).await?;
    let fallback_res = timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect(loopback(xray_stls_port)).await?;
        let tls_cfg = sim_rustls_client(&[b"http/1.1"])?;
        let connector = TlsConnector::from(tls_cfg);
        let mut tls = connector
            .connect(ServerName::try_from("localhost")?, tcp)
            .await?;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut resp = Vec::new();
        tls.read_to_end(&mut resp).await?;
        let text = String::from_utf8_lossy(&resp);
        ensure!(
            text.contains("200 OK") && text.contains("Home"),
            "unauthorized ShadowTLS probe did not get decoy HTTPS Home response: {text}"
        );
        Ok(())
    })
    .await
    .context("ShadowTLS decoy fallback timed out")?;
    finish(fallback_res, vec![xray_srv]).await?;

    Ok(())
}

// ---------------------------------------------------------------------------
// 4. Hysteria v1 (ProtocolVersion=3 + XPlus UDP Obfs) — Independent QUIC Server
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct SimXPlusSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    key: Vec<u8>,
}

fn sim_xplus_xor(key: &[u8], salt: &[u8; 16], buf: &mut [u8]) {
    let mut h = Sha256::new();
    h.update(key);
    h.update(salt);
    let mask: [u8; 32] = h.finalize().into();
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= mask[i % 32];
    }
}

impl quinn::AsyncUdpSocket for SimXPlusSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }
    fn try_send(&self, transmit: &quinn::udp::Transmit<'_>) -> io::Result<()> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let mut out = Vec::with_capacity(16 + transmit.contents.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(transmit.contents);
        sim_xplus_xor(&self.key, &salt, &mut out[16..]);
        let masked = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &out,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&masked)
    }
    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(n)) => {
                for i in 0..n {
                    let len = meta[i].len;
                    if len > 16 {
                        let b = &mut bufs[i][..len];
                        let salt: [u8; 16] = b[..16].try_into().unwrap();
                        sim_xplus_xor(&self.key, &salt, &mut b[16..]);
                        b.copy_within(16..len, 0);
                        meta[i].len = len - 16;
                        meta[i].stride = len - 16;
                    }
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_hysteria_v1_xplus_independent_quic_server() -> Result<()> {
    let cert = LocalCert::generate()?;
    let origin = MockTcpServer::xor().await?;
    let obfs = "hy1-xplus-key";
    let auth_secret = "hy1-auth-token";

    let std_sock = std::net::UdpSocket::bind(loopback(0))?;
    std_sock.set_nonblocking(true)?;
    let rt = quinn::default_runtime().unwrap();
    let wrapped: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(SimXPlusSocket {
        inner: rt.wrap_udp_socket(std_sock)?,
        key: obfs.as_bytes().to_vec(),
    });
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(sim_quic_server(&cert, &[b"hysteria"])?),
        wrapped,
        rt,
    )?;
    let srv_addr = endpoint.local_addr()?;

    let srv_task = tokio::spawn(async move {
        while let Some(inc) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                // Control bi-stream: ClientHello -> ServerHello
                let Ok((mut cs, mut cr)) = conn.accept_bi().await else {
                    return;
                };
                let Ok(ver) = cr.read_u8().await else { return };
                if ver != 3 {
                    return;
                }
                let _send_bps = cr.read_u64().await.unwrap_or(0);
                let _recv_bps = cr.read_u64().await.unwrap_or(0);
                let auth_len = cr.read_u16().await.unwrap_or(0) as usize;
                let mut auth_buf = vec![0u8; auth_len];
                if cr.read_exact(&mut auth_buf).await.is_err() {
                    return;
                }
                let ok = auth_buf == auth_secret.as_bytes();
                let mut resp = Vec::new();
                resp.push(u8::from(ok));
                resp.extend_from_slice(&10_000_000u64.to_be_bytes());
                resp.extend_from_slice(&10_000_000u64.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                let _ = cs.write_all(&resp).await;
                if !ok {
                    return;
                }

                // Request bi-streams
                while let Ok((mut s, mut r)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let Ok(is_udp) = r.read_u8().await else { return };
                        let Ok(hlen) = r.read_u16().await else { return };
                        let mut host = vec![0u8; hlen as usize];
                        if r.read_exact(&mut host).await.is_err() {
                            return;
                        }
                        let Ok(port) = r.read_u16().await else { return };
                        if is_udp != 0 {
                            return;
                        }
                        let host_str = String::from_utf8_lossy(&host);
                        let Ok(mut up) = TcpStream::connect(format!("{host_str}:{port}")).await
                        else {
                            return;
                        };
                        // ServerResponse: [ok=1][udp_sid=0][msg_len=0]
                        let _ = s.write_all(&[1, 0, 0, 0, 0, 0, 0]).await;
                        let (mut ur, mut uw) = up.split();
                        let _ = tokio::join!(
                            tokio::io::copy(&mut r, &mut uw),
                            tokio::io::copy(&mut ur, &mut s)
                        );
                        let _ = s.finish();
                    });
                }
            });
        }
    });

    let in_port = pick_free_port()?;
    let client_cfg = config(
        dokodemo(in_port, origin.addr(), "tcp"),
        json!({
            "tag": "hy1-out",
            "protocol": "hysteria1",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "auth": auth_secret,
                "obfs": obfs,
                "tls": { "serverName": "localhost", "allowInsecure": true }
            }
        }),
    );

    let client = RustInstanceHandle::start(&client_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(12 * 1024, 5)).await
    })
    .await
    .context("Hysteria v1 XPlus sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Hysteria v2 — Independent HTTP/3 (/auth -> 233 + QUIC 0x401 TCP) Server
// ---------------------------------------------------------------------------

async fn read_quic_varint(r: &mut (impl AsyncReadExt + Unpin)) -> Result<u64> {
    let first = r.read_u8().await?;
    let tag = first >> 6;
    let mut val = u64::from(first & 0x3F);
    let extra = match tag {
        0 => 0,
        1 => 1,
        2 => 3,
        _ => 7,
    };
    for _ in 0..extra {
        val = (val << 8) | u64::from(r.read_u8().await?);
    }
    Ok(val)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_hysteria_v2_independent_http3_server() -> Result<()> {
    let cert = LocalCert::generate()?;
    let origin = MockTcpServer::xor().await?;
    let hy2_pass = "hy2-spec-pass";

    let endpoint = quinn::Endpoint::server(sim_quic_server(&cert, &[b"h3"])?, loopback(0))?;
    let srv_addr = endpoint.local_addr()?;
    let auth_233 = Arc::new(AtomicUsize::new(0));
    let auth_c = Arc::clone(&auth_233);

    let srv_task = tokio::spawn(async move {
        while let Some(inc) = endpoint.accept().await {
            let auth_c = Arc::clone(&auth_c);
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let conn_streams = conn.clone();
                // H3 server handles POST /auth -> 233
                let h3_conn = h3_quinn::Connection::new(conn);
                let Ok(mut h3_srv) = h3::server::Connection::<_, Bytes>::new(h3_conn).await else {
                    return;
                };
                // Spawn HTTP/3 auth handler
                let h3_task = tokio::spawn(async move {
                    while let Ok(Some(resolver)) = h3_srv.accept().await {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        let ok = req.method() == Method::POST
                            && req.uri().path() == "/auth"
                            && req
                                .headers()
                                .get("hysteria-auth")
                                .and_then(|v| v.to_str().ok())
                                == Some(hy2_pass);
                        if ok {
                            auth_c.fetch_add(1, Ordering::Relaxed);
                            let resp = Response::builder()
                                .status(StatusCode::from_u16(233).unwrap())
                                .header("hysteria-udp", "true")
                                .header("hysteria-cc-rx", "auto")
                                .header("hysteria-padding", "spec-pad")
                                .body(())
                                .unwrap();
                            let _ = stream.send_response(resp).await;
                        } else {
                            let resp = Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(())
                                .unwrap();
                            let _ = stream.send_response(resp).await;
                        }
                        let _ = stream.finish().await;
                    }
                });

                // Accept Hysteria2 TCP bi-streams: frame_type 0x401 (varint), addr_len, addr, pad_len, pad
                while let Ok((mut send, mut recv)) = conn_streams.accept_bi().await {
                    tokio::spawn(async move {
                        let Ok(ftype) = read_quic_varint(&mut recv).await else {
                            return;
                        };
                        if ftype != 0x401 {
                            return;
                        }
                        let Ok(alen) = read_quic_varint(&mut recv).await else {
                            return;
                        };
                        let mut abuf = vec![0u8; alen as usize];
                        if recv.read_exact(&mut abuf).await.is_err() {
                            return;
                        }
                        let Ok(plen) = read_quic_varint(&mut recv).await else {
                            return;
                        };
                        if plen > 0 {
                            let mut p = vec![0u8; plen as usize];
                            if recv.read_exact(&mut p).await.is_err() {
                                return;
                            }
                        }
                        let dst_str = String::from_utf8_lossy(&abuf);
                        let Ok(mut up) = TcpStream::connect(dst_str.as_ref()).await else {
                            return;
                        };
                        // TCPResponse: [status=0x00][msg_len=0][pad_len=0]
                        let _ = send.write_all(&[0x00, 0x00, 0x00]).await;
                        let (mut ur, mut uw) = up.split();
                        let _ = tokio::join!(
                            tokio::io::copy(&mut recv, &mut uw),
                            tokio::io::copy(&mut ur, &mut send)
                        );
                        let _ = send.finish();
                    });
                }
                h3_task.abort();
            });
        }
    });

    let in_port = pick_free_port()?;
    let client_cfg = config(
        dokodemo(in_port, origin.addr(), "tcp"),
        json!({
            "tag": "hy2-out",
            "protocol": "hysteria",
            "settings": {
                "version": 2,
                "address": LOOPBACK,
                "port": srv_addr.port()
            },
            "streamSettings": {
                "network": "hysteria",
                "security": "tls",
                "tlsSettings": {
                    "serverName": "localhost",
                    "pinnedPeerCertSha256": cert.pin()
                },
                "hysteriaSettings": {
                    "version": 2,
                    "auth": hy2_pass
                }
            }
        }),
    );

    let client = RustInstanceHandle::start(&client_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(16 * 1024, 6)).await
    })
    .await
    .context("Hysteria v2 sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    ensure!(auth_233.load(Ordering::Relaxed) >= 1, "Hysteria v2 HTTP/3 233 auth not verified");
    Ok(())
}

// ---------------------------------------------------------------------------
// 6. NaiveProxy (H2 CONNECT + Basic Auth + Padding) & TrustTunnel (_udp2 + _check + H3->H2 Fallback)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_naive_and_trusttunnel_independent_h2_servers() -> Result<()> {
    let cert = LocalCert::generate()?;
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;

    // --- NaiveProxy Independent H2 Server ---
    {
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(sim_rustls_server(&cert, &[b"h2"])?);
        let saw_padding = Arc::new(AtomicUsize::new(0));
        let pad_c = Arc::clone(&saw_padding);
        let expected_auth = format!("Basic {}", STANDARD.encode("naive-u:naive-p"));

        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let pad_c = Arc::clone(&pad_c);
                let expected_auth = expected_auth.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let auth_ok = req
                            .headers()
                            .get("proxy-authorization")
                            .and_then(|v| v.to_str().ok())
                            == Some(expected_auth.as_str());
                        if !auth_ok {
                            let resp = Response::builder()
                                .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                .body(())
                                .unwrap();
                            let _ = respond.send_response(resp, true);
                            continue;
                        }
                        if req.headers().contains_key("padding")
                            && req.headers().get("padding-type-request").is_some()
                        {
                            pad_c.fetch_add(1, Ordering::Relaxed);
                        }
                        let Some(authority) = req.uri().authority().map(|a| a.as_str().to_owned())
                        else {
                            continue;
                        };
                        let Ok(up) = TcpStream::connect(&authority).await else {
                            continue;
                        };
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("padding-type-reply", "1")
                            .header("padding", "sim-naive-server-padding-0123456789")
                            .body(())
                            .unwrap();
                        let Ok(mut h2_send) = respond.send_response(resp, false) else {
                            continue;
                        };
                        let mut h2_recv = req.into_body();
                        tokio::spawn(async move {
                            let (mut ur, mut uw) = up.into_split();
                            let up_t = tokio::spawn(async move {
                                while let Some(Ok(chunk)) = h2_recv.data().await {
                                    let _ = h2_recv.flow_control().release_capacity(chunk.len());
                                    if uw.write_all(&chunk).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = uw.shutdown().await;
                            });
                            let mut buf = vec![0u8; 8192];
                            while let Ok(n) = ur.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if h2_send
                                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            let _ = h2_send.send_data(Bytes::new(), true);
                            let _ = up_t.await;
                        });
                    }
                });
            }
        });

        let in_port = pick_free_port()?;
        let cli_cfg = config(
            dokodemo(in_port, origin_tcp.addr(), "tcp"),
            json!({
                "tag": "naive-out",
                "protocol": "naive",
                "settings": {
                    "address": LOOPBACK,
                    "port": srv_addr.port(),
                    "username": "naive-u",
                    "password": "naive-p",
                    "quic": false,
                    "tls": { "serverName": "localhost", "allowInsecure": true }
                }
            }),
        );
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(15), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(12 * 1024, 7)).await
        })
        .await
        .context("NaiveProxy sim timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
        ensure!(saw_padding.load(Ordering::Relaxed) >= 1, "NaiveProxy Padding headers missing");
    }

    // --- TrustTunnel Independent H2-Only Server (proves H3->H2 fallback + CONNECT + _udp2!) ---
    {
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;
        let acceptor = TlsAcceptor::from(sim_rustls_server(&cert, &[b"h2"])?);
        let udp2_frames = Arc::new(AtomicUsize::new(0));
        let udp2_c = Arc::clone(&udp2_frames);
        let expected_auth = format!("Basic {}", STANDARD.encode("tt-u:tt-p"));

        let srv_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let udp2_c = Arc::clone(&udp2_c);
                let expected_auth = expected_auth.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        if req
                            .headers()
                            .get("proxy-authorization")
                            .and_then(|v| v.to_str().ok())
                            != Some(expected_auth.as_str())
                        {
                            let _ = respond.send_response(
                                Response::builder()
                                    .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                    .body(())
                                    .unwrap(),
                                true,
                            );
                            continue;
                        }
                        let auth = req
                            .uri()
                            .authority()
                            .map(|a| a.as_str().to_owned())
                            .unwrap_or_default();
                        if auth == "_check" {
                            let _ = respond
                                .send_response(Response::builder().status(200).body(()).unwrap(), true);
                            continue;
                        }
                        if auth == "_udp2" {
                            let Ok(mut h2_send) = respond.send_response(
                                Response::builder().status(200).body(()).unwrap(),
                                false,
                            ) else {
                                continue;
                            };
                            let mut h2_recv = req.into_body();
                            let udp2_c = Arc::clone(&udp2_c);
                            tokio::spawn(async move {
                                let mut acc = Vec::new();
                                while let Some(Ok(chunk)) = h2_recv.data().await {
                                    let _ = h2_recv.flow_control().release_capacity(chunk.len());
                                    acc.extend_from_slice(&chunk);
                                    while acc.len() >= 4 {
                                        let total = u32::from_be_bytes(acc[0..4].try_into().unwrap())
                                            as usize;
                                        if acc.len() < 4 + total {
                                            break;
                                        }
                                        let body = acc[4..4 + total].to_vec();
                                        acc.drain(..4 + total);
                                        if body.len() < 37 {
                                            continue;
                                        }
                                        // Client -> Server: [src_ip:16][src_port:2][dst_ip:16][dst_port:2][app_len:1][app][payload]
                                        let dst_ip = Ipv6Addr::from(
                                            <[u8; 16]>::try_from(&body[18..34]).unwrap(),
                                        )
                                        .to_ipv4_mapped()
                                        .map(IpAddr::V4)
                                        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                                        let dst_port = u16::from_be_bytes([body[34], body[35]]);
                                        let app_len = body[36] as usize;
                                        let payload_bytes = &body[37 + app_len..];
                                        udp2_c.fetch_add(1, Ordering::Relaxed);

                                        if let Ok(sock) = UdpSocket::bind(loopback(0)).await
                                            && sock
                                                .send_to(payload_bytes, SocketAddr::new(dst_ip, dst_port))
                                                .await
                                                .is_ok()
                                        {
                                            let mut rbuf = vec![0u8; 4096];
                                            if let Ok((n, from)) = sock.recv_from(&mut rbuf).await {
                                                // Server -> Client (40B header): [len:4][src_ip:16][src_port:2][dst_ip:16][dst_port:2][payload]
                                                let mut frame = vec![0u8; 40 + n];
                                                frame[0..4]
                                                    .copy_from_slice(&((36 + n) as u32).to_be_bytes());
                                                if let IpAddr::V4(v4) = from.ip() {
                                                    frame[4..20]
                                                        .copy_from_slice(&v4.to_ipv6_mapped().octets());
                                                }
                                                frame[20..22]
                                                    .copy_from_slice(&from.port().to_be_bytes());
                                                frame[40..].copy_from_slice(&rbuf[..n]);
                                                let _ = h2_send.send_data(Bytes::from(frame), false);
                                            }
                                        }
                                    }
                                }
                            });
                            continue;
                        }
                        // Regular TCP CONNECT
                        let Ok(up) = TcpStream::connect(&auth).await else {
                            continue;
                        };
                        let Ok(mut h2_send) = respond.send_response(
                            Response::builder().status(200).body(()).unwrap(),
                            false,
                        ) else {
                            continue;
                        };
                        let mut h2_recv = req.into_body();
                        tokio::spawn(async move {
                            let (mut ur, mut uw) = up.into_split();
                            let up_t = tokio::spawn(async move {
                                while let Some(Ok(c)) = h2_recv.data().await {
                                    let _ = h2_recv.flow_control().release_capacity(c.len());
                                    if uw.write_all(&c).await.is_err() {
                                        break;
                                    }
                                }
                                let _ = uw.shutdown().await;
                            });
                            let mut buf = vec![0u8; 8192];
                            while let Ok(n) = ur.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if h2_send
                                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            let _ = h2_send.send_data(Bytes::new(), true);
                            let _ = up_t.await;
                        });
                    }
                });
            }
        });

        // Note: NO QUIC listener on srv_addr.port(), so xray-rs TrustTunnel with quic=true MUST
        // automatically fall back to H2!
        let tcp_in = pick_free_port()?;
        let udp_in = pick_free_port()?;
        let cli_cfg = json!({
            "log": {"loglevel": "warning"},
            "inbounds": [
                dokodemo_tagged("in-tcp", tcp_in, origin_tcp.addr(), "tcp"),
                dokodemo_tagged("in-udp", udp_in, origin_udp.addr(), "udp"),
            ],
            "outbounds": [{
                "tag": "tt-out",
                "protocol": "trusttunnel",
                "settings": {
                    "address": LOOPBACK,
                    "port": srv_addr.port(),
                    "username": "tt-u",
                    "password": "tt-p",
                    "quic": true,
                    "tls": { "serverName": "localhost", "allowInsecure": true }
                }
            }]
        });
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(15), async {
            assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(10 * 1024, 8)).await?;
            assert_udp_xor_roundtrip(loopback(udp_in), &payload(500, 9)).await
        })
        .await
        .context("TrustTunnel H3->H2 fallback + _udp2 sim timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
        ensure!(udp2_frames.load(Ordering::Relaxed) >= 1, "TrustTunnel _udp2 frame not observed");
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 7. Juicity — Independent QUIC Server (50-byte EKM Auth Uni-Stream + TCP/UDP Bi-Streams)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_juicity_independent_quic_server() -> Result<()> {
    let cert = LocalCert::generate()?;
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;
    let uuid = Uuid::parse_str("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")?;
    let password = "juicity-spec-pass";

    let endpoint = quinn::Endpoint::server(sim_quic_server(&cert, &[b"h3"])?, loopback(0))?;
    let srv_addr = endpoint.local_addr()?;

    let srv_task = tokio::spawn(async move {
        while let Some(inc) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let Ok(mut uni) = conn.accept_uni().await else {
                    return;
                };
                let mut auth = [0u8; 50];
                if uni.read_exact(&mut auth).await.is_err() {
                    return;
                }
                let mut expected_ekm = [0u8; 32];
                if auth[0] != 0x00
                    || auth[1] != 0x00
                    || &auth[2..18] != uuid.as_bytes()
                    || conn
                        .export_keying_material(&mut expected_ekm, uuid.as_bytes(), password.as_bytes())
                        .is_err()
                    || auth[18..50] != expected_ekm
                {
                    conn.close(1u32.into(), b"bad juicity auth");
                    return;
                }
                while let Ok((mut s, mut r)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        let Ok(net) = r.read_u8().await else { return };
                        if net == 0x01 {
                            let Ok(dst) = read_socks5_addr(&mut r).await else {
                                return;
                            };
                            let Ok(mut up) = TcpStream::connect(dst).await else {
                                return;
                            };
                            let (mut ur, mut uw) = up.split();
                            let _ = tokio::join!(
                                tokio::io::copy(&mut r, &mut uw),
                                tokio::io::copy(&mut ur, &mut s)
                            );
                            let _ = s.finish();
                        } else if net == 0x03 {
                            let _ = read_socks5_addr(&mut r).await;
                            let Ok(sock) = UdpSocket::bind(loopback(0)).await else {
                                return;
                            };
                            while let Ok(dst) = read_socks5_addr(&mut r).await {
                                let Ok(plen) = r.read_u16().await else { break };
                                let mut p = vec![0u8; plen as usize];
                                if r.read_exact(&mut p).await.is_err() {
                                    break;
                                }
                                if sock.send_to(&p, dst).await.is_err() {
                                    break;
                                }
                                let mut rbuf = vec![0u8; 4096];
                                if let Ok((n, from)) = sock.recv_from(&mut rbuf).await {
                                    let mut out = Vec::new();
                                    encode_socks5_addr(from, &mut out);
                                    out.extend_from_slice(&(n as u16).to_be_bytes());
                                    out.extend_from_slice(&rbuf[..n]);
                                    if s.write_all(&out).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            });
        }
    });

    let tcp_in = pick_free_port()?;
    let udp_in = pick_free_port()?;
    let cli_cfg = json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            dokodemo_tagged("in-tcp", tcp_in, origin_tcp.addr(), "tcp"),
            dokodemo_tagged("in-udp", udp_in, origin_udp.addr(), "udp"),
        ],
        "outbounds": [{
            "tag": "juicity-out",
            "protocol": "juicity",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "uuid": uuid.to_string(),
                "password": password,
                "tls": { "serverName": "localhost", "allowInsecure": true }
            }
        }]
    });
    let client = RustInstanceHandle::start(&cli_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(tcp_in), &payload(10 * 1024, 10)).await?;
        assert_udp_xor_roundtrip(loopback(udp_in), &payload(400, 11)).await
    })
    .await
    .context("Juicity sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Snell v4 (HKDF-SHA1 "snell" ChaCha20-Poly1305 + HTTP simple-obfs)
// ---------------------------------------------------------------------------

fn inc_le_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

fn snell_cipher(psk: &[u8], salt: &[u8]) -> ChaCha20Poly1305 {
    let hk = Hkdf::<Sha1>::new(Some(salt), psk);
    let mut key = [0u8; 32];
    hk.expand(b"snell", &mut key).unwrap();
    ChaCha20Poly1305::new_from_slice(&key).unwrap()
}

async fn snell_recv_chunk(
    r: &mut (impl AsyncReadExt + Unpin),
    cipher: &ChaCha20Poly1305,
    nonce: &mut [u8; 12],
) -> Result<Option<Vec<u8>>> {
    let mut len_buf = vec![0u8; 18];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    cipher
        .decrypt_in_place((&*nonce).into(), b"", &mut len_buf)
        .map_err(|_| anyhow::anyhow!("snell len decrypt"))?;
    inc_le_nonce(nonce);
    let len = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
    let mut body = vec![0u8; len + 16];
    r.read_exact(&mut body).await?;
    cipher
        .decrypt_in_place((&*nonce).into(), b"", &mut body)
        .map_err(|_| anyhow::anyhow!("snell body decrypt"))?;
    inc_le_nonce(nonce);
    Ok(Some(body))
}

async fn snell_send_chunk(
    w: &mut (impl AsyncWriteExt + Unpin),
    cipher: &ChaCha20Poly1305,
    nonce: &mut [u8; 12],
    plain: &[u8],
) -> Result<()> {
    let mut len_buf = (plain.len() as u16).to_be_bytes().to_vec();
    cipher
        .encrypt_in_place((&*nonce).into(), b"", &mut len_buf)
        .map_err(|_| anyhow::anyhow!("snell len encrypt"))?;
    inc_le_nonce(nonce);
    let mut body = plain.to_vec();
    cipher
        .encrypt_in_place((&*nonce).into(), b"", &mut body)
        .map_err(|_| anyhow::anyhow!("snell body encrypt"))?;
    inc_le_nonce(nonce);
    w.write_all(&len_buf).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_snell_independent_server_with_http_obfs() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let psk = "snell-spec-psk-42";

    let listener = TcpListener::bind(loopback(0)).await?;
    let srv_addr = listener.local_addr()?;

    let srv_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                // HTTP simple-obfs handshake
                let mut hdr = Vec::new();
                let mut b = [0u8; 1];
                while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 4096 {
                    if s.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    hdr.push(b[0]);
                }
                let _ = s
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;

                // Read client 32-byte salt
                let mut c_salt = [0u8; 32];
                if s.read_exact(&mut c_salt).await.is_err() {
                    return;
                }
                let dec = snell_cipher(psk.as_bytes(), &c_salt);
                let mut dec_nonce = [0u8; 12];

                let mut s_salt = [0u8; 32];
                OsRng.fill_bytes(&mut s_salt);
                let enc = snell_cipher(psk.as_bytes(), &s_salt);
                let mut enc_nonce = [0u8; 12];
                if s.write_all(&s_salt).await.is_err() {
                    return;
                }

                // Read Snell request: [ver=1][cmd][cid_len][cid][host_len][host][port:2]
                let Ok(Some(req)) = snell_recv_chunk(&mut s, &dec, &mut dec_nonce).await else {
                    return;
                };
                if req.len() < 4 || req[0] != 0x01 || !matches!(req[1], 0x01 | 0x05) {
                    return;
                }
                let cid_len = req[2] as usize;
                let hlen = req[3 + cid_len] as usize;
                let hstart = 4 + cid_len;
                let host = String::from_utf8_lossy(&req[hstart..hstart + hlen]);
                let port = u16::from_be_bytes([req[hstart + hlen], req[hstart + hlen + 1]]);
                let early = &req[hstart + hlen + 2..];

                let Ok(mut up) = TcpStream::connect(format!("{host}:{port}")).await else {
                    return;
                };
                // Send RSP_TUNNEL (0x00)
                if snell_send_chunk(&mut s, &enc, &mut enc_nonce, &[0x00])
                    .await
                    .is_err()
                {
                    return;
                }
                if !early.is_empty() && up.write_all(early).await.is_err() {
                    return;
                }

                let (mut sr, mut sw) = s.into_split();
                let (mut ur, mut uw) = up.into_split();
                let up_t = tokio::spawn(async move {
                    while let Ok(Some(chunk)) = snell_recv_chunk(&mut sr, &dec, &mut dec_nonce).await {
                        if uw.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                    let _ = uw.shutdown().await;
                });
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = ur.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if snell_send_chunk(&mut sw, &enc, &mut enc_nonce, &buf[..n])
                        .await
                        .is_err()
                    {
                        break;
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
        json!({
            "tag": "snell-out",
            "protocol": "snell",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "psk": psk,
                "version": 4,
                "obfs": "http",
                "obfsHost": "www.bing.com"
            }
        }),
    );

    let client = RustInstanceHandle::start(&cli_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(12 * 1024, 12)).await
    })
    .await
    .context("Snell sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 9. ShadowsocksR (SSR) — Independent Server (`aes-128-cfb` + `chacha20-ietf` + `http_simple`)
// ---------------------------------------------------------------------------

fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

struct SimAes128Cfb {
    cipher: Aes128,
    iv: [u8; 16],
    ks: [u8; 16],
    pos: usize,
}

impl SimAes128Cfb {
    fn new(key: &[u8], iv: [u8; 16]) -> Self {
        Self {
            cipher: Aes128::new_from_slice(&key[..16]).unwrap(),
            iv,
            ks: [0u8; 16],
            pos: 16,
        }
    }
    fn refill(&mut self) {
        self.ks = self.iv;
        self.cipher.encrypt_block(GenericArray::from_mut_slice(&mut self.ks));
        self.pos = 0;
    }
    fn encrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.refill();
            }
            let c = *b ^ self.ks[self.pos];
            self.iv[self.pos] = c;
            *b = c;
            self.pos += 1;
        }
    }
    fn decrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.refill();
            }
            let c = *b;
            *b = c ^ self.ks[self.pos];
            self.iv[self.pos] = c;
            self.pos += 1;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_ssr_independent_server_aes128_cfb_and_chacha20() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let password = b"ssr-spec-password";

    // Case A: aes-128-cfb + origin + plain
    {
        let key = evp_bytes_to_key(password, 16);
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;

        let srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let key = key.clone();
                tokio::spawn(async move {
                    let mut c_iv = [0u8; 16];
                    if s.read_exact(&mut c_iv).await.is_err() {
                        return;
                    }
                    let mut dec = SimAes128Cfb::new(&key, c_iv);
                    let mut s_iv = [0u8; 16];
                    OsRng.fill_bytes(&mut s_iv);
                    let mut enc = SimAes128Cfb::new(&key, s_iv);
                    if s.write_all(&s_iv).await.is_err() {
                        return;
                    }

                    // Read first encrypted chunk containing SOCKS5 addr + optional payload
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    if n == 0 {
                        return;
                    }
                    dec.decrypt(&mut buf[..n]);
                    let mut cur = io::Cursor::new(&buf[..n]);
                    let Ok(dst) = read_socks5_addr(&mut cur).await else {
                        return;
                    };
                    let Ok(mut up) = TcpStream::connect(dst).await else {
                        return;
                    };
                    let rem = &buf[cur.position() as usize..n];
                    if !rem.is_empty() && up.write_all(rem).await.is_err() {
                        return;
                    }

                    let (mut sr, mut sw) = s.into_split();
                    let (mut ur, mut uw) = up.into_split();
                    let up_t = tokio::spawn(async move {
                        let mut b = vec![0u8; 8192];
                        while let Ok(k) = sr.read(&mut b).await {
                            if k == 0 {
                                break;
                            }
                            dec.decrypt(&mut b[..k]);
                            if uw.write_all(&b[..k]).await.is_err() {
                                break;
                            }
                        }
                        let _ = uw.shutdown().await;
                    });
                    let mut rb = vec![0u8; 8192];
                    while let Ok(k) = ur.read(&mut rb).await {
                        if k == 0 {
                            break;
                        }
                        enc.encrypt(&mut rb[..k]);
                        if sw.write_all(&rb[..k]).await.is_err() {
                            break;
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
            json!({
                "tag": "ssr-out",
                "protocol": "shadowsocksr",
                "settings": {
                    "address": LOOPBACK,
                    "port": srv_addr.port(),
                    "method": "aes-128-cfb",
                    "password": "ssr-spec-password",
                    "protocol": "origin",
                    "obfs": "plain"
                }
            }),
        );
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(15), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(10 * 1024, 13)).await
        })
        .await
        .context("SSR aes-128-cfb sim timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
    }

    // Case B: chacha20-ietf + origin + plain
    {
        let key = evp_bytes_to_key(password, 32);
        let listener = TcpListener::bind(loopback(0)).await?;
        let srv_addr = listener.local_addr()?;

        let srv_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let key = key.clone();
                tokio::spawn(async move {
                    let mut c_iv = [0u8; 12];
                    if s.read_exact(&mut c_iv).await.is_err() {
                        return;
                    }
                    let mut dec = ChaCha20::new(key.as_slice().into(), (&c_iv).into());
                    let mut s_iv = [0u8; 12];
                    OsRng.fill_bytes(&mut s_iv);
                    let mut enc = ChaCha20::new(key.as_slice().into(), (&s_iv).into());
                    if s.write_all(&s_iv).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = s.read(&mut buf).await else { return };
                    dec.apply_keystream(&mut buf[..n]);
                    let mut cur = io::Cursor::new(&buf[..n]);
                    let Ok(dst) = read_socks5_addr(&mut cur).await else {
                        return;
                    };
                    let Ok(mut up) = TcpStream::connect(dst).await else {
                        return;
                    };
                    let rem = &buf[cur.position() as usize..n];
                    if !rem.is_empty() && up.write_all(rem).await.is_err() {
                        return;
                    }
                    let (mut sr, mut sw) = s.into_split();
                    let (mut ur, mut uw) = up.into_split();
                    let up_t = tokio::spawn(async move {
                        let mut b = vec![0u8; 8192];
                        while let Ok(k) = sr.read(&mut b).await {
                            if k == 0 {
                                break;
                            }
                            dec.apply_keystream(&mut b[..k]);
                            if uw.write_all(&b[..k]).await.is_err() {
                                break;
                            }
                        }
                        let _ = uw.shutdown().await;
                    });
                    let mut rb = vec![0u8; 8192];
                    while let Ok(k) = ur.read(&mut rb).await {
                        if k == 0 {
                            break;
                        }
                        enc.apply_keystream(&mut rb[..k]);
                        if sw.write_all(&rb[..k]).await.is_err() {
                            break;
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
            json!({
                "tag": "ssr-out2",
                "protocol": "shadowsocksr",
                "settings": {
                    "address": LOOPBACK,
                    "port": srv_addr.port(),
                    "method": "chacha20-ietf",
                    "password": "ssr-spec-password",
                    "protocol": "origin",
                    "obfs": "plain"
                }
            }),
        );
        let client = RustInstanceHandle::start(&cli_cfg).await?;
        let res = timeout(Duration::from_secs(15), async {
            assert_tcp_xor_roundtrip(loopback(in_port), &payload(10 * 1024, 14)).await
        })
        .await
        .context("SSR chacha20-ietf sim timed out")?;
        srv_task.abort();
        finish(res, vec![client]).await?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// 10. SSH-2.0 (`direct-tcpip`) — Independent RFC 4251-4254 SSH-2.0 Server
// ---------------------------------------------------------------------------

fn ssh_put_str(buf: &mut Vec<u8>, s: &[u8]) {
    buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
    buf.extend_from_slice(s);
}

fn ssh_mpint(raw: &[u8]) -> Vec<u8> {
    let stripped = match raw.iter().position(|&b| b != 0) {
        Some(pos) => &raw[pos..],
        None => return vec![0, 0, 0, 0],
    };
    let mut out = Vec::with_capacity(4 + 1 + stripped.len());
    let needs_pad = stripped[0] & 0x80 != 0;
    let len = stripped.len() + usize::from(needs_pad);
    out.extend_from_slice(&(len as u32).to_be_bytes());
    if needs_pad {
        out.push(0);
    }
    out.extend_from_slice(stripped);
    out
}

struct SimAes256Ctr {
    cipher: Aes256,
    ctr: [u8; 16],
    ks: [u8; 16],
    pos: usize,
}

impl SimAes256Ctr {
    fn new(key: &[u8], iv: &[u8]) -> Self {
        let mut s = Self {
            cipher: Aes256::new_from_slice(&key[..32]).unwrap(),
            ctr: iv[..16].try_into().unwrap(),
            ks: [0u8; 16],
            pos: 16,
        };
        s.refill();
        s
    }
    fn refill(&mut self) {
        self.ks = self.ctr;
        self.cipher.encrypt_block(GenericArray::from_mut_slice(&mut self.ks));
        for b in self.ctr.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        self.pos = 0;
    }
    fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.pos == 16 {
                self.refill();
            }
            *b ^= self.ks[self.pos];
            self.pos += 1;
        }
    }
}

fn ssh_derive(k_mpint: &[u8], h: &[u8; 32], letter: u8, sid: &[u8; 32], len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut hasher = Sha256::new();
    hasher.update(k_mpint);
    hasher.update(h);
    hasher.update([letter]);
    hasher.update(sid);
    out.extend_from_slice(&hasher.finalize());
    while out.len() < len {
        let mut h2 = Sha256::new();
        h2.update(k_mpint);
        h2.update(h);
        h2.update(&out);
        out.extend_from_slice(&h2.finalize());
    }
    out.truncate(len);
    out
}

async fn ssh_send_pkt(
    w: &mut (impl AsyncWriteExt + Unpin),
    seq: &mut u32,
    cipher: &mut Option<(SimAes256Ctr, [u8; 32])>,
    payload: &[u8],
) -> Result<()> {
    let block = if cipher.is_some() { 16 } else { 8 };
    let mut pad = block - ((payload.len() + 5) % block);
    if pad < 4 {
        pad += block;
    }
    let pkt_len = (1 + payload.len() + pad) as u32;
    let mut raw = Vec::with_capacity(4 + pkt_len as usize + 32);
    raw.extend_from_slice(&pkt_len.to_be_bytes());
    raw.push(pad as u8);
    raw.extend_from_slice(payload);
    let ps = raw.len();
    raw.resize(ps + pad, 0);
    OsRng.fill_bytes(&mut raw[ps..]);
    if let Some((ctr, mk)) = cipher {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(mk).unwrap();
        mac.update(&seq.to_be_bytes());
        mac.update(&raw);
        let tag = mac.finalize().into_bytes();
        ctr.apply(&mut raw);
        raw.extend_from_slice(&tag);
    }
    *seq = seq.wrapping_add(1);
    w.write_all(&raw).await?;
    w.flush().await?;
    Ok(())
}

async fn ssh_recv_pkt(
    r: &mut (impl AsyncReadExt + Unpin),
    seq: &mut u32,
    cipher: &mut Option<(SimAes256Ctr, [u8; 32])>,
) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head).await?;
    let mut plain_head = head;
    if let Some((ctr, _)) = cipher {
        ctr.apply(&mut plain_head);
    }
    let pkt_len = u32::from_be_bytes(plain_head) as usize;
    let mut body = vec![0u8; pkt_len];
    r.read_exact(&mut body).await?;
    if let Some((ctr, mk)) = cipher {
        ctr.apply(&mut body);
        let mut got_mac = [0u8; 32];
        r.read_exact(&mut got_mac).await?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(mk).unwrap();
        mac.update(&seq.to_be_bytes());
        mac.update(&plain_head);
        mac.update(&body);
        ensure!(mac.finalize().into_bytes().as_slice() == got_mac, "SSH MAC mismatch");
    }
    *seq = seq.wrapping_add(1);
    let pad = body[0] as usize;
    Ok(body[1..pkt_len - pad].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_ssh_rfc4253_independent_server() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let host_pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("ed25519 keygen"))?;
    let host_kp = Arc::new(
        Ed25519KeyPair::from_pkcs8(host_pkcs8.as_ref())
            .map_err(|_| anyhow::anyhow!("ed25519 parse"))?,
    );

    let listener = TcpListener::bind(loopback(0)).await?;
    let srv_addr = listener.local_addr()?;

    let srv_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let host_kp = Arc::clone(&host_kp);
            tokio::spawn(async move {
                // 1. Banner exchange
                let v_s = b"SSH-2.0-SimRFC4253";
                if s.write_all(b"SSH-2.0-SimRFC4253\r\n").await.is_err() {
                    return;
                }
                let mut v_c = Vec::new();
                let mut b = [0u8; 1];
                while !v_c.ends_with(b"\n") && v_c.len() < 256 {
                    if s.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    v_c.push(b[0]);
                }
                while v_c.last().is_some_and(|&c| c == b'\r' || c == b'\n') {
                    v_c.pop();
                }

                let mut rx_seq = 0u32;
                let mut tx_seq = 0u32;
                let mut rx_cipher = None;
                let mut tx_cipher = None;

                // 2. KEXINIT
                let mut i_s = vec![20u8]; // SSH_MSG_KEXINIT
                let mut cookie = [0u8; 16];
                OsRng.fill_bytes(&mut cookie);
                i_s.extend_from_slice(&cookie);
                for list in [
                    "curve25519-sha256",
                    "ssh-ed25519",
                    "aes256-ctr",
                    "aes256-ctr",
                    "hmac-sha2-256",
                    "hmac-sha2-256",
                    "none",
                    "none",
                    "",
                    "",
                ] {
                    ssh_put_str(&mut i_s, list.as_bytes());
                }
                i_s.push(0);
                i_s.extend_from_slice(&0u32.to_be_bytes());
                if ssh_send_pkt(&mut s, &mut tx_seq, &mut tx_cipher, &i_s)
                    .await
                    .is_err()
                {
                    return;
                }
                let Ok(i_c) = ssh_recv_pkt(&mut s, &mut rx_seq, &mut rx_cipher).await else {
                    return;
                };

                // 3. KEX_ECDH_INIT (30) -> KEX_ECDH_REPLY (31)
                let Ok(kex_init) = ssh_recv_pkt(&mut s, &mut rx_seq, &mut rx_cipher).await else {
                    return;
                };
                if kex_init.first() != Some(&30) || kex_init.len() < 37 {
                    return;
                }
                let q_c: [u8; 32] = kex_init[5..37].try_into().unwrap();
                let srv_eph = EphemeralSecret::random_from_rng(OsRng);
                let q_s = PublicKey::from(&srv_eph);
                let shared = srv_eph.diffie_hellman(&PublicKey::from(q_c));
                let k_mpint = ssh_mpint(shared.as_bytes());

                let mut k_s = Vec::new();
                ssh_put_str(&mut k_s, b"ssh-ed25519");
                ssh_put_str(&mut k_s, host_kp.public_key().as_ref());

                let mut h_in = Vec::new();
                ssh_put_str(&mut h_in, &v_c);
                ssh_put_str(&mut h_in, v_s);
                ssh_put_str(&mut h_in, &i_c);
                ssh_put_str(&mut h_in, &i_s);
                ssh_put_str(&mut h_in, &k_s);
                ssh_put_str(&mut h_in, &q_c);
                ssh_put_str(&mut h_in, q_s.as_bytes());
                h_in.extend_from_slice(&k_mpint);
                let h: [u8; 32] = Sha256::digest(&h_in).into();

                let sig = host_kp.sign(&h);
                let mut sig_blob = Vec::new();
                ssh_put_str(&mut sig_blob, b"ssh-ed25519");
                ssh_put_str(&mut sig_blob, sig.as_ref());

                let mut reply = vec![31u8];
                ssh_put_str(&mut reply, &k_s);
                ssh_put_str(&mut reply, q_s.as_bytes());
                ssh_put_str(&mut reply, &sig_blob);
                let _ = ssh_send_pkt(&mut s, &mut tx_seq, &mut tx_cipher, &reply).await;
                let _ = ssh_send_pkt(&mut s, &mut tx_seq, &mut tx_cipher, &[21]).await; // NEWKEYS

                let Ok(cli_nk) = ssh_recv_pkt(&mut s, &mut rx_seq, &mut rx_cipher).await else {
                    return;
                };
                if cli_nk.first() != Some(&21) {
                    return;
                }

                // Activate AES256-CTR + HMAC-SHA2-256
                let iv_c2s = ssh_derive(&k_mpint, &h, b'A', &h, 16);
                let iv_s2c = ssh_derive(&k_mpint, &h, b'B', &h, 16);
                let key_c2s = ssh_derive(&k_mpint, &h, b'C', &h, 32);
                let key_s2c = ssh_derive(&k_mpint, &h, b'D', &h, 32);
                let mac_c2s: [u8; 32] = ssh_derive(&k_mpint, &h, b'E', &h, 32).try_into().unwrap();
                let mac_s2c: [u8; 32] = ssh_derive(&k_mpint, &h, b'F', &h, 32).try_into().unwrap();
                rx_cipher = Some((SimAes256Ctr::new(&key_c2s, &iv_c2s), mac_c2s));
                tx_cipher = Some((SimAes256Ctr::new(&key_s2c, &iv_s2c), mac_s2c));

                // 4. Service request "ssh-userauth" -> SERVICE_ACCEPT (6)
                let Ok(sr) = ssh_recv_pkt(&mut s, &mut rx_seq, &mut rx_cipher).await else {
                    return;
                };
                if sr.first() != Some(&5) {
                    return;
                }
                let mut sa = vec![6u8];
                ssh_put_str(&mut sa, b"ssh-userauth");
                let _ = ssh_send_pkt(&mut s, &mut tx_seq, &mut tx_cipher, &sa).await;

                // 5. USERAUTH_REQUEST (50) -> check password == "ssh-spec-pw"
                let Ok(ua) = ssh_recv_pkt(&mut s, &mut rx_seq, &mut rx_cipher).await else {
                    return;
                };
                if ua.first() != Some(&50) {
                    return;
                }
                let ua_str = String::from_utf8_lossy(&ua);
                if !ua_str.contains("ssh-spec-pw") {
                    let mut fail = vec![51u8];
                    ssh_put_str(&mut fail, b"password");
                    fail.push(0);
                    let _ = ssh_send_pkt(&mut s, &mut tx_seq, &mut tx_cipher, &fail).await;
                    return;
                }
                let _ = ssh_send_pkt(&mut s, &mut tx_seq, &mut tx_cipher, &[52]).await; // USERAUTH_SUCCESS

                // 6. CHANNEL_OPEN (90) "direct-tcpip"
                let Ok(co) = ssh_recv_pkt(&mut s, &mut rx_seq, &mut rx_cipher).await else {
                    return;
                };
                if co.first() != Some(&90) {
                    return;
                }
                let mut pos = 1usize;
                let read_s = |p: &mut usize| -> Vec<u8> {
                    let l = u32::from_be_bytes(co[*p..*p + 4].try_into().unwrap()) as usize;
                    *p += 4;
                    let v = co[*p..*p + l].to_vec();
                    *p += l;
                    v
                };
                let ctype = read_s(&mut pos);
                if ctype != b"direct-tcpip" {
                    return;
                }
                let sender_ch = u32::from_be_bytes(co[pos..pos + 4].try_into().unwrap());
                pos += 12; // sender_ch + window + max_pkt
                let dst_host = String::from_utf8_lossy(&read_s(&mut pos)).into_owned();
                let dst_port = u32::from_be_bytes(co[pos..pos + 4].try_into().unwrap()) as u16;

                let Ok(up) = TcpStream::connect(format!("{dst_host}:{dst_port}")).await else {
                    return;
                };
                // CHANNEL_OPEN_CONFIRMATION (91)
                let mut conf = vec![91u8];
                conf.extend_from_slice(&sender_ch.to_be_bytes());
                conf.extend_from_slice(&1u32.to_be_bytes());
                conf.extend_from_slice(&(1024 * 1024u32).to_be_bytes());
                conf.extend_from_slice(&32768u32.to_be_bytes());
                let _ = ssh_send_pkt(&mut s, &mut tx_seq, &mut tx_cipher, &conf).await;

                // Relay CHANNEL_DATA (94) <-> upstream TCP
                let (mut sr, mut sw) = s.into_split();
                let (mut ur, mut uw) = up.into_split();
                let up_t = tokio::spawn(async move {
                    while let Ok(pkt) = ssh_recv_pkt(&mut sr, &mut rx_seq, &mut rx_cipher).await {
                        match pkt.first().copied() {
                            Some(94) if pkt.len() >= 9 => {
                                let dlen = u32::from_be_bytes(pkt[5..9].try_into().unwrap()) as usize;
                                if uw.write_all(&pkt[9..9 + dlen]).await.is_err() {
                                    break;
                                }
                            }
                            Some(96) | Some(97) => {
                                let _ = uw.shutdown().await;
                                break;
                            }
                            _ => {}
                        }
                    }
                });

                let mut buf = vec![0u8; 8192];
                while let Ok(n) = ur.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let mut p = vec![94u8];
                    p.extend_from_slice(&sender_ch.to_be_bytes());
                    ssh_put_str(&mut p, &buf[..n]);
                    if ssh_send_pkt(&mut sw, &mut tx_seq, &mut tx_cipher, &p)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                let mut eof = vec![96u8];
                eof.extend_from_slice(&sender_ch.to_be_bytes());
                let _ = ssh_send_pkt(&mut sw, &mut tx_seq, &mut tx_cipher, &eof).await;
                let mut cls = vec![97u8];
                cls.extend_from_slice(&sender_ch.to_be_bytes());
                let _ = ssh_send_pkt(&mut sw, &mut tx_seq, &mut tx_cipher, &cls).await;
                let _ = up_t.await;
            });
        }
    });

    let in_port = pick_free_port()?;
    let cli_cfg = config(
        dokodemo(in_port, origin.addr(), "tcp"),
        json!({
            "tag": "ssh-out",
            "protocol": "ssh",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "user": "simuser",
                "password": "ssh-spec-pw"
            }
        }),
    );
    let client = RustInstanceHandle::start(&cli_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(16 * 1024, 15)).await
    })
    .await
    .context("SSH-2.0 sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 11. Mieru — Independent Server (64-Round SHA-256 + XChaCha20-Poly1305 Mux)
// ---------------------------------------------------------------------------

fn mieru_master(user: &str, pass: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(user.as_bytes());
    h.update([0x00]);
    h.update(pass.as_bytes());
    let mut key: [u8; 32] = h.finalize().into();
    for round in 0u32..64 {
        let mut r = Sha256::new();
        r.update(key);
        r.update(round.to_be_bytes());
        r.update(pass.as_bytes());
        key = r.finalize().into();
    }
    key
}

fn mieru_cipher(master: &[u8; 32], salt: &[u8; 32], label: &[u8]) -> XChaCha20Poly1305 {
    let mut h = Sha256::new();
    h.update(master);
    h.update(salt);
    h.update(label);
    let k: [u8; 32] = h.finalize().into();
    XChaCha20Poly1305::new_from_slice(&k).unwrap()
}

fn mieru_nonce(salt: &[u8; 32], seq: u64) -> XNonce {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(&salt[..16]);
    n[16..24].copy_from_slice(&seq.to_be_bytes());
    *XNonce::from_slice(&n)
}

async fn mieru_send(
    w: &mut (impl AsyncWriteExt + Unpin),
    c: &XChaCha20Poly1305,
    salt: &[u8; 32],
    seq: &mut u64,
    data: &[u8],
) -> Result<()> {
    let mut lb = (data.len() as u16).to_be_bytes().to_vec();
    let n1 = mieru_nonce(salt, *seq);
    *seq += 1;
    c.encrypt_in_place(&n1, b"", &mut lb)
        .map_err(|_| anyhow::anyhow!("mieru enc len"))?;
    let mut body = data.to_vec();
    let n2 = mieru_nonce(salt, *seq);
    *seq += 1;
    c.encrypt_in_place(&n2, b"", &mut body)
        .map_err(|_| anyhow::anyhow!("mieru enc body"))?;
    w.write_all(&lb).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

async fn mieru_recv(
    r: &mut (impl AsyncReadExt + Unpin),
    c: &XChaCha20Poly1305,
    salt: &[u8; 32],
    seq: &mut u64,
) -> Result<Option<Vec<u8>>> {
    let mut lb = vec![0u8; 18];
    match r.read_exact(&mut lb).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let n1 = mieru_nonce(salt, *seq);
    *seq += 1;
    c.decrypt_in_place(&n1, b"", &mut lb)
        .map_err(|_| anyhow::anyhow!("mieru dec len"))?;
    let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
    let mut body = vec![0u8; len + 16];
    r.read_exact(&mut body).await?;
    let n2 = mieru_nonce(salt, *seq);
    *seq += 1;
    c.decrypt_in_place(&n2, b"", &mut body)
        .map_err(|_| anyhow::anyhow!("mieru dec body"))?;
    Ok(Some(body))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sim_mieru_independent_tcp_server() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let master = mieru_master("mieru-user", "mieru-pass");

    let listener = TcpListener::bind(loopback(0)).await?;
    let srv_addr = listener.local_addr()?;

    let srv_task = tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut sr, mut sw) = s.into_split();
                let mut salt = [0u8; 32];
                if sr.read_exact(&mut salt).await.is_err() {
                    return;
                }
                let rx_c = mieru_cipher(&master, &salt, b"mieru-c2s");
                let tx_c = mieru_cipher(&master, &salt, b"mieru-s2c");
                let mut rx_seq = 0u64;
                let mut tx_seq = 0u64;
                let Ok(Some(probe)) = mieru_recv(&mut sr, &rx_c, &salt, &mut rx_seq).await else {
                    return;
                };
                if probe != b"MIERU1" {
                    return;
                }
                if mieru_send(&mut sw, &tx_c, &salt, &mut tx_seq, b"OK")
                    .await
                    .is_err()
                {
                    return;
                }

                let (ftx, mut frx) = tokio::sync::mpsc::channel::<Vec<u8>>(128);
                tokio::spawn(async move {
                    while let Some(f) = frx.recv().await {
                        if mieru_send(&mut sw, &tx_c, &salt, &mut tx_seq, &f)
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                });

                let mut streams: HashMap<u32, tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
                while let Ok(Some(frame)) = mieru_recv(&mut sr, &rx_c, &salt, &mut rx_seq).await {
                    if frame.len() < 5 {
                        continue;
                    }
                    let kind = frame[0];
                    let sid = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
                    let body = &frame[5..];
                    match kind {
                        0x01 => {
                            let mut cur = io::Cursor::new(body);
                            let Ok(dst) = read_socks5_addr(&mut cur).await else {
                                continue;
                            };
                            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                            streams.insert(sid, tx);
                            let ftx = ftx.clone();
                            tokio::spawn(async move {
                                let Ok(up) = TcpStream::connect(dst).await else {
                                    return;
                                };
                                let (mut ur, mut uw) = up.into_split();
                                let up_t = tokio::spawn(async move {
                                    while let Some(d) = rx.recv().await {
                                        if uw.write_all(&d).await.is_err() {
                                            break;
                                        }
                                    }
                                    let _ = uw.shutdown().await;
                                });
                                let mut buf = vec![0u8; 8192];
                                while let Ok(n) = ur.read(&mut buf).await {
                                    if n == 0 {
                                        break;
                                    }
                                    let mut out = Vec::with_capacity(5 + n);
                                    out.push(0x02);
                                    out.extend_from_slice(&sid.to_be_bytes());
                                    out.extend_from_slice(&buf[..n]);
                                    if ftx.send(out).await.is_err() {
                                        break;
                                    }
                                }
                                let mut cls = Vec::with_capacity(5);
                                cls.push(0x03);
                                cls.extend_from_slice(&sid.to_be_bytes());
                                let _ = ftx.send(cls).await;
                                let _ = up_t.await;
                            });
                        }
                        0x02 => {
                            if let Some(ch) = streams.get(&sid) {
                                let _ = ch.send(body.to_vec()).await;
                            }
                        }
                        0x03 => {
                            streams.remove(&sid);
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let in_port = pick_free_port()?;
    let cli_cfg = config(
        dokodemo(in_port, origin.addr(), "tcp"),
        json!({
            "tag": "mieru-out",
            "protocol": "mieru",
            "settings": {
                "address": LOOPBACK,
                "port": srv_addr.port(),
                "username": "mieru-user",
                "password": "mieru-pass",
                "transport": "TCP"
            }
        }),
    );
    let client = RustInstanceHandle::start(&cli_cfg).await?;
    let res = timeout(Duration::from_secs(15), async {
        assert_tcp_xor_roundtrip(loopback(in_port), &payload(16 * 1024, 16)).await
    })
    .await
    .context("Mieru sim timed out")?;
    srv_task.abort();
    finish(res, vec![client]).await?;
    Ok(())
}

// Keep unused imports clean for helper parity
#[allow(dead_code)]
fn _keep_helpers() {
    let _ = (XOR_KEY, relay_bidirectional::<TcpStream, TcpStream>);
    let mut b = Bytes::from_static(b"x");
    b.advance(1);
}
