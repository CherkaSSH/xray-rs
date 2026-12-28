//! Bidirectional real-binary interoperability checks against upstream Xray 26.12.22.
//!
//! Every protocol is exercised in both directions with identical JSON configs:
//! `Roles::RustClient` runs `target/debug/xray-rs` as the client against the
//! pinned Go `xray` server, and `Roles::RustServer` runs Go `xray` as the client
//! against the Rust server.

use std::{
    future::Future,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex, Once},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use xray_tests::{
    config_builders::{LOOPBACK, LocalCert, ProxyPair, TEST_UUID, dokodemo},
    harness::{
        IO_TIMEOUT, Roles, RunningPair, assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip,
        loopback, pick_free_port, run_tcp_pair, run_udp_pair,
    },
    mock_servers::{MockTcpServer, MockUdpServer, xor},
};

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(60);
const DIRECTIONS: [Roles; 2] = [Roles::RustClient, Roles::RustServer];
const TROJAN_PASSWORD: &str = "trojan-interop-password";

const REALITY_PRIVATE_KEY: &str = "aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks";
const REALITY_PUBLIC_KEY: &str = "E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM";
const REALITY_SHORT_ID: &str = "0123456789abcdef";
const REALITY_WRONG_SHORT_ID: &str = "ffffffffffffffff";
const REALITY_SERVER_NAME: &str = "example.com";

const WG_SERVER_PRIVATE: &str = "EGs4lTSJPmgELx6YiJAmPR2meWi6bY+e9rTdCipSj10=";
const WG_CLIENT_PRIVATE: &str = "CPQSpgxgdQRZa5SUbT3HLv+mmDVHLW5YR/rQlzum/2I=";

fn direction_name(roles: Roles) -> &'static str {
    match roles {
        Roles::RustClient => "RustClient->GoServer",
        Roles::RustServer => "GoClient->RustServer",
        Roles::RustBoth => "RustBoth",
    }
}

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|index| {
            (index as u32)
                .wrapping_mul(131)
                .wrapping_add(u32::from(seed) * 17) as u8
        })
        .collect()
}

/// Cargo 1.100 stores integration test executables under
/// `target/debug/build/<crate>/<hash>/out`, so the harness's profile-relative
/// lookup misses `target/debug/xray-rs`. Point it at the built binary explicitly.
fn ensure_rust_binary() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        if std::env::var_os("XRAY_RS_BIN").is_none() {
            let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/xray-rs");
            // SAFETY: this runs once before any test thread spawns a child process.
            unsafe { std::env::set_var("XRAY_RS_BIN", path) };
        }
    });
}

async fn bounded<F, T>(label: &str, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    ensure_rust_binary();
    match timeout(SCENARIO_TIMEOUT, future).await {
        Ok(result) => result,
        Err(error) => Err(anyhow::Error::new(error)
            .context(format!("{label} timed out after {SCENARIO_TIMEOUT:?}"))),
    }
}

/// Shut both instances down even when the scenario failed, preserving diagnostics.
async fn finish_pair(peers: RunningPair, result: Result<()>) -> Result<()> {
    let logs = peers.logs();
    let shutdown = peers.shutdown().await;
    match result {
        Ok(()) => shutdown,
        Err(error) => {
            let _ = shutdown;
            Err(error.context(logs))
        }
    }
}

async fn start_pair(roles: Roles, server: &Value, client: &Value) -> Result<RunningPair> {
    ensure_rust_binary();
    timeout(SCENARIO_TIMEOUT, RunningPair::start(roles, server, client))
        .await
        .context("starting interop pair timed out")?
        .with_context(|| format!("starting pair for {}", direction_name(roles)))
}

fn pick_ports<const N: usize>() -> Result<[u16; N]> {
    let mut ports = Vec::with_capacity(N);
    while ports.len() < N {
        let port = pick_free_port()?;
        if !ports.contains(&port) {
            ports.push(port);
        }
    }
    Ok(std::array::from_fn(|index| ports[index]))
}

async fn run_tcp_both(pair: &ProxyPair, data: &[u8]) -> Result<()> {
    for roles in DIRECTIONS {
        let label = format!("{} VLESS/VMess TCP", direction_name(roles));
        bounded(&label, run_tcp_pair(roles, pair, data))
            .await
            .with_context(|| format!("direction {}", direction_name(roles)))?;
    }
    Ok(())
}

async fn run_udp_both(pair: &ProxyPair, data: &[u8]) -> Result<()> {
    for roles in DIRECTIONS {
        let label = format!("{} UDP", direction_name(roles));
        bounded(&label, run_udp_pair(roles, pair, data))
            .await
            .with_context(|| format!("direction {}", direction_name(roles)))?;
    }
    Ok(())
}

fn report_mismatch(label: &str, expected: &[u8], got: &[u8]) -> Result<()> {
    ensure!(
        expected.len() == got.len(),
        "{label}: expected {} bytes, received {}",
        expected.len(),
        got.len()
    );
    if let Some(index) = expected
        .iter()
        .zip(got)
        .position(|(&want, &seen)| want != seen)
    {
        bail!(
            "{label}: byte mismatch at offset {index}: expected {:02x}, got {:02x}",
            expected[index],
            got[index]
        );
    }
    Ok(())
}

async fn assert_udp_xor_datagrams(addr: SocketAddr, payloads: &[Vec<u8>]) -> Result<()> {
    let socket = UdpSocket::bind(loopback(0)).await?;
    socket.connect(addr).await?;
    for (index, data) in payloads.iter().enumerate() {
        ensure!(
            socket.send(data).await? == data.len(),
            "datagram {index}: short UDP write"
        );
        let mut reply = vec![0u8; data.len() + 1];
        let received = timeout(IO_TIMEOUT, socket.recv(&mut reply))
            .await
            .with_context(|| format!("datagram {index}: receive timed out"))?
            .with_context(|| format!("datagram {index}: receive failed"))?;
        report_mismatch(&format!("datagram {index}"), &xor(data), &reply[..received])?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// VLESS
// ---------------------------------------------------------------------------

fn vision_pair() -> ProxyPair {
    let mut pair = ProxyPair::vless(TEST_UUID);
    pair.server_settings = json!({
        "decryption": "none",
        "users": [{"id": TEST_UUID, "flow": "xtls-rprx-vision"}],
    });
    pair.client_settings = json!({
        "id": TEST_UUID,
        "encryption": "none",
        "flow": "xtls-rprx-vision",
    });
    pair
}

fn reality_server_stream(dest: SocketAddr) -> Value {
    json!({
        "network": "raw",
        "security": "reality",
        "realitySettings": {
            "show": true,
            "dest": dest.to_string(),
            "type": "tcp",
            "serverNames": [REALITY_SERVER_NAME],
            "privateKey": REALITY_PRIVATE_KEY,
            "shortIds": [REALITY_SHORT_ID],
        }
    })
}

fn reality_client_stream(short_id: &str) -> Value {
    json!({
        "network": "raw",
        "security": "reality",
        "realitySettings": {
            "show": false,
            "fingerprint": "chrome",
            "serverName": REALITY_SERVER_NAME,
            "publicKey": REALITY_PUBLIC_KEY,
            "shortId": short_id,
            "spiderX": "/",
        }
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_raw_tcp_bidirectional() -> Result<()> {
    let pair = ProxyPair::vless(TEST_UUID);
    run_tcp_both(&pair, &payload(64 * 1024, 1)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_tls_bidirectional() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = ProxyPair::vless(TEST_UUID)
        .with_streams(cert.server_stream("raw"), cert.client_stream("raw"));
    run_tcp_both(&pair, &payload(64 * 1024, 2)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_xtls_vision_tls_bidirectional() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = vision_pair().with_streams(cert.server_stream("raw"), cert.client_stream("raw"));
    // Multi-megabyte stream proves the TLS record layer switches to raw splicing.
    run_tcp_both(&pair, &payload(2 * 1024 * 1024 + 12_345, 3)).await
}

/// TLS 1.3 server used as REALITY's fallback target.
///
/// The ring provider ranks secp384r1 above X25519, which makes a default
/// rustls server request a HelloRetryRequest for X25519-only key shares and
/// breaks upstream REALITY's ServerHello templating. Restrict the target to
/// groups for which the REALITY client already sent a key share.
struct RealityTarget {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl RealityTarget {
    #[allow(deprecated)]
    async fn start() -> Result<Self> {
        let certified =
            rcgen::generate_simple_self_signed(vec!["example.com".into(), "localhost".into()])?;
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = vec![
            rustls::crypto::ring::kx_group::X25519,
            rustls::crypto::ring::kx_group::SECP256R1,
        ];
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(
                    certified.cert.der().to_vec(),
                )],
                rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der())
                    .into(),
            )?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind(loopback(0)).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    accepted = listener.accept() => {
                        let Ok((socket, _)) = accepted else { break };
                        let acceptor = acceptor.clone();
                        connections.spawn(async move {
                            // REALITY reads the target's handshake flight and then
                            // uses its own record keys, so the target never receives
                            // a client Finished. Keep the socket open until closed.
                            if let Ok(mut tls) = acceptor.accept(socket).await {
                                let mut buf = [0u8; 256];
                                while matches!(tls.read(&mut buf).await, Ok(n) if n > 0) {}
                            }
                        });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
            connections.abort_all();
        });
        Ok(Self { addr, task })
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for RealityTarget {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_xtls_vision_reality_bidirectional() -> Result<()> {
    let target = RealityTarget::start().await?;
    let pair = vision_pair().with_streams(
        reality_server_stream(target.addr()),
        reality_client_stream(REALITY_SHORT_ID),
    );
    run_tcp_both(&pair, &payload(64 * 1024, 4)).await
}

struct CaptureTcpServer {
    addr: SocketAddr,
    data: Arc<Mutex<Vec<u8>>>,
    task: tokio::task::JoinHandle<()>,
}

impl CaptureTcpServer {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind(loopback(0)).await?;
        let addr = listener.local_addr()?;
        let data = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&data);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let captured = Arc::clone(&captured);
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    if let Ok(n) = socket.read(&mut buffer).await {
                        captured
                            .lock()
                            .expect("capture lock")
                            .extend_from_slice(&buffer[..n]);
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });
        Ok(Self { addr, data, task })
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn bytes(&self) -> Vec<u8> {
        self.data.lock().expect("capture lock").clone()
    }

    async fn wait_for_tls_hello(&self) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let seen = self.bytes();
            if !seen.is_empty() {
                ensure!(
                    seen.len() >= 6,
                    "fallback target only received {} byte(s)",
                    seen.len()
                );
                ensure!(
                    seen[0] == 0x16 && seen[1] == 0x03,
                    "fallback target did not receive a TLS ClientHello: {:02x?}",
                    &seen[..seen.len().min(16)]
                );
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("fallback target received no bytes from the rejected client");
            }
            sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for CaptureTcpServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_reality_invalid_short_id_fallback_bidirectional() -> Result<()> {
    for roles in DIRECTIONS {
        let dest = CaptureTcpServer::start().await?;
        let origin = MockTcpServer::xor().await?;
        let pair = vision_pair().with_streams(
            reality_server_stream(dest.addr()),
            reality_client_stream(REALITY_WRONG_SHORT_ID),
        );
        let [server_port, client_port] = pick_ports::<2>()?;
        let server_config = pair.server_config(server_port);
        let client_config = pair.client_config(client_port, server_port, origin.addr(), "tcp");
        let peers = start_pair(roles, &server_config, &client_config).await?;
        let result = bounded("REALITY invalid ShortId fallback", async {
            let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(client_port)))
                .await
                .context("connecting to client timed out")?
                .context("connecting to client failed")?;
            stream.write_all(b"reality-fallback-probe").await?;
            let mut reply = [0u8; 64];
            match timeout(Duration::from_secs(10), stream.read(&mut reply)).await {
                Ok(Ok(0)) | Ok(Err(_)) => Ok(()),
                Ok(Ok(n)) => bail!(
                    "rejected REALITY client received {n} bytes from the origin: {:02x?}",
                    &reply[..n]
                ),
                Err(_) => bail!("rejected REALITY client connection remained open"),
            }
        })
        .await;
        let result = match result {
            Ok(()) => dest.wait_for_tls_hello().await,
            Err(error) => Err(error),
        };
        finish_pair(peers, result)
            .await
            .with_context(|| format!("direction {}", direction_name(roles)))?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_xudp_udp_bidirectional() -> Result<()> {
    let mut pair = ProxyPair::vless(TEST_UUID);
    pair.client_settings["multiplex"] = json!({"xudpMaxInnerConns": 4});
    let payloads = [payload(37, 21), payload(1024, 22), payload(4096, 23)];
    for roles in DIRECTIONS {
        ensure_rust_binary();
        let origin = MockUdpServer::xor().await?;
        let (peers, addr) = timeout(
            SCENARIO_TIMEOUT,
            RunningPair::forward(roles, &pair, origin.addr(), "udp"),
        )
        .await
        .context("starting XUDP pair timed out")?
        .with_context(|| format!("starting pair for {}", direction_name(roles)))?;
        let result = bounded("VLESS XUDP UDP", assert_udp_xor_datagrams(addr, &payloads)).await;
        finish_pair(peers, result)
            .await
            .with_context(|| format!("direction {}", direction_name(roles)))?;
    }
    Ok(())
}

fn reverse_server_config(external_port: u16, reverse_port: u16, origin: SocketAddr) -> Value {
    json!({
        "log": {"logLevel": "warning", "access": "none"},
        "inbounds": [
            dokodemo(external_port, origin, "tcp"),
            {
                "tag": "reverse-in",
                "listen": LOOPBACK,
                "port": reverse_port,
                "protocol": "vless",
                "settings": {
                    "decryption": "none",
                    "users": [{
                        "id": TEST_UUID,
                        "reverse": {"tag": "portal"},
                    }],
                },
            },
        ],
        "outbounds": [
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["in"],
                    "outboundTag": "portal",
                },
            ]
        },
    })
}

fn reverse_client_config(local_port: u16, reverse_port: u16, origin: SocketAddr) -> Value {
    json!({
        "log": {"logLevel": "warning", "access": "none"},
        "inbounds": [dokodemo(local_port, origin, "tcp")],
        "outbounds": [
            {
                "tag": "freedom",
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "allow"}]},
            },
            {
                "tag": "reverse",
                "protocol": "vless",
                "settings": {
                    "address": LOOPBACK,
                    "port": reverse_port,
                    "id": TEST_UUID,
                    "encryption": "none",
                    "reverse": {"tag": "bridge"},
                },
            },
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["bridge"],
                    "outboundTag": "freedom",
                },
            ]
        },
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_reverse_bidirectional() -> Result<()> {
    let data = payload(64 * 1024, 24);
    for roles in DIRECTIONS {
        let origin = MockTcpServer::xor().await?;
        let [external_port, reverse_port, client_port] = pick_ports::<3>()?;
        let server_config = reverse_server_config(external_port, reverse_port, origin.addr());
        let client_config = reverse_client_config(client_port, reverse_port, origin.addr());
        let peers = start_pair(roles, &server_config, &client_config).await?;
        let result = bounded("VLESS reverse", async {
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut last_error = anyhow::anyhow!("reverse portal never became ready");
            loop {
                match timeout(
                    Duration::from_secs(3),
                    assert_tcp_xor_roundtrip(loopback(external_port), &data),
                )
                .await
                {
                    Ok(Ok(())) => return Ok(()),
                    Ok(Err(error)) => last_error = error,
                    Err(_) => last_error = anyhow::anyhow!("reverse attempt timed out"),
                }
                if Instant::now() >= deadline {
                    return Err(
                        last_error.context("reverse portal did not become ready within 15s")
                    );
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        finish_pair(peers, result)
            .await
            .with_context(|| format!("direction {}", direction_name(roles)))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// VMess AEAD
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_aead_gcm_tcp_bidirectional() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    run_tcp_both(&pair, &payload(64 * 1024, 5)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_aead_gcm_udp_bidirectional() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    run_udp_both(&pair, &payload(1024, 6)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_aead_chacha20_tcp_bidirectional() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "chacha20-poly1305");
    run_tcp_both(&pair, &payload(64 * 1024, 7)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vmess_aead_mux_tcp_bidirectional() -> Result<()> {
    let mut pair = ProxyPair::vmess(TEST_UUID, "aes-128-gcm");
    pair.client_settings["multiplex"] = json!({"maxInnerConns": 4});
    run_tcp_both(&pair, &payload(32 * 1024, 8)).await
}

// ---------------------------------------------------------------------------
// Trojan + TLS
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_tls_tcp_bidirectional() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = ProxyPair::trojan(TROJAN_PASSWORD)
        .with_streams(cert.server_stream("raw"), cert.client_stream("raw"));
    run_tcp_both(&pair, &payload(64 * 1024, 9)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trojan_tls_udp_bidirectional() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = ProxyPair::trojan(TROJAN_PASSWORD)
        .with_streams(cert.server_stream("raw"), cert.client_stream("raw"));
    run_udp_both(&pair, &payload(1024, 10)).await
}

// ---------------------------------------------------------------------------
// Shadowsocks AEAD
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aead_aes256_gcm_tcp_bidirectional() -> Result<()> {
    let pair = ProxyPair::shadowsocks("aes-256-gcm", "interop-ss-password");
    run_tcp_both(&pair, &payload(64 * 1024, 11)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aead_chacha20_tcp_bidirectional() -> Result<()> {
    let pair = ProxyPair::shadowsocks("chacha20-ietf-poly1305", "interop-ss-password");
    run_tcp_both(&pair, &payload(64 * 1024, 12)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_aead_aes128_gcm_udp_bidirectional() -> Result<()> {
    let pair = ProxyPair::shadowsocks("aes-128-gcm", "interop-ss-password");
    run_udp_both(&pair, &payload(1024, 13)).await
}

// ---------------------------------------------------------------------------
// Shadowsocks 2022
// ---------------------------------------------------------------------------

fn ss2022_key(byte: u8, len: usize) -> String {
    STANDARD.encode(vec![byte; len])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_2022_tcp_bidirectional() -> Result<()> {
    let methods = [
        ("2022-blake3-aes-128-gcm", 16, 0x11u8),
        ("2022-blake3-aes-256-gcm", 32, 0x22),
        ("2022-blake3-chacha20-poly1305", 32, 0x33),
    ];
    for (method, key_len, seed) in methods {
        let pair = ProxyPair::shadowsocks(method, &ss2022_key(seed, key_len));
        run_tcp_both(&pair, &payload(64 * 1024, seed))
            .await
            .with_context(|| format!("Shadowsocks 2022 TCP {method}"))?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shadowsocks_2022_udp_bidirectional() -> Result<()> {
    let methods = [
        ("2022-blake3-aes-128-gcm", 16, 0x44u8),
        ("2022-blake3-aes-256-gcm", 32, 0x55),
        ("2022-blake3-chacha20-poly1305", 32, 0x66),
    ];
    for (method, key_len, seed) in methods {
        let pair = ProxyPair::shadowsocks(method, &ss2022_key(seed, key_len));
        run_udp_both(&pair, &payload(1024, seed))
            .await
            .with_context(|| format!("Shadowsocks 2022 UDP {method}"))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// SOCKS5 and HTTP CONNECT
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_tcp_bidirectional() -> Result<()> {
    let pair = ProxyPair::socks();
    run_tcp_both(&pair, &payload(64 * 1024, 14)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_udp_bidirectional() -> Result<()> {
    let pair = ProxyPair::socks();
    run_udp_both(&pair, &payload(1024, 15)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_connect_bidirectional() -> Result<()> {
    let pair = ProxyPair::http();
    run_tcp_both(&pair, &payload(64 * 1024, 16)).await
}

// ---------------------------------------------------------------------------
// WireGuard
// ---------------------------------------------------------------------------

fn wg_public_key(private_b64: &str) -> Result<String> {
    let bytes = STANDARD
        .decode(private_b64)
        .context("decoding WireGuard private key")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("WireGuard private key must be 32 bytes"))?;
    let secret = x25519_dalek::StaticSecret::from(bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    Ok(hex::encode(public.as_bytes()))
}

fn wireguard_server_config(
    port: u16,
    tcp_origin: SocketAddr,
    udp_origin: SocketAddr,
) -> Result<Value> {
    let client_public = wg_public_key(WG_CLIENT_PRIVATE)?;
    Ok(json!({
        "log": {"logLevel": "warning", "access": "none"},
        "inbounds": [{
            "tag": "wg-in",
            "listen": LOOPBACK,
            "port": port,
            "protocol": "wireguard",
            "settings": {
                "secretKey": WG_SERVER_PRIVATE,
                "address": ["10.0.0.1", "fd00::1"],
                "mtu": 1420,
                "peers": [{
                    "email": "client@example.com",
                    "publicKey": client_public,
                    "allowedIPs": ["10.0.0.2/32", "fd00::2/128"],
                }],
            },
        }],
        "outbounds": [
            {
                "tag": "tcp-out",
                "protocol": "freedom",
                "settings": {
                    "redirect": tcp_origin.to_string(),
                    "firewall": [{"action": "allow"}],
                },
            },
            {
                "tag": "udp-out",
                "protocol": "freedom",
                "settings": {
                    "redirect": udp_origin.to_string(),
                    "firewall": [{"action": "allow"}],
                },
            },
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "tcp", "outboundTag": "tcp-out"},
                {"type": "field", "network": "udp", "outboundTag": "udp-out"},
            ]
        },
    }))
}

fn wireguard_client_config(server_port: u16, tcp_port: u16, udp_port: u16) -> Result<Value> {
    let server_public = wg_public_key(WG_SERVER_PRIVATE)?;
    let tunnel_destination: SocketAddr = "192.0.2.1:7".parse()?;
    let mut tcp_inbound = dokodemo(tcp_port, tunnel_destination, "tcp");
    tcp_inbound["tag"] = json!("in-tcp");
    let mut udp_inbound = dokodemo(udp_port, tunnel_destination, "udp");
    udp_inbound["tag"] = json!("in-udp");
    Ok(json!({
        "log": {"logLevel": "warning", "access": "none"},
        "inbounds": [tcp_inbound, udp_inbound],
        "outbounds": [{
            "tag": "wg-out",
            "protocol": "wireguard",
            "settings": {
                "noKernelTun": true,
                "secretKey": WG_CLIENT_PRIVATE,
                "address": ["10.0.0.2", "fd00::2"],
                "mtu": 1420,
                "peers": [{
                    "endpoint": format!("{LOOPBACK}:{server_port}"),
                    "publicKey": server_public,
                    "allowedIPs": ["0.0.0.0/0", "::/0"],
                }],
            },
        }],
    }))
}

async fn run_wireguard_direction(
    roles: Roles,
    network: &str,
    origin_tcp: SocketAddr,
    origin_udp: SocketAddr,
) -> Result<()> {
    let [server_port, tcp_port, udp_port] = pick_ports::<3>()?;
    let server_config = wireguard_server_config(server_port, origin_tcp, origin_udp)?;
    let client_config = wireguard_client_config(server_port, tcp_port, udp_port)?;
    let peers = start_pair(roles, &server_config, &client_config).await?;
    let result = if network == "tcp" {
        bounded(
            "WireGuard TCP",
            assert_tcp_xor_roundtrip(loopback(tcp_port), &payload(128 * 1024, 60)),
        )
        .await
    } else {
        bounded(
            "WireGuard UDP",
            assert_udp_xor_roundtrip(loopback(udp_port), &payload(1024, 61)),
        )
        .await
    };
    finish_pair(peers, result)
        .await
        .with_context(|| format!("direction {}", direction_name(roles)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireguard_tcp_bidirectional() -> Result<()> {
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;
    for roles in DIRECTIONS {
        run_wireguard_direction(roles, "tcp", origin_tcp.addr(), origin_udp.addr())
            .await
            .with_context(|| format!("direction {}", direction_name(roles)))?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireguard_udp_bidirectional() -> Result<()> {
    let origin_tcp = MockTcpServer::xor().await?;
    let origin_udp = MockUdpServer::xor().await?;
    for roles in DIRECTIONS {
        run_wireguard_direction(roles, "udp", origin_tcp.addr(), origin_udp.addr())
            .await
            .with_context(|| format!("direction {}", direction_name(roles)))?;
    }
    Ok(())
}
