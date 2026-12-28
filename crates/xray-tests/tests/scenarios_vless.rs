//! Ported upstream `testing/scenarios/vless_test.go` scenarios (Rust-to-Rust).

use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout},
};
use xray_tests::{
    config_builders::{LocalCert, ProxyPair, TEST_UUID, config, inbound, outbound},
    harness::{
        IO_TIMEOUT, Roles, RunningPair, RustInstanceHandle, assert_tcp_xor_roundtrip, loopback,
        pick_free_port,
    },
    mock_servers::{MockHttpServer, MockTcpServer, MockUdpServer, xor},
};

const VISION: &str = "xtls-rprx-vision";

const REALITY_PRIVATE_KEY: &str = "aGSYystUbf59_9_6LKRxD27rmSW_-2_nyd9YG_Gwbks";
const REALITY_PUBLIC_KEY: &str = "E59WjnvZcQMu7tR7_BgyhycuEdBS-CtKxfImRCdAvFM";
const REALITY_SHORT_ID: &str = "0123456789abcdef";
const REALITY_SERVER_NAME: &str = "example.com";

fn payload(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32).wrapping_mul(31).wrapping_add(u32::from(seed))) as u8)
        .collect()
}

fn vless_pair(flow: &str, streams: Option<(Value, Value)>) -> ProxyPair {
    let mut server_settings = json!({"users": [{"id": TEST_UUID}], "decryption": "none"});
    let mut client_settings = json!({"id": TEST_UUID, "encryption": "none"});
    if !flow.is_empty() {
        server_settings["users"][0]["flow"] = json!(flow);
        client_settings["flow"] = json!(flow);
    }
    let pair = ProxyPair::new("vless", server_settings, client_settings);
    match streams {
        Some((server, client)) => pair.with_streams(server, client),
        None => pair,
    }
}

fn reality_pair(
    dest: SocketAddr,
    fingerprint: &str,
    flow: &str,
    short_id: &str,
    public_key: &str,
) -> ProxyPair {
    let server_reality = json!({
        "dest": dest.to_string(),
        "serverNames": [REALITY_SERVER_NAME],
        "privateKey": REALITY_PRIVATE_KEY,
        "shortIds": [REALITY_SHORT_ID],
        "type": "tcp",
    });
    let client_reality = json!({
        "fingerprint": fingerprint,
        "serverName": REALITY_SERVER_NAME,
        "publicKey": public_key,
        "shortId": short_id,
        "spiderX": "/",
    });
    vless_pair(
        flow,
        Some((
            json!({"network": "raw", "security": "reality", "realitySettings": server_reality}),
            json!({"network": "raw", "security": "reality", "realitySettings": client_reality}),
        )),
    )
}

async fn concurrent_xor(addr: SocketAddr, len: usize, count: usize) -> Result<()> {
    let mut tasks = JoinSet::new();
    for seed in 0..count {
        tasks.spawn(async move {
            let data = payload(seed as u8, len);
            assert_tcp_xor_roundtrip(addr, &data).await
        });
    }
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    Ok(())
}

async fn run_pair<F, Fut>(
    pair: &ProxyPair,
    target: SocketAddr,
    network: &str,
    check: F,
) -> Result<()>
where
    F: FnOnce(SocketAddr) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, pair, target, network).await?;
    let result = check(addr).await;
    let logs = peers.logs();
    let shutdown = peers.shutdown().await;
    result.with_context(|| logs).and(shutdown)
}

struct CarrierForwarder {
    addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl CarrierForwarder {
    async fn start(target: SocketAddr) -> io::Result<Self> {
        let listener = TcpListener::bind(loopback(0)).await?;
        let addr = listener.local_addr()?;
        let connections = Arc::new(AtomicUsize::new(0));
        let count = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else {
                    break;
                };
                count.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(mut outbound) = TcpStream::connect(target).await else {
                        return;
                    };
                    let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                });
            }
        });
        Ok(Self {
            addr,
            connections,
            task,
        })
    }

    fn count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for CarrierForwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct ForwardedPair {
    client: RustInstanceHandle,
    server: RustInstanceHandle,
    forwarder: CarrierForwarder,
    client_port: u16,
}

impl ForwardedPair {
    async fn start(pair: &ProxyPair, target: SocketAddr, network: &str) -> Result<Self> {
        let server_port = pick_free_port()?;
        let server = RustInstanceHandle::start(&pair.server_config(server_port))
            .await
            .context("starting server")?;
        let forwarder = match CarrierForwarder::start(loopback(server_port)).await {
            Ok(forwarder) => forwarder,
            Err(error) => {
                let logs = server.logs();
                return Err(error)
                    .with_context(|| format!("starting carrier forwarder; server log:\n{logs}"));
            }
        };
        let client_port = pick_free_port()?;
        let client_config = pair.client_config(client_port, forwarder.addr.port(), target, network);
        let client = match RustInstanceHandle::start(&client_config).await {
            Ok(client) => client,
            Err(error) => {
                let logs = server.logs();
                return Err(error).with_context(|| format!("starting client; server log:\n{logs}"));
            }
        };
        Ok(Self {
            client,
            server,
            forwarder,
            client_port,
        })
    }

    fn addr(&self) -> SocketAddr {
        loopback(self.client_port)
    }

    fn count(&self) -> usize {
        self.forwarder.count()
    }

    async fn finish(self, result: Result<()>) -> Result<()> {
        let logs = format!(
            "client log:\n{}\nserver log:\n{}",
            self.client.logs(),
            self.server.logs()
        );
        let client = self.client.shutdown().await;
        let server = self.server.shutdown().await;
        result.with_context(|| logs).and(client).and(server)
    }
}

async fn udp_xor_multi(addr: SocketAddr, payloads: &[Vec<u8>]) -> Result<()> {
    let socket = UdpSocket::bind(loopback(0)).await?;
    socket.connect(addr).await?;
    for data in payloads {
        ensure!(
            !data.is_empty() && data.len() <= 65_507,
            "invalid UDP test payload length {}",
            data.len()
        );
        ensure!(socket.send(data).await? == data.len(), "short UDP write");
        let expected = xor(data);
        let mut reply = vec![0; data.len() + 1];
        let n = timeout(IO_TIMEOUT, socket.recv(&mut reply))
            .await
            .context("UDP XOR timed out")??;
        ensure!(
            n == data.len(),
            "expected {} bytes, received {}",
            data.len(),
            n
        );
        ensure!(
            reply[..n] == expected[..],
            "wrong UDP XOR payload ({} bytes)",
            data.len()
        );
    }
    Ok(())
}

fn vless_tcp_header(id: &str, dest: SocketAddr) -> Result<Vec<u8>> {
    let uuid = uuid::Uuid::parse_str(id).context("invalid test UUID")?;
    let SocketAddr::V4(dest) = dest else {
        bail!("test destination must be IPv4");
    };
    let mut out = Vec::with_capacity(26);
    out.push(0); // version
    out.extend_from_slice(uuid.as_bytes());
    out.push(0); // addons length
    out.push(1); // TCP command
    out.extend_from_slice(&dest.port().to_be_bytes());
    out.push(1); // IPv4 address family
    out.extend_from_slice(&dest.ip().octets());
    Ok(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_direct() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let pair = vless_pair("", None);
    run_pair(&pair, origin.addr(), "tcp", |addr| async move {
        assert_tcp_xor_roundtrip(addr, &payload(0, 64 * 1024)).await?;
        concurrent_xor(addr, 1024 * 1024, 3).await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_native_multiplex() -> Result<()> {
    let mut pair = vless_pair("", None);
    pair.client_settings["multiplex"] = json!({"maxInnerConns": 4});
    let origin = MockTcpServer::xor().await?;
    let running = ForwardedPair::start(&pair, origin.addr(), "tcp").await?;
    let addr = running.addr();
    let result = async {
        assert_tcp_xor_roundtrip(addr, &payload(0, 64 * 1024)).await?;
        concurrent_xor(addr, 1024 * 1024, 3).await?;
        let carriers = running.count();
        ensure!(
            carriers == 1,
            "connections used {carriers} physical carriers, want 1"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    running.finish(result).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_tls() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = vless_pair(
        "",
        Some((cert.server_stream("raw"), cert.client_stream("raw"))),
    );
    let origin = MockTcpServer::xor().await?;
    run_pair(&pair, origin.addr(), "tcp", |addr| async move {
        concurrent_xor(addr, 1024 * 1024, 3).await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_xtls_vision() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = vless_pair(
        VISION,
        Some((cert.server_stream("raw"), cert.client_stream("raw"))),
    );

    // Upstream raw XOR payloads over XTLS Vision.
    let origin = MockTcpServer::xor().await?;
    run_pair(&pair, origin.addr(), "tcp", |addr| async move {
        concurrent_xor(addr, 1024 * 1024, 3).await
    })
    .await
    .context("raw XOR payload over XTLS Vision")?;

    // A real inner TLS 1.3 session exercises Vision's splice transition.
    let tls_origin = MockHttpServer::tls().await?;
    let root = reqwest::Certificate::from_der(
        tls_origin
            .cert()
            .context("missing TLS origin certificate")?
            .der(),
    )?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(IO_TIMEOUT)
        .add_root_certificate(root)
        .build()?;
    let body = payload(9, 2 * 1024 * 1024);
    run_pair(&pair, tls_origin.addr(), "tcp", |addr| {
        let http = http.clone();
        let body = body.clone();
        async move {
            let url = format!("https://{addr}/echo");
            let response = timeout(IO_TIMEOUT, async {
                let response = http
                    .post(url)
                    .body(body.clone())
                    .send()
                    .await?
                    .error_for_status()?;
                response.bytes().await
            })
            .await
            .context("inner TLS request over XTLS Vision timed out")??;
            ensure!(
                response.as_ref() == body.as_slice(),
                "inner TLS echo mismatch: expected {} bytes, got {}",
                body.len(),
                response.len()
            );
            Ok(())
        }
    })
    .await
    .context("inner TLS payload over XTLS Vision")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_xtls_vision_reality() -> Result<()> {
    let target = MockHttpServer::tls().await?;
    let origin = MockTcpServer::xor().await?;
    let pair = reality_pair(
        target.addr(),
        "chrome",
        VISION,
        REALITY_SHORT_ID,
        REALITY_PUBLIC_KEY,
    );
    run_pair(&pair, origin.addr(), "tcp", |addr| async move {
        concurrent_xor(addr, 1024 * 1024, 3).await
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_reality_fingerprints() -> Result<()> {
    let target = MockHttpServer::tls().await?;
    let origin = MockTcpServer::xor().await?;
    let data = payload(5, 1024 * 1024);
    for fingerprint in ["chrome", "firefox", "safari", "randomized"] {
        let pair = reality_pair(
            target.addr(),
            fingerprint,
            "",
            REALITY_SHORT_ID,
            REALITY_PUBLIC_KEY,
        );
        run_pair(&pair, origin.addr(), "tcp", |addr| {
            let data = data.clone();
            async move { assert_tcp_xor_roundtrip(addr, &data).await }
        })
        .await
        .with_context(|| format!("fingerprint {fingerprint}"))?;
    }
    Ok(())
}

struct FallbackProbe {
    server: MockTcpServer,
    connections: Arc<AtomicUsize>,
    received: Arc<Mutex<Vec<u8>>>,
}

impl FallbackProbe {
    async fn start() -> Result<Self> {
        let connections = Arc::new(AtomicUsize::new(0));
        let received = Arc::new(Mutex::new(Vec::new()));
        let count = connections.clone();
        let bytes = received.clone();
        let server = MockTcpServer::serve(move |mut socket| {
            let count = count.clone();
            let bytes = bytes.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                match timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => {
                        let mut guard = bytes.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.is_empty() {
                            guard.extend_from_slice(&buf[..n]);
                        }
                    }
                    _ => {}
                }
                Ok::<(), anyhow::Error>(())
            }
        })
        .await?;
        Ok(Self {
            server,
            connections,
            received,
        })
    }

    fn addr(&self) -> SocketAddr {
        self.server.addr()
    }
}

async fn reality_fallback_case(label: &str, short_id: &str, public_key: &str) -> Result<()> {
    let probe = FallbackProbe::start().await?;
    let origin = MockTcpServer::xor().await?;
    let pair = reality_pair(probe.addr(), "chrome", "", short_id, public_key);
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, origin.addr(), "tcp").await?;

    let outcome = timeout(
        Duration::from_secs(5),
        assert_tcp_xor_roundtrip(addr, b"unauthorized fallback probe"),
    )
    .await;
    let rejected = match outcome {
        Ok(Err(_)) => Ok(()),
        Ok(Ok(())) => Err(anyhow!(
            "unauthorized {label} connection unexpectedly succeeded"
        )),
        Err(_) => Err(anyhow!("unauthorized {label} connection did not terminate")),
    };

    let mut waited = Duration::ZERO;
    while probe.connections.load(Ordering::SeqCst) == 0 && waited < Duration::from_secs(5) {
        sleep(Duration::from_millis(20)).await;
        waited += Duration::from_millis(20);
    }

    let result = rejected.and_then(|()| {
        let count = probe.connections.load(Ordering::SeqCst);
        ensure!(
            count >= 1,
            "{label}: fallback destination received no connection"
        );
        let bytes = probe
            .received
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        ensure!(
            bytes.len() >= 3 && bytes[0] == 0x16 && bytes[1] == 0x03,
            "{label}: fallback did not receive a TLS ClientHello: {:?}",
            &bytes[..bytes.len().min(8)]
        );
        Ok(())
    });
    let logs = peers.logs();
    let shutdown = peers.shutdown().await;
    result
        .with_context(|| logs)
        .with_context(|| label.to_string())
        .and(shutdown)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_reality_unauthorized_fallback() -> Result<()> {
    let wrong_secret = x25519_dalek::StaticSecret::from([9u8; 32]);
    let wrong_public = x25519_dalek::PublicKey::from(&wrong_secret);
    let wrong_public_key = URL_SAFE_NO_PAD.encode(wrong_public.as_bytes());
    reality_fallback_case("wrong key", REALITY_SHORT_ID, &wrong_public_key).await?;
    reality_fallback_case("wrong shortId", "ffffffffffffffff", REALITY_PUBLIC_KEY).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_block_delay() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    for delay in [0i64, 1i64] {
        let port = pick_free_port()?;
        let server_config = config(
            inbound(
                "vless",
                port,
                json!({"users": [{"id": TEST_UUID}], "decryption": "none"}),
            ),
            outbound(
                "freedom",
                json!({"firewall": [{"action": "block", "delay": delay}]}),
            ),
        );
        let server = RustInstanceHandle::start(&server_config)
            .await
            .with_context(|| format!("starting VLESS server for delay={delay}"))?;
        let result = async {
            let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(loopback(port)))
                .await
                .context("TCP connect timed out")??;
            let header =
                vless_tcp_header(TEST_UUID, origin.addr()).context("encoding VLESS header")?;
            timeout(Duration::from_secs(5), stream.write_all(&header))
                .await
                .context("header write timed out")??;
            stream.flush().await?;
            let started = Instant::now();
            let closed = timeout(Duration::from_secs(delay as u64 + 5), async {
                let mut buf = [0u8; 256];
                loop {
                    if stream.read(&mut buf).await? == 0 {
                        return Ok::<(), io::Error>(());
                    }
                }
            })
            .await;
            match closed {
                Ok(result) => result?,
                Err(_) => bail!("connection is still open after {:?}", started.elapsed()),
            }
            let elapsed = started.elapsed();
            ensure!(
                elapsed >= Duration::from_secs(delay as u64),
                "connection is closed after {elapsed:?}, before firewall.delay {delay}s"
            );
            Ok::<(), anyhow::Error>(())
        }
        .await;
        let logs = server.logs();
        let shutdown = server.shutdown().await;
        result
            .with_context(|| format!("delay={delay}; server log:\n{logs}"))
            .and(shutdown)?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_xudp() -> Result<()> {
    let mut pair = vless_pair("", None);
    pair.client_settings["multiplex"] = json!({"maxInnerConns": 1, "xudpMaxInnerConns": 2});
    let origin = MockUdpServer::xor().await?;
    let running = ForwardedPair::start(&pair, origin.addr(), "udp").await?;
    let addr = running.addr();
    let payloads = vec![
        payload(1, 16),
        payload(2, 1024),
        payload(3, 4096),
        payload(4, 7000),
        payload(5, 512),
    ];
    let result = async {
        udp_xor_multi(addr, &payloads).await?;
        let carriers = running.count();
        ensure!(
            carriers == 1,
            "XUDP used {carriers} physical carriers, want 1"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    running.finish(result).await
}
