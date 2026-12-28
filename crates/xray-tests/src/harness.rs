//! Process and in-process lifetimes for loopback Xray scenarios.

use std::{
    io::{self, Read},
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket as StdUdpSocket},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;
use tempfile::NamedTempFile;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{sleep, timeout},
};
use xray_app::Instance;
use xray_config::Config;

use crate::{
    config_builders::ProxyPair,
    mock_servers::{MockTcpServer, MockUdpServer, XOR_KEY},
};

pub const START_TIMEOUT: Duration = Duration::from_secs(10);
pub const IO_TIMEOUT: Duration = Duration::from_secs(15);

pub fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// Pick a port available on *both* transports. Xray may bind the same inbound
/// on TCP and UDP. The OS can reassign the number once this function returns.
pub fn pick_free_port() -> io::Result<u16> {
    loop {
        let listener = TcpListener::bind(loopback(0))?;
        let addr = listener.local_addr()?;
        match StdUdpSocket::bind(addr) {
            Ok(_) => return Ok(addr.port()),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn upstream_binary() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.cache/xray-upstream/xray")
}

/// Cargo puts tests under `<profile>/deps` or (Cargo 1.100+) `<profile>/build/<pkg>/<hash>/out`.
pub fn rust_binary() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("XRAY_RS_BIN") {
        return Ok(path.into());
    }
    let bin = format!("xray-rs{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe()?;
    if let Some(candidate) = exe
        .parent()
        .and_then(Path::parent)
        .map(|profile| profile.join(&bin))
        .filter(|path| path.is_file())
    {
        return Ok(candidate);
    }
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target");
    for ancestor in exe.ancestors() {
        if ancestor
            .file_name()
            .is_some_and(|n| n == "release" || n == "debug")
        {
            let candidate = target.join(ancestor.file_name().unwrap()).join(&bin);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Ok(target.join("debug").join(bin))
}

struct Process {
    child: Child,
    log: NamedTempFile,
    _config: NamedTempFile,
}

impl Process {
    async fn start(binary: &Path, config: &Value) -> Result<Self> {
        let mut file = tempfile::Builder::new().suffix(".json").tempfile()?;
        serde_json::to_writer(&mut file, config)?;
        // Both descriptors share one append position. A file cannot deadlock the
        // child on a full pipe, even while the test is blocked on network I/O.
        let log = NamedTempFile::new()?;
        let child = Command::new(binary)
            .args(["run", "-c"])
            .arg(file.path())
            .env("TOKIO_WORKER_THREADS", "2")
            .env("GOMAXPROCS", "2")
            .stdin(Stdio::null())
            .stdout(log.as_file().try_clone()?)
            .stderr(log.as_file().try_clone()?)
            .spawn()
            .with_context(|| format!("launching {}", binary.display()))?;
        let mut process = Self {
            child,
            log,
            _config: file,
        };
        timeout(START_TIMEOUT, process.wait_ready()).await
            .context("startup timed out waiting for the core startup message; use warning or more verbose console logging")
            .and_then(|result| result)
            .with_context(|| format!("starting {}\n{}", binary.display(), process.logs()))?;
        Ok(process)
    }

    async fn wait_ready(&mut self) -> Result<()> {
        // This is the signal used by upstream testing/scenarios/common.go. A TCP
        // probe here would consume a connection on reverse and passive inbounds.
        let mut reader = self.log.reopen()?;
        let mut output = Vec::new();
        loop {
            if let Some(status) = self.child.try_wait()? {
                bail!("Xray stopped before startup: {status}");
            }
            if reader.read_to_end(&mut output)? != 0
                && String::from_utf8_lossy(&output)
                    .lines()
                    .any(|line| line.contains("core: Xray ") && line.contains(" started"))
            {
                return Ok(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    }

    fn logs(&self) -> String {
        match std::fs::read(self.log.path()) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) => format!("cannot read Xray logs: {error}"),
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("Xray process {}:\n{}", self.child.id(), self.logs());
        }
    }
}

/// Runs the pinned release. Keep warning-level startup logs enabled in `config`.
pub struct UpstreamXrayProcess(Process);

impl UpstreamXrayProcess {
    pub async fn start(config: &Value) -> Result<Self> {
        Process::start(&upstream_binary(), config).await.map(Self)
    }

    pub fn logs(&self) -> String {
        self.0.logs()
    }
}

enum RustBackend {
    Embedded(Arc<Instance>),
    Child(Process),
}

/// Prefer `shutdown().await` for deterministic in-process cleanup. Drop also
/// requests shutdown when a test exits early or unwinds.
pub struct RustInstanceHandle(Option<RustBackend>);

impl RustInstanceHandle {
    pub async fn start(config: &Value) -> Result<Self> {
        Self::from_config(
            Config::deserialize(config).context("decoding Rust instance configuration")?,
        )
        .await
    }

    pub async fn from_config(config: Config) -> Result<Self> {
        let instance = timeout(START_TIMEOUT, Instance::New(config))
            .await
            .context("Rust instance startup timed out")??;
        Ok(Self(Some(RustBackend::Embedded(instance))))
    }

    pub async fn subprocess(config: &Value) -> Result<Self> {
        let process = Process::start(&rust_binary()?, config).await?;
        Ok(Self(Some(RustBackend::Child(process))))
    }

    pub fn instance(&self) -> Option<&Arc<Instance>> {
        match &self.0 {
            Some(RustBackend::Embedded(instance)) => Some(instance),
            _ => None,
        }
    }

    pub fn logs(&self) -> String {
        match &self.0 {
            Some(RustBackend::Child(process)) => process.logs(),
            _ => "in-process xray-rs".into(),
        }
    }

    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(instance) = self.instance() {
            timeout(START_TIMEOUT, instance.Close())
                .await
                .context("Rust instance shutdown timed out")?;
        }
        self.0.take();
        Ok(())
    }
}

impl Drop for RustInstanceHandle {
    fn drop(&mut self) {
        if let Some(RustBackend::Embedded(instance)) = self.0.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move { instance.Close().await });
        }
    }
}

/// Change this one argument to run identical configurations in either direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Roles {
    RustBoth,
    RustClient,
    RustServer,
}

pub enum Peer {
    Rust(RustInstanceHandle),
    Upstream(UpstreamXrayProcess),
}

impl Peer {
    async fn start(roles: Roles, side: Roles, config: &Value) -> Result<Self> {
        if roles == Roles::RustBoth {
            RustInstanceHandle::start(config).await.map(Self::Rust)
        } else if roles == side {
            RustInstanceHandle::subprocess(config).await.map(Self::Rust)
        } else {
            UpstreamXrayProcess::start(config).await.map(Self::Upstream)
        }
    }

    pub fn logs(&self) -> String {
        match self {
            Self::Rust(peer) => peer.logs(),
            Self::Upstream(peer) => peer.logs(),
        }
    }

    pub async fn shutdown(self) -> Result<()> {
        match self {
            Self::Rust(handle) => handle.shutdown().await,
            Self::Upstream(process) => {
                drop(process);
                Ok(())
            }
        }
    }
}

pub struct RunningPair {
    pub client: Peer,
    pub server: Peer,
}

impl RunningPair {
    /// Start a server before its client, including reverse links with no client listener.
    pub async fn start(roles: Roles, server: &Value, client: &Value) -> Result<Self> {
        let server = Peer::start(roles, Roles::RustServer, server)
            .await
            .context("starting server")?;
        Self::start_client(roles, server, client).await
    }

    async fn start_client(roles: Roles, server: Peer, client: &Value) -> Result<Self> {
        let client = Peer::start(roles, Roles::RustClient, client)
            .await
            .with_context(|| format!("starting client; server log:\n{}", server.logs()))?;
        Ok(Self { client, server })
    }

    /// Start a loopback dokodemo listener forwarding through the supplied proxy.
    pub async fn forward(
        roles: Roles,
        pair: &ProxyPair,
        target: SocketAddr,
        network: &str,
    ) -> Result<(Self, SocketAddr)> {
        let server_port = pick_free_port()?;
        let server = Peer::start(roles, Roles::RustServer, &pair.server_config(server_port))
            .await
            .context("starting server")?;
        // Select the client port only once the server owns its sockets.
        let client_port = pick_free_port()?;
        let config = pair.client_config(client_port, server_port, target, network);
        let running = Self::start_client(roles, server, &config).await?;
        Ok((running, loopback(client_port)))
    }

    pub fn logs(&self) -> String {
        format!(
            "client log:\n{}\nserver log:\n{}",
            self.client.logs(),
            self.server.logs()
        )
    }

    pub async fn shutdown(self) -> Result<()> {
        let client = self.client.shutdown().await;
        let server = self.server.shutdown().await;
        client.and(server)
    }

    async fn finish(self, result: Result<()>) -> Result<()> {
        let result = result.with_context(|| self.logs());
        let shutdown = self.shutdown().await;
        result.and(shutdown)
    }
}

fn check_xor(input: &[u8], reply: &[u8], offset: usize) -> Result<()> {
    ensure!(
        input.len() == reply.len(),
        "expected {} bytes, received {}",
        input.len(),
        reply.len()
    );
    if let Some(index) = input
        .iter()
        .zip(reply)
        .position(|(&sent, &got)| sent ^ XOR_KEY != got)
    {
        bail!(
            "wrong XOR byte at {}: expected {:02x}, got {:02x}",
            offset + index,
            input[index] ^ XOR_KEY,
            reply[index]
        );
    }
    Ok(())
}

/// Exchange one payload over an existing connection, including a CONNECT or TLS stream.
/// Read while writing so a multi-megabyte payload cannot deadlock on flow control.
pub async fn assert_stream_xor_roundtrip<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
) -> Result<()> {
    ensure!(!payload.is_empty(), "XOR requires a nonempty payload");
    let (mut reader, mut writer) = tokio::io::split(stream);
    let send = async {
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok::<_, anyhow::Error>(())
    };
    let receive = async {
        let mut buffer = [0; 16 * 1024];
        let mut offset = 0;
        for chunk in payload.chunks(buffer.len()) {
            let reply = &mut buffer[..chunk.len()];
            reader
                .read_exact(reply)
                .await
                .with_context(|| format!("reading XOR reply at byte {offset}"))?;
            check_xor(chunk, reply, offset)?;
            offset += chunk.len();
        }
        Ok::<_, anyhow::Error>(())
    };
    timeout(IO_TIMEOUT, async { tokio::try_join!(send, receive) })
        .await
        .context("stream XOR timed out")??;
    Ok(())
}

pub async fn assert_tcp_xor_roundtrip(addr: SocketAddr, payload: &[u8]) -> Result<()> {
    let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .context("TCP connect timed out")?
        .with_context(|| format!("connecting to {addr}"))?;
    assert_stream_xor_roundtrip(&mut stream, payload)
        .await
        .with_context(|| format!("TCP XOR through {addr}"))
}

pub async fn assert_udp_xor_roundtrip(addr: SocketAddr, payload: &[u8]) -> Result<()> {
    ensure!(
        !payload.is_empty() && payload.len() <= 65507,
        "invalid UDP test payload length {}",
        payload.len()
    );
    timeout(IO_TIMEOUT, async {
        let socket = UdpSocket::bind(loopback(0)).await?;
        socket.connect(addr).await?;
        ensure!(
            socket.send(payload).await? == payload.len(),
            "short UDP write"
        );
        // A larger response must fail even if its prefix is correct.
        let mut reply = vec![0; payload.len() + 1];
        let n = socket.recv(&mut reply).await?;
        check_xor(payload, &reply[..n], 0)
    })
    .await
    .with_context(|| format!("UDP XOR through {addr} timed out"))?
}

pub async fn run_tcp_pair(roles: Roles, pair: &ProxyPair, payload: &[u8]) -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(roles, pair, origin.addr(), "tcp").await?;
    peers
        .finish(assert_tcp_xor_roundtrip(addr, payload).await)
        .await
}

pub async fn run_udp_pair(roles: Roles, pair: &ProxyPair, payload: &[u8]) -> Result<()> {
    let origin = MockUdpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(roles, pair, origin.addr(), "udp").await?;
    peers
        .finish(assert_udp_xor_roundtrip(addr, payload).await)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config_builders::{LocalCert, TEST_UUID, config, direct_config, dokodemo, freedom},
        mock_servers::{MockHttpServer, xor},
    };
    use serde_json::json;

    #[tokio::test]
    async fn upstream_direct_and_legacy_tcp_udp() -> Result<()> {
        let tcp = MockTcpServer::xor().await?;
        let udp = MockUdpServer::xor().await?;
        let payload = (0..=255).cycle().take(65539).collect::<Vec<u8>>();
        for direct in [true, false] {
            let make = |port, addr, network| {
                if direct {
                    direct_config(port, addr, network)
                } else {
                    config(dokodemo(port, addr, network), freedom())
                }
            };
            let port = pick_free_port()?;
            let process = UpstreamXrayProcess::start(&make(port, tcp.addr(), "tcp")).await?;
            assert_tcp_xor_roundtrip(loopback(port), &payload)
                .await
                .with_context(|| process.logs())?;
            let port = pick_free_port()?;
            let process = UpstreamXrayProcess::start(&make(port, udp.addr(), "udp")).await?;
            assert_udp_xor_roundtrip(loopback(port), &payload[..1024])
                .await
                .with_context(|| process.logs())?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_vless_flat_outbound_with_users_and_clients() -> Result<()> {
        let origin = MockTcpServer::xor().await?;
        let cert = LocalCert::generate()?;
        let mut pair = ProxyPair::vless(TEST_UUID)
            .with_streams(cert.server_stream("raw"), cert.client_stream("raw"));
        for key in ["users", "clients"] {
            pair.server_settings = json!({(key): [{"id": TEST_UUID}], "decryption": "none"});
            let server_port = pick_free_port()?;
            let server = UpstreamXrayProcess::start(&pair.server_config(server_port)).await?;
            let port = pick_free_port()?;
            let client = UpstreamXrayProcess::start(&pair.client_config(
                port,
                server_port,
                origin.addr(),
                "tcp",
            ))
            .await?;
            assert_tcp_xor_roundtrip(loopback(port), b"vless over pinned TLS\0\xff")
                .await
                .with_context(|| format!("{}\n{}", client.logs(), server.logs()))?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn upstream_reports_configuration_failure() -> Result<()> {
        let bad = config(
            dokodemo(pick_free_port()?, loopback(1), "tcp"),
            json!({"protocol": "vless", "settings": {"vnext": []}}),
        );
        let error = UpstreamXrayProcess::start(&bad)
            .await
            .err()
            .context("upstream unexpectedly accepted vnext")?;
        let details = format!("{error:#}");
        ensure!(
            details.contains("vnext"),
            "missing upstream rejection: {details}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn https_home_post_and_headers() -> Result<()> {
        let server = MockHttpServer::tls().await?;
        let cert = server.cert().context("missing test certificate")?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(IO_TIMEOUT)
            .add_root_certificate(reqwest::Certificate::from_der(cert.der())?)
            .build()?;
        assert_eq!(
            client.get(server.url("/")).send().await?.bytes().await?,
            "Home"
        );
        let body = b"\x00\xff\x01post";
        let response = client
            .post(server.url("/testpost"))
            .body(&body[..])
            .send()
            .await?;
        assert_eq!(response.bytes().await?, xor(body));
        let response = client
            .get(server.url("/headers"))
            .header("X-Test", "present")
            .send()
            .await?;
        let headers: Value = serde_json::from_slice(&response.bytes().await?)?;
        assert_eq!(headers["x-test"], "present");
        Ok(())
    }
}
