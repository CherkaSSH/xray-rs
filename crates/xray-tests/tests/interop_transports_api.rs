//! Real-binary interoperability for transports, the Commander gRPC API and CLI parity.

use std::{
    io::Read,
    net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket},
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use tempfile::{NamedTempFile, TempDir};
use tokio::time::{sleep, timeout};
use xray_tests::{
    config_builders::{LocalCert, ProxyPair, TEST_UUID, config, dokodemo, freedom, inbound},
    harness::{
        IO_TIMEOUT, Roles, START_TIMEOUT, UpstreamXrayProcess, assert_tcp_xor_roundtrip, loopback,
        pick_free_port, upstream_binary,
    },
    mock_servers::MockTcpServer,
};

const STREAM_PAYLOAD_LEN: usize = 65_549;
const EARLY_DATA_PAYLOAD_LEN: usize = 1_024;
const REALITY_PAYLOAD_LEN: usize = 128 * 1024 + 7;

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32).wrapping_mul(37) ^ ((i as u32) >> 8) ^ u32::from(seed)) as u8)
        .collect()
}

fn vless(server_stream: Value, client_stream: Value) -> ProxyPair {
    ProxyPair::vless(TEST_UUID).with_streams(server_stream, client_stream)
}

fn vmess(server_stream: Value, client_stream: Value) -> ProxyPair {
    ProxyPair::vmess(TEST_UUID, "aes-128-gcm").with_streams(server_stream, client_stream)
}

/// Cargo 1.100 stores integration test executables under
/// `target/debug/build/<crate>/<hash>/out`, so the harness profile-relative
/// lookup misses the workspace binary.
fn rust_binary_path() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("XRAY_RS_BIN") {
        return Ok(path.into());
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/xray-rs");
    if path.is_file() {
        return Ok(path);
    }
    bail!(
        "xray-rs binary not found at {}; build with `cargo build --workspace --bins`",
        path.display()
    )
}

struct RustProcess {
    child: std::process::Child,
    log: NamedTempFile,
    _config: NamedTempFile,
}

impl RustProcess {
    async fn start(config: &Value) -> Result<Self> {
        let mut file = tempfile::Builder::new().suffix(".json").tempfile()?;
        serde_json::to_writer(&mut file, config)?;
        let log = NamedTempFile::new()?;
        let binary = rust_binary_path()?;
        let child = std::process::Command::new(&binary)
            .args(["run", "-c"])
            .arg(file.path())
            .env("TOKIO_WORKER_THREADS", "2")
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
        let ready = timeout(START_TIMEOUT, process.wait_ready())
            .await
            .context("xray-rs startup timed out waiting for the core startup message")?;
        if let Err(error) = ready {
            return Err(error.context(format!(
                "starting {}\n{}",
                binary.display(),
                process.logs()
            )));
        }
        Ok(process)
    }

    async fn wait_ready(&mut self) -> Result<()> {
        let mut reader = self.log.reopen()?;
        let mut output = Vec::new();
        loop {
            if let Some(status) = self.child.try_wait()? {
                bail!("xray-rs stopped before startup: {status}");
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
            Err(error) => format!("cannot read xray-rs logs: {error}"),
        }
    }
}

impl Drop for RustProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("xray-rs process {}:\n{}", self.child.id(), self.logs());
        }
    }
}

enum LivePeer {
    Rust(RustProcess),
    Go(UpstreamXrayProcess),
}

impl LivePeer {
    async fn start(rust: bool, config: &Value) -> Result<Self> {
        if rust {
            RustProcess::start(config).await.map(Self::Rust)
        } else {
            UpstreamXrayProcess::start(config).await.map(Self::Go)
        }
    }

    fn logs(&self) -> String {
        match self {
            Self::Rust(process) => process.logs(),
            Self::Go(process) => process.logs(),
        }
    }
}

/// Start server and client binaries on disjoint loopback ports and verify exact
/// XOR round-trip payload equality through the client's dokodemo-door inbound.
async fn run_pair(roles: Roles, pair: &ProxyPair, payload: &[u8]) -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let server_port = pick_free_port()?;
    let server = LivePeer::start(roles == Roles::RustServer, &pair.server_config(server_port))
        .await
        .with_context(|| format!("starting server for {roles:?}"))?;
    let client_port = pick_free_port()?;
    let client_config = pair.client_config(client_port, server_port, origin.addr(), "tcp");
    let client = match LivePeer::start(roles == Roles::RustClient, &client_config).await {
        Ok(client) => client,
        Err(error) => {
            return Err(error.context(format!(
                "starting client for {roles:?}; server log:\n{}",
                server.logs()
            )));
        }
    };
    let result = assert_tcp_xor_roundtrip(loopback(client_port), payload).await;
    let logs = format!(
        "client log:\n{}\nserver log:\n{}",
        client.logs(),
        server.logs()
    );
    drop(client);
    drop(server);
    result.with_context(|| format!("roles {roles:?}\n{logs}"))
}

async fn run_both_directions(pair: ProxyPair, payload: &[u8]) -> Result<()> {
    run_pair(Roles::RustClient, &pair, payload)
        .await
        .context("Rust client -> Go server")?;
    run_pair(Roles::RustServer, &pair, payload)
        .await
        .context("Go client -> Rust server")
}

fn ws_streams(path: &str) -> (Value, Value) {
    let stream = json!({"network": "ws", "wsSettings": {"path": path}});
    (stream.clone(), stream)
}

fn grpc_streams(service: &str, multi: bool) -> (Value, Value) {
    let settings = if multi {
        json!({"serviceName": service, "multiMode": true})
    } else {
        json!({"serviceName": service})
    };
    let stream = json!({"network": "grpc", "grpcSettings": settings});
    (stream.clone(), stream)
}

fn httpupgrade_streams(path: &str) -> (Value, Value) {
    let stream = json!({"network": "httpupgrade", "httpupgradeSettings": {"path": path}});
    (stream.clone(), stream)
}

fn xhttp_streams(path: &str, mode: &str) -> (Value, Value) {
    let server = json!({"network": "xhttp", "xhttpSettings": {"path": path, "mode": "auto"}});
    let client = json!({"network": "xhttp", "xhttpSettings": {"path": path, "mode": mode}});
    (server, client)
}

fn mkcp_streams(seed: Option<&str>) -> (Value, Value) {
    let base = json!({
        "network": "mkcp",
        "kcpSettings": {
            "mtu": 1350,
            "tti": 50,
            "uplinkCapacity": 5,
            "downlinkCapacity": 20,
            "cwndMultiplier": 1,
            "maxSendingWindow": 2_097_152
        }
    });
    let mut server = base.clone();
    let mut client = base;
    if let Some(seed) = seed {
        let mask = json!({
            "udp": [{"type": "mkcp-legacy", "settings": {"value": seed}}]
        });
        server["finalmask"] = mask.clone();
        client["finalmask"] = mask;
    }
    (server, client)
}

fn tls_ws_streams(cert: &LocalCert, path: &str) -> (Value, Value) {
    let mut server = cert.server_stream("ws");
    server["wsSettings"] = json!({"path": path});
    let mut client = cert.client_stream("ws");
    client["wsSettings"] = json!({"path": path});
    (server, client)
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_ws_both_directions() -> Result<()> {
    let (server, client) = ws_streams("/ws");
    let data = payload(STREAM_PAYLOAD_LEN, 0x11);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vmess_ws_both_directions() -> Result<()> {
    let (server, client) = ws_streams("/ws");
    let data = payload(STREAM_PAYLOAD_LEN, 0x12);
    run_both_directions(vmess(server, client), &data).await
}

#[tokio::test]
async fn vless_ws_early_data_both_directions() -> Result<()> {
    let server = json!({"network": "ws", "wsSettings": {"path": "/ws"}});
    let client = json!({"network": "ws", "wsSettings": {"path": "/ws?ed=2048"}});
    let data = payload(EARLY_DATA_PAYLOAD_LEN, 0x13);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vmess_ws_early_data_both_directions() -> Result<()> {
    let server = json!({"network": "ws", "wsSettings": {"path": "/ws"}});
    let client = json!({"network": "ws", "wsSettings": {"path": "/ws?ed=2048"}});
    let data = payload(EARLY_DATA_PAYLOAD_LEN, 0x14);
    run_both_directions(vmess(server, client), &data).await
}

// ---------------------------------------------------------------------------
// gRPC Tun and TunMulti
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_grpc_tun_both_directions() -> Result<()> {
    let (server, client) = grpc_streams("interop", false);
    let data = payload(STREAM_PAYLOAD_LEN, 0x21);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vless_grpc_tun_multi_both_directions() -> Result<()> {
    let (server, client) = grpc_streams("interop", true);
    let data = payload(STREAM_PAYLOAD_LEN, 0x22);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vmess_grpc_tun_both_directions() -> Result<()> {
    let (server, client) = grpc_streams("interop", false);
    let data = payload(STREAM_PAYLOAD_LEN, 0x23);
    run_both_directions(vmess(server, client), &data).await
}

#[tokio::test]
async fn vmess_grpc_tun_multi_both_directions() -> Result<()> {
    let (server, client) = grpc_streams("interop", true);
    let data = payload(STREAM_PAYLOAD_LEN, 0x24);
    run_both_directions(vmess(server, client), &data).await
}

// ---------------------------------------------------------------------------
// HTTPUpgrade
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_httpupgrade_both_directions() -> Result<()> {
    let (server, client) = httpupgrade_streams("/upgrade");
    let data = payload(STREAM_PAYLOAD_LEN, 0x31);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vmess_httpupgrade_both_directions() -> Result<()> {
    let (server, client) = httpupgrade_streams("/upgrade");
    let data = payload(STREAM_PAYLOAD_LEN, 0x32);
    run_both_directions(vmess(server, client), &data).await
}

// ---------------------------------------------------------------------------
// SplitHTTP / XHTTP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_xhttp_packet_up_both_directions() -> Result<()> {
    let (server, client) = xhttp_streams("/xhttp", "packet-up");
    let data = payload(STREAM_PAYLOAD_LEN, 0x41);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vless_xhttp_stream_up_both_directions() -> Result<()> {
    let (server, client) = xhttp_streams("/xhttp", "stream-up");
    let data = payload(STREAM_PAYLOAD_LEN, 0x42);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vmess_xhttp_packet_up_both_directions() -> Result<()> {
    let (server, client) = xhttp_streams("/xhttp", "packet-up");
    let data = payload(STREAM_PAYLOAD_LEN, 0x43);
    run_both_directions(vmess(server, client), &data).await
}

#[tokio::test]
async fn vmess_xhttp_stream_up_both_directions() -> Result<()> {
    let (server, client) = xhttp_streams("/xhttp", "stream-up");
    let data = payload(STREAM_PAYLOAD_LEN, 0x44);
    run_both_directions(vmess(server, client), &data).await
}

// ---------------------------------------------------------------------------
// mKCP plaintext and mkcp-legacy seed AEAD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_mkcp_plaintext_both_directions() -> Result<()> {
    let (server, client) = mkcp_streams(None);
    let data = payload(STREAM_PAYLOAD_LEN, 0x51);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vless_mkcp_seed_aead_both_directions() -> Result<()> {
    let (server, client) = mkcp_streams(Some("interop-mkcp-seed-vless"));
    let data = payload(STREAM_PAYLOAD_LEN, 0x52);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vmess_mkcp_plaintext_both_directions() -> Result<()> {
    let (server, client) = mkcp_streams(None);
    let data = payload(STREAM_PAYLOAD_LEN, 0x53);
    run_both_directions(vmess(server, client), &data).await
}

#[tokio::test]
async fn vmess_mkcp_seed_aead_both_directions() -> Result<()> {
    let (server, client) = mkcp_streams(Some("interop-mkcp-seed-vmess"));
    let data = payload(STREAM_PAYLOAD_LEN, 0x54);
    run_both_directions(vmess(server, client), &data).await
}

// ---------------------------------------------------------------------------
// TLS with pinned certificate
// ---------------------------------------------------------------------------

#[tokio::test]
async fn vless_tls_pinned_cert_both_directions() -> Result<()> {
    let cert = LocalCert::generate()?;
    let data = payload(STREAM_PAYLOAD_LEN, 0x61);
    run_both_directions(
        vless(cert.server_stream("raw"), cert.client_stream("raw")),
        &data,
    )
    .await
}

#[tokio::test]
async fn vmess_tls_pinned_cert_both_directions() -> Result<()> {
    let cert = LocalCert::generate()?;
    let data = payload(STREAM_PAYLOAD_LEN, 0x62);
    run_both_directions(
        vmess(cert.server_stream("raw"), cert.client_stream("raw")),
        &data,
    )
    .await
}

#[tokio::test]
async fn vless_tls_ws_pinned_cert_both_directions() -> Result<()> {
    let cert = LocalCert::generate()?;
    let (server, client) = tls_ws_streams(&cert, "/tls-ws");
    let data = payload(STREAM_PAYLOAD_LEN, 0x63);
    run_both_directions(vless(server, client), &data).await
}

#[tokio::test]
async fn vmess_tls_ws_pinned_cert_both_directions() -> Result<()> {
    let cert = LocalCert::generate()?;
    let (server, client) = tls_ws_streams(&cert, "/tls-ws");
    let data = payload(STREAM_PAYLOAD_LEN, 0x64);
    run_both_directions(vmess(server, client), &data).await
}

// ---------------------------------------------------------------------------
// Commander gRPC API interop
// ---------------------------------------------------------------------------

struct CliOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

async fn run_cli(binary: &Path, args: &[String]) -> Result<CliOutput> {
    let output = timeout(
        IO_TIMEOUT,
        tokio::process::Command::new(binary)
            .args(args)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .with_context(|| format!("{} {} timed out", binary.display(), args.join(" ")))??;
    Ok(CliOutput {
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn ensure_cli_ok(output: &CliOutput, what: &str) -> Result<()> {
    ensure!(
        output.success,
        "{what} failed\nstdout:\n{}\nstderr:\n{}",
        output.stdout,
        output.stderr
    );
    Ok(())
}

fn parse_json_command(output: &CliOutput, what: &str) -> Result<Value> {
    ensure_cli_ok(output, what)?;
    serde_json::from_str(output.stdout.trim()).with_context(|| {
        format!(
            "{what} returned invalid JSON\nstdout:\n{}\nstderr:\n{}",
            output.stdout, output.stderr
        )
    })
}

fn parse_last_json_line(output: &CliOutput, what: &str) -> Result<Value> {
    ensure_cli_ok(output, what)?;
    let line = output
        .stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .with_context(|| format!("{what} produced no output"))?;
    serde_json::from_str(line.trim()).with_context(|| {
        format!(
            "{what} trailing line is not JSON\nstdout:\n{}\nstderr:\n{}",
            output.stdout, output.stderr
        )
    })
}

async fn wait_for_port(addr: SocketAddr) -> Result<()> {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        if let Ok(Ok(stream)) = timeout(
            Duration::from_millis(250),
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            drop(stream);
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("timed out waiting for {addr}");
        }
        sleep(Duration::from_millis(25)).await;
    }
}

fn api_config(api_port: u16, traffic_port: u16, remove_port: u16, origin: SocketAddr) -> Value {
    let mut traffic = dokodemo(traffic_port, origin, "tcp");
    traffic["tag"] = json!("traffic-in");
    let mut removable = inbound(
        "vless",
        remove_port,
        json!({"users": [{"id": TEST_UUID}], "decryption": "none"}),
    );
    removable["tag"] = json!("remove-me");

    let mut cfg = config(traffic.clone(), freedom());
    cfg["inbounds"] = json!([traffic, removable]);
    cfg["api"] = json!({
        "tag": "api",
        "listen": format!("127.0.0.1:{api_port}"),
        "services": ["HandlerService", "StatsService"]
    });
    cfg["stats"] = json!({});
    cfg["policy"] = json!({
        "system": {
            "statsInboundUplink": true,
            "statsInboundDownlink": true,
            "statsOutboundUplink": true,
            "statsOutboundDownlink": true
        }
    });
    cfg
}

fn find_tag<'a>(items: &'a [Value], tag: &str) -> Option<&'a Value> {
    items
        .iter()
        .find(|item| item.get("tag").and_then(Value::as_str) == Some(tag))
}

fn assert_typed(item: &Value, field: &str, expected: &str) -> Result<()> {
    let actual = item
        .get(field)
        .and_then(|value| value.get("_TypedMessage_"))
        .and_then(Value::as_str)
        .with_context(|| format!("missing {field}._TypedMessage_ in {item}"))?;
    ensure!(
        actual == expected,
        "{field} type was {actual}, expected {expected}"
    );
    Ok(())
}

fn stat_entry<'a>(response: &'a Value, name: &str) -> Option<&'a Value> {
    response
        .get("stat")?
        .as_array()?
        .iter()
        .find(|entry| entry.get("name").and_then(Value::as_str) == Some(name))
}

fn stat_value(response: &Value, name: &str) -> Option<i64> {
    stat_entry(response, name)?
        .get("value")
        .and_then(Value::as_i64)
}

async fn wait_for_stats(
    cli: &Path,
    api: SocketAddr,
    pattern: &str,
    ready: impl Fn(&Value) -> bool,
) -> Result<Value> {
    let args = vec![
        "api".to_owned(),
        "statsquery".to_owned(),
        format!("--server={api}"),
        "-pattern".to_owned(),
        pattern.to_owned(),
    ];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let output = run_cli(cli, &args).await?;
        ensure_cli_ok(&output, "api statsquery")?;
        let value: Value = serde_json::from_str(output.stdout.trim()).with_context(|| {
            format!(
                "api statsquery returned invalid JSON\nstdout:\n{}\nstderr:\n{}",
                output.stdout, output.stderr
            )
        })?;
        if ready(&value) {
            return Ok(value);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "api statsquery never reached expected counters; last response:\n{}",
                output.stdout
            );
        }
        sleep(Duration::from_millis(50)).await;
    }
}

async fn exercise_api_cli(
    cli: &Path,
    api: SocketAddr,
    traffic_port: u16,
    remove_port: u16,
    data: &[u8],
    rust_server: bool,
) -> Result<()> {
    let server_flag = format!("--server={api}");
    let len = data.len() as i64;

    assert_tcp_xor_roundtrip(loopback(traffic_port), data).await?;

    let lsi_args = vec!["api".to_owned(), "lsi".to_owned(), server_flag.clone()];
    let lsi = parse_json_command(&run_cli(cli, &lsi_args).await?, "api lsi")?;
    let inbounds = lsi["inbounds"]
        .as_array()
        .context("api lsi response is missing the inbounds array")?;
    let traffic = find_tag(inbounds, "traffic-in").context("api lsi did not list traffic-in")?;
    assert_typed(
        traffic,
        "receiverSettings",
        "xray.app.proxyman.ReceiverConfig",
    )?;
    assert_typed(traffic, "proxySettings", "xray.proxy.dokodemo.Config")?;
    ensure!(
        traffic["receiverSettings"]["listen"] == json!("127.0.0.1"),
        "unexpected traffic-in listen: {traffic}"
    );
    ensure!(
        traffic["receiverSettings"]["portList"] == json!(traffic_port),
        "unexpected traffic-in portList: {traffic}"
    );
    let removable = find_tag(inbounds, "remove-me").context("api lsi did not list remove-me")?;
    assert_typed(
        removable,
        "receiverSettings",
        "xray.app.proxyman.ReceiverConfig",
    )?;
    assert_typed(
        removable,
        "proxySettings",
        "xray.proxy.vless.inbound.Config",
    )?;
    ensure!(
        removable["receiverSettings"]["portList"] == json!(remove_port),
        "unexpected remove-me portList: {removable}"
    );

    let lso_args = vec!["api".to_owned(), "lso".to_owned(), server_flag.clone()];
    let lso = parse_json_command(&run_cli(cli, &lso_args).await?, "api lso")?;
    let outbounds = lso["outbounds"]
        .as_array()
        .context("api lso response is missing the outbounds array")?;
    let out = find_tag(outbounds, "out").context("api lso did not list out")?;
    assert_typed(out, "senderSettings", "xray.app.proxyman.SenderConfig")?;
    assert_typed(out, "proxySettings", "xray.proxy.freedom.Config")?;

    let stats = wait_for_stats(cli, api, ">>>", |stats| {
        stat_value(stats, "inbound>>>traffic-in>>>traffic>>>uplink") == Some(len)
            && stat_value(stats, "outbound>>>out>>>traffic>>>uplink") == Some(len)
            && stat_value(stats, "outbound>>>out>>>traffic>>>downlink") == Some(len)
    })
    .await?;
    ensure!(
        stat_entry(&stats, "inbound>>>traffic-in>>>traffic>>>downlink").is_some(),
        "api statsquery is missing inbound downlink: {stats}"
    );
    let inbound_downlink = stat_value(&stats, "inbound>>>traffic-in>>>traffic>>>downlink");
    if rust_server {
        ensure!(
            inbound_downlink == Some(len),
            "Rust inbound downlink counter was {inbound_downlink:?}, expected {len}: {stats}"
        );
    } else {
        // Upstream 26.12.22 unwraps the inbound stats connection for splice copy,
        // so its inbound downlink counter stays at zero (and is omitted from JSON).
        ensure!(
            inbound_downlink.is_none() || inbound_downlink == Some(len),
            "unexpected Go inbound downlink counter {inbound_downlink:?}: {stats}"
        );
    }

    let rmi_args = vec![
        "api".to_owned(),
        "rmi".to_owned(),
        server_flag.clone(),
        "remove-me".to_owned(),
    ];
    let rmi = run_cli(cli, &rmi_args).await?;
    ensure!(
        rmi.stdout.contains("removing: remove-me"),
        "api rmi output missing removal line\nstdout:\n{}\nstderr:\n{}",
        rmi.stdout,
        rmi.stderr
    );
    let removed = parse_last_json_line(&rmi, "api rmi")?;
    ensure!(
        removed == json!({}),
        "api rmi returned unexpected JSON: {removed}"
    );

    let after = parse_json_command(&run_cli(cli, &lsi_args).await?, "api lsi after rmi")?;
    let inbounds = after["inbounds"]
        .as_array()
        .context("api lsi after rmi is missing the inbounds array")?;
    ensure!(
        find_tag(inbounds, "remove-me").is_none(),
        "remove-me was still listed after api rmi: {after}"
    );
    ensure!(
        find_tag(inbounds, "traffic-in").is_some(),
        "traffic-in disappeared after api rmi: {after}"
    );
    Ok(())
}

#[tokio::test]
async fn go_xray_api_cli_against_live_rust_server() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let api_port = pick_free_port()?;
    let traffic_port = pick_free_port()?;
    let remove_port = pick_free_port()?;
    let cfg = api_config(api_port, traffic_port, remove_port, origin.addr());
    let instance = RustProcess::start(&cfg).await?;
    let api = loopback(api_port);
    let data = payload(STREAM_PAYLOAD_LEN, 0x71);

    let result = async {
        wait_for_port(api).await?;
        exercise_api_cli(
            &upstream_binary(),
            api,
            traffic_port,
            remove_port,
            &data,
            true,
        )
        .await
    }
    .await;

    let logs = instance.logs();
    drop(instance);
    result.with_context(|| format!("xray-rs logs:\n{logs}"))
}

#[tokio::test]
async fn rust_xray_api_cli_against_live_go_server() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let api_port = pick_free_port()?;
    let traffic_port = pick_free_port()?;
    let remove_port = pick_free_port()?;
    let cfg = api_config(api_port, traffic_port, remove_port, origin.addr());
    let process = UpstreamXrayProcess::start(&cfg).await?;
    let api = loopback(api_port);
    let data = payload(STREAM_PAYLOAD_LEN, 0x72);

    let result = async {
        wait_for_port(api).await?;
        exercise_api_cli(
            &rust_binary_path()?,
            api,
            traffic_port,
            remove_port,
            &data,
            false,
        )
        .await
    }
    .await;

    let logs = process.logs();
    drop(process);
    result.with_context(|| format!("go xray logs:\n{logs}"))
}

// ---------------------------------------------------------------------------
// CLI parity
// ---------------------------------------------------------------------------

fn parse_x25519(stdout: &str) -> Result<(String, String)> {
    let mut private = None;
    let mut public = None;
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("PrivateKey:") {
            private = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("Password (PublicKey):") {
            public = Some(value.trim().to_owned());
        }
    }
    Ok((
        private.context("x25519 output is missing PrivateKey")?,
        public.context("x25519 output is missing Password (PublicKey)")?,
    ))
}

/// REALITY's v26 server mirrors the client's ClientHello to `dest` and requires
/// the destination to answer with a direct TLS 1.3 ServerHello for a group the
/// client key-shared. Rustls 0.23.49 ranks P-384 above X25519 and would request
/// a retry instead, so advertise only X25519 on the target.
struct RealityTarget {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl RealityTarget {
    #[allow(deprecated)]
    async fn start() -> Result<Self> {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::ring::kx_group::X25519],
            ..rustls::crypto::ring::default_provider()
        };
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![certified.cert.der().to_owned()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der())
                    .into(),
            )?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind(loopback(0)).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(stream).await {
                        let mut buf = [0u8; 1024];
                        let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut buf).await;
                    }
                });
            }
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

#[tokio::test]
async fn x25519_keys_work_with_real_go_xray_reality_both_directions() -> Result<()> {
    let output = run_cli(&rust_binary_path()?, &["x25519".to_owned()]).await?;
    ensure_cli_ok(&output, "xray-rs x25519")?;
    let (private_key, public_key) = parse_x25519(&output.stdout)?;
    ensure!(
        !private_key.is_empty(),
        "xray-rs x25519 returned an empty private key"
    );
    ensure!(
        !public_key.is_empty(),
        "xray-rs x25519 returned an empty public key"
    );
    ensure!(
        private_key != public_key,
        "xray-rs x25519 returned identical private and public keys"
    );

    // REALITY v26 mirrors the ClientHello to `dest` even for authenticated sessions
    // and uses the target's TLS 1.3 ServerHello as its handshake template.
    let target = RealityTarget::start().await?;
    let server_stream = json!({
        "network": "raw",
        "security": "reality",
        "realitySettings": {
            "show": false,
            "dest": target.addr().to_string(),
            "type": "tcp",
            "serverNames": ["localhost"],
            "privateKey": private_key,
            "shortIds": ["0123456789abcdef"]
        }
    });
    let client_stream = json!({
        "network": "raw",
        "security": "reality",
        "realitySettings": {
            "serverName": "localhost",
            "fingerprint": "chrome",
            "publicKey": public_key,
            "shortId": "0123456789abcdef",
            "spiderX": "/"
        }
    });
    let data = payload(REALITY_PAYLOAD_LEN, 0x73);
    run_both_directions(vless(server_stream, client_stream), &data).await
}

fn write_json(dir: &TempDir, name: &str, value: &Value) -> Result<PathBuf> {
    let path = dir.path().join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(value)?)?;
    Ok(path)
}

fn realistic_ws_tls_config(port: u16, api_port: u16, cert: &LocalCert) -> Value {
    let mut stream = cert.server_stream("ws");
    stream["wsSettings"] = json!({"path": "/ws"});
    json!({
        "log": {"logLevel": "warning", "access": "none"},
        "stats": {},
        "policy": {
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true
            }
        },
        "api": {
            "tag": "api",
            "listen": format!("127.0.0.1:{api_port}"),
            "services": ["HandlerService", "StatsService"]
        },
        "inbounds": [{
            "tag": "vless-in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "users": [{"id": TEST_UUID, "email": "user@example.com"}]
            },
            "streamSettings": stream,
            "sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
        }],
        "outbounds": [
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "UseIP",
                    "firewall": [{"action": "allow"}]
                }
            },
            {"tag": "blocked", "protocol": "blackhole", "settings": {}}
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {"type": "field", "inboundTag": ["vless-in"], "outboundTag": "direct"},
                {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
            ]
        }
    })
}

#[tokio::test]
async fn xray_rs_run_test_accepts_real_xray_config_without_binding() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cert = LocalCert::generate()?;
    let rust = rust_binary_path()?;
    let go = upstream_binary();

    // Hold the port the inbound would bind to. A config test must not touch sockets.
    let held_tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let port = held_tcp.local_addr()?.port();
    let api_port = pick_free_port()?;
    let tls_ws = realistic_ws_tls_config(port, api_port, &cert);
    let path = write_json(&dir, "valid_ws_tls.json", &tls_ws)?;
    let args = vec![
        "run".to_owned(),
        "-test".to_owned(),
        "-c".to_owned(),
        path.display().to_string(),
    ];

    let output = run_cli(&rust, &args).await?;
    ensure_cli_ok(&output, "xray-rs run -test (TLS+WS config)")?;
    ensure!(
        output.stdout.contains("Configuration OK."),
        "xray-rs -test did not report OK\nstdout:\n{}\nstderr:\n{}",
        output.stdout,
        output.stderr
    );

    let go_output = run_cli(&go, &args).await?;
    ensure_cli_ok(&go_output, "upstream xray run -test (TLS+WS config)")?;
    ensure!(
        go_output.stdout.contains("Configuration OK."),
        "upstream -test did not report OK\nstdout:\n{}\nstderr:\n{}",
        go_output.stdout,
        go_output.stderr
    );
    drop(held_tcp);

    let held_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let kcp_port = held_udp.local_addr()?.port();
    let (kcp_server, _) = mkcp_streams(Some("validation-only-seed"));
    let mut input = inbound(
        "vless",
        kcp_port,
        json!({"users": [{"id": TEST_UUID}], "decryption": "none"}),
    );
    input["streamSettings"] = kcp_server;
    let kcp_cfg = config(input, freedom());
    let path = write_json(&dir, "valid_kcp.json", &kcp_cfg)?;
    let args = vec![
        "run".to_owned(),
        "-test".to_owned(),
        "-c".to_owned(),
        path.display().to_string(),
    ];
    let output = run_cli(&rust, &args).await?;
    ensure_cli_ok(&output, "xray-rs run -test (mKCP config)")?;
    ensure!(
        output.stdout.contains("Configuration OK."),
        "xray-rs -test did not report OK for mKCP\nstdout:\n{}\nstderr:\n{}",
        output.stdout,
        output.stderr
    );
    drop(held_udp);
    Ok(())
}

fn invalid_case(valid_uuid: &str) -> Value {
    json!({
        "inbounds": [{
            "tag": "bad",
            "listen": "127.0.0.1",
            "port": 0,
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "users": [{"id": valid_uuid}]
            }
        }],
        "outbounds": [{"tag": "out", "protocol": "freedom", "settings": {}}]
    })
}

#[tokio::test]
async fn xray_rs_run_test_rejects_invalid_configs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let rust = rust_binary_path()?;

    let mut unknown_protocol = invalid_case(TEST_UUID);
    unknown_protocol["inbounds"][0]["protocol"] = json!("not-a-protocol");

    let mut unknown_network = invalid_case(TEST_UUID);
    unknown_network["inbounds"][0]["streamSettings"] = json!({"network": "not-a-network"});

    let mut bad_reality = invalid_case(TEST_UUID);
    bad_reality["inbounds"][0]["streamSettings"] = json!({
        "network": "raw",
        "security": "reality",
        "realitySettings": {
            "dest": "127.0.0.1:443",
            "type": "tcp",
            "serverNames": ["localhost"],
            "privateKey": "not-a-valid-key",
            "shortIds": [""]
        }
    });

    let cases = [
        (
            "unknown_protocol.json",
            serde_json::to_string_pretty(&unknown_protocol)?,
        ),
        (
            "unknown_network.json",
            serde_json::to_string_pretty(&unknown_network)?,
        ),
        (
            "bad_reality.json",
            serde_json::to_string_pretty(&bad_reality)?,
        ),
        ("malformed.json", "{\"inbounds\": [".to_owned()),
    ];

    for (name, content) in cases {
        let path = dir.path().join(name);
        std::fs::write(&path, content)?;
        let output = run_cli(
            &rust,
            &[
                "run".to_owned(),
                "-test".to_owned(),
                "-c".to_owned(),
                path.display().to_string(),
            ],
        )
        .await?;
        ensure!(
            !output.success,
            "{name} was accepted by xray-rs -test\nstdout:\n{}\nstderr:\n{}",
            output.stdout,
            output.stderr
        );
        ensure!(
            !output.stdout.contains("Configuration OK."),
            "{name} printed Configuration OK despite failing\nstdout:\n{}\nstderr:\n{}",
            output.stdout,
            output.stderr
        );
        ensure!(
            output.stdout.contains("Failed to start:"),
            "{name} exited with failure but produced no Go-matching stdout diagnostic\nstdout:\n{}\nstderr:\n{}",
            output.stdout,
            output.stderr
        );
    }
    Ok(())
}
