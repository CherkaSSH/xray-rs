//! Xray-core v26.12.22 parity checks, including real Go binary interoperability.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    process::Command,
    task::JoinHandle,
    time::{sleep, timeout},
};
use xray_tests::{
    config_builders::{LocalCert, ProxyPair, TEST_UUID, config, freedom, inbound, outbound},
    harness::{
        IO_TIMEOUT, Roles, RunningPair, RustInstanceHandle, START_TIMEOUT, UpstreamXrayProcess,
        assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip, loopback, pick_free_port, rust_binary,
        upstream_binary,
    },
    mock_servers::{MockTcpServer, MockUdpServer, XOR_KEY},
};

struct TestCert(rcgen::CertifiedKey);

impl TestCert {
    fn generate(names: &[&str]) -> Result<Self> {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        Ok(Self(rcgen::generate_simple_self_signed(names)?))
    }

    fn pin(&self) -> String {
        hex::encode(Sha256::digest(self.0.cert.der()))
    }

    fn server_stream(&self, network: &str) -> Value {
        json!({
            "network": network,
            "security": "tls",
            "tlsSettings": {
                "certificates": [{
                    "certificate": self.0.cert.pem().lines().collect::<Vec<_>>(),
                    "key": self.0.key_pair.serialize_pem().lines().collect::<Vec<_>>(),
                }],
            },
        })
    }

    fn client_stream(&self, network: &str, server_name: &str) -> Value {
        json!({
            "network": network,
            "security": "tls",
            "tlsSettings": {
                "serverName": server_name,
                "pinnedPeerCertSha256": self.pin(),
            },
        })
    }
}

enum TestPeer {
    Rust(RustInstanceHandle),
    Go(UpstreamXrayProcess),
}

impl TestPeer {
    fn logs(&self) -> String {
        match self {
            Self::Rust(handle) => handle.logs(),
            Self::Go(process) => process.logs(),
        }
    }

    async fn shutdown(self) -> Result<()> {
        match self {
            Self::Rust(handle) => handle.shutdown().await,
            Self::Go(_) => Ok(()),
        }
    }
}

async fn start_test_peer(rust: bool, embedded: bool, config: &Value) -> Result<TestPeer> {
    if rust {
        let handle = if embedded {
            RustInstanceHandle::start(config).await?
        } else {
            RustInstanceHandle::subprocess(config).await?
        };
        Ok(TestPeer::Rust(handle))
    } else {
        UpstreamXrayProcess::start(config).await.map(TestPeer::Go)
    }
}

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(45);
const ALL_ROLES: [Roles; 3] = [Roles::RustBoth, Roles::RustServer, Roles::RustClient];

fn role_name(roles: Roles) -> &'static str {
    match roles {
        Roles::RustBoth => "RustBoth",
        Roles::RustClient => "GoServerRustClient",
        Roles::RustServer => "RustServerGoClient",
    }
}

fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| ((i as u32).wrapping_mul(37).wrapping_add(u32::from(seed))) as u8)
        .collect()
}

struct CliOutput {
    success: bool,
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

async fn run_cli(binary: &Path, args: &[String]) -> Result<CliOutput> {
    let output = timeout(
        IO_TIMEOUT,
        Command::new(binary)
            .args(args)
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .with_context(|| format!("{} {} timed out", binary.display(), args.join(" ")))??;
    Ok(CliOutput {
        success: output.status.success(),
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn write_json(dir: &TempDir, name: &str, value: &Value) -> Result<PathBuf> {
    let path = dir.path().join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(value)?)?;
    Ok(path)
}

async fn test_args(path: &Path) -> Vec<String> {
    vec![
        "run".to_owned(),
        "-test".to_owned(),
        "-c".to_owned(),
        path.display().to_string(),
    ]
}

async fn run_roles_tcp(pair: &ProxyPair, data: &[u8]) -> Result<()> {
    let mut failures = Vec::new();
    for roles in ALL_ROLES {
        let label = role_name(roles);
        let result = timeout(
            SCENARIO_TIMEOUT,
            xray_tests::harness::run_tcp_pair(roles, pair, data),
        )
        .await
        .with_context(|| format!("{label} TCP timed out"))
        .and_then(|result| result.with_context(|| format!("{label} TCP")));
        if let Err(error) = result {
            failures.push(format!("{error:#}"));
        }
    }
    ensure!(
        failures.is_empty(),
        "TCP failures:\n{}",
        failures.join("\n---\n")
    );
    Ok(())
}

async fn run_roles_udp(pair: &ProxyPair, data: &[u8]) -> Result<()> {
    let mut failures = Vec::new();
    for roles in ALL_ROLES {
        let label = role_name(roles);
        let result = timeout(
            SCENARIO_TIMEOUT,
            xray_tests::harness::run_udp_pair(roles, pair, data),
        )
        .await
        .with_context(|| format!("{label} UDP timed out"))
        .and_then(|result| result.with_context(|| format!("{label} UDP")));
        if let Err(error) = result {
            failures.push(format!("{error:#}"));
        }
    }
    ensure!(
        failures.is_empty(),
        "UDP failures:\n{}",
        failures.join("\n---\n")
    );
    Ok(())
}

fn set_vless_mode(text: &str, mode: &str) -> String {
    let mut parts: Vec<&str> = text.split('.').collect();
    assert!(parts.len() >= 4, "short VLESS encryption string {text}");
    parts[1] = mode;
    parts.join(".")
}

fn parse_vlessenc(stdout: &str) -> Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    let mut decryption: Option<String> = None;
    let mut encryption: Option<String> = None;
    for line in stdout.lines() {
        let line = line.trim();
        let extract = |prefix: &str| -> Option<String> {
            let rest = line.strip_prefix(prefix)?.trim();
            let quoted = rest.strip_prefix('"')?.strip_suffix('"')?;
            Some(quoted.to_owned())
        };
        if let Some(value) = extract("\"decryption\":") {
            decryption = Some(value);
        }
        if let Some(value) = extract("\"encryption\":") {
            encryption = Some(value);
        }
        if decryption.is_some() && encryption.is_some() {
            let d = decryption.take().unwrap();
            let e = encryption.take().unwrap();
            pairs.push((d, e));
        }
    }
    ensure!(!pairs.is_empty(), "no vlessenc decryption/encryption pairs");
    Ok(pairs)
}

async fn go_vlessenc_pairs() -> Result<Vec<(String, String)>> {
    let output = run_cli(&upstream_binary(), &["vlessenc".to_owned()]).await?;
    ensure!(
        output.success,
        "upstream vlessenc failed\nstdout:\n{}\nstderr:\n{}",
        output.stdout,
        output.stderr
    );
    parse_vlessenc(&output.stdout)
}

fn vless_encryption_pair(decryption: &str, encryption: &str) -> ProxyPair {
    ProxyPair::new(
        "vless",
        json!({
            "decryption": decryption,
            "users": [{"id": TEST_UUID, "email": "user@example.com"}],
        }),
        json!({"id": TEST_UUID, "encryption": encryption}),
    )
}

// ---------------------------------------------------------------------------
// 1. VLESS mlkem768x25519plus encryption and key-generation CLIs
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vlessenc_and_mlkem768_cli_parity() -> Result<()> {
    let rust = rust_binary()?;
    let go = upstream_binary();

    // Deterministic ML-KEM-768 generation must match upstream byte-for-byte.
    let seed =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let args = vec!["mlkem768".to_owned(), "-i".to_owned(), seed.to_owned()];
    let go_out = run_cli(&go, &args).await?;
    ensure!(
        go_out.success,
        "go mlkem768 failed\nstdout:\n{}\nstderr:\n{}",
        go_out.stdout,
        go_out.stderr
    );
    let rust_out = run_cli(&rust, &args).await?;
    ensure!(
        rust_out.success,
        "xray-rs mlkem768 failed\nstdout:\n{}\nstderr:\n{}",
        rust_out.stdout,
        rust_out.stderr
    );
    ensure!(
        rust_out.stdout == go_out.stdout,
        "mlkem768 deterministic output differs\nGo:\n{}\nRust:\n{}",
        go_out.stdout,
        rust_out.stdout
    );
    ensure!(
        rust_out
            .stdout
            .lines()
            .any(|l| l == format!("Seed: {seed}")),
        "mlkem768 did not echo seed: {}",
        rust_out.stdout
    );

    // Random generation produces valid base64url sizes on both binaries.
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    for (label, binary) in [("go", &go), ("rust", &rust)] {
        let out = run_cli(binary, &["mlkem768".to_owned()]).await?;
        ensure!(
            out.success,
            "{label} mlkem768 failed\nstdout:\n{}\nstderr:\n{}",
            out.stdout,
            out.stderr
        );
        let seed = out
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("Seed: "))
            .context("missing Seed line")?;
        let client = out
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("Client: "))
            .context("missing Client line")?;
        let hash = out
            .stdout
            .lines()
            .find_map(|l| l.strip_prefix("Hash32: "))
            .context("missing Hash32 line")?;
        ensure!(
            URL_SAFE_NO_PAD.decode(seed)?.len() == 64,
            "{label} seed has wrong length"
        );
        ensure!(
            URL_SAFE_NO_PAD.decode(client)?.len() == 1184,
            "{label} client key has wrong length"
        );
        ensure!(
            URL_SAFE_NO_PAD.decode(hash)?.len() == 32,
            "{label} hash has wrong length"
        );
    }

    // vlessenc prints the two authentication variants on both binaries.
    for (label, binary) in [("go", &go), ("rust", &rust)] {
        let out = run_cli(binary, &["vlessenc".to_owned()]).await?;
        ensure!(
            out.success,
            "{label} vlessenc failed\nstdout:\n{}\nstderr:\n{}",
            out.stdout,
            out.stderr
        );
        let pairs = parse_vlessenc(&out.stdout)?;
        ensure!(
            pairs.len() == 2,
            "{label} vlessenc should print X25519 and ML-KEM-768 blocks, got {}",
            pairs.len()
        );
        for (decryption, encryption) in pairs {
            ensure!(decryption.starts_with("mlkem768x25519plus.native.600s."));
            ensure!(encryption.starts_with("mlkem768x25519plus.native.0rtt."));
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_encryption_pq_native_all_roles() -> Result<()> {
    let pairs = go_vlessenc_pairs().await?;
    let (_decryption_x25519, _encryption_x25519) = &pairs[0];
    let (decryption, encryption) = &pairs[1];
    let pair = vless_encryption_pair(decryption, encryption);
    run_roles_tcp(&pair, &payload(24 * 1024, 1)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_encryption_modes_and_x25519_roundtrip() -> Result<()> {
    let rust = rust_binary()?;
    let out = run_cli(&rust, &["vlessenc".to_owned()]).await?;
    ensure!(out.success, "xray-rs vlessenc failed: {}", out.stderr);
    let pairs = parse_vlessenc(&out.stdout)?;
    let (dec_x25519, enc_x25519) = &pairs[0];
    let (dec_pq, enc_pq) = &pairs[1];

    // X25519 authentication block.
    let x25519_pair = vless_encryption_pair(dec_x25519, enc_x25519);
    run_roles_tcp(&x25519_pair, &payload(8 * 1024, 2)).await?;

    // xorpub and random modes are valid for both authentication blocks.
    for mode in ["xorpub", "random"] {
        let decryption = set_vless_mode(dec_pq, mode);
        let encryption = set_vless_mode(enc_pq, mode);
        let pair = vless_encryption_pair(&decryption, &encryption);
        for roles in ALL_ROLES {
            let label = role_name(roles);
            timeout(
                SCENARIO_TIMEOUT,
                xray_tests::harness::run_tcp_pair(roles, &pair, &payload(8 * 1024, 3)),
            )
            .await
            .with_context(|| format!("{label} {mode} timed out"))?
            .with_context(|| format!("{label} {mode}"))?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 2. Finalmask TCP masks and mKCP salamander
// ---------------------------------------------------------------------------

fn finalmask_pair(stream: Value) -> ProxyPair {
    ProxyPair::vless(TEST_UUID).with_streams(stream.clone(), stream)
}

fn tcp_finalmask_stream(mask: Value) -> Value {
    json!({
        "network": "raw",
        "security": "none",
        "finalmask": {"tcp": [mask]},
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalmask_fragment_tcp_all_roles() -> Result<()> {
    let stream = tcp_finalmask_stream(json!({
        "type": "fragment",
        "settings": {"packets": "", "length": "8-16", "delay": "0-0"},
    }));
    let pair = finalmask_pair(stream);
    run_roles_tcp(&pair, &payload(16 * 1024, 4)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalmask_header_custom_tcp_all_roles() -> Result<()> {
    let stream = tcp_finalmask_stream(json!({
        "type": "header-custom",
        "settings": {
            "clients": [[{"type": "str", "packet": "C"}]],
            "servers": [[{"type": "str", "packet": "S"}]],
            "errors": [],
        },
    }));
    let pair = finalmask_pair(stream);
    run_roles_tcp(&pair, &payload(8 * 1024, 5)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalmask_sudoku_tcp_all_roles() -> Result<()> {
    let stream = tcp_finalmask_stream(json!({
        "type": "sudoku",
        "settings": {"password": "interop-sudoku-password", "ascii": "prefer_ascii"},
    }));
    let pair = finalmask_pair(stream);
    run_roles_tcp(&pair, &payload(8 * 1024, 6)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalmask_proxy_protocol_v1_v2_rust_both() -> Result<()> {
    for version in [1u32, 2] {
        let stream = tcp_finalmask_stream(json!({
            "type": "proxy-protocol",
            "settings": {"version": version},
        }));
        let pair = finalmask_pair(stream);
        timeout(
            SCENARIO_TIMEOUT,
            xray_tests::harness::run_tcp_pair(Roles::RustBoth, &pair, &payload(8 * 1024, 7)),
        )
        .await
        .with_context(|| format!("proxy-protocol v{version} timed out"))?
        .with_context(|| format!("proxy-protocol v{version}"))?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalmask_xmc_tcp_rust_both() -> Result<()> {
    let stream = tcp_finalmask_stream(json!({
        "type": "xmc",
        "settings": {
            "password": "xmc-interop-password",
            "hostname": "mc.example.com",
            "noPadding": true,
            "profiles": [{
                "username": "Player",
                "uuid": "00000000-0000-0000-0000-000000000001",
                "texturesValue": "dGV4dHVyZXM=",
                "texturesSignature": "c2lnbmF0dXJl",
            }],
        },
    }));
    let pair = finalmask_pair(stream);
    timeout(
        SCENARIO_TIMEOUT,
        xray_tests::harness::run_tcp_pair(Roles::RustBoth, &pair, &payload(8 * 1024, 8)),
    )
    .await
    .context("xmc TCP timed out")?
    .context("xmc TCP")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finalmask_salamander_mkcp_all_roles() -> Result<()> {
    let stream = json!({
        "network": "mkcp",
        "security": "none",
        "kcpSettings": {
            "mtu": 1350,
            "tti": 50,
            "uplinkCapacity": 5,
            "downlinkCapacity": 20,
            "cwndMultiplier": 1,
            "maxSendingWindow": 2_097_152,
        },
        "finalmask": {
            "udp": [{"type": "salamander", "settings": {"password": "salamander-secret"}}]
        },
    });
    let pair = finalmask_pair(stream);
    run_roles_tcp(&pair, &payload(8 * 1024, 9)).await
}

// ---------------------------------------------------------------------------
// 3. Hysteria v2 proxy
// ---------------------------------------------------------------------------

fn hysteria_pair(cert: &LocalCert) -> ProxyPair {
    let mut server_stream = cert.server_stream("hysteria");
    server_stream["hysteriaSettings"] = json!({"version": 2, "auth": "hysteria-secret"});
    let mut client_stream = cert.client_stream("hysteria");
    client_stream["hysteriaSettings"] = json!({"version": 2, "auth": "hysteria-secret"});
    ProxyPair::new(
        "hysteria",
        json!({
            "version": 2,
            "users": [{"auth": "hysteria-secret", "email": "hysteria@example.com", "level": 0}],
        }),
        json!({"version": 2}),
    )
    .with_streams(server_stream, client_stream)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria_v2_tcp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = hysteria_pair(&cert);
    run_roles_tcp(&pair, &payload(16 * 1024, 10)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria_v2_udp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = hysteria_pair(&cert);
    run_roles_udp(&pair, &payload(1024, 11)).await
}

// ---------------------------------------------------------------------------
// 4. XHTTP HTTP/3
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_h3_tcp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let mut server = cert.server_stream("xhttp");
    server["tlsSettings"]["alpn"] = json!(["h3"]);
    server["xhttpSettings"] = json!({"path": "/h3-parity", "mode": "auto"});
    let mut client = cert.client_stream("xhttp");
    client["tlsSettings"]["alpn"] = json!(["h3"]);
    client["xhttpSettings"] = json!({"path": "/h3-parity", "mode": "auto"});
    let pair = ProxyPair::vless(TEST_UUID).with_streams(server, client);
    run_roles_tcp(&pair, &payload(16 * 1024, 12)).await
}

// ---------------------------------------------------------------------------
// 5. MASQUE (CONNECT-IP)
// ---------------------------------------------------------------------------

fn masque_pair(cert: &LocalCert, h3: bool) -> ProxyPair {
    let alpn = if h3 { json!(["h3"]) } else { json!(["h2"]) };
    let mut server = cert.server_stream("masque");
    server["tlsSettings"]["alpn"] = alpn.clone();
    server["masqueSettings"] = json!({"path": "/masque"});
    let mut client = cert.client_stream("masque");
    client["tlsSettings"]["alpn"] = alpn;
    client["masqueSettings"] = json!({
        "path": "/masque",
        "user": "u@example.com",
        "pass": "secret",
    });
    ProxyPair::new(
        "masque",
        json!({
            "users": [{"email": "u@example.com", "pass": "secret"}],
            "address": ["10.0.0.1/24", "fd00::1/64"],
        }),
        json!({}),
    )
    .with_streams(server, client)
}

async fn run_masque_role(roles: Roles, pair: &ProxyPair, network: &str, data: &[u8]) -> Result<()> {
    let rust_both = roles == Roles::RustBoth;
    let tcp_origin = if network == "tcp" {
        Some(MockTcpServer::xor().await?)
    } else {
        None
    };
    let udp_origin = if network == "udp" {
        Some(MockUdpServer::xor().await?)
    } else {
        None
    };
    let origin_addr = match (&tcp_origin, &udp_origin) {
        (Some(origin), _) => origin.addr(),
        (_, Some(origin)) => origin.addr(),
        _ => bail!("invalid MASQUE network {network}"),
    };
    let server_port = pick_free_port()?;
    let mut server_cfg = pair.server_config(server_port);
    // The Go userspace stack drops loopback packets by design, so target a
    // documentation address and redirect it at the server freedom outbound.
    server_cfg["outbounds"][0]["settings"]["redirect"] = json!(origin_addr.to_string());
    let server = start_test_peer(
        rust_both || roles == Roles::RustServer,
        rust_both,
        &server_cfg,
    )
    .await
    .context("starting server")?;
    let client_port = pick_free_port()?;
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), origin_addr.port());
    let client_cfg = pair.client_config(client_port, server_port, target, network);
    let client = match start_test_peer(
        rust_both || roles == Roles::RustClient,
        rust_both,
        &client_cfg,
    )
    .await
    {
        Ok(client) => client,
        Err(error) => {
            let logs = server.logs();
            let _ = server.shutdown().await;
            return Err(error).with_context(|| format!("starting client; server log:\n{logs}"));
        }
    };
    let result = if network == "tcp" {
        timeout(
            IO_TIMEOUT,
            assert_tcp_xor_roundtrip(loopback(client_port), data),
        )
        .await
        .context("MASQUE TCP timed out")
        .and_then(|result| result)
    } else {
        timeout(
            IO_TIMEOUT,
            assert_udp_xor_roundtrip(loopback(client_port), data),
        )
        .await
        .context("MASQUE UDP timed out")
        .and_then(|result| result)
    };
    let logs = format!(
        "client log:\n{}\nserver log:\n{}",
        client.logs(),
        server.logs()
    );
    let client_shutdown = client.shutdown().await;
    let server_shutdown = server.shutdown().await;
    timeout(SCENARIO_TIMEOUT, async {
        result
            .with_context(|| format!("{} MASQUE {network}\n{logs}", role_name(roles)))
            .and(client_shutdown)
            .and(server_shutdown)
    })
    .await
    .context("MASQUE shutdown timed out")?
}

async fn run_masque_all_roles(pair: &ProxyPair, network: &str, data: &[u8]) -> Result<()> {
    let mut failures = Vec::new();
    for roles in ALL_ROLES {
        if let Err(error) = run_masque_role(roles, pair, network, data).await {
            failures.push(format!("{error:#}"));
        }
    }
    ensure!(
        failures.is_empty(),
        "MASQUE {network} failures:\n{}",
        failures.join("\n---\n")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_http2_tcp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = masque_pair(&cert, false);
    run_masque_all_roles(&pair, "tcp", &payload(8 * 1024, 13)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_http2_udp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = masque_pair(&cert, false);
    run_masque_all_roles(&pair, "udp", &payload(1024, 14)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_http3_tcp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = masque_pair(&cert, true);
    run_masque_all_roles(&pair, "tcp", &payload(8 * 1024, 15)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_http3_udp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = masque_pair(&cert, true);
    run_masque_all_roles(&pair, "udp", &payload(1024, 16)).await
}

// ---------------------------------------------------------------------------
// 6. XDrive local backend
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xdrive_local_tcp_all_roles() -> Result<()> {
    let pairs = go_vlessenc_pairs().await?;
    let (decryption, encryption) = &pairs[1];
    let dir = tempfile::tempdir()?;
    let stream = json!({
        "network": "xdrive",
        "security": "none",
        "xdriveSettings": {
            "service": "local",
            "remoteFolder": dir.path().to_string_lossy(),
            "segmentBytes": 2048,
            "flushIntervalMs": 5,
            "pollIntervalMs": 5,
            "maxPollIntervalMs": 20,
            "sessionTtlSeconds": 30,
            "holeTimeoutMs": 200,
        },
    });
    let pair = ProxyPair::new(
        "vless",
        json!({
            "decryption": decryption,
            "users": [{"id": TEST_UUID, "email": "xdrive@example.com"}],
        }),
        json!({
            "id": TEST_UUID,
            "encryption": encryption,
            "multiplex": {"maxInnerConns": 8},
        }),
    )
    .with_streams(stream.clone(), stream);
    run_roles_tcp(&pair, &payload(16 * 1024, 17)).await
}

// ---------------------------------------------------------------------------
// 7. TLS extras: allowInsecure, pin mismatch, ECH CLI
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_insecure_rejected_by_go_and_rust_test_cli() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut cfg = config(
        inbound("socks", pick_free_port()?, json!({"auth": "noauth"})),
        freedom(),
    );
    let mut ob = outbound(
        "vless",
        json!({
            "address": "127.0.0.1",
            "port": 443,
            "id": TEST_UUID,
            "encryption": "none",
        }),
    );
    ob["streamSettings"] = json!({
        "network": "raw",
        "security": "tls",
        "tlsSettings": {"serverName": "localhost", "allowInsecure": true},
    });
    cfg["outbounds"] = json!([ob]);
    let path = write_json(&dir, "allow_insecure.json", &cfg)?;
    let args = test_args(&path).await;

    for (label, binary) in [("xray-rs", rust_binary()?), ("go", upstream_binary())] {
        let output = run_cli(&binary, &args).await?;
        ensure!(
            !output.success && output.code == Some(23),
            "{label} -test accepted allowInsecure (code {:?})\nstdout:\n{}\nstderr:\n{}",
            output.code,
            output.stdout,
            output.stderr
        );
        ensure!(
            !output.stdout.contains("Configuration OK."),
            "{label} printed Configuration OK for allowInsecure"
        );
        ensure!(
            output.stdout.contains("Failed to start:"),
            "{label} missing Failed to start line\nstdout:\n{}\nstderr:\n{}",
            output.stdout,
            output.stderr
        );
        ensure!(
            format!("{}{}", output.stdout, output.stderr).contains("allowInsecure"),
            "{label} diagnostic did not mention allowInsecure\nstdout:\n{}\nstderr:\n{}",
            output.stdout,
            output.stderr
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pinned_peer_cert_mismatch_fails_closed() -> Result<()> {
    let cert = LocalCert::generate()?;
    let server = cert.server_stream("raw");
    let mut client = cert.client_stream("raw");
    client["tlsSettings"]["pinnedPeerCertSha256"] = json!("00".repeat(32));
    let pair = ProxyPair::vless(TEST_UUID).with_streams(server, client);
    let data = payload(512, 18);

    for roles in ALL_ROLES {
        let origin = MockTcpServer::xor().await?;
        let (peers, addr) = timeout(
            SCENARIO_TIMEOUT,
            RunningPair::forward(roles, &pair, origin.addr(), "tcp"),
        )
        .await
        .with_context(|| format!("{} startup timed out", role_name(roles)))?
        .with_context(|| format!("{} startup", role_name(roles)))?;
        let attempt = timeout(Duration::from_secs(5), async {
            let mut stream = TcpStream::connect(addr).await?;
            stream.write_all(&data).await?;
            stream.flush().await?;
            let mut reply = vec![0u8; data.len() + 1];
            match stream.read(&mut reply).await {
                Ok(0) | Err(_) => Ok(()),
                Ok(n) => bail!(
                    "received {n} bytes despite pinned cert mismatch: {:02x?}",
                    &reply[..n]
                ),
            }
        })
        .await;
        let result = match attempt {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(error).context("connection error"),
            Err(_) => bail!("connection stayed open after pinned certificate mismatch"),
        };
        let logs = peers.logs();
        let shutdown = peers.shutdown().await;
        result
            .with_context(|| format!("{} logs:\n{logs}", role_name(roles)))
            .and(shutdown)?;
    }
    Ok(())
}

fn parse_ech_base64(stdout: &str) -> Result<(String, String)> {
    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    let config_at = lines
        .iter()
        .position(|l| l.starts_with("ECH config list:"))
        .context("missing ECH config list header")?;
    let keys_at = lines
        .iter()
        .position(|l| l.starts_with("ECH server keys:"))
        .context("missing ECH server keys header")?;
    let config = lines
        .get(config_at + 1)
        .filter(|l| !l.is_empty())
        .context("missing ECH config list value")?
        .to_string();
    let keys = lines
        .get(keys_at + 1)
        .filter(|l| !l.is_empty())
        .context("missing ECH server keys value")?
        .to_string();
    Ok((config, keys))
}

fn extract_pem_block<'a>(text: &'a str, label: &str) -> Result<&'a str> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text
        .find(&begin)
        .with_context(|| format!("missing {begin}"))?;
    let tail = &text[start..];
    let end_at = tail.find(&end).with_context(|| format!("missing {end}"))?;
    Ok(&tail[..end_at + end.len()])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_ech_cli_and_configs_accepted() -> Result<()> {
    let rust = rust_binary()?;
    let go = upstream_binary();

    // Base64 output and restore on both CLIs.
    let go_b64 = run_cli(
        &go,
        &[
            "tls".into(),
            "ech".into(),
            "--serverName".into(),
            "example.com".into(),
        ],
    )
    .await?;
    ensure!(
        go_b64.success,
        "go tls ech failed\nstdout:\n{}\nstderr:\n{}",
        go_b64.stdout,
        go_b64.stderr
    );
    let (go_config, go_keys) = parse_ech_base64(&go_b64.stdout)?;

    let rust_b64 = run_cli(
        &rust,
        &[
            "tls".into(),
            "ech".into(),
            "--serverName".into(),
            "example.com".into(),
        ],
    )
    .await?;
    ensure!(
        rust_b64.success,
        "xray-rs tls ech failed\nstdout:\n{}\nstderr:\n{}",
        rust_b64.stdout,
        rust_b64.stderr
    );
    let (rust_config, rust_keys) = parse_ech_base64(&rust_b64.stdout)?;

    let restore = run_cli(
        &rust,
        &["tls".into(), "ech".into(), "-i".into(), rust_keys.clone()],
    )
    .await?;
    ensure!(
        restore.success,
        "xray-rs tls ech -i failed\nstdout:\n{}\nstderr:\n{}",
        restore.stdout,
        restore.stderr
    );
    ensure!(
        parse_ech_base64(&restore.stdout)?.0 == rust_config,
        "xray-rs tls ech -i did not restore the same ECH config list"
    );

    // PEM output on both CLIs must be valid and accepted by xray-rs runtime.
    let go_pem = run_cli(
        &go,
        &[
            "tls".into(),
            "ech".into(),
            "--serverName".into(),
            "example.com".into(),
            "--pem".into(),
        ],
    )
    .await?;
    ensure!(
        go_pem.success,
        "go tls ech --pem failed\nstdout:\n{}\nstderr:\n{}",
        go_pem.stdout,
        go_pem.stderr
    );
    let go_pem_keys = extract_pem_block(&go_pem.stdout, "ECH KEYS")?.to_owned();
    let go_pem_configs = extract_pem_block(&go_pem.stdout, "ECH CONFIGS")?.to_owned();
    let rust_pem = run_cli(
        &rust,
        &[
            "tls".into(),
            "ech".into(),
            "--serverName".into(),
            "example.com".into(),
            "--pem".into(),
        ],
    )
    .await?;
    ensure!(
        rust_pem.success,
        "xray-rs tls ech --pem failed\nstdout:\n{}\nstderr:\n{}",
        rust_pem.stdout,
        rust_pem.stderr
    );
    extract_pem_block(&rust_pem.stdout, "ECH CONFIGS")?;
    extract_pem_block(&rust_pem.stdout, "ECH KEYS")?;

    // -test accepts base64 and PEM ECH configs in both server and client TLS settings.
    let cert = TestCert::generate(&["example.com", "localhost"])?;
    let dir = tempfile::tempdir()?;
    for (name, keys, configs) in [
        ("ech_base64.json", go_keys.clone(), go_config.clone()),
        ("ech_pem.json", go_pem_keys.clone(), go_pem_configs.clone()),
        ("ech_rust_b64.json", rust_keys.clone(), rust_config.clone()),
    ] {
        let mut inbound_cfg = inbound(
            "vless",
            pick_free_port()?,
            json!({"decryption": "none", "users": [{"id": TEST_UUID}]}),
        );
        let mut server_stream = cert.server_stream("raw");
        server_stream["tlsSettings"]["echServerKeys"] = json!(keys);
        inbound_cfg["streamSettings"] = server_stream;
        let mut cfg = config(inbound_cfg, freedom());
        let mut ob = outbound(
            "vless",
            json!({
                "address": "127.0.0.1",
                "port": 443,
                "id": TEST_UUID,
                "encryption": "none",
            }),
        );
        let mut client_stream = cert.client_stream("raw", "example.com");
        client_stream["tlsSettings"]["echConfigList"] = json!(configs);
        ob["streamSettings"] = client_stream;
        cfg["outbounds"] = json!([ob]);
        let path = write_json(&dir, name, &cfg)?;
        let args = test_args(&path).await;
        let output = run_cli(&rust, &args).await?;
        ensure!(
            output.success && output.stdout.contains("Configuration OK."),
            "xray-rs -test rejected {name} ECH config\nstdout:\n{}\nstderr:\n{}",
            output.stdout,
            output.stderr
        );
    }

    // Real Rust↔Rust ECH handshake using PEM server keys + PEM config list.
    let mut server_stream = cert.server_stream("raw");
    server_stream["tlsSettings"]["echServerKeys"] = json!(go_pem_keys);
    let mut client_stream = cert.client_stream("raw", "example.com");
    client_stream["tlsSettings"]["echConfigList"] = json!(go_pem_configs);
    let pair = ProxyPair::vless(TEST_UUID).with_streams(server_stream, client_stream);
    timeout(
        SCENARIO_TIMEOUT,
        xray_tests::harness::run_tcp_pair(Roles::RustBoth, &pair, &payload(8 * 1024, 19)),
    )
    .await
    .context("RustBoth ECH roundtrip timed out")?
    .context("RustBoth ECH roundtrip")?;

    // Real Go↔Rust ECH handshake using base64 keys and base64 config list.
    let mut server_stream = cert.server_stream("raw");
    server_stream["tlsSettings"]["echServerKeys"] = json!(go_keys);
    let mut client_stream = cert.client_stream("raw", "example.com");
    client_stream["tlsSettings"]["echConfigList"] = json!(go_config);
    let pair = ProxyPair::vless(TEST_UUID).with_streams(server_stream, client_stream);
    let mut failures = Vec::new();
    for roles in [Roles::RustServer, Roles::RustClient] {
        let result = timeout(
            SCENARIO_TIMEOUT,
            xray_tests::harness::run_tcp_pair(roles, &pair, &payload(8 * 1024, 20)),
        )
        .await
        .with_context(|| format!("{} ECH roundtrip timed out", role_name(roles)))
        .and_then(|result| result.with_context(|| format!("{} ECH roundtrip", role_name(roles))));
        if let Err(error) = result {
            failures.push(format!("{error:#}"));
        }
    }
    ensure!(
        failures.is_empty(),
        "ECH interop failures:\n{}",
        failures.join("\n---\n")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 8. Go-compatible access/error log format and -test CLI output
// ---------------------------------------------------------------------------

fn log_body(line: &str) -> &str {
    // Timestamp is "YYYY/MM/DD HH:MM:SS.ffffff " (two space-separated tokens).
    let mut parts = line.splitn(3, ' ');
    let _date = parts.next();
    let _time = parts.next();
    parts.next().unwrap_or(line)
}

async fn wait_for_file(path: &Path, needle: &str) -> Result<String> {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        if let Ok(text) = tokio::fs::read_to_string(path).await
            && text.contains(needle)
        {
            return Ok(text);
        }
        if tokio::time::Instant::now() >= deadline {
            let text = tokio::fs::read_to_string(path).await.unwrap_or_default();
            bail!(
                "timed out waiting for {needle:?} in {}\n{text}",
                path.display()
            );
        }
        sleep(Duration::from_millis(20)).await;
    }
}

fn vless_header(destination: SocketAddr) -> Vec<u8> {
    let id = uuid::Uuid::parse_str(TEST_UUID).expect("valid test UUID");
    let mut header = Vec::with_capacity(32);
    header.push(0); // version
    header.extend_from_slice(id.as_bytes());
    header.push(0); // addons length
    header.push(1); // TCP command
    header.extend_from_slice(&destination.port().to_be_bytes());
    match destination.ip() {
        IpAddr::V4(ip) => {
            header.push(1);
            header.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            header.push(2);
            header.extend_from_slice(&ip.octets());
        }
    }
    header
}

async fn vless_tcp_roundtrip(
    server: SocketAddr,
    destination: SocketAddr,
    data: &[u8],
) -> Result<()> {
    let mut stream = TcpStream::connect(server).await?;
    stream.write_all(&vless_header(destination)).await?;
    stream.flush().await?;
    let mut reply_header = [0u8; 2];
    stream.read_exact(&mut reply_header).await?;
    ensure!(
        reply_header == [0, 0],
        "unexpected VLESS response header {reply_header:?}"
    );
    stream.write_all(data).await?;
    stream.flush().await?;
    let mut reply = vec![0u8; data.len()];
    stream.read_exact(&mut reply).await?;
    for (index, (&sent, &got)) in data.iter().zip(&reply).enumerate() {
        ensure!(
            sent ^ XOR_KEY == got,
            "wrong XOR byte at {index}: expected {:02x}, got {:02x}",
            sent ^ XOR_KEY,
            got
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xray_rs_log_format_and_graceful_shutdown() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let access_path = dir.path().join("access.log");
    let error_path = dir.path().join("error.log");
    let port = pick_free_port()?;
    let origin = MockTcpServer::xor().await?;
    let cfg = json!({
        "log": {
            "logLevel": "debug",
            "access": access_path,
            "error": error_path,
            "dnsLog": true,
            "maskAddress": "half",
        },
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "vless",
            "settings": {
                "decryption": "none",
                "users": [{"id": TEST_UUID, "email": "user@example.com"}],
            },
        }],
        "outbounds": [{
            "tag": "out",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
    });
    let config_path = write_json(&dir, "log.json", &cfg)?;
    let mut child = Command::new(rust_binary()?)
        .args(["run", "-c"])
        .arg(&config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("spawning xray-rs log subprocess")?;

    wait_for_file(&error_path, "core: Xray 26.12.22 started").await?;

    // Accepted proxy request (valid VLESS UUID -> freedom -> XOR origin).
    let data = payload(512, 21);
    timeout(
        IO_TIMEOUT,
        vless_tcp_roundtrip(loopback(port), origin.addr(), &data),
    )
    .await
    .context("accepted VLESS request timed out")??;

    // Rejected bad-auth VLESS request.
    {
        let mut stream = TcpStream::connect(loopback(port)).await?;
        let mut bad = vec![0u8];
        bad.extend_from_slice(&[0xAA; 16]);
        bad.push(0);
        stream.write_all(&bad).await?;
        stream.flush().await?;
        let mut buf = [0u8; 1];
        let _ = timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
    }

    let access = wait_for_file(&access_path, "rejected").await?;

    // SIGTERM must flush "Logger closing" through the graceful shutdown path.
    let pid = child.id().context("xray-rs child has no pid")?;
    let status = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .await?;
    ensure!(status.success(), "kill -TERM failed with {status}");
    let exit = timeout(START_TIMEOUT, child.wait())
        .await
        .context("xray-rs did not exit after SIGTERM")??;
    ensure!(exit.success(), "xray-rs exited with {exit} after SIGTERM");
    let error = wait_for_file(&error_path, "Logger closing").await?;

    // Exact Go message shapes, with maskAddress: half applied to every address.
    let mut failures = Vec::new();
    let access_bodies: Vec<&str> = access
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(log_body)
        .collect();
    if access_bodies.len() < 2 {
        failures.push(format!(
            "expected accepted and rejected access lines, got:\n{access}"
        ));
    }
    let accepted_lines: Vec<&&str> = access_bodies
        .iter()
        .filter(|line| line.contains(" accepted "))
        .collect();
    if accepted_lines.len() != 1 {
        failures.push(format!(
            "expected exactly one accepted line, got {accepted_lines:?}"
        ));
    }
    if let Some(accepted) = accepted_lines.first() {
        if !accepted.starts_with("from 127.0.*.*:") {
            failures.push(format!(
                "accepted line is not masked at half IPv4: {accepted}"
            ));
        }
        if !(accepted.contains(&format!(
            " accepted tcp:127.0.*.*:{} ",
            origin.addr().port()
        )) || accepted.contains(&format!(" accepted tcp:127.0.*.*:{}", origin.addr().port())))
        {
            failures.push(format!(
                "accepted line missing masked destination or status: {accepted}"
            ));
        }
        if !accepted.contains("email: user@example.com") {
            failures.push(format!("accepted line missing email: {accepted}"));
        }
        if !accepted.contains("[in >> out]") {
            failures.push(format!(
                "accepted line missing Go default detour: {accepted}"
            ));
        }
    }
    let rejected_lines: Vec<&&str> = access_bodies
        .iter()
        .filter(|line| line.contains(" rejected "))
        .collect();
    if rejected_lines.len() != 1 {
        failures.push(format!(
            "expected exactly one rejected line, got {rejected_lines:?}"
        ));
    }
    if let Some(rejected) = rejected_lines.first() {
        if !rejected.starts_with("from 127.0.*.*:") {
            failures.push(format!(
                "rejected line is not masked at half IPv4: {rejected}"
            ));
        }
        if !rejected.contains("proxy/vless/encoding: invalid request user id:") {
            failures.push(format!("rejected line missing Go reason: {rejected}"));
        }
    }
    if access.contains("127.0.0.1") {
        failures.push("access log leaked an unmasked IPv4 address".into());
    }

    let error_bodies: Vec<&str> = error
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(log_body)
        .collect();
    for expected in [
        "[Debug] app/log: Logger started",
        "[Warning] core: Xray 26.12.22 started",
        "[Debug] app/log: Logger closing",
    ] {
        if !error_bodies.contains(&expected) {
            failures.push(format!("missing exact error log line {expected:?}"));
        }
    }
    let closing = error_bodies
        .iter()
        .position(|line| *line == "[Debug] app/log: Logger closing");
    let started = error_bodies
        .iter()
        .position(|line| *line == "[Warning] core: Xray 26.12.22 started");
    if !matches!((started, closing), (Some(start), Some(end)) if start < end) {
        failures.push("startup line must precede Logger closing".into());
    }
    ensure!(
        failures.is_empty(),
        "log format failures:\n{}\naccess:\n{access}\nerror:\n{error}",
        failures.join("\n")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn go_and_rust_run_test_exit_codes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let valid_cfg = config(
        inbound("socks", pick_free_port()?, json!({"auth": "noauth"})),
        freedom(),
    );
    let valid_path = write_json(&dir, "valid.json", &valid_cfg)?;
    let valid_args = test_args(&valid_path).await;

    let invalid_cfg = {
        let mut cfg = config(
            inbound("socks", pick_free_port()?, json!({"auth": "noauth"})),
            freedom(),
        );
        cfg["inbounds"][0]["protocol"] = json!("not-a-protocol");
        cfg
    };
    let invalid_path = write_json(&dir, "invalid.json", &invalid_cfg)?;
    let invalid_args = test_args(&invalid_path).await;

    for (label, binary) in [("xray-rs", rust_binary()?), ("go", upstream_binary())] {
        let valid = run_cli(&binary, &valid_args).await?;
        ensure!(
            valid.success && valid.code == Some(0),
            "{label} -test valid config: code {:?}\nstdout:\n{}\nstderr:\n{}",
            valid.code,
            valid.stdout,
            valid.stderr
        );
        ensure!(
            valid.stdout.contains("Configuration OK."),
            "{label} -test valid config missing Configuration OK.\nstdout:\n{}\nstderr:\n{}",
            valid.stdout,
            valid.stderr
        );

        let invalid = run_cli(&binary, &invalid_args).await?;
        ensure!(
            !invalid.success && invalid.code == Some(23),
            "{label} -test invalid config: code {:?}\nstdout:\n{}\nstderr:\n{}",
            invalid.code,
            invalid.stdout,
            invalid.stderr
        );
        ensure!(
            invalid.stdout.contains("Failed to start:"),
            "{label} -test invalid config missing Failed to start:\nstdout:\n{}\nstderr:\n{}",
            invalid.stdout,
            invalid.stderr
        );
        ensure!(
            !invalid.stdout.contains("Configuration OK."),
            "{label} -test invalid config printed Configuration OK."
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 9. Lua router and DNS scripts
// ---------------------------------------------------------------------------

struct MockDnsServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl MockDnsServer {
    async fn start(answer: Ipv4Addr) -> Result<Self> {
        let socket = UdpSocket::bind(loopback(0)).await?;
        let addr = socket.local_addr()?;
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                if n < 12 {
                    continue;
                }
                let mut at = 12usize;
                while at < n && buf[at] != 0 {
                    at += 1 + usize::from(buf[at]);
                }
                if at >= n {
                    continue;
                }
                at += 1;
                if at + 4 > n {
                    continue;
                }
                let qtype = u16::from_be_bytes([buf[at], buf[at + 1]]);
                let question = &buf[12..at + 4];
                let mut reply = Vec::with_capacity(12 + question.len() + 16);
                reply.extend_from_slice(&buf[0..2]);
                reply.extend_from_slice(&[0x81, 0x80]);
                reply.extend_from_slice(&[0, 1]);
                let answer_count: u16 = u16::from(qtype == 1);
                reply.extend_from_slice(&answer_count.to_be_bytes());
                reply.extend_from_slice(&[0, 0, 0, 0]);
                reply.extend_from_slice(question);
                if qtype == 1 {
                    reply.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
                    reply.extend_from_slice(&60u32.to_be_bytes());
                    reply.extend_from_slice(&[0, 4]);
                    reply.extend_from_slice(&answer.octets());
                }
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        Ok(Self { addr, task })
    }
}

impl Drop for MockDnsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(proxy))
        .await
        .context("SOCKS5 connect timed out")??;
    stream.write_all(&[5, 1, 0]).await?;
    let mut selected = [0u8; 2];
    stream.read_exact(&mut selected).await?;
    ensure!(
        selected == [5, 0],
        "SOCKS5 auth negotiation failed: {selected:?}"
    );
    let mut request = vec![5, 1, 0, 3];
    request.push(u8::try_from(host.len())?);
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    ensure!(
        head[0] == 5 && head[1] == 0,
        "SOCKS5 CONNECT rejected: {head:?}"
    );
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            usize::from(len[0])
        }
        other => bail!("unexpected SOCKS5 address type {other}"),
    };
    let mut tail = vec![0u8; skip + 2];
    stream.read_exact(&mut tail).await?;
    Ok(stream)
}

async fn assert_xor_stream(stream: &mut TcpStream, data: &[u8]) -> Result<()> {
    stream.write_all(data).await?;
    stream.flush().await?;
    let mut reply = vec![0u8; data.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
        .await
        .context("XOR reply timed out")??;
    for (index, (&sent, &got)) in data.iter().zip(&reply).enumerate() {
        ensure!(
            sent ^ XOR_KEY == got,
            "wrong XOR byte at {index}: expected {:02x}, got {:02x}",
            sent ^ XOR_KEY,
            got
        );
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lua_router_domain_routing_and_block() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let dns = MockDnsServer::start(Ipv4Addr::LOCALHOST).await?;
    let port = pick_free_port()?;
    let script = r#"
local router = require("xray.router")
function HandleRoute(ctx, inboundTag, sourcePort, targetPort, localPort, targetDomain, network, protocol, user, vlessRoute, skipDNSResolve)
    if targetDomain == "allowed.example" then
        return "out", "lua-allow", nil
    end
    if targetDomain == "blocked.example" then
        return "block", "lua-block", nil
    end
    return "out", nil, nil
end
"#;
    let cfg = json!({
        "log": {"logLevel": "warning", "access": "none"},
        "dns": {"servers": [{"address": "127.0.0.1", "port": dns.addr.port()}]},
        "routing": {"script": script},
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false},
        }],
        "outbounds": [
            {"tag": "out", "protocol": "freedom", "settings": {
                "domainStrategy": "UseIP",
                "firewall": [{"action": "allow"}],
            }},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
    });
    let instance = RustInstanceHandle::start(&cfg).await?;
    let data = payload(2048, 22);

    // Allowed domain reaches the origin through the Lua-selected freedom outbound.
    let mut stream =
        socks5_connect(loopback(port), "allowed.example", origin.addr().port()).await?;
    assert_xor_stream(&mut stream, &data).await?;
    drop(stream);

    // Blocked domain returns no data.
    let attempt = timeout(Duration::from_secs(5), async {
        let Ok(mut stream) =
            socks5_connect(loopback(port), "blocked.example", origin.addr().port()).await
        else {
            return Ok::<(), anyhow::Error>(());
        };
        let _ = stream.write_all(&data).await;
        let mut reply = [0u8; 1];
        match stream.read(&mut reply).await {
            Ok(0) | Err(_) => Ok(()),
            Ok(n) => bail!(
                "blackholed route returned {n} byte(s): {:02x?}",
                &reply[..n]
            ),
        }
    })
    .await;
    let result = match attempt {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(_) => bail!("blocked domain connection stayed open"),
    };
    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    result
        .with_context(|| format!("instance logs:\n{logs}"))
        .and(shutdown)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lua_dns_script_answers_allowed_domain() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let dns = MockDnsServer::start(Ipv4Addr::LOCALHOST).await?;
    let port = pick_free_port()?;
    let script = r#"
local dns = require("xray.dns")
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    if domain == "lua.example" and ipv4 then
        local ips, ttl, err = dns.Servers[1]:Query(domain, ipv4, ipv6, fake)
        if err then return nil, 0, err end
        return ips, 77, nil
    end
    return nil, 0, "blocked by lua dns"
end
"#;
    let cfg = json!({
        "log": {"logLevel": "warning", "access": "none"},
        "dns": {
            "servers": [{"address": "127.0.0.1", "port": dns.addr.port()}],
            "script": script,
        },
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false},
        }],
        "outbounds": [{
            "tag": "out",
            "protocol": "freedom",
            "settings": {
                "domainStrategy": "UseIP",
                "firewall": [{"action": "allow"}],
            },
        }],
    });
    let instance = RustInstanceHandle::start(&cfg).await?;
    let data = payload(1536, 23);

    let mut stream = socks5_connect(loopback(port), "lua.example", origin.addr().port()).await?;
    assert_xor_stream(&mut stream, &data).await?;
    drop(stream);

    let attempt = timeout(Duration::from_secs(5), async {
        let Ok(mut stream) =
            socks5_connect(loopback(port), "blocked.example", origin.addr().port()).await
        else {
            return Ok::<(), anyhow::Error>(());
        };
        let _ = stream.write_all(&data).await;
        let mut reply = [0u8; 1];
        match stream.read(&mut reply).await {
            Ok(0) | Err(_) => Ok(()),
            Ok(n) => bail!(
                "Lua DNS blocked domain returned {n} byte(s): {:02x?}",
                &reply[..n]
            ),
        }
    })
    .await;
    let result = match attempt {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(_) => bail!("blocked DNS domain connection stayed open"),
    };
    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    result
        .with_context(|| format!("instance logs:\n{logs}"))
        .and(shutdown)
}

// ---------------------------------------------------------------------------
// 10. Runtime config extras and metrics endpoints
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn yaml_toml_configs_accepted_and_unknown_keys_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let rust = rust_binary()?;

    let yaml = dir.path().join("config.yaml");
    std::fs::write(
        &yaml,
        "log: {logLevel: warning, access: none}\ninbounds:\n  - protocol: socks\n    listen: 127.0.0.1\n    port: 1081\n    settings: {auth: noauth}\noutbounds:\n  - protocol: freedom\n    settings: {}\n",
    )?;
    let toml = dir.path().join("config.toml");
    std::fs::write(
        &toml,
        "[log]\nlogLevel = \"warning\"\naccess = \"none\"\n\n[[inbounds]]\nprotocol = \"socks\"\nlisten = \"127.0.0.1\"\nport = 1081\n[inbounds.settings]\nauth = \"noauth\"\n\n[[outbounds]]\nprotocol = \"freedom\"\n[outbounds.settings]\n",
    )?;
    for path in [&yaml, &toml] {
        let args = test_args(path).await;
        let output = run_cli(&rust, &args).await?;
        ensure!(
            output.success && output.stdout.contains("Configuration OK."),
            "xray-rs -test rejected {} config\nstdout:\n{}\nstderr:\n{}",
            path.display(),
            output.stdout,
            output.stderr
        );
    }

    // Unknown protocol/network/finalmask/xdrive keys are rejected by both binaries.
    let unknown_cases = [
        ("unknown_protocol.json", {
            let mut cfg = config(
                inbound("not-a-protocol", pick_free_port()?, json!({})),
                freedom(),
            );
            cfg["inbounds"][0]["protocol"] = json!("not-a-protocol");
            cfg
        }),
        ("unknown_network.json", {
            let pair = ProxyPair::vless(TEST_UUID).with_streams(
                json!({"network": "not-a-network"}),
                json!({"network": "not-a-network"}),
            );
            pair.server_config(pick_free_port()?)
        }),
        ("unknown_finalmask.json", {
            let mut input = inbound("socks", pick_free_port()?, json!({"auth": "noauth"}));
            input["streamSettings"] = json!({
                "network": "raw",
                "finalmask": {"tcp": [{"type": "not-a-mask"}]},
            });
            config(input, freedom())
        }),
        ("unknown_xdrive_service.json", {
            let pairs = go_vlessenc_pairs().await?;
            let (decryption, encryption) = &pairs[1];
            let stream = json!({
                "network": "xdrive",
                "xdriveSettings": {"service": "not-a-service", "remoteFolder": "/tmp/xray-xdrive"},
            });
            let pair = ProxyPair::new(
                "vless",
                json!({"decryption": decryption, "users": [{"id": TEST_UUID}]}),
                json!({"id": TEST_UUID, "encryption": encryption}),
            )
            .with_streams(stream.clone(), stream);
            pair.server_config(pick_free_port()?)
        }),
    ];

    for (name, cfg) in unknown_cases {
        let path = write_json(&dir, name, &cfg)?;
        let args = test_args(&path).await;
        for (label, binary) in [("xray-rs", &rust), ("go", &upstream_binary())] {
            let output = run_cli(binary, &args).await?;
            ensure!(
                !output.success && output.code == Some(23),
                "{label} -test accepted {name} (code {:?})\nstdout:\n{}\nstderr:\n{}",
                output.code,
                output.stdout,
                output.stderr
            );
            ensure!(
                output.stdout.contains("Failed to start:")
                    && !output.stdout.contains("Configuration OK."),
                "{label} -test gave wrong diagnostic for {name}\nstdout:\n{}\nstderr:\n{}",
                output.stdout,
                output.stderr
            );
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn version_bounds_and_invalid_geodata_cron_rejected() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cases = [
        (
            "version_min.json",
            json!({"version": {"min": "99.0.0"}, "inbounds": [], "outbounds": []}),
            "version",
        ),
        (
            "version_max.json",
            json!({"version": {"max": "1.0.0"}, "inbounds": [], "outbounds": []}),
            "version",
        ),
        (
            "bad_cron.json",
            json!({"geodata": {"cron": "not a cron"}, "inbounds": [], "outbounds": []}),
            "cron",
        ),
    ];
    for (name, cfg, needle) in cases {
        let path = write_json(&dir, name, &cfg)?;
        let args = test_args(&path).await;
        for (label, binary) in [("xray-rs", rust_binary()?), ("go", upstream_binary())] {
            let output = run_cli(&binary, &args).await?;
            ensure!(
                !output.success && output.code == Some(23),
                "{label} accepted {name} (code {:?})\nstdout:\n{}\nstderr:\n{}",
                output.code,
                output.stdout,
                output.stderr
            );
            ensure!(
                output.stdout.contains("Failed to start:"),
                "{label} {name} missing Failed to start\nstdout:\n{}\nstderr:\n{}",
                output.stdout,
                output.stderr
            );
            let combined = format!("{}{}", output.stdout, output.stderr).to_ascii_lowercase();
            ensure!(
                combined.contains(needle),
                "{label} {name} diagnostic missing {needle:?}\nstdout:\n{}\nstderr:\n{}",
                output.stdout,
                output.stderr
            );
        }
    }
    Ok(())
}

async fn http_get(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .context("metrics connect timed out")??;
    let request = format!("GET {path} HTTP/1.1\r\nHost: metrics\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let mut response = Vec::new();
    timeout(IO_TIMEOUT, stream.read_to_end(&mut response))
        .await
        .context("metrics response timed out")??;
    let text = String::from_utf8_lossy(&response).into_owned();
    let status_line = text.lines().next().context("empty HTTP response")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status")?
        .parse::<u16>()?;
    let body = text
        .split_once("\r\n\r\n")
        .map_or(String::new(), |(_, body)| body.to_owned());
    Ok((status, body))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metrics_pprof_vars_and_prometheus_endpoints() -> Result<()> {
    let port = pick_free_port()?;
    let cfg = json!({
        "log": {"logLevel": "warning", "access": "none"},
        "metrics": {"listen": format!("127.0.0.1:{port}")},
        "inbounds": [],
        "outbounds": [],
    });
    let instance = RustInstanceHandle::start(&cfg).await?;
    let addr = loopback(port);
    let mut failures = Vec::new();
    for path in [
        "/debug/pprof/cmdline",
        "/debug/pprof/",
        "/debug/pprof/symbol",
        "/debug/vars",
        "/metrics",
    ] {
        match http_get(addr, path).await {
            Ok((200, body)) => {
                if path == "/debug/vars"
                    && let Err(error) = serde_json::from_str::<Value>(&body)
                {
                    failures.push(format!("{path}: invalid JSON: {error}"));
                }
                if path == "/metrics" && !body.contains("xray_runtime_workers") {
                    failures.push(format!("{path}: missing runtime metric: {body}"));
                }
            }
            Ok((status, _)) => failures.push(format!("{path}: HTTP {status}")),
            Err(error) => failures.push(format!("{path}: {error:#}")),
        }
    }
    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    ensure!(
        failures.is_empty(),
        "metrics endpoint failures: {}\nlogs:\n{logs}",
        failures.join("; ")
    );
    shutdown
}
