//! End-to-end coverage for Wave G1/G2 features, including real Go binary interop.

use std::{
    io::Cursor,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use http::uri::PathAndQuery;
use prost::Message as ProstMessage;
use rcgen::CertifiedKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
    process::Command,
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::TlsAcceptor;
use tonic::{
    client::Grpc,
    codec::ProstCodec,
    transport::{Channel, Endpoint},
};
use xray_app::commander::proto::*;
use xray_tests::{
    config_builders::{LocalCert, ProxyPair, TEST_UUID, config, dokodemo, freedom, inbound},
    harness::{
        IO_TIMEOUT, Roles, RustInstanceHandle, START_TIMEOUT, UpstreamXrayProcess,
        assert_stream_xor_roundtrip, assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip, loopback,
        pick_free_port, rust_binary, upstream_binary,
    },
    mock_servers::{MockTcpServer, MockUdpServer},
};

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

// ---------------------------------------------------------------------------
// Subprocess CLI helpers
// ---------------------------------------------------------------------------

struct CliOutput {
    success: bool,
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl CliOutput {
    fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

async fn run_cli(binary: &Path, args: &[&str], stdin: Option<&[u8]>) -> Result<CliOutput> {
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("spawning {} {}", binary.display(), args.join(" ")))?;
    if let Some(data) = stdin {
        let mut pipe = child
            .stdin
            .take()
            .context("child stdin pipe was not created")?;
        pipe.write_all(data).await?;
        pipe.shutdown().await?;
    }
    let output = timeout(IO_TIMEOUT, child.wait_with_output())
        .await
        .with_context(|| format!("{} {} timed out", binary.display(), args.join(" ")))??;
    Ok(CliOutput {
        success: output.status.success(),
        code: output.status.code(),
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

fn ensure_cli_ok(output: &CliOutput, what: &str) -> Result<()> {
    ensure!(
        output.success,
        "{what} exited with {:?}\nstdout:\n{}\nstderr:\n{}",
        output.code,
        output.stdout_text(),
        output.stderr_text()
    );
    Ok(())
}

fn ensure_config_ok(output: &CliOutput, what: &str) -> Result<()> {
    ensure_cli_ok(output, what)?;
    ensure!(
        output.stdout_text().contains("Configuration OK."),
        "{what} did not print Configuration OK.\nstdout:\n{}\nstderr:\n{}",
        output.stdout_text(),
        output.stderr_text()
    );
    Ok(())
}

fn write_json(dir: &TempDir, name: &str, value: &Value) -> Result<PathBuf> {
    let path = dir.path().join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(value)?)?;
    Ok(path)
}

fn path_text(path: &Path) -> &str {
    path.to_str().expect("temp paths must be UTF-8")
}

// ---------------------------------------------------------------------------
// Transport role helpers and certificates
// ---------------------------------------------------------------------------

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

/// Certificate with custom SANs so ECH public names and localhost pins both match.
struct TestCert(CertifiedKey);

impl TestCert {
    fn generate(names: &[&str]) -> Result<Self> {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        Ok(Self(rcgen::generate_simple_self_signed(names)?))
    }

    fn der(&self) -> &[u8] {
        self.0.cert.der().as_ref()
    }

    fn pin(&self) -> String {
        hex::encode(Sha256::digest(self.der()))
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

fn parse_ech_base64(stdout: &str) -> Result<(String, String)> {
    let lines: Vec<&str> = stdout.lines().map(str::trim).collect();
    let config_at = lines
        .iter()
        .position(|line| line.starts_with("ECH config list:"))
        .context("missing ECH config list header")?;
    let keys_at = lines
        .iter()
        .position(|line| line.starts_with("ECH server keys:"))
        .context("missing ECH server keys header")?;
    let config = lines
        .get(config_at + 1..)
        .into_iter()
        .flatten()
        .find(|line| !line.is_empty())
        .context("missing ECH config list value")?
        .to_string();
    let keys = lines
        .get(keys_at + 1..)
        .into_iter()
        .flatten()
        .find(|line| !line.is_empty())
        .context("missing ECH server keys value")?
        .to_string();
    Ok((config, keys))
}

async fn go_ech_material() -> Result<(String, String)> {
    let output = run_cli(
        &upstream_binary(),
        &["tls", "ech", "--serverName", "example.com"],
        None,
    )
    .await?;
    ensure_cli_ok(&output, "go tls ech")?;
    parse_ech_base64(&output.stdout_text())
}

fn vless_pair(server_stream: Value, client_stream: Value) -> ProxyPair {
    ProxyPair::vless(TEST_UUID).with_streams(server_stream, client_stream)
}

fn salamander_mask() -> Value {
    json!({
        "udp": [{"type": "salamander", "settings": {"password": "salamander-secret"}}]
    })
}

// ---------------------------------------------------------------------------
// Live peer helper for MASQUE redirect tests
// ---------------------------------------------------------------------------

enum LivePeer {
    Rust(RustInstanceHandle),
    Go(UpstreamXrayProcess),
}

impl LivePeer {
    async fn start(rust: bool, embedded: bool, config: &Value) -> Result<Self> {
        if rust {
            let handle = if embedded {
                RustInstanceHandle::start(config).await?
            } else {
                RustInstanceHandle::subprocess(config).await?
            };
            Ok(Self::Rust(handle))
        } else {
            UpstreamXrayProcess::start(config).await.map(Self::Go)
        }
    }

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

fn masque_pair(cert: &LocalCert, h3: bool, mask: Option<Value>) -> ProxyPair {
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
    if let Some(mask) = mask {
        server["finalmask"] = mask.clone();
        client["finalmask"] = mask;
    }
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
    server_cfg["outbounds"][0]["settings"]["redirect"] = json!(origin_addr.to_string());
    let server = LivePeer::start(
        rust_both || roles == Roles::RustServer,
        rust_both,
        &server_cfg,
    )
    .await
    .context("starting server")?;
    let client_port = pick_free_port()?;
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), origin_addr.port());
    let client_cfg = pair.client_config(client_port, server_port, target, network);
    let client = match LivePeer::start(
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

// ---------------------------------------------------------------------------
// 1-2. mldsa65 and base64 CLI parity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn mldsa65_seed_cli_matches_go_byte_for_byte() -> Result<()> {
    let go = upstream_binary();
    let rust = rust_binary()?;
    let seed = URL_SAFE_NO_PAD.encode([0x42u8; 32]);
    let args = ["mldsa65", "-i", seed.as_str()];

    let go_out = run_cli(&go, &args, None).await?;
    ensure_cli_ok(&go_out, "go mldsa65 -i")?;
    let rust_out = run_cli(&rust, &args, None).await?;
    ensure_cli_ok(&rust_out, "xray-rs mldsa65 -i")?;

    ensure!(
        go_out.stdout == rust_out.stdout,
        "mldsa65 stdout mismatch\n--- go ---\n{}\n--- rust ---\n{}",
        go_out.stdout_text(),
        rust_out.stdout_text()
    );
    let text = rust_out.stdout_text();
    ensure!(
        text.lines().next() == Some(format!("Seed: {seed}").as_str()),
        "mldsa65 did not echo the supplied seed:\n{text}"
    );
    ensure!(
        text.lines()
            .nth(1)
            .is_some_and(|line| line.starts_with("Verify: ")),
        "mldsa65 is missing the Verify line:\n{text}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn base64_cli_plain_and_gzip_roundtrip_matches_go() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let raw: Vec<u8> = b"\x00hello\xffworld\r\nbase64 test bytes".to_vec();
    let input_path = dir.path().join("input.bin");
    std::fs::write(&input_path, &raw)?;
    let input = path_text(&input_path).to_owned();
    let decoded_path = dir.path().join("decoded.bin");
    let decoded = path_text(&decoded_path).to_owned();
    let go = upstream_binary();
    let rust = rust_binary()?;

    // Plain encoding from a file must match Go byte-for-byte.
    let go_plain = run_cli(&go, &["base64", "encode", &input], None).await?;
    ensure_cli_ok(&go_plain, "go base64 encode file")?;
    let rust_plain = run_cli(&rust, &["base64", "encode", &input], None).await?;
    ensure_cli_ok(&rust_plain, "xray-rs base64 encode file")?;
    ensure!(
        go_plain.stdout == rust_plain.stdout,
        "base64 encode output mismatch\ngo: {:?}\nrust: {:?}",
        go_plain.stdout_text(),
        rust_plain.stdout_text()
    );
    let prefixed = go_plain.stdout_text().trim_end().to_owned();
    ensure!(
        prefixed.starts_with("base64:"),
        "base64 encode missing prefix: {prefixed}"
    );
    let unprefixed = prefixed
        .strip_prefix("base64:")
        .expect("prefix checked above")
        .to_owned();

    // Plain encoding from stdin also matches byte-for-byte.
    let go_stdin = run_cli(&go, &["base64", "encode", "-"], Some(&raw)).await?;
    ensure_cli_ok(&go_stdin, "go base64 encode stdin")?;
    let rust_stdin = run_cli(&rust, &["base64", "encode", "-"], Some(&raw)).await?;
    ensure_cli_ok(&rust_stdin, "xray-rs base64 encode stdin")?;
    ensure!(
        go_stdin.stdout == rust_stdin.stdout && rust_stdin.stdout == rust_plain.stdout,
        "base64 stdin/file encoding mismatch"
    );

    // Decode prefixed/unprefixed values through both binaries, including a file output.
    for (label, binary) in [("go", &go), ("rust", &rust)] {
        for value in [prefixed.as_str(), unprefixed.as_str()] {
            let out = run_cli(binary, &["base64", "decode", "-"], Some(value.as_bytes())).await?;
            ensure_cli_ok(&out, &format!("{label} base64 decode"))?;
            ensure!(
                out.stdout == raw,
                "{label} base64 decode mismatch for {value}"
            );
        }
        let out = run_cli(binary, &["base64", "decode", &prefixed, &decoded], None).await?;
        ensure_cli_ok(&out, &format!("{label} base64 decode to file"))?;
        ensure!(
            std::fs::read(&decoded_path)? == raw,
            "{label} base64 decode output file mismatch"
        );
        let _ = std::fs::remove_file(&decoded_path);
    }

    // Gzip encoding prefix and cross-decoding (Go and flate2 produce different
    // but valid deflate byte streams, so compare decoded bytes and prefixes).
    let go_gzip = run_cli(&go, &["base64", "encode", "-gzip", &input], None).await?;
    ensure_cli_ok(&go_gzip, "go base64 encode -gzip")?;
    let rust_gzip = run_cli(&rust, &["base64", "encode", "-gzip", &input], None).await?;
    ensure_cli_ok(&rust_gzip, "xray-rs base64 encode -gzip")?;
    let go_gzip_text = go_gzip.stdout_text().trim_end().to_owned();
    let rust_gzip_text = rust_gzip.stdout_text().trim_end().to_owned();
    ensure!(
        go_gzip_text.starts_with("base64+gzip:"),
        "go gzip encode missing prefix: {go_gzip_text}"
    );
    ensure!(
        rust_gzip_text.starts_with("base64+gzip:"),
        "xray-rs gzip encode missing prefix: {rust_gzip_text}"
    );

    let go_payload = go_gzip_text
        .strip_prefix("base64+gzip:")
        .expect("prefix checked above");
    let rust_payload = rust_gzip_text
        .strip_prefix("base64+gzip:")
        .expect("prefix checked above");

    // Cross-decode full prefixed values and stripped payloads with -gzip.
    for (label, binary, gzip_value, payload) in [
        (
            "go decode rust gzip",
            &go,
            rust_gzip_text.as_str(),
            rust_payload,
        ),
        (
            "rust decode go gzip",
            &rust,
            go_gzip_text.as_str(),
            go_payload,
        ),
        ("go decode own gzip", &go, go_gzip_text.as_str(), go_payload),
        (
            "rust decode own gzip",
            &rust,
            rust_gzip_text.as_str(),
            rust_payload,
        ),
    ] {
        let out = run_cli(
            binary,
            &["base64", "decode", "-"],
            Some(gzip_value.as_bytes()),
        )
        .await?;
        ensure_cli_ok(&out, label)?;
        ensure!(out.stdout == raw, "{label}: prefixed decode mismatch");

        let out = run_cli(
            binary,
            &["base64", "decode", "-gzip", "-"],
            Some(payload.as_bytes()),
        )
        .await?;
        ensure_cli_ok(&out, label)?;
        ensure!(
            out.stdout == raw,
            "{label}: stripped payload decode mismatch"
        );
    }

    // Gzip encoding from stdin also works on both binaries and is cross-decodable.
    let rust_gzip_stdin = run_cli(&rust, &["base64", "encode", "-gzip", "-"], Some(&raw)).await?;
    ensure_cli_ok(&rust_gzip_stdin, "xray-rs base64 encode -gzip stdin")?;
    let rust_stdin_text = rust_gzip_stdin.stdout_text().trim_end().to_owned();
    ensure!(
        rust_stdin_text.starts_with("base64+gzip:"),
        "xray-rs stdin gzip encode missing prefix"
    );
    let out = run_cli(
        &go,
        &["base64", "decode", "-"],
        Some(rust_stdin_text.as_bytes()),
    )
    .await?;
    ensure_cli_ok(&out, "go decode rust stdin gzip")?;
    ensure!(out.stdout == raw, "go decode of rust stdin gzip mismatch");
    Ok(())
}

// ---------------------------------------------------------------------------
// 3. convert pb/json Go <-> Rust cross-load
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn convert_pb_go_rust_cross_load() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = config(
        inbound(
            "vless",
            pick_free_port()?,
            json!({"users": [{"id": TEST_UUID}], "decryption": "none"}),
        ),
        freedom(),
    );
    let json_path = write_json(&dir, "config.json", &cfg)?;
    let go_pb = dir.path().join("go.pb");
    let rust_pb = dir.path().join("rust.pb");
    let go = upstream_binary();
    let rust = rust_binary()?;
    let mut failures = Vec::new();

    let go_conv = run_cli(
        &go,
        &[
            "convert",
            "pb",
            "-outpbfile",
            path_text(&go_pb),
            path_text(&json_path),
        ],
        None,
    )
    .await?;
    if let Err(error) = ensure_cli_ok(&go_conv, "go convert pb") {
        failures.push(format!(
            "{error}\nstdout:\n{}\nstderr:\n{}",
            go_conv.stdout_text(),
            go_conv.stderr_text()
        ));
    } else {
        let out = run_cli(
            &rust,
            &[
                "run",
                "-test",
                "-format",
                "protobuf",
                "-c",
                path_text(&go_pb),
            ],
            None,
        )
        .await?;
        if let Err(error) = ensure_config_ok(&out, "xray-rs run -test -format protobuf (Go pb)") {
            failures.push(format!(
                "Go convert pb -> xray-rs run -test -format protobuf failed: {error}\nstdout:\n{}\nstderr:\n{}",
                out.stdout_text(),
                out.stderr_text()
            ));
        }
    }

    let rust_conv = run_cli(
        &rust,
        &[
            "convert",
            "pb",
            "-outpbfile",
            path_text(&rust_pb),
            path_text(&json_path),
        ],
        None,
    )
    .await?;
    if let Err(error) = ensure_cli_ok(&rust_conv, "xray-rs convert pb") {
        failures.push(format!(
            "{error}\nstdout:\n{}\nstderr:\n{}",
            rust_conv.stdout_text(),
            rust_conv.stderr_text()
        ));
    } else {
        let out = run_cli(
            &go,
            &[
                "run",
                "-test",
                "-format",
                "protobuf",
                "-c",
                path_text(&rust_pb),
            ],
            None,
        )
        .await?;
        if let Err(error) = ensure_config_ok(&out, "xray run -test -format protobuf (Rust pb)") {
            failures.push(format!(
                "xray-rs convert pb -> xray run -test -format protobuf failed: {error}\nstdout:\n{}\nstderr:\n{}",
                out.stdout_text(),
                out.stderr_text()
            ));
        }
    }

    ensure!(
        failures.is_empty(),
        "convert pb Go<->Rust cross-load failures:\n{}",
        failures.join("\n---\n")
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn convert_json_go_rust_parity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let go = upstream_binary();
    let rust = rust_binary()?;
    let cases = [
        (
            "shadowsocks-account",
            json!({"type": "xray.proxy.shadowsocks.Account", "value": "CgMxMTEQBg=="}),
        ),
        (
            "vless-account",
            json!({"type": "xray.proxy.vless.Account", "value": "Cg93ZWI0NmQ1My1hYmNkZWY="}),
        ),
    ];
    let mut failures = Vec::new();
    for (name, doc) in cases {
        let path = write_json(&dir, &format!("{name}.json"), &doc)?;
        let path_str = path_text(&path);
        for flag in [None, Some("-type")] {
            let mut args = vec!["convert", "json"];
            if let Some(flag) = flag {
                args.push(flag);
            }
            args.push(path_str);
            let go_out = run_cli(&go, &args, None).await?;
            let rust_out = run_cli(&rust, &args, None).await?;
            let label = format!("{name} {args:?}");
            if let Err(error) = ensure_cli_ok(&go_out, &format!("go convert json ({label})")) {
                failures.push(format!(
                    "{error}\nstdout:\n{}\nstderr:\n{}",
                    go_out.stdout_text(),
                    go_out.stderr_text()
                ));
                continue;
            }
            if let Err(error) = ensure_cli_ok(&rust_out, &format!("xray-rs convert json ({label})"))
            {
                failures.push(format!(
                    "{error}\nstdout:\n{}\nstderr:\n{}",
                    rust_out.stdout_text(),
                    rust_out.stderr_text()
                ));
                continue;
            }
            if go_out.stdout != rust_out.stdout {
                failures.push(format!(
                    "{label} stdout mismatch\n--- go ---\n{}--- rust ---\n{}",
                    go_out.stdout_text(),
                    rust_out.stdout_text()
                ));
            }
        }
    }
    ensure!(
        failures.is_empty(),
        "convert json Go/Rust parity failures:\n{}",
        failures.join("\n---\n")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 4. tls cert defaults and tls ping
// ---------------------------------------------------------------------------

fn pem_to_der(pem: &str) -> Result<Vec<u8>> {
    let body: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    Ok(STANDARD.decode(body.trim())?)
}

fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, skip) = if first & 0x80 == 0 {
        (usize::from(first), 0usize)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut len = 0usize;
        for &byte in &rest[..count] {
            len = (len << 8) | usize::from(byte);
        }
        (len, count)
    };
    let content = rest.get(skip..skip.checked_add(len)?)?;
    let tail = &rest[skip + len..];
    Some((tag, content, tail))
}

fn tbs_children(der: &[u8]) -> Option<Vec<(u8, Vec<u8>)>> {
    let (tag, certificate, _) = tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = tlv(certificate)?;
    if tag != 0x30 {
        return None;
    }
    let mut out = Vec::new();
    let mut rest = tbs;
    while !rest.is_empty() {
        let (tag, content, tail) = tlv(rest)?;
        out.push((tag, content.to_vec()));
        rest = tail;
    }
    Some(out)
}

fn cert_extensions(der: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let parts = tbs_children(der).context("invalid certificate DER")?;
    let (_, extensions) = parts
        .iter()
        .find(|(tag, _)| *tag == 0xa3)
        .context("certificate has no extensions")?;
    let (tag, sequence, _) = tlv(extensions).context("invalid extensions sequence")?;
    ensure!(tag == 0x30, "extensions are not a SEQUENCE");
    let mut out = Vec::new();
    let mut rest = sequence;
    while !rest.is_empty() {
        let (tag, extension, tail) = tlv(rest).context("invalid extension")?;
        rest = tail;
        ensure!(tag == 0x30, "extension is not a SEQUENCE");
        let (oid_tag, oid, after_oid) = tlv(extension).context("invalid extension OID")?;
        ensure!(oid_tag == 0x06, "extension OID has wrong tag");
        let mut cursor = after_oid;
        if let Some((0x01, _, tail)) = tlv(cursor) {
            cursor = tail;
        }
        let (octet_tag, value, _) = tlv(cursor).context("invalid extension value")?;
        ensure!(octet_tag == 0x04, "extension value is not an OCTET STRING");
        out.push((oid.to_vec(), value.to_vec()));
    }
    Ok(out)
}

fn extension<'a>(extensions: &'a [(Vec<u8>, Vec<u8>)], oid: &[u8]) -> Option<&'a [u8]> {
    extensions
        .iter()
        .find(|(found, _)| found == oid)
        .map(|(_, value)| value.as_slice())
}

fn key_usage_bits(value: &[u8]) -> Result<u8> {
    let (tag, content, _) = tlv(value).context("invalid keyUsage")?;
    ensure!(tag == 0x03, "keyUsage is not a BIT STRING");
    ensure!(
        content.len() >= 2 && content[0] <= 7,
        "invalid keyUsage bits"
    );
    Ok(content[1])
}

fn basic_constraints_ca(value: &[u8]) -> Result<bool> {
    let (tag, content, _) = tlv(value).context("invalid basicConstraints")?;
    ensure!(tag == 0x30, "basicConstraints is not a SEQUENCE");
    if content.is_empty() {
        return Ok(false);
    }
    let (bool_tag, bool_value, _) = tlv(content).context("invalid basicConstraints cA")?;
    ensure!(
        bool_tag == 0x01 && bool_value.len() == 1,
        "invalid cA boolean"
    );
    Ok(bool_value[0] != 0)
}

fn certificate_dns_names(der: &[u8]) -> Result<Vec<String>> {
    let extensions = cert_extensions(der)?;
    let Some(value) = extension(&extensions, &[0x55, 0x1d, 0x11]) else {
        return Ok(Vec::new());
    };
    let (tag, sequence, _) = tlv(value).context("invalid SAN")?;
    ensure!(tag == 0x30, "SAN is not a SEQUENCE");
    let mut names = Vec::new();
    let mut rest = sequence;
    while !rest.is_empty() {
        let (tag, content, tail) = tlv(rest).context("invalid GeneralName")?;
        rest = tail;
        if tag == 0x82 {
            names.push(String::from_utf8_lossy(content).into_owned());
        }
    }
    Ok(names)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_x509_time(tag: u8, content: &[u8]) -> Result<i64> {
    let text = std::str::from_utf8(content).context("time is not UTF-8")?;
    let (year, rest) = match tag {
        0x17 => {
            ensure!(
                text.len() == 13 && text.ends_with('Z'),
                "invalid UTCTime {text}"
            );
            let yy: i64 = text[0..2].parse()?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2..])
        }
        0x18 => {
            ensure!(
                text.len() == 15 && text.ends_with('Z'),
                "invalid GeneralizedTime {text}"
            );
            (text[0..4].parse()?, &text[4..])
        }
        other => bail!("unexpected X.509 time tag {other:#04x}"),
    };
    let month: i64 = rest[0..2].parse()?;
    let day: i64 = rest[2..4].parse()?;
    let hour: i64 = rest[4..6].parse()?;
    let minute: i64 = rest[6..8].parse()?;
    let second: i64 = rest[8..10].parse()?;
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn cert_validity(der: &[u8]) -> Result<(i64, i64)> {
    let parts = tbs_children(der).context("invalid certificate DER")?;
    let offset = usize::from(parts.first().is_some_and(|(tag, _)| *tag == 0xa0));
    let (_, validity) = parts
        .get(offset + 3)
        .context("certificate has no validity field")?;
    let (not_before_tag, not_before, rest) = tlv(validity).context("invalid notBefore")?;
    let (not_after_tag, not_after, _) = tlv(rest).context("invalid notAfter")?;
    Ok((
        parse_x509_time(not_before_tag, not_before)?,
        parse_x509_time(not_after_tag, not_after)?,
    ))
}

#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn rustls_server_config(cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<rustls::ServerConfig> {
    let provider = ring_provider();
    let cert = CertificateDer::from(cert_der);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    Ok(rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_cert_defaults_are_valid_x509() -> Result<()> {
    let output = run_cli(
        &rust_binary()?,
        &["tls", "cert", "--domain=localhost", "--domain=example.com"],
        None,
    )
    .await?;
    ensure_cli_ok(&output, "xray-rs tls cert")?;
    let value: Value = serde_json::from_slice(&output.stdout)
        .with_context(|| format!("invalid tls cert JSON:\n{}", output.stdout_text()))?;
    let cert_lines: Vec<String> = value["certificate"]
        .as_array()
        .context("certificate is not an array")?
        .iter()
        .map(|line| {
            line.as_str()
                .context("certificate line is not a string")
                .map(str::to_owned)
        })
        .collect::<Result<_>>()?;
    let key_lines: Vec<String> = value["key"]
        .as_array()
        .context("key is not an array")?
        .iter()
        .map(|line| {
            line.as_str()
                .context("key line is not a string")
                .map(str::to_owned)
        })
        .collect::<Result<_>>()?;
    let cert_pem = format!("{}\n", cert_lines.join("\n"));
    let key_pem = format!("{}\n", key_lines.join("\n"));
    let der = pem_to_der(&cert_pem)?;

    // The emitted certificate and private key must build a usable rustls config.
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut Cursor::new(cert_pem.as_bytes()))
            .collect::<std::result::Result<_, _>>()?;
    ensure!(
        certs.len() == 1,
        "expected one certificate, got {}",
        certs.len()
    );
    let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_bytes()))?
        .context("tls cert output does not contain a usable private key")?;
    let provider = ring_provider();
    rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    let extensions = cert_extensions(&der)?;
    let key_usage =
        extension(&extensions, &[0x55, 0x1d, 0x0f]).context("missing KeyUsage extension")?;
    let bits = key_usage_bits(key_usage)?;
    ensure!(
        bits & 0xa0 == 0xa0,
        "default key usage bits {bits:#04x} lack digitalSignature+keyEncipherment"
    );
    let eku = extension(&extensions, &[0x55, 0x1d, 0x25])
        .context("missing ExtendedKeyUsage extension")?;
    ensure!(
        eku.windows(8)
            .any(|window| window == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
        "ExtendedKeyUsage does not contain ServerAuth OID"
    );
    let constraints = extension(&extensions, &[0x55, 0x1d, 0x13])
        .context("missing BasicConstraints extension")?;
    ensure!(
        !basic_constraints_ca(constraints)?,
        "default leaf certificate must not be a CA"
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("clock is before Unix epoch")?
        .as_secs() as i64;
    let (not_before, not_after) = cert_validity(&der)?;
    ensure!(
        not_before < now,
        "NotBefore {not_before} is not in the past (now {now})"
    );
    let age = now - not_before;
    ensure!(
        age <= 2 * 3600,
        "default NotBefore is {age}s in the past, expected about one hour"
    );
    let ninety_days = 90 * 24 * 3600;
    let lifetime = not_after - now;
    ensure!(
        (ninety_days - 300..=ninety_days + 300).contains(&lifetime),
        "default certificate lifetime is {lifetime}s, expected about 90 days"
    );

    let names = certificate_dns_names(&der)?;
    ensure!(
        names.contains(&"localhost".to_owned()) && names.contains(&"example.com".to_owned()),
        "certificate SANs did not include requested domains: {names:?}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_ping_local_tls_server() -> Result<()> {
    let cert = TestCert::generate(&["localhost", "127.0.0.1"])?;
    let pin = cert.pin();
    let server_config = rustls_server_config(cert.der().to_vec(), cert.0.key_pair.serialize_der())?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind(loopback(0)).await?;
    let addr = listener.local_addr()?;
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_task = accepted.clone();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            accepted_task.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(stream).await;
            });
        }
    });

    let domain = format!("localhost:{}", addr.port());
    let output = run_cli(
        &rust_binary()?,
        &["tls", "ping", "-ip", "127.0.0.1", domain.as_str()],
        None,
    )
    .await?;
    ensure_cli_ok(&output, "xray-rs tls ping")?;
    let text = output.stdout_text();
    ensure!(
        text.contains(&format!("TLS ping:  {domain}")),
        "tls ping missing domain header:\n{text}"
    );
    ensure!(
        text.contains(&format!("Using IP:  127.0.0.1:{}", addr.port())),
        "tls ping missing resolved IP line:\n{text}"
    );
    ensure!(
        !text.contains("Failed to dial tcp:"),
        "tls ping failed to dial the local server:\n{text}"
    );
    ensure!(
        text.contains("Pinging without SNI") && text.contains("Pinging with SNI"),
        "tls ping did not run both SNI modes:\n{text}"
    );
    let without_sni = text
        .split("Pinging without SNI")
        .nth(1)
        .and_then(|rest| rest.split("-------------------").next())
        .context("missing without-SNI section")?;
    ensure!(
        without_sni.contains("Handshake succeeded"),
        "without-SNI local handshake did not succeed:\n{text}"
    );
    let with_sni = text
        .split("Pinging with SNI")
        .nth(1)
        .and_then(|rest| rest.split("-------------------").next())
        .context("missing with-SNI section")?;
    ensure!(
        with_sni.contains("Handshake succeeded") || with_sni.contains("Handshake failure:"),
        "with-SNI handshake produced no outcome:\n{text}"
    );
    ensure!(
        text.contains("Cert's leaf SHA256:") && text.contains(&pin),
        "tls ping did not report the local certificate pin {pin}:\n{text}"
    );
    ensure!(
        text.contains("TLS ping finished"),
        "tls ping did not finish cleanly:\n{text}"
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while accepted.load(Ordering::SeqCst) < 2 && tokio::time::Instant::now() < deadline {
        sleep(Duration::from_millis(10)).await;
    }
    ensure!(
        accepted.load(Ordering::SeqCst) == 2,
        "local TLS server saw {} connections, expected 2",
        accepted.load(Ordering::SeqCst)
    );
    server_task.abort();
    Ok(())
}

// ---------------------------------------------------------------------------
// 5. Nested help commands
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nested_help_commands_match_go() -> Result<()> {
    let go = upstream_binary();
    let rust = rust_binary()?;
    let cases: [(&[&str], &str); 4] = [
        (&["help", "api", "adi"], "Add inbounds to Xray."),
        (&["tls", "help", "cert"], "Generate TLS certificates."),
        (
            &["help", "base64", "encode"],
            "Encode input-file as Base64 with the base64: prefix.",
        ),
        (
            &["help", "convert", "pb"],
            "Convert multiple configs to ProtoBuf.",
        ),
    ];
    for (args, long_text) in cases {
        let rust_out = run_cli(&rust, args, None).await?;
        ensure_cli_ok(&rust_out, &format!("xray-rs {}", args.join(" ")))?;
        let text = rust_out.stdout_text();
        ensure!(
            text.contains("usage: xray-rs "),
            "{args:?} output missing usage line:\n{text}"
        );
        ensure!(
            text.contains(long_text),
            "{args:?} output missing long description {long_text:?}:\n{text}"
        );
        let go_out = run_cli(&go, args, None).await?;
        ensure_cli_ok(&go_out, &format!("go {}", args.join(" ")))?;
        let normalized = go_out.stdout_text().replace("xray ", "xray-rs ");
        ensure!(
            normalized == text,
            "{args:?} help differs from Go\n--- go(normalized) ---\n{normalized}\n--- rust ---\n{text}"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 6-9. ECH/HTTP3, Hysteria v2 Brutal + salamander, XHTTP/MASQUE H3 masks
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_h3_ech_tcp_all_roles() -> Result<()> {
    let (ech_config, ech_keys) = go_ech_material().await?;
    let cert = TestCert::generate(&["example.com", "localhost"])?;

    let mut server = cert.server_stream("xhttp");
    server["tlsSettings"]["alpn"] = json!(["h3"]);
    server["tlsSettings"]["echServerKeys"] = json!(ech_keys);
    server["xhttpSettings"] = json!({"path": "/h3-ech", "mode": "auto"});

    let mut client = cert.client_stream("xhttp", "example.com");
    client["tlsSettings"]["alpn"] = json!(["h3"]);
    client["tlsSettings"]["echConfigList"] = json!(ech_config);
    client["xhttpSettings"] = json!({"path": "/h3-ech", "mode": "auto"});

    let pair = vless_pair(server, client);
    run_roles_tcp(&pair, &payload(16 * 1024, 21)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria_v2_ech_tcp_all_roles() -> Result<()> {
    let (ech_config, ech_keys) = go_ech_material().await?;
    let cert = TestCert::generate(&["example.com", "localhost"])?;

    let mut server = cert.server_stream("hysteria");
    server["hysteriaSettings"] = json!({"version": 2, "auth": "hysteria-secret"});
    server["tlsSettings"]["echServerKeys"] = json!(ech_keys);

    let mut client = cert.client_stream("hysteria", "example.com");
    client["hysteriaSettings"] = json!({"version": 2, "auth": "hysteria-secret"});
    client["tlsSettings"]["echConfigList"] = json!(ech_config);

    let pair = ProxyPair::new(
        "hysteria",
        json!({
            "version": 2,
            "users": [{"auth": "hysteria-secret", "email": "hysteria@example.com", "level": 0}],
        }),
        json!({"version": 2}),
    )
    .with_streams(server, client);
    run_roles_tcp(&pair, &payload(16 * 1024, 22)).await
}

fn hysteria_brutal_salamander_pair(cert: &LocalCert) -> ProxyPair {
    let mut mask = salamander_mask();
    mask["quicParams"] = json!({
        "congestion": "brutal",
        "brutalUp": "50 mbps",
        "brutalDown": "50 mbps",
    });
    let mut server = cert.server_stream("hysteria");
    server["hysteriaSettings"] = json!({"version": 2, "auth": "hysteria-secret"});
    server["finalmask"] = mask.clone();
    let mut client = cert.client_stream("hysteria");
    client["hysteriaSettings"] = json!({"version": 2, "auth": "hysteria-secret"});
    client["finalmask"] = mask;
    ProxyPair::new(
        "hysteria",
        json!({
            "version": 2,
            "users": [{"auth": "hysteria-secret", "email": "hysteria@example.com", "level": 0}],
        }),
        json!({"version": 2}),
    )
    .with_streams(server, client)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria_v2_brutal_salamander_tcp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = hysteria_brutal_salamander_pair(&cert);
    run_roles_tcp(&pair, &payload(16 * 1024, 23)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria_v2_brutal_salamander_udp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = hysteria_brutal_salamander_pair(&cert);
    run_roles_udp(&pair, &payload(1024, 24)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xhttp_h3_salamander_tcp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let mask = salamander_mask();
    let mut server = cert.server_stream("xhttp");
    server["tlsSettings"]["alpn"] = json!(["h3"]);
    server["xhttpSettings"] = json!({"path": "/h3-salamander", "mode": "auto"});
    server["finalmask"] = mask.clone();
    let mut client = cert.client_stream("xhttp");
    client["tlsSettings"]["alpn"] = json!(["h3"]);
    client["xhttpSettings"] = json!({"path": "/h3-salamander", "mode": "auto"});
    client["finalmask"] = mask;
    let pair = vless_pair(server, client);
    run_roles_tcp(&pair, &payload(16 * 1024, 25)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_h3_salamander_tcp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = masque_pair(&cert, true, Some(salamander_mask()));
    run_masque_all_roles(&pair, "tcp", &payload(8 * 1024, 26)).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn masque_h3_salamander_udp_all_roles() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = masque_pair(&cert, true, Some(salamander_mask()));
    run_masque_all_roles(&pair, "udp", &payload(1024, 27)).await
}

// ---------------------------------------------------------------------------
// 10. Unix-domain-socket inbounds
// ---------------------------------------------------------------------------

async fn vless_unix_roundtrip(
    stream: &mut UnixStream,
    dest: SocketAddr,
    data: &[u8],
) -> Result<()> {
    let uuid = uuid::Uuid::parse_str(TEST_UUID)?;
    let IpAddr::V4(ip) = dest.ip() else {
        bail!("test helper expects an IPv4 destination");
    };
    let mut request = Vec::with_capacity(25);
    request.push(0);
    request.extend_from_slice(uuid.as_bytes());
    request.push(0);
    request.push(1);
    request.extend_from_slice(&dest.port().to_be_bytes());
    request.push(1);
    request.extend_from_slice(&ip.octets());
    timeout(IO_TIMEOUT, async {
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut header = [0u8; 2];
        stream.read_exact(&mut header).await?;
        ensure!(
            header == [0, 0],
            "unexpected VLESS response header: {header:?}"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("VLESS Unix handshake timed out")??;
    assert_stream_xor_roundtrip(stream, data).await
}

async fn socks5_unix_roundtrip(
    stream: &mut UnixStream,
    dest: SocketAddr,
    data: &[u8],
) -> Result<()> {
    let IpAddr::V4(ip) = dest.ip() else {
        bail!("test helper expects an IPv4 destination");
    };
    timeout(IO_TIMEOUT, async {
        stream.write_all(&[5, 1, 0]).await?;
        let mut selected = [0u8; 2];
        stream.read_exact(&mut selected).await?;
        ensure!(
            selected == [5, 0],
            "SOCKS5 auth negotiation failed: {selected:?}"
        );
        let mut request = vec![5, 1, 0, 1];
        request.extend_from_slice(&ip.octets());
        request.extend_from_slice(&dest.port().to_be_bytes());
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        ensure!(
            head[0] == 5 && head[1] == 0,
            "SOCKS5 CONNECT rejected: {head:?}"
        );
        let remaining = match head[3] {
            1 => 6,
            4 => 18,
            3 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                usize::from(len[0]) + 2
            }
            other => bail!("unexpected SOCKS5 address type {other}"),
        };
        let mut tail = vec![0u8; remaining];
        stream.read_exact(&mut tail).await?;
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("SOCKS5 Unix handshake timed out")??;
    assert_stream_xor_roundtrip(stream, data).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_socket_vless_inbound_mode_and_lock_cleanup() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("in.sock");
    let lock = dir.path().join("in.sock.lock");
    let listen = format!("{},0660", path.display());
    let origin = MockTcpServer::xor().await?;
    let cfg = config(
        json!({
            "tag": "unix-in",
            "listen": listen,
            "protocol": "vless",
            "settings": {"users": [{"id": TEST_UUID}], "decryption": "none"},
        }),
        freedom(),
    );
    let instance = RustInstanceHandle::start(&cfg)
        .await
        .with_context(|| format!("starting Unix VLESS inbound:\n{cfg:#}"))?;

    let result = async {
        ensure!(path.exists(), "Unix socket file was not created");
        ensure!(lock.exists(), "Unix lock file was not created");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
        ensure!(mode == 0o660, "Unix socket mode was {mode:o}, expected 660");
        let mut stream = timeout(IO_TIMEOUT, UnixStream::connect(&path))
            .await
            .context("Unix connect timed out")??;
        vless_unix_roundtrip(&mut stream, origin.addr(), &payload(2048, 0x31)).await
    }
    .await;

    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    result
        .with_context(|| format!("VLESS Unix inbound logs:\n{logs}"))
        .and(shutdown)?;
    ensure!(
        !path.exists(),
        "Unix socket file was not removed after shutdown"
    );
    ensure!(
        !lock.exists(),
        "Unix lock file was not removed after shutdown"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_socket_socks_inbound_abstract_linux() -> Result<()> {
    use std::os::linux::net::SocketAddrExt;
    let name = format!(
        "xray-rs-abstract-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .context("clock is before Unix epoch")?
            .as_nanos()
    );
    let origin = MockTcpServer::xor().await?;
    let cfg = config(
        json!({
            "tag": "unix-in",
            "listen": format!("@{name}"),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false},
        }),
        freedom(),
    );
    let instance = RustInstanceHandle::start(&cfg)
        .await
        .with_context(|| format!("starting abstract Unix SOCKS inbound:\n{cfg:#}"))?;

    let result = async {
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
        let std_stream = timeout(IO_TIMEOUT, async {
            let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
            std_stream.set_nonblocking(true)?;
            Ok::<_, anyhow::Error>(UnixStream::from_std(std_stream)?)
        })
        .await
        .context("abstract Unix connect timed out")??;
        let mut stream = std_stream;
        socks5_unix_roundtrip(&mut stream, origin.addr(), &payload(2048, 0x32)).await
    }
    .await;

    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    result
        .with_context(|| format!("SOCKS abstract Unix inbound logs:\n{logs}"))
        .and(shutdown)
}

// ---------------------------------------------------------------------------
// 11. Remote config loading over HTTP and Unix sockets
// ---------------------------------------------------------------------------

async fn read_http_request<S: AsyncRead + Unpin>(stream: &mut S) -> Result<String> {
    let mut request = Vec::new();
    let mut buffer = [0u8; 2048];
    loop {
        let count = stream.read(&mut buffer).await?;
        if count == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..count]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        ensure!(request.len() <= 64 * 1024, "HTTP request head too large");
    }
    Ok(String::from_utf8_lossy(&request).into_owned())
}

async fn respond_http_json<S: AsyncWrite + Unpin>(stream: &mut S, body: &[u8]) -> Result<()> {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

struct ServerTask(JoinHandle<()>);

impl Drop for ServerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn spawn_tcp_config_server(
    body: Vec<u8>,
    connections: usize,
) -> Result<(SocketAddr, Arc<Mutex<Vec<String>>>, ServerTask)> {
    let listener = TcpListener::bind(loopback(0)).await?;
    let addr = listener.local_addr()?;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let task = tokio::spawn(async move {
        for _ in 0..connections {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            match read_http_request(&mut stream).await {
                Ok(request) => {
                    recorded
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .push(request.lines().next().unwrap_or_default().to_owned());
                    let _ = respond_http_json(&mut stream, &body).await;
                }
                Err(_) => return,
            }
        }
    });
    Ok((addr, requests, ServerTask(task)))
}

async fn spawn_unix_config_server(
    path: &Path,
    body: Vec<u8>,
    connections: usize,
) -> Result<(Arc<Mutex<Vec<String>>>, ServerTask)> {
    let listener = UnixListener::bind(path)?;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let task = tokio::spawn(async move {
        for _ in 0..connections {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            match read_http_request(&mut stream).await {
                Ok(request) => {
                    recorded
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .push(request.lines().next().unwrap_or_default().to_owned());
                    let _ = respond_http_json(&mut stream, &body).await;
                }
                Err(_) => return,
            }
        }
    });
    Ok((requests, ServerTask(task)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remote_config_http_and_unix_socket_sources() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = config(
        inbound(
            "vless",
            pick_free_port()?,
            json!({"users": [{"id": TEST_UUID}], "decryption": "none"}),
        ),
        freedom(),
    );
    let body = serde_json::to_vec(&cfg)?;
    let rust = rust_binary()?;
    let mut failures = Vec::new();

    let (http_addr, http_requests, _http_task) = spawn_tcp_config_server(body.clone(), 1).await?;
    let url = format!("http://{http_addr}/cfg.json");
    let output = run_cli(&rust, &["run", "-test", "-c", &url], None).await?;
    if let Err(error) = ensure_config_ok(&output, "xray-rs run -test -c http://") {
        failures.push(format!(
            "{error}\nstdout:\n{}\nstderr:\n{}",
            output.stdout_text(),
            output.stderr_text()
        ));
    }
    let requests = http_requests
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    ensure!(
        requests == ["GET /cfg.json HTTP/1.1"],
        "unexpected HTTP config request: {requests:?}"
    );

    let sock = dir.path().join("config.sock");
    let (unix_requests, _unix_task) = spawn_unix_config_server(&sock, body, 3).await?;
    let sock_text = path_text(&sock).to_owned();
    let sources = [
        format!("http+unix://{sock_text}:/cfg.json"),
        format!("{sock_text}:/cfg.json"),
        format!("http+unix://{sock_text}/cfg.json"),
    ];
    for source in &sources {
        let output = run_cli(&rust, &["run", "-test", "-c", source], None).await?;
        if let Err(error) = ensure_config_ok(&output, &format!("xray-rs run -test -c {source}")) {
            failures.push(format!(
                "{error}\nstdout:\n{}\nstderr:\n{}",
                output.stdout_text(),
                output.stderr_text()
            ));
        }
    }
    let requests = unix_requests
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    ensure!(
        requests.len() == 3
            && requests
                .iter()
                .all(|request| request == "GET /cfg.json HTTP/1.1"),
        "unexpected Unix HTTP config requests: {requests:?}"
    );

    ensure!(
        failures.is_empty(),
        "remote config loading failures:\n{}",
        failures.join("\n---\n")
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// 12-14. gRPC Reflection, Stats/ListOutbounds/Observatory, API HTTP load_arg
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
struct RefFileDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    package: String,
    #[prost(string, repeated, tag = "3")]
    dependency: Vec<String>,
    #[prost(message, repeated, tag = "6")]
    service: Vec<RefServiceDescriptorProto>,
    #[prost(string, tag = "12")]
    syntax: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RefServiceDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, repeated, tag = "2")]
    method: Vec<RefMethodDescriptorProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct RefMethodDescriptorProto {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(string, tag = "2")]
    input_type: String,
    #[prost(string, tag = "3")]
    output_type: String,
}

fn decode_descriptors(files: &[Vec<u8>]) -> Result<Vec<RefFileDescriptorProto>> {
    ensure!(!files.is_empty(), "reflection returned no file descriptors");
    files
        .iter()
        .map(|bytes| {
            RefFileDescriptorProto::decode(bytes.as_slice())
                .map_err(|error| anyhow::anyhow!("FileDescriptorProto failed to decode: {error}"))
        })
        .collect()
}

async fn wait_for_port(addr: SocketAddr) -> Result<()> {
    let deadline = tokio::time::Instant::now() + START_TIMEOUT;
    loop {
        if let Ok(Ok(stream)) = timeout(Duration::from_millis(250), TcpStream::connect(addr)).await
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

async fn grpc_channel(addr: SocketAddr) -> Result<Channel> {
    let endpoint =
        Endpoint::from_shared(format!("http://{addr}"))?.connect_timeout(Duration::from_secs(5));
    let channel = timeout(Duration::from_secs(5), endpoint.connect())
        .await
        .context("gRPC connect timed out")?
        .context("gRPC transport connect failed")?;
    Ok(channel)
}

async fn grpc_unary<Req, Resp>(channel: &Channel, path: &'static str, request: Req) -> Result<Resp>
where
    Req: ProstMessage + Default + Send + Sync + 'static,
    Resp: ProstMessage + Default + Send + Sync + 'static,
{
    let mut grpc = Grpc::new(channel.clone());
    let path = PathAndQuery::from_static(path);
    timeout(Duration::from_secs(5), async {
        grpc.ready()
            .await
            .map_err(|status| anyhow::anyhow!("gRPC service is not ready: {status}"))?;
        let response = grpc
            .unary(
                tonic::Request::new(request),
                path,
                ProstCodec::<Req, Resp>::default(),
            )
            .await
            .map_err(|status| anyhow::anyhow!("gRPC call failed: {status}"))?;
        Ok::<Resp, anyhow::Error>(response.into_inner())
    })
    .await
    .context("gRPC call timed out")?
}

async fn reflection_call(
    channel: &Channel,
    service_path: &'static str,
    requests: Vec<ServerReflectionRequest>,
) -> Result<Vec<ServerReflectionResponse>> {
    let mut grpc = Grpc::new(channel.clone());
    let path = PathAndQuery::from_static(service_path);
    let stream = timeout(Duration::from_secs(5), async {
        grpc.ready()
            .await
            .map_err(|status| anyhow::anyhow!("reflection service not ready: {status}"))?;
        grpc.streaming(
            tonic::Request::new(tokio_stream::iter(requests)),
            path,
            ProstCodec::<ServerReflectionRequest, ServerReflectionResponse>::default(),
        )
        .await
        .map_err(|status| anyhow::anyhow!("reflection stream failed: {status}"))
    })
    .await
    .context("reflection stream timed out")??;
    let mut responses = Vec::new();
    let mut stream = stream.into_inner();
    while let Some(response) = timeout(Duration::from_secs(5), stream.message())
        .await
        .context("reflection response timed out")??
    {
        responses.push(response);
    }
    Ok(responses)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_reflection_service_full_live() -> Result<()> {
    let api_port = pick_free_port()?;
    let cfg = json!({
        "log": {"logLevel": "warning", "access": "none"},
        "stats": {},
        "api": {
            "tag": "api",
            "listen": format!("127.0.0.1:{api_port}"),
            "services": ["HandlerService", "StatsService", "ReflectionService"],
        },
        "inbounds": [inbound("socks", pick_free_port()?, json!({"auth": "noauth"}))],
        "outbounds": [freedom()],
    });
    let instance = RustInstanceHandle::start(&cfg)
        .await
        .with_context(|| format!("starting reflection server:\n{cfg:#}"))?;

    let result = async {
        wait_for_port(loopback(api_port)).await?;
        let channel = grpc_channel(loopback(api_port)).await?;
        let host = format!("127.0.0.1:{api_port}");
        let requests = vec![
            ServerReflectionRequest {
                host: host.clone(),
                message_request: Some(ReflectionMessageRequest::ListServices(String::new())),
            },
            ServerReflectionRequest {
                host: host.clone(),
                message_request: Some(ReflectionMessageRequest::FileByFilename(
                    "app/stats/command/command.proto".into(),
                )),
            },
            ServerReflectionRequest {
                host: host.clone(),
                message_request: Some(ReflectionMessageRequest::FileContainingSymbol(
                    "xray.app.stats.command.StatsService.QueryStats".into(),
                )),
            },
            ServerReflectionRequest {
                host: host.clone(),
                message_request: Some(ReflectionMessageRequest::FileContainingSymbol(
                    "xray.app.proxyman.command.HandlerService.ListOutbounds".into(),
                )),
            },
        ];
        let responses = reflection_call(
            &channel,
            "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
            requests,
        )
        .await?;
        ensure!(
            responses.len() == 4,
            "expected 4 reflection responses, got {}",
            responses.len()
        );

        let services = match responses[0].message_response.as_ref() {
            Some(ReflectionMessageResponse::ListServicesResponse(response)) => &response.service,
            other => bail!("ListServices returned unexpected response: {other:?}"),
        };
        let service_names: Vec<&str> = services.iter().map(|entry| entry.name.as_str()).collect();
        for expected in [
            "xray.app.proxyman.command.HandlerService",
            "xray.app.stats.command.StatsService",
            "grpc.reflection.v1.ServerReflection",
            "grpc.reflection.v1alpha.ServerReflection",
        ] {
            ensure!(
                service_names.contains(&expected),
                "ListServices missing {expected}: {service_names:?}"
            );
        }

        let descriptor_response = |index: usize| -> Result<&[Vec<u8>]> {
            match responses[index].message_response.as_ref() {
                Some(ReflectionMessageResponse::FileDescriptorResponse(response)) => {
                    Ok(&response.file_descriptor_proto)
                }
                other => {
                    bail!("reflection response {index} was not FileDescriptorResponse: {other:?}")
                }
            }
        };

        // FileByFilename: all descriptors must decode as FileDescriptorProto.
        let files = decode_descriptors(descriptor_response(1)?)?;
        for file in &files {
            ensure!(!file.name.is_empty(), "descriptor missing name");
        }
        ensure!(
            files
                .iter()
                .all(|file| !file.name.is_empty() && file.syntax == "proto3"),
            "descriptor files did not all decode as proto3 descriptors: {:?}",
            files
                .iter()
                .map(|file| (&file.name, &file.package, &file.syntax))
                .collect::<Vec<_>>()
        );
        let stats = files
            .iter()
            .find(|file| file.name == "app/stats/command/command.proto")
            .context("FileByFilename did not return stats descriptor")?;
        ensure!(
            stats.package == "xray.app.stats.command",
            "unexpected stats package: {}",
            stats.package
        );
        let stats_service = stats
            .service
            .iter()
            .find(|service| service.name == "StatsService")
            .context("stats descriptor missing StatsService")?;
        ensure!(
            stats_service
                .method
                .iter()
                .any(|method| method.name == "QueryStats"),
            "stats descriptor missing QueryStats method"
        );

        // FileContainingSymbol resolves methods and returns dependencies.
        let files = decode_descriptors(descriptor_response(2)?)?;
        let stats = files
            .iter()
            .find(|file| file.name == "app/stats/command/command.proto")
            .context("FileContainingSymbol did not return stats descriptor")?;
        ensure!(
            stats.service.iter().any(|service| {
                service.name == "StatsService"
                    && service
                        .method
                        .iter()
                        .any(|method| method.name == "QueryStats")
            }),
            "FileContainingSymbol did not resolve StatsService.QueryStats"
        );

        let files = decode_descriptors(descriptor_response(3)?)?;
        let handler = files
            .iter()
            .find(|file| file.name == "app/proxyman/command/command.proto")
            .context("FileContainingSymbol did not return handler descriptor")?;
        ensure!(
            handler.service.iter().any(|service| {
                service.name == "HandlerService"
                    && service
                        .method
                        .iter()
                        .any(|method| method.name == "ListOutbounds")
            }),
            "FileContainingSymbol did not resolve HandlerService.ListOutbounds"
        );
        ensure!(
            files
                .iter()
                .any(|file| file.name == "common/serial/typed_message.proto"),
            "handler descriptor dependencies were not included: {:?}",
            files.iter().map(|file| &file.name).collect::<Vec<_>>()
        );

        // The v1alpha service must also be live.
        let v1alpha = reflection_call(
            &channel,
            "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
            vec![ServerReflectionRequest {
                host,
                message_request: Some(ReflectionMessageRequest::ListServices(String::new())),
            }],
        )
        .await?;
        ensure!(
            v1alpha.len() == 1
                && matches!(
                    v1alpha[0].message_response.as_ref(),
                    Some(ReflectionMessageResponse::ListServicesResponse(_))
                ),
            "v1alpha reflection call failed: {v1alpha:?}"
        );
        Ok(())
    }
    .await;

    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    result
        .with_context(|| format!("xray-rs logs:\n{logs}"))
        .and(shutdown)
}

async fn wait_for_query_stats<F>(
    channel: &Channel,
    pattern: &str,
    ready: F,
) -> Result<QueryStatsResponse>
where
    F: Fn(&QueryStatsResponse) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let response: QueryStatsResponse = grpc_unary(
            channel,
            "/xray.app.stats.command.StatsService/QueryStats",
            QueryStatsRequest {
                pattern: pattern.to_owned(),
                reset: false,
            },
        )
        .await?;
        if ready(&response) {
            return Ok(response);
        }
        if tokio::time::Instant::now() >= deadline {
            let entries: Vec<(&str, i64)> = response
                .stat
                .iter()
                .map(|entry| (entry.name.as_str(), entry.value))
                .collect();
            bail!("QueryStats pattern {pattern:?} never reached expected counters: {entries:?}");
        }
        sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stats_query_literal_substring_and_list_outbounds_metrics() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let api_port = pick_free_port()?;
    let traffic_port = pick_free_port()?;
    let mut traffic = dokodemo(traffic_port, origin.addr(), "tcp");
    traffic["tag"] = json!("data_in");
    let mut direct = freedom();
    direct["tag"] = json!("direct");
    let cfg = json!({
        "log": {"logLevel": "warning", "access": "none"},
        "stats": {},
        "metrics": {"tag": "metrics_out"},
        "policy": {
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true,
            }
        },
        "api": {
            "tag": "api",
            "listen": format!("127.0.0.1:{api_port}"),
            "services": ["HandlerService", "StatsService"],
        },
        "inbounds": [traffic],
        "outbounds": [direct],
    });
    let instance = RustInstanceHandle::start(&cfg)
        .await
        .with_context(|| format!("starting stats server:\n{cfg:#}"))?;

    let data = payload(4096, 0x33);
    let result = async {
        wait_for_port(loopback(api_port)).await?;
        let channel = grpc_channel(loopback(api_port)).await?;
        assert_tcp_xor_roundtrip(loopback(traffic_port), &data).await?;

        let len = data.len() as i64;
        let stats = wait_for_query_stats(&channel, "data_in>>>traffic", |response| {
            response.stat.iter().any(|entry| {
                entry.name == "inbound>>>data_in>>>traffic>>>uplink" && entry.value == len
            }) && response.stat.iter().any(|entry| {
                entry.name == "inbound>>>data_in>>>traffic>>>downlink" && entry.value == len
            })
        })
        .await?;
        for entry in &stats.stat {
            ensure!(
                entry.name.contains("data_in>>>traffic"),
                "QueryStats returned a name that does not contain the literal substring: {}",
                entry.name
            );
        }
        ensure!(
            !stats
                .stat
                .iter()
                .any(|entry| entry.name.contains("downlink") && entry.name.starts_with("outbound")),
            "literal pattern data_in>>>traffic returned unrelated outbound downlink entry"
        );

        let outbound_uplink =
            wait_for_query_stats(&channel, "direct>>>traffic>>>uplink", |response| {
                response.stat.iter().any(|entry| {
                    entry.name == "outbound>>>direct>>>traffic>>>uplink" && entry.value == len
                })
            })
            .await?;
        ensure!(
            outbound_uplink.stat.len() == 1,
            "mid-string literal pattern matched unexpected counters: {:?}",
            outbound_uplink
                .stat
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>()
        );

        let outbounds: ListOutboundsResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/ListOutbounds",
            ListOutboundsRequest {},
        )
        .await?;
        let tags: Vec<&str> = outbounds
            .outbounds
            .iter()
            .map(|entry| entry.tag.as_str())
            .collect();
        ensure!(
            tags.contains(&"direct") && tags.contains(&"metrics_out"),
            "ListOutbounds missing direct/metrics_out: {tags:?}"
        );
        let metrics = outbounds
            .outbounds
            .iter()
            .find(|entry| entry.tag == "metrics_out")
            .context("metrics outbound missing")?;
        ensure!(
            metrics.sender_settings.is_none() && metrics.proxy_settings.is_none(),
            "metrics outbound should report nil sender/proxy settings: {metrics:?}"
        );
        Ok(())
    }
    .await;

    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    result
        .with_context(|| format!("xray-rs logs:\n{logs}"))
        .and(shutdown)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observatory_service_fails_startup_without_observatory() -> Result<()> {
    let api_port = pick_free_port()?;
    let cfg = json!({
        "log": {"logLevel": "warning", "access": "none"},
        "api": {
            "tag": "api",
            "listen": format!("127.0.0.1:{api_port}"),
            "services": ["ObservatoryService"],
        },
        "inbounds": [inbound("socks", pick_free_port()?, json!({"auth": "noauth"}))],
        "outbounds": [freedom()],
    });
    let started = timeout(START_TIMEOUT, RustInstanceHandle::start(&cfg))
        .await
        .context("Instance::New timed out")?;
    match started {
        Ok(instance) => {
            let _ = instance.shutdown().await;
            bail!("ObservatoryService started without an observatory configuration");
        }
        Err(error) => {
            let text = format!("{error:#}");
            ensure!(
                text.contains("observatory service requires an observatory"),
                "unexpected ObservatoryService startup error: {text}"
            );
        }
    }
    Ok(())
}

async fn socks5_connect_async(proxy: SocketAddr, dest: SocketAddr) -> Result<TcpStream> {
    let IpAddr::V4(ip) = dest.ip() else {
        bail!("test helper expects an IPv4 destination");
    };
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
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&ip.octets());
    request.extend_from_slice(&dest.port().to_be_bytes());
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    ensure!(
        head[0] == 5 && head[1] == 0,
        "SOCKS5 CONNECT rejected: {head:?}"
    );
    let remaining = match head[3] {
        1 => 6,
        4 => 18,
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            usize::from(len[0]) + 2
        }
        other => bail!("unexpected SOCKS5 address type {other}"),
    };
    let mut tail = vec![0u8; remaining];
    stream.read_exact(&mut tail).await?;
    Ok(stream)
}

fn find_tag<'a>(items: &'a [Value], tag: &str) -> Option<&'a Value> {
    items
        .iter()
        .find(|item| item.get("tag").and_then(Value::as_str) == Some(tag))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn api_cli_http_load_arg_and_lso() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let api_port = pick_free_port()?;
    let traffic_port = pick_free_port()?;
    let add_port = pick_free_port()?;
    let mut traffic = dokodemo(traffic_port, origin.addr(), "tcp");
    traffic["tag"] = json!("traffic-in");
    let cfg = json!({
        "log": {"logLevel": "warning", "access": "none"},
        "stats": {},
        "metrics": {"tag": "metrics_out"},
        "policy": {
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
                "statsOutboundUplink": true,
                "statsOutboundDownlink": true,
            }
        },
        "api": {
            "tag": "api",
            "listen": format!("127.0.0.1:{api_port}"),
            "services": ["HandlerService"],
        },
        "inbounds": [traffic],
        "outbounds": [freedom()],
    });
    let instance = RustInstanceHandle::start(&cfg)
        .await
        .with_context(|| format!("starting API server:\n{cfg:#}"))?;
    let added = json!({
        "inbounds": [{
            "tag": "http-added",
            "listen": "127.0.0.1",
            "port": add_port,
            "protocol": "socks",
            "settings": {"auth": "noauth"},
        }]
    });
    let body = serde_json::to_vec(&added)?;
    let (http_addr, http_requests, _http_task) = spawn_tcp_config_server(body, 1).await?;
    let source = format!("http://{http_addr}/inbounds.json");
    let rust = rust_binary()?;

    let result = async {
        wait_for_port(loopback(api_port)).await?;
        let server_flag = format!("--server=127.0.0.1:{api_port}");
        let output = run_cli(&rust, &["api", "adi", &server_flag, &source], None).await?;
        ensure_cli_ok(&output, "xray-rs api adi (HTTP source)")?;
        let stdout = output.stdout_text();
        ensure!(
            stdout.contains("adding: http-added"),
            "api adi did not report adding the HTTP inbound:\n{stdout}"
        );
        let requests = http_requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        ensure!(
            requests == ["GET /inbounds.json HTTP/1.1"],
            "api adi did not fetch the expected URL: {requests:?}"
        );

        let mut stream = socks5_connect_async(loopback(add_port), origin.addr())
            .await
            .with_context(|| format!("connecting to HTTP-added inbound on {add_port}"))?;
        assert_stream_xor_roundtrip(&mut stream, &payload(1024, 0x34)).await?;

        let output = run_cli(&rust, &["api", "lso", &server_flag], None).await?;
        ensure_cli_ok(&output, "xray-rs api lso")?;
        let value: Value = serde_json::from_slice(&output.stdout)
            .with_context(|| format!("api lso returned invalid JSON:\n{}", output.stdout_text()))?;
        let outbounds = value["outbounds"]
            .as_array()
            .context("api lso response missing outbounds array")?;
        let out = find_tag(outbounds, "out").context("api lso missing out outbound")?;
        ensure!(
            out.get("proxySettings").is_some(),
            "api lso out outbound missing proxySettings: {out}"
        );
        let metrics =
            find_tag(outbounds, "metrics_out").context("api lso missing metrics outbound")?;
        ensure!(
            metrics.get("proxySettings").is_none() && metrics.get("senderSettings").is_none(),
            "api lso metrics outbound should omit nil settings: {metrics}"
        );
        Ok(())
    }
    .await;

    let logs = instance.logs();
    let shutdown = instance.shutdown().await;
    result
        .with_context(|| format!("xray-rs logs:\n{logs}"))
        .and(shutdown)
}
