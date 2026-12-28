//! Ported transport scenarios from `testing/scenarios/{tls_test,transport_test}.go`
//! and `transport/internet/splithttp/splithttp_test.go`.
//!
//! Every positive scenario moves a distinctive payload through a VLESS proxy
//! pair and compares the XOR-transformed reply byte for byte. Negative scenarios
//! assert that a pinned certificate mismatch closes the connection without
//! delivering any payload bytes.

use anyhow::{Context, Result, ensure};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
use xray_tests::{
    config_builders::{LocalCert, ProxyPair, TEST_UUID},
    harness::{IO_TIMEOUT, Roles, RunningPair, assert_tcp_xor_roundtrip, run_tcp_pair},
    mock_servers::MockTcpServer,
};

const PAYLOAD_SEED: u8 = 0x5a;

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| {
            let value = (i as u32).wrapping_mul(31) ^ (PAYLOAD_SEED as u32).wrapping_mul(17);
            (value & 0xff) as u8
        })
        .collect()
}

fn vless(server_stream: Value, client_stream: Value) -> ProxyPair {
    ProxyPair::vless(TEST_UUID).with_streams(server_stream, client_stream)
}

/// Add transport-specific keys to a stream settings object produced by `LocalCert`.
fn with_settings(mut stream: Value, settings: Value) -> Value {
    let object = stream
        .as_object_mut()
        .expect("stream settings must be a JSON object");
    for (key, value) in settings
        .as_object()
        .expect("extra stream settings must be a JSON object")
    {
        object.insert(key.clone(), value.clone());
    }
    stream
}

async fn finish(peers: RunningPair, result: Result<()>) -> Result<()> {
    let logs = peers.logs();
    let shutdown = peers.shutdown().await;
    result.with_context(|| logs).and(shutdown)
}

async fn run_sequential(pair: &ProxyPair, payloads: &[Vec<u8>]) -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, pair, origin.addr(), "tcp").await?;
    let result = async {
        for expected in payloads {
            assert_tcp_xor_roundtrip(addr, expected).await?;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    finish(peers, result).await
}

async fn run_concurrent(pair: &ProxyPair, payload: &[u8], connections: usize) -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, pair, origin.addr(), "tcp").await?;
    let result = async {
        let mut tasks = JoinSet::new();
        for _ in 0..connections {
            let expected = payload.to_vec();
            tasks.spawn(async move { assert_tcp_xor_roundtrip(addr, &expected).await });
        }
        while let Some(joined) = tasks.join_next().await {
            joined.context("stream task panicked")??;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    finish(peers, result).await
}

#[tokio::test]
async fn test_simple_tls() -> Result<()> {
    let cert = LocalCert::generate()?;
    let server = cert.server_stream("raw");
    let certificate = server["tlsSettings"]["certificates"][0]["certificate"].clone();
    let client = json!({
        "network": "raw",
        "security": "tls",
        "tlsSettings": {
            "serverName": "localhost",
            "certificates": [{"certificate": certificate}]
        }
    });
    run_tcp_pair(Roles::RustBoth, &vless(server, client), &payload(4096)).await
}

#[tokio::test]
async fn test_auto_issued_certificate() -> Result<()> {
    // Port of upstream TestAutoIssuingCertificate: the server holds only a CA
    // with usage issue, and issues a fresh leaf for the client's SNI.
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.distinguished_name
        .push(DnType::CommonName, "Scenario Root CA");
    let key = KeyPair::generate().context("generating CA key")?;
    let cert = ca.self_signed(&key).context("self-signing CA")?;
    let cert_lines = cert.pem().lines().map(str::to_owned).collect::<Vec<_>>();
    let key_lines = key
        .serialize_pem()
        .lines()
        .map(str::to_owned)
        .collect::<Vec<_>>();

    let server = json!({
        "network": "raw",
        "security": "tls",
        "tlsSettings": {
            "certificates": [{
                "certificate": cert_lines,
                "key": key_lines,
                "usage": "issue",
                "buildChain": true
            }]
        }
    });
    let client = json!({
        "network": "raw",
        "security": "tls",
        "tlsSettings": {
            "serverName": "example.com",
            "certificates": [{"certificate": cert_lines, "usage": "verify"}]
        }
    });
    let pair = vless(server, client);
    run_sequential(&pair, &[payload(1024), payload(2048), payload(1024)]).await
}

#[tokio::test]
async fn test_auto_generated_self_signed_certificate() -> Result<()> {
    use rustls::{
        ClientConfig, DigitallySignedStruct, SignatureScheme,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        pki_types::{CertificateDer, ServerName, UnixTime},
    };
    use sha2::{Digest, Sha256};
    use std::sync::{Arc, Mutex};
    use xray_tests::harness::{RustInstanceHandle, loopback, pick_free_port};

    #[derive(Debug)]
    struct CaptureCertVerifier {
        leaf: Arc<Mutex<Option<Vec<u8>>>>,
        algs: rustls::crypto::WebPkiSupportedAlgorithms,
    }

    impl ServerCertVerifier for CaptureCertVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            *self.leaf.lock().unwrap() = Some(end_entity.as_ref().to_vec());
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.algs.supported_schemes()
        }
    }

    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mock = MockTcpServer::xor().await?;
    let server_port = pick_free_port()?;
    let client_port = pick_free_port()?;
    // A TLS server with no configured certificates generates a self-signed one.
    let server = json!({
        "network": "raw",
        "security": "tls",
        "tlsSettings": {}
    });
    let insecure_client = json!({
        "network": "raw",
        "security": "tls",
        "tlsSettings": {"serverName": "localhost", "allowInsecure": true}
    });
    let server_pair = vless(server.clone(), insecure_client);
    let server_handle = RustInstanceHandle::start(&server_pair.server_config(server_port)).await?;
    let err = RustInstanceHandle::start(&server_pair.client_config(
        client_port,
        server_port,
        mock.addr(),
        "tcp",
    ))
    .await
    .err()
    .context("allowInsecure must be rejected in v26.12.22")?;
    ensure!(
        format!("{err:#}").contains("allowInsecure"),
        "unexpected error for allowInsecure: {err:#}"
    );

    let leaf = Arc::new(Mutex::new(None));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(CaptureCertVerifier {
        leaf: Arc::clone(&leaf),
        algs: provider.signature_verification_algorithms,
    });
    let tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let stream = TcpStream::connect(loopback(server_port)).await?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let _tls = connector
        .connect(ServerName::try_from("localhost")?, stream)
        .await?;
    let leaf_der = leaf
        .lock()
        .unwrap()
        .clone()
        .context("server did not present a self-signed certificate")?;
    let pin = hex::encode(Sha256::digest(&leaf_der));

    let pinned_client = json!({
        "network": "raw",
        "security": "tls",
        "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": pin}
    });
    let pinned_pair = vless(server, pinned_client);
    let client_handle = RustInstanceHandle::start(&pinned_pair.client_config(
        client_port,
        server_port,
        mock.addr(),
        "tcp",
    ))
    .await?;
    assert_tcp_xor_roundtrip(loopback(client_port), &payload(4096)).await?;
    client_handle.shutdown().await?;
    server_handle.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn test_tls_over_kcp() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = vless(cert.server_stream("kcp"), cert.client_stream("kcp"));
    run_tcp_pair(Roles::RustBoth, &pair, &payload(4096)).await
}

#[tokio::test]
async fn test_tls_over_ws() -> Result<()> {
    let cert = LocalCert::generate()?;
    let server = with_settings(
        cert.server_stream("ws"),
        json!({"wsSettings": {"path": "/ws"}}),
    );
    let client = with_settings(
        cert.client_stream("ws"),
        json!({"wsSettings": {"path": "/ws"}}),
    );
    let pair = vless(server, client);
    run_concurrent(&pair, &payload(64 * 1024), 3).await
}

#[tokio::test]
async fn test_ws_early_data() -> Result<()> {
    let pair = vless(
        json!({"network": "ws", "wsSettings": {"path": "/early"}}),
        json!({"network": "ws", "wsSettings": {"path": "/early?ed=2048"}}),
    );
    // Small first write exercises the Sec-WebSocket-Protocol early-data path;
    // a larger write exercises the binary-frame fallback.
    run_sequential(&pair, &[payload(1024), payload(16 * 1024)]).await
}

#[tokio::test]
async fn test_grpc_single() -> Result<()> {
    let cert = LocalCert::generate()?;
    let service = json!({"serviceName": "🍉"});
    let server = with_settings(cert.server_stream("grpc"), json!({"grpcSettings": service}));
    let client = with_settings(cert.client_stream("grpc"), json!({"grpcSettings": service}));
    let pair = vless(server, client);
    run_concurrent(&pair, &payload(64 * 1024), 3).await
}

#[tokio::test]
async fn test_grpc_multi_mode() -> Result<()> {
    let cert = LocalCert::generate()?;
    let server = with_settings(
        cert.server_stream("grpc"),
        json!({"grpcSettings": {"serviceName": "🍉"}}),
    );
    let client = with_settings(
        cert.client_stream("grpc"),
        json!({"grpcSettings": {"serviceName": "🍉", "multiMode": true}}),
    );
    let pair = vless(server, client);
    run_concurrent(&pair, &payload(64 * 1024), 3).await
}

#[tokio::test]
async fn test_tls_pinned_cert() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = vless(cert.server_stream("raw"), cert.client_stream("raw"));
    run_tcp_pair(Roles::RustBoth, &pair, &payload(4096)).await
}

#[tokio::test]
async fn test_tls_pinned_wrong_cert_rejected() -> Result<()> {
    let server_cert = LocalCert::generate()?;
    let wrong_cert = LocalCert::generate()?;
    ensure!(
        server_cert.der() != wrong_cert.der(),
        "generated certificates must differ"
    );
    let pair = vless(
        server_cert.server_stream("raw"),
        wrong_cert.client_stream("raw"),
    );
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, origin.addr(), "tcp").await?;
    let sent = payload(1024);
    let result = async {
        let rejected = timeout(IO_TIMEOUT, async {
            let mut stream = TcpStream::connect(addr).await?;
            let mut reply = [0u8; 64];
            let _ = stream.write_all(&sent).await;
            match stream.read(&mut reply).await {
                Ok(0) => Ok::<bool, std::io::Error>(true),
                Ok(_) => Ok(false),
                Err(_) => Ok(true),
            }
        })
        .await
        .context("wrong pinned certificate did not reject the connection in time")??;
        ensure!(
            rejected,
            "client accepted a certificate whose pin did not match"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    finish(peers, result).await
}

#[tokio::test]
async fn test_httpupgrade() -> Result<()> {
    let pair = vless(
        json!({
            "network": "httpupgrade",
            "httpupgradeSettings": {"path": "/upgrade", "host": "example.com"}
        }),
        json!({
            "network": "httpupgrade",
            "httpupgradeSettings": {"path": "/upgrade", "host": "example.com"}
        }),
    );
    run_tcp_pair(Roles::RustBoth, &pair, &payload(8192)).await
}

#[tokio::test]
async fn test_httpupgrade_tls() -> Result<()> {
    let cert = LocalCert::generate()?;
    let server = with_settings(
        cert.server_stream("httpupgrade"),
        json!({"httpupgradeSettings": {"path": "/upgrade-tls"}}),
    );
    let client = with_settings(
        cert.client_stream("httpupgrade"),
        json!({"httpupgradeSettings": {"path": "/upgrade-tls"}}),
    );
    let pair = vless(server, client);
    run_tcp_pair(Roles::RustBoth, &pair, &payload(8192)).await
}

async fn run_xhttp(mode: &str) -> Result<()> {
    let settings = json!({
        "network": "xhttp",
        "xhttpSettings": {"path": "/sh", "mode": mode}
    });
    let pair = vless(settings.clone(), settings);
    run_tcp_pair(Roles::RustBoth, &pair, &payload(8192)).await
}

#[tokio::test]
async fn test_xhttp_packet_up() -> Result<()> {
    run_xhttp("packet-up").await
}

#[tokio::test]
async fn test_xhttp_stream_up() -> Result<()> {
    run_xhttp("stream-up").await
}

#[tokio::test]
async fn test_xhttp_stream_one() -> Result<()> {
    run_xhttp("stream-one").await
}

#[tokio::test]
async fn test_xhttp_packet_up_tls() -> Result<()> {
    let cert = LocalCert::generate()?;
    let server = with_settings(
        cert.server_stream("xhttp"),
        json!({"xhttpSettings": {"path": "/sh", "mode": "packet-up"}}),
    );
    let client = with_settings(
        cert.client_stream("xhttp"),
        json!({"xhttpSettings": {"path": "/sh", "mode": "packet-up"}}),
    );
    let pair = vless(server, client);
    run_tcp_pair(Roles::RustBoth, &pair, &payload(16 * 1024)).await
}

#[tokio::test]
async fn test_http_connection_header() -> Result<()> {
    // Port of upstream TestHTTPConnectionHeader: raw transport wrapped in a
    // one-time HTTP request/response header in both directions.
    let settings = json!({
        "network": "raw",
        "rawSettings": {"header": {"type": "http"}}
    });
    let pair = vless(settings.clone(), settings);
    run_tcp_pair(Roles::RustBoth, &pair, &payload(1024)).await
}

#[tokio::test]
async fn test_http_connection_header_custom() -> Result<()> {
    let settings = json!({
        "network": "raw",
        "rawSettings": {
            "header": {
                "type": "http",
                "request": {
                    "version": "1.1",
                    "method": "GET",
                    "path": ["/obfs"],
                    "headers": {
                        "Host": ["example.com"],
                        "User-Agent": ["Xray-Test/1.0"]
                    }
                },
                "response": {
                    "version": "1.1",
                    "status": "200",
                    "reason": "OK",
                    "headers": {
                        "Content-Type": ["application/octet-stream"],
                        "Connection": ["keep-alive"]
                    }
                }
            }
        }
    });
    let pair = vless(settings.clone(), settings);
    run_tcp_pair(Roles::RustBoth, &pair, &payload(8192)).await
}
