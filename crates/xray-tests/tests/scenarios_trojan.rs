//! Rust-to-Rust ports of Xray's Trojan TLS and fallback scenario tests.

use std::net::SocketAddr;

use anyhow::{Context, Result};
use serde_json::json;
use sha2::{Digest, Sha224};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use xray_tests::{
    config_builders::{LocalCert, ProxyPair, config, freedom, inbound},
    harness::{
        IO_TIMEOUT, Roles, RustInstanceHandle, loopback, pick_free_port, run_tcp_pair, run_udp_pair,
    },
    mock_servers::MockHttpServer,
};

const PASSWORD: &str = "trojan-password";

fn tcp_payload() -> Vec<u8> {
    (0..=255u8).cycle().take(64 * 1024).collect()
}

fn udp_payload() -> Vec<u8> {
    (0..=255u8).cycle().take(1024).collect()
}

#[tokio::test]
async fn test_trojan_tls_tcp() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = ProxyPair::trojan(PASSWORD)
        .with_streams(cert.server_stream("tcp"), cert.client_stream("tcp"));
    run_tcp_pair(Roles::RustBoth, &pair, &tcp_payload()).await
}

#[tokio::test]
async fn test_trojan_tls_udp() -> Result<()> {
    let cert = LocalCert::generate()?;
    let pair = ProxyPair::trojan(PASSWORD)
        .with_streams(cert.server_stream("tcp"), cert.client_stream("tcp"));
    run_udp_pair(Roles::RustBoth, &pair, &udp_payload()).await
}

fn fallback_config(port: u16, fallback: SocketAddr) -> serde_json::Value {
    config(
        inbound(
            "trojan",
            port,
            json!({
                "users": [{"password": PASSWORD}],
                "fallbacks": [{"dest": fallback.to_string(), "type": "tcp"}],
            }),
        ),
        freedom(),
    )
}

async fn raw_exchange(addr: SocketAddr, request: &[u8]) -> Result<Vec<u8>> {
    timeout(IO_TIMEOUT, async {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_all(request).await?;
        stream.flush().await?;
        let mut response = Vec::new();
        let mut buffer = [0; 4096];
        let header_end = loop {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                return Ok::<_, std::io::Error>(response);
            }
            response.extend_from_slice(&buffer[..n]);
            if let Some(pos) = response.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&response[..header_end]);
        let length = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while response.len() < header_end + length {
            let n = stream.read(&mut buffer).await?;
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buffer[..n]);
        }
        Ok(response)
    })
    .await
    .context("Trojan fallback HTTP exchange timed out")?
    .context("Trojan fallback HTTP exchange failed")
}

#[tokio::test]
async fn test_trojan_http_fallback() -> Result<()> {
    let fallback = MockHttpServer::start().await?;
    let port = pick_free_port()?;
    let server = RustInstanceHandle::start(&fallback_config(port, fallback.addr())).await?;
    let addr = loopback(port);

    let request = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let response = raw_exchange(addr, request).await?;
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing HTTP header terminator")?;
    let head = std::str::from_utf8(&response[..split])?;
    assert!(
        head.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected fallback response: {head}"
    );
    let body = &response[split + 4..];
    assert_eq!(body, b"Home", "unexpected fallback body: {body:?}");

    // A well-formed Trojan login with the wrong password must also reach the fallback.
    let mut wrong = hex::encode(Sha224::digest(b"wrong-password")).into_bytes();
    wrong.extend_from_slice(b"\r\n");
    wrong.push(1); // Trojan TCP command
    wrong.push(1); // IPv4 address family
    wrong.extend_from_slice(&[127, 0, 0, 1]);
    wrong.extend_from_slice(&80u16.to_be_bytes());
    wrong.extend_from_slice(b"\r\n");
    wrong.extend_from_slice(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    let response = raw_exchange(addr, &wrong).await?;
    let head = std::str::from_utf8(&response)
        .unwrap_or_default()
        .split("\r\n")
        .next()
        .unwrap_or_default();
    assert!(
        head.starts_with("HTTP/1.1 400 "),
        "wrong-password Trojan traffic did not reach HTTP fallback: {response:?}"
    );

    server.shutdown().await
}
