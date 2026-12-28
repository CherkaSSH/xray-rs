//! Rust-to-Rust ports of upstream `socks_test.go`, `http_test.go`, and
//! `dokodemo_test.go`. Every positive assertion compares payloads byte-for-byte
//! (the origin XORs with `XOR_KEY`), and negative checks require exact protocol
//! rejections.

use std::net::{SocketAddr, TcpListener};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use xray_tests::{
    config_builders::{
        LOOPBACK, ProxyPair, TEST_UUID, config, dokodemo, freedom, inbound, outbound,
    },
    harness::{
        IO_TIMEOUT, Roles, RunningPair, RustInstanceHandle, assert_stream_xor_roundtrip,
        assert_tcp_xor_roundtrip, assert_udp_xor_roundtrip, loopback, pick_free_port,
    },
    mock_servers::{MockHttpServer, MockTcpServer, MockUdpServer, xor},
};

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(37).wrapping_add(11)) as u8)
        .collect()
}

async fn connect_tcp(addr: SocketAddr) -> Result<TcpStream> {
    let stream = timeout(IO_TIMEOUT, TcpStream::connect(addr))
        .await
        .context("TCP connect timed out")?
        .with_context(|| format!("connecting to {addr}"))?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

async fn write_all(stream: &mut TcpStream, bytes: &[u8]) -> Result<()> {
    timeout(IO_TIMEOUT, stream.write_all(bytes))
        .await
        .context("write timed out")??;
    Ok(())
}

async fn read_exact(stream: &mut TcpStream, buf: &mut [u8]) -> Result<()> {
    timeout(IO_TIMEOUT, stream.read_exact(buf))
        .await
        .context("read timed out")??;
    Ok(())
}

async fn read_http_head(stream: &mut TcpStream) -> Result<String> {
    timeout(IO_TIMEOUT, async {
        let mut head = Vec::new();
        loop {
            let byte = stream.read_u8().await?;
            head.push(byte);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            ensure!(head.len() <= 64 * 1024, "HTTP head too large");
        }
        String::from_utf8(head).context("HTTP head is not UTF-8")
    })
    .await
    .context("reading HTTP response head timed out")?
}

async fn read_rest(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    timeout(IO_TIMEOUT, stream.read_to_end(&mut body))
        .await
        .context("reading HTTP body timed out")??;
    Ok(body)
}

fn status_code(head: &str) -> Result<u16> {
    let line = head.lines().next().context("missing HTTP status line")?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or_default();
    let code = parts.next().context("missing HTTP status code")?;
    ensure!(
        version.starts_with("HTTP/1."),
        "unexpected status line: {line:?}"
    );
    code.parse::<u16>()
        .with_context(|| format!("non-numeric status code in {line:?}"))
}

async fn raw_http_request(proxy: SocketAddr, request: &str) -> Result<(String, Vec<u8>)> {
    let mut stream = connect_tcp(proxy).await?;
    write_all(&mut stream, request.as_bytes()).await?;
    let head = read_http_head(&mut stream).await?;
    let body = read_rest(&mut stream).await?;
    Ok((head, body))
}

async fn assert_eof(stream: &mut TcpStream) -> Result<()> {
    let mut byte = [0u8; 1];
    let n = timeout(IO_TIMEOUT, stream.read(&mut byte))
        .await
        .context("waiting for EOF timed out")??;
    ensure!(n == 0, "expected EOF, received byte {byte:?}");
    Ok(())
}

async fn socks5_greeting(stream: &mut TcpStream, methods: &[u8]) -> Result<()> {
    let mut greeting = vec![5, methods.len() as u8];
    greeting.extend_from_slice(methods);
    write_all(stream, &greeting).await
}

fn socks5_connect_request(dest: SocketAddr) -> Vec<u8> {
    let mut request = vec![5, 1, 0, 1];
    match dest.ip() {
        std::net::IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
        std::net::IpAddr::V6(_) => panic!("test helper expects IPv4"),
    }
    request.extend_from_slice(&dest.port().to_be_bytes());
    request
}

async fn socks5_auth(stream: &mut TcpStream, user: &str, pass: &str) -> Result<[u8; 2]> {
    let mut request = vec![1, user.len() as u8];
    request.extend_from_slice(user.as_bytes());
    request.push(pass.len() as u8);
    request.extend_from_slice(pass.as_bytes());
    write_all(stream, &request).await?;
    let mut reply = [0u8; 2];
    read_exact(stream, &mut reply).await?;
    Ok(reply)
}

async fn socks5_connect(stream: &mut TcpStream, dest: SocketAddr) -> Result<()> {
    write_all(stream, &socks5_connect_request(dest)).await?;
    let mut reply = [0u8; 10];
    read_exact(stream, &mut reply).await?;
    ensure!(
        reply[0] == 5 && reply[1] == 0,
        "SOCKS5 CONNECT rejected: {reply:?}"
    );
    ensure!(reply[3] == 1, "unexpected SOCKS5 address type: {reply:?}");
    Ok(())
}

#[tokio::test]
async fn socks_tcp_bridge() -> Result<()> {
    let pair = ProxyPair::new(
        "socks",
        json!({
            "auth": "password",
            "accounts": [{"user": "Test Account", "pass": "Test Password"}],
            "ip": LOOPBACK,
            "udp": false
        }),
        json!({"user": "Test Account", "pass": "Test Password"}),
    );
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, origin.addr(), "tcp").await?;
    let result = assert_tcp_xor_roundtrip(addr, &payload(1024)).await;
    let result = result.with_context(|| peers.logs());
    let shutdown = peers.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn socks_with_http_request() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let server_port = pick_free_port()?;
    let server_config = config(
        inbound(
            "socks",
            server_port,
            json!({
                "auth": "password",
                "accounts": [{"user": "Test Account", "pass": "Test Password"}],
                "ip": LOOPBACK,
                "udp": false
            }),
        ),
        freedom(),
    );
    let client_port = pick_free_port()?;
    let client_config = config(
        dokodemo(client_port, origin.addr(), "tcp"),
        outbound(
            "http",
            json!({
                "address": LOOPBACK,
                "port": server_port,
                "user": "Test Account",
                "pass": "Test Password"
            }),
        ),
    );
    let peers = RunningPair::start(Roles::RustBoth, &server_config, &client_config).await?;
    let result = assert_tcp_xor_roundtrip(loopback(client_port), &payload(1024)).await;
    let result = result.with_context(|| peers.logs());
    let shutdown = peers.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn socks_udp_bridge() -> Result<()> {
    let pair = ProxyPair::new(
        "socks",
        json!({
            "auth": "password",
            "accounts": [{"user": "Test Account", "pass": "Test Password"}],
            "ip": LOOPBACK,
            "udp": true
        }),
        json!({"user": "Test Account", "pass": "Test Password"}),
    );
    let origin = MockUdpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, origin.addr(), "udp").await?;
    let result = assert_udp_xor_roundtrip(addr, &payload(1024)).await;
    let result = result.with_context(|| peers.logs());
    let shutdown = peers.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn socks_udp_bridge_with_routing() -> Result<()> {
    let origin = MockUdpServer::xor().await?;
    let server_port = pick_free_port()?;
    let mut server_config = config(
        inbound(
            "socks",
            server_port,
            json!({"auth": "noauth", "ip": LOOPBACK, "udp": true}),
        ),
        freedom(),
    );
    // The default egress is block; only the routing rule can allow the datagram.
    server_config["outbounds"] = json!([
        {"tag": "blocked", "protocol": "freedom", "settings": {"firewall": [{"action": "block"}]}},
        {"tag": "out", "protocol": "freedom", "settings": {"firewall": [{"action": "allow"}]}}
    ]);
    server_config["routing"] = json!({
        "rules": [{"type": "field", "inboundTag": ["in"], "outboundTag": "out"}]
    });
    let server = RustInstanceHandle::start(&server_config).await?;
    let client_port = pick_free_port()?;
    let client_config =
        ProxyPair::socks().client_config(client_port, server_port, origin.addr(), "udp");
    let client = RustInstanceHandle::start(&client_config).await?;
    let result = assert_udp_xor_roundtrip(loopback(client_port), &payload(1024)).await;
    let shutdown_client = client.shutdown().await;
    let shutdown_server = server.shutdown().await;
    result.and(shutdown_client).and(shutdown_server)
}

#[tokio::test]
async fn socks_noauth_and_socks4_conformance() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let config = config(
        inbound(
            "socks",
            port,
            json!({"auth": "noauth", "ip": LOOPBACK, "udp": false}),
        ),
        freedom(),
    );
    let instance = RustInstanceHandle::start(&config).await?;
    let result = async {
        // SOCKS5 with NO_AUTH.
        let mut stream = connect_tcp(loopback(port)).await?;
        socks5_greeting(&mut stream, &[0]).await?;
        let mut method = [0u8; 2];
        read_exact(&mut stream, &mut method).await?;
        ensure!(
            method == [5, 0],
            "unexpected SOCKS5 method reply: {method:?}"
        );
        socks5_connect(&mut stream, origin.addr()).await?;
        assert_stream_xor_roundtrip(&mut stream, &payload(1024)).await?;

        // SOCKS4 CONNECT to the same IPv4 destination.
        let mut stream = connect_tcp(loopback(port)).await?;
        let mut request = vec![4, 1];
        request.extend_from_slice(&origin.addr().port().to_be_bytes());
        match origin.addr().ip() {
            std::net::IpAddr::V4(ip) => request.extend_from_slice(&ip.octets()),
            std::net::IpAddr::V6(_) => panic!("test helper expects IPv4"),
        }
        request.push(0); // empty USERID
        write_all(&mut stream, &request).await?;
        let mut reply = [0u8; 8];
        read_exact(&mut stream, &mut reply).await?;
        ensure!(
            reply == [0, 90, 0, 0, 0, 0, 0, 0],
            "unexpected SOCKS4 reply: {reply:?}"
        );
        assert_stream_xor_roundtrip(&mut stream, &payload(1024)).await
    }
    .await;
    let shutdown = instance.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn socks_userpass_auth_valid_and_rejected() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let config = config(
        inbound(
            "socks",
            port,
            json!({
                "auth": "password",
                "accounts": [{"user": "Test Account", "pass": "Test Password"}],
                "ip": LOOPBACK,
                "udp": false
            }),
        ),
        freedom(),
    );
    let instance = RustInstanceHandle::start(&config).await?;
    let result = async {
        // Valid credentials complete the handshake and the tunnel roundtrips.
        let mut stream = connect_tcp(loopback(port)).await?;
        socks5_greeting(&mut stream, &[2]).await?;
        let mut method = [0u8; 2];
        read_exact(&mut stream, &mut method).await?;
        ensure!(
            method == [5, 2],
            "expected USER/PASS method selection, got {method:?}"
        );
        let auth = socks5_auth(&mut stream, "Test Account", "Test Password").await?;
        ensure!(auth == [1, 0], "valid credentials were rejected: {auth:?}");
        socks5_connect(&mut stream, origin.addr()).await?;
        assert_stream_xor_roundtrip(&mut stream, &payload(1024)).await?;

        // Wrong password: RFC 1929 failure status, then EOF.
        let mut stream = connect_tcp(loopback(port)).await?;
        socks5_greeting(&mut stream, &[2]).await?;
        read_exact(&mut stream, &mut method).await?;
        ensure!(method == [5, 2], "unexpected method reply: {method:?}");
        let auth = socks5_auth(&mut stream, "Test Account", "Wrong Password").await?;
        ensure!(
            auth == [1, 0xff],
            "wrong password was not rejected: {auth:?}"
        );
        assert_eof(&mut stream).await?;

        // Unknown user is rejected identically.
        let mut stream = connect_tcp(loopback(port)).await?;
        socks5_greeting(&mut stream, &[2]).await?;
        read_exact(&mut stream, &mut method).await?;
        ensure!(method == [5, 2], "unexpected method reply: {method:?}");
        let auth = socks5_auth(&mut stream, "Nobody", "Test Password").await?;
        ensure!(auth == [1, 0xff], "unknown user was not rejected: {auth:?}");
        assert_eof(&mut stream).await?;

        // A client that does not offer USER/PASS is refused with 0xff.
        let mut stream = connect_tcp(loopback(port)).await?;
        socks5_greeting(&mut stream, &[0]).await?;
        let mut method = [0u8; 2];
        read_exact(&mut stream, &mut method).await?;
        ensure!(
            method == [5, 0xff],
            "expected no acceptable methods reply, got {method:?}"
        );
        assert_eof(&mut stream).await
    }
    .await;
    let shutdown = instance.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn http_conformance() -> Result<()> {
    let origin = MockHttpServer::start().await?;
    let port = pick_free_port()?;
    let instance =
        RustInstanceHandle::start(&config(inbound("http", port, json!({})), freedom())).await?;
    let result = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::http(format!("http://{}", loopback(port)))?)
            .timeout(IO_TIMEOUT)
            .build()?;
        let response = client.get(origin.url("/")).send().await?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "unexpected status {}",
            response.status()
        );
        let body = response.bytes().await?;
        ensure!(body.as_ref() == b"Home", "unexpected body: {body:?}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let shutdown = instance.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn http_error_responses() -> Result<()> {
    let port = pick_free_port()?;
    let instance =
        RustInstanceHandle::start(&config(inbound("http", port, json!({})), freedom())).await?;
    let result = async {
        // A malformed request line is rejected with the exact 400 response.
        let mut stream = connect_tcp(loopback(port)).await?;
        write_all(&mut stream, b"NOT HTTP\r\n\r\n").await?;
        let head = read_http_head(&mut stream).await?;
        ensure!(
            head.starts_with("HTTP/1.1 400 Bad Request\r\n"),
            "unexpected malformed-request response: {head:?}"
        );
        ensure!(
            status_code(&head)? == 400,
            "expected 400 status, got {head:?}"
        );

        // Dialing a refused loopback port fails the dispatch and reports 502.
        let refused = {
            let listener = TcpListener::bind(loopback(0))?;
            let addr = listener.local_addr()?;
            drop(listener);
            addr
        };
        let mut stream = connect_tcp(loopback(port)).await?;
        let request = format!(
            "GET http://{refused}/ HTTP/1.1\r\nHost: {refused}\r\nConnection: close\r\n\r\n"
        );
        write_all(&mut stream, request.as_bytes()).await?;
        let head = read_http_head(&mut stream).await?;
        ensure!(
            head.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "unexpected unreachable-upstream response: {head:?}"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let shutdown = instance.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn http_connect_method() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let instance =
        RustInstanceHandle::start(&config(inbound("http", port, json!({})), freedom())).await?;
    let result = async {
        let mut stream = connect_tcp(loopback(port)).await?;
        let authority = origin.addr();
        let request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nX-a: b\r\nX-b: d\r\n\r\n"
        );
        write_all(&mut stream, request.as_bytes()).await?;
        let head = read_http_head(&mut stream).await?;
        ensure!(
            head.starts_with("HTTP/1.1 200 "),
            "unexpected CONNECT response: {head:?}"
        );
        assert_stream_xor_roundtrip(&mut stream, &payload(64 * 1024)).await
    }
    .await;
    let shutdown = instance.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn http_post() -> Result<()> {
    let origin = MockHttpServer::start().await?;
    let port = pick_free_port()?;
    let instance =
        RustInstanceHandle::start(&config(inbound("http", port, json!({})), freedom())).await?;
    let result = async {
        let client = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::http(format!("http://{}", loopback(port)))?)
            .timeout(IO_TIMEOUT)
            .build()?;
        let body = payload(64 * 1024);
        let response = client
            .post(origin.url("/testpost"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(body.clone())
            .send()
            .await?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "unexpected status {}",
            response.status()
        );
        let received = response.bytes().await?;
        ensure!(
            received.as_ref() == xor(&body).as_slice(),
            "POST response did not match XOR of the request body"
        );
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let shutdown = instance.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn http_basic_auth() -> Result<()> {
    let origin = MockHttpServer::start().await?;
    let port = pick_free_port()?;
    let instance = RustInstanceHandle::start(&config(
        inbound(
            "http",
            port,
            json!({"accounts": [{"user": "a", "pass": "b"}]}),
        ),
        freedom(),
    ))
    .await?;
    let result = async {
        let proxy = loopback(port);
        let uri = format!("http://{}/", origin.addr());
        let host = origin.addr();

        // Missing Proxy-Authorization.
        let request = format!(
            "GET {uri} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        let (head, _) = raw_http_request(proxy, &request).await?;
        ensure!(
            head.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
            "missing credentials did not return 407: {head:?}"
        );

        // Wrong credentials.
        let wrong = STANDARD.encode("a:c");
        let request = format!(
            "GET {uri} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {wrong}\r\nConnection: close\r\n\r\n"
        );
        let (head, _) = raw_http_request(proxy, &request).await?;
        ensure!(
            head.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
            "wrong credentials did not return 407: {head:?}"
        );

        // Correct credentials reach the origin and return its body.
        let good = STANDARD.encode("a:b");
        let request = format!(
            "GET {uri} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {good}\r\nConnection: close\r\n\r\n"
        );
        let (head, body) = raw_http_request(proxy, &request).await?;
        ensure!(
            head.starts_with("HTTP/1.1 200 "),
            "valid credentials did not return 200: {head:?}"
        );
        ensure!(status_code(&head)? == 200, "unexpected status: {head:?}");
        ensure!(body == b"Home", "unexpected body: {body:?}");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    let shutdown = instance.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn http_outbound_server_first() -> Result<()> {
    let target = MockTcpServer::send_first("send first").await?;
    let pair = ProxyPair::http();
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, target.addr(), "tcp").await?;
    let result = async {
        let mut stream = connect_tcp(addr).await?;
        let mut greeting = [0u8; 10];
        read_exact(&mut stream, &mut greeting).await?;
        ensure!(
            &greeting == b"send first",
            "unexpected first response: {:?}",
            String::from_utf8_lossy(&greeting)
        );
        assert_stream_xor_roundtrip(&mut stream, &payload(1024)).await
    }
    .await;
    let result = result.with_context(|| peers.logs());
    let shutdown = peers.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn dokodemo_tcp_forwarding() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "auto");
    let origin = MockTcpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, origin.addr(), "tcp").await?;
    let result = assert_tcp_xor_roundtrip(addr, &payload(1024)).await;
    let result = result.with_context(|| peers.logs());
    let shutdown = peers.shutdown().await;
    result.and(shutdown)
}

#[tokio::test]
async fn dokodemo_udp_forwarding() -> Result<()> {
    let pair = ProxyPair::vmess(TEST_UUID, "auto");
    let origin = MockUdpServer::xor().await?;
    let (peers, addr) = RunningPair::forward(Roles::RustBoth, &pair, origin.addr(), "udp").await?;
    let result = assert_udp_xor_roundtrip(addr, &payload(1024)).await;
    let result = result.with_context(|| peers.logs());
    let shutdown = peers.shutdown().await;
    result.and(shutdown)
}
