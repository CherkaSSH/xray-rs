//! Ported upstream `testing/scenarios/{feature,dns,reverse,wireguard,command,metrics,policy}_test.go`
//! scenarios (Rust-to-Rust).

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures_util::future::try_join_all;
use hickory_proto::{
    op::{Message as DnsMessage, MessageType, Query},
    rr::{Name, RData, RecordType, rdata::A},
};
use http::uri::PathAndQuery;
use prost::Message as ProstMessage;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_rustls::TlsConnector;
use tonic::{
    client::Grpc,
    codec::ProstCodec,
    transport::{Channel, Endpoint},
};
use xray_app::commander::proto::*;
use xray_tests::{
    config_builders::{LOOPBACK, config, dokodemo, freedom, inbound, outbound},
    harness::{
        IO_TIMEOUT, RustInstanceHandle, assert_stream_xor_roundtrip, assert_tcp_xor_roundtrip,
        assert_udp_xor_roundtrip, loopback, pick_free_port,
    },
    mock_servers::{MockHttpServer, MockTcpServer, MockUdpServer},
};

const SCENARIO_TIMEOUT: Duration = Duration::from_secs(60);
const HTTP_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\nCache-Control: max-age=3600, public\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
const WG_SERVER_PRIVATE: &str = "EGs4lTSJPmgELx6YiJAmPR2meWi6bY+e9rTdCipSj10=";
const WG_CLIENT_PRIVATE: &str = "CPQSpgxgdQRZa5SUbT3HLv+mmDVHLW5YR/rQlzum/2I=";

fn payload(size: usize, seed: u8) -> Vec<u8> {
    (0..size)
        .map(|index| {
            (index as u32)
                .wrapping_mul(131)
                .wrapping_add(u32::from(seed) * 17) as u8
        })
        .collect()
}

fn unique_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn with_log(mut config: Value) -> Value {
    config["log"] = json!({"logLevel": "warning", "access": "none"});
    config
}

fn named_dokodemo(tag: &str, port: u16, target: SocketAddr, network: &str) -> Value {
    let mut value = dokodemo(port, target, network);
    value["tag"] = json!(tag);
    value
}

async fn start(config: &Value) -> Result<RustInstanceHandle> {
    timeout(Duration::from_secs(15), RustInstanceHandle::start(config))
        .await
        .context("instance startup timed out")?
        .with_context(|| format!("starting configuration:\n{config:#}"))
}

/// Shut every instance down even when the scenario failed.
async fn finish(result: Result<()>, instances: Vec<RustInstanceHandle>) -> Result<()> {
    let mut shutdown_error = None;
    for instance in instances.into_iter().rev() {
        if let Err(error) = instance.shutdown().await {
            shutdown_error.get_or_insert(error);
        }
    }
    match (result, shutdown_error) {
        (Err(error), _) => Err(error),
        (Ok(()), Some(error)) => Err(error),
        (Ok(()), None) => Ok(()),
    }
}

async fn bounded<F, T>(label: &str, future: F) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    match timeout(SCENARIO_TIMEOUT, future).await {
        Ok(result) => result,
        Err(_) => Err(anyhow!("{label} timed out after {SCENARIO_TIMEOUT:?}")),
    }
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

async fn read_all<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    timeout(IO_TIMEOUT, async {
        let mut response = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
        }
        Ok::<_, anyhow::Error>(response)
    })
    .await
    .context("timed out reading response")?
}

fn assert_http_response(response: &[u8], expected_body: &str) -> Result<()> {
    let text = std::str::from_utf8(response).context("HTTP response is not UTF-8")?;
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .context("HTTP response lacks a header terminator")?;
    ensure!(
        headers.starts_with("HTTP/1.1 200 OK"),
        "unexpected HTTP status: {:?}",
        headers.lines().next().unwrap_or_default()
    );
    ensure!(
        body == expected_body,
        "expected HTTP body {expected_body:?}, got {body:?}"
    );
    Ok(())
}

async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> Result<TcpStream> {
    let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(proxy))
        .await
        .context("SOCKS5 connect timed out")?
        .with_context(|| format!("connecting to SOCKS5 proxy {proxy}"))?;
    timeout(IO_TIMEOUT, async {
        stream.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0u8; 2];
        stream.read_exact(&mut greeting).await?;
        ensure!(greeting == [5, 0], "SOCKS5 greeting failed: {greeting:?}");
        let mut request = vec![5, 1, 0];
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            request.push(1);
            request.extend_from_slice(&ip.octets());
        } else if let Ok(ip) = host.parse::<Ipv6Addr>() {
            request.push(4);
            request.extend_from_slice(&ip.octets());
        } else {
            let bytes = host.as_bytes();
            ensure!(bytes.len() <= 255, "SOCKS5 domain is too long");
            request.push(3);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
        request.extend_from_slice(&port.to_be_bytes());
        stream.write_all(&request).await?;
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await?;
        ensure!(
            reply[0] == 5 && reply[1] == 0,
            "SOCKS5 CONNECT failed: {reply:?}"
        );
        let skip = match reply[3] {
            1 => 6usize,
            4 => 18usize,
            3 => {
                let len = stream.read_u8().await?;
                usize::from(len) + 2
            }
            other => bail!("SOCKS5 reply has invalid address type {other}"),
        };
        if skip <= 18 {
            let mut ignored = [0u8; 18];
            stream.read_exact(&mut ignored[..skip]).await?;
        } else {
            let mut ignored = vec![0u8; skip];
            stream.read_exact(&mut ignored).await?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("SOCKS5 handshake timed out")??;
    Ok(stream)
}

/// Connect, write one payload and require the peer to close without echoing XOR data.
async fn assert_rejected(addr: SocketAddr, data: &[u8]) -> Result<()> {
    let connect = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .context("rejection connect timed out")?;
    let Ok(mut stream) = connect else {
        return Ok(());
    };
    timeout(Duration::from_secs(3), async {
        let _ = stream.write_all(data).await;
        let mut buf = [0u8; 64];
        match stream.read(&mut buf).await {
            Ok(0) => Ok(()),
            Ok(n) => bail!("unexpected {n} bytes returned on rejected connection"),
            Err(_) => Ok(()),
        }
    })
    .await
    .context("rejected connection stayed open")?
}

async fn dns_query_a(server: SocketAddr, domain: &str) -> Result<IpAddr> {
    let mut message = DnsMessage::new();
    message
        .set_id(0x5a3c)
        .set_recursion_desired(true)
        .add_query(Query::query(
            Name::from_ascii(format!("{domain}."))?,
            RecordType::A,
        ));
    let bytes = message.to_vec()?;
    let socket = UdpSocket::bind(loopback(0)).await?;
    socket.connect(server).await?;
    let reply = timeout(IO_TIMEOUT, async {
        socket.send(&bytes).await?;
        let mut buf = vec![0u8; 4096];
        let n = socket.recv(&mut buf).await?;
        Ok::<_, anyhow::Error>(buf[..n].to_vec())
    })
    .await
    .context("DNS query timed out")??;
    let response =
        DnsMessage::from_vec(&reply).map_err(|error| anyhow!("invalid DNS reply: {error}"))?;
    ensure!(response.id() == 0x5a3c, "DNS response ID mismatch");
    ensure!(
        response.message_type() == MessageType::Response,
        "DNS reply is not a response"
    );
    let mut ips = Vec::new();
    for record in response.answers() {
        if let Some(RData::A(A(ip))) = record.data() {
            ips.push(IpAddr::V4(*ip));
        }
    }
    ensure!(
        ips.len() == 1,
        "expected one A record, received {}",
        ips.len()
    );
    Ok(ips[0])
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
            .map_err(|status| anyhow!("gRPC service is not ready: {status}"))?;
        let response = grpc
            .unary(
                tonic::Request::new(request),
                path,
                ProstCodec::<Req, Resp>::default(),
            )
            .await
            .map_err(|status| anyhow!("gRPC call failed: {status}"))?;
        Ok::<Resp, anyhow::Error>(response.into_inner())
    })
    .await
    .context("gRPC call timed out")?
}

fn required_typed<'a>(
    message: &'a Option<TypedMessage>,
    expected: &str,
) -> Result<&'a TypedMessage> {
    let message = message
        .as_ref()
        .with_context(|| format!("missing typed message {expected}"))?;
    ensure!(
        message.r#type == expected,
        "expected typed message {expected}, got {}",
        message.r#type
    );
    Ok(message)
}

// ---------------------------------------------------------------------------
// feature_test.go
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_passive_connection() -> Result<()> {
    let origin = MockTcpServer::send_first("send first").await?;
    let port = pick_free_port()?;
    let config = config(dokodemo(port, origin.addr(), "tcp"), freedom());
    let instance = start(&config).await?;
    let result = bounded("passive connection", async {
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
            .await
            .context("connect timed out")??;
        let mut greeting = [0u8; 10];
        timeout(IO_TIMEOUT, stream.read_exact(&mut greeting))
            .await
            .context("greeting read timed out")??;
        ensure!(
            &greeting == b"send first",
            "unexpected greeting {greeting:?}"
        );
        assert_stream_xor_roundtrip(&mut stream, &payload(1024, 1)).await
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dialer_proxy() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let server_id = unique_uuid();
    let proxy_id = unique_uuid();
    let [server_port, proxy_port, client_port] = pick_ports::<3>()?;
    let server_config = config(
        inbound("vmess", server_port, json!({"users": [{"id": server_id}]})),
        freedom(),
    );
    let proxy_config = config(
        inbound("vmess", proxy_port, json!({"users": [{"id": proxy_id}]})),
        freedom(),
    );
    let client_config = with_log(json!({
        "inbounds": [dokodemo(client_port, origin.addr(), "tcp")],
        "outbounds": [
            {
                "protocol": "vmess",
                "settings": {
                    "address": LOOPBACK,
                    "port": server_port,
                    "id": server_id,
                    "security": "aes-128-gcm",
                },
                "streamSettings": {"sockopt": {"dialerProxy": "proxy"}},
            },
            {
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "address": LOOPBACK,
                    "port": proxy_port,
                    "id": proxy_id,
                    "security": "aes-128-gcm",
                },
            },
        ],
    }));
    let server = start(&server_config).await?;
    let proxy = start(&proxy_config).await?;
    let client = start(&client_config).await?;
    let result = bounded(
        "dialerProxy",
        assert_tcp_xor_roundtrip(loopback(client_port), &payload(1024, 2)),
    )
    .await;
    finish(result, vec![server, proxy, client]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dialer_proxy_over_kcp() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let server_id = unique_uuid();
    let proxy_id = unique_uuid();
    let [server_port, proxy_port, client_port] = pick_ports::<3>()?;
    let mut server_input = inbound("vmess", server_port, json!({"users": [{"id": server_id}]}));
    server_input["streamSettings"] = json!({"network": "kcp"});
    let server_config = config(server_input, freedom());
    let mut proxy_output = freedom();
    proxy_output["streamSettings"] = json!({"network": "kcp"});
    let proxy_config = config(
        inbound("vmess", proxy_port, json!({"users": [{"id": proxy_id}]})),
        proxy_output,
    );
    let client_config = with_log(json!({
        "inbounds": [dokodemo(client_port, origin.addr(), "tcp")],
        "outbounds": [
            {
                "protocol": "vmess",
                "settings": {
                    "address": LOOPBACK,
                    "port": server_port,
                    "id": server_id,
                    "security": "aes-128-gcm",
                },
                "streamSettings": {
                    "network": "kcp",
                    "sockopt": {"dialerProxy": "proxy"},
                },
            },
            {
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "address": LOOPBACK,
                    "port": proxy_port,
                    "id": proxy_id,
                    "security": "aes-128-gcm",
                },
            },
        ],
    }));
    let server = start(&server_config).await?;
    let proxy = start(&proxy_config).await?;
    let client = start(&client_config).await?;
    let result = bounded(
        "dialerProxy over mKCP",
        assert_tcp_xor_roundtrip(loopback(client_port), &payload(1024, 3)),
    )
    .await;
    finish(result, vec![server, proxy, client]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_blackhole_none() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let config = config(
        dokodemo(port, origin.addr(), "tcp"),
        outbound("blackhole", json!({})),
    );
    let instance = start(&config).await?;
    let result = bounded("blackhole none", async {
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
            .await
            .context("connect timed out")??;
        stream.write_all(b"blocked payload").await?;
        let mut buf = [0u8; 16];
        let n = timeout(Duration::from_secs(3), stream.read(&mut buf))
            .await
            .context("blackhole did not close the connection")??;
        ensure!(n == 0, "blackhole none returned {n} bytes");
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_blackhole_http() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let config = config(
        dokodemo(port, origin.addr(), "tcp"),
        outbound("blackhole", json!({"response": {"type": "http"}})),
    );
    let instance = start(&config).await?;
    let result = bounded("blackhole http", async {
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
            .await
            .context("connect timed out")??;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: blocked\r\n\r\n")
            .await?;
        let mut reply = vec![0u8; HTTP_403.len()];
        timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
            .await
            .context("blackhole HTTP reply timed out")??;
        ensure!(
            reply == HTTP_403,
            "unexpected blackhole HTTP reply: {reply:?}"
        );
        let mut eof = [0u8; 1];
        let n = timeout(Duration::from_secs(3), stream.read(&mut eof))
            .await
            .context("blackhole HTTP connection did not close")??;
        ensure!(n == 0, "unexpected trailing bytes after HTTP 403");
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_loopback_forward() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let config = with_log(json!({
        "inbounds": [dokodemo(port, origin.addr(), "tcp")],
        "outbounds": [
            {
                "tag": "loop",
                "protocol": "loopback",
                "settings": {"inboundTag": "after"},
            },
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "allow"}]},
            },
        ],
        "routing": {
            "rules": [
                {"type": "field", "inboundTag": ["in"], "outboundTag": "loop"},
                {"type": "field", "inboundTag": ["after"], "outboundTag": "direct"},
            ]
        },
    }));
    let instance = start(&config).await?;
    let result = bounded(
        "loopback forward",
        assert_tcp_xor_roundtrip(loopback(port), &payload(2048, 4)),
    )
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_udp_connection() -> Result<()> {
    let origin = MockUdpServer::xor().await?;
    let port = pick_free_port()?;
    let config = config(dokodemo(port, origin.addr(), "udp"), freedom());
    let instance = start(&config).await?;
    let data = payload(1024, 5);
    let result = bounded("UDP connection", async {
        assert_udp_xor_roundtrip(loopback(port), &data).await?;
        assert_udp_xor_roundtrip(loopback(port), &data).await
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_http_domain_sniffing() -> Result<()> {
    let origin = MockHttpServer::start().await?;
    let port = pick_free_port()?;
    let config = with_log(json!({
        "inbounds": [{
            "tag": "snif",
            "listen": LOOPBACK,
            "port": port,
            "protocol": "dokodemo-door",
            "settings": {"network": "tcp", "address": LOOPBACK, "port": 1},
            "sniffing": {"enabled": true, "destOverride": ["http"]},
        }],
        "outbounds": [
            {"protocol": "blackhole", "settings": {}},
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "redirect": origin.addr().to_string(),
                    "firewall": [{"action": "allow"}],
                },
            },
        ],
        "routing": {
            "rules": [{
                "type": "field",
                "domain": ["full:sniffed.example.test"],
                "outboundTag": "direct",
            }]
        },
    }));
    let instance = start(&config).await?;
    let result = bounded("HTTP domain sniffing", async {
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
            .await
            .context("connect timed out")??;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: sniffed.example.test\r\nConnection: close\r\n\r\n")
            .await?;
        let response = read_all(&mut stream).await?;
        assert_http_response(&response, "Home")
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_tls_domain_sniffing() -> Result<()> {
    let origin = MockHttpServer::tls().await?;
    let cert = origin.cert().context("missing TLS test certificate")?;
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(cert.der().to_vec()))?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let port = pick_free_port()?;
    let config = with_log(json!({
        "inbounds": [{
            "tag": "snif",
            "listen": LOOPBACK,
            "port": port,
            "protocol": "dokodemo-door",
            "settings": {"network": "tcp", "address": LOOPBACK, "port": 1},
            "sniffing": {"enabled": true, "destOverride": ["tls"]},
        }],
        "outbounds": [
            {"protocol": "blackhole", "settings": {}},
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "redirect": origin.addr().to_string(),
                    "firewall": [{"action": "allow"}],
                },
            },
        ],
        "routing": {
            "rules": [{
                "type": "field",
                "domain": ["full:localhost"],
                "outboundTag": "direct",
            }]
        },
    }));
    let instance = start(&config).await?;
    let result = bounded("TLS domain sniffing", async {
        let tcp = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
            .await
            .context("connect timed out")??;
        let name = ServerName::try_from("localhost")?.to_owned();
        let mut tls = timeout(IO_TIMEOUT, connector.connect(name, tcp))
            .await
            .context("TLS handshake timed out")?
            .context("TLS handshake failed")?;
        tls.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let response = read_all(&mut tls).await?;
        assert_http_response(&response, "Home")
    })
    .await;
    finish(result, vec![instance]).await
}

// ---------------------------------------------------------------------------
// dns_test.go
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_dns_resolve_ip() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let config = with_log(json!({
        "dns": {
            "hosts": {"full:google.com": LOOPBACK},
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{
                "type": "field",
                "ip": ["127.0.0.0/8"],
                "outboundTag": "direct",
            }],
        },
        "inbounds": [{
            "tag": "socks-in",
            "listen": LOOPBACK,
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "ip": LOOPBACK, "udp": false},
        }],
        "outbounds": [
            {
                "protocol": "freedom",
                "settings": {"firewall": [{"action": "block"}]},
            },
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "UseIP",
                    "firewall": [{"action": "allow"}],
                },
            },
        ],
    }));
    let instance = start(&config).await?;
    let result = bounded("DNS ResolveIP", async {
        let mut stream = socks5_connect(loopback(port), "google.com", origin.addr().port()).await?;
        assert_stream_xor_roundtrip(&mut stream, &payload(1024, 6)).await
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_fakedns_roundtrip() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let [dns_port, proxy_port] = pick_ports::<2>()?;
    let fake_domain = "fakedns-roundtrip.example.net";
    let config = with_log(json!({
        "fakedns": {"ipPool": "198.18.0.0/15", "poolSize": 65535},
        "dns": {"servers": ["fakedns"], "queryStrategy": "UseIPv4"},
        "inbounds": [
            {
                "tag": "dns-in",
                "listen": LOOPBACK,
                "port": dns_port,
                "protocol": "dokodemo-door",
                "settings": {"network": "udp", "address": "8.8.8.8", "port": 53},
            },
            {
                "tag": "proxy-in",
                "listen": LOOPBACK,
                "port": proxy_port,
                "protocol": "socks",
                "settings": {"auth": "noauth", "ip": LOOPBACK, "udp": false},
                "sniffing": {"enabled": true, "destOverride": ["fakedns"]},
            },
        ],
        "outbounds": [
            {"tag": "block", "protocol": "blackhole", "settings": {}},
            {"tag": "dns-out", "protocol": "dns", "settings": {}},
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "redirect": origin.addr().to_string(),
                    "firewall": [{"action": "allow"}],
                },
            },
        ],
        "routing": {
            "rules": [
                {
                    "type": "field",
                    "domain": [format!("full:{fake_domain}")],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "inboundTag": ["dns-in"],
                    "outboundTag": "dns-out",
                },
            ]
        },
    }));
    let instance = start(&config).await?;
    let result = bounded("FakeDNS roundtrip", async {
        let fake_ip = dns_query_a(loopback(dns_port), fake_domain).await?;
        match fake_ip {
            IpAddr::V4(ip) => ensure!(
                ip.octets()[0] == 198 && matches!(ip.octets()[1], 18 | 19),
                "returned FakeDNS address outside the pool: {ip}"
            ),
            IpAddr::V6(ip) => bail!("returned unexpected IPv6 FakeDNS address {ip}"),
        }
        let mut stream = socks5_connect(loopback(proxy_port), &fake_ip.to_string(), 80).await?;
        assert_stream_xor_roundtrip(&mut stream, b"fakedns roundtrip payload\x00\xff").await
    })
    .await;
    finish(result, vec![instance]).await
}

// ---------------------------------------------------------------------------
// reverse_test.go
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_vless_reverse_proxy() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let user_id = unique_uuid();
    let [external_port, reverse_port, client_port] = pick_ports::<3>()?;
    let server_config = with_log(json!({
        "inbounds": [
            dokodemo(external_port, origin.addr(), "tcp"),
            {
                "tag": "reverse-in",
                "listen": LOOPBACK,
                "port": reverse_port,
                "protocol": "vless",
                "settings": {
                    "decryption": "none",
                    "users": [{
                        "id": user_id,
                        "reverse": {"tag": "portal"},
                    }],
                },
            },
        ],
        "outbounds": [{"tag": "block", "protocol": "blackhole", "settings": {}}],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["in"],
                "outboundTag": "portal",
            }]
        },
    }));
    let client_config = with_log(json!({
        "inbounds": [dokodemo(client_port, origin.addr(), "tcp")],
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
                    "id": user_id,
                    "encryption": "none",
                    "reverse": {"tag": "bridge"},
                },
            },
        ],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["bridge"],
                "outboundTag": "freedom",
            }]
        },
    }));
    let server = start(&server_config).await?;
    let client = start(&client_config).await?;
    let result = bounded("VLESS reverse proxy", async {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut last_error = anyhow!("reverse portal never became ready");
        loop {
            match timeout(
                Duration::from_secs(2),
                assert_tcp_xor_roundtrip(loopback(external_port), b"ready"),
            )
            .await
            {
                Ok(Ok(())) => break,
                Ok(Err(error)) => last_error = error,
                Err(_) => last_error = anyhow!("reverse readiness attempt timed out"),
            }
            if Instant::now() >= deadline {
                return Err(last_error.context("reverse portal was not ready within 15s"));
            }
            sleep(Duration::from_millis(100)).await;
        }
        let data = Arc::new(payload(64 * 1024, 7));
        try_join_all((0..4).map(|index| {
            let data = Arc::clone(&data);
            async move {
                assert_tcp_xor_roundtrip(loopback(external_port), data.as_slice())
                    .await
                    .with_context(|| format!("reverse stream {index}"))
            }
        }))
        .await
        .map(|_| ())
    })
    .await;
    finish(result, vec![server, client]).await
}

// ---------------------------------------------------------------------------
// wireguard_test.go
// ---------------------------------------------------------------------------

fn wg_public_key(private_b64: &str) -> Result<String> {
    let bytes = STANDARD
        .decode(private_b64)
        .context("decoding WireGuard private key")?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow!("WireGuard private key must be 32 bytes"))?;
    let secret = x25519_dalek::StaticSecret::from(bytes);
    let public = x25519_dalek::PublicKey::from(&secret);
    Ok(hex::encode(public.as_bytes()))
}

fn wireguard_server_config(
    server_port: u16,
    tcp_origin: SocketAddr,
    udp_origin: SocketAddr,
) -> Result<Value> {
    let client_public = wg_public_key(WG_CLIENT_PRIVATE)?;
    Ok(with_log(json!({
        "inbounds": [{
            "tag": "wg-in",
            "listen": LOOPBACK,
            "port": server_port,
            "protocol": "wireguard",
            "settings": {
                "secretKey": WG_SERVER_PRIVATE,
                "address": ["10.0.0.1", "fd00::1"],
                "mtu": 1420,
                "peers": [{
                    "email": "love@xray.com",
                    "publicKey": client_public,
                    "allowedIPs": ["10.0.0.2/32", "fd00::2/128"],
                }],
            },
        }],
        "outbounds": [
            {
                "tag": "tcp",
                "protocol": "freedom",
                "settings": {
                    "redirect": tcp_origin.to_string(),
                    "firewall": [{"action": "allow"}],
                },
            },
            {
                "tag": "udp",
                "protocol": "freedom",
                "settings": {
                    "redirect": udp_origin.to_string(),
                    "firewall": [{"action": "allow"}],
                },
            },
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "tcp", "outboundTag": "tcp"},
                {"type": "field", "network": "udp", "outboundTag": "udp"},
            ]
        },
    })))
}

fn wireguard_client_config(
    server_port: u16,
    tcp_port: u16,
    ipv6_tcp_port: Option<u16>,
    udp_port: Option<u16>,
) -> Result<Value> {
    let server_public = wg_public_key(WG_SERVER_PRIVATE)?;
    let mut inbounds = vec![named_dokodemo(
        "tcp4",
        tcp_port,
        "192.0.2.1:7".parse()?,
        "tcp",
    )];
    if let Some(port) = ipv6_tcp_port {
        inbounds.push(named_dokodemo(
            "tcp6",
            port,
            "[2001:db8::1]:7".parse()?,
            "tcp",
        ));
    }
    if let Some(port) = udp_port {
        inbounds.push(named_dokodemo("udp", port, "192.0.2.1:7".parse()?, "udp"));
    }
    Ok(with_log(json!({
        "inbounds": inbounds,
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
    })))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wireguard_tcp() -> Result<()> {
    let tcp_origin = MockTcpServer::xor().await?;
    let udp_origin = MockUdpServer::xor().await?;
    let [server_port, tcp_port, tcp6_port] = pick_ports::<3>()?;
    let server_config = wireguard_server_config(server_port, tcp_origin.addr(), udp_origin.addr())?;
    let client_config = wireguard_client_config(server_port, tcp_port, Some(tcp6_port), None)?;
    let server = start(&server_config).await?;
    let client = start(&client_config).await?;
    let result = bounded("WireGuard TCP", async {
        let data = Arc::new(payload(64 * 1024, 60));
        let ipv4 = try_join_all((0..3).map(|index| {
            let data = Arc::clone(&data);
            let addr = loopback(tcp_port);
            async move {
                assert_tcp_xor_roundtrip(addr, data.as_slice())
                    .await
                    .with_context(|| format!("IPv4 stream {index}"))
            }
        }));
        let data6 = Arc::clone(&data);
        let ipv6 = async move {
            assert_tcp_xor_roundtrip(loopback(tcp6_port), data6.as_slice())
                .await
                .context("IPv6 stream")
        };
        tokio::try_join!(ipv4, ipv6).map(|_| ())
    })
    .await;
    finish(result, vec![server, client]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_wireguard_udp() -> Result<()> {
    let tcp_origin = MockTcpServer::xor().await?;
    let udp_origin = MockUdpServer::xor().await?;
    let [server_port, tcp_port, udp_port] = pick_ports::<3>()?;
    let server_config = wireguard_server_config(server_port, tcp_origin.addr(), udp_origin.addr())?;
    let client_config = wireguard_client_config(server_port, tcp_port, None, Some(udp_port))?;
    let server = start(&server_config).await?;
    let client = start(&client_config).await?;
    let result = bounded(
        "WireGuard UDP",
        assert_udp_xor_roundtrip(loopback(udp_port), &payload(1024, 61)),
    )
    .await;
    finish(result, vec![server, client]).await
}

// ---------------------------------------------------------------------------
// command_test.go
// ---------------------------------------------------------------------------

fn check_dokodemo_inbound(
    inbound: &InboundHandlerConfig,
    expected_port: u16,
    rewrite_port: u16,
) -> Result<()> {
    let receiver_tm = required_typed(
        &inbound.receiver_settings,
        "xray.app.proxyman.ReceiverConfig",
    )?;
    let receiver = <ReceiverConfig as ProstMessage>::decode(receiver_tm.value.as_slice())?;
    let ports = receiver.port_list.as_ref().context("missing port list")?;
    ensure!(
        ports
            .range
            .iter()
            .any(|range| range.from == u32::from(expected_port)
                && range.to == u32::from(expected_port)),
        "receiver port list does not contain {expected_port}"
    );
    match receiver
        .listen
        .as_ref()
        .and_then(|listen| listen.address.as_ref())
    {
        Some(Host::Ip(bytes)) if matches!(bytes.as_slice(), [127, 0, 0, 1]) => {}
        _ => bail!("unexpected receiver listen address"),
    }
    let proxy_tm = required_typed(&inbound.proxy_settings, "xray.proxy.dokodemo.Config")?;
    let dokodemo = <DokodemoConfigProto as ProstMessage>::decode(proxy_tm.value.as_slice())?;
    ensure!(
        dokodemo.rewrite_port == u32::from(rewrite_port),
        "rewrite port {} != {rewrite_port}",
        dokodemo.rewrite_port
    );
    match dokodemo
        .rewrite_address
        .as_ref()
        .and_then(|address| address.address.as_ref())
    {
        Some(Host::Ip(bytes)) if matches!(bytes.as_slice(), [127, 0, 0, 1]) => {}
        _ => bail!("unexpected dokodemo rewrite address"),
    }
    ensure!(
        dokodemo.allowed_networks == [2],
        "unexpected dokodemo networks {:?}",
        dokodemo.allowed_networks
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_commander_listen_remove_inbound() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let [client_port, cmd_port] = pick_ports::<2>()?;
    let config = with_log(json!({
        "api": {
            "tag": "api",
            "listen": format!("127.0.0.1:{cmd_port}"),
            "services": ["HandlerService"],
        },
        "inbounds": [named_dokodemo("d", client_port, origin.addr(), "tcp")],
        "outbounds": [{
            "tag": "default-outbound",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
    }));
    let instance = start(&config).await?;
    let result = bounded("commander listen RemoveInbound", async {
        assert_tcp_xor_roundtrip(loopback(client_port), &payload(1024, 8)).await?;
        let channel = grpc_channel(loopback(cmd_port)).await?;
        let _: RemoveInboundResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/RemoveInbound",
            RemoveInboundRequest { tag: "d".into() },
        )
        .await?;
        let refused = timeout(
            Duration::from_secs(2),
            TcpStream::connect(loopback(client_port)),
        )
        .await;
        ensure!(
            !matches!(refused, Ok(Ok(_))),
            "inbound socket still accepted connections after RemoveInbound"
        );
        let listed: ListInboundsResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/ListInbounds",
            ListInboundsRequest { is_only_tags: true },
        )
        .await?;
        ensure!(
            listed.inbounds.is_empty(),
            "removed inbound still listed: {}",
            listed.inbounds.len()
        );
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_commander_routed_remove_inbound() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let [client_port, cmd_port] = pick_ports::<2>()?;
    let config = with_log(json!({
        "api": {"tag": "api", "services": ["HandlerService"]},
        "inbounds": [
            named_dokodemo("d", client_port, origin.addr(), "tcp"),
            named_dokodemo("api", cmd_port, origin.addr(), "tcp"),
        ],
        "outbounds": [{
            "tag": "default-outbound",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["api"],
                "outboundTag": "api",
            }]
        },
    }));
    let instance = start(&config).await?;
    let result = bounded("commander routed RemoveInbound", async {
        assert_tcp_xor_roundtrip(loopback(client_port), &payload(1024, 9)).await?;
        let channel = grpc_channel(loopback(cmd_port)).await?;
        let _: RemoveInboundResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/RemoveInbound",
            RemoveInboundRequest { tag: "d".into() },
        )
        .await?;
        let refused = timeout(
            Duration::from_secs(2),
            TcpStream::connect(loopback(client_port)),
        )
        .await;
        ensure!(
            !matches!(refused, Ok(Ok(_))),
            "inbound socket still accepted connections after RemoveInbound"
        );
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_commander_list_handlers() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let [client_port, cmd_port] = pick_ports::<2>()?;
    let config = with_log(json!({
        "api": {"tag": "api", "services": ["HandlerService"]},
        "inbounds": [
            named_dokodemo("d", client_port, origin.addr(), "tcp"),
            named_dokodemo("api", cmd_port, origin.addr(), "tcp"),
        ],
        "outbounds": [{
            "tag": "default-outbound",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["api"],
                "outboundTag": "api",
            }]
        },
    }));
    let instance = start(&config).await?;
    let result = bounded("commander ListHandlers", async {
        assert_tcp_xor_roundtrip(loopback(client_port), &payload(1024, 10)).await?;
        let channel = grpc_channel(loopback(cmd_port)).await?;
        let response: ListInboundsResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/ListInbounds",
            ListInboundsRequest {
                is_only_tags: false,
            },
        )
        .await?;
        let mut inbounds = response.inbounds;
        inbounds.sort_by(|a, b| a.tag.cmp(&b.tag));
        let tags: Vec<&str> = inbounds.iter().map(|entry| entry.tag.as_str()).collect();
        ensure!(tags == ["api", "d"], "unexpected inbound tags {tags:?}");
        for entry in &inbounds {
            let port = if entry.tag == "api" {
                cmd_port
            } else {
                client_port
            };
            check_dokodemo_inbound(entry, port, origin.addr().port())?;
        }
        let tag_only: ListInboundsResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/ListInbounds",
            ListInboundsRequest { is_only_tags: true },
        )
        .await?;
        let mut tag_only_inbounds = tag_only.inbounds;
        tag_only_inbounds.sort_by(|a, b| a.tag.cmp(&b.tag));
        let tags: Vec<&str> = tag_only_inbounds
            .iter()
            .map(|entry| entry.tag.as_str())
            .collect();
        ensure!(
            tags == ["api", "d"],
            "unexpected tag-only inbounds {tags:?}"
        );
        for entry in &tag_only_inbounds {
            ensure!(
                entry.receiver_settings.is_none() && entry.proxy_settings.is_none(),
                "is_only_tags response included settings for {}",
                entry.tag
            );
        }
        let outbounds: ListOutboundsResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/ListOutbounds",
            ListOutboundsRequest {},
        )
        .await?;
        ensure!(
            outbounds.outbounds.len() == 1,
            "expected one outbound, got {}",
            outbounds.outbounds.len()
        );
        let outbound = &outbounds.outbounds[0];
        ensure!(outbound.tag == "default-outbound");
        let sender_tm =
            required_typed(&outbound.sender_settings, "xray.app.proxyman.SenderConfig")?;
        let sender = <SenderConfig as ProstMessage>::decode(sender_tm.value.as_slice())?;
        ensure!(
            sender.via.is_none()
                && sender.via_cidr.is_empty()
                && sender.stream_settings.is_none()
                && sender.target_strategy == 0
        );
        let proxy_tm = required_typed(&outbound.proxy_settings, "xray.proxy.freedom.Config")?;
        let freedom = <FreedomConfigProto as ProstMessage>::decode(proxy_tm.value.as_slice())?;
        ensure!(freedom.destination_override.is_none());
        ensure!(freedom.firewall.len() == 1);
        ensure!(freedom.firewall[0].action == 0, "expected allow rule");
        ensure!(freedom.firewall[0].networks.is_empty());
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_commander_add_remove_user() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let u1 = unique_uuid();
    let u2 = unique_uuid();
    let [cmd_port, server_port, client_port] = pick_ports::<3>()?;
    let server_config = with_log(json!({
        "api": {"tag": "api", "services": ["HandlerService"]},
        "policy": {
            "levels": {
                "0": {"uplinkOnly": 0, "downlinkOnly": 0},
            }
        },
        "inbounds": [
            {
                "tag": "v",
                "listen": LOOPBACK,
                "port": server_port,
                "protocol": "vmess",
                "settings": {"users": [{"id": u1}]},
            },
            named_dokodemo("api", cmd_port, origin.addr(), "tcp"),
        ],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["api"],
                "outboundTag": "api",
            }]
        },
    }));
    let client_config = with_log(json!({
        "policy": {
            "levels": {
                "0": {"uplinkOnly": 0, "downlinkOnly": 0},
            }
        },
        "inbounds": [named_dokodemo("d", client_port, origin.addr(), "tcp")],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {
                "address": LOOPBACK,
                "port": server_port,
                "id": u2,
                "security": "aes-128-gcm",
            },
        }],
    }));
    let server = start(&server_config).await?;
    let client = start(&client_config).await?;
    let result = bounded("commander AddRemoveUser", async {
        let data = payload(1024, 11);
        assert_rejected(loopback(client_port), &data).await?;
        let channel = grpc_channel(loopback(cmd_port)).await?;
        let account = VmessAccountProto {
            id: u2.clone(),
            security_settings: Some(SecurityConfigProto { r#type: 3 }),
            tests_enabled: String::new(),
        };
        let operation = AddUserOperation {
            user: Some(User {
                level: 0,
                email: "test@example.com".into(),
                account: Some(TypedMessage::pack("xray.proxy.vmess.Account", &account)),
            }),
        };
        let _: AlterInboundResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/AlterInbound",
            AlterInboundRequest {
                tag: "v".into(),
                operation: Some(TypedMessage::pack(
                    "xray.app.proxyman.command.AddUserOperation",
                    &operation,
                )),
            },
        )
        .await?;
        assert_tcp_xor_roundtrip(loopback(client_port), &data).await?;
        let removal = RemoveUserOperation {
            email: "test@example.com".into(),
        };
        let _: AlterInboundResponse = grpc_unary(
            &channel,
            "/xray.app.proxyman.command.HandlerService/AlterInbound",
            AlterInboundRequest {
                tag: "v".into(),
                operation: Some(TypedMessage::pack(
                    "xray.app.proxyman.command.RemoveUserOperation",
                    &removal,
                )),
            },
        )
        .await?;
        assert_rejected(loopback(client_port), &data).await
    })
    .await;
    finish(result, vec![server, client]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_commander_stats() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let user_id = unique_uuid();
    let [cmd_port, server_port, client_port] = pick_ports::<3>()?;
    let server_config = with_log(json!({
        "stats": {},
        "api": {"tag": "api", "services": ["StatsService"]},
        "policy": {
            "levels": {
                "0": {"uplinkOnly": 0, "downlinkOnly": 0},
                "1": {"statsUserUplink": true, "statsUserDownlink": true},
            },
            "system": {"statsInboundUplink": true},
        },
        "inbounds": [
            {
                "tag": "vmess",
                "listen": LOOPBACK,
                "port": server_port,
                "protocol": "vmess",
                "settings": {
                    "users": [{"level": 1, "email": "test", "id": user_id}],
                },
            },
            named_dokodemo("api", cmd_port, origin.addr(), "tcp"),
        ],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["api"],
                "outboundTag": "api",
            }]
        },
    }));
    let client_config = with_log(json!({
        "inbounds": [named_dokodemo("d", client_port, origin.addr(), "tcp")],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {
                "address": LOOPBACK,
                "port": server_port,
                "id": user_id,
                "security": "aes-128-gcm",
            },
        }],
    }));
    let server = start(&server_config).await?;
    let client = start(&client_config).await?;
    let data = payload(64 * 1024, 12);
    let result = bounded("commander Stats", async {
        assert_tcp_xor_roundtrip(loopback(client_port), &data).await?;
        let channel = grpc_channel(loopback(cmd_port)).await?;
        let name = "user>>>test>>>traffic>>>uplink";
        let response: GetStatsResponse = grpc_unary(
            &channel,
            "/xray.app.stats.command.StatsService/GetStats",
            GetStatsRequest {
                name: name.into(),
                reset: true,
            },
        )
        .await?;
        let stat = response.stat.context("missing stats response entry")?;
        ensure!(stat.name == name, "unexpected stat name {}", stat.name);
        ensure!(
            stat.value == data.len() as i64,
            "user uplink = {}, want {}",
            stat.value,
            data.len()
        );
        let response: GetStatsResponse = grpc_unary(
            &channel,
            "/xray.app.stats.command.StatsService/GetStats",
            GetStatsRequest {
                name: name.into(),
                reset: false,
            },
        )
        .await?;
        let stat = response.stat.context("missing second stats entry")?;
        ensure!(stat.value == 0, "reset counter = {}, want 0", stat.value);
        let response: GetStatsResponse = grpc_unary(
            &channel,
            "/xray.app.stats.command.StatsService/GetStats",
            GetStatsRequest {
                name: "inbound>>>vmess>>>traffic>>>uplink".into(),
                reset: true,
            },
        )
        .await?;
        let stat = response.stat.context("missing inbound stats entry")?;
        ensure!(
            stat.value > data.len() as i64,
            "inbound uplink = {}, want more than {}",
            stat.value,
            data.len()
        );
        Ok(())
    })
    .await;
    finish(result, vec![server, client]).await
}

// ---------------------------------------------------------------------------
// metrics_test.go
// ---------------------------------------------------------------------------

async fn http_get(port: u16, path: &str) -> Result<(u16, String, String)> {
    let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
        .await
        .context("HTTP connect timed out")??;
    timeout(IO_TIMEOUT, async {
        let request = format!("GET {path} HTTP/1.1\r\nHost: metrics\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).await?;
        let mut response = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            response.extend_from_slice(&buf[..n]);
        }
        let text = String::from_utf8(response).context("HTTP response is not UTF-8")?;
        let (headers, body) = text
            .split_once("\r\n\r\n")
            .context("HTTP response lacks a header terminator")?;
        let status = headers
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or_default();
        Ok::<_, anyhow::Error>((status, headers.to_ascii_lowercase(), body.to_owned()))
    })
    .await
    .context("metrics HTTP request timed out")?
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_metrics_debug_vars_and_metrics() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let [data_port, metrics_port] = pick_ports::<2>()?;
    let config = with_log(json!({
        "stats": {},
        "policy": {
            "system": {
                "statsInboundUplink": true,
                "statsInboundDownlink": true,
            }
        },
        "metrics": {"tag": "metrics_out"},
        "inbounds": [
            {
                "tag": "metrics_in",
                "listen": LOOPBACK,
                "port": metrics_port,
                "protocol": "dokodemo-door",
                "settings": {
                    "network": "tcp",
                    "address": LOOPBACK,
                    "port": origin.addr().port(),
                },
            },
            named_dokodemo("data_in", data_port, origin.addr(), "tcp"),
        ],
        "outbounds": [{
            "tag": "default-outbound",
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
        "routing": {
            "rules": [{
                "type": "field",
                "inboundTag": ["metrics_in"],
                "outboundTag": "metrics_out",
            }]
        },
    }));
    let instance = start(&config).await?;
    let data = payload(4096, 13);
    let result = bounded("metrics endpoints", async {
        assert_tcp_xor_roundtrip(loopback(data_port), &data).await?;
        let (status, headers, body) = http_get(metrics_port, "/debug/vars").await?;
        ensure!(status == 200, "unexpected /debug/vars status {status}");
        ensure!(
            headers.contains("content-type: application/json"),
            "unexpected /debug/vars content type: {headers}"
        );
        let vars: Value =
            serde_json::from_str(&body).context("/debug/vars is not valid JSON")?;
        ensure!(vars["memstats"].is_object(), "missing memstats object");
        ensure!(vars["stats"].is_object(), "missing stats object");
        let uplink = vars["stats"]["inbound"]["data_in"]["uplink"].as_i64();
        let downlink = vars["stats"]["inbound"]["data_in"]["downlink"].as_i64();
        ensure!(
            uplink == Some(data.len() as i64),
            "debug/vars data_in uplink = {uplink:?}, want {}",
            data.len()
        );
        ensure!(
            downlink == Some(data.len() as i64),
            "debug/vars data_in downlink = {downlink:?}, want {}",
            data.len()
        );
        let (status, headers, body) = http_get(metrics_port, "/metrics").await?;
        ensure!(status == 200, "unexpected /metrics status {status}");
        ensure!(
            headers.contains("text/plain"),
            "unexpected /metrics content type: {headers}"
        );
        let uplink_line = format!(
            "xray_traffic_bytes_total{{type=\"inbound\",tag=\"data_in\",direction=\"uplink\"}} {}",
            data.len()
        );
        let downlink_line = format!(
            "xray_traffic_bytes_total{{type=\"inbound\",tag=\"data_in\",direction=\"downlink\"}} {}",
            data.len()
        );
        ensure!(
            body.lines().any(|line| line == uplink_line),
            "missing Prometheus uplink line {uplink_line:?} in:\n{body}"
        );
        ensure!(
            body.lines().any(|line| line == downlink_line),
            "missing Prometheus downlink line {downlink_line:?} in:\n{body}"
        );
        ensure!(
            body.contains("xray_runtime_workers"),
            "missing runtime workers metric"
        );
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}

// ---------------------------------------------------------------------------
// policy_test.go
// ---------------------------------------------------------------------------

struct QuickCloseServer {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl QuickCloseServer {
    async fn start() -> Result<Self> {
        let listener = TcpListener::bind(loopback(0)).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    drop(stream);
                });
            }
        });
        Ok(Self { addr, task })
    }

    fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for QuickCloseServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_policy_vmess_closing() -> Result<()> {
    let origin = QuickCloseServer::start().await?;
    let user_id = unique_uuid();
    let [server_port, client_port] = pick_ports::<2>()?;
    let server_config = with_log(json!({
        "policy": {
            "levels": {"0": {"uplinkOnly": 0, "downlinkOnly": 0}}
        },
        "inbounds": [{
            "tag": "in",
            "listen": LOOPBACK,
            "port": server_port,
            "protocol": "vmess",
            "settings": {"users": [{"id": user_id}]},
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
    }));
    let client_config = with_log(json!({
        "policy": {
            "levels": {"0": {"uplinkOnly": 0, "downlinkOnly": 0}}
        },
        "inbounds": [named_dokodemo("d", client_port, origin.addr(), "tcp")],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {
                "address": LOOPBACK,
                "port": server_port,
                "id": user_id,
                "security": "aes-128-gcm",
            },
        }],
    }));
    let server = start(&server_config).await?;
    let client = start(&client_config).await?;
    let result = bounded("VMess closing", async {
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(client_port)))
            .await
            .context("connect timed out")??;
        stream.write_all(&payload(1024, 14)).await?;
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .context("VMess close was not propagated")??;
        ensure!(n == 0, "unexpected {n} bytes after origin closed: {buf:?}");
        Ok(())
    })
    .await;
    finish(result, vec![server, client]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_policy_zero_buffer() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let user_id = unique_uuid();
    let [server_port, client_port] = pick_ports::<2>()?;
    let server_config = with_log(json!({
        "policy": {
            "levels": {"0": {"uplinkOnly": 0, "downlinkOnly": 0, "bufferSize": 0}}
        },
        "inbounds": [{
            "tag": "in",
            "listen": LOOPBACK,
            "port": server_port,
            "protocol": "vmess",
            "settings": {"users": [{"id": user_id}]},
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
    }));
    let client_config = with_log(json!({
        "policy": {
            "levels": {"0": {"uplinkOnly": 0, "downlinkOnly": 0, "bufferSize": 0}}
        },
        "inbounds": [named_dokodemo("d", client_port, origin.addr(), "tcp")],
        "outbounds": [{
            "protocol": "vmess",
            "settings": {
                "address": LOOPBACK,
                "port": server_port,
                "id": user_id,
                "security": "aes-128-gcm",
            },
        }],
    }));
    let server = start(&server_config).await?;
    let client = start(&client_config).await?;
    let result = bounded("zero buffer", async {
        let data = Arc::new(payload(64 * 1024, 15));
        try_join_all((0..3).map(|index| {
            let data = Arc::clone(&data);
            async move {
                assert_tcp_xor_roundtrip(loopback(client_port), data.as_slice())
                    .await
                    .with_context(|| format!("zero-buffer stream {index}"))
            }
        }))
        .await
        .map(|_| ())
    })
    .await;
    finish(result, vec![server, client]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_policy_conn_idle_timeout() -> Result<()> {
    let origin = MockTcpServer::xor().await?;
    let port = pick_free_port()?;
    let config = with_log(json!({
        "policy": {
            "levels": {"0": {"connIdle": 1, "handshake": 30}}
        },
        "inbounds": [named_dokodemo("d", port, origin.addr(), "tcp")],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
    }));
    let instance = start(&config).await?;
    let result = bounded("policy connIdle", async {
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
            .await
            .context("connect timed out")??;
        let started = Instant::now();
        let mut buf = [0u8; 1];
        let n = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .context("connIdle did not close the idle connection")??;
        ensure!(n == 0, "idle connection returned {n} bytes");
        ensure!(
            started.elapsed() >= Duration::from_millis(800),
            "connIdle closed too early after {:?}",
            started.elapsed()
        );
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_policy_handshake_timeout() -> Result<()> {
    let port = pick_free_port()?;
    let config = with_log(json!({
        "policy": {
            "levels": {"0": {"handshake": 1, "connIdle": 30}}
        },
        "inbounds": [{
            "tag": "in",
            "listen": LOOPBACK,
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "ip": LOOPBACK, "udp": false},
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"firewall": [{"action": "allow"}]},
        }],
    }));
    let instance = start(&config).await?;
    let result = bounded("policy handshake", async {
        let mut stream = timeout(IO_TIMEOUT, TcpStream::connect(loopback(port)))
            .await
            .context("connect timed out")??;
        // Start a SOCKS5 greeting but never finish it. connIdle is 30s, so only
        // the 1s handshake deadline can close the connection in this window.
        stream.write_all(&[5]).await?;
        let started = Instant::now();
        let mut buf = [0u8; 1];
        let n = timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .context("handshake timeout did not close the connection")??;
        ensure!(n == 0, "stalled handshake returned {n} bytes");
        ensure!(
            started.elapsed() >= Duration::from_millis(800),
            "handshake closed too early after {:?}",
            started.elapsed()
        );
        Ok(())
    })
    .await;
    finish(result, vec![instance]).await
}
