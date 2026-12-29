//! NaiveProxy inbound and outbound handler over HTTP/2 (`h2` + TLS) and
//! HTTP/3 (`h3` + `quinn`).
//!
//! Wire-compatible with `klzgrad/naiveproxy`, `caddy-forwardproxy`, and `sing-box`
//! NaiveProxy: `CONNECT host:port` with `Proxy-Authorization: Basic ...`,
//! `Padding` header, and `Padding-Type-Request: 1` / `Padding-Type-Reply: 1`.

use crate::quic_common::{
    build_quic_client_config, build_quic_server_config, build_rustls_client, build_rustls_server,
    effective_tls, format_host_port, resolve_socket_addr, server_name_for,
};
use crate::{Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode, header};
use rand::{Rng, rngs::OsRng};
use rustls::pki_types::ServerName;
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::Mutex,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;
use xray_common::{
    AsyncStream, BoxedStream, Destination, Network, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{
    InboundDetourConfig, NaiveClientConfig, NaiveServerConfig, OutboundDetourConfig,
    PasswordAccount, ProtocolTlsConfig,
};

const NAIVE_PADDING_CHARS: &[u8] = b"!#$%&()+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~";

pub(crate) fn generate_naive_padding() -> String {
    let mut rng = OsRng;
    let len = rng.gen_range(16..=32);
    (0..len)
        .map(|_| NAIVE_PADDING_CHARS[rng.gen_range(0..NAIVE_PADDING_CHARS.len())] as char)
        .collect()
}

pub(crate) fn basic_auth_header(user: &str, pass: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{pass}")))
}

pub(crate) fn verify_basic_auth(
    headers: &http::HeaderMap,
    accounts: &[PasswordAccount],
) -> Option<Option<String>> {
    if accounts.is_empty() {
        return Some(None);
    }
    let val = headers.get(header::PROXY_AUTHORIZATION)?.to_str().ok()?;
    let b64 = val
        .strip_prefix("Basic ")
        .or_else(|| val.strip_prefix("basic "))?;
    let decoded = STANDARD.decode(b64.trim()).ok()?;
    let creds = std::str::from_utf8(&decoded).ok()?;
    let (user, pass) = creds.split_once(':')?;
    accounts
        .iter()
        .find(|a| a.Username == user && a.Password == pass)
        .map(|a| Some(a.Username.clone()))
}

pub(crate) fn parse_authority(authority: &str, network: Network) -> Result<Destination> {
    let mut dest: Destination = authority.parse()?;
    dest.Network = network;
    Ok(dest)
}

/// Async stream bridging an `h2::RecvStream` + `h2::SendStream<Bytes>`.
pub(crate) struct H2TunnelStream {
    pub(crate) recv: h2::RecvStream,
    pub(crate) send: h2::SendStream<Bytes>,
    pub(crate) pending: Bytes,
}

impl H2TunnelStream {
    pub(crate) fn new(recv: h2::RecvStream, send: h2::SendStream<Bytes>) -> Self {
        Self {
            recv,
            send,
            pending: Bytes::new(),
        }
    }
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                let n = this.pending.len().min(buf.remaining());
                buf.put_slice(&this.pending[..n]);
                this.pending.advance(n);
                return Poll::Ready(Ok(()));
            }
            match this.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(io::Error::other(e))),
                Poll::Ready(Some(Ok(chunk))) => {
                    let _ = this.recv.flow_control().release_capacity(chunk.len());
                    if !chunk.is_empty() {
                        this.pending = chunk;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let max = buf.len().min(16384);
        this.send.reserve_capacity(max);
        match this.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "H2 stream closed",
            ))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Err(io::Error::other(e))),
            Poll::Ready(Some(Ok(cap))) => {
                let n = max.min(cap);
                if n == 0 {
                    return Poll::Pending;
                }
                this.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.get_mut().send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for H2TunnelStream {}

/// Async stream bridging an `h3::client::RequestStream` or `h3::server::RequestStream`
/// via tokio duplex channels.
pub(crate) fn spawn_h3_client_bridge(
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> BoxedStream {
    let (local, peer) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut pr, mut pw) = tokio::io::split(peer);
        let (mut h3_send, mut h3_recv) = stream.split();
        let c2s = async {
            let mut buf = vec![0u8; 16384];
            loop {
                match tokio::io::AsyncReadExt::read(&mut pr, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if h3_send
                            .send_data(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = h3_send.finish().await;
        };
        let s2c = async {
            while let Ok(Some(mut chunk)) = h3_recv.recv_data().await {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                if tokio::io::AsyncWriteExt::write_all(&mut pw, &bytes)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut pw).await;
        };
        tokio::join!(c2s, s2c);
    });
    Box::new(local)
}

pub(crate) fn spawn_h3_server_bridge(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> BoxedStream {
    let (local, peer) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let (mut pr, mut pw) = tokio::io::split(peer);
        let (mut h3_send, mut h3_recv) = stream.split();
        let c2s = async {
            while let Ok(Some(mut chunk)) = h3_recv.recv_data().await {
                let bytes = chunk.copy_to_bytes(chunk.remaining());
                if tokio::io::AsyncWriteExt::write_all(&mut pw, &bytes)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut pw).await;
        };
        let s2c = async {
            let mut buf = vec![0u8; 16384];
            loop {
                match tokio::io::AsyncReadExt::read(&mut pr, &mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if h3_send
                            .send_data(Bytes::copy_from_slice(&buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = h3_send.finish().await;
        };
        tokio::join!(c2s, s2c);
    });
    Box::new(local)
}

// ---------------------------------------------------------------------------
// Outbound (Client)
// ---------------------------------------------------------------------------

struct Outbound {
    tag: String,
    host: String,
    port: u16,
    username: String,
    password: String,
    quic: bool,
    extra_headers: BTreeMap<String, String>,
    tls: ProtocolTlsConfig,
    h2_pool: Mutex<Option<h2::client::SendRequest<Bytes>>>,
    h3_pool: Mutex<Option<(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>, quinn::Endpoint)>>,
}

impl Outbound {
    fn build_connect_request(&self, dest: &Destination) -> Result<Request<()>> {
        let authority = format_host_port(dest);
        let mut builder = Request::builder()
            .method(Method::CONNECT)
            .uri(authority.as_str())
            .header("padding", generate_naive_padding())
            .header("padding-type-request", "1");
        if !self.username.is_empty() || !self.password.is_empty() {
            builder = builder.header(
                header::PROXY_AUTHORIZATION,
                basic_auth_header(&self.username, &self.password),
            );
        }
        for (k, v) in &self.extra_headers {
            builder = builder.header(k.as_str(), v.as_str());
        }
        builder
            .body(())
            .map_err(|e| XrayError::Protocol(format!("NaiveProxy request build error: {e}")))
    }

    async fn dial_h2(&self, dest: &Destination) -> Result<BoxedStream> {
        let mut req_sender = {
            let mut guard = self.h2_pool.lock().await;
            let reuse = guard.as_ref().cloned();
            if let Some(sr) = reuse {
                if sr.clone().ready().await.is_ok() {
                    sr
                } else {
                    *guard = None;
                    let sr = self.open_h2().await?;
                    *guard = Some(sr.clone());
                    sr
                }
            } else {
                let sr = self.open_h2().await?;
                *guard = Some(sr.clone());
                sr
            }
        };
        let req = self.build_connect_request(dest)?;
        let (resp_fut, send) = req_sender
            .send_request(req, false)
            .map_err(|e| XrayError::Protocol(format!("NaiveProxy H2 send failed: {e}")))?;
        let resp = resp_fut
            .await
            .map_err(|e| XrayError::Protocol(format!("NaiveProxy H2 response failed: {e}")))?;
        if resp.status() != StatusCode::OK {
            return Err(XrayError::Auth(format!(
                "NaiveProxy rejected CONNECT: {}",
                resp.status()
            )));
        }
        Ok(Box::new(H2TunnelStream::new(resp.into_body(), send)))
    }

    async fn open_h2(&self) -> Result<h2::client::SendRequest<Bytes>> {
        let addr = resolve_socket_addr(&self.host, self.port).await?;
        let tcp = TcpStream::connect(addr).await?;
        let _ = tcp.set_nodelay(true);
        let tls_cfg = build_rustls_client(&self.tls, &["h2"])?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(server_name_for(&self.tls, &self.host))
            .map_err(|e| XrayError::Tls(format!("invalid NaiveProxy SNI: {e}")))?;
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| XrayError::Tls(format!("NaiveProxy TLS failed: {e}")))?;
        let (send_req, conn) = h2::client::Builder::new()
            .initial_window_size(4 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .handshake(tls_stream)
            .await
            .map_err(|e| XrayError::Protocol(format!("NaiveProxy H2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        send_req
            .ready()
            .await
            .map_err(|e| XrayError::Protocol(format!("NaiveProxy H2 not ready: {e}")))
    }

    async fn dial_h3(&self, dest: &Destination) -> Result<BoxedStream> {
        let mut send_req = {
            let mut guard = self.h3_pool.lock().await;
            if let Some((sr, _)) = guard.as_ref() {
                sr.clone()
            } else {
                let remote = resolve_socket_addr(&self.host, self.port).await?;
                let bind: std::net::SocketAddr = if remote.is_ipv4() {
                    "0.0.0.0:0".parse().unwrap()
                } else {
                    "[::]:0".parse().unwrap()
                };
                let mut endpoint = quinn::Endpoint::client(bind)?;
                endpoint.set_default_client_config(build_quic_client_config(&self.tls, &["h3"])?);
                let sni = server_name_for(&self.tls, &self.host);
                let conn = endpoint
                    .connect(remote, &sni)
                    .map_err(|e| XrayError::Tls(format!("NaiveProxy H3 connect failed: {e}")))?
                    .await
                    .map_err(|e| XrayError::Tls(format!("NaiveProxy H3 handshake failed: {e}")))?;
                let (mut driver, sr) = h3::client::new(h3_quinn::Connection::new(conn))
                    .await
                    .map_err(|e| XrayError::Protocol(format!("NaiveProxy H3 init failed: {e}")))?;
                tokio::spawn(async move {
                    let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
                });
                *guard = Some((sr.clone(), endpoint));
                sr
            }
        };
        let req = self.build_connect_request(dest)?;
        let mut stream = send_req
            .send_request(req)
            .await
            .map_err(|e| XrayError::Protocol(format!("NaiveProxy H3 CONNECT failed: {e}")))?;
        let resp = stream
            .recv_response()
            .await
            .map_err(|e| XrayError::Protocol(format!("NaiveProxy H3 response failed: {e}")))?;
        if resp.status() != StatusCode::OK {
            return Err(XrayError::Auth(format!(
                "NaiveProxy H3 rejected CONNECT: {}",
                resp.status()
            )));
        }
        Ok(spawn_h3_client_bridge(stream))
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        if self.quic {
            self.dial_h3(dest).await
        } else {
            self.dial_h2(dest).await
        }
    }

    async fn dial_udp(&self, _dest: &Destination) -> Result<Box<dyn xray_common::PacketConn>> {
        Err(XrayError::Unsupported(
            "NaiveProxy carries TCP streams only".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Inbound (Server: HTTP/2 over TLS and optional HTTP/3 over QUIC)
// ---------------------------------------------------------------------------

struct Inbound {
    cfg: InboundDetourConfig,
    accounts: Arc<Vec<PasswordAccount>>,
    quic: bool,
    tls: ProtocolTlsConfig,
    user_level: u32,
}

#[async_trait]
impl InboundHandler for Inbound {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let addrs = serve::listen_addrs(&self.cfg).await?;
        let tls_cfg = build_rustls_server(&self.tls, &["h2"], "localhost")?;
        let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

        for addr in addrs.iter().copied() {
            // HTTP/2 TLS listener
            let listener = TcpListener::bind(addr).await?;
            let acceptor = acceptor.clone();
            let tag = self.cfg.Tag.clone();
            let accounts = Arc::clone(&self.accounts);
            let dispatcher_h2 = Arc::clone(&dispatcher);
            let cancel_h2 = cancel.clone();
            let default_level = self.user_level;
            serve::spawn_listener(async move {
                loop {
                    let (tcp, source) = tokio::select! {
                        _ = cancel_h2.cancelled() => break,
                        res = listener.accept() => match res {
                            Ok(pair) => pair,
                            Err(_) => break,
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let acceptor = acceptor.clone();
                    let tag = tag.clone();
                    let accounts = Arc::clone(&accounts);
                    let disp = Arc::clone(&dispatcher_h2);
                    tokio::spawn(async move {
                        let Ok(tls_stream) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let Ok(mut conn) = h2::server::Builder::new()
                            .initial_window_size(4 * 1024 * 1024)
                            .initial_connection_window_size(8 * 1024 * 1024)
                            .handshake(tls_stream)
                            .await
                        else {
                            return;
                        };
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let disp = Arc::clone(&disp);
                            let tag = tag.clone();
                            let accounts = Arc::clone(&accounts);
                            tokio::spawn(async move {
                                let Some(email) = verify_basic_auth(req.headers(), &accounts)
                                else {
                                    let resp = Response::builder()
                                        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                        .header(header::PROXY_AUTHENTICATE, "Basic realm=\"naive\"")
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true);
                                    return;
                                };
                                if req.method() != Method::CONNECT {
                                    let resp = Response::builder()
                                        .status(StatusCode::METHOD_NOT_ALLOWED)
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true);
                                    return;
                                }
                                let authority = req
                                    .uri()
                                    .authority()
                                    .map(|a| a.as_str().to_owned())
                                    .unwrap_or_else(|| req.uri().to_string());
                                let Ok(dest) = parse_authority(&authority, Network::TCP) else {
                                    let resp = Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(())
                                        .unwrap();
                                    let _ = respond.send_response(resp, true);
                                    return;
                                };
                                let resp = Response::builder()
                                    .status(StatusCode::OK)
                                    .header("padding", generate_naive_padding())
                                    .header("padding-type-reply", "1")
                                    .body(())
                                    .unwrap();
                                let Ok(send) = respond.send_response(resp, false) else {
                                    return;
                                };
                                serve::handshake_complete();
                                let mut ctx = SessionContext::new(&tag, source, dest);
                                ctx.inbound_protocol = "naive".into();
                                ctx.user_email = email;
                                ctx.user_level = default_level;
                                if let Err(e) = disp
                                    .dispatch_tcp(
                                        ctx,
                                        Box::new(H2TunnelStream::new(req.into_body(), send)),
                                    )
                                    .await
                                {
                                    RecordGeneral(
                                        Severity::Debug,
                                        None,
                                        "proxy/naive",
                                        &format!("H2 session closed: {e}"),
                                    );
                                }
                            });
                        }
                    });
                }
            });

            // Optional HTTP/3 QUIC listener on same port
            if self.quic {
                let quic_cfg = build_quic_server_config(&self.tls, &["h3"], "localhost")?;
                let endpoint = quinn::Endpoint::server(quic_cfg, addr)?;
                let tag = self.cfg.Tag.clone();
                let accounts = Arc::clone(&self.accounts);
                let dispatcher_h3 = Arc::clone(&dispatcher);
                let cancel_h3 = cancel.clone();
                let default_level = self.user_level;
                serve::spawn_listener(async move {
                    loop {
                        let incoming = tokio::select! {
                            _ = cancel_h3.cancelled() => break,
                            inc = endpoint.accept() => match inc {
                                Some(i) => i,
                                None => break,
                            }
                        };
                        let tag = tag.clone();
                        let accounts = Arc::clone(&accounts);
                        let disp = Arc::clone(&dispatcher_h3);
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else { return };
                            let source = conn.remote_address();
                            let Ok(mut h3_conn) =
                                h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                            else {
                                return;
                            };
                            while let Ok(Some(resolver)) = h3_conn.accept().await {
                                let disp = Arc::clone(&disp);
                                let tag = tag.clone();
                                let accounts = Arc::clone(&accounts);
                                tokio::spawn(async move {
                                    let Ok((req, mut stream)) = resolver.resolve_request().await
                                    else {
                                        return;
                                    };
                                    let Some(email) = verify_basic_auth(req.headers(), &accounts)
                                    else {
                                        let resp = Response::builder()
                                            .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                                            .body(())
                                            .unwrap();
                                        let _ = stream.send_response(resp).await;
                                        let _ = stream.finish().await;
                                        return;
                                    };
                                    let authority = req
                                        .uri()
                                        .authority()
                                        .map(|a| a.as_str().to_owned())
                                        .unwrap_or_else(|| req.uri().to_string());
                                    let Ok(dest) = parse_authority(&authority, Network::TCP) else {
                                        return;
                                    };
                                    let resp = Response::builder()
                                        .status(StatusCode::OK)
                                        .header("padding", generate_naive_padding())
                                        .header("padding-type-reply", "1")
                                        .body(())
                                        .unwrap();
                                    if stream.send_response(resp).await.is_err() {
                                        return;
                                    }
                                    serve::handshake_complete();
                                    let mut ctx = SessionContext::new(&tag, source, dest);
                                    ctx.inbound_protocol = "naive".into();
                                    ctx.user_email = email;
                                    ctx.user_level = default_level;
                                    let _ = disp
                                        .dispatch_tcp(ctx, spawn_h3_server_bridge(stream))
                                        .await;
                                });
                            }
                        });
                    }
                });
            }
        }
        Ok(())
    }
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: NaiveClientConfig = cfg.settings_as()?;
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        host: settings.Address,
        port: settings.Port,
        username: settings.Username,
        password: settings.Password,
        quic: settings.Quic,
        extra_headers: settings.ExtraHeaders,
        tls,
        h2_pool: Mutex::new(None),
        h3_pool: Mutex::new(None),
    }))
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: NaiveServerConfig = cfg.settings_as()?;
    let mut accounts = settings.Users;
    if !settings.Username.is_empty() || !settings.Password.is_empty() {
        accounts.push(PasswordAccount {
            Level: settings.UserLevel,
            Email: settings.Username.clone(),
            Username: settings.Username,
            Password: settings.Password,
        });
    }
    let tls = effective_tls(settings.Tls.as_ref(), cfg.StreamSetting.as_ref());
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        accounts: Arc::new(accounts),
        quic: settings.Quic,
        tls,
        user_level: settings.UserLevel,
    }))
}
