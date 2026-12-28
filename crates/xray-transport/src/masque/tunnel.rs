#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE CONNECT-IP transport: tunnel connection, listener and builders.
//! Ported from `transport/internet/masque/{dialer,hub,conn}.go`.

use super::config::{
    self, MinPacketSize, PathMatcher, authority, local_addrs, normalize_config, server_versions,
    set_user_agent, uses_http2,
};
use super::connectip::{self, Conn as IpConn};
use super::http2;
use super::http3;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use ipnet::IpNet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use xray_common::log::{RecordGeneral, Severity};
use xray_common::{AsyncStream, BoxedStream, Destination, Result, XrayError};
use xray_config::StreamConfig;

use crate::SystemDialer;

pub(crate) struct AcceptSink {
    pub path: PathMatcher,
    pub tx: mpsc::UnboundedSender<ServerConn>,
}

pub(crate) fn status_response(status: u16) -> http::Response<()> {
    http::Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .body(())
        .expect("valid response")
}

pub(crate) fn response_with_headers(status: u16, headers: &HeaderMap) -> http::Response<()> {
    let mut builder = http::Response::builder()
        .status(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder.body(()).expect("valid response")
}

pub(crate) fn build_meta_request(parts: http::request::Parts) -> http::Request<()> {
    let mut request = http::Request::builder()
        .method(parts.method)
        .uri(parts.uri)
        .version(parts.version)
        .body(())
        .expect("valid request");
    *request.headers_mut() = parts.headers;
    request
}

pub(crate) fn validate_request(
    sink: &AcceptSink,
    request: &http::Request<()>,
    protocol: Option<&str>,
    proto_major: u8,
) -> std::result::Result<(), u16> {
    if !sink.path.matches(request.uri()) {
        return Err(404);
    }
    connectip::ParseProxyRequest(request.method(), protocol, request.headers(), proto_major)
        .map(|_| ())
        .map_err(|error| error.HTTPStatus)
}

pub(crate) struct Dialed {
    pub conn: IpConn,
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    pub endpoint: Option<Arc<quinn::Endpoint>>,
    pub driver: Option<tokio_util::task::AbortOnDropHandle<()>>,
    pub keep: Option<Box<dyn Send + Sync>>,
}

pub(crate) enum Stage {
    H2 {
        respond: h2::server::SendResponse<Bytes>,
        recv: h2::RecvStream,
    },
    H3 {
        stream: Box<h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>,
        quinn: quinn::Connection,
    },
}

/// A CONNECT-IP tunnel returned by the MASQUE transport dialer.
pub struct Conn {
    ip: IpConn,
    local: Vec<IpAddr>,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    _endpoint: Option<Arc<quinn::Endpoint>>,
    _driver: Option<tokio_util::task::AbortOnDropHandle<()>>,
    _keep: Option<Box<dyn Send + Sync>>,
}

impl Conn {
    pub fn LocalAddrs(&self) -> &[IpAddr] {
        &self.local
    }

    pub fn MaxPacketSize(&self) -> usize {
        self.ip.MaxPacketSize()
    }

    pub fn IPConn(&self) -> IpConn {
        self.ip.clone()
    }

    pub fn WritePacket(&self, b: &[u8]) -> Result<Option<Vec<u8>>> {
        self.ip.WritePacket(b)
    }

    pub async fn ReadPacket(&self, buf: &mut [u8]) -> Result<usize> {
        std::future::poll_fn(|cx| self.ip.poll_read_packet(cx, buf))
            .await
            .map_err(XrayError::Io)
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let _ = self.ip.Close();
    }
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ip).poll_read(cx, buf)
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.ip).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ip).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ip).poll_shutdown(cx)
    }
}

impl AsyncStream for Conn {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }
}

/// A server-side MASQUE connection accepted by [`Listener`].
pub struct ServerConn {
    request: http::Request<()>,
    protocol: Option<String>,
    local: SocketAddr,
    remote: SocketAddr,
    stage: Mutex<Option<Stage>>,
    tunnel: Mutex<Option<IpConn>>,
}

impl ServerConn {
    pub(crate) fn new(
        request: http::Request<()>,
        protocol: Option<String>,
        local: SocketAddr,
        remote: SocketAddr,
        stage: Stage,
    ) -> Self {
        Self {
            request,
            protocol,
            local,
            remote,
            stage: Mutex::new(Some(stage)),
            tunnel: Mutex::new(None),
        }
    }

    pub fn Request(&self) -> &http::Request<()> {
        &self.request
    }

    pub fn Protocol(&self) -> Option<&str> {
        self.protocol.as_deref()
    }

    pub fn LocalAddr(&self) -> SocketAddr {
        self.local
    }

    pub fn RemoteAddr(&self) -> SocketAddr {
        self.remote
    }

    /// Answer the HTTP request with 200 and return the CONNECT-IP tunnel.
    pub async fn Accept(&self) -> Result<IpConn> {
        let stage = {
            let mut guard = self.stage.lock().expect("masque stage");
            guard.take()
        };
        let Some(stage) = stage else {
            return Err(XrayError::Protocol(
                "the request was already answered".into(),
            ));
        };
        let mut response = http::Response::builder()
            .status(StatusCode::OK)
            .body(())
            .expect("valid response");
        response.headers_mut().insert(
            connectip::capsuleProtocolHeader,
            HeaderValue::from_static(connectip::capsuleProtocolHeaderValue),
        );
        let conn = match stage {
            Stage::H2 { mut respond, recv } => {
                let send = respond
                    .send_response(response, false)
                    .map_err(|e| XrayError::Protocol(e.to_string()))?;
                connectip::Conn::new(
                    Box::new(super::stream::H2Recv::new(recv)),
                    Box::new(super::stream::H2Send::new(send)),
                    None,
                    false,
                )
            }
            Stage::H3 { mut stream, quinn } => {
                stream
                    .send_response(response)
                    .await
                    .map_err(|e| XrayError::Protocol(e.to_string()))?;
                let stream = *stream;
                let stream_id = stream.id().into_inner();
                let (send, recv) = stream.split();
                let datagrams = Arc::new(super::stream::H3Datagrams::new(quinn, stream_id));
                connectip::Conn::new(
                    Box::new(super::stream::H3ServerRecv::new(recv)),
                    Box::new(super::stream::H3ServerSend::new(send)),
                    Some(datagrams),
                    false,
                )
            }
        };
        *self.tunnel.lock().expect("masque tunnel") = Some(conn.clone());
        Ok(conn)
    }

    /// Reject the HTTP request with an error status.
    pub async fn Reject(&self, status: u16, headers: HeaderMap) -> Result<()> {
        let stage = {
            let mut guard = self.stage.lock().expect("masque stage");
            guard.take()
        };
        let Some(stage) = stage else {
            return Ok(());
        };
        let response = response_with_headers(status, &headers);
        match stage {
            Stage::H2 { mut respond, .. } => {
                let _ = respond.send_response(response, true);
            }
            Stage::H3 { mut stream, .. } => {
                let _ = stream.send_response(response).await;
                let _ = stream.finish().await;
            }
        }
        Ok(())
    }

    pub(crate) fn tunnel(&self) -> Option<IpConn> {
        self.tunnel.lock().expect("masque tunnel").clone()
    }
}

impl Drop for ServerConn {
    fn drop(&mut self) {
        let stage = self.stage.lock().ok().and_then(|mut guard| guard.take());
        let Some(stage) = stage else {
            return;
        };
        match stage {
            Stage::H2 { mut respond, .. } => {
                let _ = respond.send_response(status_response(500), true);
            }
            Stage::H3 { mut stream, .. } => {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = stream.send_response(status_response(500)).await;
                        let _ = stream.finish().await;
                    });
                }
            }
        }
    }
}

impl AsyncRead for ServerConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(conn) = self.tunnel() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "not accepted",
            )));
        };
        let mut temp = vec![0u8; buf.remaining()];
        match conn.poll_read_packet(cx, &mut temp) {
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(n)) => {
                buf.put_slice(&temp[..n]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ServerConn {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Some(conn) = self.tunnel() else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "not accepted",
            )));
        };
        match conn.WritePacket(buf) {
            Ok(_) => Poll::Ready(Ok(buf.len())),
            Err(XrayError::Closed) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed")))
            }
            Err(error) => Poll::Ready(Err(io::Error::other(error.to_string()))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(conn) = self.tunnel() {
            let _ = conn.Close();
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncStream for ServerConn {
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local)
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }
}

/// MASQUE transport listener returning raw [`ServerConn`] handles.
pub struct Listener {
    local: SocketAddr,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<ServerConn>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    shutdown: CancellationToken,
}

impl Listener {
    pub async fn accept(&self) -> Result<ServerConn> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(XrayError::Closed)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn Close(&self) -> Result<()> {
        self.shutdown.cancel();
        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }
        Ok(())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = self.Close();
    }
}

/// Bind a MASQUE listener (HTTP/2, HTTP/3 or both according to TLS ALPN).
pub async fn Listen(addr: SocketAddr, stream: &StreamConfig) -> Result<Listener> {
    let tls = stream
        .TLSSettings
        .as_ref()
        .ok_or_else(|| XrayError::Config("tls config is nil".into()))?;
    let config = normalize_config(
        stream
            .MASQUESettings
            .as_deref()
            .unwrap_or(&xray_config::MasqueConfig::default()),
    )?;
    let path = PathMatcher::new(&config.path)?;
    let (h2_enabled, h3_enabled) = server_versions(&tls.ALPN);
    let (tx, rx) = mpsc::unbounded_channel();
    let sink = Arc::new(AcceptSink { path, tx });
    let shutdown = CancellationToken::new();
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    let mut local_v4: Option<SocketAddr> = None;
    let mut local_v3: Option<SocketAddr> = None;

    if h3_enabled {
        let quic = crate::splithttp::quic_params(stream)?;
        let server_config = config::h3_server_config(tls, quic.as_ref())?;
        let masks = config::udp_masks(stream)?;
        let socket = crate::sockopt::new_socket(addr, false, true, stream.SocketSettings.as_ref())?;
        socket.bind(&addr.into())?;
        let std_socket: std::net::UdpSocket = socket.into();
        let (endpoint, local) = if masks.is_empty() {
            let local = std_socket.local_addr()?;
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(server_config),
                std_socket,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?;
            (endpoint, local)
        } else {
            let tokio_socket = tokio::net::UdpSocket::from_std(std_socket)?;
            let local = tokio_socket.local_addr()?;
            let base = Box::new(crate::hysteria::socket::UdpSocketPacketConn::new(
                Arc::new(tokio_socket),
                local,
                None,
            ));
            let masked = crate::finalmask::udp::ApplyUdpServer(base, &masks)?;
            let sock = Arc::new(crate::hysteria::socket::PacketConnSocket::new(
                masked, local,
            ));
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(server_config),
                sock,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?;
            (endpoint, local)
        };
        local_v3 = Some(local);
        RecordGeneral(
            Severity::Info,
            None,
            "masque",
            &format!(
                "listening UDP for MASQUE over HTTP/3 on {}:{}",
                local.ip(),
                local.port()
            ),
        );
        let accept_endpoint = endpoint.clone();
        let accept_sink = sink.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let Some(incoming) = accept_endpoint.accept().await else {
                    return;
                };
                let sink = accept_sink.clone();
                tokio::spawn(async move {
                    match incoming.await {
                        Ok(connection) => {
                            http3::serve_connection(connection, local, sink).await;
                        }
                        Err(error) => {
                            tracing::debug!(%error, "MASQUE HTTP/3 handshake failed");
                        }
                    }
                });
            }
        }));
        // Keep the endpoint alive for the listener lifetime.
        let keep_endpoint = endpoint;
        tasks.push(tokio::spawn(async move {
            let _ = std::future::pending::<()>().await;
            drop(keep_endpoint);
        }));
    }

    if h2_enabled {
        let base = crate::raw::ListenTCP(addr, stream.SocketSettings.as_ref()).await?;
        let local = base.Addr()?;
        let tls_server = config::h2_server_tls(tls)?;
        local_v4 = Some(local);
        RecordGeneral(
            Severity::Info,
            None,
            "masque",
            &format!(
                "listening TCP for MASQUE over HTTP/2 on {}:{}",
                local.ip(),
                local.port()
            ),
        );
        let accept_sink = sink.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                match base.Accept().await {
                    Ok((io, peer)) => {
                        let tls = tls_server.clone();
                        let sink = accept_sink.clone();
                        tokio::spawn(http2::serve_connection(io, peer, local, tls, sink));
                    }
                    Err(XrayError::Closed) => break,
                    Err(error) => {
                        tracing::debug!(%error, "failed to accept MASQUE connections");
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                }
            }
        }));
    }

    Ok(Listener {
        local: local_v4.or(local_v3).unwrap_or(addr),
        rx: tokio::sync::Mutex::new(rx),
        tasks: Mutex::new(tasks),
        shutdown,
    })
}

/// Dial a MASQUE CONNECT-IP tunnel to `dest`.
pub async fn Dial(
    stream: &StreamConfig,
    base: Arc<dyn SystemDialer>,
    dest: Destination,
) -> Result<Conn> {
    let config = normalize_config(
        stream
            .MASQUESettings
            .as_deref()
            .unwrap_or(&xray_config::MasqueConfig::default()),
    )?;
    let tls = stream
        .TLSSettings
        .as_ref()
        .ok_or_else(|| XrayError::Config("tls config is nil".into()))?;
    let server_name = if !tls.ServerName.is_empty() {
        tls.ServerName.clone()
    } else {
        dest.Address.host().into_owned()
    };
    let host = authority(&config.host, &server_name, dest.Port);
    let url = format!("https://{host}{}", config.path);
    let mut request = connectip::NewRequest(&url)?;
    for (name, value) in &config.headers {
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            continue;
        };
        let Ok(value) = HeaderValue::from_str(value) else {
            continue;
        };
        request.headers_mut().insert(name, value);
    }
    set_user_agent(request.headers_mut());
    let dialed = if uses_http2(&tls.ALPN) {
        http2::dial(
            stream,
            &base,
            &dest,
            request,
            &server_name,
            config.warp.as_ref(),
        )
        .await?
    } else {
        http3::dial(
            stream,
            &base,
            &dest,
            request,
            &server_name,
            config.keep_alive_period,
            config.warp.as_ref(),
        )
        .await?
    };
    let ip = dialed.conn;
    let max_size = ip.MaxPacketSize();
    if max_size < MinPacketSize {
        let _ = ip.Close();
        return Err(XrayError::Protocol(format!(
            "the tunnel can only carry {max_size}-byte packets, less than {MinPacketSize}"
        )));
    }

    let local: Vec<IpAddr>;
    if let Some(warp) = &config.warp {
        let mut prefixes = Vec::with_capacity(warp.address.len());
        let mut addrs = Vec::new();
        for prefix in &warp.address {
            prefixes.push(*prefix);
            addrs.push(prefix.addr());
        }
        if addrs.is_empty() {
            let _ = ip.Close();
            return Err(XrayError::Config("WARP needs an address".into()));
        }
        ip.SetAssignedAddresses(&prefixes);
        local = addrs;
    } else {
        let prefixes = [
            IpNet::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 32).expect("valid prefix"),
            IpNet::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 128).expect("valid prefix"),
        ];
        ip.RequestAddresses(&prefixes)?;
        loop {
            let assigned = ip
                .ReceiveAddressAssignment()
                .await
                .map_err(|error| XrayError::Config(format!("no address assigned: {error}")))?;
            let found = local_addrs(&assigned);
            if !found.is_empty() {
                local = found;
                break;
            }
        }
    }

    // Answer any peer address requests with rejections.
    let request_conn = ip.clone();
    tokio::spawn(async move {
        loop {
            match request_conn.ReceiveAddressRequest().await {
                Ok(request) => {
                    let assignments = vec![None; request.Prefixes.len()];
                    if request.Respond(&assignments, &[]).is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });

    // Watch for address withdrawals after the tunnel is established.
    let monitor_conn = ip.clone();
    let monitor_local = local.clone();
    tokio::spawn(async move {
        loop {
            match monitor_conn.ReceiveAddressAssignment().await {
                Ok(assigned) => {
                    for addr in &monitor_local {
                        let covered = assigned
                            .iter()
                            .any(|a| !a.Rejected() && a.IPPrefix.contains(addr));
                        if !covered {
                            RecordGeneral(
                                Severity::Info,
                                None,
                                "masque",
                                &format!("MASQUE: closing the tunnel as the proxy withdrew {addr}"),
                            );
                            let _ = monitor_conn.Close();
                            return;
                        }
                    }
                    if local_addrs(&assigned).len() > monitor_local.len() {
                        RecordGeneral(
                            Severity::Info,
                            None,
                            "masque",
                            "MASQUE: the proxy assigned another IP family, which is used once the tunnel is set up again",
                        );
                    }
                }
                Err(_) => return,
            }
        }
    });

    Ok(Conn {
        ip,
        local,
        local_addr: dialed.local,
        peer_addr: dialed.peer,
        _endpoint: dialed.endpoint,
        _driver: dialed.driver,
        _keep: dialed.keep,
    })
}

struct Dialer {
    stream: StreamConfig,
    base: Arc<dyn SystemDialer>,
}

#[async_trait::async_trait]
impl crate::Dialer for Dialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let conn = Dial(&self.stream, self.base.clone(), dest.clone()).await?;
        Ok(Box::new(conn))
    }
}

struct TransportAdapter {
    listener: Listener,
}

#[async_trait::async_trait]
impl crate::Listener for TransportAdapter {
    async fn Accept(&self) -> Result<(BoxedStream, SocketAddr)> {
        let conn = self.listener.accept().await?;
        let _ = conn.Accept().await?;
        let peer = conn.RemoteAddr();
        Ok((Box::new(conn), peer))
    }

    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr())
    }
}

pub fn build_dialer(
    stream: &StreamConfig,
    base: Arc<dyn SystemDialer>,
) -> Result<Arc<dyn crate::Dialer>> {
    let tls = stream
        .TLSSettings
        .as_ref()
        .ok_or_else(|| XrayError::Config("tls config is nil".into()))?;
    let config = normalize_config(
        stream
            .MASQUESettings
            .as_deref()
            .unwrap_or(&xray_config::MasqueConfig::default()),
    )?;
    PathMatcher::new(&config.path)?;
    let _ = tls;
    Ok(Arc::new(Dialer {
        stream: stream.clone(),
        base,
    }))
}

pub async fn build_listener(
    addr: SocketAddr,
    stream: &StreamConfig,
) -> Result<Box<dyn crate::Listener>> {
    let listener = Listen(addr, stream).await?;
    Ok(Box::new(TransportAdapter { listener }))
}
