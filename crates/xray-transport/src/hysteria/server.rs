#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use h3::server::RequestStream;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;
use xray_common::{BoxedStream, Result, XrayError};

use super::{
    AuthResponsePadding, CommonHeaderCCRX, CommonHeaderPadding, FrameTypeTCPRequest,
    HysteriaTransportSettings, RequestHeaderAuth, ResponseHeaderUDPEnabled, StatusAuthOK, URLHost,
    URLPath,
    conn::{QuicStream, UdpSessionManager},
    h3conn::{H3BidiStream, H3Connection, H3RecvStream, H3SendStream},
};

/// Authenticated Hysteria user identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthUser {
    pub Auth: String,
    pub Email: String,
    pub Level: u32,
    pub VR: u16,
}

/// Server-side credential validator. Mirrors `proxy/hysteria/account.Validator`.
pub trait AuthValidator: Send + Sync + 'static {
    fn validate(&self, auth: &str) -> Option<AuthUser>;
    fn not_empty(&self) -> bool {
        true
    }
}

/// Single shared auth string used by standalone transport listeners.
#[derive(Debug, Clone)]
pub struct FixedAuthValidator {
    pub auth: String,
}

impl AuthValidator for FixedAuthValidator {
    fn validate(&self, auth: &str) -> Option<AuthUser> {
        (auth == self.auth).then(|| AuthUser {
            Auth: auth.to_owned(),
            ..Default::default()
        })
    }
}

impl AuthValidator for AuthUser {
    fn validate(&self, auth: &str) -> Option<AuthUser> {
        (auth == self.Auth).then(|| self.clone())
    }
}

struct AuthState {
    auth: bool,
    user: Option<AuthUser>,
}

struct ConnectionShared {
    conn: quinn::Connection,
    local: SocketAddr,
    source: SocketAddr,
    settings: Arc<HysteriaTransportSettings>,
    validator: Arc<dyn AuthValidator>,
    events: mpsc::Sender<ServerEvent>,
    congestion: Arc<super::congestion::ControlShared>,
    auth: Mutex<AuthState>,
    udp_manager: Mutex<Option<Arc<UdpSessionManager>>>,
    udp_tasks: Mutex<Vec<AbortOnDropHandle<()>>>,
    udp_started: AtomicBool,
}

impl ConnectionShared {
    fn validate(&self, auth: &str) -> Option<AuthUser> {
        if self.validator.not_empty() {
            self.validator.validate(auth)
        } else if !self.settings.config.Auth.is_empty() && auth == self.settings.config.Auth {
            Some(AuthUser {
                Auth: auth.to_owned(),
                ..Default::default()
            })
        } else {
            None
        }
    }

    fn start_udp(&self, user: Option<AuthUser>) {
        if self.udp_started.swap(true, Ordering::SeqCst) {
            return;
        }
        let manager = UdpSessionManager::server(
            self.conn.clone(),
            self.local,
            self.source,
            user,
            self.events.clone(),
            self.settings.udp_idle_timeout(),
        );
        let tasks = manager.spawn();
        *self.udp_manager.lock().unwrap_or_else(|e| e.into_inner()) = Some(manager);
        *self.udp_tasks.lock().unwrap_or_else(|e| e.into_inner()) = tasks;
    }
}

/// One accepted authenticated session, delivered to the Hysteria proxy inbound.
pub enum ServerEvent {
    Tcp {
        stream: BoxedStream,
        source: SocketAddr,
        local: SocketAddr,
        user: Option<AuthUser>,
    },
    Udp {
        stream: BoxedStream,
        source: SocketAddr,
        local: SocketAddr,
        user: Option<AuthUser>,
    },
}

impl std::fmt::Debug for ServerEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp { source, .. } => f
                .debug_struct("ServerEvent::Tcp")
                .field("source", source)
                .finish(),
            Self::Udp { source, .. } => f
                .debug_struct("ServerEvent::Udp")
                .field("source", source)
                .finish(),
        }
    }
}

pub struct Server {
    endpoint: quinn::Endpoint,
    local: SocketAddr,
    rx: tokio::sync::Mutex<mpsc::Receiver<ServerEvent>>,
    _tasks: Mutex<Vec<AbortOnDropHandle<()>>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

impl Server {
    /// Bind a Hysteria server with a custom user validator.
    pub async fn bind(
        addr: SocketAddr,
        stream: &xray_config::StreamConfig,
        validator: Arc<dyn AuthValidator>,
    ) -> Result<Self> {
        let settings = HysteriaTransportSettings::parse(stream)?;
        Self::bind_with_settings(addr, settings, validator).await
    }

    pub(crate) async fn bind_with_settings(
        addr: SocketAddr,
        settings: Arc<HysteriaTransportSettings>,
        validator: Arc<dyn AuthValidator>,
    ) -> Result<Self> {
        let base_server_config = super::h3_server_quic_config(&settings)?;
        let (endpoint, local) = if settings.udp_masks.is_empty() {
            let socket = crate::sockopt::new_socket(addr, false, true, settings.sockopt.as_ref())?;
            socket.bind(&addr.into())?;
            let std_socket: std::net::UdpSocket = socket.into();
            let local = std_socket.local_addr()?;
            let endpoint = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                Some(base_server_config.clone()),
                std_socket,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?;
            (endpoint, local)
        } else {
            let socket = crate::sockopt::new_socket(addr, false, true, settings.sockopt.as_ref())?;
            socket.bind(&addr.into())?;
            let std_socket: std::net::UdpSocket = socket.into();
            let tokio_socket = tokio::net::UdpSocket::from_std(std_socket)?;
            let local = tokio_socket.local_addr()?;
            let base = Box::new(super::socket::UdpSocketPacketConn::new(
                Arc::new(tokio_socket),
                local,
                None,
            ));
            let masked = crate::finalmask::udp::ApplyUdpServer(base, &settings.udp_masks)?;
            let sock = Arc::new(super::socket::PacketConnSocket::new(masked, local));
            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                Some(base_server_config.clone()),
                sock,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?;
            (endpoint, local)
        };
        let (tx, rx) = mpsc::channel(1024);
        let accept_endpoint = endpoint.clone();
        let accept_settings = settings.clone();
        let accept_validator = validator.clone();
        let accept_tx = tx.clone();
        let local_port = local.port();
        let accept_task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    incoming = accept_endpoint.accept() => {
                        let Some(incoming) = incoming else { break };
                        let settings = accept_settings.clone();
                        let validator = accept_validator.clone();
                        let events = accept_tx.clone();
                        let (transport, congestion) =
                            match super::quic_transport_config_with_control(&settings, true) {
                                Ok(value) => value,
                                Err(error) => {
                                    tracing::debug!(%error, "hysteria transport config failed");
                                    continue;
                                }
                            };
                        let mut conn_config = base_server_config.clone();
                        conn_config.transport_config(transport);
                        let accepting = match incoming.accept_with(Arc::new(conn_config)) {
                            Ok(accepting) => accepting,
                            Err(error) => {
                                tracing::debug!(%error, "hysteria QUIC accept failed");
                                continue;
                            }
                        };
                        connections.spawn(async move {
                            match accepting.await {
                                Ok(conn) => {
                                    let local = conn
                                        .local_ip()
                                        .map(|ip| SocketAddr::new(ip, local_port))
                                        .unwrap_or(SocketAddr::new(
                                            std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                                            local_port,
                                        ));
                                    handle_connection(
                                        conn,
                                        local,
                                        settings,
                                        validator,
                                        events,
                                        congestion,
                                    )
                                    .await;
                                }
                                Err(error) => {
                                    tracing::debug!(%error, "hysteria QUIC handshake failed");
                                }
                            }
                        });
                    }
                    Some(_) = connections.join_next(), if !connections.is_empty() => {}
                }
            }
            connections.abort_all();
        });
        Ok(Self {
            endpoint,
            local,
            rx: tokio::sync::Mutex::new(rx),
            _tasks: Mutex::new(vec![AbortOnDropHandle::new(accept_task)]),
        })
    }

    pub async fn accept(&self) -> Result<ServerEvent> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(XrayError::Closed)
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }

    pub fn close(&self) {
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

async fn handle_connection(
    conn: quinn::Connection,
    local: SocketAddr,
    settings: Arc<HysteriaTransportSettings>,
    validator: Arc<dyn AuthValidator>,
    events: mpsc::Sender<ServerEvent>,
    congestion: Arc<super::congestion::ControlShared>,
) {
    let source = conn.remote_address();
    let shared = Arc::new(ConnectionShared {
        conn: conn.clone(),
        local,
        source,
        settings,
        validator,
        events,
        congestion,
        auth: Mutex::new(AuthState {
            auth: false,
            user: None,
        }),
        udp_manager: Mutex::new(None),
        udp_tasks: Mutex::new(Vec::new()),
        udp_started: AtomicBool::new(false),
    });
    let (bidi_tx, bidi_rx) = mpsc::channel::<H3BidiStream>(64);
    let (uni_tx, uni_rx) = mpsc::channel::<H3RecvStream>(64);
    tokio::spawn(dispatch_bidi(conn.clone(), shared.clone(), bidi_tx));
    tokio::spawn(dispatch_uni(conn.clone(), uni_tx));
    let h3_conn = H3Connection::new(conn.clone(), bidi_rx, uni_rx);
    let mut h3 = match h3::server::builder()
        .build::<H3Connection, Bytes>(h3_conn)
        .await
    {
        Ok(h3) => h3,
        Err(error) => {
            tracing::debug!(%error, "hysteria h3 connection setup failed");
            return;
        }
    };
    loop {
        match h3.accept().await {
            Ok(Some(resolver)) => {
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Err(error) = handle_request(resolver, shared).await {
                        tracing::debug!(%error, "hysteria h3 request failed");
                    }
                });
            }
            Ok(None) => break,
            Err(error) => {
                tracing::debug!(%error, "hysteria h3 accept failed");
                break;
            }
        }
    }
    conn.close(quinn::VarInt::from_u32(super::CloseErrCodeOK), b"");
}

async fn dispatch_uni(conn: quinn::Connection, tx: mpsc::Sender<H3RecvStream>) {
    while let Ok(recv) = conn.accept_uni().await {
        if tx.send(H3RecvStream::new(recv)).await.is_err() {
            break;
        }
    }
}

async fn dispatch_bidi(
    conn: quinn::Connection,
    shared: Arc<ConnectionShared>,
    tx: mpsc::Sender<H3BidiStream>,
) {
    while let Ok((send, recv)) = conn.accept_bi().await {
        let shared = shared.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            route_bi_stream(send, recv, shared, tx).await;
        });
    }
}

async fn read_quic_varint(recv: &mut quinn::RecvStream) -> io::Result<(u64, Bytes)> {
    use tokio::io::AsyncReadExt;
    let first = recv.read_u8().await?;
    let len = match first >> 6 {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let mut raw = Vec::with_capacity(len);
    raw.push(first);
    let mut value = u64::from(first & 0x3f);
    for _ in 1..len {
        let byte = recv.read_u8().await?;
        raw.push(byte);
        value = (value << 8) | u64::from(byte);
    }
    Ok((value, Bytes::from(raw)))
}

async fn route_bi_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    shared: Arc<ConnectionShared>,
    tx: mpsc::Sender<H3BidiStream>,
) {
    let (frame_type, prefix) = match read_quic_varint(&mut recv).await {
        Ok(value) => value,
        Err(_) => return,
    };
    if frame_type == FrameTypeTCPRequest {
        let (authed, user) = {
            let state = shared.auth.lock().unwrap_or_else(|e| e.into_inner());
            (state.auth, state.user.clone())
        };
        if !authed {
            let _ = send.reset(quinn::VarInt::from_u32(0));
            let _ = recv.stop(quinn::VarInt::from_u32(0));
            return;
        }
        let stream = QuicStream::new(send, recv, shared.local, shared.source, false);
        let _ = shared
            .events
            .send(ServerEvent::Tcp {
                stream: Box::new(stream),
                source: shared.source,
                local: shared.local,
                user,
            })
            .await;
        return;
    }
    let _ = tx.send(H3BidiStream::new(send, recv, prefix)).await;
}

async fn handle_request(
    resolver: h3::server::RequestResolver<H3Connection, Bytes>,
    shared: Arc<ConnectionShared>,
) -> std::result::Result<(), XrayError> {
    let (request, stream) = resolver
        .resolve_request()
        .await
        .map_err(|e| XrayError::Protocol(format!("hysteria h3 resolve: {e}")))?;
    let authority_ok = request
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        == Some(URLHost)
        || request
            .uri()
            .authority()
            .is_some_and(|a| a.as_str() == URLHost);
    let is_auth =
        request.method() == Method::POST && request.uri().path() == URLPath && authority_ok;
    if is_auth {
        let already = {
            let state = shared.auth.lock().unwrap_or_else(|e| e.into_inner());
            if state.auth {
                Some(state.user.clone())
            } else {
                None
            }
        };
        if let Some(user) = already {
            return send_auth_ok(stream, &shared, user).await;
        }
        let auth = request
            .headers()
            .get(RequestHeaderAuth)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if let Some(user) = shared.validate(auth) {
            {
                let mut state = shared.auth.lock().unwrap_or_else(|e| e.into_inner());
                state.auth = true;
                state.user = Some(user.clone());
            }
            let remote_rx = super::congestion::parse_cc_rx(
                request
                    .headers()
                    .get(CommonHeaderCCRX)
                    .and_then(|value| value.to_str().ok()),
            );
            shared
                .congestion
                .apply_server_auth(&shared.settings, remote_rx);
            shared.start_udp(Some(user.clone()));
            return send_auth_ok(stream, &shared, Some(user)).await;
        }
        // Invalid credentials fall through to the masquerade handler, like Go.
    }
    let (mut send, _recv) = stream.split();
    let reply = build_masquerade(&request, &shared).await;
    send_reply(&mut send, reply).await
}

async fn send_auth_ok(
    stream: RequestStream<H3BidiStream, Bytes>,
    shared: &ConnectionShared,
    _user: Option<AuthUser>,
) -> std::result::Result<(), XrayError> {
    let (mut send, _recv) = stream.split();
    let mut builder = Response::builder().status(StatusCode::from_u16(StatusAuthOK).unwrap());
    builder = builder
        .header(ResponseHeaderUDPEnabled, "true")
        .header(CommonHeaderCCRX, shared.settings.brutal_down.to_string())
        .header(CommonHeaderPadding, AuthResponsePadding.r#gen());
    let response = builder
        .body(())
        .map_err(|e| XrayError::Protocol(e.to_string()))?;
    send.send_response(response)
        .await
        .map_err(|e| XrayError::Protocol(format!("hysteria auth response: {e}")))?;
    send.finish()
        .await
        .map_err(|e| XrayError::Protocol(format!("hysteria auth finish: {e}")))?;
    Ok(())
}

struct Reply {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn send_reply(
    send: &mut RequestStream<H3SendStream, Bytes>,
    reply: Reply,
) -> std::result::Result<(), XrayError> {
    let mut builder = Response::builder().status(reply.status);
    for (name, value) in &reply.headers {
        builder = builder.header(name.as_str(), value.as_str());
    }
    if !reply.body.is_empty() {
        builder = builder.header(header::CONTENT_LENGTH, reply.body.len().to_string());
    }
    let response = builder
        .body(())
        .map_err(|e| XrayError::Protocol(e.to_string()))?;
    send.send_response(response)
        .await
        .map_err(|e| XrayError::Protocol(format!("hysteria h3 response: {e}")))?;
    if !reply.body.is_empty() {
        send.send_data(Bytes::from(reply.body))
            .await
            .map_err(|e| XrayError::Protocol(format!("hysteria h3 body: {e}")))?;
    }
    send.finish()
        .await
        .map_err(|e| XrayError::Protocol(format!("hysteria h3 finish: {e}")))?;
    Ok(())
}

fn not_found() -> Reply {
    Reply {
        status: StatusCode::NOT_FOUND,
        headers: vec![
            ("content-type".into(), "text/plain; charset=utf-8".into()),
            ("x-content-type-options".into(), "nosniff".into()),
        ],
        body: b"404 page not found\n".to_vec(),
    }
}

fn content_type_for(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .as_deref()
    {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "application/javascript",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("svg") => "image/svg+xml",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

async fn build_masquerade(request: &Request<()>, shared: &ConnectionShared) -> Reply {
    let cfg = &shared.settings.config.Masquerade;
    match cfg.Type.to_ascii_lowercase().as_str() {
        "" | "404" => not_found(),
        "string" => {
            let status = if cfg.StatusCode != 0 {
                StatusCode::from_u16(cfg.StatusCode.clamp(100, 999) as u16)
                    .unwrap_or(StatusCode::OK)
            } else {
                StatusCode::OK
            };
            let mut headers: Vec<(String, String)> = cfg
                .Headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("content-type".into(), "text/plain; charset=utf-8".into()));
            }
            Reply {
                status,
                headers,
                body: cfg.Content.as_bytes().to_vec(),
            }
        }
        "file" => {
            let path = request.uri().path();
            let decoded = percent_decode(path);
            if decoded.split('/').any(|seg| seg == "..") {
                return not_found();
            }
            let mut resolved = std::path::PathBuf::from(&cfg.Dir);
            for seg in decoded.trim_start_matches('/').split('/') {
                if !seg.is_empty() {
                    resolved.push(seg);
                }
            }
            if resolved.is_dir() {
                resolved.push("index.html");
            }
            match tokio::fs::read(&resolved).await {
                Ok(body) => Reply {
                    status: StatusCode::OK,
                    headers: vec![("content-type".into(), content_type_for(&resolved).into())],
                    body,
                },
                Err(_) => not_found(),
            }
        }
        "proxy" => proxy_masquerade(request, shared).await,
        _ => not_found(),
    }
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

async fn proxy_masquerade(request: &Request<()>, shared: &ConnectionShared) -> Reply {
    proxy_masquerade_with(request, &shared.settings.config.Masquerade, shared.source).await
}

async fn proxy_masquerade_with(
    request: &Request<()>,
    cfg: &xray_config::Masquerade,
    source: SocketAddr,
) -> Reply {
    if cfg.Url.starts_with('/') {
        return unix_proxy_masquerade(request, cfg, source).await;
    }
    let Ok(base) = url::Url::parse(&cfg.Url) else {
        return bad_gateway();
    };
    match base.scheme() {
        "http" | "https" => {}
        "unix" | "" => return unix_proxy_masquerade(request, cfg, source).await,
        _ => return bad_gateway(),
    }
    let mut target = base.clone();
    let base_path = base.path().trim_end_matches('/');
    let req_path = request.uri().path();
    let joined = if base_path.is_empty() || base_path == "/" {
        req_path.to_owned()
    } else {
        format!("{base_path}{req_path}")
    };
    target.set_path(&joined);
    target.set_query(request.uri().query());
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(cfg.Insecure);
    if base.scheme() == "https" && cfg.Insecure {
        builder = builder.danger_accept_invalid_hostnames(true);
    }
    let client = match builder.build() {
        Ok(client) => client,
        Err(_) => return bad_gateway(),
    };
    let method = reqwest::Method::from_bytes(request.method().as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let mut req_builder = client.request(method, target);
    for (name, value) in request.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "transfer-encoding"
                | "upgrade"
                | "keep-alive"
                | "proxy-connection"
        ) {
            continue;
        }
        if let Ok(value) = reqwest::header::HeaderValue::from_bytes(value.as_bytes()) {
            req_builder = req_builder.header(
                reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes())
                    .unwrap_or(reqwest::header::HeaderName::from_static("x-invalid")),
                value,
            );
        }
    }
    if !cfg.RewriteHost
        && let Some(host) = request.headers().get(header::HOST)
    {
        req_builder = req_builder.header(reqwest::header::HOST, host.as_bytes());
    }
    if cfg.XForwarded {
        req_builder = req_builder.header("x-forwarded-for", source.ip().to_string());
        req_builder = req_builder.header("x-forwarded-proto", "https");
        if let Some(host) = request.headers().get(header::HOST)
            && let Ok(host) = host.to_str()
        {
            req_builder = req_builder.header("x-forwarded-host", host);
        }
    }
    let response = match req_builder.send().await {
        Ok(response) => response,
        Err(error) => {
            tracing::debug!(%error, "hysteria masquerade proxy error");
            return bad_gateway();
        }
    };
    let status =
        StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "transfer-encoding" | "upgrade" | "keep-alive" | "content-length"
        ) {
            continue;
        }
        if let Ok(value) = value.to_str() {
            headers.push((name.to_string(), value.to_owned()));
        }
    }
    let body = response
        .bytes()
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();
    Reply {
        status,
        headers,
        body,
    }
}

fn unix_socket_path(raw: &str) -> String {
    if raw.starts_with('/') {
        return raw.to_owned();
    }
    if let Ok(parsed) = url::Url::parse(raw)
        && parsed.scheme() == "unix"
    {
        return parsed.path().to_owned();
    }
    raw.strip_prefix("unix:").unwrap_or(raw).to_owned()
}

async fn unix_proxy_masquerade(
    request: &Request<()>,
    cfg: &xray_config::Masquerade,
    source: SocketAddr,
) -> Reply {
    #[cfg(not(unix))]
    {
        let _ = (request, cfg, source);
        return bad_gateway();
    }
    #[cfg(unix)]
    {
        let socket_path = unix_socket_path(&cfg.Url);
        let stream = match tokio::net::UnixStream::connect(&socket_path).await {
            Ok(stream) => stream,
            Err(error) => {
                tracing::debug!(%error, path = %socket_path, "hysteria unix masquerade connect error");
                return bad_gateway();
            }
        };
        let io = TokioIo::new(stream);
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
            Ok(pair) => pair,
            Err(error) => {
                tracing::debug!(%error, "hysteria unix masquerade handshake error");
                return bad_gateway();
            }
        };
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let path_and_query = request
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let Ok(uri) = format!("http://localhost{path_and_query}").parse::<http::Uri>() else {
            conn_task.abort();
            return bad_gateway();
        };
        let host = if cfg.RewriteHost {
            "localhost".to_owned()
        } else {
            request
                .headers()
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
                .unwrap_or_else(|| "localhost".to_owned())
        };
        let mut builder = Request::builder()
            .method(request.method().clone())
            .uri(uri)
            .header(header::HOST, host);
        for (name, value) in request.headers() {
            let lower = name.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "host"
                    | "connection"
                    | "transfer-encoding"
                    | "upgrade"
                    | "keep-alive"
                    | "proxy-connection"
                    | "content-length"
            ) {
                continue;
            }
            builder = builder.header(name.clone(), value.clone());
        }
        if cfg.XForwarded {
            builder = builder.header("x-forwarded-for", source.ip().to_string());
            builder = builder.header("x-forwarded-proto", "https");
            if let Some(host) = request.headers().get(header::HOST)
                && let Ok(host) = host.to_str()
            {
                builder = builder.header("x-forwarded-host", host);
            }
        }
        let Ok(outgoing) = builder.body(Full::new(Bytes::new())) else {
            conn_task.abort();
            return bad_gateway();
        };
        let response = match sender.send_request(outgoing).await {
            Ok(response) => response,
            Err(error) => {
                conn_task.abort();
                tracing::debug!(%error, "hysteria unix masquerade proxy error");
                return bad_gateway();
            }
        };
        let status =
            StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let mut headers = Vec::new();
        for (name, value) in response.headers() {
            let lower = name.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "connection" | "transfer-encoding" | "upgrade" | "keep-alive" | "content-length"
            ) {
                continue;
            }
            if let Ok(value) = value.to_str() {
                headers.push((name.to_string(), value.to_owned()));
            }
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map(|body| body.to_bytes().to_vec())
            .unwrap_or_default();
        conn_task.abort();
        Reply {
            status,
            headers,
            body,
        }
    }
}

fn bad_gateway() -> Reply {
    Reply {
        status: StatusCode::BAD_GATEWAY,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;

    #[tokio::test]
    async fn unix_masquerade_proxy_loopback() -> Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let socket_path = dir.path().join("masquerade.sock");
        let listener = tokio::net::UnixListener::bind(&socket_path)?;
        let backend = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            let io = TokioIo::new(stream);
            let service =
                hyper::service::service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|pq| pq.as_str().to_owned())
                        .unwrap_or_default();
                    let host = req
                        .headers()
                        .get(header::HOST)
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let test_header = req
                        .headers()
                        .get("x-test")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    let forwarded = req.headers().get("x-forwarded-for").is_some();
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::CREATED)
                            .header("x-backend", "unix")
                            .header("x-echo-path", path)
                            .header("x-echo-host", host)
                            .header("x-echo-test", test_header)
                            .header("x-forwarded", forwarded.to_string())
                            .body(Full::new(Bytes::from_static(b"unix-ok")))
                            .unwrap(),
                    )
                });
            hyper::server::conn::http1::Builder::new()
                .serve_connection(io, service)
                .await?;
            Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
        });

        let request = Request::builder()
            .method(Method::POST)
            .uri("http://hysteria/auth?probe=1")
            .header(header::HOST, "hysteria")
            .header("x-test", "present")
            .body(())
            .unwrap();
        let cfg = xray_config::Masquerade {
            Type: "proxy".into(),
            Url: format!("unix://{}", socket_path.display()),
            XForwarded: true,
            ..Default::default()
        };
        let reply = proxy_masquerade_with(&request, &cfg, "127.0.0.1:4242".parse().unwrap()).await;
        assert_eq!(reply.status, StatusCode::CREATED);
        assert_eq!(reply.body, b"unix-ok");
        let header = |name: &str| {
            reply
                .headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(header("x-backend"), Some("unix"));
        assert_eq!(header("x-echo-path"), Some("/auth?probe=1"));
        assert_eq!(header("x-echo-host"), Some("hysteria"));
        assert_eq!(header("x-echo-test"), Some("present"));
        assert_eq!(header("x-forwarded"), Some("true"));
        backend
            .await
            .unwrap()
            .map_err(|error| XrayError::Protocol(error.to_string()))?;

        let raw_cfg = xray_config::Masquerade {
            Type: "proxy".into(),
            Url: socket_path.to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert_eq!(
            unix_socket_path(&raw_cfg.Url),
            socket_path.to_string_lossy()
        );
        assert_eq!(
            unix_socket_path("unix:///tmp/example.sock"),
            "/tmp/example.sock"
        );
        assert_eq!(unix_socket_path("/tmp/raw.sock"), "/tmp/raw.sock");
        Ok(())
    }
}
