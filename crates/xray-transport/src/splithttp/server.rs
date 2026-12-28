//! HTTP/1.1 and h2c ingest for XHTTP. Each logical connection is backed by
//! one streaming response (downlink) and either one request body or a queue of
//! sequenced POSTs (uplink).

use super::{
    Body, Mode, Payload, Placement, Settings, config_error, empty, h3_server_config, split_stream,
    streaming,
    upload_queue::{Reader, UploadQueue},
    xpadding,
};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes};
use futures_util::Stream;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode,
    header::{
        ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
        ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS,
        ACCESS_CONTROL_REQUEST_METHOD, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST,
        ORIGIN,
    },
};
use http_body_util::BodyExt;
use hyper::{
    body::{Body as HttpBody, Frame, Incoming},
    server::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::{
    borrow::Cow,
    collections::HashMap,
    convert::Infallible,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{mpsc, oneshot},
    time::sleep,
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use xray_common::{BoxedStream, Result, XrayError, prefixed};
use xray_config::{QuicParamsConfig, SocketConfig, TLSConfig};

type Accepted = (BoxedStream, SocketAddr);

struct Session {
    queue: UploadQueue,
    reader: Mutex<Option<Reader>>,
    get_bound: AtomicBool,
    connected: AtomicBool,
    cancel: CancellationToken,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct Service {
    cfg: Arc<Settings>,
    trusted: Vec<HeaderName>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
}

struct Listener {
    inner: Box<dyn crate::Listener>,
    service: Arc<Service>,
    tx: mpsc::Sender<Accepted>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Accepted>>,
}

struct H3Listener {
    endpoint: quinn::Endpoint,
    rx: tokio::sync::Mutex<mpsc::Receiver<Accepted>>,
    local: SocketAddr,
    _accept_task: tokio_util::task::AbortOnDropHandle<()>,
}

impl Drop for H3Listener {
    fn drop(&mut self) {
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

pub(super) fn listen(
    inner: Box<dyn crate::Listener>,
    cfg: Settings,
    trusted: &[String],
) -> Result<Box<dyn crate::Listener>> {
    let trusted = trusted
        .iter()
        .map(|name| {
            HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| config_error(format!("invalid trusted header {name:?}: {e}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let (tx, rx) = mpsc::channel(128);
    Ok(Box::new(Listener {
        inner,
        service: Arc::new(Service {
            cfg: Arc::new(cfg),
            trusted,
            sessions: Mutex::new(HashMap::new()),
        }),
        tx,
        rx: tokio::sync::Mutex::new(rx),
    }))
}

pub(super) async fn listen_h3(
    addr: SocketAddr,
    cfg: Settings,
    tls: &TLSConfig,
    quic: Option<&QuicParamsConfig>,
    udp_masks: Vec<xray_config::Mask>,
    sockopt: Option<&SocketConfig>,
    trusted: &[String],
) -> Result<Box<dyn crate::Listener>> {
    let trusted = trusted
        .iter()
        .map(|name| {
            HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| config_error(format!("invalid trusted header {name:?}: {e}")))
        })
        .collect::<Result<Vec<_>>>()?;
    let service = Arc::new(Service {
        cfg: Arc::new(cfg),
        trusted,
        sessions: Mutex::new(HashMap::new()),
    });
    let server_config = h3_server_config(tls, quic)?;
    let (endpoint, local) = if udp_masks.is_empty() {
        let socket = crate::sockopt::new_socket(addr, false, true, sockopt)?;
        socket.bind(&addr.into())?;
        let std_socket: std::net::UdpSocket = socket.into();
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
        let socket = crate::sockopt::new_socket(addr, false, true, sockopt)?;
        socket.bind(&addr.into())?;
        let std_socket: std::net::UdpSocket = socket.into();
        let tokio_socket = tokio::net::UdpSocket::from_std(std_socket)?;
        let local = tokio_socket.local_addr()?;
        let base = Box::new(crate::hysteria::socket::UdpSocketPacketConn::new(
            Arc::new(tokio_socket),
            local,
            None,
        ));
        let masked = crate::finalmask::udp::ApplyUdpServer(base, &udp_masks)?;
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
    let (tx, rx) = mpsc::channel(128);
    let accept_endpoint = endpoint.clone();
    let accept_service = service.clone();
    let accept_tx = tx.clone();
    let local_port = local.port();
    let accept_task = tokio::spawn(async move {
        while let Some(incoming) = accept_endpoint.accept().await {
            let service = accept_service.clone();
            let tx = accept_tx.clone();
            tokio::spawn(async move {
                let connection = match incoming.await {
                    Ok(connection) => connection,
                    Err(error) => {
                        tracing::debug!(%error, "xhttp HTTP/3 handshake failed");
                        return;
                    }
                };
                if let Err(error) = serve_h3_connection(connection, service, tx, local_port).await {
                    tracing::debug!(%error, "xhttp HTTP/3 connection ended");
                }
            });
        }
    });
    Ok(Box::new(H3Listener {
        endpoint,
        rx: tokio::sync::Mutex::new(rx),
        local,
        _accept_task: tokio_util::task::AbortOnDropHandle::new(accept_task),
    }))
}

#[async_trait]
impl crate::Listener for H3Listener {
    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }

    async fn Accept(&self) -> Result<Accepted> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(XrayError::Closed)
    }
}

#[async_trait]
impl crate::Listener for Listener {
    fn Addr(&self) -> Result<SocketAddr> {
        self.inner.Addr()
    }

    async fn Accept(&self) -> Result<Accepted> {
        let mut rx = self.rx.lock().await;
        loop {
            tokio::select! {
                biased;
                stream = rx.recv() => return stream.ok_or(XrayError::Closed),
                connection = self.inner.Accept() => {
                    let (io, peer) = connection?;
                    let local = io.local_addr().or_else(|| self.inner.Addr().ok());
                    let original = io.original_dst();
                    let service = self.service.clone();
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        if let Err(error) = service.serve(io, peer, local, original, tx).await {
                            tracing::debug!(%error, "xhttp HTTP connection ended");
                        }
                    });
                }
            }
        }
    }
}

impl Service {
    async fn serve(
        self: Arc<Self>,
        io: BoxedStream,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        original: Option<SocketAddr>,
        tx: mpsc::Sender<Accepted>,
    ) -> Result<()> {
        let (stream, h2) = sniff_h2(io).await?;
        let service = self.clone();
        let svc = hyper::service::service_fn(move |request| {
            let service = service.clone();
            let tx = tx.clone();
            async move { Ok::<_, Infallible>(service.handle(request, peer, local, original, tx).await) }
        });
        let io = TokioIo::new(stream);
        if h2 {
            let mut builder = http2::Builder::new(TokioExecutor::new());
            apply_h2_server(&mut builder, &self.cfg);
            builder
                .serve_connection(io, svc)
                .await
                .map_err(io::Error::other)?;
        } else {
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(4));
            if self.cfg.max_headers > 0 {
                builder.max_header_size(self.cfg.max_headers);
            }
            builder
                .serve_connection(io, svc)
                .await
                .map_err(io::Error::other)?;
        }
        Ok(())
    }

    fn upsert_session(self: &Arc<Self>, id: &str) -> Arc<Session> {
        {
            let sessions = self.sessions.lock().expect("xhttp session table");
            if let Some(session) = sessions.get(id) {
                return session.clone();
            }
        }
        let cancel = CancellationToken::new();
        let (queue, reader) = UploadQueue::new(self.cfg.max_buffered, cancel.clone());
        let session = Arc::new(Session {
            queue,
            reader: Mutex::new(Some(reader)),
            get_bound: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            cancel,
        });
        {
            let mut sessions = self.sessions.lock().expect("xhttp session table");
            if let Some(existing) = sessions.get(id) {
                return existing.clone();
            }
            sessions.insert(id.to_owned(), session.clone());
        }
        let service = self.clone();
        let weak = Arc::downgrade(&session);
        let id = id.to_owned();
        tokio::spawn(async move {
            sleep(Duration::from_secs(30)).await;
            let Some(session) = weak.upgrade() else {
                return;
            };
            if session.connected.load(Ordering::Acquire) {
                return;
            }
            let mut sessions = service.sessions.lock().expect("xhttp session table");
            if sessions
                .get(&id)
                .is_some_and(|current| Arc::ptr_eq(current, &session))
            {
                sessions.remove(&id);
            }
        });
        session
    }

    fn remove_session(&self, id: &str, session: &Arc<Session>) {
        let mut sessions = self.sessions.lock().expect("xhttp session table");
        if sessions
            .get(id)
            .is_some_and(|current| Arc::ptr_eq(current, session))
        {
            sessions.remove(id);
        }
    }

    fn remote(&self, headers: &HeaderMap, fallback: SocketAddr) -> SocketAddr {
        let Some(value) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
        else {
            return fallback;
        };
        if !self
            .trusted
            .iter()
            .any(|marker| headers.contains_key(marker))
        {
            return fallback;
        }
        value
            .split(',')
            .next()
            .and_then(|first| first.trim().parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, 0))
            .unwrap_or(fallback)
    }

    fn common_headers(&self, request_headers: &HeaderMap, method: &Method) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let origin = request_headers
            .get(ORIGIN)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("*");
        headers.insert(
            ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_str(origin).unwrap_or_else(|_| HeaderValue::from_static("*")),
        );
        if self.cookie_credentials() {
            headers.insert(
                ACCESS_CONTROL_ALLOW_CREDENTIALS,
                HeaderValue::from_static("true"),
            );
        }
        if *method == Method::OPTIONS {
            let requested_method = request_headers
                .get(ACCESS_CONTROL_REQUEST_METHOD)
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .unwrap_or("*");
            if let Ok(value) = HeaderValue::from_str(requested_method) {
                headers.insert(ACCESS_CONTROL_ALLOW_METHODS, value);
            }
            let requested_headers = request_headers
                .get(ACCESS_CONTROL_REQUEST_HEADERS)
                .and_then(|v| v.to_str().ok())
                .filter(|v| !v.is_empty())
                .unwrap_or("*");
            if let Ok(value) = HeaderValue::from_str(requested_headers) {
                headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, value);
            }
        }
        if let Err(error) = self.cfg.padding.response(&mut headers) {
            tracing::debug!(%error, "xhttp response padding failed");
        }
        headers
    }

    fn cookie_credentials(&self) -> bool {
        matches!(self.cfg.session, Placement::Cookie(_))
            || matches!(self.cfg.seq, Placement::Cookie(_))
            || self.cfg.padding.is_cookie()
            || self.cfg.payload == Payload::Cookie
    }

    fn extract_meta(&self, headers: &HeaderMap, query: &str, suffix: &str) -> (String, String) {
        let subpath: Vec<&str> = suffix.split('/').collect();
        let mut path_part = 0;
        let session = placement_value(&self.cfg.session, headers, query, &subpath, &mut path_part);
        let seq = placement_value(&self.cfg.seq, headers, query, &subpath, &mut path_part);
        (session, seq)
    }

    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        original: Option<SocketAddr>,
        tx: mpsc::Sender<Accepted>,
    ) -> Response<Body> {
        let (parts, body) = request.into_parts();
        let reply = self
            .handle_parts(
                RequestParts {
                    method: parts.method,
                    headers: parts.headers,
                    uri: parts.uri,
                },
                RequestBody::Incoming(body),
                peer,
                local,
                original,
                tx,
            )
            .await;
        reply.into_hyper()
    }

    async fn handle_parts(
        self: Arc<Self>,
        parts: RequestParts,
        body: RequestBody,
        peer: SocketAddr,
        local: Option<SocketAddr>,
        original: Option<SocketAddr>,
        tx: mpsc::Sender<Accepted>,
    ) -> Reply {
        let RequestParts {
            method,
            headers: request_headers,
            uri,
        } = parts;
        let mut body = Some(body);
        let cfg = self.cfg.clone();
        let host = request_host(&request_headers, &uri);
        if !valid_host(&host, &cfg.host) {
            return respond(StatusCode::NOT_FOUND, HeaderMap::new(), ResponseBody::Empty);
        }
        let decoded_path = percent_decode(uri.path());
        if !decoded_path.starts_with(cfg.path.as_str()) {
            return respond(StatusCode::NOT_FOUND, HeaderMap::new(), ResponseBody::Empty);
        }
        let query = uri.query().unwrap_or_default().to_owned();
        let mut headers = self.common_headers(&request_headers, &method);

        if method == Method::OPTIONS
            && request_headers
                .get(ACCESS_CONTROL_REQUEST_METHOD)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| !v.is_empty())
        {
            return respond(StatusCode::OK, headers, ResponseBody::Empty);
        }
        if !cfg.padding.valid_parts(&request_headers, &query) {
            return respond(StatusCode::BAD_REQUEST, headers, ResponseBody::Empty);
        }
        let suffix = &decoded_path[cfg.path.len()..];
        let (session_id, seq_str) = self.extract_meta(&request_headers, &query, suffix);
        if session_id.is_empty() && cfg.mode == Mode::Packet {
            return respond(StatusCode::BAD_REQUEST, headers, ResponseBody::Empty);
        }
        let remote = self.remote(&request_headers, peer);

        let current = if session_id.is_empty() {
            None
        } else {
            Some(self.upsert_session(&session_id))
        };
        let is_uplink = if method == Method::GET {
            !seq_str.is_empty()
        } else {
            true
        };

        if is_uplink && !session_id.is_empty() {
            let session = current.expect("session");
            if seq_str.is_empty() {
                if !matches!(cfg.mode, Mode::Auto | Mode::Stream) {
                    return respond(StatusCode::BAD_REQUEST, headers, ResponseBody::Empty);
                }
                let (done_tx, done_rx) = oneshot::channel();
                let reader: Reader = body.take().expect("request body").reader(Some(done_tx));
                if session.queue.bind(reader).is_err() {
                    return respond(StatusCode::CONFLICT, headers, ResponseBody::Empty);
                }
                headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
                let (pad_tx, pad_rx) = mpsc::channel(4);
                let heartbeat = cfg.heartbeat_secs;
                let padding_len = cfg.padding.sample();
                let has_referer = request_headers
                    .get(http::header::REFERER)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| !v.is_empty());
                let periodic = heartbeat.max > 0 && (has_referer || cfg.padding.obfuscated());
                tokio::spawn(async move {
                    if periodic {
                        let mut done = done_rx;
                        let mut wait =
                            Box::pin(sleep(Duration::from_secs(heartbeat.sample().max(1) as u64)));
                        loop {
                            tokio::select! {
                                _ = &mut done => break,
                                _ = &mut wait => {
                                    if pad_tx
                                        .send(Bytes::from(vec![b'X'; padding_len]))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                    wait = Box::pin(sleep(Duration::from_secs(
                                        heartbeat.sample().max(1) as u64,
                                    )));
                                }
                            }
                        }
                    } else {
                        let _ = done_rx.await;
                    }
                });
                return respond(
                    StatusCode::OK,
                    headers,
                    ResponseBody::Stream {
                        rx: pad_rx,
                        cleanup: None,
                    },
                );
            }
            if !matches!(cfg.mode, Mode::Auto | Mode::Packet) {
                return respond(StatusCode::BAD_REQUEST, headers, ResponseBody::Empty);
            }
            let max_post = cfg.max_post.max;
            let content_length = request_headers
                .get(CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok());
            let wants_body = matches!(cfg.payload, Payload::Auto | Payload::Body);
            let mut header_payload = Vec::new();
            if matches!(cfg.payload, Payload::Auto | Payload::Header) {
                let encoded = header_payload_chunks(&request_headers, &cfg.payload_key);
                match URL_SAFE_NO_PAD.decode(encoded.as_bytes()) {
                    Ok(data) => header_payload = data,
                    Err(_) => {
                        return respond(StatusCode::BAD_REQUEST, headers, ResponseBody::Empty);
                    }
                }
            }
            let mut cookie_payload = Vec::new();
            if matches!(cfg.payload, Payload::Auto | Payload::Cookie) {
                let encoded = cookie_payload_chunks(&request_headers, &cfg.payload_key);
                match URL_SAFE_NO_PAD.decode(encoded.as_bytes()) {
                    Ok(data) => cookie_payload = data,
                    Err(_) => {
                        return respond(StatusCode::BAD_REQUEST, headers, ResponseBody::Empty);
                    }
                }
            }
            let mut body_payload = Vec::new();
            if wants_body {
                if content_length.is_some_and(|n| n > max_post as u64) {
                    return respond(StatusCode::PAYLOAD_TOO_LARGE, headers, ResponseBody::Empty);
                }
                match body.take().expect("request body").read_all(max_post).await {
                    Ok(Some(data)) => body_payload = data,
                    Ok(None) => {
                        return respond(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            headers,
                            ResponseBody::Empty,
                        );
                    }
                    Err(_) => {
                        return respond(StatusCode::BAD_REQUEST, headers, ResponseBody::Empty);
                    }
                }
            }
            if body_payload.is_empty() {
                headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            }
            let payload = match cfg.payload {
                Payload::Header => header_payload,
                Payload::Cookie => cookie_payload,
                Payload::Body => body_payload,
                Payload::Auto => {
                    let mut all = header_payload;
                    all.extend_from_slice(&cookie_payload);
                    all.extend_from_slice(&body_payload);
                    all
                }
            };
            if payload.len() > max_post {
                return respond(StatusCode::PAYLOAD_TOO_LARGE, headers, ResponseBody::Empty);
            }
            let Ok(seq) = seq_str.parse::<u64>() else {
                return respond(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    headers,
                    ResponseBody::Empty,
                );
            };
            if session
                .queue
                .packet(seq, Bytes::from(payload))
                .await
                .is_err()
            {
                return respond(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    headers,
                    ResponseBody::Empty,
                );
            }
            return respond(StatusCode::OK, headers, ResponseBody::Empty);
        }

        if method == Method::GET || session_id.is_empty() {
            let (reader, cleanup): (Reader, Option<Box<dyn FnOnce() + Send>>) =
                if let Some(session) = current {
                    if session
                        .get_bound
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        return respond(StatusCode::FORBIDDEN, headers, ResponseBody::Empty);
                    }
                    session.connected.store(true, Ordering::Release);
                    let Some(reader) = session.reader.lock().expect("xhttp reader").take() else {
                        return respond(StatusCode::FORBIDDEN, headers, ResponseBody::Empty);
                    };
                    let service = self.clone();
                    let id = session_id.clone();
                    let cleanup_session = session.clone();
                    let cleanup = Box::new(move || {
                        service.remove_session(&id, &cleanup_session);
                        cleanup_session.cancel.cancel();
                    });
                    (reader, Some(cleanup))
                } else {
                    (body.take().expect("request body").reader(None), None)
                };
            let (down_tx, down_rx) = mpsc::channel::<Bytes>(16);
            let connection =
                split_stream(reader, down_tx, local, Some(remote), original, None, None);
            if tx.send((connection, remote)).await.is_err() {
                return respond(
                    StatusCode::SERVICE_UNAVAILABLE,
                    headers,
                    ResponseBody::Empty,
                );
            }
            headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            if cfg.sse {
                headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
            }
            return respond(
                StatusCode::OK,
                headers,
                ResponseBody::Stream {
                    rx: down_rx,
                    cleanup: cleanup.map(|cleanup| Cleanup(Some(cleanup))),
                },
            );
        }
        respond(StatusCode::METHOD_NOT_ALLOWED, headers, ResponseBody::Empty)
    }
}

struct RequestParts {
    method: Method,
    headers: HeaderMap,
    uri: http::Uri,
}

enum RequestBody {
    Incoming(Incoming),
    Stream(Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>),
}

impl RequestBody {
    async fn read_all(self, limit: usize) -> io::Result<Option<Vec<u8>>> {
        let mut out = Vec::new();
        match self {
            Self::Incoming(mut incoming) => {
                while let Some(frame) = incoming.frame().await {
                    let frame = frame.map_err(io::Error::other)?;
                    if let Ok(data) = frame.into_data() {
                        if out.len().saturating_add(data.len()) > limit {
                            return Ok(None);
                        }
                        out.extend_from_slice(&data);
                    }
                }
            }
            Self::Stream(mut stream) => {
                while let Some(chunk) =
                    std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await
                {
                    let data = chunk?;
                    if out.len().saturating_add(data.len()) > limit {
                        return Ok(None);
                    }
                    out.extend_from_slice(&data);
                }
            }
        }
        Ok(Some(out))
    }

    fn reader(self, done: Option<oneshot::Sender<()>>) -> Reader {
        let source = match self {
            Self::Incoming(body) => BodySource::Incoming(body),
            Self::Stream(stream) => BodySource::Stream(stream),
        };
        Box::pin(BodyReader::new(source, done))
    }
}

struct Cleanup(Option<Box<dyn FnOnce() + Send>>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(cleanup) = self.0.take() {
            cleanup();
        }
    }
}

enum ResponseBody {
    Empty,
    Stream {
        rx: mpsc::Receiver<Bytes>,
        cleanup: Option<Cleanup>,
    },
}

impl ResponseBody {
    fn into_hyper(self) -> Body {
        match self {
            Self::Empty => empty(),
            Self::Stream { rx, cleanup } => streaming(CleanupStream {
                inner: ReceiverStream::new(rx),
                _cleanup: cleanup,
            }),
        }
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: ResponseBody,
}

impl Reply {
    fn into_hyper(self) -> Response<Body> {
        let mut response = Response::new(self.body.into_hyper());
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response
    }
}

fn respond(status: StatusCode, headers: HeaderMap, body: ResponseBody) -> Reply {
    Reply {
        status,
        headers,
        body,
    }
}

fn placement_value(
    placement: &Placement,
    headers: &HeaderMap,
    query: &str,
    subpath: &[&str],
    path_part: &mut usize,
) -> String {
    match placement {
        Placement::Path => {
            let value = subpath.get(*path_part).copied().unwrap_or_default();
            *path_part += 1;
            value.to_owned()
        }
        Placement::Query(key) => xpadding::query_value(query, key)
            .unwrap_or_default()
            .into_owned(),
        Placement::Header(name) => headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
        Placement::Cookie(key) => xpadding::cookie(headers, key)
            .unwrap_or_default()
            .to_owned(),
    }
}

fn header_payload_chunks(headers: &HeaderMap, key: &str) -> String {
    let mut encoded = String::new();
    for index in 0u64.. {
        let name = format!("{key}-{index}");
        let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
            break;
        };
        let Some(value) = headers.get(&name).and_then(|v| v.to_str().ok()) else {
            break;
        };
        if value.is_empty() {
            break;
        }
        encoded.push_str(value);
    }
    encoded
}

fn cookie_payload_chunks(headers: &HeaderMap, key: &str) -> String {
    let mut cookies: HashMap<&str, &str> = HashMap::new();
    for line in headers.get_all(COOKIE) {
        let Ok(line) = line.to_str() else { continue };
        for pair in line.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            cookies.entry(name).or_insert(value.trim_matches('"'));
        }
    }
    let mut encoded = String::new();
    for index in 0u64.. {
        let name = format!("{key}_{index}");
        let Some(value) = cookies.get(name.as_str()) else {
            break;
        };
        encoded.push_str(value);
    }
    encoded
}

enum BodySource {
    Incoming(Incoming),
    Stream(Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>>),
}

struct BodyReader {
    body: BodySource,
    done: Option<oneshot::Sender<()>>,
}

impl BodyReader {
    fn new(body: BodySource, done: Option<oneshot::Sender<()>>) -> Self {
        Self { body, done }
    }
    fn finish(&mut self) {
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
    }
}

impl Drop for BodyReader {
    fn drop(&mut self) {
        self.finish();
    }
}

impl Stream for BodyReader {
    type Item = io::Result<Bytes>;
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match &mut this.body {
                BodySource::Incoming(body) => match ready!(Pin::new(body).poll_frame(cx)) {
                    None => {
                        this.finish();
                        return Poll::Ready(None);
                    }
                    Some(Ok(frame)) => {
                        if let Ok(data) = Frame::into_data(frame) {
                            return Poll::Ready(Some(Ok(data)));
                        }
                    }
                    Some(Err(error)) => {
                        this.finish();
                        return Poll::Ready(Some(Err(io::Error::other(error))));
                    }
                },
                BodySource::Stream(stream) => match ready!(stream.as_mut().poll_next(cx)) {
                    None => {
                        this.finish();
                        return Poll::Ready(None);
                    }
                    Some(Ok(data)) => return Poll::Ready(Some(Ok(data))),
                    Some(Err(error)) => {
                        this.finish();
                        return Poll::Ready(Some(Err(error)));
                    }
                },
            }
        }
    }
}

struct CleanupStream {
    inner: ReceiverStream<Bytes>,
    _cleanup: Option<Cleanup>,
}

impl Stream for CleanupStream {
    type Item = Bytes;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        Pin::new(&mut self.inner).poll_next(cx)
    }
}

fn apply_h2_server(builder: &mut http2::Builder<TokioExecutor>, cfg: &Settings) {
    let h2 = &cfg.h2;
    builder.timer(TokioTimer::new());
    let header_limit = h2
        .max_header_list_size
        .unwrap_or_else(|| cfg.max_headers.min(u32::MAX as usize) as u32);
    builder.max_header_list_size(header_limit);
    builder.max_concurrent_streams(h2.max_concurrent_streams.unwrap_or(256));
    if let Some(adaptive) = h2.adaptive_window {
        builder.adaptive_window(adaptive);
    }
    if let Some(size) = h2.effective_initial_stream_window() {
        builder.initial_stream_window_size(size);
    }
    if let Some(size) = h2.effective_initial_connection_window() {
        builder.initial_connection_window_size(size);
    }
    if let Some(size) = h2.max_read_frame_size {
        builder.max_frame_size(size);
    }
    if let Some(size) = h2.max_decoder_header_table_size {
        builder.header_table_size(size);
    }
    if let Some(size) = h2.max_send_buffer_size {
        builder.max_send_buf_size(size as usize);
    }
    if let Some(interval) = h2.send_ping_timeout {
        builder.keep_alive_interval(Some(interval));
    }
    if let Some(timeout) = h2.ping_timeout {
        builder.keep_alive_timeout(timeout);
    }
}

fn h3_stream_error(err: impl std::fmt::Display) -> XrayError {
    XrayError::Protocol(format!("xhttp h3: {err}"))
}

async fn serve_h3_connection(
    connection: quinn::Connection,
    service: Arc<Service>,
    tx: mpsc::Sender<Accepted>,
    local_port: u16,
) -> Result<()> {
    let peer = connection.remote_address();
    let local = connection
        .local_ip()
        .map(|ip| SocketAddr::new(ip, local_port));
    let h3_conn = h3_quinn::Connection::new(connection);
    let max_field_section_size = service
        .cfg
        .h2
        .max_header_list_size
        .map(u64::from)
        .unwrap_or(service.cfg.max_headers as u64);
    let mut connection: h3::server::Connection<h3_quinn::Connection, Bytes> = h3::server::builder()
        .max_field_section_size(max_field_section_size.max(16_384))
        .build(h3_conn)
        .await
        .map_err(h3_stream_error)?;
    loop {
        let Some(resolver) = connection.accept().await.map_err(h3_stream_error)? else {
            break;
        };
        let service = service.clone();
        let tx = tx.clone();
        tokio::spawn(async move {
            let (request, stream) = match resolver.resolve_request().await {
                Ok(value) => value,
                Err(error) => {
                    tracing::debug!(%error, "xhttp HTTP/3 request headers failed");
                    return;
                }
            };
            let (send, recv) = stream.split();
            let (parts, _) = request.into_parts();
            let body = RequestBody::Stream(h3_body_stream(recv));
            let reply = service
                .handle_parts(
                    RequestParts {
                        method: parts.method,
                        headers: parts.headers,
                        uri: parts.uri,
                    },
                    body,
                    peer,
                    local,
                    None,
                    tx,
                )
                .await;
            if let Err(error) = send_h3_reply(send, reply).await {
                tracing::debug!(%error, "xhttp HTTP/3 response failed");
            }
        });
    }
    Ok(())
}

fn h3_body_stream(
    recv: h3::server::RequestStream<h3_quinn::RecvStream, Bytes>,
) -> Pin<Box<dyn Stream<Item = io::Result<Bytes>> + Send>> {
    Box::pin(futures_util::stream::unfold(
        Some(recv),
        |state| async move {
            let mut recv = state?;
            match recv.recv_data().await {
                Ok(Some(mut data)) => {
                    let len = data.remaining();
                    let bytes = data.copy_to_bytes(len);
                    Some((Ok(bytes), Some(recv)))
                }
                Ok(None) => None,
                Err(error) => Some((Err(io::Error::other(error)), None)),
            }
        },
    ))
}

async fn send_h3_reply(
    mut send: h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    reply: Reply,
) -> Result<()> {
    let mut response = Response::builder()
        .status(reply.status)
        .body(())
        .map_err(config_error)?;
    *response.headers_mut() = reply.headers;
    send.send_response(response)
        .await
        .map_err(h3_stream_error)?;
    match reply.body {
        ResponseBody::Empty => {
            send.finish().await.map_err(h3_stream_error)?;
        }
        ResponseBody::Stream { mut rx, cleanup } => {
            let _cleanup = cleanup;
            while let Some(chunk) = rx.recv().await {
                if !chunk.is_empty() {
                    send.send_data(chunk).await.map_err(h3_stream_error)?;
                }
            }
            let _ = send.finish().await;
        }
    }
    Ok(())
}

async fn sniff_h2(mut io: BoxedStream) -> Result<(BoxedStream, bool)> {
    const MAGIC: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let mut buffer = [0u8; 24];
    let mut filled = 0;
    while filled < buffer.len() {
        let n = io.read(&mut buffer[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
        if buffer[..filled] != MAGIC[..filled] {
            break;
        }
    }
    let h2 = filled == MAGIC.len() && buffer == *MAGIC;
    let stream = prefixed(io, Bytes::copy_from_slice(&buffer[..filled]));
    Ok((stream, h2))
}

fn request_host(headers: &HeaderMap, uri: &http::Uri) -> String {
    headers
        .get(HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
        .or_else(|| {
            uri.authority()
                .map(|authority| authority.as_str().to_owned())
        })
        .unwrap_or_default()
}

fn valid_host(request: &str, configured: &str) -> bool {
    if configured.is_empty() {
        return true;
    }
    let request = request.to_ascii_lowercase();
    let configured = configured.to_ascii_lowercase();
    if request.contains(':') {
        let host = if let Some(rest) = request.strip_prefix('[') {
            rest.split_once("]:").map(|(host, _)| host).unwrap_or("")
        } else {
            match request.split_once(':') {
                Some((host, port)) if !port.contains(':') => host,
                _ => "",
            }
        };
        host == configured
    } else {
        request == configured
    }
}

fn percent_decode(path: &str) -> Cow<'_, str> {
    if !path.contains('%') {
        return Cow::Borrowed(path);
    }
    let mut out = Vec::with_capacity(path.len());
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(high), Some(low)) = (
                char::from(bytes[i + 1]).to_digit(16),
                char::from(bytes[i + 2]).to_digit(16),
            )
        {
            out.push((high * 16 + low) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    match String::from_utf8(out) {
        Ok(text) => Cow::Owned(text),
        Err(error) => Cow::Owned(String::from_utf8_lossy(error.as_bytes()).into_owned()),
    }
}
