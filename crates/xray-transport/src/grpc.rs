//! Xray's Tun and TunMulti are bidirectional gRPC calls, one per logical stream.
use crate::{Dialer, Listener};
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use dashmap::DashMap;
use h2::{RecvStream, SendStream, client, server};
use http::{
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header,
    uri::{Authority, PathAndQuery},
};
use prost::encoding::{self, WireType};
use std::{
    future::poll_fn,
    io::{self, IoSlice},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, mpsc},
    time::{Instant, sleep, timeout},
};
use xray_common::{Address, AsyncStream, BoxedStream, Destination, Result, XrayError};
use xray_config::{GRPCConfig, SocketConfig};

const CONTENT_TYPE: &str = "application/grpc";
const MAX_MESSAGE: usize = 4 * 1024 * 1024; // grpc-go default receive limit
const WRITE_SIZE: usize = 16 * 1024;
const CONNECTION_WINDOW: u32 = 4 * 1024 * 1024;

fn invalid(msg: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

// Match net/url.PathEscape, including its allow-list for a path segment.
fn escape(segment: &str) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~$&+:=@".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}

struct Paths {
    tun: String,
    multi: String,
}

impl Paths {
    fn new(name: &str) -> Self {
        let Some(path) = name.strip_prefix('/') else {
            let service = escape(name);
            return Self {
                tun: format!("/{service}/Tun"),
                multi: format!("/{service}/TunMulti"),
            };
        };
        let (service, methods) = path.rsplit_once('/').unwrap_or(("", path));
        let service = service.split('/').map(escape).collect::<Vec<_>>().join("/");
        let mut methods = methods.split('|');
        let tun = methods.next().unwrap_or_default();
        let multi = methods.next().unwrap_or(tun);
        Self {
            tun: format!("/{service}/{}", escape(tun)),
            multi: format!("/{service}/{}", escape(multi)),
        }
    }
}

fn user_agent(name: &str) -> Result<Option<HeaderValue>> {
    // Xray anchors each browser version for the lifetime of the process.
    fn version(base: u64, release_day: u64) -> u64 {
        let day = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            / 86_400;
        let lag = (rand::random::<f64>().powi(2) * 42.0) as u64;
        base + day.saturating_sub(release_day + 7 + lag) / 16
    }
    static CHROME: LazyLock<u64> = LazyLock::new(|| version(153, 20_704)); // 2026-09-08
    static FIREFOX: LazyLock<u64> = LazyLock::new(|| version(155, 20_697)); // 2026-09-01
    let value = match name {
        "golang" => return Ok(None),
        "firefox" => HeaderValue::from_str(&format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{0}.0) Gecko/20100101 Firefox/{0}.0",
            *FIREFOX
        )),
        "" | "chrome" | "edge" => {
            let mut agent = format!(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36",
                *CHROME
            );
            if name == "edge" {
                agent.push_str(&format!(" Edg/{}.0.0.0", *CHROME));
            }
            HeaderValue::from_str(&agent)
        }
        other => HeaderValue::from_str(other),
    };
    value
        .map(Some)
        .map_err(|e| XrayError::Config(format!("invalid gRPC user agent: {e}")))
}

#[derive(Clone, Copy)]
struct Keepalive {
    idle: Duration,
    timeout: Duration,
    permit_idle: bool,
}

impl Keepalive {
    fn new(cfg: &GRPCConfig, server: bool) -> Option<Self> {
        let idle = match cfg.IdleTimeout {
            n if n > 0 => {
                if server {
                    n
                } else {
                    n.max(10)
                }
            }
            _ if server && cfg.HealthCheckTimeout > 0 => 7200,
            _ => return None,
        };
        Some(Self {
            idle: Duration::from_secs(idle as u64),
            timeout: Duration::from_secs(if cfg.HealthCheckTimeout > 0 {
                cfg.HealthCheckTimeout as u64
            } else {
                20
            }),
            permit_idle: server || cfg.PermitWithoutStream,
        })
    }
}

struct Activity {
    start: Instant,
    last: AtomicU64,
    streams: AtomicUsize,
}

impl Activity {
    fn new(settings: Option<Keepalive>) -> Option<Arc<Self>> {
        settings.map(|_| {
            Arc::new(Self {
                start: Instant::now(),
                last: AtomicU64::new(0),
                streams: AtomicUsize::new(0),
            })
        })
    }

    fn touch(&self) {
        self.last
            .store(self.start.elapsed().as_secs(), Ordering::Relaxed);
    }
}

async fn keepalive(
    settings: Option<Keepalive>,
    ping: Option<h2::PingPong>,
    activity: Option<Arc<Activity>>,
) {
    let (Some(settings), Some(mut ping), Some(activity)) = (settings, ping, activity) else {
        return std::future::pending().await;
    };
    loop {
        let last = activity.start + Duration::from_secs(activity.last.load(Ordering::Relaxed));
        let remaining = settings.idle.saturating_sub(last.elapsed());
        if !remaining.is_zero() {
            sleep(remaining).await;
            continue;
        }
        if (settings.permit_idle || activity.streams.load(Ordering::Relaxed) != 0)
            && !matches!(
                timeout(settings.timeout, ping.ping(h2::Ping::opaque())).await,
                Ok(Ok(_))
            )
        {
            return;
        }
        activity.touch();
    }
}

#[derive(Clone, Copy)]
struct Endpoints {
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
}

struct Client {
    sender: client::SendRequest<Bytes>,
    uri: Uri,
    endpoints: Endpoints,
    activity: Option<Arc<Activity>>,
}

struct GrpcDialer {
    base: Arc<dyn Dialer>,
    path: PathAndQuery,
    authority: Option<Authority>,
    agent: Option<HeaderValue>,
    multi: bool,
    window: u32,
    keepalive: Option<Keepalive>,
    clients: DashMap<Destination, Arc<Mutex<Option<Client>>>>,
}

/// Pool HTTP/2 sessions per destination, not per logical RPC.
pub fn NewDialer(base: Arc<dyn Dialer>, cfg: &GRPCConfig) -> Result<Arc<dyn Dialer>> {
    let paths = Paths::new(&cfg.ServiceName);
    let path = if cfg.MultiMode {
        paths.multi
    } else {
        paths.tun
    };
    let authority = (!cfg.Authority.is_empty())
        .then(|| cfg.Authority.parse())
        .transpose()
        .map_err(|e| XrayError::Config(format!("invalid gRPC authority: {e}")))?;
    Ok(Arc::new(GrpcDialer {
        base,
        path: PathAndQuery::try_from(path)
            .map_err(|e| XrayError::Config(format!("invalid gRPC path: {e}")))?,
        authority,
        agent: user_agent(&cfg.UserAgent)?,
        multi: cfg.MultiMode,
        window: cfg.InitialWindowsSize.max(65_535) as u32,
        keepalive: Keepalive::new(cfg, false),
        clients: DashMap::new(),
    }))
}

impl GrpcDialer {
    async fn connect(&self, dest: &Destination) -> Result<Client> {
        let io = self.base.Dial(dest).await?;
        let endpoints = Endpoints {
            local: io.local_addr(),
            peer: io.peer_addr().or_else(|| dest.socket_addr()),
        };
        let authority = match &self.authority {
            Some(value) => value.clone(),
            None => {
                let authority = match (io.server_name().filter(|s| !s.is_empty()), &dest.Address) {
                    (Some(sni), _) => sni.parse(),
                    (None, Address::Domain(domain)) => domain.parse(),
                    (None, ip) => format!("{ip}:{}", dest.Port).parse(),
                };
                authority.map_err(|e| XrayError::Config(format!("invalid gRPC host: {e}")))?
            }
        };
        // TLS, when enabled, is already applied by the base dialer. grpc-go
        // uses insecure transport credentials over this same outer stream.
        let uri = Uri::builder()
            .scheme("http")
            .authority(authority)
            .path_and_query(self.path.clone())
            .build()
            .map_err(invalid)?;
        let (sender, mut conn) = client::Builder::new()
            .enable_push(false)
            .initial_window_size(self.window)
            .initial_connection_window_size(CONNECTION_WINDOW)
            .handshake(io)
            .await
            .map_err(io::Error::other)?;
        let settings = self.keepalive;
        let activity = Activity::new(settings);
        let monitor = keepalive(settings, conn.ping_pong(), activity.clone());
        tokio::spawn(async move {
            tokio::select! {
                result = &mut conn => if let Err(e) = result { tracing::debug!(error = %e, "gRPC client connection ended"); },
                () = monitor => tracing::debug!("gRPC keepalive failed"),
            }
        });
        Ok(Client {
            sender,
            uri,
            endpoints,
            activity,
        })
    }
}

#[async_trait]
impl Dialer for GrpcDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let slot = match self.clients.get(dest) {
            Some(slot) => Arc::clone(&slot),
            None => Arc::clone(self.clients.entry(dest.clone()).or_default().value()),
        };
        // Serialize only stream creation on this destination, including the
        // first handshake. A closed or GOAWAY'd sender must be replaced.
        let mut slot = slot.lock().await;
        let client = if let Some(client) = slot.as_mut()
            && poll_fn(|cx| client.sender.poll_ready(cx)).await.is_ok()
        {
            client
        } else {
            let mut client = self.connect(dest).await?;
            poll_fn(|cx| client.sender.poll_ready(cx))
                .await
                .map_err(io::Error::other)?;
            slot.insert(client)
        };
        let mut request = Request::post(client.uri.clone())
            .version(Version::HTTP_2)
            .header(header::CONTENT_TYPE, CONTENT_TYPE)
            .header(header::TE, "trailers");
        if let Some(agent) = &self.agent {
            request = request.header(header::USER_AGENT, agent.clone());
        }
        let (response, send) = client
            .sender
            .send_request(request.body(()).map_err(invalid)?, false)
            .map_err(io::Error::other)?;
        // grpc-go does not send response headers until the first server write.
        Ok(GrpcStream::boxed(
            Source::Response(response),
            send,
            self.multi,
            client.endpoints,
            client.activity.clone(),
        ))
    }
}

struct Service {
    paths: Paths,
    trusted: Vec<header::HeaderName>,
    keepalive: Option<Keepalive>,
}

type Accepted = (BoxedStream, SocketAddr);

struct GrpcListener {
    inner: Box<dyn Listener>,
    service: Arc<Service>,
    tx: mpsc::Sender<Accepted>,
    rx: Mutex<mpsc::Receiver<Accepted>>,
}

/// Accept both Tun and TunMulti regardless of the client's multiMode setting.
pub async fn Listen(inner: Box<dyn Listener>, cfg: &GRPCConfig) -> Result<Box<dyn Listener>> {
    build_grpc_listener_with_sockopt(inner, cfg, None).await
}

/// Honor X-Forwarded-For only when a configured trusted marker is present.
pub async fn build_grpc_listener_with_sockopt(
    inner: Box<dyn Listener>,
    cfg: &GRPCConfig,
    sockopt: Option<&SocketConfig>,
) -> Result<Box<dyn Listener>> {
    let trusted = sockopt
        .into_iter()
        .flat_map(|sock| &sock.TrustedXForwardedFor)
        .map(|name| {
            header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| XrayError::Config(format!("invalid trusted gRPC header: {e}")))
        })
        .collect::<Result<_>>()?;
    let service = Arc::new(Service {
        paths: Paths::new(&cfg.ServiceName),
        trusted,
        keepalive: Keepalive::new(cfg, true),
    });
    let (tx, rx) = mpsc::channel(128);
    Ok(Box::new(GrpcListener {
        inner,
        service,
        tx,
        rx: Mutex::new(rx),
    }))
}

#[async_trait]
impl Listener for GrpcListener {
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
                    let service = self.service.clone();
                    let tx = self.tx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = service.serve(io, peer, tx).await {
                            tracing::debug!(error = %e, "gRPC server connection ended");
                        }
                    });
                }
            }
        }
    }
}

fn grpc_content(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.strip_prefix(CONTENT_TYPE)
                .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(['+', ';']))
        })
}

impl Service {
    fn peer(&self, headers: &HeaderMap, peer: SocketAddr) -> SocketAddr {
        if self
            .trusted
            .iter()
            .any(|marker| headers.contains_key(marker))
            && let Some(value) = headers.get("x-forwarded-for").and_then(|h| h.to_str().ok())
            && let Some(first) = value.split(',').next()
            && let Ok(ip) = first.trim().parse()
        {
            return SocketAddr::new(ip, 0);
        }
        peer
    }

    async fn serve(
        &self,
        io: BoxedStream,
        peer: SocketAddr,
        tx: mpsc::Sender<Accepted>,
    ) -> Result<()> {
        let local = io.local_addr();
        let mut builder = server::Builder::new();
        builder
            .initial_connection_window_size(CONNECTION_WINDOW)
            .max_concurrent_streams(256);
        let mut conn = tokio::select! {
            () = tx.closed() => return Ok(()),
            result = timeout(Duration::from_secs(20), builder.handshake(io)) => result.map_err(|_| XrayError::Timeout)?.map_err(io::Error::other)?,
        };
        let activity = Activity::new(self.keepalive);
        let monitor = keepalive(self.keepalive, conn.ping_pong(), activity.clone());
        tokio::pin!(monitor);
        loop {
            let incoming = tokio::select! {
                () = &mut monitor => return Err(XrayError::Timeout),
                () = tx.closed() => {
                    conn.graceful_shutdown();
                    return poll_fn(|cx| conn.poll_closed(cx)).await.map_err(|e| io::Error::other(e).into());
                }
                incoming = conn.accept() => incoming,
            };
            let Some(incoming) = incoming else {
                return Ok(());
            };
            let (request, mut respond) = incoming.map_err(io::Error::other)?;
            let path = request.uri().path();
            let multi = path == self.paths.multi;
            let mut response = Response::builder()
                .version(Version::HTTP_2)
                .header(header::CONTENT_TYPE, CONTENT_TYPE);
            if request.method() != Method::POST
                || !grpc_content(request.headers())
                || (!multi && path != self.paths.tun)
            {
                if request.method() != Method::POST {
                    response = response.status(StatusCode::METHOD_NOT_ALLOWED);
                } else if !grpc_content(request.headers()) {
                    response = response.status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                }
                let _ = respond.send_response(
                    response
                        .header("grpc-status", "12")
                        .body(())
                        .map_err(invalid)?,
                    true,
                );
                continue;
            }
            // Never stop driving h2 while the consumer is backpressured: that
            // would stall the windows of every other RPC on the connection.
            let Ok(permit) = tx.try_reserve() else {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
                continue;
            };
            let Ok(send) = respond.send_response(response.body(()).map_err(invalid)?, false) else {
                continue;
            };
            let peer = self.peer(request.headers(), peer);
            let endpoints = Endpoints {
                local,
                peer: Some(peer),
            };
            let stream = GrpcStream::boxed(
                Source::Body(request.into_body()),
                send,
                multi,
                endpoints,
                activity.clone(),
            );
            permit.send((stream, peer));
        }
    }
}

// HTTP/2 DATA boundaries have no relation to gRPC records. A complete record
// already in one DATA frame can be sliced without copying. Only fragmented
// records use scratch, bounded by the advertised length and MAX_MESSAGE.
#[derive(Default)]
struct Decoder {
    frame: Bytes,
    scratch: BytesMut,
    message: Bytes,
    payload: Bytes,
}

fn record_size(prefix: &[u8]) -> io::Result<usize> {
    if prefix[0] != 0 {
        return Err(invalid(
            "compressed gRPC message without negotiated encoding",
        ));
    }
    let length = (&prefix[1..]).get_u32() as usize;
    if length > MAX_MESSAGE {
        return Err(invalid("oversized gRPC message"));
    }
    Ok(5 + length)
}

impl Decoder {
    fn next_record(&mut self) -> io::Result<bool> {
        if self.scratch.is_empty() && self.frame.len() >= 5 {
            let len = record_size(&self.frame)?;
            if self.frame.len() >= len {
                self.frame.advance(5);
                self.message = self.frame.split_to(len - 5);
                return Ok(true);
            }
        }
        if self.scratch.len() < 5 {
            let n = (5 - self.scratch.len()).min(self.frame.len());
            self.scratch.extend_from_slice(&self.frame.split_to(n));
            if self.scratch.len() < 5 {
                return Ok(false);
            }
        }
        let len = record_size(&self.scratch)?;
        let n = (len - self.scratch.len()).min(self.frame.len());
        self.scratch.extend_from_slice(&self.frame.split_to(n));
        if self.scratch.len() != len {
            return Ok(false);
        }
        self.scratch.advance(5);
        self.message = self.scratch.split().freeze();
        Ok(true)
    }

    fn decode(&mut self, multi: bool) -> io::Result<bool> {
        while self.payload.is_empty() {
            if self.message.is_empty() && !self.next_record()? {
                return Ok(false);
            }
            // Hunk: singular bytes field 1 (last value wins). MultiHunk:
            // repeated field 1, consumed one slice at a time without a Vec.
            while !self.message.is_empty() {
                let (tag, ty) = encoding::decode_key(&mut self.message).map_err(invalid)?;
                if tag != 1 {
                    encoding::skip_field(ty, tag, &mut self.message, Default::default())
                        .map_err(invalid)?;
                    continue;
                }
                encoding::check_wire_type(WireType::LengthDelimited, ty).map_err(invalid)?;
                let n = encoding::decode_length_delimiter(&mut self.message).map_err(invalid)?;
                if n > self.message.len() {
                    return Err(invalid("truncated gRPC hunk"));
                }
                self.payload = self.message.split_to(n);
                if multi && n != 0 {
                    break;
                }
            }
        }
        Ok(true)
    }
}

enum Source {
    Response(client::ResponseFuture),
    Body(RecvStream),
    Done,
}

struct GrpcStream {
    source: Source,
    send: Option<SendStream<Bytes>>,
    decoder: Decoder,
    multi: bool,
    client: bool,
    endpoints: Endpoints,
    activity: Option<Arc<Activity>>,
}

fn check_status(headers: &HeaderMap) -> io::Result<()> {
    match headers.get("grpc-status") {
        Some(status) if status == "0" => Ok(()),
        Some(status) => Err(invalid(format!("gRPC status {status:?}"))),
        None => Err(invalid("missing gRPC status")),
    }
}

impl GrpcStream {
    fn boxed(
        source: Source,
        send: SendStream<Bytes>,
        multi: bool,
        endpoints: Endpoints,
        activity: Option<Arc<Activity>>,
    ) -> BoxedStream {
        if let Some(a) = &activity {
            a.touch();
            a.streams.fetch_add(1, Ordering::Relaxed);
        }
        Box::new(Self {
            client: matches!(source, Source::Response(_)),
            source,
            send: Some(send),
            decoder: Decoder::default(),
            multi,
            endpoints,
            activity,
        })
    }

    fn finish(&mut self) -> io::Result<()> {
        if let Some(mut send) = self.send.take() {
            if self.client {
                send.send_data(Bytes::new(), true)
                    .map_err(io::Error::other)?;
            } else {
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("0"));
                send.send_trailers(trailers).map_err(io::Error::other)?;
            }
        }
        Ok(())
    }

    fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Bytes>>> {
        loop {
            match &mut self.source {
                Source::Response(response) => {
                    let response = ready!(Pin::new(response).poll(cx));
                    self.source = Source::Done;
                    let response = response.map_err(io::Error::other)?;
                    if response.status() != StatusCode::OK || !grpc_content(response.headers()) {
                        return Poll::Ready(Err(invalid(format!(
                            "invalid gRPC response: {}",
                            response.status()
                        ))));
                    }
                    if response.headers().contains_key("grpc-status") {
                        check_status(response.headers())?;
                    } else {
                        self.source = Source::Body(response.into_body());
                    }
                }
                Source::Body(body) => {
                    if let Some(data) = ready!(body.poll_data(cx)) {
                        let data = data.map_err(io::Error::other)?;
                        body.flow_control()
                            .release_capacity(data.len())
                            .map_err(io::Error::other)?;
                        if let Some(a) = &self.activity {
                            a.touch();
                        }
                        return Poll::Ready(Ok(Some(data)));
                    }
                    if self.client {
                        let trailers = ready!(body.poll_trailers(cx)).map_err(io::Error::other)?;
                        check_status(&trailers.ok_or_else(|| invalid("missing gRPC trailers"))?)?;
                    }
                    self.source = Source::Done;
                }
                Source::Done => return Poll::Ready(Ok(None)),
            }
        }
    }
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        if let Some(a) = &self.activity {
            a.streams.fetch_sub(1, Ordering::Relaxed);
        }
        let _ = self.finish();
    }
}

impl AsyncStream for GrpcStream {
    fn local_addr(&self) -> Option<SocketAddr> {
        self.endpoints.local
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.endpoints.peer
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while !this.decoder.decode(this.multi)? {
            match ready!(this.poll_frame(cx))? {
                Some(data) => this.decoder.frame = data,
                None if this.decoder.scratch.is_empty() => return Poll::Ready(Ok(())),
                None => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated gRPC record",
                    )));
                }
            }
        }
        let payload = &mut this.decoder.payload;
        let n = payload.len().min(buf.remaining());
        buf.put_slice(&payload[..n]);
        payload.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(cx, &[IoSlice::new(data)])
    }

    fn is_write_vectored(&self) -> bool {
        self.multi
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut parts = bufs
            .iter()
            .filter(|s| !s.is_empty())
            .take(if this.multi { 128 } else { 1 })
            .peekable();
        let Some(first) = parts.peek() else {
            return Poll::Ready(Ok(0));
        };
        let send = this.send.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let target = if this.multi && bufs.len() > 1 {
            WRITE_SIZE
        } else {
            first.len().min(WRITE_SIZE) + 9
        };
        send.reserve_capacity(target);
        while send.capacity() == 0 {
            ready!(send.poll_capacity(cx))
                .ok_or(io::ErrorKind::BrokenPipe)?
                .map_err(io::Error::other)?;
        }
        // A tiny positive window must still make progress. In that case h2
        // buffers at most one field's overhead until the next WINDOW_UPDATE.
        let limit = send.capacity().min(target).max(10);
        let mut frame = BytesMut::with_capacity(limit);
        frame.put_slice(&[0; 5]);
        let mut written = 0;
        for part in parts {
            let n = part.len().min(limit.saturating_sub(frame.len() + 4));
            if n == 0 {
                break;
            }
            frame.put_u8(0x0a); // bytes data = 1
            encoding::encode_varint(n as u64, &mut frame);
            frame.extend_from_slice(&part[..n]);
            written += n;
            if n != part.len() {
                break;
            }
        }
        let len = (frame.len() - 5) as u32;
        frame[1..5].copy_from_slice(&len.to_be_bytes());
        send.send_data(frame.freeze(), false)
            .map_err(io::Error::other)?;
        send.reserve_capacity(0);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // There is no local write buffer. The h2 connection drives its queue.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };
    use xray_common::Network;

    #[test]
    fn upstream_service_names() {
        for (service, tun, multi) in [
            ("", "//Tun", "//TunMulti"),
            ("hello", "/hello/Tun", "/hello/TunMulti"),
            (
                "hello/world!",
                "/hello%2Fworld%21/Tun",
                "/hello%2Fworld%21/TunMulti",
            ),
            ("/foo", "//foo", "//foo"),
            (
                "/my/sample/path/a|b",
                "/my/sample/path/a",
                "/my/sample/path/b",
            ),
            (
                "/hello /world!/a|b",
                "/hello%20/world%21/a",
                "/hello%20/world%21/b",
            ),
            (
                "/my/sample/path/tun_service",
                "/my/sample/path/tun_service",
                "/my/sample/path/tun_service",
            ),
            (
                "/m y/sa !mple/pa\\th/tun\\_serv!ice|mu%lti\\_serv!ice",
                "/m%20y/sa%20%21mple/pa%5Cth/tun%5C_serv%21ice",
                "/m%20y/sa%20%21mple/pa%5Cth/mu%25lti%5C_serv%21ice",
            ),
        ] {
            let paths = Paths::new(service);
            assert_eq!(paths.tun, tun);
            assert_eq!(paths.multi, multi);
        }
        assert_eq!(user_agent("Test/1.0").unwrap().unwrap(), "Test/1.0");
    }

    #[test]
    fn upstream_forwarded_peer() {
        let peer = "127.0.0.1:12345".parse().unwrap();
        for (marker, trusted, expected) in [
            (false, "X-Forwarded-For", "2.2.2.2:0"),
            (true, "X-Trusted-CDN", "2.2.2.2:0"),
            (false, "X-Trusted-CDN", "127.0.0.1:12345"),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-forwarded-for",
                HeaderValue::from_static("2.2.2.2, 3.3.3.3"),
            );
            if marker {
                headers.insert("x-trusted-cdn", HeaderValue::from_static("1"));
            }
            let service = Service {
                paths: Paths::new(""),
                trusted: vec![trusted.parse().unwrap()],
                keepalive: None,
            };
            assert_eq!(service.peer(&headers, peer).to_string(), expected);
        }
    }

    #[test]
    fn arbitrary_data_boundaries_and_empty_hunks() {
        // Empty record, three repeated fields (one empty), and another record.
        let wire = b"\0\0\0\0\0\0\0\0\0\x0b\x0a\x02ab\x0a\0\x0a\x03cde\0\0\0\0\x03\x0a\x01f";
        for n in 1..=wire.len() {
            let mut decoder = Decoder::default();
            let mut bytes = Vec::new();
            for frame in wire.chunks(n) {
                decoder.frame = Bytes::copy_from_slice(frame);
                while decoder.decode(true).unwrap() {
                    bytes.extend_from_slice(&std::mem::take(&mut decoder.payload));
                }
            }
            assert_eq!(bytes, b"abcdef", "chunk size {n}");
        }
    }

    #[test]
    fn malformed_records() {
        for wire in [
            &b"\x01\0\0\0\0"[..],     // compressed
            b"\0\0\x40\0\x01",        // over limit
            b"\0\0\0\0\x03\x0a\x02x", // truncated field
            b"\0\0\0\0\x02\x08\x01",  // wrong wire type
        ] {
            let mut decoder = Decoder {
                frame: Bytes::from_static(wire),
                ..Default::default()
            };
            assert_eq!(
                decoder.decode(false).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[derive(Default)]
    struct TcpDialer(AtomicUsize);

    #[async_trait]
    impl Dialer for TcpDialer {
        async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
            self.0.fetch_add(1, Ordering::Relaxed);
            let io = TcpStream::connect(dest.socket_addr().unwrap()).await?;
            io.set_nodelay(true)?;
            Ok(Box::new(io))
        }
    }

    struct Tcp(TcpListener);

    #[async_trait]
    impl Listener for Tcp {
        fn Addr(&self) -> Result<SocketAddr> {
            Ok(self.0.local_addr()?)
        }

        async fn Accept(&self) -> Result<Accepted> {
            let (io, peer) = self.0.accept().await?;
            io.set_nodelay(true)?;
            Ok((Box::new(io), peer))
        }
    }

    async fn pair(multi: bool, stream_count: usize) -> Result<()> {
        let inner = Tcp(TcpListener::bind("127.0.0.1:0").await?);
        let cfg = GRPCConfig {
            ServiceName: "/sample/prefix/one|many".into(),
            ..Default::default()
        };
        let listener = Listen(Box::new(inner), &cfg).await?;
        let dest = Destination::from_socket(Network::TCP, listener.Addr()?);
        let tcp = Arc::new(TcpDialer::default());
        let client = NewDialer(
            tcp.clone(),
            &GRPCConfig {
                ServiceName: if multi {
                    "/sample/prefix/many"
                } else {
                    "/sample/prefix/one"
                }
                .into(),
                MultiMode: multi,
                ..Default::default()
            },
        )?;
        let send = async |id: usize| -> Result<()> {
            let mut stream = client.Dial(&dest).await?;
            assert_eq!(stream.peer_addr(), dest.socket_addr());
            let payload: Vec<_> = (0..350_001).map(|i| (i * 13 + id) as u8).collect();
            stream.write_all(&payload).await?;
            stream.shutdown().await?;
            let mut echo = Vec::new();
            stream.read_to_end(&mut echo).await?;
            assert_eq!(echo, payload);
            Ok(())
        };
        let echo = async |_| -> Result<()> {
            let (mut stream, peer) = listener.Accept().await?;
            assert_eq!(stream.peer_addr(), Some(peer));
            let mut payload = Vec::new();
            stream.read_to_end(&mut payload).await?;
            stream.write_all(&payload).await?;
            stream.shutdown().await?;
            Ok(())
        };
        tokio::try_join!(
            futures_util::future::try_join_all((0..stream_count).map(send)),
            futures_util::future::try_join_all((0..stream_count).map(echo)),
        )?;
        assert_eq!(tcp.0.load(Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn tun_flow_control_and_half_close() {
        timeout(Duration::from_secs(5), pair(false, 1))
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn tun_multi_concurrent_streams_share_connection() {
        timeout(Duration::from_secs(5), pair(true, 5))
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn grpc_go_lazy_response_and_multi_hunk_wire() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest = Destination::from_socket(Network::TCP, listener.local_addr().unwrap());
        let cfg = GRPCConfig {
            ServiceName: "foo/bar".into(),
            Authority: "example.test:9443".into(),
            MultiMode: true,
            UserAgent: "Test/1.0".into(),
            ..Default::default()
        };
        let dialer = NewDialer(Arc::new(TcpDialer::default()), &cfg).unwrap();
        let client = async {
            let mut stream = dialer.Dial(&dest).await.unwrap();
            let written = stream
                .write_vectored(&[IoSlice::new(b"ab"), IoSlice::new(b"cde")])
                .await
                .unwrap();
            assert_eq!(written, 5);
            stream.shutdown().await.unwrap();
            let mut payload = [0; 5];
            for byte in &mut payload {
                *byte = stream.read_u8().await.unwrap();
            }
            assert_eq!(&payload, b"abcde");
            let err = stream.read_u8().await.unwrap_err();
            assert!(err.to_string().contains("gRPC status"));
        };
        let server = async {
            let (io, _) = listener.accept().await.unwrap();
            let mut conn = server::handshake(io).await.unwrap();
            let (mut req, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), Method::POST);
            assert_eq!(req.uri().path(), "/foo%2Fbar/TunMulti");
            assert_eq!(req.uri().authority().unwrap().as_str(), "example.test:9443");
            assert_eq!(req.headers()[header::TE], "trailers");
            assert_eq!(req.headers()[header::CONTENT_TYPE], CONTENT_TYPE);
            assert_eq!(req.headers()[header::USER_AGENT], "Test/1.0");
            let exchange = async {
                let mut got = Vec::new();
                while let Some(data) = req.body_mut().data().await {
                    got.extend_from_slice(&data.unwrap());
                }
                let wire = b"\0\0\0\0\x09\x0a\x02ab\x0a\x03cde";
                assert_eq!(got, wire);
                let mut send = respond
                    .send_response(
                        Response::builder()
                            .header(header::CONTENT_TYPE, CONTENT_TYPE)
                            .body(())
                            .unwrap(),
                        false,
                    )
                    .unwrap();
                for piece in wire.chunks(2) {
                    send.send_data(Bytes::copy_from_slice(piece), false)
                        .unwrap();
                }
                let mut trailers = HeaderMap::new();
                trailers.insert("grpc-status", HeaderValue::from_static("13"));
                send.send_trailers(trailers).unwrap();
            };
            tokio::select! {
                () = exchange => (),
                _ = conn.accept() => panic!("connection closed before request body"),
            }
            conn.graceful_shutdown();
            poll_fn(|cx| conn.poll_closed(cx)).await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            tokio::join!(client, server);
        })
        .await
        .unwrap();
    }
}
