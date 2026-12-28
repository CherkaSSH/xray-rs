use super::{
    Body, Mode, Payload, Placement, Settings, XmuxClient, XmuxConn as XmuxConnTrait, XmuxManager,
    browser_client::BrowserDialerClient,
    config_error, empty, h3_client_config, quic_params, split_stream, stream_requests_h3,
    streaming,
    xpadding::{add_cookie, set_query},
};
use crate::SystemDialer;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::{Buf, Bytes, BytesMut};
use http::{
    HeaderMap, HeaderValue, Method, Request, StatusCode, Version,
    header::{CONTENT_TYPE, HOST, HeaderName, USER_AGENT},
};
use http_body_util::{BodyExt, Full};
use hyper::{
    body::Incoming,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rand::Rng;
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    sync::{OnceCell, mpsc},
    time::{Instant, sleep_until},
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::task::AbortOnDropHandle;
use uuid::Uuid;
use xray_common::{BoxedStream, Destination, Network, Result, XrayError};
use xray_config::{QuicParamsConfig, SocketConfig, SplitHTTPConfig, StreamConfig, TLSConfig};

struct H3Setup {
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
    config: quinn::ClientConfig,
    server_name: Option<String>,
    udp_masks: Vec<xray_config::Mask>,
}

struct BrowserSetup {
    tls: bool,
    server_name: Option<String>,
}

enum BaseTransport {
    Tcp(Arc<dyn crate::Dialer>),
    H3(Box<H3Setup>),
    Browser(BrowserSetup),
}

struct EndpointData {
    base: BaseTransport,
    cfg: Settings,
    tls: bool,
    parent_sockopt: Option<SocketConfig>,
}

struct Endpoint {
    data: Arc<EndpointData>,
    pool: Mutex<HashMap<Destination, Arc<XmuxManager<PooledXmuxConn>>>>,
}

struct Dialer {
    upload: Arc<Endpoint>,
    download: Option<(Arc<Endpoint>, Destination)>,
}

pub(super) fn build(
    base: Arc<dyn crate::Dialer>,
    cfg: &SplitHTTPConfig,
    is_tls: bool,
    download: Option<Arc<dyn crate::Dialer>>,
) -> Result<Arc<dyn crate::Dialer>> {
    let browser = crate::browser_dialer::HasBrowserDialer();
    let upload = if browser {
        Arc::new(Endpoint::new_browser(cfg, is_tls, None)?)
    } else {
        Arc::new(Endpoint::new_tcp(base.clone(), cfg, is_tls)?)
    };
    let settings = cfg.Extra.as_deref().unwrap_or(cfg);
    let download = if let Some(stream) = &settings.DownloadSettings {
        if upload.data.cfg.mode == Mode::One {
            return Err(config_error("stream-one cannot use downloadSettings"));
        }
        let base =
            download.ok_or_else(|| config_error("downloadSettings require a download dialer"))?;
        let dest = Destination {
            Network: Network::TCP,
            Address: stream.Address.parse()?,
            Port: stream.Port,
        };
        let cfg = stream
            .XHTTPSettings
            .as_ref()
            .ok_or_else(|| config_error("missing download xhttpSettings"))?;
        let download_tls = matches!(stream.Security.as_str(), "tls" | "reality");
        let endpoint = if crate::browser_dialer::HasBrowserDialer() {
            let server_name = stream
                .TLSSettings
                .as_ref()
                .map(|tls| tls.ServerName.clone());
            Endpoint::new_browser(cfg, download_tls, server_name)?
        } else {
            Endpoint::new_tcp(base, cfg, download_tls)?
        };
        Some((Arc::new(endpoint), dest))
    } else {
        None
    };
    Ok(Arc::new(Dialer { upload, download }))
}

pub(super) fn build_from_stream(
    stream: &StreamConfig,
    base: Arc<dyn SystemDialer>,
) -> Result<Arc<dyn crate::Dialer>> {
    let cfg = stream.XHTTPSettings.clone().unwrap_or_default();
    let upload = Arc::new(build_endpoint(stream, base.clone(), &cfg)?);
    let extra = cfg.Extra.as_deref().unwrap_or(&cfg);
    let download = if let Some(stream) = &extra.DownloadSettings {
        if upload.data.cfg.mode == Mode::One {
            return Err(config_error("stream-one cannot use downloadSettings"));
        }
        let mut download = (**stream).clone();
        if let Some(parent) = stream_sockopt_penetrate(&upload) {
            download.SocketSettings = Some(parent);
        }
        let dest = Destination {
            Network: Network::TCP,
            Address: download.Address.parse()?,
            Port: download.Port,
        };
        let cfg = download
            .XHTTPSettings
            .clone()
            .ok_or_else(|| config_error("missing download xhttpSettings"))?;
        Some((Arc::new(build_endpoint(&download, base, &cfg)?), dest))
    } else {
        None
    };
    Ok(Arc::new(Dialer { upload, download }))
}

// `sockopt.penetrate` propagates the parent's socket settings to downloadSettings
// before the download dialer is compiled, matching upstream dialer.go:365-380.
fn stream_sockopt_penetrate(upload: &Endpoint) -> Option<SocketConfig> {
    let parent = upload.data.parent_sockopt.as_ref()?;
    parent.Penetrate.then(|| parent.clone())
}

fn build_endpoint(
    stream: &StreamConfig,
    base: Arc<dyn SystemDialer>,
    cfg: &SplitHTTPConfig,
) -> Result<Endpoint> {
    let security = stream.Security.to_ascii_lowercase();
    if crate::browser_dialer::HasBrowserDialer() && security != "reality" {
        let is_tls = security == "tls";
        let server_name = is_tls.then(|| {
            stream
                .TLSSettings
                .as_ref()
                .map(|tls| tls.ServerName.clone())
                .unwrap_or_default()
        });
        let mut endpoint = Endpoint::new_browser(cfg, is_tls, server_name)?;
        Arc::get_mut(&mut endpoint.data)
            .expect("unique endpoint data")
            .parent_sockopt = stream.SocketSettings.clone();
        return Ok(endpoint);
    }
    if stream_requests_h3(stream) {
        let tls = stream
            .TLSSettings
            .as_ref()
            .ok_or_else(|| config_error("HTTP/3 requires tlsSettings"))?;
        let quic = quic_params(stream)?;
        let udp_masks = super::udp_masks(stream)?;
        return Endpoint::new_h3(
            base,
            cfg,
            tls,
            quic.as_ref(),
            udp_masks,
            stream.SocketSettings.as_ref(),
        );
    }
    let tls_cfg = stream.TLSSettings.clone().unwrap_or_default();
    let is_tls = matches!(
        stream.Security.to_ascii_lowercase().as_str(),
        "tls" | "reality"
    );
    let tcp_base: Arc<dyn crate::Dialer> = Arc::new(SockoptTcpDialer {
        base,
        sockopt: stream.SocketSettings.clone(),
    });
    let secured: Arc<dyn crate::Dialer> = match stream.Security.to_ascii_lowercase().as_str() {
        "" | "none" => tcp_base,
        "tls" => Arc::new(TlsTransportDialer {
            inner: tcp_base,
            client: crate::tls::TlsClient::new(&tls_cfg)?,
        }),
        "reality" => {
            let cfg = stream
                .REALITYSettings
                .clone()
                .ok_or_else(|| XrayError::Config("REALITY requires realitySettings".into()))?;
            Arc::new(RealityTransportDialer {
                inner: tcp_base,
                cfg,
            })
        }
        other => {
            return Err(XrayError::Config(format!(
                "unsupported security {other:?} for xhttp"
            )));
        }
    };
    let mut endpoint = Endpoint::new_tcp(secured, cfg, is_tls)?;
    Arc::get_mut(&mut endpoint.data)
        .expect("unique endpoint data")
        .parent_sockopt = stream.SocketSettings.clone();
    Ok(endpoint)
}

struct SockoptTcpDialer {
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
}

#[async_trait::async_trait]
impl crate::Dialer for SockoptTcpDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        self.base.DialTCP(dest, self.sockopt.as_ref()).await
    }
}

struct TlsTransportDialer {
    inner: Arc<dyn crate::Dialer>,
    client: crate::tls::TlsClient,
}

#[async_trait::async_trait]
impl crate::Dialer for TlsTransportDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let stream = self.inner.Dial(dest).await?;
        let name = dest.Address.host();
        self.client.connect(stream, &name, false).await
    }
}

struct RealityTransportDialer {
    inner: Arc<dyn crate::Dialer>,
    cfg: xray_config::REALITYConfig,
}

#[async_trait::async_trait]
impl crate::Dialer for RealityTransportDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let stream = self.inner.Dial(dest).await?;
        crate::reality::UClient(stream, &self.cfg).await
    }
}

enum Sender {
    Http1(http1::SendRequest<Body>),
    Http2(http2::SendRequest<Body>),
    Http3(H3Sender),
    Browser(BrowserDialerClient),
}

#[derive(Clone)]
struct H3Sender {
    send: Arc<tokio::sync::Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>>,
    closed: Arc<AtomicBool>,
    quinn: quinn::Connection,
    _endpoint: Arc<quinn::Endpoint>,
}

impl H3Sender {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.quinn.close(quinn::VarInt::from_u32(0), b"");
    }
}

struct Connection {
    sender: Sender,
    origin: String,
    host: HeaderValue,
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    driver: Arc<Mutex<Option<AbortOnDropHandle<()>>>>,
}

struct PooledXmuxConn {
    data: Arc<EndpointData>,
    dest: Destination,
    cell: OnceCell<Connection>,
    closed: AtomicBool,
}

impl XmuxConnTrait for PooledXmuxConn {
    fn IsClosed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.cell.get().is_some_and(|conn| conn.is_closed())
    }

    fn Close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(conn) = self.cell.get() {
            conn.close();
        }
    }
}

impl PooledXmuxConn {
    async fn acquire(&self) -> Result<Connection> {
        if self.closed.load(Ordering::Acquire) {
            return Err(XrayError::Closed);
        }
        if let Some(conn) = self.cell.get() {
            if conn.is_closed() {
                return self.data.connect(&self.dest).await;
            }
            if let Some(handle) = conn.multiplex() {
                return Ok(handle);
            }
            return self.data.connect(&self.dest).await;
        }
        let conn = self.data.connect(&self.dest).await?;
        if let Some(handle) = conn.multiplex() {
            if self.cell.set(conn).is_ok() {
                return Ok(handle);
            }
            if let Some(existing) = self.cell.get()
                && let Some(handle) = existing.multiplex()
            {
                return Ok(handle);
            }
            return self.data.connect(&self.dest).await;
        }
        Ok(conn)
    }
}

struct PoolGuard(Vec<Arc<XmuxClient<PooledXmuxConn>>>);

impl Drop for PoolGuard {
    fn drop(&mut self) {
        for client in self.0.drain(..) {
            client.DoneRunning();
        }
    }
}

impl Endpoint {
    fn new_tcp(base: Arc<dyn crate::Dialer>, cfg: &SplitHTTPConfig, tls: bool) -> Result<Self> {
        let mut settings = Settings::new(cfg)?;
        add_default_headers(&mut settings);
        let data = Arc::new(EndpointData {
            base: BaseTransport::Tcp(base),
            cfg: settings,
            tls,
            parent_sockopt: None,
        });
        Ok(Self {
            data,
            pool: Mutex::new(HashMap::new()),
        })
    }

    fn new_browser(cfg: &SplitHTTPConfig, tls: bool, server_name: Option<String>) -> Result<Self> {
        let mut settings = Settings::new(cfg)?;
        add_default_headers(&mut settings);
        let data = Arc::new(EndpointData {
            base: BaseTransport::Browser(BrowserSetup { tls, server_name }),
            cfg: settings,
            tls,
            parent_sockopt: None,
        });
        Ok(Self {
            data,
            pool: Mutex::new(HashMap::new()),
        })
    }

    fn new_h3(
        base: Arc<dyn SystemDialer>,
        cfg: &SplitHTTPConfig,
        tls: &TLSConfig,
        quic: Option<&QuicParamsConfig>,
        udp_masks: Vec<xray_config::Mask>,
        sockopt: Option<&SocketConfig>,
    ) -> Result<Self> {
        let mut settings = Settings::new(cfg)?;
        add_default_headers(&mut settings);
        let keep_alive_secs = settings.keep_alive;
        let config = h3_client_config(tls, quic, keep_alive_secs)?;
        let server_name = (!tls.ServerName.is_empty()).then(|| tls.ServerName.clone());
        let data = Arc::new(EndpointData {
            base: BaseTransport::H3(Box::new(H3Setup {
                base,
                sockopt: sockopt.cloned(),
                config,
                server_name,
                udp_masks,
            })),
            cfg: settings,
            tls: true,
            parent_sockopt: sockopt.cloned(),
        });
        Ok(Self {
            data,
            pool: Mutex::new(HashMap::new()),
        })
    }

    fn get_client(
        &self,
        dest: &Destination,
        create: bool,
    ) -> Result<Option<Arc<XmuxClient<PooledXmuxConn>>>> {
        let manager = {
            let mut pool = self.pool.lock().expect("xhttp pool poisoned");
            pool.entry(dest.clone())
                .or_insert_with(|| {
                    let data = self.data.clone();
                    let dest = dest.clone();
                    Arc::new(XmuxManager::new(&self.data.cfg.xmux, move || {
                        PooledXmuxConn {
                            data: data.clone(),
                            dest: dest.clone(),
                            cell: OnceCell::new(),
                            closed: AtomicBool::new(false),
                        }
                    }))
                })
                .clone()
        };
        Ok(if create {
            Some(manager.GetXmuxClient())
        } else {
            manager.GetExistingXmuxClient()
        })
    }
}

fn add_default_headers(cfg: &mut Settings) {
    if !cfg.headers.contains_key(USER_AGENT) {
        cfg.headers.insert(USER_AGENT, HeaderValue::from_static("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"));
        for (name, value) in [
            ("accept", "*/*"),
            ("cache-control", "no-cache"),
            ("pragma", "no-cache"),
            ("sec-fetch-mode", "cors"),
            ("sec-fetch-dest", "empty"),
            ("sec-fetch-site", "same-origin"),
            ("priority", "u=1, i"),
            ("accept-language", "en-US,en;q=0.9"),
        ] {
            cfg.headers
                .entry(name)
                .or_insert(HeaderValue::from_static(value));
        }
    }
}

impl EndpointData {
    async fn dial_stream(&self, dest: &Destination) -> Result<BoxedStream> {
        match &self.base {
            BaseTransport::Tcp(dialer) => dialer.Dial(dest).await,
            BaseTransport::H3(_) => Err(XrayError::Unsupported(
                "xhttp HTTP/3 does not expose a TCP probe stream".into(),
            )),
            BaseTransport::Browser(_) => Err(XrayError::Unsupported(
                "xhttp browser dialer does not expose a TCP probe stream".into(),
            )),
        }
    }

    async fn connect(&self, dest: &Destination) -> Result<Connection> {
        match &self.base {
            BaseTransport::Tcp(dialer) => {
                let stream = dialer.Dial(dest).await?;
                self.connect_stream(stream, dest).await
            }
            BaseTransport::H3(setup) => self.connect_h3(setup, dest).await,
            BaseTransport::Browser(setup) => Ok(self.connect_browser(setup, dest)?),
        }
    }

    fn connect_browser(&self, setup: &BrowserSetup, dest: &Destination) -> Result<Connection> {
        let mut host = if !self.cfg.host.is_empty() {
            self.cfg.host.clone()
        } else if setup.tls {
            setup.server_name.clone().unwrap_or_default()
        } else {
            String::new()
        };
        if host.is_empty() {
            host = dest.Address.host().into_owned();
        }
        let default_port = if setup.tls { 443 } else { 80 };
        if dest.Port != default_port {
            host = format!("{host}:{}", dest.Port);
        }
        let scheme = if setup.tls { "https" } else { "http" };
        let origin = format!("{scheme}://{host}");
        let host_header = HeaderValue::try_from(host).map_err(config_error)?;
        Ok(Connection {
            sender: Sender::Browser(BrowserDialerClient),
            origin,
            host: host_header,
            local: None,
            peer: None,
            driver: Arc::new(Mutex::new(None)),
        })
    }

    async fn connect_stream(&self, stream: BoxedStream, dest: &Destination) -> Result<Connection> {
        let local = stream.local_addr();
        let peer = stream.peer_addr();
        let host = if !self.cfg.host.is_empty() {
            self.cfg.host.clone()
        } else if let Some(name) = stream.server_name().filter(|s| !s.is_empty()) {
            name.to_owned()
        } else {
            dest.Address.to_string()
        };
        let scheme = if self.tls { "https" } else { "http" };
        let origin = format!("{scheme}://{host}");
        let host = HeaderValue::try_from(host).map_err(config_error)?;
        let (sender, task) = match stream.alpn() {
            Some(b"h2") => {
                let mut builder = http2::Builder::new(TokioExecutor::new());
                apply_h2_client(&mut builder, &self.cfg);
                let (sender, conn) = builder
                    .handshake(TokioIo::new(stream))
                    .await
                    .map_err(io::Error::other)?;
                (
                    Sender::Http2(sender),
                    tokio::spawn(async move {
                        if let Err(error) = conn.await {
                            tracing::debug!(%error, "xhttp HTTP/2 connection ended");
                        }
                    }),
                )
            }
            Some(b"http/1.1" | b"") | None => {
                let (sender, conn) = http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(io::Error::other)?;
                (
                    Sender::Http1(sender),
                    tokio::spawn(async move {
                        if let Err(error) = conn.await {
                            tracing::debug!(%error, "xhttp HTTP/1.1 connection ended");
                        }
                    }),
                )
            }
            _ => {
                return Err(XrayError::Protocol(
                    "xhttp: unsupported negotiated ALPN".into(),
                ));
            }
        };
        Ok(Connection {
            sender,
            origin,
            host,
            local,
            peer,
            driver: Arc::new(Mutex::new(Some(AbortOnDropHandle::new(task)))),
        })
    }

    async fn connect_h3(&self, setup: &H3Setup, dest: &Destination) -> Result<Connection> {
        let udp_dest = Destination {
            Network: Network::UDP,
            ..dest.clone()
        };
        let udp = setup
            .base
            .DialUDP(&udp_dest, setup.sockopt.as_ref())
            .await?;
        let local = udp.local_addr().ok();
        let peer = udp.peer_addr().map_err(|err| {
            XrayError::Config(format!("xhttp HTTP/3 requires a peer address: {err}"))
        })?;
        let endpoint = if setup.udp_masks.is_empty() {
            let std_udp = udp.into_std()?;
            quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                std_udp,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?
        } else {
            let local_udp = udp.local_addr()?;
            let socket = Arc::new(udp);
            let base: Box<dyn xray_common::PacketConn> =
                Box::new(crate::hysteria::socket::UdpSocketPacketConn::new(
                    Arc::clone(&socket),
                    local_udp,
                    Some(peer),
                ));
            let masked = crate::finalmask::udp::ApplyUdpClient(base, &setup.udp_masks)?;
            let sock = Arc::new(crate::hysteria::socket::PacketConnSocket::new(
                masked, local_udp,
            ));
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                sock,
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(io::Error::other)?
        };
        let mut endpoint = endpoint;
        endpoint.set_default_client_config(setup.config.clone());
        let host = if !self.cfg.host.is_empty() {
            self.cfg.host.clone()
        } else if let Some(name) = &setup.server_name {
            name.clone()
        } else {
            dest.Address.to_string()
        };
        let server_name = setup
            .server_name
            .clone()
            .unwrap_or_else(|| dest.Address.host().into_owned());
        let connection = endpoint
            .connect(peer, &server_name)
            .map_err(io::Error::other)?
            .await
            .map_err(|err| match err {
                quinn::ConnectionError::TimedOut => XrayError::Timeout,
                other => XrayError::Io(io::Error::other(other)),
            })?;
        let remote = connection.remote_address();
        let h3_quinn_conn = h3_quinn::Connection::new(connection.clone());
        let max_field_section_size = self
            .cfg
            .h2
            .max_header_list_size
            .map(u64::from)
            .unwrap_or(self.cfg.max_headers as u64);
        let (mut driver, send_request) = h3::client::builder()
            .max_field_section_size(max_field_section_size.max(16_384))
            .build::<h3_quinn::Connection, h3_quinn::OpenStreams, Bytes>(h3_quinn_conn)
            .await
            .map_err(h3_error)?;
        let closed = Arc::new(AtomicBool::new(false));
        let closed_task = closed.clone();
        let driver_task = tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            closed_task.store(true, Ordering::Release);
        });
        let origin = format!("https://{host}");
        let host_header = HeaderValue::try_from(host).map_err(config_error)?;
        Ok(Connection {
            sender: Sender::Http3(H3Sender {
                send: Arc::new(tokio::sync::Mutex::new(send_request)),
                closed,
                quinn: connection,
                _endpoint: Arc::new(endpoint),
            }),
            origin,
            host: host_header,
            local,
            peer: Some(remote),
            driver: Arc::new(Mutex::new(Some(AbortOnDropHandle::new(driver_task)))),
        })
    }
}

fn apply_h2_client(builder: &mut http2::Builder<TokioExecutor>, cfg: &Settings) {
    let h2 = &cfg.h2;
    builder.timer(TokioTimer::new());
    if let Some(adaptive) = h2.adaptive_window {
        builder.adaptive_window(adaptive);
    }
    if let Some(size) = h2.effective_initial_stream_window() {
        builder.initial_stream_window_size(size);
    } else if h2.adaptive_window.is_none() {
        builder.adaptive_window(true);
    }
    if let Some(size) = h2.effective_initial_connection_window() {
        builder.initial_connection_window_size(size);
    }
    if let Some(size) = h2.max_read_frame_size {
        builder.max_frame_size(size);
    }
    if let Some(max) = h2.max_concurrent_streams {
        builder.max_concurrent_streams(max);
    }
    if let Some(max) = h2.max_header_list_size {
        builder.max_header_list_size(max);
    }
    if let Some(size) = h2.max_decoder_header_table_size {
        builder.header_table_size(size);
    }
    if let Some(size) = h2.max_send_buffer_size {
        builder.max_send_buf_size(size as usize);
    }
    if let Some(enabled) = h2.keep_alive_while_idle {
        builder.keep_alive_while_idle(enabled);
    }
    if let Some(interval) = h2.send_ping_timeout {
        builder.keep_alive_interval(Some(interval));
    } else if cfg.keep_alive >= 0 {
        let period = if cfg.keep_alive == 0 {
            45
        } else {
            cfg.keep_alive as u64
        };
        builder.keep_alive_interval(Some(Duration::from_secs(period)));
    }
    if let Some(timeout) = h2.ping_timeout {
        builder.keep_alive_timeout(timeout);
    }
}

impl Placement {
    fn apply(
        &self,
        path: &mut String,
        query: &mut String,
        headers: &mut HeaderMap,
        value: &str,
    ) -> Result<()> {
        match self {
            Self::Path => {
                if !path.ends_with('/') {
                    path.push('/');
                }
                path.push_str(value);
            }
            Self::Header(name) => {
                headers.insert(name, HeaderValue::from_str(value).map_err(config_error)?);
            }
            Self::Query(key) => set_query(query, key, value),
            Self::Cookie(key) => add_cookie(headers, key, value)?,
        }
        Ok(())
    }
}

impl Settings {
    fn session_id(&self, mode: Mode) -> String {
        if mode == Mode::One {
            return String::new();
        }
        if self.session_table.is_empty() {
            return Uuid::new_v4().to_string();
        }
        let mut rng = rand::thread_rng();
        let table = self.session_table.as_bytes();
        (0..self.session_length.sample())
            .map(|_| char::from(table[rng.gen_range(0..table.len())]))
            .collect()
    }

    fn packet_body(&self, headers: &mut HeaderMap, data: Bytes) -> Result<RequestBody> {
        if matches!(self.payload, Payload::Auto | Payload::Body) {
            return Ok(RequestBody::Bytes(data));
        }
        let encoded = URL_SAFE_NO_PAD.encode(data);
        let mut rest = encoded.as_str();
        let mut index = 0;
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at(self.chunk.sample().min(rest.len()));
            if self.payload == Payload::Cookie {
                add_cookie(headers, &format!("{}_{index}", self.payload_key), chunk)?;
            } else {
                let name: HeaderName = format!("{}-{index}", self.payload_key)
                    .parse()
                    .map_err(config_error)?;
                headers.insert(name, HeaderValue::from_str(chunk).map_err(config_error)?);
            }
            rest = tail;
            index += 1;
        }
        Ok(RequestBody::Empty)
    }
}

enum Upload {
    Downlink,
    Stream(mpsc::Receiver<Bytes>),
    Packet(u64, Bytes),
}

enum RequestBody {
    Empty,
    Bytes(Bytes),
    Stream(mpsc::Receiver<Bytes>),
}

struct PreparedRequest {
    method: Method,
    path: String,
    headers: HeaderMap,
    body: RequestBody,
}

fn build_hyper_request(
    sender: &Sender,
    origin: &str,
    host: &HeaderValue,
    req: PreparedRequest,
) -> Result<Request<Body>> {
    let mut headers = req.headers;
    let path = req.path;
    let body = match req.body {
        RequestBody::Empty => empty(),
        RequestBody::Bytes(data) => Full::new(data).boxed_unsync(),
        RequestBody::Stream(rx) => streaming(ReceiverStream::new(rx)),
    };
    let (version, uri) = match sender {
        Sender::Http1(_) => {
            headers.insert(HOST, host.clone());
            (Version::HTTP_11, path)
        }
        Sender::Http2(_) => (Version::HTTP_2, format!("{origin}{path}")),
        Sender::Http3(_) => (Version::HTTP_3, format!("{origin}{path}")),
        Sender::Browser(_) => unreachable!("browser requests are dispatched separately"),
    };
    let mut request = Request::builder()
        .method(req.method)
        .version(version)
        .uri(uri)
        .body(body)
        .map_err(config_error)?;
    *request.headers_mut() = headers;
    Ok(request)
}

fn build_h3_request(origin: &str, req: PreparedRequest) -> Result<(Request<()>, RequestBody)> {
    let mut request = Request::builder()
        .method(req.method)
        .version(Version::HTTP_3)
        .uri(format!("{origin}{}", req.path))
        .body(())
        .map_err(config_error)?;
    *request.headers_mut() = req.headers;
    Ok((request, req.body))
}

fn h3_error(err: impl std::fmt::Display) -> XrayError {
    XrayError::Protocol(format!("xhttp h3: {err}"))
}

async fn h3_open(
    sender: &H3Sender,
    request: Request<()>,
) -> Result<(
    h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
)> {
    let mut guard = sender.send.lock().await;
    let stream = guard.send_request(request).await.map_err(h3_error)?;
    drop(guard);
    let (send, recv) = stream.split();
    Ok((send, recv))
}

async fn h3_write_body(
    mut send: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    body: RequestBody,
) -> Result<()> {
    match body {
        RequestBody::Empty => {
            send.finish().await.map_err(h3_error)?;
        }
        RequestBody::Bytes(data) => {
            if !data.is_empty() {
                send.send_data(data).await.map_err(h3_error)?;
            }
            send.finish().await.map_err(h3_error)?;
        }
        RequestBody::Stream(mut rx) => {
            while let Some(chunk) = rx.recv().await {
                if !chunk.is_empty() {
                    send.send_data(chunk).await.map_err(h3_error)?;
                }
            }
            send.finish().await.map_err(h3_error)?;
        }
    }
    Ok(())
}

impl Connection {
    fn is_closed(&self) -> bool {
        match &self.sender {
            Sender::Http1(sender) => sender.is_closed(),
            Sender::Http2(sender) => sender.is_closed(),
            Sender::Http3(sender) => {
                sender.closed.load(Ordering::Acquire) || sender.quinn.close_reason().is_some()
            }
            Sender::Browser(client) => client.IsClosed(),
        }
    }

    fn close(&self) {
        if let Sender::Http3(sender) = &self.sender {
            sender.close();
        }
        if let Ok(mut driver) = self.driver.lock() {
            driver.take();
        }
    }

    fn multiplex(&self) -> Option<Self> {
        match &self.sender {
            Sender::Http2(sender) => Some(Self {
                sender: Sender::Http2(sender.clone()),
                origin: self.origin.clone(),
                host: self.host.clone(),
                local: self.local,
                peer: self.peer,
                driver: self.driver.clone(),
            }),
            Sender::Http3(sender) => Some(Self {
                sender: Sender::Http3(sender.clone()),
                origin: self.origin.clone(),
                host: self.host.clone(),
                local: self.local,
                peer: self.peer,
                driver: self.driver.clone(),
            }),
            Sender::Browser(_) => Some(Self {
                sender: Sender::Browser(BrowserDialerClient),
                origin: self.origin.clone(),
                host: self.host.clone(),
                local: self.local,
                peer: self.peer,
                driver: self.driver.clone(),
            }),
            Sender::Http1(_) => None,
        }
    }

    fn request(&self, cfg: &Settings, id: &str, data: Upload) -> Result<PreparedRequest> {
        let mut headers = cfg.headers.clone();
        let mut path = cfg.path.clone();
        let mut query = cfg.query.clone();
        let mut method = cfg.method.clone();
        let mut seq = None;
        let body = match data {
            Upload::Downlink => {
                method = Method::GET;
                RequestBody::Empty
            }
            Upload::Stream(rx) => {
                if cfg.grpc {
                    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
                }
                RequestBody::Stream(rx)
            }
            Upload::Packet(n, data) => {
                seq = Some(n);
                cfg.packet_body(&mut headers, data)?
            }
        };
        // Upstream sets Referer before appending the session ID or sequence.
        cfg.padding
            .request(&mut headers, &format!("{}{path}", self.origin), &mut query)?;
        if !id.is_empty() {
            cfg.session.apply(&mut path, &mut query, &mut headers, id)?;
        }
        if let Some(seq) = seq {
            cfg.seq
                .apply(&mut path, &mut query, &mut headers, &seq.to_string())?;
        }
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query);
        }
        Ok(PreparedRequest {
            method,
            path,
            headers,
            body,
        })
    }

    async fn send_hyper(&mut self, request: Request<Body>) -> Result<Incoming> {
        let response = match &mut self.sender {
            Sender::Http1(sender) => sender.send_request(request).await,
            Sender::Http2(sender) => sender.send_request(request).await,
            Sender::Http3(_) => unreachable!("H3 uses h3_open"),
            Sender::Browser(_) => unreachable!("browser requests are dispatched separately"),
        }
        .map_err(io::Error::other)?;
        if response.status() != StatusCode::OK {
            return Err(XrayError::Protocol(format!(
                "xhttp: server returned {}",
                response.status()
            )));
        }
        Ok(response.into_body())
    }

    async fn receive(
        &mut self,
        req: PreparedRequest,
        tx: &mpsc::Sender<io::Result<Bytes>>,
    ) -> Result<()> {
        if matches!(self.sender, Sender::Browser(_)) {
            let has_body = !matches!(req.body, RequestBody::Empty);
            let url = format!("{}{}", self.origin, req.path);
            let mut stream = BrowserDialerClient::OpenStream(&url, &req.headers, has_body).await?;
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) => return Ok(()),
                    Ok(n) => {
                        if tx
                            .send(Ok(Bytes::copy_from_slice(&buf[..n])))
                            .await
                            .is_err()
                        {
                            return Err(XrayError::Closed);
                        }
                    }
                    Err(error) => return Err(XrayError::Io(error)),
                }
            }
        }
        let h3 = match &self.sender {
            Sender::Http3(sender) => Some(sender.clone()),
            _ => None,
        };
        if let Some(sender) = h3 {
            let (request, body) = build_h3_request(&self.origin, req)?;
            let (send, mut recv) = h3_open(&sender, request).await?;
            let streamed = matches!(body, RequestBody::Stream(_));
            let uploader = if streamed {
                Some(AbortOnDropHandle::new(tokio::spawn(h3_write_body(
                    send, body,
                ))))
            } else {
                h3_write_body(send, body).await?;
                None
            };
            let response = recv.recv_response().await.map_err(h3_error)?;
            if response.status() != StatusCode::OK {
                return Err(XrayError::Protocol(format!(
                    "xhttp: server returned {}",
                    response.status()
                )));
            }
            while let Some(mut data) = recv.recv_data().await.map_err(h3_error)? {
                let len = data.remaining();
                let bytes = data.copy_to_bytes(len);
                if bytes.is_empty() {
                    continue;
                }
                if tx.send(Ok(bytes)).await.is_err() {
                    return Err(XrayError::Closed);
                }
            }
            drop(uploader);
            return Ok(());
        }
        let request = build_hyper_request(&self.sender, &self.origin, &self.host, req)?;
        let mut body = self.send_hyper(request).await?;
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                tx.send(Ok(data)).await.map_err(|_| XrayError::Closed)?;
            }
        }
        Ok(())
    }

    async fn post(&mut self, req: PreparedRequest) -> Result<()> {
        if matches!(self.sender, Sender::Browser(_)) {
            let payload = match req.body {
                RequestBody::Empty => Vec::new(),
                RequestBody::Bytes(data) => data.to_vec(),
                RequestBody::Stream(_) => {
                    return Err(XrayError::Unsupported(
                        "bidirectional streaming for browser dialer not implemented yet".into(),
                    ));
                }
            };
            let url = format!("{}{}", self.origin, req.path);
            return BrowserDialerClient::PostPacket(&req.method, &url, &req.headers, &payload)
                .await;
        }
        let h3 = match &self.sender {
            Sender::Http3(sender) => Some(sender.clone()),
            _ => None,
        };
        if let Some(sender) = h3 {
            let (request, body) = build_h3_request(&self.origin, req)?;
            let (send, mut recv) = h3_open(&sender, request).await?;
            let uploader = AbortOnDropHandle::new(tokio::spawn(h3_write_body(send, body)));
            let response = recv.recv_response().await.map_err(h3_error)?;
            if response.status() != StatusCode::OK {
                return Err(XrayError::Protocol(format!(
                    "xhttp: server returned {}",
                    response.status()
                )));
            }
            while let Some(mut data) = recv.recv_data().await.map_err(h3_error)? {
                let len = data.remaining();
                let _ = data.copy_to_bytes(len);
            }
            match uploader.await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(err)) => return Err(err),
                Err(err) => return Err(h3_error(err)),
            }
        }
        let request = build_hyper_request(&self.sender, &self.origin, &self.host, req)?;
        let mut body = self.send_hyper(request).await?;
        // Stream-up responses contain periodic padding, never application data.
        while let Some(frame) = body.frame().await {
            frame.map_err(io::Error::other)?;
        }
        Ok(())
    }
}

async fn upload(
    endpoint: &Endpoint,
    dest: &Destination,
    mut client: Arc<XmuxClient<PooledXmuxConn>>,
    mut conn: Option<Connection>,
    id: &str,
    mode: Mode,
    mut rx: mpsc::Receiver<Bytes>,
) -> Result<()> {
    let cfg = &endpoint.data.cfg;
    if mode == Mode::Stream {
        let mut conn = match conn {
            Some(conn) => conn,
            None => client.XmuxConn.acquire().await?,
        };
        let req = conn.request(cfg, id, Upload::Stream(rx))?;
        return conn.post(req).await;
    }
    let max = cfg.max_post.sample();
    let mut seq = 0;
    let mut next = Instant::now();
    let mut pending = Bytes::new();
    let mut batch = BytesMut::new();
    let mut closed = false;
    loop {
        if pending.is_empty() && batch.is_empty() {
            if closed {
                return Ok(());
            }
            let Some(data) = rx.recv().await else {
                return Ok(());
            };
            pending = data;
        }
        // Coalesce incoming chunks up to `scMaxEachPostBytes` while waiting for
        // `scMinPostsIntervalMs` so the producer does not stall at the channel bound.
        while next > Instant::now() && !closed && batch.len() < max {
            if !pending.is_empty() {
                let take = (max - batch.len()).min(pending.len());
                batch.extend_from_slice(&pending.split_to(take));
                continue;
            }
            tokio::select! {
                _ = sleep_until(next) => break,
                item = rx.recv() => match item {
                    Some(mut chunk) => {
                        let take = (max - batch.len()).min(chunk.len());
                        batch.extend_from_slice(&chunk.split_to(take));
                        if !chunk.is_empty() {
                            pending = chunk;
                            break;
                        }
                    }
                    None => {
                        closed = true;
                        break;
                    }
                }
            }
        }
        if next > Instant::now() {
            sleep_until(next).await;
        }
        let left = client.DecrementLeftRequests();
        if (left <= 0 || client.is_unreusable())
            && let Some(next_client) = endpoint.get_client(dest, true)?
        {
            client = next_client;
            conn = None;
        }
        if let Some(Connection {
            sender: Sender::Http1(sender),
            ..
        }) = &mut conn
            && sender.ready().await.is_err()
        {
            conn = None;
        }
        if conn.is_none() {
            conn = Some(client.XmuxConn.acquire().await?);
        }
        let data = if !batch.is_empty() {
            while batch.len() < max && !closed {
                let Ok(mut chunk) = rx.try_recv() else { break };
                let take = (max - batch.len()).min(chunk.len());
                batch.extend_from_slice(&chunk.split_to(take));
                if !chunk.is_empty() {
                    pending = chunk;
                    break;
                }
            }
            batch.split().freeze()
        } else {
            let mut data = pending.split_to(max.min(pending.len()));
            if data.len() < max && !rx.is_empty() {
                let mut merged = BytesMut::with_capacity(max.min(data.len() + 256 * 1024));
                merged.extend_from_slice(&data);
                while merged.len() < max {
                    let Ok(mut chunk) = rx.try_recv() else { break };
                    let take = (max - merged.len()).min(chunk.len());
                    merged.extend_from_slice(&chunk.split_to(take));
                    if !chunk.is_empty() {
                        pending = chunk;
                        break;
                    }
                }
                data = merged.freeze();
            }
            data
        };
        let req = {
            let conn = conn.as_ref().expect("connected upload");
            conn.request(cfg, id, Upload::Packet(seq, data))?
        };
        if cfg.interval_ms.min > 0 {
            next = Instant::now() + Duration::from_millis(cfg.interval_ms.sample() as u64);
        }
        conn.as_mut().expect("connected upload").post(req).await?;
        seq += 1;
    }
}

#[async_trait::async_trait]
impl crate::Dialer for Dialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let upload_ep = self.upload.clone();
        let mut upload_stream = None;
        let mut upload_connection = None;
        let mode = if upload_ep.data.cfg.mode == Mode::Auto {
            if matches!(
                upload_ep.data.base,
                BaseTransport::H3(_) | BaseTransport::Browser(_)
            ) {
                Mode::Packet
            } else {
                let stream = upload_ep.data.dial_stream(dest).await?;
                let reality = stream.raw_bypass_handle().is_some();
                let mode = if reality {
                    if self.download.is_some() {
                        Mode::Stream
                    } else {
                        Mode::One
                    }
                } else {
                    Mode::Packet
                };
                if self.download.is_none() {
                    upload_stream = Some(stream);
                } else if mode == Mode::Stream {
                    upload_connection = Some(upload_ep.data.connect_stream(stream, dest).await?);
                }
                mode
            }
        } else {
            upload_ep.data.cfg.mode
        };
        let id = upload_ep.data.cfg.session_id(mode);
        let (down_endpoint, target) = match &self.download {
            Some((down, target)) => (down.clone(), target),
            None => (upload_ep.clone(), dest),
        };
        let upload_client = upload_ep
            .get_client(dest, true)?
            .expect("xmux creates a client");
        let down_client = if self.download.is_some() {
            down_endpoint
                .get_client(target, true)?
                .expect("xmux creates a client")
        } else {
            upload_client.clone()
        };
        upload_client.AddRunning();
        let distinct_down = !Arc::ptr_eq(&upload_client, &down_client);
        if distinct_down {
            down_client.AddRunning();
        }
        let mut guard_clients = vec![upload_client.clone()];
        if distinct_down {
            guard_clients.push(down_client.clone());
        }
        let guard = PoolGuard(guard_clients);
        if mode == Mode::One {
            upload_client.DecrementLeftRequests();
        } else {
            down_client.DecrementLeftRequests();
            if mode == Mode::Stream {
                upload_client.DecrementLeftRequests();
            }
        }
        let mut download = if let Some(stream) = upload_stream {
            upload_ep.data.connect_stream(stream, target).await?
        } else {
            down_client.XmuxConn.acquire().await?
        };
        let (local, peer) = (download.local, download.peer);
        let (up_tx, up_rx) = mpsc::channel(32);
        let (down_tx, down_rx) = mpsc::channel(32);
        let driver = if id.is_empty() {
            let req = download.request(&down_endpoint.data.cfg, &id, Upload::Stream(up_rx))?;
            tokio::spawn(async move {
                if let Err(err) = download.receive(req, &down_tx).await {
                    let _ = down_tx.send(Err(io::Error::other(err))).await;
                }
            })
        } else {
            let req = download.request(&down_endpoint.data.cfg, &id, Upload::Downlink)?;
            let dest = dest.clone();
            let upload_endpoint = upload_ep.clone();
            let upload_client2 = upload_client.clone();
            tokio::spawn(async move {
                let result = {
                    let receive = download.receive(req, &down_tx);
                    tokio::pin!(receive);
                    tokio::select! {
                        res = &mut receive => res,
                        result = upload(&upload_endpoint, &dest, upload_client2, upload_connection, &id, mode, up_rx) => match result {
                            Err(err) => Err(err),
                            Ok(()) => receive.await,
                        },
                    }
                };
                if let Err(err) = result {
                    let _ = down_tx.send(Err(io::Error::other(err))).await;
                }
            })
        };
        Ok(split_stream(
            ReceiverStream::new(down_rx),
            up_tx,
            local,
            peer,
            None,
            Some(driver),
            Some(Box::new(guard)),
        ))
    }
}
