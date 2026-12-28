//! Transport selection and stream layering shared by inbounds and outbounds.
//!
//! Ordering mirrors Xray: a raw TCP (or mKCP) connection is wrapped in the
//! configured TLS/REALITY security, then in the selected stream protocol
//! (WebSocket, HTTPUpgrade, gRPC, XHTTP). Raw HTTP header obfuscation is
//! applied to the raw transport after TLS/REALITY, like the reference dialer.

use crate::{Dialer, Listener, SystemDialer};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use std::{future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use xray_common::{BoxedStream, Destination, Result, XrayError};
use xray_config::*;

const HANDSHAKE_CHANNEL: usize = 128;
const MAX_PENDING_HANDSHAKES: usize = 512;

fn normalize_network(name: &str) -> Result<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "raw" | "tcp" => Ok("raw"),
        "kcp" | "mkcp" => Ok("kcp"),
        "ws" | "websocket" => Ok("ws"),
        "httpupgrade" => Ok("httpupgrade"),
        "grpc" => Ok("grpc"),
        "xhttp" | "splithttp" => Ok("xhttp"),
        "hysteria" => Ok("hysteria"),
        "masque" => Ok("masque"),
        "xdrive" => Ok("xdrive"),
        other => Err(XrayError::Config(format!(
            "unsupported transport network: {other}"
        ))),
    }
}

fn tcp_masks(stream: &StreamConfig) -> Result<Vec<Mask>> {
    let Some(value) = stream.FinalMask.as_ref().filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let Some(value) = value.get("tcp").filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let masks: Vec<Mask> = serde_json::from_value(value.clone())
        .map_err(|error| XrayError::Config(format!("invalid finalmask.tcp: {error}")))?;
    crate::finalmask::tcp::ValidateTcpMasks(&masks)?;
    Ok(masks)
}

fn apply_tcp_masks_client(stream: BoxedStream, masks: &[Mask]) -> Result<BoxedStream> {
    if masks.is_empty() {
        Ok(stream)
    } else {
        crate::finalmask::tcp::ApplyTcpClient(stream, masks)
    }
}

fn apply_tcp_masks_server(stream: BoxedStream, masks: &[Mask]) -> Result<BoxedStream> {
    if masks.is_empty() {
        Ok(stream)
    } else {
        crate::finalmask::tcp::ApplyTcpServer(stream, masks)
    }
}

fn normalize_security(name: &str) -> Result<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "none" => Ok("none"),
        "tls" => Ok("tls"),
        "reality" => Ok("reality"),
        other => Err(XrayError::Config(format!(
            "unsupported transport security: {other}"
        ))),
    }
}

fn header_active(raw: &TCPConfig) -> bool {
    raw.HeaderConfig
        .as_ref()
        .is_some_and(|header| !header.Type.is_empty() && !header.Type.eq_ignore_ascii_case("none"))
}

fn validate_raw_header(raw: &TCPConfig) -> Result<()> {
    if !header_active(raw) {
        return Ok(());
    }
    let (a, _b) = tokio::io::duplex(1);
    let _ = crate::raw::wrap_http_header_client(Box::new(a), raw)?;
    let (a, _b) = tokio::io::duplex(1);
    let _ = crate::raw::wrap_http_header_server(Box::new(a), raw)?;
    Ok(())
}

fn short_id_valid(value: &str) -> bool {
    value.len() <= 16
        && value.len().is_multiple_of(2)
        && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn version_valid(value: &str) -> bool {
    value.is_empty()
        || (value.split('.').count() <= 3 && value.split('.').all(|p| p.parse::<u8>().is_ok()))
}

fn validate_reality_client(cfg: &REALITYConfig) -> Result<()> {
    let mut key = [0u8; 32];
    if URL_SAFE_NO_PAD.decode_slice(&cfg.PublicKey, &mut key) != Ok(32) {
        return Err(XrayError::Config(
            "invalid REALITY publicKey: expected 32 unpadded base64url bytes".into(),
        ));
    }
    if !short_id_valid(&cfg.ShortId) {
        return Err(XrayError::Config("invalid REALITY shortId".into()));
    }
    if !cfg.Mldsa65Verify.is_empty() {
        let mut verify = vec![0u8; 1952];
        if URL_SAFE_NO_PAD.decode_slice(&cfg.Mldsa65Verify, &mut verify) != Ok(1952) {
            return Err(XrayError::Config("invalid REALITY mldsa65Verify".into()));
        }
    }
    if !cfg.SpiderX.is_empty() && !cfg.SpiderX.starts_with('/') {
        return Err(XrayError::Config("invalid REALITY spiderX".into()));
    }
    Ok(())
}

fn validate_reality_server(cfg: &REALITYConfig) -> Result<()> {
    if cfg.Dest.is_empty() {
        return Err(XrayError::Config("REALITY server requires dest".into()));
    }
    let mut key = [0u8; 32];
    if URL_SAFE_NO_PAD.decode_slice(&cfg.PrivateKey, &mut key) != Ok(32) {
        return Err(XrayError::Config(
            "invalid REALITY privateKey: expected 32 unpadded base64url bytes".into(),
        ));
    }
    if cfg.ServerNames.is_empty() {
        return Err(XrayError::Config(
            "REALITY server requires serverNames".into(),
        ));
    }
    if cfg.ShortIds.is_empty() || !cfg.ShortIds.iter().all(|id| short_id_valid(id)) {
        return Err(XrayError::Config("invalid REALITY shortIds".into()));
    }
    if !cfg.Mldsa65Seed.is_empty() {
        let mut seed = [0u8; 32];
        if URL_SAFE_NO_PAD.decode_slice(&cfg.Mldsa65Seed, &mut seed) != Ok(32) {
            return Err(XrayError::Config("invalid REALITY mldsa65Seed".into()));
        }
    }
    for version in [&cfg.MinClientVer, &cfg.MaxClientVer] {
        if !version_valid(version) {
            return Err(XrayError::Config("invalid REALITY client version".into()));
        }
    }
    Ok(())
}

enum DialSecurity {
    None,
    Tls {
        client: crate::tls::TlsClient,
        vision: bool,
    },
    Reality(Box<REALITYConfig>),
}

fn tls_for_dialer(stream: &StreamConfig, network: &str) -> TLSConfig {
    let mut cfg = stream.TLSSettings.clone().unwrap_or_default();
    if cfg.ALPN.is_empty() {
        match network {
            "ws" | "httpupgrade" => cfg.ALPN.push("http/1.1".into()),
            "grpc" => cfg.ALPN.push("h2".into()),
            _ => {}
        }
    }
    cfg
}

fn tls_for_listener(stream: &StreamConfig, network: &str) -> TLSConfig {
    let mut cfg = stream.TLSSettings.clone().unwrap_or_default();
    if cfg.ALPN.is_empty() && network == "grpc" {
        cfg.ALPN.push("h2".into());
    }
    cfg
}

fn prepare_dial_security(stream: &StreamConfig, network: &str) -> Result<DialSecurity> {
    match normalize_security(&stream.Security)? {
        "none" => Ok(DialSecurity::None),
        "tls" => {
            let cfg = tls_for_dialer(stream, network);
            Ok(DialSecurity::Tls {
                client: crate::tls::TlsClient::new(&cfg)?,
                vision: network == "raw",
            })
        }
        "reality" => {
            let cfg = stream
                .REALITYSettings
                .clone()
                .ok_or_else(|| XrayError::Config("REALITY requires realitySettings".into()))?;
            validate_reality_client(&cfg)?;
            Ok(DialSecurity::Reality(Box::new(cfg)))
        }
        _ => unreachable!(),
    }
}

struct TcpDialer {
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
    masks: Arc<Vec<Mask>>,
}

impl TcpDialer {
    fn arc(
        base: Arc<dyn SystemDialer>,
        sockopt: Option<SocketConfig>,
        masks: Arc<Vec<Mask>>,
    ) -> Arc<dyn Dialer> {
        Arc::new(Self {
            base,
            sockopt,
            masks,
        })
    }
}

#[async_trait::async_trait]
impl Dialer for TcpDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let stream = self.base.DialTCP(dest, self.sockopt.as_ref()).await?;
        apply_tcp_masks_client(stream, &self.masks)
    }
}

/// Applies TCP masks across every socket dialed by a base dialer (used by XHTTP,
/// which owns its own raw-socket dialer and hides the dial from the factory).
struct MaskBaseDialer {
    base: Arc<dyn SystemDialer>,
    masks: Arc<Vec<Mask>>,
}

#[async_trait::async_trait]
impl SystemDialer for MaskBaseDialer {
    async fn DialTCP(
        &self,
        dest: &Destination,
        sockopt: Option<&SocketConfig>,
    ) -> Result<BoxedStream> {
        let stream = self.base.DialTCP(dest, sockopt).await?;
        apply_tcp_masks_client(stream, &self.masks)
    }

    async fn DialUDP(
        &self,
        dest: &Destination,
        sockopt: Option<&SocketConfig>,
    ) -> Result<tokio::net::UdpSocket> {
        self.base.DialUDP(dest, sockopt).await
    }
}

struct SecurityDialer {
    inner: Arc<dyn Dialer>,
    security: DialSecurity,
}

#[async_trait::async_trait]
impl Dialer for SecurityDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let stream = self.inner.Dial(dest).await?;
        match &self.security {
            DialSecurity::None => Ok(stream),
            DialSecurity::Tls { client, vision } => {
                let name = dest.Address.host();
                client.connect(stream, &name, *vision).await
            }
            DialSecurity::Reality(cfg) => crate::reality::UClient(stream, cfg).await,
        }
    }
}

fn wrap_security_dialer(inner: Arc<dyn Dialer>, security: DialSecurity) -> Arc<dyn Dialer> {
    match security {
        DialSecurity::None => inner,
        other => Arc::new(SecurityDialer {
            inner,
            security: other,
        }),
    }
}

struct HeaderDialer {
    inner: Arc<dyn Dialer>,
    cfg: TCPConfig,
}

#[async_trait::async_trait]
impl Dialer for HeaderDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let stream = self.inner.Dial(dest).await?;
        crate::raw::wrap_http_header_client(stream, &self.cfg)
    }
}

struct WsDialer {
    inner: Arc<dyn Dialer>,
    cfg: WebSocketConfig,
    tls: bool,
    server_name: String,
}

#[async_trait::async_trait]
impl Dialer for WsDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        if crate::browser_dialer::HasBrowserDialer() {
            let mut host = if self.cfg.Host.is_empty() {
                if self.server_name.is_empty() {
                    dest.Address.host().into_owned()
                } else {
                    self.server_name.clone()
                }
            } else {
                self.cfg.Host.clone()
            };
            if host.parse::<std::net::Ipv6Addr>().is_ok() {
                host = format!("[{host}]");
            }
            if !((!self.tls && dest.Port == 80) || (self.tls && dest.Port == 443)) {
                host = format!("{host}:{}", dest.Port);
            }
            let scheme = if self.tls { "wss" } else { "ws" };
            return crate::ws::DialBrowser(scheme, &host, &self.cfg).await;
        }
        let stream = self.inner.Dial(dest).await?;
        let host = dest.Address.host().into_owned();
        crate::ws::Dial(stream, &host, &self.cfg).await
    }
}

struct HttpUpgradeDialer {
    inner: Arc<dyn Dialer>,
    cfg: HttpUpgradeConfig,
}

#[async_trait::async_trait]
impl Dialer for HttpUpgradeDialer {
    async fn Dial(&self, dest: &Destination) -> Result<BoxedStream> {
        let stream = self.inner.Dial(dest).await?;
        let host = dest.Address.host().into_owned();
        crate::httpupgrade::Dial(stream, &host, &self.cfg).await
    }
}

fn build_xhttp_dialer(
    stream: &StreamConfig,
    base: Arc<dyn SystemDialer>,
    masks: Arc<Vec<Mask>>,
) -> Result<Arc<dyn Dialer>> {
    let base: Arc<dyn SystemDialer> = if masks.is_empty() {
        base
    } else {
        Arc::new(MaskBaseDialer { base, masks })
    };
    crate::splithttp::NewDialer(stream, base)
}

pub fn build_dialer(
    stream: Option<&StreamConfig>,
    base: Arc<dyn SystemDialer>,
) -> Result<Arc<dyn Dialer>> {
    let defaults = StreamConfig::default();
    let stream = stream.unwrap_or(&defaults);
    let network = normalize_network(&stream.Network)?;
    let sockopt = stream.SocketSettings.clone();
    let masks = Arc::new(tcp_masks(stream)?);
    match network {
        "raw" => {
            let tcp = TcpDialer::arc(base, sockopt, Arc::clone(&masks));
            let mut dialer = wrap_security_dialer(tcp, prepare_dial_security(stream, network)?);
            if let Some(raw) = stream.RAWSettings.as_ref().filter(|r| header_active(r)) {
                validate_raw_header(raw)?;
                dialer = Arc::new(HeaderDialer {
                    inner: dialer,
                    cfg: raw.clone(),
                });
            }
            Ok(dialer)
        }
        #[cfg(feature = "extra-transports")]
        "kcp" => {
            let mut cfg = stream.KCPSettings.clone().unwrap_or_default();
            if let Some(mask) = &stream.FinalMask {
                crate::kcp::apply_masks(&mut cfg, mask)?;
            }
            let kcp = crate::kcp::DialKCP(base, &cfg, sockopt)?;
            Ok(wrap_security_dialer(
                kcp,
                prepare_dial_security(stream, network)?,
            ))
        }
        "ws" => {
            let tcp = TcpDialer::arc(base, sockopt, Arc::clone(&masks));
            let security = prepare_dial_security(stream, network)?;
            let tls = !matches!(security, DialSecurity::None);
            let server_name = stream
                .TLSSettings
                .as_ref()
                .map(|tls| tls.ServerName.clone())
                .filter(|name| !name.is_empty())
                .or_else(|| {
                    stream
                        .REALITYSettings
                        .as_ref()
                        .and_then(|reality| reality.ServerNames.first().cloned())
                })
                .unwrap_or_default();
            let inner = wrap_security_dialer(tcp, security);
            Ok(Arc::new(WsDialer {
                inner,
                cfg: stream.WSSettings.clone().unwrap_or_default(),
                tls,
                server_name,
            }))
        }
        "httpupgrade" => {
            let tcp = TcpDialer::arc(base, sockopt, Arc::clone(&masks));
            let inner = wrap_security_dialer(tcp, prepare_dial_security(stream, network)?);
            Ok(Arc::new(HttpUpgradeDialer {
                inner,
                cfg: stream.HTTPUPGRADESettings.clone().unwrap_or_default(),
            }))
        }
        "grpc" => {
            let tcp = TcpDialer::arc(base, sockopt, Arc::clone(&masks));
            let inner = wrap_security_dialer(tcp, prepare_dial_security(stream, network)?);
            crate::grpc::NewDialer(inner, &stream.GRPCSettings.clone().unwrap_or_default())
        }
        "xhttp" => build_xhttp_dialer(stream, base, masks),
        "hysteria" => crate::hysteria::build_dialer(stream, base),
        "masque" => crate::masque::build_dialer(stream, base),
        #[cfg(feature = "extra-transports")]
        "xdrive" => crate::xdrive::build_dialer(stream, base),
        _ => Err(XrayError::Config(format!(
            "unsupported transport network: {network}"
        ))),
    }
}

enum ServerSecurity {
    Tls {
        server: crate::tls::TlsServer,
        vision: bool,
    },
    Reality(Box<REALITYConfig>),
}

impl ServerSecurity {
    async fn accept(&self, stream: BoxedStream) -> Result<BoxedStream> {
        match self {
            Self::Tls { server, vision } => server.accept(stream, *vision).await,
            Self::Reality(cfg) => crate::reality::Server(stream, cfg).await,
        }
    }
}

fn prepare_server_security(
    stream: &StreamConfig,
    network: &str,
) -> Result<Option<Arc<ServerSecurity>>> {
    match normalize_security(&stream.Security)? {
        "none" => Ok(None),
        "tls" => {
            let cfg = tls_for_listener(stream, network);
            Ok(Some(Arc::new(ServerSecurity::Tls {
                server: crate::tls::TlsServer::new(&cfg)?,
                vision: network == "raw",
            })))
        }
        "reality" => {
            let cfg = stream
                .REALITYSettings
                .clone()
                .ok_or_else(|| XrayError::Config("REALITY requires realitySettings".into()))?;
            validate_reality_server(&cfg)?;
            Ok(Some(Arc::new(ServerSecurity::Reality(Box::new(cfg)))))
        }
        _ => unreachable!(),
    }
}

fn listener_sockopt(stream: &StreamConfig, network: &str) -> Option<SocketConfig> {
    let mut sock = stream.SocketSettings.clone();
    let proxy_protocol = match network {
        "raw" => stream
            .RAWSettings
            .as_ref()
            .is_some_and(|r| r.AcceptProxyProtocol),
        "ws" => stream
            .WSSettings
            .as_ref()
            .is_some_and(|w| w.AcceptProxyProtocol),
        "httpupgrade" => stream
            .HTTPUPGRADESettings
            .as_ref()
            .is_some_and(|h| h.AcceptProxyProtocol),
        _ => false,
    };
    if proxy_protocol {
        sock.get_or_insert_with(SocketConfig::default)
            .AcceptProxyProtocol = true;
    }
    sock
}

type Accepted = (BoxedStream, SocketAddr);

struct MaskListener {
    inner: Box<dyn Listener>,
    masks: Arc<Vec<Mask>>,
    local: SocketAddr,
}

#[async_trait::async_trait]
impl Listener for MaskListener {
    async fn Accept(&self) -> Result<Accepted> {
        let (stream, peer) = self.inner.Accept().await?;
        let stream = apply_tcp_masks_server(stream, &self.masks)?;
        let source = stream.peer_addr().unwrap_or(peer);
        Ok((stream, source))
    }

    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }
}

async fn listen_tcp_with_masks(
    addr: SocketAddr,
    sockopt: Option<&SocketConfig>,
    masks: Arc<Vec<Mask>>,
) -> Result<Box<dyn Listener>> {
    let base = crate::raw::ListenTCP(addr, sockopt).await?;
    if masks.is_empty() {
        return Ok(base);
    }
    let local = base.Addr().unwrap_or(addr);
    Ok(Box::new(MaskListener {
        inner: base,
        masks,
        local,
    }))
}

struct HandshakeListener {
    local: SocketAddr,
    rx: Mutex<tokio::sync::mpsc::Receiver<Result<Accepted>>>,
    shutdown: CancellationToken,
    task: AbortOnDropHandle<()>,
}

impl HandshakeListener {
    fn spawn<F, Fut>(inner: Box<dyn Listener>, handler: F, local: SocketAddr) -> Self
    where
        F: Fn(BoxedStream, SocketAddr) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Accepted>> + Send + 'static,
    {
        let (tx, rx) = tokio::sync::mpsc::channel(HANDSHAKE_CHANNEL);
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            let inner = inner;
            let mut pending = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = token.cancelled() => break,
                    Some(joined) = pending.join_next(), if !pending.is_empty() => {
                        if let Err(error) = joined && !error.is_cancelled() {
                            tracing::debug!(%error, "transport handshake task failed");
                        }
                    }
                    accepted = inner.Accept(), if pending.len() < MAX_PENDING_HANDSHAKES => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let handler = handler.clone();
                                let tx = tx.clone();
                                let worker_token = token.clone();
                                pending.spawn(async move {
                                    let result = tokio::select! {
                                        biased;
                                        _ = worker_token.cancelled() => Err(XrayError::Closed),
                                        result = handler(stream, peer) => result,
                                    };
                                    match result {
                                        Ok(accepted) => {
                                            if tx.send(Ok(accepted)).await.is_err() {
                                                tracing::debug!("transport listener receiver closed");
                                            }
                                        }
                                        Err(error) => {
                                            tracing::debug!(%error, "transport handshake failed");
                                        }
                                    }
                                });
                            }
                            Err(XrayError::Closed) => break,
                            Err(error) => {
                                tracing::debug!(%error, "transport accept failed");
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    }
                }
            }
            token.cancel();
            pending.abort_all();
            while pending.join_next().await.is_some() {}
        });
        Self {
            local,
            rx: Mutex::new(rx),
            shutdown,
            task: AbortOnDropHandle::new(task),
        }
    }
}

impl Drop for HandshakeListener {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.task.abort();
    }
}

#[async_trait::async_trait]
impl Listener for HandshakeListener {
    async fn Accept(&self) -> Result<Accepted> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or(XrayError::Closed)?
    }

    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }
}

async fn build_secure_tcp_listener(
    addr: SocketAddr,
    stream: &StreamConfig,
    network: &str,
    masks: Arc<Vec<Mask>>,
) -> Result<Box<dyn Listener>> {
    let sockopt = listener_sockopt(stream, network);
    let base = listen_tcp_with_masks(addr, sockopt.as_ref(), masks).await?;
    let local = base.Addr().unwrap_or(addr);
    let Some(security) = prepare_server_security(stream, network)? else {
        return Ok(base);
    };
    Ok(Box::new(HandshakeListener::spawn(
        base,
        move |stream, peer| {
            let security = security.clone();
            async move {
                let stream = security.accept(stream).await?;
                let source = stream.peer_addr().unwrap_or(peer);
                Ok((stream, source))
            }
        },
        local,
    )))
}

pub async fn build_listener(
    addr: SocketAddr,
    stream: Option<&StreamConfig>,
) -> Result<Box<dyn Listener>> {
    let defaults = StreamConfig::default();
    let stream = stream.unwrap_or(&defaults);
    let network = normalize_network(&stream.Network)?;
    let masks = Arc::new(tcp_masks(stream)?);
    match network {
        "raw" => {
            let sockopt = listener_sockopt(stream, network);
            let base = listen_tcp_with_masks(addr, sockopt.as_ref(), Arc::clone(&masks)).await?;
            let local = base.Addr().unwrap_or(addr);
            let security = prepare_server_security(stream, network)?;
            let raw_header = stream
                .RAWSettings
                .as_ref()
                .filter(|r| header_active(r))
                .cloned()
                .map(|raw| {
                    validate_raw_header(&raw)?;
                    Ok::<_, XrayError>(raw)
                })
                .transpose()?;
            if security.is_none() && raw_header.is_none() {
                return Ok(base);
            }
            Ok(Box::new(HandshakeListener::spawn(
                base,
                move |stream, peer| {
                    let security = security.clone();
                    let raw_header = raw_header.clone();
                    async move {
                        let stream = match &security {
                            Some(security) => security.accept(stream).await?,
                            None => stream,
                        };
                        let stream = match &raw_header {
                            Some(raw) => crate::raw::wrap_http_header_server(stream, raw)?,
                            None => stream,
                        };
                        let source = stream.peer_addr().unwrap_or(peer);
                        Ok((stream, source))
                    }
                },
                local,
            )))
        }
        #[cfg(feature = "extra-transports")]
        "kcp" => {
            let mut cfg = stream.KCPSettings.clone().unwrap_or_default();
            if let Some(mask) = &stream.FinalMask {
                crate::kcp::apply_masks(&mut cfg, mask)?;
            }
            let base = crate::kcp::ListenKCP(addr, &cfg).await?;
            let local = base.Addr().unwrap_or(addr);
            let Some(security) = prepare_server_security(stream, network)? else {
                return Ok(base);
            };
            Ok(Box::new(HandshakeListener::spawn(
                base,
                move |stream, peer| {
                    let security = security.clone();
                    async move {
                        let stream = security.accept(stream).await?;
                        let source = stream.peer_addr().unwrap_or(peer);
                        Ok((stream, source))
                    }
                },
                local,
            )))
        }
        "ws" => {
            let sockopt = listener_sockopt(stream, network);
            let base = listen_tcp_with_masks(addr, sockopt.as_ref(), Arc::clone(&masks)).await?;
            let local = base.Addr().unwrap_or(addr);
            let security = prepare_server_security(stream, network)?;
            let cfg = stream.WSSettings.clone().unwrap_or_default();
            let trusted = sockopt
                .as_ref()
                .map(|s| s.TrustedXForwardedFor.clone())
                .unwrap_or_default();
            Ok(Box::new(HandshakeListener::spawn(
                base,
                move |stream, peer| {
                    let security = security.clone();
                    let cfg = cfg.clone();
                    let trusted = trusted.clone();
                    async move {
                        let stream = match &security {
                            Some(security) => security.accept(stream).await?,
                            None => stream,
                        };
                        let stream =
                            crate::ws::accept_ws_with_trusted_headers(stream, &cfg, &trusted)
                                .await?;
                        let source = stream.peer_addr().unwrap_or(peer);
                        Ok((stream, source))
                    }
                },
                local,
            )))
        }
        "httpupgrade" => {
            let sockopt = listener_sockopt(stream, network);
            let base = listen_tcp_with_masks(addr, sockopt.as_ref(), Arc::clone(&masks)).await?;
            let local = base.Addr().unwrap_or(addr);
            let security = prepare_server_security(stream, network)?;
            let cfg = stream.HTTPUPGRADESettings.clone().unwrap_or_default();
            let trusted = sockopt
                .as_ref()
                .map(|s| s.TrustedXForwardedFor.clone())
                .unwrap_or_default();
            Ok(Box::new(HandshakeListener::spawn(
                base,
                move |stream, peer| {
                    let security = security.clone();
                    let cfg = cfg.clone();
                    let trusted = trusted.clone();
                    async move {
                        let stream = match &security {
                            Some(security) => security.accept(stream).await?,
                            None => stream,
                        };
                        let stream = crate::httpupgrade::accept_httpupgrade_with_trusted_headers(
                            stream, &cfg, &trusted,
                        )
                        .await?;
                        let source = stream.peer_addr().unwrap_or(peer);
                        Ok((stream, source))
                    }
                },
                local,
            )))
        }
        "grpc" => {
            let inner = build_secure_tcp_listener(addr, stream, network, masks).await?;
            let cfg = stream.GRPCSettings.clone().unwrap_or_default();
            let sockopt = stream.SocketSettings.as_ref();
            crate::grpc::build_grpc_listener_with_sockopt(inner, &cfg, sockopt).await
        }
        "xhttp" => {
            let inner = if crate::splithttp::stream_requests_h3(stream) {
                None
            } else {
                Some(build_secure_tcp_listener(addr, stream, network, masks).await?)
            };
            crate::splithttp::ListenXH(addr, inner, stream).await
        }
        "hysteria" => crate::hysteria::build_listener(addr, stream).await,
        "masque" => crate::masque::build_listener(addr, stream).await,
        #[cfg(feature = "extra-transports")]
        "xdrive" => crate::xdrive::build_listener(addr, stream).await,
        _ => Err(XrayError::Config(format!(
            "unsupported transport network: {network}"
        ))),
    }
}

struct NeverDialer;

#[async_trait::async_trait]
impl SystemDialer for NeverDialer {
    async fn DialTCP(
        &self,
        _dest: &Destination,
        _sockopt: Option<&SocketConfig>,
    ) -> Result<BoxedStream> {
        Err(XrayError::Unsupported("validation dialer".into()))
    }

    async fn DialUDP(
        &self,
        _dest: &Destination,
        _sockopt: Option<&SocketConfig>,
    ) -> Result<tokio::net::UdpSocket> {
        Err(XrayError::Unsupported("validation dialer".into()))
    }
}

/// Compile a dialer configuration without touching the network.
pub fn validate_stream_dialer(stream: Option<&StreamConfig>) -> Result<()> {
    let _ = build_dialer(stream, Arc::new(NeverDialer))?;
    Ok(())
}

/// Compile a listener configuration without binding a socket.
pub fn validate_stream_listener(stream: Option<&StreamConfig>) -> Result<()> {
    let defaults = StreamConfig::default();
    let stream = stream.unwrap_or(&defaults);
    let network = normalize_network(&stream.Network)?;
    let _ = tcp_masks(stream)?;
    let _ = prepare_server_security(stream, network)?;
    if let Some(sockopt) = &stream.SocketSettings {
        for name in &sockopt.TrustedXForwardedFor {
            if http::HeaderName::from_bytes(name.as_bytes()).is_err() {
                return Err(XrayError::Config(format!(
                    "invalid trusted header name: {name}"
                )));
            }
        }
    }
    match network {
        "raw" => {
            if let Some(raw) = stream.RAWSettings.as_ref().filter(|r| header_active(r)) {
                validate_raw_header(raw)?;
            }
        }
        #[cfg(feature = "extra-transports")]
        "kcp" => {
            let mut cfg = stream.KCPSettings.clone().unwrap_or_default();
            if let Some(mask) = &stream.FinalMask {
                crate::kcp::apply_masks(&mut cfg, mask)?;
            }
            let base: Arc<dyn SystemDialer> = Arc::new(NeverDialer);
            let _ = crate::kcp::DialKCP(base, &cfg, None)?;
        }
        _ => {}
    }
    Ok(())
}

fn unix_local() -> SocketAddr {
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
}

struct UnixLock {
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
}

impl UnixLock {
    fn acquire(path: std::path::PathBuf) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .map_err(|error| {
                XrayError::Config(format!("failed to lock file: {}: {error}", path.display()))
            })?;
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: file owns a live file descriptor for the duration of this call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                let error = std::io::Error::last_os_error();
                drop(file);
                let _ = std::fs::remove_file(&path);
                return Err(XrayError::Config(format!(
                    "failed to lock file: {}: {error}",
                    path.display()
                )));
            }
        }
        Ok(Self {
            path,
            file: Some(file),
        })
    }
}

impl Drop for UnixLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(file) = &self.file {
            use std::os::fd::AsRawFd;
            // SAFETY: file owns a live file descriptor.
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        }
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

struct UnixCleanup {
    socket: Option<std::path::PathBuf>,
    lock: Option<UnixLock>,
}

impl Drop for UnixCleanup {
    fn drop(&mut self) {
        self.lock.take();
        if let Some(path) = self.socket.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

struct UnixBaseListener {
    listener: Option<tokio::net::UnixListener>,
    _cleanup: UnixCleanup,
    local: SocketAddr,
}

impl Drop for UnixBaseListener {
    fn drop(&mut self) {
        drop(self.listener.take());
    }
}

#[async_trait::async_trait]
impl Listener for UnixBaseListener {
    async fn Accept(&self) -> Result<Accepted> {
        let listener = self.listener.as_ref().ok_or(XrayError::Closed)?;
        let (stream, _) = listener.accept().await?;
        Ok((Box::new(stream), self.local))
    }

    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.local)
    }
}

fn parse_unix_listen(listen: &str) -> Result<(String, Option<u32>)> {
    if listen.trim().is_empty() {
        return Err(XrayError::Config("empty unix socket address".into()));
    }
    if listen.starts_with('@') {
        return Ok((listen.to_owned(), None));
    }
    let mut parts = listen.split(',');
    let address = parts.next().unwrap_or_default();
    let second = parts.next();
    if let Some(mode) = second
        && parts.next().is_none()
    {
        let perm = u32::from_str_radix(mode, 8)
            .map_err(|_| XrayError::Config(format!("failed to parse permission: {mode}")))?;
        return Ok((address.to_owned(), Some(perm)));
    }
    Ok((listen.to_owned(), None))
}

#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
fn abstract_socket_addr(path: &str) -> Result<std::os::unix::net::SocketAddr> {
    #[cfg(target_os = "android")]
    use std::os::android::net::SocketAddrExt;
    #[cfg(target_os = "linux")]
    use std::os::linux::net::SocketAddrExt;
    let mut bytes = path.strip_prefix('@').unwrap_or(path).as_bytes().to_vec();
    if bytes.is_empty() {
        return Err(XrayError::Config("empty abstract Unix socket name".into()));
    }
    if bytes.first() == Some(&b'@') {
        bytes.remove(0);
        const MAX_ABSTRACT: usize = 107;
        if bytes.len() > MAX_ABSTRACT {
            return Err(XrayError::Config(
                "abstract Unix socket name too long".into(),
            ));
        }
        bytes.resize(MAX_ABSTRACT, 0);
    }
    Ok(std::os::unix::net::SocketAddr::from_abstract_name(&bytes)?)
}

#[cfg(unix)]
fn bind_unix_listener(listen: &str) -> Result<(tokio::net::UnixListener, UnixCleanup)> {
    let (address, mode) = parse_unix_listen(listen)?;
    if address.starts_with('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let addr = abstract_socket_addr(&address)?;
            let listener = tokio::net::UnixListener::bind_addr(&addr.into())?;
            return Ok((
                listener,
                UnixCleanup {
                    socket: None,
                    lock: None,
                },
            ));
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            return Err(XrayError::Unsupported(
                "abstract Unix sockets on this platform".into(),
            ));
        }
    }
    let lock = UnixLock::acquire(std::path::PathBuf::from(format!("{address}.lock")))?;
    let listener = tokio::net::UnixListener::bind(&address)?;
    let cleanup = UnixCleanup {
        socket: Some(address.clone().into()),
        lock: Some(lock),
    };
    if let Some(perm) = mode {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) =
            std::fs::set_permissions(&address, std::fs::Permissions::from_mode(perm))
        {
            drop(listener);
            drop(cleanup);
            return Err(XrayError::Config(format!(
                "failed to set permission for {address}: {error}"
            )));
        }
    }
    Ok((listener, cleanup))
}

fn build_unix_base(
    listen: &str,
    masks: &Arc<Vec<Mask>>,
    local: SocketAddr,
) -> Result<Box<dyn Listener>> {
    #[cfg(unix)]
    {
        let (listener, cleanup) = bind_unix_listener(listen)?;
        let base: Box<dyn Listener> = Box::new(UnixBaseListener {
            listener: Some(listener),
            _cleanup: cleanup,
            local,
        });
        if masks.is_empty() {
            Ok(base)
        } else {
            Ok(Box::new(MaskListener {
                inner: base,
                masks: Arc::clone(masks),
                local,
            }))
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (listen, masks, local);
        Err(XrayError::Unsupported(
            "Unix sockets on this platform".into(),
        ))
    }
}

fn build_unix_secure_listener(
    listen: &str,
    stream: &StreamConfig,
    network: &str,
    masks: &Arc<Vec<Mask>>,
) -> Result<Box<dyn Listener>> {
    let local = unix_local();
    let base = build_unix_base(listen, masks, local)?;
    let Some(security) = prepare_server_security(stream, network)? else {
        return Ok(base);
    };
    Ok(Box::new(HandshakeListener::spawn(
        base,
        move |stream, peer| {
            let security = security.clone();
            async move {
                let stream = security.accept(stream).await?;
                let source = stream.peer_addr().unwrap_or(peer);
                Ok((stream, source))
            }
        },
        local,
    )))
}

/// Bind a Unix domain socket listener (filesystem, `@abstract`, optional
/// `,<octal-mode>` and `.lock` file) and layer the configured stream protocol.
pub async fn build_unix_listener(listen: &str, stream: &StreamConfig) -> Result<Box<dyn Listener>> {
    let network = normalize_network(&stream.Network)?;
    let masks = Arc::new(tcp_masks(stream)?);
    let local = unix_local();
    match network {
        "raw" => {
            let base = build_unix_base(listen, &masks, local)?;
            let security = prepare_server_security(stream, network)?;
            let raw_header = stream
                .RAWSettings
                .as_ref()
                .filter(|raw| header_active(raw))
                .cloned()
                .map(|raw| {
                    validate_raw_header(&raw)?;
                    Ok::<_, XrayError>(raw)
                })
                .transpose()?;
            if security.is_none() && raw_header.is_none() {
                return Ok(base);
            }
            Ok(Box::new(HandshakeListener::spawn(
                base,
                move |stream, peer| {
                    let security = security.clone();
                    let raw_header = raw_header.clone();
                    async move {
                        let stream = match &security {
                            Some(security) => security.accept(stream).await?,
                            None => stream,
                        };
                        let stream = match &raw_header {
                            Some(raw) => crate::raw::wrap_http_header_server(stream, raw)?,
                            None => stream,
                        };
                        let source = stream.peer_addr().unwrap_or(peer);
                        Ok((stream, source))
                    }
                },
                local,
            )))
        }
        "ws" => {
            let base = build_unix_base(listen, &masks, local)?;
            let security = prepare_server_security(stream, network)?;
            let cfg = stream.WSSettings.clone().unwrap_or_default();
            let trusted = listener_sockopt(stream, network)
                .map(|sock| sock.TrustedXForwardedFor)
                .unwrap_or_default();
            Ok(Box::new(HandshakeListener::spawn(
                base,
                move |stream, peer| {
                    let security = security.clone();
                    let cfg = cfg.clone();
                    let trusted = trusted.clone();
                    async move {
                        let stream = match &security {
                            Some(security) => security.accept(stream).await?,
                            None => stream,
                        };
                        let stream =
                            crate::ws::accept_ws_with_trusted_headers(stream, &cfg, &trusted)
                                .await?;
                        let source = stream.peer_addr().unwrap_or(peer);
                        Ok((stream, source))
                    }
                },
                local,
            )))
        }
        "httpupgrade" => {
            let base = build_unix_base(listen, &masks, local)?;
            let security = prepare_server_security(stream, network)?;
            let cfg = stream.HTTPUPGRADESettings.clone().unwrap_or_default();
            let trusted = listener_sockopt(stream, network)
                .map(|sock| sock.TrustedXForwardedFor)
                .unwrap_or_default();
            Ok(Box::new(HandshakeListener::spawn(
                base,
                move |stream, peer| {
                    let security = security.clone();
                    let cfg = cfg.clone();
                    let trusted = trusted.clone();
                    async move {
                        let stream = match &security {
                            Some(security) => security.accept(stream).await?,
                            None => stream,
                        };
                        let stream = crate::httpupgrade::accept_httpupgrade_with_trusted_headers(
                            stream, &cfg, &trusted,
                        )
                        .await?;
                        let source = stream.peer_addr().unwrap_or(peer);
                        Ok((stream, source))
                    }
                },
                local,
            )))
        }
        "grpc" => {
            let inner = build_unix_secure_listener(listen, stream, network, &masks)?;
            let cfg = stream.GRPCSettings.clone().unwrap_or_default();
            crate::grpc::build_grpc_listener_with_sockopt(
                inner,
                &cfg,
                stream.SocketSettings.as_ref(),
            )
            .await
        }
        "xhttp" => {
            if crate::splithttp::stream_requests_h3(stream) {
                return Err(XrayError::Unsupported("xhttp h3 over a Unix socket".into()));
            }
            let inner = build_unix_secure_listener(listen, stream, network, &masks)?;
            crate::splithttp::ListenXH(local, Some(inner), stream).await
        }
        other => Err(XrayError::Unsupported(format!(
            "transport network {other} over a Unix socket"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;

    struct Base;
    #[async_trait::async_trait]
    impl SystemDialer for Base {
        async fn DialTCP(
            &self,
            _dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<BoxedStream> {
            let (a, _b) = tokio::io::duplex(64);
            Ok(Box::new(a))
        }
        async fn DialUDP(
            &self,
            _dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<tokio::net::UdpSocket> {
            Err(XrayError::Unsupported("test".into()))
        }
    }

    #[test]
    fn raw_header_settings_are_validated() -> Result<()> {
        let raw: TCPConfig = serde_json::from_value(json!({
            "header": {"type": "http", "request": {"headers": {"Host": ["example.com"]}}}
        }))
        .unwrap();
        validate_raw_header(&raw)?;
        let bad: TCPConfig = serde_json::from_value(json!({"header": {"type": "bogus"}})).unwrap();
        assert!(validate_raw_header(&bad).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn tls_root_settings_compile() -> Result<()> {
        let stream: StreamConfig = serde_json::from_value(json!({
            "network": "raw",
            "security": "tls",
            "tlsSettings": {"serverName": "example.com"}
        }))
        .unwrap();
        let _dialer = build_dialer(Some(&stream), Arc::new(Base))?;
        Ok(())
    }

    #[tokio::test]
    async fn validate_listener_does_not_bind() -> Result<()> {
        let stream: StreamConfig = serde_json::from_value(json!({
            "network": "ws",
            "security": "tls",
            "wsSettings": {"path": "/ws"}
        }))
        .unwrap();
        validate_stream_listener(Some(&stream))?;
        let bad: StreamConfig =
            serde_json::from_value(json!({"network": "grpc", "security": "nope"})).unwrap();
        assert!(validate_stream_listener(Some(&bad)).is_err());
        Ok(())
    }

    #[test]
    fn finalmask_tcp_is_compiled_across_streams() -> Result<()> {
        for network in ["raw", "ws", "httpupgrade", "grpc", "xhttp", "kcp"] {
            let stream: StreamConfig = serde_json::from_value(json!({
                "network": network,
                "security": "none",
                "finalmask": {"tcp": [{"type": "proxy-protocol", "settings": {"version": 1}}]}
            }))
            .unwrap();
            validate_stream_dialer(Some(&stream))?;
            validate_stream_listener(Some(&stream))?;
        }
        let bad: StreamConfig = serde_json::from_value(json!({
            "network": "raw",
            "security": "none",
            "finalmask": {"tcp": [{"type": "bogus", "settings": {}}]}
        }))
        .unwrap();
        let error = validate_stream_dialer(Some(&bad)).unwrap_err();
        assert!(
            error.to_string().contains("unknown finalmask tcp type"),
            "{error}"
        );
        let error = validate_stream_listener(Some(&bad)).unwrap_err();
        assert!(
            error.to_string().contains("unknown finalmask tcp type"),
            "{error}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn xhttp_h3_listener_skips_tcp_bind() -> Result<()> {
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = occupied.local_addr()?;
        let stream: StreamConfig = serde_json::from_value(json!({
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"serverName": "localhost", "alpn": ["h3"]},
            "xhttpSettings": {"path": "/x"}
        }))
        .unwrap();
        let listener = build_listener(addr, Some(&stream)).await?;
        assert_eq!(listener.Addr()?.port(), addr.port());
        drop(listener);
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_binds_mode_and_cleans_up() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("in.sock");
        let listen = format!("{},600", path.display());
        let stream = StreamConfig::default();
        let listener = build_unix_listener(&listen, &stream).await?;
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let lock = dir.path().join("in.sock.lock");
        assert!(lock.exists());
        let mut client = tokio::net::UnixStream::connect(&path).await?;
        let (mut server, _) = listener.Accept().await?;
        tokio::io::AsyncWriteExt::write_all(&mut client, b"ping").await?;
        let mut buf = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut server, &mut buf).await?;
        assert_eq!(&buf, b"ping");
        tokio::io::AsyncWriteExt::write_all(&mut server, b"pong").await?;
        tokio::io::AsyncReadExt::read_exact(&mut client, &mut buf).await?;
        assert_eq!(&buf, b"pong");
        drop(listener);
        assert!(!path.exists());
        assert!(!lock.exists());
        Ok(())
    }

    #[tokio::test]
    async fn unix_listener_rejects_bad_mode() {
        let dir = tempfile::tempdir().unwrap();
        let listen = format!("{},nope", dir.path().join("bad.sock").display());
        let stream = StreamConfig::default();
        assert!(build_unix_listener(&listen, &stream).await.is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unix_listener_ws_roundtrip_and_abstract_socket() -> Result<()> {
        use std::os::linux::net::SocketAddrExt;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("ws.sock");
        let stream: StreamConfig = serde_json::from_value(json!({
            "network": "ws",
            "wsSettings": {"path": "/ws"}
        }))
        .unwrap();
        let listener = build_unix_listener(&path.to_string_lossy(), &stream).await?;
        let raw = tokio::net::UnixStream::connect(&path).await?;
        let ws_cfg = stream.WSSettings.clone().unwrap();
        let mut client = crate::ws::Dial(Box::new(raw), "localhost", &ws_cfg).await?;
        let (mut server, _) = listener.Accept().await?;
        tokio::io::AsyncWriteExt::write_all(&mut client, b"hi").await?;
        tokio::io::AsyncWriteExt::flush(&mut client).await?;
        let mut buf = [0u8; 2];
        tokio::io::AsyncReadExt::read_exact(&mut server, &mut buf).await?;
        assert_eq!(&buf, b"hi");
        drop(listener);

        let name = format!("xray-rs-test-{}", std::process::id());
        let listen = format!("@{name}");
        let abstract_stream = StreamConfig::default();
        let listener = build_unix_listener(&listen, &abstract_stream).await?;
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
        let client = std::os::unix::net::UnixStream::connect_addr(&addr)?;
        client.set_nonblocking(true)?;
        let _client = tokio::net::UnixStream::from_std(client)?;
        let (_server, _) = listener.Accept().await?;
        drop(listener);
        Ok(())
    }

    #[test]
    fn xhttp_download_compiles_without_dialing() -> Result<()> {
        let stream: StreamConfig = serde_json::from_value(json!({
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {"serverName": "example.com"},
            "xhttpSettings": {
                "path": "/x",
                "downloadSettings": {
                    "address": "download.example.com",
                    "port": 443,
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": {"serverName": "download.example.com"},
                    "xhttpSettings": {"path": "/d"}
                }
            }
        }))
        .unwrap();
        let _ = build_dialer(Some(&stream), Arc::new(Base))?;
        Ok(())
    }
}
