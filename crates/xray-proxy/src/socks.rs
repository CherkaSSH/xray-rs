//! SOCKS4, SOCKS4a and SOCKS5, with HTTP on the same inbound socket.

use crate::{
    Dispatcher, InboundHandler, OutboundHandler, ProxyBuildContext, SessionContext, http, serve,
};
use async_trait::async_trait;
use bytes::Bytes;
use rand::seq::SliceRandom;
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::Mutex,
    time::{Instant, timeout, timeout_at},
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address,
    AddressFamily::SocksStyle,
    BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::{AccessMessage, AccessStatus, RecordAccess, RecordGeneral, Severity},
    prefixed,
};
use xray_config::{
    InboundDetourConfig, OutboundDetourConfig, PasswordAccount, SocketConfig, SocksClientConfig,
    SocksServerConfig,
};
use xray_transport::{Dialer, SystemDialer, build_dialer};

const HANDSHAKE: Duration = Duration::from_secs(60);
const UDP_IDLE: Duration = Duration::from_secs(300);
const CONNECT: u8 = 1;
const ASSOCIATE: u8 = 3;
const NO_AUTH: u8 = 0;
const PASSWORD: u8 = 2;

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/socks",
        content,
    );
}

fn error_reason(error: &XrayError) -> String {
    match error {
        XrayError::Auth(message)
        | XrayError::Protocol(message)
        | XrayError::Config(message)
        | XrayError::Routing(message)
        | XrayError::Dns(message)
        | XrayError::Tls(message)
        | XrayError::Unsupported(message) => message.clone(),
        XrayError::Io(error) => error.to_string(),
        XrayError::Timeout => "timeout".into(),
        XrayError::Closed => "closed".into(),
    }
}

fn reject(source: SocketAddr, reason: &str, email: &str) {
    RecordAccess(AccessMessage {
        From: source.to_string(),
        To: String::new(),
        Status: AccessStatus::Rejected,
        Reason: reason.to_owned(),
        Email: email.to_owned(),
        Detour: String::new(),
    });
}

struct Inbound {
    cfg: InboundDetourConfig,
    server: Arc<Server>,
}

struct Server {
    http: http::Server,
    udp: bool,
    bind_ip: Option<IpAddr>,
}

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    let settings: SocksServerConfig = cfg.settings_as()?;
    let accounts = match settings.AuthMethod.as_str() {
        "" | "noauth" => Vec::new(),
        "password" if !settings.Accounts.is_empty() => settings.Accounts,
        _ => {
            return Err(XrayError::Config(
                "invalid SOCKS authentication settings".into(),
            ));
        }
    };
    let bind_ip = if settings.Host.is_empty() {
        None
    } else {
        Some(
            settings
                .Host
                .trim_matches(['[', ']'])
                .parse()
                .map_err(|_| XrayError::Config("invalid SOCKS UDP bind IP".into()))?,
        )
    };
    Ok(Arc::new(Inbound {
        cfg: cfg.clone(),
        server: Arc::new(Server {
            http: http::Server::new(cfg.Tag.clone(), settings.UserLevel, accounts, false),
            udp: settings.UDP,
            bind_ip,
        }),
    }))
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
        let server = self.server.clone();
        serve::serve_tcp(&self.cfg, cancel, move |stream, source| {
            let server = server.clone();
            let dispatcher = dispatcher.clone();
            async move { server.handle(stream, source, dispatcher).await }
        })
        .await
    }
}

enum Request {
    Connect(Box<SessionContext>),
    Associate {
        socket: UdpSocket,
        expected: SocketAddr,
        user: Option<String>,
    },
    Http(u8),
}

impl Server {
    async fn handle(
        &self,
        mut stream: BoxedStream,
        source: SocketAddr,
        dispatcher: Arc<dyn Dispatcher>,
    ) -> Result<()> {
        let request = match timeout(HANDSHAKE, Box::pin(self.handshake(&mut stream, source))).await
        {
            Ok(Ok(request)) => request,
            Ok(Err(error)) => {
                if !matches!(error, XrayError::Closed) {
                    let reason = error_reason(&error);
                    reject(source, &reason, "");
                    log_general(Severity::Info, &format!("connection ends: {reason}"));
                }
                return Err(error);
            }
            Err(_) => {
                reject(source, "timeout", "");
                log_general(Severity::Info, "connection ends: timeout");
                return Err(XrayError::Timeout);
            }
        };
        match request {
            Request::Http(first) => {
                // The HTTP handler applies its own per-request header timeout.
                serve::handshake_complete();
                Box::pin(self.http.handle(
                    prefixed(stream, Bytes::copy_from_slice(&[first])),
                    source,
                    dispatcher,
                ))
                .await
            }
            Request::Connect(ctx) => {
                if xray_common::log::IsSeverityEnabled(Severity::Info) {
                    log_general(
                        Severity::Info,
                        &format!("TCP Connect request to {}", ctx.destination),
                    );
                }
                serve::handshake_complete();
                dispatcher.dispatch_tcp(*ctx, stream).await
            }
            Request::Associate {
                socket,
                expected,
                user,
            } => {
                serve::handshake_complete();
                Box::pin(async move {
                    // The lifetime of the control connection bounds the association, even
                    // before the client has sent its first UDP datagram.
                    let session = async {
                        let mut link = DatagramLink::new(socket, None);
                        let (peer, first) = timeout(UDP_IDLE, link.receive(expected))
                            .await
                            .map_err(|_| XrayError::Timeout)??;
                        link.socket.connect(peer).await?;
                        if xray_common::log::IsSeverityEnabled(Severity::Info) {
                            log_general(
                                Severity::Info,
                                &format!("client UDP connection from {peer}"),
                            );
                        }
                        if xray_common::log::IsSeverityEnabled(Severity::Debug) {
                            log_general(
                                Severity::Debug,
                                &format!(
                                    "send packet to {} with {} bytes",
                                    first.destination,
                                    first.payload.len()
                                ),
                            );
                        }
                        let mut ctx = self.http.context(peer, first.destination.clone(), user);
                        ctx.local = Some(link.socket.local_addr()?);
                        link.first = Some(first);
                        dispatcher.dispatch_udp(ctx, Box::new(link)).await
                    };
                    tokio::select! {
                        result = session => result,
                        result = control_closed(&mut stream) => result,
                    }
                })
                .await
            }
        }
    }

    async fn handshake(&self, stream: &mut BoxedStream, source: SocketAddr) -> Result<Request> {
        let first = match stream.read_u8().await {
            Ok(first) => first,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                ) =>
            {
                log_general(
                    Severity::Info,
                    "Connection closed immediately, likely health check connection",
                );
                return Err(XrayError::Closed);
            }
            Err(error) => return Err(error.into()),
        };
        match first {
            4 => {
                let request = self.socks4(stream).await;
                let status = if request.is_ok() { 90 } else { 91 };
                send(stream, &[0, status, 0, 0, 0, 0, 0, 0]).await?;
                Ok(Request::Connect(Box::new(
                    self.http.context(source, request?, None),
                )))
            }
            5 => self.socks5(stream, source).await,
            byte => {
                log_general(
                    Severity::Debug,
                    "Not Socks request, try to parse as HTTP request",
                );
                Ok(Request::Http(byte))
            }
        }
    }

    async fn socks4(&self, stream: &mut BoxedStream) -> Result<Destination> {
        if self.http.requires_auth() {
            return Err(XrayError::Auth(
                "socks 4 is not allowed when auth is required.".into(),
            ));
        }
        if stream.read_u8().await? != CONNECT {
            return Err(XrayError::Protocol("unsupported command".into()));
        }
        let port = stream.read_u16().await?;
        let ip = Ipv4Addr::from(stream.read_u32().await?);
        read_until_null(stream).await?; // USERID, ignored by the inbound
        let address = if ip.octets()[0] == 0 {
            let name = read_until_null(stream).await?;
            std::str::from_utf8(&name)
                .map_err(|_| XrayError::Protocol("invalid SOCKS4a domain".into()))?
                .parse()?
        } else {
            Address::IPv4(ip)
        };
        Ok(Destination {
            Address: address,
            Port: port,
            Network: Network::TCP,
        })
    }

    async fn authenticate(&self, stream: &mut BoxedStream) -> Result<Option<String>> {
        let count = usize::from(stream.read_u8().await?);
        let mut methods = [0; 255];
        stream.read_exact(&mut methods[..count]).await?;
        let method = if self.http.requires_auth() {
            PASSWORD
        } else {
            NO_AUTH
        };
        if !methods[..count].contains(&method) {
            send(stream, &[5, 0xff]).await?;
            return Err(XrayError::Auth("no matching auth method".into()));
        }
        send(stream, &[5, method]).await?;
        if method == NO_AUTH {
            return Ok(None);
        }
        let (user, pass) = read_credentials(stream).await?;
        if !self.http.valid_account(&user, &pass) {
            send(stream, &[1, 0xff]).await?;
            return Err(XrayError::Auth("invalid username or password".into()));
        }
        send(stream, &[1, 0]).await?;
        Ok(Some(user))
    }

    async fn socks5(&self, stream: &mut BoxedStream, source: SocketAddr) -> Result<Request> {
        let user = self.authenticate(stream).await?;
        let mut header = [0; 3];
        stream.read_exact(&mut header).await?;
        let unspecified = SocketAddr::from(([0; 4], 0));
        let network = match header {
            // As in Xray, treat Tor's RESOLVE and RESOLVE_PTR like CONNECT.
            [5, CONNECT | 0xf0 | 0xf1, 0] => Network::TCP,
            [5, ASSOCIATE, 0] if self.udp => Network::UDP,
            _ => {
                reply(stream, 7, unspecified).await?;
                return Err(XrayError::Protocol("unknown command".into()));
            }
        };
        let dest = match Destination::read_from(stream, SocksStyle, network).await {
            Ok(dest) => dest,
            Err(err) => {
                reply(stream, 8, unspecified).await?;
                return Err(err);
            }
        };
        let local = stream.local_addr().unwrap_or(unspecified);
        if network == Network::TCP {
            reply(stream, 0, local).await?;
            return Ok(Request::Connect(Box::new(
                self.http.context(source, dest, user),
            )));
        }
        // v26 binds a private ephemeral port for each association, not the
        // SOCKS listener's port. An unspecified source means learn its port.
        let bind = self.bind_ip.unwrap_or(local.ip()).to_canonical();
        let socket = match UdpSocket::bind(SocketAddr::new(bind, 0)).await {
            Ok(socket) => socket,
            Err(err) => {
                reply(stream, 1, unspecified).await?;
                return Err(err.into());
            }
        };
        let expected = dest
            .socket_addr()
            .filter(|addr| !addr.ip().is_unspecified())
            .unwrap_or_else(|| SocketAddr::new(source.ip().to_canonical(), 0));
        reply(stream, 0, socket.local_addr()?).await?;
        Ok(Request::Associate {
            socket,
            expected,
            user,
        })
    }
}

async fn read_until_null(reader: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut field = Vec::new();
    for _ in 0..8192 {
        let byte = reader.read_u8().await?;
        if byte == 0 {
            return Ok(field);
        }
        field.push(byte);
    }
    Err(XrayError::Protocol("unterminated SOCKS4 field".into()))
}

async fn read_credentials(reader: &mut (impl AsyncRead + Unpin)) -> Result<(String, Vec<u8>)> {
    // Xray's reader accepts the SOCKS version as well as RFC 1929 version 1.
    let _version = reader.read_u8().await?;
    let mut user = vec![0; usize::from(reader.read_u8().await?)];
    reader.read_exact(&mut user).await?;
    let mut pass = vec![0; usize::from(reader.read_u8().await?)];
    reader.read_exact(&mut pass).await?;
    Ok((
        String::from_utf8(user).map_err(|_| XrayError::Auth("invalid SOCKS username".into()))?,
        pass,
    ))
}

async fn send(stream: &mut BoxedStream, bytes: &[u8]) -> Result<()> {
    stream.write_all(bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn reply(stream: &mut BoxedStream, status: u8, bound: SocketAddr) -> Result<()> {
    let mut buf = vec![5, status, 0];
    Destination::from_socket(Network::TCP, bound).encode(SocksStyle, &mut buf)?;
    send(stream, &buf).await
}

async fn control_closed(stream: &mut BoxedStream) -> Result<()> {
    tokio::io::copy(stream, &mut tokio::io::sink()).await?;
    Ok(())
}

fn encode_udp(packet: &UdpPacket, buf: &mut Vec<u8>) -> Result<()> {
    buf.clear();
    buf.extend_from_slice(&[0; 3]);
    packet.destination.encode(SocksStyle, buf)?;
    buf.extend_from_slice(&packet.payload);
    Ok(())
}

async fn decode_udp(mut data: &[u8], peer: SocketAddr) -> Result<UdpPacket> {
    data = data
        .strip_prefix(&[0, 0, 0])
        .ok_or_else(|| XrayError::Protocol("invalid or fragmented SOCKS datagram".into()))?;
    let destination = Destination::read_from(&mut data, SocksStyle, Network::UDP).await?;
    if destination.Port == 0 || data.is_empty() {
        return Err(XrayError::Protocol(
            "empty SOCKS datagram or destination".into(),
        ));
    }
    Ok(UdpPacket {
        destination,
        payload: Bytes::copy_from_slice(data),
        source: Some(peer),
    })
}

struct DatagramLink {
    socket: UdpSocket,
    // The client owns the control channel; the server watches it in handle().
    control: Option<Mutex<BoxedStream>>,
    first: Option<UdpPacket>,
    input: Vec<u8>,
    output: Vec<u8>,
    deadline: Instant,
}

impl DatagramLink {
    fn new(socket: UdpSocket, control: Option<BoxedStream>) -> Self {
        Self {
            socket,
            control: control.map(Mutex::new),
            first: None,
            input: vec![0; 65535],
            output: Vec::new(),
            deadline: Instant::now() + UDP_IDLE,
        }
    }

    fn touch(&mut self) {
        self.deadline = Instant::now() + UDP_IDLE;
    }

    async fn receive(&mut self, expected: SocketAddr) -> Result<(SocketAddr, UdpPacket)> {
        loop {
            let (len, peer) = self.socket.recv_from(&mut self.input).await?;
            if peer.ip().to_canonical() != expected.ip().to_canonical()
                || (expected.port() != 0 && peer.port() != expected.port())
            {
                continue;
            }
            if let Ok(packet) = decode_udp(&self.input[..len], peer).await {
                self.touch();
                return Ok((peer, packet));
            }
        }
    }
}

#[async_trait]
impl PacketConn for DatagramLink {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if let Some(packet) = self.first.take() {
            self.touch();
            return Ok(packet);
        }
        // Both directions use connected sockets after the first packet. Check
        // recv_from's address too, since earlier datagrams may already be queued.
        let peer = self.socket.peer_addr()?;
        if let Some(control) = &mut self.control {
            tokio::select! {
                result = control_closed(control.get_mut()) => {
                    result?;
                    return Err(XrayError::Closed);
                }
                result = self.socket.recv(&mut self.input) => {
                    let packet = decode_udp(&self.input[..result?], peer).await?;
                    return Ok(packet);
                }
            }
        }
        let deadline = self.deadline;
        let (_, packet) = timeout_at(deadline, self.receive(peer))
            .await
            .map_err(|_| XrayError::Timeout)??;
        Ok(packet)
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        log_general(
            Severity::Debug,
            &format!(
                "send packet to {} with {} bytes",
                pkt.destination,
                pkt.payload.len()
            ),
        );
        encode_udp(&pkt, &mut self.output)?;
        self.socket.send(&self.output).await?;
        self.touch();
        Ok(())
    }

    async fn close(&mut self) -> Result<()> {
        if let Some(stream) = self.control.take() {
            stream.into_inner().shutdown().await?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Version {
    V4,
    V4a,
    V5,
}

struct Remote {
    server: Destination,
    version: Version,
    credentials: Vec<u8>,
}

struct Outbound {
    tag: String,
    remotes: Vec<Remote>,
    transport: Arc<dyn Dialer>,
    base: Arc<dyn SystemDialer>,
    sockopt: Option<SocketConfig>,
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    let settings: SocksClientConfig = cfg.settings_as()?;
    // The official flat client defaults to v5. An explicit version also
    // permits connecting to SOCKS4 and SOCKS4a servers.
    let version = match cfg.Settings.get("version") {
        None => Version::V5,
        Some(v) if v == "5" || v == 5 => Version::V5,
        Some(v) if v == "4" || v == 4 => Version::V4,
        Some(v) if v == "4a" => Version::V4a,
        _ => return Err(XrayError::Config("invalid SOCKS version".into())),
    };
    let mut remotes = Vec::new();
    for endpoint in settings.endpoints() {
        let server = Destination {
            Network: Network::TCP,
            Address: endpoint.Address.parse()?,
            Port: endpoint.Port,
        };
        for account in endpoint.accounts() {
            remotes.push(Remote {
                server: server.clone(),
                version,
                credentials: credentials(version, account)?,
            });
        }
    }
    Ok(Arc::new(Outbound {
        tag: cfg.Tag.clone(),
        remotes,
        transport: build_dialer(cfg.StreamSetting.as_ref(), ctx.base_dialer.clone())?,
        base: ctx.base_dialer.clone(),
        sockopt: cfg
            .StreamSetting
            .as_ref()
            .and_then(|s| s.SocketSettings.clone()),
    }))
}

fn credentials(version: Version, account: &PasswordAccount) -> Result<Vec<u8>> {
    let user = account.Username.as_bytes();
    let pass = account.Password.as_bytes();
    if !matches!(version, Version::V5) {
        if user.contains(&0) || !pass.is_empty() {
            return Err(XrayError::Config(
                "SOCKS4 requires a NUL-free user ID and no password".into(),
            ));
        }
        return Ok(user.to_vec());
    }
    if user.is_empty() {
        return Ok(Vec::new());
    }
    let len = |s: &[u8]| {
        u8::try_from(s.len())
            .map_err(|_| XrayError::Config("SOCKS credential exceeds 255 bytes".into()))
    };
    let mut buf = Vec::with_capacity(user.len() + pass.len() + 3);
    buf.extend_from_slice(&[1, len(user)?]);
    buf.extend_from_slice(user);
    buf.push(len(pass)?);
    buf.extend_from_slice(pass);
    Ok(buf)
}

impl Remote {
    async fn handshake(
        &self,
        stream: &mut BoxedStream,
        target: &Destination,
    ) -> Result<Destination> {
        if !matches!(self.version, Version::V5) {
            return self.connect4(stream, target).await;
        }
        let method = if self.credentials.is_empty() {
            NO_AUTH
        } else {
            PASSWORD
        };
        send(stream, &[5, 1, method]).await?;
        let mut status = [0; 2];
        stream.read_exact(&mut status).await?;
        if status != [5, method] {
            return Err(XrayError::Auth(
                "SOCKS server refused authentication method".into(),
            ));
        }
        if method == PASSWORD {
            send(stream, &self.credentials).await?;
            stream.read_exact(&mut status).await?;
            if status != [1, 0] {
                return Err(XrayError::Auth("SOCKS server rejected credentials".into()));
            }
        }
        if target.Network == Network::UDP {
            send(stream, &[5, ASSOCIATE, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        } else {
            let mut request = vec![5, CONNECT, 0];
            target.encode(SocksStyle, &mut request)?;
            send(stream, &request).await?;
        }
        let mut response = [0; 3];
        stream.read_exact(&mut response).await?;
        if response != [5, 0, 0] {
            return Err(XrayError::Protocol(format!(
                "SOCKS5 request rejected, status {}",
                response[1]
            )));
        }
        Destination::read_from(stream, SocksStyle, target.Network).await
    }

    async fn connect4(
        &self,
        stream: &mut BoxedStream,
        target: &Destination,
    ) -> Result<Destination> {
        if target.Network != Network::TCP {
            return Err(XrayError::Unsupported(
                "SOCKS4 has no UDP association".into(),
            ));
        }
        let (ip, domain) = match &target.Address {
            Address::IPv4(ip) => (ip.octets(), None),
            Address::Domain(name) if matches!(self.version, Version::V4a) => {
                ([0, 0, 0, 1], Some(name))
            }
            Address::Domain(name) => {
                let ip = tokio::net::lookup_host((name.as_str(), target.Port))
                    .await?
                    .find_map(|addr| match addr.ip() {
                        IpAddr::V4(ip) => Some(ip),
                        _ => None,
                    })
                    .ok_or_else(|| XrayError::Dns("no IPv4 address for SOCKS4".into()))?;
                (ip.octets(), None)
            }
            Address::IPv6(_) => {
                return Err(XrayError::Unsupported("SOCKS4 cannot carry IPv6".into()));
            }
        };
        let mut request = vec![4, CONNECT];
        request.extend_from_slice(&target.Port.to_be_bytes());
        request.extend_from_slice(&ip);
        request.extend_from_slice(&self.credentials);
        request.push(0);
        if let Some(name) = domain {
            request.extend_from_slice(name.as_bytes());
            request.push(0);
        }
        send(stream, &request).await?;
        let mut response = [0; 8];
        stream.read_exact(&mut response).await?;
        if response[..2] != [0, 90] {
            return Err(XrayError::Protocol(format!(
                "SOCKS4 request rejected, status {}",
                response[1]
            )));
        }
        Ok(Destination {
            Network: Network::TCP,
            Address: Address::IPv4(Ipv4Addr::new(
                response[4],
                response[5],
                response[6],
                response[7],
            )),
            Port: u16::from_be_bytes([response[2], response[3]]),
        })
    }
}

impl Outbound {
    async fn connect(&self, target: &Destination) -> Result<(BoxedStream, Destination)> {
        let server = self
            .remotes
            .choose(&mut rand::thread_rng())
            .ok_or_else(|| XrayError::Config("missing SOCKS server".into()))?;
        let mut stream = self.transport.Dial(&server.server).await?;
        let mut bound = timeout(HANDSHAKE, server.handshake(&mut stream, target))
            .await
            .map_err(|_| XrayError::Timeout)??;
        if target.Network == Network::UDP
            && bound.Address.IP().is_some_and(|ip| ip.is_unspecified())
        {
            bound.Address = server.server.Address.clone();
        }
        Ok((stream, bound))
    }
}

#[async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        Ok(self.connect(dest).await?.0)
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let (control, bound) = self.connect(dest).await?;
        let socket = self.base.DialUDP(&bound, self.sockopt.as_ref()).await?;
        Ok(Box::new(DatagramLink::new(socket, Some(control))))
    }
}

#[cfg(test)]
pub(crate) mod test_log {
    use std::{
        future::Future,
        sync::{Arc, Mutex},
    };
    use xray_common::log::{
        AccessMessage, ClearHandler, GeneralMessage, Handler, Message, RegisterHandler, Severity,
    };

    #[derive(Default)]
    pub(crate) struct Captured {
        pub(crate) general: Vec<GeneralMessage>,
        pub(crate) access: Vec<AccessMessage>,
    }

    struct CaptureHandler(Arc<Mutex<Captured>>);

    impl Handler for CaptureHandler {
        fn Handle(&self, msg: &dyn Message) {
            let Some(any) = msg.as_any() else {
                return;
            };
            let mut captured = self.0.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(access) = any.downcast_ref::<AccessMessage>() {
                captured.access.push(access.clone());
            } else if let Some(general) = any.downcast_ref::<GeneralMessage>() {
                captured.general.push(general.clone());
            }
        }

        fn Severity(&self) -> Severity {
            Severity::Debug
        }
    }

    pub(crate) struct NoReverse;

    #[async_trait::async_trait]
    impl crate::ReverseRegistry for NoReverse {
        async fn register_portal_session(
            &self,
            _: &str,
            _: tokio::sync::mpsc::Sender<(crate::Destination, crate::BoxedStream)>,
        ) -> crate::Result<()> {
            Err(crate::XrayError::Unsupported("test".into()))
        }

        async fn dial_portal(
            &self,
            _: &str,
            _: crate::Destination,
        ) -> crate::Result<crate::BoxedStream> {
            Err(crate::XrayError::Unsupported("test".into()))
        }
    }

    pub(crate) struct NoDispatcher;

    #[async_trait::async_trait]
    impl crate::Dispatcher for NoDispatcher {
        async fn dispatch_tcp(
            &self,
            _: crate::SessionContext,
            _: crate::BoxedStream,
        ) -> crate::Result<()> {
            Err(crate::XrayError::Unsupported("test".into()))
        }

        async fn dispatch_udp(
            &self,
            _: crate::SessionContext,
            _: Box<dyn crate::PacketConn>,
        ) -> crate::Result<()> {
            Err(crate::XrayError::Unsupported("test".into()))
        }

        async fn dial_outbound_tcp(
            &self,
            _: &str,
            _: &crate::Destination,
        ) -> crate::Result<crate::BoxedStream> {
            Err(crate::XrayError::Unsupported("test".into()))
        }

        async fn dial_outbound_udp(
            &self,
            _: &str,
            _: &crate::Destination,
        ) -> crate::Result<Box<dyn crate::PacketConn>> {
            Err(crate::XrayError::Unsupported("test".into()))
        }

        fn dns(&self) -> Option<Arc<dyn crate::DnsLookup>> {
            None
        }

        fn reverse(&self) -> Arc<dyn crate::ReverseRegistry> {
            Arc::new(NoReverse)
        }
    }

    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    pub(crate) async fn capture<F: Future>(future: F) -> (F::Output, Captured) {
        let _guard = LOCK.lock().await;
        let captured = Arc::new(Mutex::new(Captured::default()));
        RegisterHandler(Arc::new(CaptureHandler(captured.clone())));
        let output = future.await;
        ClearHandler();
        let captured = std::mem::take(&mut *captured.lock().unwrap_or_else(|e| e.into_inner()));
        (output, captured)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(accounts: Vec<PasswordAccount>) -> Server {
        Server {
            http: http::Server::new("mixed".into(), 7, accounts, false),
            udp: true,
            bind_ip: Some(Ipv4Addr::LOCALHOST.into()),
        }
    }

    fn pair() -> (BoxedStream, BoxedStream) {
        let (a, b) = tokio::io::duplex(1024);
        (Box::new(a), Box::new(b))
    }

    #[tokio::test]
    async fn udp_encoding() -> Result<()> {
        let peer = SocketAddr::from(([127, 0, 0, 1], 12345));
        let packet = UdpPacket {
            payload: Bytes::from_static(b"a"),
            source: Some(peer),
            destination: Destination {
                Address: Address::IPv6([1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6].into()),
                Network: Network::UDP,
                Port: 1024,
            },
        };
        let mut wire = Vec::new();
        encode_udp(&packet, &mut wire)?;
        assert_eq!(
            &wire,
            &[
                0, 0, 0, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 4, 0, b'a'
            ]
        );
        let decoded = decode_udp(&wire, peer).await?;
        assert_eq!(decoded.payload, packet.payload);
        assert_eq!(decoded.destination, packet.destination);
        wire[2] = 1;
        assert!(decode_udp(&wire, peer).await.is_err());
        assert!(decode_udp(&wire[..2], peer).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn read_username_password_and_null_fields() -> Result<()> {
        let (user, pass) = read_credentials(&mut &b"\x05\x01a\x02bc"[..]).await?;
        assert_eq!(user, "a");
        assert_eq!(pass, b"bc");
        assert!(
            read_credentials(&mut &b"\x05\x18a\x02bc"[..])
                .await
                .is_err()
        );
        assert_eq!(read_until_null(&mut &b"ab\0"[..]).await?, b"ab");
        assert!(read_until_null(&mut &b"a"[..]).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn connect_variants_preserve_payload_and_identity() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        for (version, target, auth) in [
            (Version::V4, "127.0.0.1:42", false),
            (Version::V4a, "example.test:443", false),
            (Version::V5, "[::1]:8000", false),
            (Version::V5, "example.test:8000", true),
        ] {
            let account = PasswordAccount {
                Username: "user".into(),
                Password: "pass".into(),
                ..Default::default()
            };
            let credentials = if auth {
                credentials(version, &account)?
            } else {
                Vec::new()
            };
            let inbound = server(if auth { vec![account] } else { vec![] });
            let remote = Remote {
                server: Destination::from_socket(Network::TCP, source),
                version,
                credentials,
            };
            let target = target.parse()?;
            let (mut client, mut listener) = pair();
            let (req, _) = tokio::try_join!(
                inbound.handshake(&mut listener, source),
                remote.handshake(&mut client, &target)
            )?;
            let Request::Connect(ctx) = req else {
                panic!("expected CONNECT")
            };
            assert_eq!(ctx.destination, target);
            assert_eq!(ctx.user_level, 7);
            assert_eq!(ctx.user_email.as_deref(), auth.then_some("user"));
            client.write_all(b"message").await?;
            let mut data = [0; 7];
            listener.read_exact(&mut data).await?;
            assert_eq!(&data, b"message");
        }
        Ok(())
    }

    #[tokio::test]
    async fn auth_failure_and_unsupported_commands_send_status() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        for (auth, input, expected) in [
            (true, &b"\x04\x01"[..], &b"\0\x5b\0\0\0\0\0\0"[..]),
            (true, b"\x05\x01\0", b"\x05\xff"),
            (true, b"\x05\x01\x02\x01\x01u\x01x", b"\x05\x02\x01\xff"),
            (
                false,
                b"\x05\x01\0\x05\x02\0",
                b"\x05\0\x05\x07\0\x01\0\0\0\0\0\0",
            ),
        ] {
            let inbound = server(if auth {
                vec![PasswordAccount {
                    Username: "u".into(),
                    Password: "p".into(),
                    ..Default::default()
                }]
            } else {
                vec![]
            });
            let (mut client, mut listener) = pair();
            client.write_all(input).await?;
            client.shutdown().await?;
            assert!(inbound.handshake(&mut listener, source).await.is_err());
            drop(listener);
            let mut actual = Vec::new();
            client.read_to_end(&mut actual).await?;
            assert_eq!(actual, expected);
        }
        Ok(())
    }

    #[tokio::test]
    async fn tor_resolve_commands_are_treated_as_connect() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        let inbound = server(vec![]);
        let target = "example.test:53".parse::<Destination>()?;
        for command in [0xf0, 0xf1] {
            let (mut client, mut listener) = pair();
            let mut wire = vec![5, 1, NO_AUTH, 5, command, 0];
            target.encode(SocksStyle, &mut wire)?;
            client.write_all(&wire).await?;
            let Request::Connect(ctx) = inbound.handshake(&mut listener, source).await? else {
                panic!("expected CONNECT");
            };
            assert_eq!(ctx.destination, target);
            assert_eq!(ctx.user_level, 7);
        }
        Ok(())
    }

    #[tokio::test]
    async fn associate_learns_ephemeral_port_and_rejects_other_sources() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        let inbound = server(vec![]);
        let (mut client, mut listener) = pair();
        let target = "udp:example.test:53".parse()?;
        let remote = Remote {
            server: Destination::from_socket(Network::TCP, source),
            version: Version::V5,
            credentials: vec![],
        };
        let (req, bound) = tokio::try_join!(
            inbound.handshake(&mut listener, source),
            remote.handshake(&mut client, &target)
        )?;
        let Request::Associate {
            socket, expected, ..
        } = req
        else {
            panic!("expected ASSOCIATE")
        };
        assert_eq!(expected, SocketAddr::new(source.ip(), 0));
        assert_eq!(bound.socket_addr(), Some(socket.local_addr()?));
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let peer = udp.local_addr()?;
        udp.connect(socket.local_addr()?).await?;
        let other = UdpSocket::bind("127.0.0.1:0").await?;
        let mut uplink = DatagramLink::new(udp, Some(client));
        let mut downlink = DatagramLink::new(socket, None);
        let packet = UdpPacket {
            payload: Bytes::from_static(b"first"),
            source: None,
            destination: target,
        };
        uplink.write_packet(packet.clone()).await?;
        let (learned, first) = downlink.receive(expected).await?;
        assert_eq!(learned, peer);
        assert_eq!(first.payload, packet.payload);
        let mut spoof = Vec::new();
        encode_udp(
            &UdpPacket {
                payload: Bytes::from_static(b"wrong"),
                ..packet.clone()
            },
            &mut spoof,
        )?;
        other.send_to(&spoof, downlink.socket.local_addr()?).await?;
        downlink.socket.connect(learned).await?;
        uplink.write_packet(packet.clone()).await?;
        let next = timeout(Duration::from_secs(1), downlink.read_packet())
            .await
            .unwrap()?;
        assert_eq!(next.payload, packet.payload);
        downlink.write_packet(next).await?;
        let response = timeout(Duration::from_secs(1), uplink.read_packet())
            .await
            .unwrap()?;
        assert_eq!(response.payload, packet.payload);
        assert_eq!(response.destination, packet.destination);
        drop(listener);
        assert!(matches!(
            timeout(Duration::from_secs(1), uplink.read_packet())
                .await
                .unwrap(),
            Err(XrayError::Closed)
        ));
        Ok(())
    }

    #[tokio::test]
    async fn invalid_auth_logs_rejection_and_general_message() -> Result<()> {
        let source = SocketAddr::from(([127, 0, 0, 1], 1000));
        let inbound = server(vec![PasswordAccount {
            Username: "user".into(),
            Password: "pass".into(),
            ..Default::default()
        }]);
        let (mut client, listener) = pair();
        let writer = tokio::spawn(async move {
            client
                .write_all(b"\x05\x01\x02\x01\x04user\x05wrong")
                .await?;
            client.shutdown().await?;
            let mut response = Vec::new();
            client.read_to_end(&mut response).await?;
            Ok::<_, XrayError>(response)
        });
        let (result, captured) =
            test_log::capture(inbound.handle(listener, source, Arc::new(test_log::NoDispatcher)))
                .await;
        assert!(matches!(result, Err(XrayError::Auth(_))));
        let response = writer.await.expect("writer task")?;
        assert_eq!(response, b"\x05\x02\x01\xff");
        assert!(
            captured.access.iter().any(|message| {
                message.Status == AccessStatus::Rejected
                    && message.Reason == "invalid username or password"
                    && message.From == source.to_string()
            }),
            "missing rejected access message: {:?}",
            captured.access
        );
        assert!(
            captured.general.iter().any(|message| message
                .Content
                .contains("connection ends: invalid username or password")),
            "missing general rejection log: {:?}",
            captured.general
        );
        Ok(())
    }
}
