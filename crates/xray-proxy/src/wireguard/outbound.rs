use super::{
    Config,
    device::Device,
    log_general, log_inner,
    netstack::{self, Dialer},
};
use crate::{Dispatcher, OutboundHandler, ProxyBuildContext, tun::device::Tun as TunDevice};
use async_trait::async_trait;
use boringtun::noise::Tunn;
use bytes::Bytes;
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{
        DNSClass, Name, RData, RecordType,
        rdata::{A, AAAA},
    },
};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{Mutex, mpsc},
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, BoxedStream, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::Severity,
};
use xray_config::OutboundDetourConfig;

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const DNS_PORT: u16 = 53;

enum Lookup {
    Found(Vec<IpAddr>),
    NotFound,
}

pub(super) struct Outbound {
    tag: String,
    config: Arc<Config>,
    ctx: ProxyBuildContext,
    stop: CancellationToken,
    client: Mutex<Option<Client>>,
}

struct Client {
    dialer: ClientDialer,
    _tasks: JoinSet<()>,
    _tun: Option<Arc<dyn TunDevice>>,
}

#[derive(Clone)]
struct KernelDialer {
    interface: String,
    closed: Arc<AtomicBool>,
}

impl KernelDialer {
    fn bind(&self, socket: &socket2::Socket) {
        #[cfg(target_os = "linux")]
        if let Err(err) =
            crate::tun::device::bind_socket_to_device(socket.as_raw_fd(), &self.interface)
        {
            log_inner(Severity::Info, "failed to bind to device", err);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = socket;
    }

    async fn tcp(&self, addr: SocketAddr) -> Result<BoxedStream> {
        use socket2::{Domain, Protocol, Socket, Type};
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        self.bind(&socket);
        socket.set_nonblocking(true)?;
        let target = socket2::SockAddr::from(addr);
        match socket.connect(&target) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(err) => return Err(err.into()),
        }
        let std_stream: std::net::TcpStream = socket.into();
        let stream = tokio::net::TcpStream::from_std(std_stream)?;
        stream.writable().await?;
        if let Some(err) = stream.take_error()? {
            return Err(err.into());
        }
        let _ = stream.peer_addr()?;
        Ok(Box::new(stream))
    }

    async fn udp(&self, addr: SocketAddr) -> Result<KernelUdp> {
        use socket2::{Domain, Protocol, Socket, Type};
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        self.bind(&socket);
        socket.set_nonblocking(true)?;
        let bind: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().unwrap()
        } else {
            "[::]:0".parse().unwrap()
        };
        let bind = socket2::SockAddr::from(bind);
        socket.bind(&bind)?;
        let target = socket2::SockAddr::from(addr);
        socket.connect(&target)?;
        let std_socket: std::net::UdpSocket = socket.into();
        Ok(KernelUdp {
            socket: UdpSocket::from_std(std_socket)?,
            remote: addr,
            buf: vec![0u8; 65535],
        })
    }
}

struct KernelUdp {
    socket: UdpSocket,
    remote: SocketAddr,
    buf: Vec<u8>,
}

#[async_trait]
impl PacketConn for KernelUdp {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        let n = self.socket.recv(&mut self.buf).await?;
        Ok(UdpPacket {
            payload: Bytes::copy_from_slice(&self.buf[..n]),
            source: Some(self.remote),
            destination: Destination::from_socket(Network::UDP, self.remote),
        })
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.socket.send(&packet.payload).await?;
        Ok(())
    }
}

#[derive(Clone)]
enum ClientDialer {
    Stack(Dialer),
    Kernel(KernelDialer),
}

impl ClientDialer {
    fn is_closed(&self) -> bool {
        match self {
            Self::Stack(dialer) => dialer.is_closed(),
            Self::Kernel(dialer) => dialer.closed.load(Ordering::Acquire),
        }
    }

    async fn tcp(&self, addr: SocketAddr) -> Result<BoxedStream> {
        match self {
            Self::Stack(dialer) => dialer.tcp(addr).await,
            Self::Kernel(dialer) => dialer.tcp(addr).await,
        }
    }

    async fn udp(&self, addr: SocketAddr) -> Result<Box<dyn PacketConn>> {
        match self {
            Self::Stack(dialer) => Ok(Box::new(dialer.udp(addr).await?)),
            Self::Kernel(dialer) => Ok(Box::new(dialer.udp(addr).await?)),
        }
    }
}

fn dns_error(e: impl fmt::Display) -> XrayError {
    XrayError::Dns(e.to_string())
}

fn build_query(host: &str, kind: RecordType) -> Result<(u16, Vec<u8>)> {
    let mut host = host.to_owned();
    if !host.ends_with('.') {
        host.push('.');
    }
    let name = Name::from_ascii(host).map_err(dns_error)?;
    let id = rand::random();
    let mut message = Message::new();
    message
        .set_id(id)
        .set_recursion_desired(true)
        .add_query(Query::query(name, kind));
    let bytes = message.to_vec().map_err(dns_error)?;
    Ok((id, bytes))
}

impl Outbound {
    pub(super) fn new(
        cfg: &OutboundDetourConfig,
        ctx: &ProxyBuildContext,
        config: Arc<Config>,
    ) -> Self {
        Self {
            tag: cfg.Tag.clone(),
            config,
            ctx: ctx.clone(),
            stop: CancellationToken::new(),
            client: Mutex::new(None),
        }
    }

    async fn client(&self) -> Result<ClientDialer> {
        let mut guard = self.client.lock().await;
        if let Some(client) = guard.as_ref()
            && !client.dialer.is_closed()
        {
            return Ok(client.dialer.clone());
        }
        *guard = None;
        let mut devices = Some(Vec::with_capacity(self.config.peers.len()));
        for (index, peer) in self.config.peers.iter().enumerate() {
            let endpoint = peer
                .endpoint
                .as_ref()
                .ok_or_else(|| XrayError::Config("peer without endpoint".into()))?;
            let endpoint = self.resolve_endpoint(endpoint).await?;
            let socket = self.ctx.base_dialer.DialUDP(&endpoint, None).await?;
            let addr = socket.peer_addr()?;
            devices.as_mut().unwrap().push(Device::new(
                self.config.clone(),
                socket,
                Some((index, addr)),
            ));
        }
        let mut tasks = JoinSet::new();
        let mut kernel_tun: Option<Arc<dyn TunDevice>> = None;
        let mut kernel_dialer: Option<KernelDialer> = None;
        if !self.config.no_kernel_tun {
            match crate::tun::device::KernelTunSupported() {
                Ok(true) => {
                    log_general(Severity::Warning, "Using kernel TUN");
                    let name = crate::tun::device::CalculateInterfaceName("wg");
                    match crate::tun::device::create_wireguard_kernel_tun(
                        &name,
                        &self.config.locals,
                        self.config.mtu,
                    ) {
                        Ok(tun) => {
                            let closed = Arc::new(AtomicBool::new(false));
                            let stop = self.stop.clone();
                            let queue = 1024usize;
                            let (to_tun_tx, mut to_tun_rx) = mpsc::channel::<Vec<u8>>(queue);
                            let mut outputs = Vec::with_capacity(self.config.peers.len());
                            for device in devices.take().unwrap() {
                                let (out_tx, out_rx) = mpsc::channel::<(usize, Vec<u8>)>(queue);
                                outputs.push(out_tx);
                                let stop = stop.clone();
                                let incoming = to_tun_tx.clone();
                                tasks.spawn(async move {
                                    tokio::select! {
                                        _ = stop.cancelled() => (),
                                        _ = device.run(out_rx, incoming) => (),
                                    }
                                });
                            }
                            drop(to_tun_tx);
                            let tun_read = tun.clone();
                            let route_config = self.config.clone();
                            let stop_read = stop.clone();
                            tasks.spawn(async move {
                                let mut buf = vec![0u8; 65536 + 64];
                                loop {
                                    tokio::select! {
                                        _ = stop_read.cancelled() => break,
                                        result = tun_read.ReadPacket(&mut buf) => match result {
                                            Ok(n) if n > 0 => {
                                                let Some(dst) = Tunn::dst_address(&buf[..n]) else {
                                                    continue;
                                                };
                                                let Some(index) = route_config.route(dst) else {
                                                    continue;
                                                };
                                                let Some(output) = outputs.get(index) else {
                                                    continue;
                                                };
                                                if output
                                                    .send((index, buf[..n].to_vec()))
                                                    .await
                                                    .is_err()
                                                {
                                                    break;
                                                }
                                            }
                                            Ok(_) => (),
                                            Err(_) => break,
                                        }
                                    }
                                }
                            });
                            let tun_write = tun.clone();
                            let stop_write = stop.clone();
                            tasks.spawn(async move {
                                loop {
                                    let packet = tokio::select! {
                                        _ = stop_write.cancelled() => break,
                                        packet = to_tun_rx.recv() => packet,
                                    };
                                    let Some(ip) = packet else { break };
                                    if tun_write.WritePacket(&ip, &[]).await.is_err() {
                                        break;
                                    }
                                }
                            });
                            let tun_close = tun.clone();
                            let stop_close = stop.clone();
                            let closed_flag = closed.clone();
                            tasks.spawn(async move {
                                stop_close.cancelled().await;
                                closed_flag.store(true, Ordering::Release);
                                let _ = tun_close.Close().await;
                            });
                            kernel_tun = Some(tun);
                            kernel_dialer = Some(KernelDialer {
                                interface: name,
                                closed,
                            });
                        }
                        Err(err) => {
                            log_inner(Severity::Warning, "failed to create kernel TUN", err);
                            log_general(Severity::Warning, "Using built-in TCP/IP stack");
                        }
                    }
                }
                Ok(false) => log_general(Severity::Warning, "Using built-in TCP/IP stack"),
                Err(err) => {
                    log_inner(Severity::Warning, "Failed to check kernel TUN support", err);
                    log_general(Severity::Warning, "Using built-in TCP/IP stack");
                }
            }
        } else {
            log_general(Severity::Warning, "Using built-in TCP/IP stack");
        }
        let dialer = if let Some(kernel) = kernel_dialer {
            ClientDialer::Kernel(kernel)
        } else {
            let (dialer, role) = Dialer::channel();
            let config = self.config.clone();
            let stop = self.stop.clone();
            let list = devices.take().unwrap();
            tasks.spawn(async move {
                tokio::select! {
                    _ = stop.cancelled() => (),
                    _ = netstack::serve(config, list, role) => (),
                }
            });
            ClientDialer::Stack(dialer)
        };
        *guard = Some(Client {
            dialer: dialer.clone(),
            _tasks: tasks,
            _tun: kernel_tun,
        });
        Ok(dialer)
    }

    /// Resolve the peer endpoint with Xray's resolver when it is a domain,
    /// falling back to the base dialer's own resolution.
    async fn resolve_endpoint(&self, dest: &Destination) -> Result<Destination> {
        let Address::Domain(host) = &dest.Address else {
            return Ok(dest.clone());
        };
        let Some(dns) = &self.ctx.dns else {
            return Ok(dest.clone());
        };
        let ips = dns.LookupIP(host, true, true).await?;
        let ip = ips
            .iter()
            .copied()
            .find(IpAddr::is_ipv4)
            .or_else(|| ips.first().copied())
            .ok_or_else(|| XrayError::Dns(format!("no address for WireGuard endpoint {host}")))?;
        Ok(Destination {
            Network: Network::UDP,
            Address: ip.into(),
            Port: dest.Port,
        })
    }

    async fn exchange_udp(
        &self,
        dialer: &ClientDialer,
        server: IpAddr,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let mut conn = dialer.udp(SocketAddr::new(server, DNS_PORT)).await?;
        let destination = Destination {
            Network: Network::UDP,
            Address: server.into(),
            Port: DNS_PORT,
        };
        conn.write_packet(UdpPacket {
            payload: Bytes::copy_from_slice(query),
            source: None,
            destination,
        })
        .await?;
        Ok(conn.read_packet().await?.payload.to_vec())
    }

    async fn exchange_tcp(
        &self,
        dialer: &ClientDialer,
        server: IpAddr,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        let mut stream = dialer.tcp(SocketAddr::new(server, DNS_PORT)).await?;
        let length = u16::try_from(query.len())
            .map_err(|_| XrayError::Protocol("DNS message too large".into()))?;
        stream.write_all(&length.to_be_bytes()).await?;
        stream.write_all(query).await?;
        stream.flush().await?;
        let length = stream.read_u16().await?;
        let mut reply = vec![0; usize::from(length)];
        stream.read_exact(&mut reply).await?;
        Ok(reply)
    }

    async fn exchange(
        &self,
        dialer: &ClientDialer,
        server: IpAddr,
        host: &str,
        kind: RecordType,
    ) -> Result<Lookup> {
        let (id, query) = build_query(host, kind)?;
        let reply = timeout(DNS_TIMEOUT, self.exchange_udp(dialer, server, &query))
            .await
            .map_err(|_| XrayError::Timeout)??;
        let mut message = Message::from_vec(&reply).map_err(dns_error)?;
        if message.id() != id {
            return Err(XrayError::Dns("DNS response ID mismatch".into()));
        }
        if message.truncated() {
            let (id, query) = build_query(host, kind)?;
            let reply = timeout(DNS_TIMEOUT, self.exchange_tcp(dialer, server, &query))
                .await
                .map_err(|_| XrayError::Timeout)??;
            message = Message::from_vec(&reply).map_err(dns_error)?;
            if message.id() != id {
                return Err(XrayError::Dns("DNS response ID mismatch".into()));
            }
        }
        if message.response_code() == ResponseCode::NXDomain {
            return Ok(Lookup::NotFound);
        }
        if message.response_code() != ResponseCode::NoError {
            return Err(XrayError::Dns(format!(
                "DNS server {server} returned {}",
                message.response_code()
            )));
        }
        let mut ips = Vec::new();
        for record in message.answers() {
            if record.dns_class() != DNSClass::IN {
                continue;
            }
            match (kind, record.data()) {
                (RecordType::A, Some(RData::A(A(ip)))) => ips.push(IpAddr::V4(*ip)),
                (RecordType::AAAA, Some(RData::AAAA(AAAA(ip))))
                    if ip.to_ipv4_mapped().is_none() =>
                {
                    ips.push(IpAddr::V6(*ip))
                }
                _ => (),
            }
        }
        if ips.is_empty() {
            return Err(XrayError::Dns(format!(
                "no answer from DNS server {server}"
            )));
        }
        Ok(Lookup::Found(ips))
    }

    async fn query(
        &self,
        dialer: &ClientDialer,
        host: &str,
        kind: RecordType,
    ) -> Result<Vec<IpAddr>> {
        let mut last = None;
        for _ in 0..2 {
            for server in &self.config.dns {
                match self.exchange(dialer, *server, host, kind).await {
                    Ok(Lookup::Found(ips)) => return Ok(ips),
                    Ok(Lookup::NotFound) => {
                        return Err(XrayError::Dns(format!("no such host: {host}")));
                    }
                    Err(e) => last = Some(e),
                }
            }
        }
        Err(last.unwrap_or_else(|| XrayError::Dns(format!("no DNS server for {host}"))))
    }

    async fn lookup(&self, dialer: &ClientDialer, host: &str) -> Result<Vec<IpAddr>> {
        let has_v4 = self.config.locals.iter().any(IpAddr::is_ipv4);
        let has_v6 = self.config.locals.iter().any(IpAddr::is_ipv6);
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut last = None;
        if has_v4 {
            match self.query(dialer, host, RecordType::A).await {
                Ok(ips) => v4 = ips,
                Err(e) => last = Some(e),
            }
        }
        if has_v6 {
            match self.query(dialer, host, RecordType::AAAA).await {
                Ok(ips) => v6 = ips,
                Err(e) => last = Some(e),
            }
        }
        let mut result = Vec::with_capacity(v4.len() + v6.len());
        if has_v6 {
            result.extend(v6);
            result.extend(v4);
        } else {
            result.extend(v4);
            result.extend(v6);
        }
        if result.is_empty() {
            return Err(last.unwrap_or_else(|| XrayError::Dns(format!("no address for {host}"))));
        }
        Ok(result)
    }

    async fn resolve(&self, dialer: &ClientDialer, dest: &Destination) -> Result<Vec<SocketAddr>> {
        if let Some(addr) = dest.socket_addr() {
            return Ok(vec![addr]);
        }
        let Address::Domain(host) = &dest.Address else {
            return Err(XrayError::Config("invalid WireGuard destination".into()));
        };
        let ips = self.lookup(dialer, host).await?;
        Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, dest.Port))
            .collect())
    }
}

#[async_trait::async_trait]
impl OutboundHandler for Outbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn start(
        &self,
        _dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let stop = self.stop.clone();
        tokio::spawn(async move {
            cancel.cancelled().await;
            stop.cancel();
        });
        Ok(())
    }

    async fn dial_tcp(&self, dest: &Destination) -> Result<BoxedStream> {
        let dialer = self.client().await?;
        let addrs = self.resolve(&dialer, dest).await?;
        let mut last = None;
        for addr in addrs {
            match dialer.tcp(addr).await {
                Ok(stream) => return Ok(stream),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| XrayError::Dns(format!("no address for {}", dest.NetAddr()))))
    }

    async fn dial_udp(&self, dest: &Destination) -> Result<Box<dyn PacketConn>> {
        let dialer = self.client().await?;
        let addrs = self.resolve(&dialer, dest).await?;
        let mut last = None;
        for addr in addrs {
            match dialer.udp(addr).await {
                Ok(conn) => return Ok(conn),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| XrayError::Dns(format!("no address for {}", dest.NetAddr()))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wireguard::{
        Config, NewClient,
        device::Device,
        netstack::{self, Accepted, Role},
    };
    use boringtun::x25519::{PublicKey, StaticSecret};
    use bytes::Bytes;
    use hickory_proto::{
        op::MessageType,
        rr::{Record, rdata::A},
    };
    use serde_json::json;
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UdpSocket,
        sync::mpsc,
        time,
    };
    use xray_common::{Address, Destination, Network, UdpPacket, XrayError};
    use xray_config::{OutboundDetourConfig, SocketConfig};
    use xray_transport::SystemDialer;

    struct LocalDialer;

    #[async_trait::async_trait]
    impl SystemDialer for LocalDialer {
        async fn DialTCP(
            &self,
            _dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("tcp".into()))
        }

        async fn DialUDP(
            &self,
            dest: &Destination,
            _sockopt: Option<&SocketConfig>,
        ) -> Result<UdpSocket> {
            let addr = dest
                .socket_addr()
                .ok_or_else(|| XrayError::Config("IP endpoint required".into()))?;
            let socket = UdpSocket::bind("127.0.0.1:0").await?;
            socket.connect(addr).await?;
            Ok(socket)
        }
    }

    struct NoReverse;

    #[async_trait::async_trait]
    impl crate::ReverseRegistry for NoReverse {
        async fn register_portal_session(
            &self,
            _tag: &str,
            _sender: mpsc::Sender<(Destination, BoxedStream)>,
        ) -> Result<()> {
            Err(XrayError::Unsupported("reverse".into()))
        }

        async fn dial_portal(&self, _tag: &str, _dest: Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("reverse".into()))
        }
    }

    fn config(
        local: &str,
        secret: [u8; 32],
        peer: &StaticSecret,
        allowed: &[&str],
        endpoint: Option<&str>,
        dns: &[&str],
    ) -> Result<Arc<Config>> {
        let public = PublicKey::from(peer);
        let mut peer_config = json!({
            "publicKey": hex::encode(public.as_bytes()),
            "allowedIPs": allowed,
        });
        if let Some(endpoint) = endpoint {
            peer_config["endpoint"] = json!(endpoint);
        }
        Config::parse(
            &json!({
                "secretKey": hex::encode(secret),
                "address": [local],
                "peers": [peer_config],
                "remoteDNS": dns,
            }),
            endpoint.is_some(),
        )
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outbound_resolves_domain_and_dials_tcp() {
        let server_secret = StaticSecret::from([21u8; 32]);
        let client_secret = StaticSecret::from([23u8; 32]);
        let server_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let endpoint = server_addr.to_string();
        let server_config = config(
            "10.66.0.1",
            [21u8; 32],
            &client_secret,
            &["10.66.0.2/32"],
            None,
            &[],
        )
        .unwrap();
        let client_config = config(
            "10.66.0.2",
            [23u8; 32],
            &server_secret,
            &["0.0.0.0/0"],
            Some(&endpoint),
            &["10.66.0.53"],
        )
        .unwrap();
        let (tx, mut accepted) = mpsc::channel(8);
        let server_device = Device::new(server_config.clone(), server_socket, None);
        let server_task = tokio::spawn(netstack::serve(
            server_config,
            vec![server_device],
            Role::Server("wg-in".into(), tx),
        ));

        let server_handler = tokio::spawn(async move {
            // The first flow is the DNS query sent to remoteDNS through the tunnel.
            let (ctx, flow) = accepted.recv().await.unwrap();
            assert_eq!(ctx.destination.NetAddr(), "10.66.0.53:53");
            let Accepted::Udp(mut dns) = flow else {
                panic!("expected DNS flow");
            };
            let query = dns.read_packet().await.unwrap();
            let request = Message::from_vec(&query.payload).unwrap();
            let question = request.query().unwrap().clone();
            let mut response = Message::new();
            response
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(true)
                .set_recursion_available(true)
                .add_query(question.clone())
                .add_answer(Record::from_rdata(
                    question.name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                ));
            let reply = response.to_vec().unwrap();
            let peer = query.source.unwrap();
            dns.write_packet(UdpPacket {
                payload: Bytes::from(reply),
                source: Some(SocketAddr::from(([10, 66, 0, 53], 53))),
                destination: Destination::from_socket(Network::UDP, peer),
            })
            .await
            .unwrap();

            // The resolved address is then dialed over the tunnel.
            let (ctx, flow) = accepted.recv().await.unwrap();
            assert_eq!(ctx.destination.NetAddr(), "192.0.2.1:7");
            let Accepted::Tcp(mut stream) = flow else {
                panic!("expected TCP flow");
            };
            let mut request = [0u8; 5];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"hello");
            stream.write_all(b"world").await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let settings = json!({
            "secretKey": hex::encode([23u8; 32]),
            "address": ["10.66.0.2"],
            "noKernelTun": true,
            "peers": [{
                "publicKey": hex::encode(PublicKey::from(&server_secret).as_bytes()),
                "endpoint": endpoint,
                "allowedIPs": ["0.0.0.0/0"],
            }],
            "remoteDNS": ["10.66.0.53"],
        });
        let cfg = OutboundDetourConfig {
            Tag: "wg-out".into(),
            Protocol: "wireguard".into(),
            Settings: settings,
            ..Default::default()
        };
        let ctx = ProxyBuildContext {
            base_dialer: Arc::new(LocalDialer),
            dns: None,
            reverse: Arc::new(NoReverse),
        };
        let outbound = NewClient(&cfg, &ctx).unwrap();
        assert_eq!(outbound.tag(), "wg-out");
        assert_eq!(
            client_config.peers[0].endpoint.as_ref().unwrap().Port,
            server_addr.port()
        );
        let dest = Destination {
            Network: Network::TCP,
            Address: Address::Domain("xray.example".into()),
            Port: 7,
        };
        let mut stream = time::timeout(Duration::from_secs(10), outbound.dial_tcp(&dest))
            .await
            .unwrap()
            .unwrap();
        stream.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        time::timeout(Duration::from_secs(10), stream.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"world");
        server_handler.await.unwrap();

        server_task.abort();
        let _ = server_task.await;
    }
}
