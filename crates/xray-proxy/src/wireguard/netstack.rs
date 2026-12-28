use super::{
    Config,
    device::{Device as Tunnel, Frame},
    log_general, unicast,
};
use crate::SessionContext;
use boringtun::noise::Tunn;
use bytes::Bytes;
use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, State},
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{HardwareAddress, IpCidr, TcpPacket, UdpPacket as Datagram},
};
use std::{
    collections::{HashMap, VecDeque},
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex},
    sync::{mpsc, oneshot},
    task::JoinSet,
    time,
};
use xray_common::{
    BoxedStream, Destination, Network, PacketConn, PacketPipe, Result, UdpPacket, XrayError,
    log::Severity,
};

const QUEUE: usize = 1024;
const MAX_FLOWS: usize = 4096;
const TCP_BUFFER: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const FRAGMENTS_MOST: usize = 64;
const FRAGMENTS_TIME: Duration = Duration::from_secs(30);

pub(super) enum Accepted {
    Tcp(BoxedStream),
    Udp(Box<dyn PacketConn>),
}

pub(super) enum Command {
    Tcp(SocketAddr, oneshot::Sender<BoxedStream>),
    Udp(SocketAddr, oneshot::Sender<PacketPipe>),
}

pub(super) enum Role {
    Server(String, mpsc::Sender<(SessionContext, Accepted)>),
    Client(mpsc::Receiver<Command>),
}

impl Role {
    fn server(&self) -> bool {
        matches!(self, Self::Server(..))
    }

    async fn command(&mut self) -> Option<Command> {
        match self {
            Self::Client(rx) => rx.recv().await,
            Self::Server(..) => std::future::pending().await,
        }
    }

    fn accept(&self, config: &Config, flow: Flow, conn: Accepted) -> bool {
        let Self::Server(tag, tx) = self else {
            return false;
        };
        let network = match &conn {
            Accepted::Tcp(_) => Network::TCP,
            Accepted::Udp(_) => Network::UDP,
        };
        let Some(peer) = config.route(flow.remote.ip()) else {
            log_general(
                Severity::Error,
                &format!(
                    "nil user form {} to {}",
                    flow.remote,
                    Destination::from_socket(network, flow.local)
                ),
            );
            return false;
        };
        let peer = &config.peers[peer];
        let mut ctx = SessionContext::new(
            tag,
            flow.remote,
            Destination::from_socket(network, flow.local),
        );
        ctx.inbound_protocol = "wireguard".into();
        if !peer.email.is_empty() {
            ctx.user_email = Some(peer.email.clone());
        }
        ctx.user_level = peer.level;
        tx.try_send((ctx, conn)).is_ok()
    }
}

#[derive(Clone)]
pub(super) struct Dialer(mpsc::Sender<Command>);

impl Dialer {
    pub(super) fn channel() -> (Self, Role) {
        let (tx, rx) = mpsc::channel(128);
        (Self(tx), Role::Client(rx))
    }

    pub(super) fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    pub(super) async fn tcp(&self, dest: SocketAddr) -> Result<BoxedStream> {
        let (tx, rx) = oneshot::channel();
        self.0
            .send(Command::Tcp(dest, tx))
            .await
            .map_err(|_| XrayError::Closed)?;
        time::timeout(CONNECT_TIMEOUT, rx)
            .await
            .map_err(|_| XrayError::Timeout)?
            .map_err(|_| XrayError::Io(std::io::ErrorKind::ConnectionRefused.into()))
    }

    pub(super) async fn udp(&self, dest: SocketAddr) -> Result<PacketPipe> {
        let (tx, rx) = oneshot::channel();
        self.0
            .send(Command::Udp(dest, tx))
            .await
            .map_err(|_| XrayError::Closed)?;
        rx.await.map_err(|_| XrayError::Closed)
    }
}

/// One owner polls all sockets and their application pipes. A TCP send only
/// consumes bytes from the pipe when smoltcp has room in its transmit window.
pub(super) async fn serve(config: Arc<Config>, devices: Vec<Tunnel>, mut role: Role) {
    let (to_stack, mut incoming) = mpsc::channel(QUEUE);
    let mut tasks = JoinSet::new();
    let mut outputs = Vec::with_capacity(devices.len());
    for device in devices {
        let (tx, rx) = mpsc::channel::<Frame>(QUEUE);
        outputs.push(tx);
        tasks.spawn(device.run(rx, to_stack.clone()));
    }
    drop(to_stack);
    let mut stack = Stack::new(config);
    let server = role.server();
    loop {
        let delay = stack.poll(&role);
        while let Some(ip) = stack.link.output.pop_front() {
            let Some(index) = Tunn::dst_address(&ip).and_then(|dst| stack.config.route(dst)) else {
                continue;
            };
            let queue = if role.server() { 0 } else { index };
            if outputs[queue].send((index, ip)).await.is_err() {
                return;
            }
        }
        tokio::select! {
            _ = tasks.join_next() => return,
            command = role.command() => match command {
                Some(cmd) => stack.dial(cmd),
                None => return,
            },
            packet = incoming.recv() => match packet {
                Some(ip) => stack.input(ip, &role),
                None => return,
            },
            _ = poll_fn(|cx| stack.poll_io(cx, server)) => (),
            _ = time::sleep(delay) => (),
        }
    }
}

struct Link {
    mtu: usize,
    input: Option<Vec<u8>>,
    output: VecDeque<Vec<u8>>,
}
struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.push_back(packet);
        result
    }
}
impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: StackInstant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.input.take()?), Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: StackInstant) -> Option<Tx<'_>> {
        (self.output.len() < 64).then_some(Tx(&mut self.output))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    local: SocketAddr,
    remote: SocketAddr,
}

struct TcpFlow {
    handle: SocketHandle,
    dial: Option<oneshot::Sender<BoxedStream>>,
    pipe: Option<DuplexStream>,
    read_closed: bool,
    created: Instant,
}

impl TcpFlow {
    fn new(handle: SocketHandle, dial: Option<oneshot::Sender<BoxedStream>>) -> Self {
        Self {
            handle,
            dial,
            pipe: None,
            read_closed: false,
            created: Instant::now(),
        }
    }

    fn advance(
        &mut self,
        flow: Flow,
        socket: &mut tcp::Socket<'_>,
        config: &Config,
        role: &Role,
    ) -> bool {
        if socket.state() == State::Closed || socket.state() == State::Listen {
            return false;
        }
        if self.pipe.is_none() {
            if socket.may_send() {
                let (app, pipe) = duplex(TCP_BUFFER);
                let accepted = match self.dial.take() {
                    Some(dial) => dial.send(Box::new(app)).is_ok(),
                    None => role.accept(config, flow, Accepted::Tcp(Box::new(app))),
                };
                if !accepted {
                    socket.abort();
                }
                self.pipe = Some(pipe);
            } else if self.created.elapsed() > CONNECT_TIMEOUT
                || self.dial.as_ref().is_some_and(oneshot::Sender::is_closed)
            {
                socket.abort();
            }
        }
        true
    }

    fn pump(&mut self, socket: &mut tcp::Socket<'_>, cx: &mut Context<'_>) -> bool {
        let Some(pipe) = &mut self.pipe else {
            return false;
        };
        let mut progress = false;
        if socket.can_recv() {
            let written = socket.recv(|buf| match Pin::new(&mut *pipe).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => (n, Some(n)),
                Poll::Ready(Err(_)) => (0, None),
                Poll::Pending => (0, Some(0)),
            });
            match written {
                Ok(Some(n)) => progress = n > 0,
                _ => {
                    socket.abort();
                    return true;
                }
            }
        }
        // FIN is directional: closing the downlink must not interrupt uplink.
        if !self.read_closed
            && !socket.may_recv()
            && Pin::new(&mut *pipe).poll_shutdown(cx).is_ready()
        {
            self.read_closed = true;
            progress = true;
        }
        if socket.can_send() {
            let read = socket.send(|buf| {
                let mut buf = ReadBuf::new(buf);
                match Pin::new(&mut *pipe).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(())) => (buf.filled().len(), Some(buf.filled().len())),
                    Poll::Ready(Err(_)) => (0, Some(0)),
                    Poll::Pending => (0, None),
                }
            });
            if let Ok(Some(n)) = read {
                if n == 0 {
                    socket.close();
                }
                progress = true;
            }
        }
        progress
    }
}

fn tcp_socket() -> tcp::Socket<'static> {
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
        tcp::SocketBuffer::new(vec![0; TCP_BUFFER]),
    );
    socket.set_timeout(Some(StackDuration::from_secs(300)));
    socket.set_nagle_enabled(false);
    socket
}

struct UdpFlow {
    pipe: PacketPipe,
    last: Instant,
}

struct Stack {
    config: Arc<Config>,
    link: Link,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: HashMap<Flow, TcpFlow>,
    udp: HashMap<Flow, UdpFlow>,
    fragments: Reassembly,
    next_id: u32,
    port: u16,
    start: Instant,
}

impl Stack {
    fn new(config: Arc<Config>) -> Self {
        let mut link = Link {
            mtu: config.mtu,
            input: None,
            output: VecDeque::new(),
        };
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = rand::random();
        let iface = Interface::new(iface_config, &mut link, StackInstant::ZERO);
        Self {
            config,
            link,
            iface,
            sockets: SocketSet::new(Vec::new()),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            fragments: Reassembly::default(),
            next_id: rand::random(),
            port: rand::random::<u16>() | 0xc000,
            start: Instant::now(),
        }
    }

    fn poll(&mut self, role: &Role) -> Duration {
        let now = StackInstant::from_micros(self.start.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.link, &mut self.sockets);
        self.tcp.retain(|flow, state| {
            let socket = self.sockets.get_mut::<tcp::Socket>(state.handle);
            if state.advance(*flow, socket, &self.config, role) {
                return true;
            }
            self.sockets.remove(state.handle);
            false
        });
        self.udp.retain(|_, state| {
            !state.pipe.tx.is_closed() && state.last.elapsed() < Duration::from_secs(300)
        });
        self.iface
            .poll_delay(now, &self.sockets)
            .map_or(Duration::from_secs(1), |d| {
                Duration::from_micros(d.total_micros()).min(Duration::from_secs(1))
            })
    }

    fn poll_io(&mut self, cx: &mut Context<'_>, server: bool) -> Poll<()> {
        let mut progress = false;
        for state in self.tcp.values_mut() {
            progress |= state.pump(self.sockets.get_mut::<tcp::Socket>(state.handle), cx);
        }
        for (flow, state) in &mut self.udp {
            if let Poll::Ready(Some(packet)) = state.pipe.rx.poll_recv(cx) {
                state.last = Instant::now();
                let (src, dst) = if server {
                    // A redirected outbound may have a completely different peer.
                    // The client must still see the address it originally dialed.
                    (flow.local, flow.remote)
                } else {
                    let dst = packet.destination.socket_addr().unwrap_or_else(|| {
                        SocketAddr::new(flow.remote.ip(), packet.destination.Port)
                    });
                    let Some(ip) = self.config.local(dst.ip()) else {
                        return Poll::Ready(());
                    };
                    (SocketAddr::new(ip, flow.local.port()), dst)
                };
                if unicast(dst.ip()) && self.config.route(dst.ip()).is_some() {
                    self.next_id = self.next_id.wrapping_add(1);
                    self.link.send_udp(src, dst, &packet.payload, self.next_id);
                }
                progress = true;
                if self.link.output.len() >= 64 {
                    break;
                }
            }
        }
        if progress {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn dial(&mut self, cmd: Command) {
        if self.tcp.len() + self.udp.len() >= MAX_FLOWS {
            return;
        }
        let remote = match &cmd {
            Command::Tcp(addr, _) | Command::Udp(addr, _) => *addr,
        };
        let Some(local) = self.config.local(remote.ip()) else {
            return;
        };
        if self.config.route(remote.ip()).is_none() || remote.port() == 0 || !unicast(remote.ip()) {
            return;
        }
        loop {
            self.port = self.port.wrapping_add(1) | 0xc000;
            if !self
                .tcp
                .keys()
                .chain(self.udp.keys())
                .any(|f| f.local.port() == self.port)
            {
                break;
            }
        }
        let flow = Flow {
            local: SocketAddr::new(local, self.port),
            remote,
        };
        match cmd {
            Command::Tcp(tx_dest, tx) => {
                let mut socket = tcp_socket();
                if socket
                    .connect(self.iface.context(), tx_dest, flow.local)
                    .is_ok()
                {
                    self.tcp
                        .insert(flow, TcpFlow::new(self.sockets.add(socket), Some(tx)));
                }
            }
            Command::Udp(_, tx) => {
                let (app, pipe) = PacketPipe::pair(64);
                if tx.send(app).is_ok() {
                    self.udp.insert(
                        flow,
                        UdpFlow {
                            pipe,
                            last: Instant::now(),
                        },
                    );
                }
            }
        }
    }

    fn input(&mut self, ip: Vec<u8>, role: &Role) {
        let Some(ip) = self.fragments.packet(ip) else {
            return;
        };
        let Some(header) = Header::parse(&ip) else {
            return;
        };
        let (src, dst) = (header.src, header.dst);
        if !unicast(src) || !unicast(dst) || !role.server() && !self.config.locals.contains(&dst) {
            return;
        }
        let payload = &ip[header.size..];
        match header.protocol {
            17 => {
                let Ok(udp) = Datagram::new_checked(payload) else {
                    return;
                };
                if (src.is_ipv6() && udp.checksum() == 0)
                    || !udp.verify_checksum(&src.into(), &dst.into())
                {
                    return;
                }
                let flow = Flow {
                    local: SocketAddr::new(dst, udp.dst_port()),
                    remote: SocketAddr::new(src, udp.src_port()),
                };
                self.receive_udp(flow, udp.payload(), role);
                return;
            }
            6 => {
                let Ok(tcp) = TcpPacket::new_checked(payload) else {
                    return;
                };
                let flow = Flow {
                    local: SocketAddr::new(dst, tcp.dst_port()),
                    remote: SocketAddr::new(src, tcp.src_port()),
                };
                if role.server() && tcp.syn() && !tcp.ack() && !self.tcp.contains_key(&flow) {
                    if self.tcp.len() + self.udp.len() >= MAX_FLOWS
                        || !tcp.verify_checksum(&src.into(), &dst.into())
                    {
                        return;
                    }
                    let mut socket = tcp_socket();
                    if socket.listen(flow.local).is_err() {
                        return;
                    }
                    self.tcp
                        .insert(flow, TcpFlow::new(self.sockets.add(socket), None));
                }
            }
            1 if src.is_ipv4() => {
                self.receive_icmp(src, dst, 1, payload, role);
                return;
            }
            58 if src.is_ipv6() => {
                self.receive_icmp(src, dst, 58, payload, role);
                return;
            }
            _ => return,
        }
        // smoltcp 0.11's AnyIP applies only to IPv4. There is exactly one
        // pending input packet; bind its original destination for that poll.
        // Established sockets retain both endpoints independently of this list.
        if !self.iface.has_ip_addr(dst) {
            self.iface.update_ip_addrs(|ips| {
                ips.clear();
                ips.push(IpCidr::new(
                    dst.into(),
                    if dst.is_ipv4() { 32 } else { 128 },
                ))
                .expect("single interface address");
            });
        }
        self.link.input = Some(ip);
    }

    fn receive_udp(&mut self, flow: Flow, data: &[u8], role: &Role) {
        let state = if role.server() {
            if !self.udp.contains_key(&flow) {
                if self.udp.len() + self.tcp.len() >= MAX_FLOWS {
                    return;
                }
                let (app, pipe) = PacketPipe::pair(64);
                if !role.accept(&self.config, flow, Accepted::Udp(Box::new(app))) {
                    return;
                }
                self.udp.insert(
                    flow,
                    UdpFlow {
                        pipe,
                        last: Instant::now(),
                    },
                );
            }
            self.udp.get_mut(&flow)
        } else {
            self.udp
                .iter_mut()
                .find(|(f, _)| f.local.port() == flow.local.port())
                .map(|(_, s)| s)
        };
        let Some(state) = state else { return };
        state.last = Instant::now();
        if let Ok(permit) = state.pipe.tx.try_reserve() {
            permit.send(UdpPacket {
                payload: Bytes::copy_from_slice(data),
                source: Some(flow.remote),
                destination: Destination::from_socket(
                    Network::UDP,
                    if role.server() {
                        flow.local
                    } else {
                        flow.remote
                    },
                ),
            });
        }
    }

    fn receive_icmp(
        &mut self,
        src: IpAddr,
        dst: IpAddr,
        protocol: u8,
        payload: &[u8],
        role: &Role,
    ) {
        if payload.len() < 8 {
            return;
        }
        let (request, reply) = if protocol == 58 { (128, 129) } else { (8, 0) };
        let valid = if protocol == 58 {
            fold(pseudo_sum(src, dst, protocol, payload.len()) + bytes_sum(payload)) == 0xffff
        } else {
            fold(bytes_sum(payload)) == 0xffff
        };
        if !valid || payload[0] != request || payload[1] != 0 {
            return;
        }
        if !role.server() && !self.config.locals.contains(&dst) {
            return;
        }
        let mut message = payload.to_vec();
        message[0] = reply;
        message[2] = 0;
        message[3] = 0;
        let sum = if protocol == 58 {
            !(fold(pseudo_sum(dst, src, protocol, message.len()) + bytes_sum(&message)) as u16)
        } else {
            !(fold(bytes_sum(&message)) as u16)
        };
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        self.next_id = self.next_id.wrapping_add(1);
        self.link
            .send_ip(dst, src, protocol, &message, self.next_id);
    }
}

#[derive(Clone, Copy)]
struct Fragment {
    id: u32,
    offset: usize,
    more: bool,
    /// Offset of the IPv6 fragment header, zero for IPv4.
    header_offset: usize,
    /// Offset of the byte in the IPv6 extension chain that names the next header.
    prev_next: usize,
}

#[derive(Clone, Copy)]
struct Header {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    /// Offset at which the transport payload starts.
    size: usize,
    /// Total length declared by the IP header.
    end: usize,
    /// Size of the fixed IPv4 header (with options) or 40 for IPv6.
    fixed: usize,
    fragment: Option<Fragment>,
}

impl Header {
    fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 20 {
            return None;
        }
        match b[0] >> 4 {
            4 => {
                let fixed = usize::from(b[0] & 0xf) * 4;
                let end = usize::from(u16::from_be_bytes([b[2], b[3]]));
                if fixed < 20 || end < fixed || end > b.len() {
                    return None;
                }
                let flags = u16::from_be_bytes([b[6], b[7]]);
                let fragment = (flags & 0x3fff != 0).then(|| Fragment {
                    id: u32::from(u16::from_be_bytes([b[4], b[5]])),
                    offset: usize::from(flags & 0x1fff) * 8,
                    more: flags & 0x2000 != 0,
                    header_offset: 0,
                    prev_next: 0,
                });
                Some(Self {
                    src: IpAddr::V4(Ipv4Addr::new(b[12], b[13], b[14], b[15])),
                    dst: IpAddr::V4(Ipv4Addr::new(b[16], b[17], b[18], b[19])),
                    protocol: b[9],
                    size: fixed,
                    end,
                    fixed,
                    fragment,
                })
            }
            6 => {
                if b.len() < 40 {
                    return None;
                }
                let end = 40 + usize::from(u16::from_be_bytes([b[4], b[5]]));
                if end > b.len() {
                    return None;
                }
                let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).ok()?));
                let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[24..40]).ok()?));
                let mut next = b[6];
                let mut pos = 40;
                let mut prev_next = 6;
                // Hop-by-hop options, routing, destination options.
                while matches!(next, 0 | 43 | 60) {
                    if pos + 2 > end {
                        return None;
                    }
                    let size = (usize::from(b[pos + 1]) + 1) * 8;
                    if size < 8 || pos + size > end {
                        return None;
                    }
                    prev_next = pos;
                    next = b[pos];
                    pos += size;
                }
                if next == 44 {
                    if pos + 8 > end {
                        return None;
                    }
                    let flags = u16::from_be_bytes([b[pos + 2], b[pos + 3]]);
                    let fragment = Fragment {
                        id: u32::from_be_bytes([b[pos + 4], b[pos + 5], b[pos + 6], b[pos + 7]]),
                        offset: usize::from(flags & !7),
                        more: flags & 1 != 0,
                        header_offset: pos,
                        prev_next,
                    };
                    Some(Self {
                        src,
                        dst,
                        protocol: b[pos],
                        size: pos + 8,
                        end,
                        fixed: 40,
                        fragment: Some(fragment),
                    })
                } else {
                    Some(Self {
                        src,
                        dst,
                        protocol: next,
                        size: pos,
                        end,
                        fixed: 40,
                        fragment: None,
                    })
                }
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FragmentKey {
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    id: u32,
}

struct PartialPacket {
    data: Vec<u8>,
    parts: Vec<(usize, usize)>,
    size: Option<usize>,
    template: Option<Vec<u8>>,
    prev_next: usize,
    protocol: u8,
    since: Instant,
}

#[derive(Default)]
struct Reassembly {
    packets: HashMap<FragmentKey, PartialPacket>,
}

impl Reassembly {
    fn packet(&mut self, mut ip: Vec<u8>) -> Option<Vec<u8>> {
        let header = Header::parse(&ip)?;
        ip.truncate(header.end);
        if header.src.is_ipv4() && fold(bytes_sum(&ip[..header.fixed])) != 0xffff {
            return None;
        }
        let Some(fragment) = header.fragment else {
            return Some(ip);
        };
        let payload = &ip[header.size..header.end];
        let most = if header.src.is_ipv4() {
            65535 - header.fixed
        } else {
            65535
        };
        let offset = fragment.offset;
        let end = offset + payload.len();
        if payload.is_empty() || end > most || (fragment.more && !payload.len().is_multiple_of(8)) {
            return None;
        }
        let key = FragmentKey {
            src: header.src,
            dst: header.dst,
            protocol: header.protocol,
            id: fragment.id,
        };
        let now = Instant::now();
        if self
            .packets
            .get(&key)
            .is_some_and(|entry| now.duration_since(entry.since) > FRAGMENTS_TIME)
        {
            self.packets.remove(&key);
        }
        if !self.packets.contains_key(&key) {
            if self.packets.len() >= FRAGMENTS_MOST {
                let oldest = self
                    .packets
                    .iter()
                    .min_by_key(|(_, entry)| entry.since)
                    .map(|(key, _)| *key);
                if let Some(oldest) = oldest {
                    self.packets.remove(&oldest);
                }
            }
            self.packets.insert(
                key,
                PartialPacket {
                    data: Vec::new(),
                    parts: Vec::new(),
                    size: None,
                    template: None,
                    prev_next: fragment.prev_next,
                    protocol: header.protocol,
                    since: now,
                },
            );
        }
        let (duplicate, conflict, invalid) = {
            let entry = self.packets.get(&key)?;
            let mut duplicate = false;
            let mut conflict = false;
            for &(start, stop) in &entry.parts {
                if offset >= start && end <= stop {
                    duplicate = true;
                } else if offset < stop && start < end {
                    conflict = true;
                }
            }
            let invalid = entry.size.is_some_and(|size| end > size)
                || (!fragment.more && entry.data.len() > end);
            (duplicate, conflict, invalid)
        };
        if duplicate {
            return None;
        }
        if conflict || invalid {
            self.packets.remove(&key);
            return None;
        }
        let entry = self.packets.get_mut(&key)?;
        if !fragment.more {
            entry.size = Some(end);
        }
        if entry.data.len() < end {
            entry.data.resize(end, 0);
        }
        entry.data[offset..end].copy_from_slice(payload);
        if offset == 0 {
            let template = if header.src.is_ipv4() {
                &ip[..header.fixed]
            } else {
                &ip[..fragment.header_offset]
            };
            entry.template = Some(template.to_vec());
            entry.prev_next = fragment.prev_next;
            entry.protocol = header.protocol;
        }
        let mut i = 0;
        while i < entry.parts.len() && entry.parts[i].1 < offset {
            i += 1;
        }
        let mut j = i;
        let mut start = offset;
        let mut stop = end;
        while j < entry.parts.len() && entry.parts[j].0 <= stop {
            start = start.min(entry.parts[j].0);
            stop = stop.max(entry.parts[j].1);
            j += 1;
        }
        entry.parts.splice(i..j, [(start, stop)]);
        let complete = entry
            .size
            .is_some_and(|size| entry.parts.len() == 1 && entry.parts[0] == (0, size));
        if !complete {
            return None;
        }
        let entry = self.packets.remove(&key)?;
        let mut payload = entry.data;
        payload.truncate(entry.size?);
        let template = entry.template?;
        let mut packet = Vec::with_capacity(template.len() + payload.len());
        if header.src.is_ipv4() {
            packet.extend_from_slice(&template);
            let total = u16::try_from(packet.len() + payload.len()).ok()?;
            packet[2..4].copy_from_slice(&total.to_be_bytes());
            let head_flags = u16::from_be_bytes([packet[6], packet[7]]) & 0x4000;
            packet[6..8].copy_from_slice(&head_flags.to_be_bytes());
            packet[10] = 0;
            packet[11] = 0;
            let sum = !(fold(bytes_sum(&packet)) as u16);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        } else {
            packet.extend_from_slice(&template);
            packet[entry.prev_next] = entry.protocol;
            let length = u16::try_from(packet.len() - 40 + payload.len()).ok()?;
            packet[4..6].copy_from_slice(&length.to_be_bytes());
        }
        packet.extend_from_slice(&payload);
        Some(packet)
    }
}

fn fold(mut sum: u32) -> u32 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

fn bytes_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    fold(sum)
}

fn pseudo_sum(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> u32 {
    let sum = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => bytes_sum(&s.octets()) + bytes_sum(&d.octets()),
        (IpAddr::V6(s), IpAddr::V6(d)) => bytes_sum(&s.octets()) + bytes_sum(&d.octets()),
        _ => return 0,
    };
    fold(sum + u32::from(protocol) + len as u32)
}

fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, data: &[u8]) -> u16 {
    let sum = fold(pseudo_sum(src, dst, protocol, data.len()) + bytes_sum(data));
    !(sum as u16)
}

impl Link {
    fn send_udp(&mut self, src: SocketAddr, dst: SocketAddr, payload: &[u8], id: u32) {
        if src.is_ipv4() != dst.is_ipv4() {
            return;
        }
        let Ok(length) = u16::try_from(8 + payload.len()) else {
            return;
        };
        let mut data = Vec::with_capacity(8 + payload.len());
        data.extend_from_slice(&src.port().to_be_bytes());
        data.extend_from_slice(&dst.port().to_be_bytes());
        data.extend_from_slice(&length.to_be_bytes());
        data.extend_from_slice(&[0, 0]);
        data.extend_from_slice(payload);
        let sum = transport_checksum(src.ip(), dst.ip(), 17, &data);
        let sum = if sum == 0 { 0xffff } else { sum };
        data[6..8].copy_from_slice(&sum.to_be_bytes());
        self.send_ip(src.ip(), dst.ip(), 17, &data, id);
    }

    fn send_ip(&mut self, src: IpAddr, dst: IpAddr, protocol: u8, data: &[u8], id: u32) {
        if data.len() > usize::from(u16::MAX) {
            return;
        }
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                const HEADER: usize = 20;
                let Some(total) = HEADER.checked_add(data.len()) else {
                    return;
                };
                if total > usize::from(u16::MAX) {
                    return;
                }
                let mut header = [0u8; HEADER];
                header[0] = 0x45;
                header[4..6].copy_from_slice(&(id as u16).to_be_bytes());
                header[8] = 64;
                header[9] = protocol;
                header[12..16].copy_from_slice(&src.octets());
                header[16..20].copy_from_slice(&dst.octets());
                let finish = |header: &mut [u8; HEADER], total: usize| {
                    header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
                    header[10] = 0;
                    header[11] = 0;
                    let sum = !(fold(bytes_sum(header)) as u16);
                    header[10..12].copy_from_slice(&sum.to_be_bytes());
                };
                if total <= self.mtu {
                    header[6..8].copy_from_slice(
                        &(if protocol == 6 { 0x4000u16 } else { 0 }).to_be_bytes(),
                    );
                    finish(&mut header, total);
                    let mut packet = Vec::with_capacity(total);
                    packet.extend_from_slice(&header);
                    packet.extend_from_slice(data);
                    self.output.push_back(packet);
                    return;
                }
                let room = (self.mtu - HEADER) & !7;
                if room < 8 {
                    return;
                }
                let mut offset = 0;
                while offset < data.len() {
                    let part = room.min(data.len() - offset);
                    let last = offset + part == data.len();
                    let flags = ((offset / 8) as u16) | if last { 0 } else { 0x2000 };
                    header[6..8].copy_from_slice(&flags.to_be_bytes());
                    finish(&mut header, HEADER + part);
                    let mut packet = Vec::with_capacity(HEADER + part);
                    packet.extend_from_slice(&header);
                    packet.extend_from_slice(&data[offset..offset + part]);
                    self.output.push_back(packet);
                    offset += part;
                }
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                const HEADER: usize = 40;
                const FRAGMENT: usize = 8;
                let Some(total) = HEADER.checked_add(data.len()) else {
                    return;
                };
                let mut header = [0u8; HEADER];
                header[0] = 0x60;
                header[7] = 64;
                header[8..24].copy_from_slice(&src.octets());
                header[24..40].copy_from_slice(&dst.octets());
                if total <= self.mtu && data.len() <= usize::from(u16::MAX) {
                    header[4..6].copy_from_slice(&(data.len() as u16).to_be_bytes());
                    header[6] = protocol;
                    let mut packet = Vec::with_capacity(total);
                    packet.extend_from_slice(&header);
                    packet.extend_from_slice(data);
                    self.output.push_back(packet);
                    return;
                }
                let room = (self.mtu - HEADER - FRAGMENT) & !7;
                if room < 8 {
                    return;
                }
                let mut offset = 0;
                while offset < data.len() {
                    let part = room.min(data.len() - offset);
                    let last = offset + part == data.len();
                    header[4..6].copy_from_slice(&((FRAGMENT + part) as u16).to_be_bytes());
                    header[6] = 44;
                    let mut packet = Vec::with_capacity(HEADER + FRAGMENT + part);
                    packet.extend_from_slice(&header);
                    packet.push(protocol);
                    packet.push(0);
                    let flags = (offset as u16) | if last { 0 } else { 1 };
                    packet.extend_from_slice(&flags.to_be_bytes());
                    packet.extend_from_slice(&id.to_be_bytes());
                    packet.extend_from_slice(&data[offset..offset + part]);
                    self.output.push_back(packet);
                    offset += part;
                }
            }
            _ => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wireguard::device::Device;
    use boringtun::x25519::{PublicKey, StaticSecret};
    use bytes::Bytes;
    use serde_json::json;
    use std::{
        net::{IpAddr, SocketAddr},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::mpsc,
        time,
    };
    use xray_common::{Destination, Network, PacketConn, UdpPacket};

    fn config(
        local: &str,
        secret: [u8; 32],
        peer: &StaticSecret,
        allowed: &[&str],
        client: bool,
    ) -> Arc<Config> {
        let public = PublicKey::from(peer);
        let mut peer_config = json!({
            "publicKey": hex::encode(public.as_bytes()),
        });
        if client {
            peer_config["endpoint"] = json!("127.0.0.1:1");
        }
        peer_config["allowedIPs"] = json!(allowed);
        Config::parse(
            &json!({
                "secretKey": hex::encode(secret),
                "address": [local],
                "peers": [peer_config],
            }),
            client,
        )
        .unwrap()
    }

    fn icmp_request(src: &str, dst: &str, body: &[u8]) -> Vec<u8> {
        let src: IpAddr = src.parse().unwrap();
        let dst: IpAddr = dst.parse().unwrap();
        let v6 = src.is_ipv6();
        let mut message = if v6 {
            vec![128, 0, 0, 0, 0x12, 0x34, 0, 7]
        } else {
            vec![8, 0, 0, 0, 0x12, 0x34, 0, 7]
        };
        message.extend_from_slice(body);
        let sum = if v6 {
            !(fold(pseudo_sum(src, dst, 58, message.len()) + bytes_sum(&message)) as u16)
        } else {
            !(fold(bytes_sum(&message)) as u16)
        };
        message[2..4].copy_from_slice(&sum.to_be_bytes());
        if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) {
            let mut packet = vec![0u8; 20];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&((20 + message.len()) as u16).to_be_bytes());
            packet[8] = 64;
            packet[9] = 1;
            packet[12..16].copy_from_slice(&s.octets());
            packet[16..20].copy_from_slice(&d.octets());
            let sum = !(fold(bytes_sum(&packet)) as u16);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
            packet.extend_from_slice(&message);
            packet
        } else if let (IpAddr::V6(s), IpAddr::V6(d)) = (src, dst) {
            let mut packet = vec![0u8; 40];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(message.len() as u16).to_be_bytes());
            packet[6] = 58;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&s.octets());
            packet[24..40].copy_from_slice(&d.octets());
            packet.extend_from_slice(&message);
            packet
        } else {
            unreachable!()
        }
    }

    #[test]
    fn inbound_answers_icmp_echo_requests() {
        let server_secret = [7u8; 32];
        let client_secret = StaticSecret::from([9u8; 32]);
        let config = config(
            "10.66.0.1",
            server_secret,
            &client_secret,
            &["10.66.0.2/32"],
            false,
        );
        let mut stack = Stack::new(config.clone());
        let (tx, _rx) = mpsc::channel(8);
        let role = Role::Server("wg".into(), tx);
        for (src, dst, reply) in [
            ("10.66.0.2", "1.1.1.1", 0u8),
            ("fd00::2", "2606:4700:4700::1111", 129u8),
        ] {
            let body = b"xray wireguard ping";
            let packet = icmp_request(src, dst, body);
            let mut damaged = packet.clone();
            *damaged.last_mut().unwrap() ^= 1;
            stack.input(damaged, &role);
            assert!(stack.link.output.is_empty());
            stack.input(packet, &role);
            assert_eq!(stack.link.output.len(), 1);
            let output = stack.link.output.pop_front().unwrap();
            let header = Header::parse(&output).unwrap();
            let expected_src: IpAddr = dst.parse().unwrap();
            let expected_dst: IpAddr = src.parse().unwrap();
            assert_eq!(header.src, expected_src);
            assert_eq!(header.dst, expected_dst);
            let message = &output[header.size..];
            assert_eq!(message[0], reply);
            assert_eq!(message[1], 0);
            assert_eq!(&message[8..], body);
            let valid = if header.protocol == 58 {
                fold(pseudo_sum(header.src, header.dst, 58, message.len()) + bytes_sum(message))
                    == 0xffff
            } else {
                fold(bytes_sum(message)) == 0xffff
            };
            assert!(valid, "bad ICMP checksum in reply");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn tunnel_carries_tcp_and_fragmented_udp() {
        let server_secret = StaticSecret::from([7u8; 32]);
        let client_secret = StaticSecret::from([9u8; 32]);
        let server_config = config(
            "10.66.0.1",
            [7u8; 32],
            &client_secret,
            &["10.66.0.2/32"],
            false,
        );
        let client_config = config("10.66.0.2", [9u8; 32], &server_secret, &["0.0.0.0/0"], true);
        let server_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_socket.connect(server_addr).await.unwrap();
        let server_device = Device::new(server_config.clone(), server_socket, None);
        let client_device =
            Device::new(client_config.clone(), client_socket, Some((0, server_addr)));
        let (tx, mut accepted) = mpsc::channel(8);
        let (dialer, client_role) = Dialer::channel();
        let server_task = tokio::spawn(serve(
            server_config,
            vec![server_device],
            Role::Server("wg".into(), tx),
        ));
        let client_task = tokio::spawn(serve(client_config, vec![client_device], client_role));

        // TCP: a megabyte crosses the smoltcp TCP stack and is echoed back.
        let stream = time::timeout(
            Duration::from_secs(10),
            dialer.tcp("192.0.2.1:7".parse().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        let (ctx, accepted_flow) = time::timeout(Duration::from_secs(10), accepted.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ctx.inbound_tag, "wg");
        assert_eq!(ctx.destination.NetAddr(), "192.0.2.1:7");
        assert_eq!(ctx.source.ip(), "10.66.0.2".parse::<IpAddr>().unwrap());
        let Accepted::Tcp(server_stream) = accepted_flow else {
            panic!("expected TCP flow");
        };
        let sent: Vec<u8> = (0..(1usize << 20)).map(|i| (i % 251) as u8).collect();
        let expected = sent.clone();
        let echo_expected = expected.clone();
        let echo = tokio::spawn(async move {
            let mut server_stream = server_stream;
            let mut received = vec![0; echo_expected.len()];
            server_stream.read_exact(&mut received).await.unwrap();
            assert_eq!(received, echo_expected);
            server_stream.write_all(&received).await.unwrap();
            server_stream.shutdown().await.unwrap();
        });
        let (mut reader, mut writer) = tokio::io::split(stream);
        let writing = tokio::spawn(async move {
            writer.write_all(&sent).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut received = vec![0; expected.len()];
        time::timeout(Duration::from_secs(20), reader.read_exact(&mut received))
            .await
            .unwrap()
            .unwrap();
        writing.await.unwrap();
        echo.await.unwrap();
        assert_eq!(received, expected);

        // UDP: 3000-byte datagrams need IPv4 fragmentation in both directions.
        let mut pipe = time::timeout(
            Duration::from_secs(10),
            dialer.udp("192.0.2.1:7".parse().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        let payload: Vec<u8> = (0..3000usize).map(|i| (i % 199) as u8).collect();
        let target = Destination {
            Network: Network::UDP,
            Address: "192.0.2.1".parse().unwrap(),
            Port: 7,
        };
        pipe.write_packet(UdpPacket {
            payload: Bytes::from(payload.clone()),
            source: None,
            destination: target.clone(),
        })
        .await
        .unwrap();
        let (ctx, accepted_flow) = time::timeout(Duration::from_secs(10), accepted.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ctx.destination.NetAddr(), "192.0.2.1:7");
        let Accepted::Udp(mut conn) = accepted_flow else {
            panic!("expected UDP flow");
        };
        let packet = time::timeout(Duration::from_secs(10), conn.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(packet.payload.as_ref(), payload.as_slice());
        assert_eq!(packet.destination.NetAddr(), "192.0.2.1:7");
        let peer = packet.source.unwrap();
        assert_eq!(peer.ip(), "10.66.0.2".parse::<IpAddr>().unwrap());
        conn.write_packet(UdpPacket {
            payload: Bytes::from(payload.clone()),
            source: Some(SocketAddr::from(([192, 0, 2, 1], 7))),
            destination: Destination::from_socket(Network::UDP, peer),
        })
        .await
        .unwrap();
        let reply = time::timeout(Duration::from_secs(10), pipe.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.payload.as_ref(), payload.as_slice());
        assert_eq!(reply.destination.NetAddr(), "192.0.2.1:7");

        drop(pipe);
        client_task.abort();
        server_task.abort();
        let _ = client_task.await;
        let _ = server_task.await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbound_half_close_keeps_reading() {
        let server_secret = StaticSecret::from([11u8; 32]);
        let client_secret = StaticSecret::from([13u8; 32]);
        let server_config = config(
            "10.66.0.1",
            [11u8; 32],
            &client_secret,
            &["10.66.0.2/32"],
            false,
        );
        let client_config = config(
            "10.66.0.2",
            [13u8; 32],
            &server_secret,
            &["0.0.0.0/0"],
            true,
        );
        let server_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_socket.local_addr().unwrap();
        let client_socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_socket.connect(server_addr).await.unwrap();
        let server_device = Device::new(server_config.clone(), server_socket, None);
        let client_device =
            Device::new(client_config.clone(), client_socket, Some((0, server_addr)));
        let (tx, mut accepted) = mpsc::channel(8);
        let (dialer, client_role) = Dialer::channel();
        let server_task = tokio::spawn(serve(
            server_config,
            vec![server_device],
            Role::Server("wg".into(), tx),
        ));
        let client_task = tokio::spawn(serve(client_config, vec![client_device], client_role));

        let mut stream = time::timeout(
            Duration::from_secs(10),
            dialer.tcp("192.0.2.1:443".parse().unwrap()),
        )
        .await
        .unwrap()
        .unwrap();
        let (_, flow) = time::timeout(Duration::from_secs(10), accepted.recv())
            .await
            .unwrap()
            .unwrap();
        let Accepted::Tcp(mut server_stream) = flow else {
            panic!("expected TCP flow");
        };
        // Closing the write half must not abort the receive half.
        server_stream.shutdown().await.unwrap();
        stream.write_all(b"still here").await.unwrap();
        let mut received = [0u8; 10];
        time::timeout(
            Duration::from_secs(10),
            server_stream.read_exact(&mut received),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&received, b"still here");
        stream.shutdown().await.unwrap();
        let mut end = [0u8; 1];
        assert_eq!(server_stream.read(&mut end).await.unwrap(), 0);

        client_task.abort();
        server_task.abort();
        let _ = client_task.await;
        let _ = server_task.await;
    }

    #[test]
    fn ipv4_udp_fragments_roundtrip() {
        let mut link = Link {
            mtu: 1420,
            input: None,
            output: VecDeque::new(),
        };
        let payload: Vec<u8> = (0..3000usize).map(|i| (i % 199) as u8).collect();
        let src = SocketAddr::from(([10, 66, 0, 2], 40000));
        let dst = SocketAddr::from(([192, 0, 2, 1], 7));
        link.send_udp(src, dst, &payload, 0x12345678);
        assert!(link.output.len() > 1);
        let mut reassembly = Reassembly::default();
        let mut result = None;
        for fragment in link.output {
            if let Some(packet) = reassembly.packet(fragment) {
                assert!(result.is_none());
                result = Some(packet);
            }
        }
        let packet = result.unwrap();
        let header = Header::parse(&packet).unwrap();
        assert_eq!(header.src, src.ip());
        assert_eq!(header.dst, dst.ip());
        assert_eq!(header.protocol, 17);
        let datagram = Datagram::new_checked(&packet[header.size..]).unwrap();
        assert!(datagram.verify_checksum(&src.ip().into(), &dst.ip().into()));
        assert_eq!(datagram.payload(), payload.as_slice());
    }

    #[test]
    fn ipv6_udp_fragments_roundtrip() {
        let mut link = Link {
            mtu: 1280,
            input: None,
            output: VecDeque::new(),
        };
        let payload: Vec<u8> = (0..3000usize).map(|i| (i % 199) as u8).collect();
        let src: SocketAddr = "[fd00::2]:40000".parse().unwrap();
        let dst: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
        link.send_udp(src, dst, &payload, 0xabcdef01);
        assert!(link.output.len() > 1);
        let mut reassembly = Reassembly::default();
        let mut result = None;
        for fragment in link.output {
            if let Some(packet) = reassembly.packet(fragment) {
                assert!(result.is_none());
                result = Some(packet);
            }
        }
        let packet = result.unwrap();
        let header = Header::parse(&packet).unwrap();
        assert_eq!(header.src, src.ip());
        assert_eq!(header.dst, dst.ip());
        assert_eq!(header.protocol, 17);
        let datagram = Datagram::new_checked(&packet[header.size..]).unwrap();
        assert!(datagram.verify_checksum(&src.ip().into(), &dst.ip().into()));
        assert_eq!(datagram.payload(), payload.as_slice());
    }
}
