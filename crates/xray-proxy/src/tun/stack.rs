//! Userspace IPv4/IPv6 stack for the TUN inbound (smoltcp for TCP, full-cone NAT for UDP).
use super::{
    Config,
    device::Tun,
    log_general, log_inner,
    packet::{self, Header, Reassembly, TCP_HEADER_SIZE, UDP_HEADER_SIZE},
    record_accepted,
};
use crate::{Dispatcher, SessionContext};
use bytes::Bytes;
use smoltcp::{
    iface::{Config as InterfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, State},
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{HardwareAddress, IpCidr},
};
use std::{
    collections::{HashMap, VecDeque},
    future::poll_fn,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf, duplex},
    sync::mpsc,
    task::JoinSet,
    time,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    BoxedStream, Destination, Network, PacketConn, PacketPipe, Result, UdpPacket, XrayError,
    log::Severity,
};

const MAX_FLOWS: usize = 4096;
const TCP_BUFFER: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const UDP_IDLE: Duration = Duration::from_secs(300);
const UDP_QUEUE_LIMIT: usize = 1024;
const ACCEPT_QUEUE: usize = 128;

pub(crate) enum Accepted {
    Tcp(BoxedStream),
    Udp(Box<dyn PacketConn>),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Flow {
    /// The remote target the system opened the connection to.
    local: SocketAddr,
    /// The system's source endpoint.
    remote: SocketAddr,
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

struct TcpFlow {
    handle: SocketHandle,
    pipe: Option<DuplexStream>,
    read_closed: bool,
    created: Instant,
}

impl TcpFlow {
    fn advance(
        &mut self,
        flow: Flow,
        socket: &mut tcp::Socket<'_>,
        tag: &str,
        user_level: u32,
        tx: &mpsc::Sender<(SessionContext, Accepted)>,
    ) -> bool {
        if socket.state() == State::Closed || socket.state() == State::Listen {
            return false;
        }
        if self.pipe.is_none() {
            if socket.may_send() {
                let (app, pipe) = duplex(TCP_BUFFER);
                let mut ctx = SessionContext::new(
                    tag,
                    flow.remote,
                    Destination::from_socket(Network::TCP, flow.local),
                );
                ctx.inbound_protocol = "tun".into();
                ctx.user_level = user_level;
                if tx.try_send((ctx, Accepted::Tcp(Box::new(app)))).is_err() {
                    socket.abort();
                }
                self.pipe = Some(pipe);
            } else if self.created.elapsed() > CONNECT_TIMEOUT {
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
    /// The system's source endpoint; this is the full-cone NAT key.
    src: SocketAddr,
    /// The first target chosen for this source, used when a reply has no address.
    dst: SocketAddr,
    last: Instant,
}

struct Stack {
    tag: String,
    user_level: u32,
    mtu: usize,
    link: Link,
    iface: Interface,
    sockets: SocketSet<'static>,
    tcp: HashMap<Flow, TcpFlow>,
    udp: HashMap<SocketAddr, UdpFlow>,
    fragments: Reassembly,
    next_id: u32,
    start: Instant,
    tx: mpsc::Sender<(SessionContext, Accepted)>,
}

impl Stack {
    fn new(
        tag: String,
        user_level: u32,
        mtu: usize,
        tx: mpsc::Sender<(SessionContext, Accepted)>,
    ) -> Self {
        let mut link = Link {
            mtu,
            input: None,
            output: VecDeque::new(),
        };
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = rand::random();
        let iface = Interface::new(iface_config, &mut link, StackInstant::ZERO);
        Self {
            tag,
            user_level,
            mtu,
            link,
            iface,
            sockets: SocketSet::new(Vec::new()),
            tcp: HashMap::new(),
            udp: HashMap::new(),
            fragments: Reassembly::default(),
            next_id: rand::random(),
            start: Instant::now(),
            tx,
        }
    }

    fn poll(&mut self) -> Duration {
        let now = StackInstant::from_micros(self.start.elapsed().as_micros() as i64);
        self.iface.poll(now, &mut self.link, &mut self.sockets);
        let tag = self.tag.clone();
        let user_level = self.user_level;
        let tx = self.tx.clone();
        self.tcp.retain(|flow, state| {
            let socket = self.sockets.get_mut::<tcp::Socket>(state.handle);
            if state.advance(*flow, socket, &tag, user_level, &tx) {
                return true;
            }
            self.sockets.remove(state.handle);
            false
        });
        self.udp
            .retain(|_, state| !state.pipe.tx.is_closed() && state.last.elapsed() < UDP_IDLE);
        self.iface
            .poll_delay(now, &self.sockets)
            .map_or(Duration::from_secs(1), |d| {
                Duration::from_micros(d.total_micros()).min(Duration::from_secs(1))
            })
    }

    fn poll_io(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let mut progress = false;
        for state in self.tcp.values_mut() {
            progress |= state.pump(self.sockets.get_mut::<tcp::Socket>(state.handle), cx);
        }
        for state in self.udp.values_mut() {
            loop {
                match state.pipe.rx.poll_recv(cx) {
                    Poll::Ready(Some(packet)) => {
                        state.last = Instant::now();
                        let responder = if let Some(source) = packet.source {
                            source
                        } else if let Some(addr) = packet.destination.socket_addr() {
                            addr
                        } else {
                            log_general(
                                Severity::Error,
                                &format!(
                                    "impossible domain packet {} reply via original target {}",
                                    packet.destination,
                                    Destination::from_socket(Network::UDP, state.dst)
                                ),
                            );
                            state.dst
                        };
                        let responder = canonical(responder);
                        let dst = canonical(state.src);
                        if responder.ip().is_ipv4() == dst.ip().is_ipv4() {
                            self.next_id = self.next_id.wrapping_add(1);
                            let packets = packet::build_udp_packets(
                                responder,
                                dst,
                                &packet.payload,
                                self.next_id,
                                self.mtu,
                            );
                            for packet in packets {
                                self.link.output.push_back(packet);
                            }
                        }
                        progress = true;
                        if self.link.output.len() >= 64 {
                            break;
                        }
                    }
                    Poll::Ready(None) => {
                        // The dispatcher closed its end.
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }
        if progress {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn input(&mut self, packet: &[u8]) {
        let Some(ip) = self.fragments.packet(packet.to_vec()) else {
            return;
        };
        let Some(header) = Header::parse(&ip) else {
            return;
        };
        if !valid_addresses(header.src, header.dst) {
            return;
        }
        match header.protocol {
            packet::PROTO_TCP => self.handle_tcp(&header, &ip),
            packet::PROTO_UDP => self.handle_udp(&header, &ip),
            packet::PROTO_ICMPV4 | packet::PROTO_ICMPV6 => self.handle_icmp(&header, &ip),
            _ => {}
        }
    }

    fn handle_tcp(&mut self, header: &Header, ip: &[u8]) {
        let payload = &ip[header.size..header.end];
        if payload.len() < TCP_HEADER_SIZE {
            return;
        }
        let size = usize::from(payload[12] >> 4) * 4;
        if size < TCP_HEADER_SIZE || size > payload.len() {
            return;
        }
        let src_port = u16::from_be_bytes([payload[0], payload[1]]);
        let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        let flags = payload[13];
        let seq = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let ack = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
        let flow = Flow {
            local: SocketAddr::new(header.dst, dst_port),
            remote: SocketAddr::new(header.src, src_port),
        };
        const SYN: u8 = 0x02;
        const ACK: u8 = 0x10;
        const RST: u8 = 0x04;
        if !self.tcp.contains_key(&flow) {
            if flags & SYN != 0 && flags & ACK == 0 {
                if !packet::transport_valid(header.src, header.dst, packet::PROTO_TCP, payload) {
                    return;
                }
                if self.tcp.len() + self.udp.len() >= MAX_FLOWS {
                    return;
                }
                let mut socket = tcp_socket();
                if socket.listen(flow.local).is_err() {
                    return;
                }
                self.tcp.insert(
                    flow,
                    TcpFlow {
                        handle: self.sockets.add(socket),
                        pipe: None,
                        read_closed: false,
                        created: Instant::now(),
                    },
                );
            } else {
                if flags & RST == 0 {
                    self.next_id = self.next_id.wrapping_add(1);
                    let has_ack = flags & ACK != 0;
                    let (rst_seq, rst_ack) = if has_ack {
                        (ack, 0)
                    } else {
                        let mut end = seq.wrapping_add(payload.len().saturating_sub(size) as u32);
                        if flags & (SYN | 0x01) != 0 {
                            end = end.wrapping_add(1);
                        }
                        (0, end)
                    };
                    let packets = packet::build_tcp_rst(
                        flow.local,
                        flow.remote,
                        rst_seq,
                        rst_ack,
                        has_ack,
                        self.next_id,
                    );
                    for packet in packets {
                        self.link.output.push_back(packet);
                    }
                }
                return;
            }
        }
        // smoltcp 0.11's AnyIP applies only to IPv4. There is exactly one
        // pending input packet; bind its original destination for that poll.
        if !self.iface.has_ip_addr(header.dst) {
            self.iface.update_ip_addrs(|ips| {
                ips.clear();
                ips.push(IpCidr::new(
                    header.dst.into(),
                    if header.dst.is_ipv4() { 32 } else { 128 },
                ))
                .expect("single interface address");
            });
        }
        self.link.input = Some(ip.to_vec());
    }

    fn handle_udp(&mut self, header: &Header, ip: &[u8]) {
        let payload = &ip[header.size..header.end];
        if payload.len() < UDP_HEADER_SIZE {
            return;
        }
        let src_port = u16::from_be_bytes([payload[0], payload[1]]);
        let dst_port = u16::from_be_bytes([payload[2], payload[3]]);
        let size = usize::from(u16::from_be_bytes([payload[4], payload[5]]));
        if size < UDP_HEADER_SIZE || size > payload.len() {
            return;
        }
        let datagram = &payload[..size];
        let checksum = u16::from_be_bytes([datagram[6], datagram[7]]);
        if header.src.is_ipv6() && checksum == 0 {
            return;
        }
        if checksum != 0
            && !packet::transport_valid(header.src, header.dst, packet::PROTO_UDP, datagram)
        {
            return;
        }
        let payload = &datagram[UDP_HEADER_SIZE..];
        let src = SocketAddr::new(header.src, src_port);
        let dst = SocketAddr::new(header.dst, dst_port);
        let destination = Destination::from_socket(Network::UDP, dst);
        let packet = UdpPacket {
            payload: Bytes::copy_from_slice(payload),
            source: Some(src),
            destination,
        };
        if let Some(state) = self.udp.get_mut(&src) {
            state.last = Instant::now();
            if state.pipe.tx.try_send(packet).is_err() {
                log_general(
                    Severity::Debug,
                    &format!(
                        "drop udp with size {} to {} original {} > queue full",
                        payload.len(),
                        dst,
                        state.dst
                    ),
                );
            }
            return;
        }
        if self.udp.len() + self.tcp.len() >= MAX_FLOWS {
            return;
        }
        let (app, pipe) = PacketPipe::pair(UDP_QUEUE_LIMIT);
        let mut ctx = SessionContext::new(
            self.tag.clone(),
            src,
            Destination::from_socket(Network::UDP, dst),
        );
        ctx.inbound_protocol = "tun".into();
        ctx.user_level = self.user_level;
        if self
            .tx
            .try_send((ctx, Accepted::Udp(Box::new(app))))
            .is_err()
        {
            return;
        }
        if pipe.tx.try_send(packet).is_err() {
            log_general(
                Severity::Debug,
                &format!(
                    "drop udp with size {} to {} original {} > queue full 2",
                    payload.len(),
                    dst,
                    dst
                ),
            );
        }
        self.udp.insert(
            src,
            UdpFlow {
                pipe,
                src,
                dst,
                last: Instant::now(),
            },
        );
    }

    fn handle_icmp(&mut self, header: &Header, ip: &[u8]) {
        let payload = &ip[header.size..header.end];
        if payload.len() < 8 {
            return;
        }
        let valid = if header.protocol == packet::PROTO_ICMPV6 {
            packet::transport_valid(header.src, header.dst, packet::PROTO_ICMPV6, payload)
        } else {
            packet::fold(packet::bytes_sum(payload)) == 0xffff
        };
        if !valid {
            return;
        }
        self.next_id = self.next_id.wrapping_add(1);
        if let Some(packets) = packet::build_icmp_reply(header, ip, self.next_id, self.mtu) {
            for packet in packets {
                self.link.output.push_back(packet);
            }
        }
    }
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
            None => addr,
        },
        _ => addr,
    }
}

fn valid_addresses(src: IpAddr, dst: IpAddr) -> bool {
    let bad = |ip: IpAddr| {
        ip.is_loopback()
            || ip.is_multicast()
            || match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some(),
                IpAddr::V4(_) => false,
            }
    };
    if bad(src) || bad(dst) || dst.is_unspecified() {
        return false;
    }
    if dst == IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)) {
        return false;
    }
    true
}

fn spawn_dispatch(
    tasks: &mut JoinSet<()>,
    dispatcher: Arc<dyn Dispatcher>,
    ctx: SessionContext,
    flow: Accepted,
) {
    tasks.spawn(async move {
        let source = Destination::from_socket(ctx.destination.Network, ctx.source);
        let destination = ctx.destination.clone();
        record_accepted(source, &destination);
        let result = match flow {
            Accepted::Tcp(stream) => dispatcher.dispatch_tcp(ctx, stream).await,
            Accepted::Udp(conn) => dispatcher.dispatch_udp(ctx, conn).await,
        };
        if let Err(err) = result
            && !matches!(err, XrayError::Closed)
        {
            log_general(Severity::Error, &format!("connection closed > {err}"));
        }
    });
}

/// Reads packets from the TUN until cancelled, showing the stack to the dispatcher.
pub(crate) async fn serve(
    device: Arc<dyn Tun>,
    config: Arc<Config>,
    tag: String,
    dispatcher: Arc<dyn Dispatcher>,
    cancel: CancellationToken,
    _name: String,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<(SessionContext, Accepted)>(ACCEPT_QUEUE);
    let mut stack = Stack::new(tag, config.user_level, config.mtu, tx);
    let mut tasks = JoinSet::new();
    let mut buf = vec![0u8; 65536 + 64];
    loop {
        let delay = stack.poll();
        while let Ok((ctx, flow)) = rx.try_recv() {
            spawn_dispatch(&mut tasks, dispatcher.clone(), ctx, flow);
        }
        while let Some(ip) = stack.link.output.pop_front() {
            if let Err(err) = device.WritePacket(&ip, &[]).await {
                if !cancel.is_cancelled() {
                    log_inner(Severity::Debug, "failed to write packet", err);
                }
                break;
            }
        }
        if cancel.is_cancelled() {
            break;
        }
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = device.ReadPacket(&mut buf) => match result {
                Ok(n) if n > 0 => stack.input(&buf[..n]),
                Ok(_) => (),
                Err(XrayError::Closed) => break,
                Err(err) => {
                    if !cancel.is_cancelled() {
                        log_inner(Severity::Error, "[tun] failed to read a packet, no more are read", err);
                    }
                    break;
                }
            },
            Some((ctx, flow)) = rx.recv() => {
                spawn_dispatch(&mut tasks, dispatcher.clone(), ctx, flow);
            }
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                if let Err(err) = result {
                    log_inner(Severity::Debug, "tun flow failed", err);
                }
            }
            _ = poll_fn(|cx| stack.poll_io(cx)) => (),
            _ = time::sleep(delay) => (),
        }
    }
    drop(tasks);
    let _ = device.Close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsLookup, InboundHandler, ReverseRegistry, tun::device::from_fd};
    use async_trait::async_trait;
    use serde_json::json;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };
    use xray_config::InboundDetourConfig;

    struct TestDispatcher {
        tcp_calls: AtomicUsize,
        udp_calls: AtomicUsize,
        tcp_dest: Mutex<Option<String>>,
        udp_dest: Mutex<Option<String>>,
    }

    impl TestDispatcher {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                tcp_calls: AtomicUsize::new(0),
                udp_calls: AtomicUsize::new(0),
                tcp_dest: Mutex::new(None),
                udp_dest: Mutex::new(None),
            })
        }
    }

    struct NoReverse;

    #[async_trait]
    impl ReverseRegistry for NoReverse {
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

    #[async_trait]
    impl Dispatcher for TestDispatcher {
        async fn dispatch_tcp(&self, ctx: SessionContext, mut stream: BoxedStream) -> Result<()> {
            self.tcp_calls.fetch_add(1, Ordering::SeqCst);
            *self.tcp_dest.lock().unwrap() = Some(ctx.destination.to_string());
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await?;
            if n > 0 {
                stream.write_all(&buf[..n]).await?;
                stream.flush().await?;
            }
            Ok(())
        }

        async fn dispatch_udp(
            &self,
            ctx: SessionContext,
            mut conn: Box<dyn PacketConn>,
        ) -> Result<()> {
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            *self.udp_dest.lock().unwrap() = Some(ctx.destination.to_string());
            loop {
                let packet = conn.read_packet().await?;
                let responder = packet
                    .destination
                    .socket_addr()
                    .or(packet.source)
                    .unwrap_or(ctx.source);
                conn.write_packet(UdpPacket {
                    payload: packet.payload,
                    source: Some(responder),
                    destination: Destination::from_socket(Network::UDP, ctx.source),
                })
                .await?;
            }
        }

        async fn dial_outbound_tcp(&self, _tag: &str, _dest: &Destination) -> Result<BoxedStream> {
            Err(XrayError::Unsupported("dial".into()))
        }

        async fn dial_outbound_udp(
            &self,
            _tag: &str,
            _dest: &Destination,
        ) -> Result<Box<dyn PacketConn>> {
            Err(XrayError::Unsupported("dial".into()))
        }

        fn dns(&self) -> Option<Arc<dyn DnsLookup>> {
            None
        }

        fn reverse(&self) -> Arc<dyn ReverseRegistry> {
            Arc::new(NoReverse)
        }
    }

    fn config() -> Arc<Config> {
        let cfg = InboundDetourConfig {
            Tag: "tun".into(),
            Protocol: "tun".into(),
            Settings: json!({"name": "xray_tun", "mtu": 1500}),
            ..Default::default()
        };
        Arc::new(Config::parse(&cfg).unwrap())
    }

    fn socketpair() -> (i32, i32) {
        let mut fds = [0; 2];
        let ret = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(ret, 0, "socketpair: {}", std::io::Error::last_os_error());
        (fds[0], fds[1])
    }

    fn send_raw(fd: i32, vnet: usize, packet: &[u8]) {
        let mut data = vec![0u8; vnet];
        data.extend_from_slice(packet);
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        assert_eq!(
            n as usize,
            data.len(),
            "write: {}",
            std::io::Error::last_os_error()
        );
    }

    fn raw_send_packet(fd: i32, vnet: usize, packet: &[u8]) {
        send_raw(fd, vnet, packet);
    }

    async fn read_raw(fd: i32, vnet: usize) -> Vec<u8> {
        // The peer end is a raw fd; poll it asynchronously without taking ownership.
        let mut buf = vec![0u8; 65536 + vnet];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n >= 0 {
                return buf[vnet..n as usize].to_vec();
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                tokio::time::sleep(Duration::from_millis(1)).await;
                continue;
            }
            panic!("read failed: {err}");
        }
    }

    fn tcp_segment(
        src: SocketAddr,
        dst: SocketAddr,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = [0u8; TCP_HEADER_SIZE];
        tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
        tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&ack.to_be_bytes());
        tcp[12] = ((TCP_HEADER_SIZE / 4) as u8) << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());
        let mut data = tcp.to_vec();
        data.extend_from_slice(payload);
        let sum = packet::transport_checksum(src.ip(), dst.ip(), packet::PROTO_TCP, &data);
        data[16..18].copy_from_slice(&sum.to_be_bytes());
        let mut packets =
            packet::build_ip_packets(src.ip(), dst.ip(), packet::PROTO_TCP, &data, 1, 1500);
        packets.remove(0)
    }

    struct TcpPeer {
        peer: i32,
        vnet: usize,
        local: SocketAddr,
        remote: SocketAddr,
        seq: u32,
        ack: u32,
    }

    impl TcpPeer {
        fn new(peer: i32, vnet: usize, local: SocketAddr, remote: SocketAddr) -> Self {
            Self {
                peer,
                vnet,
                local,
                remote,
                seq: 1000,
                ack: 0,
            }
        }

        fn send(&mut self, flags: u8, payload: &[u8]) {
            let pkt = tcp_segment(self.local, self.remote, self.seq, self.ack, flags, payload);
            raw_send_packet(self.peer, self.vnet, &pkt);
            self.seq = self.seq.wrapping_add(payload.len() as u32);
            if flags & 0x02 != 0 || flags & 0x01 != 0 {
                self.seq = self.seq.wrapping_add(1);
            }
        }

        async fn expect(&mut self, want_flags: u8, want_payload: &[u8]) -> Vec<u8> {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let packet = timeout(Duration::from_secs(5), read_raw(self.peer, self.vnet))
                    .await
                    .expect("packet timeout");
                let header = Header::parse(&packet).expect("ip header");
                assert_eq!(header.dst, self.local.ip());
                let tcp = &packet[header.size..header.end];
                let flags = tcp[13];
                let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
                let data_offset = usize::from(tcp[12] >> 4) * 4;
                let payload = &tcp[data_offset..];
                if flags & want_flags != 0 && (want_payload.is_empty() || payload == want_payload) {
                    self.ack = seq.wrapping_add(payload.len() as u32);
                    if flags & 0x02 != 0 || flags & 0x01 != 0 {
                        self.ack = self.ack.wrapping_add(1);
                    }
                    return payload.to_vec();
                }
                assert!(
                    Instant::now() < deadline,
                    "unexpected TCP segment flags={flags:#x}"
                );
            }
        }
    }

    async fn recv_udp_packet(fd: i32, vnet: usize) -> (Header, Vec<u8>) {
        let packet = timeout(Duration::from_secs(5), read_raw(fd, vnet))
            .await
            .expect("udp packet timeout");
        let header = Header::parse(&packet).expect("ip header");
        let udp = &packet[header.size..header.end];
        assert_eq!(udp.len(), usize::from(u16::from_be_bytes([udp[4], udp[5]])));
        assert!(packet::transport_valid(
            header.src,
            header.dst,
            packet::PROTO_UDP,
            udp
        ));
        (header, udp[UDP_HEADER_SIZE..].to_vec())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fd_injected_tcp_roundtrip() {
        let (tun_fd, peer) = socketpair();
        let vnet = 10usize;
        let device = from_fd(tun_fd, vnet).unwrap();
        let dispatcher = TestDispatcher::new();
        let inbound = super::super::Inbound::with_device("tun", config(), device);
        let cancel = CancellationToken::new();
        inbound
            .start(dispatcher.clone(), cancel.clone())
            .await
            .unwrap();

        let local: SocketAddr = "192.168.1.2:40000".parse().unwrap();
        let remote: SocketAddr = "198.51.100.1:8080".parse().unwrap();
        let mut peer = TcpPeer::new(peer, vnet, local, remote);
        peer.send(0x02, &[]); // SYN
        peer.expect(0x12, &[]).await; // SYN-ACK
        peer.send(0x10, &[]); // ACK
        peer.send(0x18, b"ping"); // PSH-ACK
        assert_eq!(peer.expect(0x18, b"ping").await, b"ping");
        assert_eq!(dispatcher.tcp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            dispatcher.tcp_dest.lock().unwrap().as_deref(),
            Some("tcp:198.51.100.1:8080")
        );

        cancel.cancel();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fullcone_udp_nat_roundtrip() {
        let (tun_fd, peer) = socketpair();
        let vnet = 10usize;
        let device = from_fd(tun_fd, vnet).unwrap();
        let dispatcher = TestDispatcher::new();
        let inbound = super::super::Inbound::with_device("tun", config(), device);
        let cancel = CancellationToken::new();
        inbound
            .start(dispatcher.clone(), cancel.clone())
            .await
            .unwrap();

        // A single flow is keyed by the source endpoint; subsequent packets
        // may target different destinations and replies keep their source.
        let udp_src: SocketAddr = "192.168.1.2:5555".parse().unwrap();
        let target1: SocketAddr = "198.51.100.7:53".parse().unwrap();
        let target2: SocketAddr = "203.0.113.9:5353".parse().unwrap();
        let udp1 = packet::build_udp_packets(udp_src, target1, b"query-one", 21, 1500).remove(0);
        raw_send_packet(peer, vnet, &udp1);
        let (header, payload) = recv_udp_packet(peer, vnet).await;
        assert_eq!(header.src, target1.ip());
        assert_eq!(header.dst, udp_src.ip());
        assert_eq!(payload, b"query-one");

        let udp2 = packet::build_udp_packets(udp_src, target2, b"query-two", 22, 1500).remove(0);
        raw_send_packet(peer, vnet, &udp2);
        let (header, payload) = recv_udp_packet(peer, vnet).await;
        assert_eq!(header.src, target2.ip());
        assert_eq!(header.dst, udp_src.ip());
        assert_eq!(payload, b"query-two");
        assert_eq!(dispatcher.udp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            dispatcher.udp_dest.lock().unwrap().as_deref(),
            Some("udp:198.51.100.7:53")
        );

        cancel.cancel();
    }
}
