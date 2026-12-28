//! Dokodemo-door (tunnel): map an inbound port to a fixed or intercepted destination.
use crate::{Dispatcher, InboundHandler, ProxyBuildContext, SessionContext, serve};
use async_trait::async_trait;
use bytes::Bytes;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use xray_common::{
    Address, Destination, Network, PacketConn, Result, UdpPacket, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{DokodemoConfig, InboundDetourConfig, SocketConfig};

fn log_general(severity: Severity, content: &str) {
    RecordGeneral(
        severity,
        xray_common::log::CurrentSessionID(),
        "proxy/dokodemo",
        content,
    );
}

#[allow(non_snake_case)]
pub fn New(cfg: &InboundDetourConfig, _: &ProxyBuildContext) -> Result<Arc<dyn InboundHandler>> {
    let settings: DokodemoConfig = cfg.settings_as()?;
    let tcp = settings.Network.is_empty()
        || settings
            .Network
            .iter()
            .any(|n| n.eq_ignore_ascii_case("tcp"));
    let udp = settings
        .Network
        .iter()
        .any(|n| n.eq_ignore_ascii_case("udp"));
    if !(tcp || udp) {
        return Err(XrayError::Config("tunnel requires TCP or UDP".into()));
    }
    let sockopt = cfg
        .StreamSetting
        .as_ref()
        .and_then(|s| s.SocketSettings.as_ref());
    let tproxy = sockopt.is_some_and(|s| s.TProxy.eq_ignore_ascii_case("tproxy"));
    let redirect = sockopt.is_some_and(|s| s.TProxy.eq_ignore_ascii_case("redirect"));
    Ok(Arc::new(Tunnel {
        cfg: cfg.clone(),
        tcp,
        udp,
        tproxy,
        redirect,
        target: Arc::new(Target::new(settings)?),
    }))
}

struct Tunnel {
    cfg: InboundDetourConfig,
    tcp: bool,
    udp: bool,
    tproxy: bool,
    redirect: bool,
    target: Arc<Target>,
}

struct Target {
    address: Option<Address>,
    port: u16,
    port_map: HashMap<u16, (Option<Address>, Option<u16>)>,
    follow: bool,
    level: u32,
}
impl Target {
    fn new(cfg: DokodemoConfig) -> Result<Self> {
        let mut port_map = HashMap::with_capacity(cfg.PortMap.len());
        for (port, entry) in cfg.PortMap {
            let key = port
                .parse()
                .map_err(|_| XrayError::Config("invalid tunnel portMap key".into()))?;
            let (host, number) = entry
                .rsplit_once(':')
                .ok_or_else(|| XrayError::Config("expected host:port in portMap".into()))?;
            let address = (!host.is_empty()).then(|| host.parse()).transpose()?;
            let number = (!number.is_empty())
                .then(|| number.parse())
                .transpose()
                .map_err(|_| XrayError::Config("invalid tunnel portMap port".into()))?;
            port_map.insert(key, (address, number));
        }
        Ok(Self {
            address: (!cfg.Address.is_empty())
                .then(|| cfg.Address.parse())
                .transpose()?,
            port: cfg.Port,
            port_map,
            follow: cfg.FollowRedirect,
            level: cfg.UserLevel,
        })
    }

    fn destination(
        &self,
        network: Network,
        local: SocketAddr,
        original: Option<SocketAddr>,
        sni: Option<&str>,
    ) -> Result<Destination> {
        if self.follow {
            if let Some(addr) = original {
                return Ok(Destination::from_socket(network, addr));
            }
            let address = sni
                .filter(|s| !s.is_empty())
                .map(str::parse)
                .transpose()?
                .or_else(|| self.address.clone())
                .ok_or_else(|| {
                    XrayError::Routing("cannot determine original destination".into())
                })?;
            return Ok(Destination {
                Network: network,
                Address: address,
                Port: self.port,
            });
        }
        let mapped = self.port_map.get(&local.port());
        let address = mapped
            .and_then(|m| m.0.as_ref())
            .or(self.address.as_ref())
            .cloned()
            .unwrap_or_else(|| {
                if local.ip().to_canonical().is_ipv4() {
                    Address::IPv4(Ipv4Addr::LOCALHOST)
                } else {
                    Address::IPv6(Ipv6Addr::LOCALHOST)
                }
            });
        let port = mapped.and_then(|m| m.1).unwrap_or(if self.port == 0 {
            local.port()
        } else {
            self.port
        });
        Ok(Destination {
            Network: network,
            Address: address,
            Port: port,
        })
    }

    fn session(
        &self,
        tag: &str,
        source: SocketAddr,
        local: SocketAddr,
        dest: Destination,
    ) -> SessionContext {
        let mut ctx = SessionContext::new(tag, source, dest);
        ctx.user_level = self.level;
        ctx.local = Some(local);
        ctx.inbound_protocol = "dokodemo-door".into();
        ctx
    }
}

#[async_trait]
impl InboundHandler for Tunnel {
    fn tag(&self) -> &str {
        &self.cfg.Tag
    }

    async fn start(
        &self,
        dispatcher: Arc<dyn Dispatcher>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let mut sockets = Vec::new();
        let opt = self
            .cfg
            .StreamSetting
            .as_ref()
            .and_then(|s| s.SocketSettings.as_ref());
        let receive_original_dest =
            self.target.follow || opt.is_some_and(|sock| sock.ReceiveOriginalDestAddress);
        if self.udp {
            for addr in serve::listen_addrs(&self.cfg).await? {
                let socket = bind_udp(addr, opt, self.target.follow)?;
                sockets.push((socket.local_addr()?, Arc::new(socket)));
            }
        }
        if self.tcp {
            let target = self.target.clone();
            let dispatcher = dispatcher.clone();
            let tag = self.cfg.Tag.clone();
            let tproxy = self.tproxy;
            let redirect = self.redirect;
            let port = self.cfg.PortList.Ports().next().unwrap_or_default();
            serve::serve_tcp(&self.cfg, cancel.clone(), move |stream, source| {
                let local = stream
                    .local_addr()
                    .unwrap_or_else(|| SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), port));
                let original = if !target.follow {
                    None
                } else if tproxy {
                    Some(local)
                } else {
                    stream.original_dst().or_else(|| redirect.then_some(local))
                };
                let ctx = target
                    .destination(Network::TCP, local, original, stream.server_name())
                    .map(|dest| target.session(&tag, source, local, dest));
                let dispatcher = dispatcher.clone();
                log_general(
                    Severity::Debug,
                    &format!("processing connection from: {source}"),
                );
                async move {
                    let ctx = match ctx {
                        Ok(ctx) => ctx,
                        Err(error) => {
                            log_general(
                                Severity::Info,
                                &format!("connection ends: unable to get destination: {error}"),
                            );
                            return Err(error);
                        }
                    };
                    log_general(Severity::Info, &format!("received request for {source}"));
                    dispatcher.dispatch_tcp(ctx, stream).await
                }
            })
            .await?;
        }
        for (local, socket) in sockets {
            let listener = Listener {
                local,
                socket,
                tag: self.cfg.Tag.clone(),
                dispatcher: dispatcher.clone(),
                target: self.target.clone(),
                mark: opt.map_or(0, |s| s.Mark),
                receive_original_dest,
            };
            serve::spawn_listener(listener.run(cancel.clone()));
        }
        Ok(())
    }
}

fn bind_udp(addr: SocketAddr, opt: Option<&SocketConfig>, follow: bool) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(opt.is_some_and(|s| s.V6only))?;
    }
    if let Some(opt) = opt {
        xray_transport::sockopt::apply_sockopt(&socket, opt)?;
    }
    let receive_original_dest = follow || opt.is_some_and(|s| s.ReceiveOriginalDestAddress);
    #[cfg(target_os = "linux")]
    if receive_original_dest {
        use nix::sys::socket::{setsockopt, sockopt};
        if addr.is_ipv6() {
            setsockopt(&socket, sockopt::Ipv6OrigDstAddr, &true).map_err(io::Error::from)?;
        }
        if addr.is_ipv4() || !socket.only_v6()? {
            setsockopt(&socket, sockopt::Ipv4OrigDstAddr, &true).map_err(io::Error::from)?;
        }
    }
    #[cfg(target_os = "linux")]
    if follow {
        socket.set_reuse_address(true)?;
        socket.set_reuse_port(true)?;
    }
    #[cfg(not(target_os = "linux"))]
    if follow || opt.is_some_and(|s| s.ReceiveOriginalDestAddress) {
        return Err(XrayError::Unsupported(
            "UDP original destination requires Linux".into(),
        ));
    }
    socket.bind(&addr.into())?;
    Ok(UdpSocket::from_std(socket.into())?)
}

#[cfg(target_os = "linux")]
async fn redirected(
    socket: &UdpSocket,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
    use nix::sys::socket::{ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg};
    use std::{io::IoSliceMut, os::fd::AsRawFd};
    let mut control = nix::cmsg_space!(libc::sockaddr_in, libc::sockaddr_in6);
    socket
        .async_io(tokio::io::Interest::READABLE, || {
            let mut slices = [IoSliceMut::new(buf)];
            let msg = recvmsg::<SockaddrStorage>(
                socket.as_raw_fd(),
                &mut slices,
                Some(&mut control),
                MsgFlags::MSG_DONTWAIT,
            )?;
            let source = msg
                .address
                .and_then(|addr| {
                    addr.as_sockaddr_in()
                        .map(|a| SocketAddr::new(a.ip().into(), a.port()))
                        .or_else(|| {
                            addr.as_sockaddr_in6()
                                .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
                        })
                })
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing UDP sender"))?;
            let destination = msg.cmsgs()?.find_map(|msg| match msg {
                ControlMessageOwned::Ipv4OrigDstAddr(a) => Some(SocketAddr::from((
                    a.sin_addr.s_addr.to_ne_bytes(),
                    u16::from_be(a.sin_port),
                ))),
                ControlMessageOwned::Ipv6OrigDstAddr(a) => Some(SocketAddr::from((
                    a.sin6_addr.s6_addr,
                    u16::from_be(a.sin6_port),
                ))),
                _ => None,
            });
            Ok((msg.bytes, source, destination))
        })
        .await
}

struct Listener {
    local: SocketAddr,
    socket: Arc<UdpSocket>,
    tag: String,
    dispatcher: Arc<dyn Dispatcher>,
    target: Arc<Target>,
    mark: i32,
    receive_original_dest: bool,
}

impl Listener {
    async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, Option<SocketAddr>)> {
        #[cfg(target_os = "linux")]
        if self.receive_original_dest {
            return redirected(&self.socket, buf).await;
        }
        let (n, src) = self.socket.recv_from(buf).await?;
        Ok((n, src, None))
    }

    async fn run(self, cancel: CancellationToken) {
        type Key = (SocketAddr, Option<SocketAddr>);
        let mut clients: HashMap<Key, mpsc::Sender<UdpPacket>> = HashMap::new();
        let mut tasks: JoinSet<(Key, mpsc::WeakSender<UdpPacket>)> = JoinSet::new();
        let mut buf = vec![0; 65535];
        loop {
            let (n, source, original) = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                    if let Ok((key, old)) = result && let Some(current) = clients.get(&key)
                        && old.upgrade().is_some_and(|tx| current.same_channel(&tx)) {
                        clients.remove(&key);
                    }
                    continue;
                }
                packet = self.receive(&mut buf) => match packet {
                    Ok(p) => p,
                    Err(e) => {
                        log_general(Severity::Info, &format!("connection ends: {e}"));
                        break;
                    }
                },
            };
            let destination =
                match self
                    .target
                    .destination(Network::UDP, self.local, original, None)
                {
                    Ok(destination) => destination,
                    Err(error) => {
                        log_general(
                            Severity::Info,
                            &format!("connection ends: unable to get destination: {error}"),
                        );
                        continue;
                    }
                };
            let key = (source, original);
            let packet = UdpPacket {
                payload: Bytes::copy_from_slice(&buf[..n]),
                destination: destination.clone(),
                source: Some(source),
            };
            let packet = if let Some(tx) = clients.get(&key) {
                match tx.try_send(packet) {
                    Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                    Err(mpsc::error::TrySendError::Closed(packet)) => packet,
                }
            } else {
                packet
            };
            if tasks.len() >= 4096 {
                continue;
            }
            let (tx, rx) = mpsc::channel(32);
            let weak = tx.downgrade();
            let _ = tx.try_send(packet);
            clients.insert(key, tx);
            log_general(
                Severity::Debug,
                &format!("processing connection from: {source}"),
            );
            log_general(Severity::Info, &format!("received request for {source}"));
            let ctx = self
                .target
                .session(&self.tag, source, self.local, destination);
            let dispatcher = self.dispatcher.clone();
            let conn = Client {
                socket: self.socket.clone(),
                source,
                rx,
                original,
                mark: self.mark,
                reply: None,
            };
            tasks.spawn(async move {
                if let Err(e) = dispatcher.dispatch_udp(ctx, Box::new(conn)).await {
                    log_general(Severity::Info, &format!("connection ends: {e}"));
                }
                (key, weak)
            });
        }
        tasks.shutdown().await;
    }
}

struct Client {
    socket: Arc<UdpSocket>,
    source: SocketAddr,
    rx: mpsc::Receiver<UdpPacket>,
    original: Option<SocketAddr>,
    mark: i32,
    reply: Option<(SocketAddr, UdpSocket)>,
}

#[async_trait]
impl PacketConn for Client {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        timeout(Duration::from_secs(300), self.rx.recv())
            .await
            .map_err(|_| XrayError::Timeout)?
            .ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(original) = self.original {
            let addr = pkt.destination.socket_addr().unwrap_or(original);
            let local = self.socket.local_addr()?;
            if local != addr
                && !(local.ip().is_unspecified()
                    && local.port() == addr.port()
                    && addr.ip().is_loopback())
            {
                if self.reply.as_ref().is_none_or(|(bound, _)| *bound != addr) {
                    let socket =
                        Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
                    socket.set_nonblocking(true)?;
                    socket.set_reuse_address(true)?;
                    socket.set_reuse_port(true)?;
                    socket.set_ip_transparent(true)?;
                    if self.mark != 0 {
                        socket.set_mark(self.mark as u32)?;
                    }
                    socket.bind(&addr.into())?;
                    self.reply = Some((addr, UdpSocket::from_std(socket.into())?));
                }
                if let Some((_, socket)) = &self.reply {
                    socket.send_to(&pkt.payload, self.source).await?;
                    return Ok(());
                }
            }
        }
        self.socket.send_to(&pkt.payload, self.source).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_map_and_original_target() -> Result<()> {
        let local = "[::]:2080".parse().unwrap();
        let mut target = Target::new(DokodemoConfig {
            PortMap: [("2080".into(), ":80".into())].into(),
            ..Default::default()
        })?;
        assert_eq!(
            target.destination(Network::UDP, local, None, None)?,
            "udp:[::1]:80".parse()?
        );
        let intercepted = "192.0.2.1:8080".parse().unwrap();
        target.follow = true;
        assert_eq!(
            target.destination(Network::TCP, local, Some(intercepted), Some("host.test"))?,
            "tcp:192.0.2.1:8080".parse()?
        );
        let ctx = target.session(
            "tun",
            "127.0.0.1:9000".parse().unwrap(),
            local,
            "tcp:192.0.2.1:8080".parse()?,
        );
        assert_eq!(ctx.inbound_protocol, "dokodemo-door");
        assert_eq!(ctx.local, Some(local));
        assert_eq!(ctx.inbound_tag, "tun");
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn udp_original_destination() -> Result<()> {
        let socket = bind_udp("127.0.0.1:0".parse().unwrap(), None, true)?;
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        peer.send_to(b"packet", socket.local_addr()?).await?;
        let mut buf = [0; 16];
        let (n, source, dest) = redirected(&socket, &mut buf).await?;
        assert_eq!(source, peer.local_addr()?);
        assert_eq!(dest, Some(socket.local_addr()?));
        assert_eq!(&buf[..n], b"packet");
        Ok(())
    }
}
