//! Direct TCP and connected UDP transport.

use crate::{SystemDialer, sockopt::new_socket};
pub use crate::{
    headers::{wrap_http_header_client, wrap_http_header_server},
    sockopt::apply_sockopt,
};
use bytes::Bytes;
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query},
    rr::{Name, RData, RecordType},
};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    str::FromStr,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket, lookup_host},
    sync::Mutex,
    time::{sleep, timeout},
};
use xray_common::{Address, AsyncStream, BoxedStream, Destination, Result, XrayError, prefixed};
use xray_config::{HappyEyeballsConfig, SocketConfig};

const DIAL_TIMEOUT: Duration = Duration::from_secs(16);

/// The direct system dialer. `SendThrough` binds the local IP before connecting.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultSystemDialer {
    pub SendThrough: Option<IpAddr>,
}

impl DefaultSystemDialer {
    pub fn new(SendThrough: Option<IpAddr>) -> Self {
        Self { SendThrough }
    }

    fn source(&self, addr: SocketAddr) -> Result<Option<SocketAddr>> {
        let Some(ip) = self.SendThrough.filter(|ip| !ip.is_unspecified()) else {
            return Ok(None);
        };
        if ip.is_ipv4() != addr.is_ipv4() {
            return Err(XrayError::Config(
                "sendThrough and destination address families differ".into(),
            ));
        }
        Ok(Some(SocketAddr::new(ip, 0)))
    }

    async fn resolve(
        &self,
        dest: &Destination,
        cfg: Option<&SocketConfig>,
    ) -> Result<Vec<SocketAddr>> {
        let host = dest.Address.host();
        let mut addrs: Vec<_> = lookup_host((host.as_ref(), dest.Port))
            .await?
            .filter(|addr| {
                self.SendThrough
                    .is_none_or(|ip| ip.is_unspecified() || addr.is_ipv4() == ip.is_ipv4())
            })
            .collect();
        let strategy = cfg.map_or("", |s| s.DomainStrategy.as_str());
        let force = strategy
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("force"));
        let family = match strategy.to_ascii_lowercase().as_str() {
            "" | "asis" | "useip" | "forceip" => None,
            "useipv4" | "forceipv4" => Some((true, false)),
            "useipv6" | "forceipv6" => Some((false, false)),
            "useipv4v6" | "forceipv4v6" => Some((true, true)),
            "useipv6v4" | "forceipv6v4" => Some((false, true)),
            _ => {
                return Err(XrayError::Config(format!(
                    "unsupported domain strategy: {strategy}"
                )));
            }
        };
        if let Some((v4, fallback)) = family
            && ((force && !fallback) || addrs.iter().any(|a| a.is_ipv4() == v4))
        {
            addrs.retain(|a| a.is_ipv4() == v4);
        }
        if addrs.is_empty() {
            return Err(XrayError::Dns(format!("no usable address for {host}")));
        }
        Ok(addrs)
    }

    async fn connect(&self, addr: SocketAddr, cfg: Option<&SocketConfig>) -> Result<BoxedStream> {
        let local = self.source(addr)?;
        let socket = new_socket(addr, true, false, cfg)?;
        if let Some(local) = local {
            socket.bind(&local.into())?;
        }
        let tcp = TcpSocket::from_std_stream(socket.into())
            .connect(addr)
            .await?;
        Ok(Box::new(tcp))
    }

    async fn connect_domain(
        &self,
        dest: &Destination,
        cfg: Option<&SocketConfig>,
    ) -> Result<BoxedStream> {
        let mut addrs = self.resolve(dest, cfg).await?;
        if let [addr] = addrs.as_slice() {
            return self.connect(*addr, cfg).await;
        }
        let (delay, limit) = if let Some(happy) = cfg.map(|s| &s.HappyEyeballsSettings)
            && happy.TryDelayMs > 0
            && happy.MaxConcurrentTry > 0
        {
            interleave(&mut addrs, happy);
            (
                Duration::from_millis(happy.TryDelayMs),
                happy.MaxConcurrentTry as usize,
            )
        } else {
            // Go's system dialer starts a fallback connection after 300 ms.
            (Duration::from_millis(300), 2)
        };
        let mut addrs = addrs.into_iter().peekable();
        let mut attempts = FuturesUnordered::new();
        loop {
            if let Some(addr) = addrs.next() {
                attempts.push(self.connect(addr, cfg));
            }
            tokio::select! {
                Some(result) = attempts.next() => {
                    if result.is_ok() || (attempts.is_empty() && addrs.peek().is_none()) {
                        return result;
                    }
                }
                _ = sleep(delay), if attempts.len() < limit && addrs.peek().is_some() => {}
            }
        }
    }

    async fn connect_udp(&self, addr: SocketAddr, cfg: Option<&SocketConfig>) -> Result<UdpSocket> {
        let local = self.source(addr)?.unwrap_or_else(|| {
            if addr.is_ipv4() {
                SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
            } else {
                SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
            }
        });
        let socket = new_socket(addr, false, false, cfg)?;
        socket.bind(&local.into())?;
        let udp = UdpSocket::from_std(socket.into())?;
        udp.connect(addr).await?;
        Ok(udp)
    }
}

fn interleave(addrs: &mut [SocketAddr], cfg: &HappyEyeballsConfig) {
    if addrs.iter().all(SocketAddr::is_ipv4) || addrs.iter().all(SocketAddr::is_ipv6) {
        return;
    }
    let (first, second): (Vec<_>, Vec<_>) = addrs
        .iter()
        .copied()
        .partition(|a| a.is_ipv6() == cfg.PrioritizeIPv6);
    let block = if cfg.Interleave == 0 {
        addrs.len()
    } else {
        cfg.Interleave as usize
    };
    let mut dst = 0;
    for i in (0..first.len().max(second.len())).step_by(block) {
        for group in [&first, &second] {
            if let Some(slice) = group.get(i..(i + block).min(group.len())) {
                addrs[dst..dst + slice.len()].copy_from_slice(slice);
                dst += slice.len();
            }
        }
    }
}

#[async_trait::async_trait]
impl SystemDialer for DefaultSystemDialer {
    async fn DialTCP(&self, dest: &Destination, cfg: Option<&SocketConfig>) -> Result<BoxedStream> {
        timeout(DIAL_TIMEOUT, async {
            let adapted = match cfg {
                Some(cfg) => check_address_port_strategy(dest, cfg).await.ok().flatten(),
                None => None,
            };
            let dest = adapted.as_ref().unwrap_or(dest);
            if let Some(addr) = dest.socket_addr() {
                self.connect(addr, cfg).await
            } else {
                self.connect_domain(dest, cfg).await
            }
        })
        .await
        .map_err(|_| XrayError::Timeout)?
    }

    async fn DialUDP(&self, dest: &Destination, cfg: Option<&SocketConfig>) -> Result<UdpSocket> {
        timeout(DIAL_TIMEOUT, async {
            let adapted = match cfg {
                Some(cfg) => check_address_port_strategy(dest, cfg).await.ok().flatten(),
                None => None,
            };
            let dest = adapted.as_ref().unwrap_or(dest);
            if let Some(addr) = dest.socket_addr() {
                return self.connect_udp(addr, cfg).await;
            }
            let addrs = self.resolve(dest, cfg).await?;
            // ResolveUDPAddr prefers IPv4 when both families are available.
            let addr = addrs.iter().find(|a| a.is_ipv4()).unwrap_or(&addrs[0]);
            self.connect_udp(*addr, cfg).await
        })
        .await
        .map_err(|_| XrayError::Timeout)?
    }
}

enum AddressPortStrategy {
    None,
    Srv { port: bool, address: bool },
    Txt { port: bool, address: bool },
}

fn parse_address_port_strategy(name: &str) -> Result<AddressPortStrategy> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "" | "none" => AddressPortStrategy::None,
        "srvportonly" => AddressPortStrategy::Srv {
            port: true,
            address: false,
        },
        "srvaddressonly" => AddressPortStrategy::Srv {
            port: false,
            address: true,
        },
        "srvportandaddress" => AddressPortStrategy::Srv {
            port: true,
            address: true,
        },
        "txtportonly" => AddressPortStrategy::Txt {
            port: true,
            address: false,
        },
        "txtaddressonly" => AddressPortStrategy::Txt {
            port: false,
            address: true,
        },
        "txtportandaddress" => AddressPortStrategy::Txt {
            port: true,
            address: true,
        },
        _ => return Err(XrayError::Config("unknown AddressPortStrategy".into())),
    })
}

/// Split an Xray SRV domain (`_service._proto.name`) into its three parts.
fn split_srv_domain(domain: &str) -> Result<(&str, &str, &str)> {
    let mut parts = domain.splitn(3, '.');
    let (Some(service), Some(proto), Some(name)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(XrayError::Config(format!(
            "invalid address format {domain}"
        )));
    };
    let service = service.strip_prefix('_').unwrap_or(service);
    let proto = proto.strip_prefix('_').unwrap_or(proto);
    Ok((service, proto, name))
}

/// Apply `sockopt.addressPortStrategy` before resolving a domain destination.
async fn check_address_port_strategy(
    dest: &Destination,
    sockopt: &SocketConfig,
) -> Result<Option<Destination>> {
    let strategy = parse_address_port_strategy(&sockopt.AddressPortStrategy)?;
    if matches!(strategy, AddressPortStrategy::None) {
        return Ok(None);
    }
    let Address::Domain(domain) = &dest.Address else {
        return Ok(None);
    };
    let mut new_dest = dest.clone();
    match strategy {
        AddressPortStrategy::None => return Ok(None),
        AddressPortStrategy::Srv { port, address } => {
            let (service, proto, name) = split_srv_domain(domain)?;
            let records =
                dns_lookup(&format!("_{service}._{proto}.{name}"), RecordType::SRV).await?;
            let srv = records
                .answers()
                .iter()
                .find_map(|record| match record.data() {
                    Some(RData::SRV(srv)) => Some(srv),
                    _ => None,
                });
            let Some(srv) = srv else {
                return Ok(None);
            };
            if port {
                new_dest.Port = srv.port();
            }
            if address {
                let target = srv.target().to_ascii();
                let target = target.trim_end_matches('.');
                new_dest.Address = Address::from_str(target)?;
            }
        }
        AddressPortStrategy::Txt { port, address } => {
            let records = dns_lookup(domain, RecordType::TXT).await?;
            for record in records.answers() {
                let Some(RData::TXT(txt)) = record.data() else {
                    continue;
                };
                let bytes: Vec<u8> = txt
                    .txt_data()
                    .iter()
                    .flat_map(|chunk| chunk.iter().copied())
                    .collect();
                let Ok(text) = String::from_utf8(bytes) else {
                    continue;
                };
                let Some((host, port_number)) = split_host_port(&text) else {
                    continue;
                };
                if port {
                    new_dest.Port = port_number;
                }
                if address {
                    new_dest.Address = Address::from_str(host)?;
                }
                return Ok(Some(new_dest));
            }
            return Ok(None);
        }
    }
    Ok(Some(new_dest))
}

fn split_host_port(text: &str) -> Option<(&str, u16)> {
    if let Some(rest) = text.strip_prefix('[') {
        let (host, rest) = rest.split_once(']')?;
        let port = rest.strip_prefix(':')?.parse().ok()?;
        return Some((host, port));
    }
    let (host, port) = text.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((host, port.parse().ok()?))
}

fn resolv_nameservers() -> Result<Vec<SocketAddr>> {
    let text = std::fs::read_to_string("/etc/resolv.conf")
        .map_err(|e| XrayError::Dns(format!("cannot read resolv.conf: {e}")))?;
    let servers: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let rest = line.strip_prefix("nameserver")?;
            let ip: IpAddr = rest.split_whitespace().next()?.parse().ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect();
    if servers.is_empty() {
        return Err(XrayError::Dns("no DNS nameserver configured".into()));
    }
    Ok(servers)
}

async fn dns_lookup(name: &str, record_type: RecordType) -> Result<Message> {
    let servers = resolv_nameservers()?;
    let mut last = None;
    for server in servers {
        match dns_query(server, name, record_type).await {
            Ok(message) => return Ok(message),
            Err(error) => last = Some(error),
        }
    }
    Err(last.unwrap_or_else(|| XrayError::Dns("DNS lookup failed".into())))
}

async fn dns_query(server: SocketAddr, name: &str, record_type: RecordType) -> Result<Message> {
    let fqdn = if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    };
    let qname = Name::from_ascii(&fqdn)
        .map_err(|e| XrayError::Dns(format!("invalid DNS name {name}: {e}")))?;
    let id = rand::random::<u16>();
    let mut query = Message::new();
    query
        .set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    query.add_query(Query::query(qname, record_type));
    let bytes = query
        .to_vec()
        .map_err(|e| XrayError::Dns(format!("cannot encode DNS query: {e}")))?;
    let response = timeout(Duration::from_secs(5), async {
        let udp = dns_udp_exchange(server, &bytes).await?;
        let message = Message::from_vec(&udp)
            .map_err(|e| XrayError::Dns(format!("invalid DNS response: {e}")))?;
        if message.truncated() {
            let tcp = dns_tcp_exchange(server, &bytes).await?;
            Message::from_vec(&tcp)
                .map_err(|e| XrayError::Dns(format!("invalid DNS response: {e}")))
        } else {
            Ok(message)
        }
    })
    .await
    .map_err(|_| XrayError::Timeout)??;
    if response.id() != id {
        return Err(XrayError::Dns("mismatched DNS response id".into()));
    }
    Ok(response)
}

async fn dns_udp_exchange(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let local: SocketAddr = if server.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buf = vec![0u8; 4096];
    let n = socket.recv(&mut buf).await?;
    buf.truncate(n);
    Ok(buf)
}

async fn dns_tcp_exchange(server: SocketAddr, query: &[u8]) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(server).await?;
    let len = u16::try_from(query.len())
        .map_err(|_| XrayError::Dns("DNS query exceeds 65535 bytes".into()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    stream.flush().await?;
    let len = stream.read_u16().await?;
    let mut buf = vec![0u8; usize::from(len)];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Connect using the system-selected source address.
pub async fn Dial(dest: &Destination, sockopt: Option<&SocketConfig>) -> Result<BoxedStream> {
    DefaultSystemDialer::default().DialTCP(dest, sockopt).await
}

/// Bind immediately. When PROXY protocol is required, pending handshakes are
/// bounded and driven concurrently by accept, without detached background tasks.
pub async fn ListenTCP(
    addr: SocketAddr,
    sockopt: Option<&SocketConfig>,
) -> Result<Box<dyn crate::Listener>> {
    let socket = new_socket(addr, true, true, sockopt)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    Ok(Box::new(RawListener {
        tcp: TcpListener::from_std(socket.into())?,
        redirect: sockopt.is_some_and(|cfg| cfg.TProxy.eq_ignore_ascii_case("redirect")),
        proxy: sockopt
            .is_some_and(|cfg| cfg.AcceptProxyProtocol)
            .then(Mutex::default),
    }))
}

type Accepted = (BoxedStream, SocketAddr);
type Handshakes = FuturesUnordered<BoxFuture<'static, Result<Accepted>>>;

struct RawListener {
    tcp: TcpListener,
    redirect: bool,
    proxy: Option<Mutex<Handshakes>>,
}

#[async_trait::async_trait]
impl crate::Listener for RawListener {
    async fn Accept(&self) -> Result<Accepted> {
        let Some(proxy) = &self.proxy else {
            let (tcp, peer) = self.tcp.accept().await?;
            let stream = accepted(tcp, peer, self.redirect, None);
            return Ok((stream, peer));
        };
        // A single accept driver owns all outstanding handshakes. If the caller
        // cancels, the next accept resumes without losing partially read headers.
        let mut pending = proxy.lock().await;
        loop {
            tokio::select! {
                socket = self.tcp.accept(), if pending.len() < 128 => {
                    let (tcp, peer) = socket?;
                    let redirect = self.redirect;
                    pending.push(Box::pin(async move {
                        timeout(Duration::from_secs(10), read_proxy(tcp, peer, redirect)).await.map_err(|_| XrayError::Timeout)?
                    }));
                }
                Some(result) = pending.next(), if !pending.is_empty() => {
                    match result {
                        Ok(stream) => return Ok(stream),
                        Err(error) => tracing::debug!(%error, "rejecting PROXY connection"),
                    }
                }
            }
        }
    }
    fn Addr(&self) -> Result<SocketAddr> {
        Ok(self.tcp.local_addr()?)
    }
}

fn accepted(
    tcp: TcpStream,
    peer: SocketAddr,
    redirect: bool,
    target: Option<SocketAddr>,
) -> BoxedStream {
    #[cfg(target_os = "linux")]
    let target = if redirect {
        let socket = socket2::SockRef::from(&tcp);
        let original = if tcp
            .local_addr()
            .is_ok_and(|a| a.ip().to_canonical().is_ipv6())
        {
            socket.original_dst_ipv6()
        } else {
            socket.original_dst()
        };
        original.ok().and_then(|a| a.as_socket()).or(target)
    } else {
        target
    };
    #[cfg(not(target_os = "linux"))]
    let _ = redirect;
    if let Some(local) = target {
        Box::new(Addressed { tcp, peer, local })
    } else {
        Box::new(tcp)
    }
}

struct Addressed {
    tcp: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
}
impl AsyncStream for Addressed {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.tcp.original_dst()
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        Some(self.local)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.tcp.alpn()
    }
    fn server_name(&self) -> Option<&str> {
        self.tcp.server_name()
    }
    fn raw_bypass_handle(&self) -> Option<xray_common::RawBypassHandle> {
        self.tcp.raw_bypass_handle()
    }
}
impl AsyncRead for Addressed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}
impl AsyncWrite for Addressed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

fn bad_proxy() -> XrayError {
    XrayError::Protocol("invalid PROXY header".into())
}

async fn read_proxy(tcp: TcpStream, peer: SocketAddr, redirect: bool) -> Result<Accepted> {
    // A v1 header is at most 107 bytes and a v2 header is capped like go-proxyproto.
    const MAX_V2_HEADER: u16 = 4096;
    let mut reader = BufReader::with_capacity(256, tcp);
    let mut signature = [0; 12];
    reader.read_exact(&mut signature[..6]).await?;
    let addresses = if &signature[..6] == b"PROXY " {
        let mut line = [0; 101];
        let mut n = 0;
        while n < line.len() {
            line[n] = reader.read_u8().await?;
            n += 1;
            if line[n - 1] == b'\n' {
                break;
            }
        }
        let line = std::str::from_utf8(&line[..n])
            .ok()
            .and_then(|s| s.strip_suffix("\r\n"))
            .ok_or_else(bad_proxy)?;
        let mut fields = line.split(' ');
        let family = fields.next().ok_or_else(bad_proxy)?;
        if family == "UNKNOWN" {
            None
        } else {
            let mut field = || fields.next().ok_or_else(bad_proxy);
            let source: IpAddr = field()?.parse().map_err(|_| bad_proxy())?;
            let dest: IpAddr = field()?.parse().map_err(|_| bad_proxy())?;
            let src_port = field()?.parse().map_err(|_| bad_proxy())?;
            let dst_port = field()?.parse().map_err(|_| bad_proxy())?;
            if fields.next().is_some()
                || source.is_ipv4() != dest.is_ipv4()
                || family != if source.is_ipv4() { "TCP4" } else { "TCP6" }
            {
                return Err(bad_proxy());
            }
            Some((
                SocketAddr::new(source, src_port),
                SocketAddr::new(dest, dst_port),
            ))
        }
    } else {
        if &signature[..6] != b"\r\n\r\n\0\r" {
            return Err(bad_proxy());
        }
        reader.read_exact(&mut signature[6..]).await?;
        if &signature != b"\r\n\r\n\0\r\nQUIT\n" {
            return Err(bad_proxy());
        }
        let command = reader.read_u8().await?;
        let family = reader.read_u8().await?;
        let len = reader.read_u16().await?;
        if !matches!(command, 0x20 | 0x21)
            || !matches!(family, 0x00 | 0x11 | 0x12 | 0x21 | 0x22 | 0x31 | 0x32)
            || len > MAX_V2_HEADER
        {
            return Err(bad_proxy());
        }
        let mut body = (&mut reader).take(u64::from(len));
        let result = if command == 0x20 {
            None
        } else {
            let pair: (IpAddr, IpAddr) = match family {
                0x11 | 0x12 => (
                    Ipv4Addr::from(body.read_u32().await?).into(),
                    Ipv4Addr::from(body.read_u32().await?).into(),
                ),
                0x21 | 0x22 => (
                    Ipv6Addr::from(body.read_u128().await?).into(),
                    Ipv6Addr::from(body.read_u128().await?).into(),
                ),
                _ => return Err(bad_proxy()),
            };
            Some((
                SocketAddr::new(pair.0, body.read_u16().await?),
                SocketAddr::new(pair.1, body.read_u16().await?),
            ))
        };
        // Ignore v2 TLVs without allocating the advertised length.
        if body.limit() != 0 {
            tokio::io::copy(&mut body, &mut tokio::io::sink()).await?;
            if body.limit() != 0 {
                return Err(bad_proxy());
            }
        }
        result
    };
    let (peer, local) = addresses.map_or((peer, None), |(src, dst)| (src, Some(dst)));
    let payload = Bytes::copy_from_slice(reader.buffer());
    Ok((
        prefixed(
            accepted(reader.into_inner(), peer, redirect, local),
            payload,
        ),
        peer,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use xray_common::Network;

    fn loopback() -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    #[tokio::test]
    async fn send_through_and_addresses() -> Result<()> {
        let listener = ListenTCP(loopback(), None).await?;
        let addr = listener.Addr()?;
        let dest = Destination::from_socket(Network::TCP, addr);
        let dialer = DefaultSystemDialer::new(Some(Ipv4Addr::LOCALHOST.into()));
        let client = dialer.DialTCP(&dest, None).await?;
        let (server, peer) = listener.Accept().await?;
        assert_eq!(server.local_addr(), Some(addr));
        assert_eq!(server.peer_addr(), Some(peer));
        assert_eq!(client.local_addr(), Some(peer));
        assert_eq!(client.peer_addr(), Some(addr));
        assert_eq!(peer.ip(), Ipv4Addr::LOCALHOST);
        let incompatible = DefaultSystemDialer::new(Some(Ipv6Addr::LOCALHOST.into()));
        assert!(matches!(
            incompatible.DialTCP(&dest, None).await,
            Err(XrayError::Config(_))
        ));
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_fast_open_echo() -> Result<()> {
        let mut cfg = SocketConfig {
            TFO: 256,
            ..Default::default()
        };
        let listener = ListenTCP(loopback(), Some(&cfg)).await?;
        let dest = Destination::from_socket(Network::TCP, listener.Addr()?);
        cfg.TFO = 1;
        let mut client = Dial(&dest, Some(&cfg)).await?;
        client.write_all(b"abcd").await?;
        let (mut server, _) = listener.Accept().await?;
        let mut buf = [0; 4];
        server.read_exact(&mut buf).await?;
        server.write_all(&buf).await?;
        let mut echo = [0; 4];
        client.read_exact(&mut echo).await?;
        assert_eq!(&echo, b"abcd");
        Ok(())
    }

    #[tokio::test]
    async fn address_port_strategy_parsing_and_validation() -> Result<()> {
        assert!(matches!(
            parse_address_port_strategy("")?,
            AddressPortStrategy::None
        ));
        assert!(matches!(
            parse_address_port_strategy("none")?,
            AddressPortStrategy::None
        ));
        assert!(matches!(
            parse_address_port_strategy("SrvPortOnly")?,
            AddressPortStrategy::Srv {
                port: true,
                address: false
            }
        ));
        assert!(matches!(
            parse_address_port_strategy("txtportandaddress")?,
            AddressPortStrategy::Txt {
                port: true,
                address: true
            }
        ));
        assert!(parse_address_port_strategy("bogus").is_err());

        let (service, proto, name) = split_srv_domain("_sip._tcp.example.com")?;
        assert_eq!((service, proto, name), ("sip", "tcp", "example.com"));
        assert!(split_srv_domain("example.com").is_err());

        let mut cfg = SocketConfig {
            AddressPortStrategy: "srvportonly".into(),
            ..Default::default()
        };
        let ip_dest = Destination::from_socket(Network::TCP, loopback());
        assert!(check_address_port_strategy(&ip_dest, &cfg).await?.is_none());
        cfg.AddressPortStrategy = "none".into();
        let domain_dest = Destination {
            Network: Network::TCP,
            Address: Address::Domain("example.com".into()),
            Port: 80,
        };
        assert!(
            check_address_port_strategy(&domain_dest, &cfg)
                .await?
                .is_none()
        );
        cfg.AddressPortStrategy = "bogus".into();
        assert!(
            check_address_port_strategy(&domain_dest, &cfg)
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn connected_udp_sends_and_receives() -> Result<()> {
        let server = UdpSocket::bind(loopback()).await?;
        let dest = Destination::from_socket(Network::UDP, server.local_addr()?);
        let dialer = DefaultSystemDialer::new(Some(Ipv4Addr::LOCALHOST.into()));
        let client = dialer.DialUDP(&dest, None).await?;
        assert_eq!(client.peer_addr()?, server.local_addr()?);
        client.send(b"request").await?;
        let mut data = [0; 32];
        let (n, src) = server.recv_from(&mut data).await?;
        assert_eq!(&data[..n], b"request");
        assert_eq!(src, client.local_addr()?);
        server.send_to(b"response", src).await?;
        let n = client.recv(&mut data).await?;
        assert_eq!(&data[..n], b"response");
        Ok(())
    }

    #[tokio::test]
    async fn proxy_protocol_reports_endpoints_and_preserves_payload() -> Result<()> {
        let cfg = SocketConfig {
            AcceptProxyProtocol: true,
            ..Default::default()
        };
        let listener = ListenTCP(loopback(), Some(&cfg)).await?;
        let addr = listener.Addr()?;
        let _stalled = TcpStream::connect(addr).await?;
        for header in [
            &b"PROXY TCP4 192.0.2.1 192.0.2.2 256 443\r\n"[..],
            &b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0f\xc0\0\x02\x01\xc0\0\x02\x02\x01\0\x01\xbb\x04\0\0"[..],
        ] {
            let mut client = TcpStream::connect(addr).await?;
            client.write_all(&[header, b"payload"].concat()).await?;
            let (mut server, peer) = timeout(Duration::from_secs(2), listener.Accept()).await.unwrap()?;
            assert_eq!(peer, "192.0.2.1:256".parse().unwrap());
            assert_eq!(server.peer_addr(), Some(peer));
            assert_eq!(server.local_addr(), Some("192.0.2.2:443".parse().unwrap()));
            let mut buf = [0; 7];
            server.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"payload");
        }
        Ok(())
    }
}
