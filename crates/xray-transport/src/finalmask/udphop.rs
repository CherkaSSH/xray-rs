#![allow(non_snake_case)]

//! `udphop` UDP finalmask (port of `transport/internet/finalmask/udphop`).
//!
//! Rotates the remote IP/port on `interval` seconds and, when `intervalLocal`
//! is enabled, re-dials a fresh ephemeral local UDP socket so the source port
//! observed by the remote changes on every hop. Server-side wrapping is
//! rejected, matching upstream.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use rand::{Rng, RngCore};
use serde_json::Value;
use tokio::time::Instant;
use xray_common::{Destination, Network, PacketConn, Result, UdpPacket, XrayError};

/// Validates the mask settings.
pub fn Validate(settings: &Value) -> Result<()> {
    parse_config(settings).map(|_| ())
}

/// Wraps the client packet connection.
pub fn WrapClient(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    wrap_client(conn, settings, None)
}

/// Wraps the client packet connection, binding fresh local hops to `local_ip`
/// (or the wildcard address of the destination family when `None`).
pub fn WrapClientWithLocalRedial(
    conn: Box<dyn PacketConn>,
    settings: &Value,
    local_ip: Option<IpAddr>,
) -> Result<Box<dyn PacketConn>> {
    wrap_client(conn, settings, local_ip)
}

fn wrap_client(
    conn: Box<dyn PacketConn>,
    settings: &Value,
    local_ip: Option<IpAddr>,
) -> Result<Box<dyn PacketConn>> {
    build_client_conn(conn, settings, local_ip).map(|conn| Box::new(conn) as Box<dyn PacketConn>)
}

fn build_client_conn(
    conn: Box<dyn PacketConn>,
    settings: &Value,
    local_ip: Option<IpAddr>,
) -> Result<UdpHopConn> {
    let config = parse_config(settings)?;
    let mut remote_ip = None;
    let mut remote_port = None;
    if config.remote || config.remote_once {
        if !config.remote_ips.is_empty() {
            let index = rand_index(config.remote_ips.len());
            remote_ip = Some(rand_prefix(&config.remote_ips[index]));
        }
        if !config.remote_ports.is_empty() {
            let index = rand_index(config.remote_ports.len());
            remote_port = Some(config.remote_ports[index]);
        }
    }
    let interval = sample_interval(&config);
    let local_mode = config.local;
    Ok(UdpHopConn {
        inner: conn,
        config,
        remote_ip,
        remote_port,
        next_hop: Instant::now() + interval,
        local_mode,
        local_ip,
        socket: None,
        previous_socket: None,
        remote_addr: None,
    })
}

/// Server-side `udphop` is client only.
pub fn WrapServer(_conn: Box<dyn PacketConn>, _settings: &Value) -> Result<Box<dyn PacketConn>> {
    Err(XrayError::Config("udphop: client only".into()))
}

#[derive(Debug, Clone)]
enum Prefix {
    V4 { base: Ipv4Addr, bits: u8 },
    V6 { base: Ipv6Addr, bits: u8 },
}

impl Prefix {
    fn parse(raw: &str) -> Result<Self> {
        if let Some((addr, bits)) = raw.split_once('/') {
            let bits: u8 = bits
                .parse()
                .map_err(|_| XrayError::Config(format!("invalid ip {raw}")))?;
            match IpAddr::from_str(addr)
                .map_err(|_| XrayError::Config(format!("invalid ip {raw}")))?
            {
                IpAddr::V4(ip) => {
                    if bits > 32 {
                        return Err(XrayError::Config(format!("invalid ip {raw}")));
                    }
                    Ok(Self::V4 {
                        base: mask_v4(ip, bits),
                        bits,
                    })
                }
                IpAddr::V6(ip) => {
                    if bits > 128 {
                        return Err(XrayError::Config(format!("invalid ip {raw}")));
                    }
                    Ok(Self::V6 {
                        base: mask_v6(ip, bits),
                        bits,
                    })
                }
            }
        } else {
            match IpAddr::from_str(raw)
                .map_err(|_| XrayError::Config(format!("invalid ip {raw}")))?
            {
                IpAddr::V4(ip) => Ok(Self::V4 { base: ip, bits: 32 }),
                IpAddr::V6(ip) => Ok(Self::V6 {
                    base: ip,
                    bits: 128,
                }),
            }
        }
    }
}

fn mask_v4(ip: Ipv4Addr, bits: u8) -> Ipv4Addr {
    if bits == 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    if bits >= 32 {
        return ip;
    }
    let mask = u32::MAX << (32 - bits);
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn mask_v6(ip: Ipv6Addr, bits: u8) -> Ipv6Addr {
    if bits == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    if bits >= 128 {
        return ip;
    }
    let mask = u128::MAX << (128 - bits);
    Ipv6Addr::from(u128::from(ip) & mask)
}

/// Mirrors Go's `randPrefix`: keeps the prefix bits and randomizes the rest.
fn rand_prefix(prefix: &Prefix) -> IpAddr {
    match prefix {
        Prefix::V4 { base, bits } => {
            if *bits >= 32 {
                return IpAddr::V4(*base);
            }
            let mut b = base.octets();
            let mut new = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut new);
            let i = (*bits / 8) as usize;
            let j = *bits % 8;
            if i + 1 < 4 {
                b[i + 1..].copy_from_slice(&new[i + 1..]);
            }
            let mask = if j == 0 { 0 } else { 0xffu8 << (8 - j) };
            b[i] = (b[i] & mask) | (new[i] & !mask);
            IpAddr::V4(Ipv4Addr::from(b))
        }
        Prefix::V6 { base, bits } => {
            if *bits >= 128 {
                return IpAddr::V6(*base);
            }
            let mut b = base.octets();
            let mut new = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut new);
            let i = (*bits / 8) as usize;
            let j = *bits % 8;
            if i + 1 < 16 {
                b[i + 1..].copy_from_slice(&new[i + 1..]);
            }
            let mask = if j == 0 { 0 } else { 0xffu8 << (8 - j) };
            b[i] = (b[i] & mask) | (new[i] & !mask);
            IpAddr::V6(Ipv6Addr::from(b))
        }
    }
}

#[derive(Debug, Clone)]
struct HopConfig {
    local: bool,
    remote: bool,
    remote_once: bool,
    interval_min: i64,
    interval_max: i64,
    remote_ips: Vec<Prefix>,
    remote_ports: Vec<u16>,
}

fn field<'a>(object: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(value) = object.get(name) {
        return Some(value);
    }
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn parse_port_list(value: &Value) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    match value {
        Value::Null => {}
        Value::Number(number) => {
            let port = number
                .as_u64()
                .filter(|p| *p <= u16::MAX as u64)
                .ok_or_else(|| XrayError::Config("invalid port".into()))?;
            out.push(port as u16);
        }
        Value::String(text) => parse_port_string(text, &mut out)?,
        Value::Array(items) => {
            for item in items {
                out.extend(parse_port_list(item)?);
            }
        }
        _ => return Err(XrayError::Config("invalid port list".into())),
    }
    Ok(out)
}

fn parse_port_string(text: &str, out: &mut Vec<u16>) -> Result<()> {
    for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let list = xray_common::PortList::from_str(item)
            .map_err(|e| XrayError::Config(format!("invalid port list: {e}")))?;
        for range in list.0 {
            out.extend(range.From..=range.To);
        }
    }
    Ok(())
}

fn parse_config(settings: &Value) -> Result<HopConfig> {
    let empty = serde_json::Map::new();
    let object = match settings {
        Value::Null => &empty,
        Value::Object(object) => object,
        _ => {
            return Err(XrayError::Config(
                "udphop settings must be an object".into(),
            ));
        }
    };
    let mode = match field(object, "mode") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(_) => return Err(XrayError::Config("udphop mode must be a string".into())),
    };
    let (mut local, mut remote, mut remote_once) = (false, false, false);
    for item in mode.split(',') {
        match item.to_ascii_lowercase().as_str() {
            "intervallocal" => local = true,
            "intervalremote" => remote = true,
            "perconnremote" => remote_once = true,
            _ => return Err(XrayError::Config(format!("invalid mode {item}"))),
        }
    }
    let mut remote_ips = Vec::new();
    match field(object, "remoteIPs") {
        Some(Value::Array(items)) => {
            for item in items {
                let raw = item
                    .as_str()
                    .ok_or_else(|| XrayError::Config("invalid ip".into()))?;
                remote_ips.push(Prefix::parse(raw)?);
            }
        }
        Some(Value::Null) | None => {}
        Some(_) => return Err(XrayError::Config("remoteIPs must be an array".into())),
    }
    let remote_ports = match field(object, "remotePorts") {
        Some(value) => parse_port_list(value)?,
        None => Vec::new(),
    };
    let (mut from, mut to) = match field(object, "interval") {
        Some(Value::Null) | None => (0i32, 0i32),
        Some(value) => {
            let range: xray_config::Int32Range = serde_json::from_value(value.clone())
                .map_err(|e| XrayError::Config(format!("invalid interval: {e}")))?;
            (range.From, range.To)
        }
    };
    if from == 0 && to == 0 {
        from = 30;
        to = 30;
    }
    if from < 5 || to < 5 {
        return Err(XrayError::Config("interval must be at least 5".into()));
    }
    Ok(HopConfig {
        local,
        remote,
        remote_once,
        interval_min: i64::from(from),
        interval_max: i64::from(to),
        remote_ips,
        remote_ports,
    })
}

fn rand_index(len: usize) -> usize {
    if len <= 1 {
        0
    } else {
        rand::thread_rng().gen_range(0..len)
    }
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let diff = to - from;
    if diff <= 1 {
        return from;
    }
    from + rand::thread_rng().gen_range(0..diff)
}

fn sample_interval(config: &HopConfig) -> Duration {
    let seconds = rand_between(config.interval_min, config.interval_max + 1);
    Duration::from_secs(seconds.max(1) as u64)
}

struct UdpHopConn {
    inner: Box<dyn PacketConn>,
    config: HopConfig,
    remote_ip: Option<IpAddr>,
    remote_port: Option<u16>,
    next_hop: Instant,
    local_mode: bool,
    local_ip: Option<IpAddr>,
    socket: Option<Arc<tokio::net::UdpSocket>>,
    previous_socket: Option<Arc<tokio::net::UdpSocket>>,
    remote_addr: Option<SocketAddr>,
}

impl UdpHopConn {
    async fn maybe_hop(&mut self) -> Result<()> {
        let now = Instant::now();
        if now < self.next_hop {
            return Ok(());
        }
        for _ in 0..4 {
            if now < self.next_hop {
                break;
            }
            self.hop().await?;
            self.next_hop += sample_interval(&self.config);
        }
        if self.next_hop <= now {
            self.next_hop = now + sample_interval(&self.config);
        }
        Ok(())
    }

    async fn hop(&mut self) -> Result<()> {
        let old_ip = self.remote_ip;
        let old_port = self.remote_port;
        if self.config.remote {
            if !self.config.remote_ips.is_empty() {
                let index = rand_index(self.config.remote_ips.len());
                self.remote_ip = Some(rand_prefix(&self.config.remote_ips[index]));
            }
            if !self.config.remote_ports.is_empty() {
                let index = rand_index(self.config.remote_ports.len());
                self.remote_port = Some(self.config.remote_ports[index]);
            }
        }
        if self.local_mode {
            let target = match self.remote_addr {
                Some(addr) => Some(self.apply_overrides(addr)),
                None => match (self.remote_ip, self.remote_port) {
                    (Some(ip), Some(port)) => Some(SocketAddr::new(ip, port)),
                    (Some(ip), None) => Some(SocketAddr::new(ip, 0)),
                    _ => None,
                },
            };
            if let Some(target) = target
                && !target.ip().is_unspecified()
            {
                match self.bind_local_socket(target.ip()).await {
                    Ok(socket) => {
                        self.remote_addr = Some(target);
                        self.previous_socket = self.socket.take();
                        self.socket = Some(socket);
                    }
                    Err(_) => {
                        // Mirror Go: a failed hop leaves the previous
                        // destination and socket in place.
                        self.remote_ip = old_ip;
                        self.remote_port = old_port;
                    }
                }
            }
        }
        Ok(())
    }

    fn apply_overrides(&self, addr: SocketAddr) -> SocketAddr {
        let ip = self.remote_ip.unwrap_or(addr.ip());
        let port = self.remote_port.unwrap_or(addr.port());
        SocketAddr::new(ip, port)
    }

    fn apply_destination(&self, pkt: &mut UdpPacket) {
        if let Some(ip) = self.remote_ip {
            pkt.destination.Address = ip.into();
        }
        if let Some(port) = self.remote_port {
            pkt.destination.Port = port;
        }
    }

    async fn bind_local_socket(&self, remote: IpAddr) -> Result<Arc<tokio::net::UdpSocket>> {
        let bind_ip = match self.local_ip {
            Some(ip) if ip.is_ipv4() == remote.is_ipv4() => ip,
            Some(ip) => {
                return Err(XrayError::Config(format!(
                    "udphop: local IP {ip} does not match remote family {remote}"
                )));
            }
            None if remote.is_ipv4() => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            None => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let socket = tokio::net::UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
        Ok(Arc::new(socket))
    }

    async fn read_local_packet(&mut self) -> Result<UdpPacket> {
        self.maybe_hop().await?;
        let Some(current) = self.socket.clone() else {
            return Err(XrayError::Protocol(
                "udphop: local socket is not initialized".into(),
            ));
        };
        let mut buf = vec![0u8; 65535];
        let (n, from) = match self.previous_socket.clone() {
            Some(previous) => {
                let mut previous_buf = vec![0u8; 65535];
                tokio::select! {
                    result = current.recv_from(&mut buf) => result?,
                    result = previous.recv_from(&mut previous_buf) => {
                        let (n, addr) = result?;
                        buf = previous_buf;
                        (n, addr)
                    }
                }
            }
            None => current.recv_from(&mut buf).await?,
        };
        buf.truncate(n);
        let remote = self.remote_addr.unwrap_or(from);
        Ok(UdpPacket {
            payload: bytes::Bytes::from(buf),
            source: Some(from),
            destination: Destination::from_socket(Network::UDP, remote),
        })
    }

    async fn write_local_packet(&mut self, mut pkt: UdpPacket) -> Result<()> {
        self.maybe_hop().await?;
        self.apply_destination(&mut pkt);
        let target = pkt
            .destination
            .socket_addr()
            .ok_or_else(|| XrayError::Protocol("UDP destination is not an IP".into()))?;
        self.remote_addr = Some(target);
        let needs_bind = match self.socket.as_ref() {
            Some(socket) => socket
                .local_addr()
                .map(|addr| addr.is_ipv4() != target.is_ipv4())
                .unwrap_or(true),
            None => true,
        };
        if needs_bind {
            let socket = self.bind_local_socket(target.ip()).await?;
            self.previous_socket = self.socket.take();
            self.socket = Some(socket);
        }
        let socket = self.socket.as_ref().expect("bound above");
        socket.send_to(&pkt.payload, target).await?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl PacketConn for UdpHopConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if self.local_mode {
            return self.read_local_packet().await;
        }
        self.maybe_hop().await?;
        self.inner.read_packet().await
    }

    async fn write_packet(&mut self, mut pkt: UdpPacket) -> Result<()> {
        if self.local_mode {
            return self.write_local_packet(pkt).await;
        }
        self.maybe_hop().await?;
        self.apply_destination(&mut pkt);
        self.inner.write_packet(pkt).await
    }

    async fn close(&mut self) -> Result<()> {
        self.socket = None;
        self.previous_socket = None;
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    struct Mock {
        tx: mpsc::UnboundedSender<UdpPacket>,
    }

    impl Mock {
        fn pair() -> (Box<dyn PacketConn>, mpsc::UnboundedReceiver<UdpPacket>) {
            let (tx, rx) = mpsc::unbounded_channel();
            (Box::new(Mock { tx }), rx)
        }
    }

    #[async_trait::async_trait]
    impl PacketConn for Mock {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            Err(XrayError::Closed)
        }

        async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
            self.tx.send(pkt).map_err(|_| XrayError::Closed)
        }
    }

    fn destination(port: u16) -> xray_common::Destination {
        destination_to("192.0.2.1".parse().unwrap(), port)
    }

    fn destination_to(ip: IpAddr, port: u16) -> xray_common::Destination {
        xray_common::Destination {
            Network: xray_common::Network::UDP,
            Address: ip.into(),
            Port: port,
        }
    }

    #[test]
    fn validates_modes_intervals_and_addresses() {
        assert!(Validate(&serde_json::json!({"mode": "intervalRemote"})).is_ok());
        assert!(
            Validate(
                &serde_json::json!({"mode": "intervalLocal,perConnRemote", "interval": "5-10"})
            )
            .is_ok()
        );
        assert!(Validate(&serde_json::json!({"mode": "bogus"})).is_err());
        assert!(Validate(&serde_json::json!({})).is_err());
        assert!(
            Validate(&serde_json::json!({"mode": "intervalLocal", "interval": "4-10"})).is_err()
        );
        assert!(
            Validate(&serde_json::json!({"mode": "intervalRemote", "remoteIPs": ["nope"]}))
                .is_err()
        );
        assert!(
            Validate(
                &serde_json::json!({"mode": "intervalRemote", "remotePorts": "1000-1002,2000"})
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn remote_once_rewrites_destination_and_stays_stable() {
        let (inner, mut written) = Mock::pair();
        let settings = serde_json::json!({
            "mode": "perConnRemote",
            "remoteIPs": ["198.51.100.0/24"],
            "remotePorts": "1000-1002"
        });
        let mut conn = WrapClient(inner, &settings).unwrap();
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"a"),
            source: None,
            destination: destination(443),
        })
        .await
        .unwrap();
        let first = written.recv().await.unwrap();
        let first_ip = first.destination.Address.clone();
        let first_port = first.destination.Port;
        match &first_ip {
            xray_common::Address::IPv4(ip) => {
                assert_eq!(ip.octets()[..3], [198, 51, 100]);
            }
            other => panic!("unexpected address {other}"),
        }
        assert!((1000..=1002).contains(&first_port));

        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"b"),
            source: None,
            destination: destination(443),
        })
        .await
        .unwrap();
        let second = written.recv().await.unwrap();
        assert_eq!(second.destination.Address, first_ip);
        assert_eq!(second.destination.Port, first_port);
    }

    #[tokio::test]
    async fn local_hop_redials_socket_and_rotates_source_port() {
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let (seen_tx, mut seen_rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                let Ok((n, from)) = server.recv_from(&mut buf).await else {
                    break;
                };
                let _ = seen_tx.send(from.port());
                let _ = server.send_to(&buf[..n], from).await;
            }
        });
        let (inner, _written) = Mock::pair();
        let settings = serde_json::json!({"mode": "intervalLocal", "interval": "5-5"});
        let mut conn = build_client_conn(inner, &settings, None).unwrap();
        let dest = destination_to(IpAddr::V4(Ipv4Addr::LOCALHOST), server_addr.port());

        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"one"),
            source: None,
            destination: dest.clone(),
        })
        .await
        .unwrap();
        let first_port = seen_rx.recv().await.unwrap();
        let echo = conn.read_packet().await.unwrap();
        assert_eq!(&echo.payload[..], b"one");

        conn.hop().await.unwrap();
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"two"),
            source: None,
            destination: dest,
        })
        .await
        .unwrap();
        let second_port = seen_rx.recv().await.unwrap();
        assert_ne!(
            first_port, second_port,
            "local hop must bind a fresh ephemeral UDP socket"
        );
        let echo = conn.read_packet().await.unwrap();
        assert_eq!(&echo.payload[..], b"two");
    }

    #[tokio::test]
    async fn server_side_is_rejected() {
        let (inner, _written) = Mock::pair();
        let settings = serde_json::json!({"mode": "intervalLocal"});
        assert!(WrapServer(inner, &settings).is_err());
    }

    #[test]
    fn rand_prefix_respects_network_bits() {
        let prefix = Prefix::parse("10.0.0.0/24").unwrap();
        for _ in 0..32 {
            match rand_prefix(&prefix) {
                IpAddr::V4(ip) => assert_eq!(ip.octets()[..3], [10, 0, 0]),
                other => panic!("unexpected {other}"),
            }
        }
        let prefix = Prefix::parse("2001:db8::/32").unwrap();
        match rand_prefix(&prefix) {
            IpAddr::V6(ip) => assert_eq!(&ip.octets()[..4], &[0x20, 0x01, 0x0d, 0xb8]),
            other => panic!("unexpected {other}"),
        }
        let single = Prefix::parse("192.0.2.5").unwrap();
        assert_eq!(rand_prefix(&single), "192.0.2.5".parse::<IpAddr>().unwrap());
    }
}
