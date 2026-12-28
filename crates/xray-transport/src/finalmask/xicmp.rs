#![allow(non_upper_case_globals)]
#![allow(non_snake_case)]

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use async_trait::async_trait;
use bytes::Bytes;
use rand::Rng;
use rand::RngCore;
use serde_json::Value;
use xray_common::{Address, Destination, Network, PacketConn, Result, UdpPacket, XrayError};

const UDPSize: usize = 4096;

const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EchoMessage {
    pub Type: u8,
    pub Code: u8,
    pub Checksum: u16,
    pub ID: u16,
    pub Seq: u16,
    pub Data: Vec<u8>,
}

/// Mirrors golang.org/x/net/icmp.checksum (which sums little-endian words and
/// returns the complemented value).
fn go_checksum(b: &[u8]) -> u16 {
    if b.is_empty() {
        return 0xFFFF;
    }
    let csumcv = b.len() - 1;
    let mut s: u32 = 0;
    let mut i = 0usize;
    while i < csumcv {
        s += ((b[i + 1] as u32) << 8) | b[i] as u32;
        i += 2;
    }
    if csumcv & 1 == 0 {
        s += b[csumcv] as u32;
    }
    s = (s >> 16) + (s & 0xFFFF);
    s += s >> 16;
    !(s as u16)
}

fn marshal_into(type_: u8, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 8 + data.len()];
    b[0] = type_;
    b[1] = 0;
    b[4..6].copy_from_slice(&id.to_be_bytes());
    b[6..8].copy_from_slice(&seq.to_be_bytes());
    b[8..].copy_from_slice(data);
    b
}

/// Encode an ICMPv4/v6 Echo request or reply packet.
pub fn MarshalEcho(is_ipv4: bool, is_reply: bool, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let type_ = if is_ipv4 {
        if is_reply {
            ICMPV4_ECHO_REPLY
        } else {
            ICMPV4_ECHO_REQUEST
        }
    } else if is_reply {
        ICMPV6_ECHO_REPLY
    } else {
        ICMPV6_ECHO_REQUEST
    };
    let mut b = marshal_into(type_, id, seq, data);
    if is_ipv4 {
        let s = go_checksum(&b);
        b[2] ^= (s & 0xFF) as u8;
        b[3] ^= (s >> 8) as u8;
    }
    b
}

/// Standard one's-complement checksum as used on the wire.
pub fn Checksum(data: &[u8]) -> u16 {
    go_checksum(data)
}

/// Decode an ICMP Echo request/reply packet.
pub fn ParseEcho(packet: &[u8]) -> Result<EchoMessage> {
    if packet.len() < 8 {
        return Err(XrayError::Protocol("xicmp: short ICMP echo packet".into()));
    }
    Ok(EchoMessage {
        Type: packet[0],
        Code: packet[1],
        Checksum: u16::from_be_bytes([packet[2], packet[3]]),
        ID: u16::from_be_bytes([packet[4], packet[5]]),
        Seq: u16::from_be_bytes([packet[6], packet[7]]),
        Data: packet[8..].to_vec(),
    })
}

// ---------------------------------------------------------------------------
// Raw socket helper (cleanly reports missing CAP_NET_RAW).
// ---------------------------------------------------------------------------

pub struct RawIcmpSocket {
    fd: libc::c_int,
    ipv4: bool,
    dgram: bool,
}

impl RawIcmpSocket {
    pub fn fd(&self) -> libc::c_int {
        self.fd
    }
    pub fn is_ipv4(&self) -> bool {
        self.ipv4
    }
    pub fn is_dgram(&self) -> bool {
        self.dgram
    }
}

impl Drop for RawIcmpSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

/// Attempt to open an ICMP raw (or datagram ping) socket. Returns a clear
/// error mentioning CAP_NET_RAW / ping_group_range when the process lacks the
/// required privileges.
pub fn OpenRawIcmpSocket(is_ipv4: bool, dgram: bool) -> Result<RawIcmpSocket> {
    let domain = if is_ipv4 {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let sock_type = if dgram {
        libc::SOCK_DGRAM
    } else {
        libc::SOCK_RAW
    };
    let proto = if is_ipv4 {
        libc::IPPROTO_ICMP
    } else {
        libc::IPPROTO_ICMPV6
    };
    let fd = unsafe { libc::socket(domain, sock_type, proto) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(XrayError::Protocol(format!(
            "xicmp: cannot open ICMP socket (requires CAP_NET_RAW or ping_group_range): {err}"
        )));
    }
    let bind_result = if is_ipv4 {
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr.s_addr = 0;
        addr.sin_port = 0;
        unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
    } else {
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_addr = libc::in6_addr { s6_addr: [0; 16] };
        addr.sin6_port = 0;
        unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    };
    if bind_result < 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(XrayError::Protocol(format!(
            "xicmp: cannot bind ICMP socket (requires CAP_NET_RAW or ping_group_range): {err}"
        )));
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags >= 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    Ok(RawIcmpSocket {
        fd,
        ipv4: is_ipv4,
        dgram,
    })
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct XicmpSettings {
    dgram: bool,
    ips: Vec<IpAddr>,
}

fn parse_settings(settings: &Value) -> Result<XicmpSettings> {
    if settings.is_null() {
        return Ok(XicmpSettings::default());
    }
    if !settings.is_object() {
        return Err(XrayError::Config(
            "xicmp: settings must be an object".into(),
        ));
    }
    let dgram = match settings.get("dgram") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(v)) => *v,
        Some(_) => {
            return Err(XrayError::Config("xicmp: dgram must be a boolean".into()));
        }
    };
    let mut ips = Vec::new();
    if let Some(arr) = settings.get("ips")
        && !arr.is_null()
    {
        let arr = arr
            .as_array()
            .ok_or_else(|| XrayError::Config("xicmp: ips must be an array".into()))?;
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| XrayError::Config("xicmp: ip must be a string".into()))?;
            let ip = s
                .parse::<IpAddr>()
                .map_err(|_| XrayError::Config(format!("xicmp: invalid ip: {s}")))?;
            ips.push(ip);
        }
    }
    Ok(XicmpSettings { dgram, ips })
}

pub fn Validate(settings: &Value) -> Result<()> {
    parse_settings(settings).map(|_| ())
}

// ---------------------------------------------------------------------------
// Framing helpers shared by client/server wrappers
// ---------------------------------------------------------------------------

fn new_client_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut id);
    id
}

fn client_id_to_addr(client_id: [u8; 8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets[0] = 0xFD;
    octets[1] = 0x00;
    octets[8..16].copy_from_slice(&client_id);
    SocketAddr::V6(std::net::SocketAddrV6::new(Ipv6Addr::from(octets), 0, 0, 0))
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

struct XicmpClient {
    inner: Box<dyn PacketConn>,
    dgram: bool,
    ips: Vec<IpAddr>,
    client_id: [u8; 8],
    id: u16,
    seq: u16,
    last_ip: Option<IpAddr>,
    logical_dest: Option<Destination>,
    pending: VecDeque<UdpPacket>,
    closed: bool,
}

impl XicmpClient {
    fn pick_ip(&self, dest: &Destination) -> IpAddr {
        if !self.ips.is_empty() {
            let mut rng = rand::thread_rng();
            return self.ips[rng.gen_range(0..self.ips.len())];
        }
        if let Some(ip) = dest.Address.IP() {
            return ip;
        }
        if let Some(ip) = self.last_ip {
            return ip;
        }
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    }
}

#[async_trait]
impl PacketConn for XicmpClient {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        if let Some(p) = self.pending.pop_front() {
            return Ok(p);
        }
        loop {
            let pkt = self.inner.read_packet().await?;
            let Ok(echo) = ParseEcho(&pkt.payload) else {
                continue;
            };
            if echo.Code != 0 {
                continue;
            }
            if echo.Type != ICMPV4_ECHO_REPLY && echo.Type != ICMPV6_ECHO_REPLY {
                continue;
            }
            if !self.dgram && echo.ID != self.id {
                continue;
            }
            if echo.Data.len() > 8 && echo.Data[..8] == self.client_id {
                continue;
            }
            let source = pkt
                .source
                .or_else(|| pkt.destination.socket_addr())
                .or_else(|| self.last_ip.map(|ip| SocketAddr::new(ip, 0)));
            let destination = self.logical_dest.clone().unwrap_or_else(|| {
                source
                    .map(|s| Destination::from_socket(Network::UDP, s))
                    .unwrap_or_else(|| Destination {
                        Network: Network::UDP,
                        Address: Address::IPv4(std::net::Ipv4Addr::UNSPECIFIED),
                        Port: 0,
                    })
            });
            return Ok(UdpPacket {
                payload: Bytes::from(echo.Data),
                source,
                destination,
            });
        }
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        if pkt.payload.len() + 16 > UDPSize {
            tracing::warn!("xicmp: drop packet size {}", pkt.payload.len());
            return Ok(());
        }
        let ip = self.pick_ip(&pkt.destination);
        self.last_ip = Some(ip);
        self.logical_dest = Some(pkt.destination.clone());
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);

        let mut data = Vec::with_capacity(8 + pkt.payload.len());
        data.extend_from_slice(&self.client_id);
        data.extend_from_slice(&pkt.payload);
        let wire = MarshalEcho(ip.is_ipv4(), false, self.id, seq, &data);

        let destination = if pkt.destination.Address.IP().is_some() {
            pkt.destination.clone()
        } else {
            Destination {
                Network: Network::UDP,
                Address: Address::from(ip),
                Port: pkt.destination.Port,
            }
        };
        self.inner
            .write_packet(UdpPacket {
                payload: Bytes::from(wire),
                source: None,
                destination,
            })
            .await
    }

    async fn close(&mut self) -> Result<()> {
        if !self.closed {
            self.closed = true;
            self.inner.close().await?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Record {
    id: u16,
    seq: u16,
    addr: SocketAddr,
    is_ipv4: bool,
}

struct XicmpServer {
    inner: Box<dyn PacketConn>,
    ips: Vec<IpAddr>,
    rec: HashMap<SocketAddr, Record>,
    pending: VecDeque<UdpPacket>,
    closed: bool,
}

impl XicmpServer {
    fn find_record(&self, addr: SocketAddr) -> Option<Record> {
        if let Some(r) = self.rec.get(&addr) {
            return Some(r.clone());
        }
        self.rec
            .iter()
            .find(|(k, _)| k.ip() == addr.ip())
            .map(|(_, r)| r.clone())
    }
}

#[async_trait]
impl PacketConn for XicmpServer {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        loop {
            if let Some(p) = self.pending.pop_front() {
                return Ok(p);
            }
            let pkt = self.inner.read_packet().await?;
            let Ok(echo) = ParseEcho(&pkt.payload) else {
                continue;
            };
            if echo.Code != 0 {
                continue;
            }
            let is_ipv4 = echo.Type == ICMPV4_ECHO_REQUEST;
            if !is_ipv4 && echo.Type != ICMPV6_ECHO_REQUEST {
                continue;
            }
            if echo.Data.len() <= 8 {
                continue;
            }
            let actual = match pkt.source.or_else(|| pkt.destination.socket_addr()) {
                Some(a) => a,
                None => continue,
            };
            if !self.ips.is_empty() && !self.ips.contains(&actual.ip()) {
                continue;
            }
            let mut client_id = [0u8; 8];
            client_id.copy_from_slice(&echo.Data[..8]);
            let synthetic = client_id_to_addr(client_id);
            self.rec.insert(
                synthetic,
                Record {
                    id: echo.ID,
                    seq: echo.Seq,
                    addr: actual,
                    is_ipv4,
                },
            );
            let payload = echo.Data[8..].to_vec();
            let dest = Destination::from_socket(Network::UDP, synthetic);
            self.pending.push_back(UdpPacket {
                payload: Bytes::from(payload),
                source: Some(synthetic),
                destination: dest,
            });
        }
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        if pkt.payload.len() + 8 > UDPSize {
            tracing::warn!("xicmp: drop packet size {}", pkt.payload.len());
            return Ok(());
        }
        let Some(addr) = pkt.destination.socket_addr() else {
            tracing::warn!("xicmp: write without socket destination");
            return Ok(());
        };
        let Some(rec) = self.find_record(addr) else {
            tracing::warn!("xicmp: no record for {addr}");
            return Ok(());
        };
        let wire = MarshalEcho(rec.is_ipv4, true, rec.id, rec.seq, &pkt.payload);
        self.inner
            .write_packet(UdpPacket {
                payload: Bytes::from(wire),
                source: None,
                destination: Destination::from_socket(Network::UDP, rec.addr),
            })
            .await
    }

    async fn close(&mut self) -> Result<()> {
        if !self.closed {
            self.closed = true;
            self.inner.close().await?;
        }
        Ok(())
    }
}

pub fn WrapClient(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    let cfg = parse_settings(settings)?;
    let mut rng = rand::thread_rng();
    let id = rng.gen_range(0..=u16::MAX);
    Ok(Box::new(XicmpClient {
        inner: conn,
        dgram: cfg.dgram,
        ips: cfg.ips,
        client_id: new_client_id(),
        id,
        seq: 1,
        last_ip: None,
        logical_dest: None,
        pending: VecDeque::new(),
        closed: false,
    }))
}

pub fn WrapServer(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    let cfg = parse_settings(settings)?;
    Ok(Box::new(XicmpServer {
        inner: conn,
        ips: cfg.ips,
        rec: HashMap::new(),
        pending: VecDeque::new(),
        closed: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    struct UdpSockConn {
        socket: UdpSocket,
    }

    impl UdpSockConn {
        async fn bind() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            Self { socket }
        }
        fn local_addr(&self) -> SocketAddr {
            self.socket.local_addr().unwrap()
        }
    }

    #[async_trait]
    impl PacketConn for UdpSockConn {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            let mut buf = vec![0u8; 65535];
            let (n, from) = self.socket.recv_from(&mut buf).await?;
            let local = self.socket.local_addr()?;
            Ok(UdpPacket {
                payload: Bytes::copy_from_slice(&buf[..n]),
                source: Some(from),
                destination: Destination::from_socket(Network::UDP, local),
            })
        }

        async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
            let dest = pkt
                .destination
                .socket_addr()
                .ok_or_else(|| XrayError::Protocol("test: no socket addr".into()))?;
            self.socket.send_to(&pkt.payload, dest).await?;
            Ok(())
        }
    }

    #[test]
    fn echo_marshal_matches_go_wire_vectors() {
        // Reference bytes from golang.org/x/net/icmp.Message.Marshal.
        let v4_req = MarshalEcho(true, false, 65535, 1, &[]);
        assert_eq!(v4_req, vec![8, 0, 0xf7, 0xfe, 0xff, 0xff, 0x00, 0x01]);
        let v4_rep = MarshalEcho(true, true, 65535, 1, &[]);
        assert_eq!(v4_rep, vec![0, 0, 0xff, 0xfe, 0xff, 0xff, 0x00, 0x01]);
        let v6_req = MarshalEcho(false, false, 65535, 1, &[]);
        assert_eq!(v6_req, vec![128, 0, 0, 0, 0xff, 0xff, 0x00, 0x01]);
        let v6_rep = MarshalEcho(false, true, 65535, 1, &[]);
        assert_eq!(v6_rep, vec![129, 0, 0, 0, 0xff, 0xff, 0x00, 0x01]);

        let with_data = MarshalEcho(true, false, 1, 2, b"abcde");
        assert_eq!(
            with_data,
            vec![8, 0, 0xce, 0x35, 0, 1, 0, 2, b'a', b'b', b'c', b'd', b'e']
        );

        let parsed = ParseEcho(&with_data).unwrap();
        assert_eq!(parsed.Type, 8);
        assert_eq!(parsed.Code, 0);
        assert_eq!(parsed.ID, 1);
        assert_eq!(parsed.Seq, 2);
        assert_eq!(parsed.Data, b"abcde");
    }

    #[test]
    fn validate_settings() {
        assert!(Validate(&json!({})).is_ok());
        assert!(Validate(&json!({"dgram": true, "ips": ["127.0.0.1", "::1"]})).is_ok());
        assert!(Validate(&json!({"ips": ["not-an-ip"]})).is_err());
        assert!(Validate(&json!({"dgram": "yes"})).is_err());
        assert!(Validate(&json!([1, 2])).is_err());
    }

    #[test]
    fn raw_socket_open_is_cleanly_gated() {
        match OpenRawIcmpSocket(true, false) {
            Ok(sock) => {
                assert!(sock.fd() >= 0);
                assert!(sock.is_ipv4());
                assert!(!sock.is_dgram());
            }
            Err(err) => {
                let msg = err.to_string();
                assert!(
                    msg.contains("CAP_NET_RAW") || msg.contains("Permission denied"),
                    "unexpected error: {msg}"
                );
            }
        }
    }

    #[tokio::test]
    async fn client_server_loopback_roundtrip() {
        let server_conn = UdpSockConn::bind().await;
        let server_addr = server_conn.local_addr();
        let mut server = WrapServer(Box::new(server_conn), &json!({"ips": ["127.0.0.1"]})).unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let pkt = match server.read_packet().await {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if server
                    .write_packet(UdpPacket {
                        payload: pkt.payload,
                        source: None,
                        destination: pkt.destination,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let client_conn = UdpSockConn::bind().await;
        let mut client = WrapClient(Box::new(client_conn), &json!({"ips": ["127.0.0.1"]})).unwrap();
        let dest = Destination::from_socket(Network::UDP, server_addr);
        for payload in [&b"hello icmp"[..], &b"second datagram"[..]] {
            client
                .write_packet(UdpPacket {
                    payload: Bytes::copy_from_slice(payload),
                    source: None,
                    destination: dest.clone(),
                })
                .await
                .unwrap();
            let got = tokio::time::timeout(Duration::from_secs(2), client.read_packet())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got.payload[..], payload);
        }
        client.close().await.unwrap();
        handle.abort();
    }

    #[tokio::test]
    async fn server_filters_configured_ips() {
        let server_conn = UdpSockConn::bind().await;
        let server_addr = server_conn.local_addr();
        let mut server = WrapServer(Box::new(server_conn), &json!({"ips": ["10.0.0.1"]})).unwrap();
        let client_conn = UdpSockConn::bind().await;
        let mut client = WrapClient(Box::new(client_conn), &json!({})).unwrap();
        client
            .write_packet(UdpPacket {
                payload: Bytes::from_static(b"blocked"),
                source: None,
                destination: Destination::from_socket(Network::UDP, server_addr),
            })
            .await
            .unwrap();
        let res = tokio::time::timeout(Duration::from_millis(200), server.read_packet()).await;
        assert!(res.is_err(), "server should ignore non-allowed source ip");
    }
}
