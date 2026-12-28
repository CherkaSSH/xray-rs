use crate::{Result, XrayError};
use bytes::BufMut;
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    #[serde(rename = "tcp")]
    TCP,
    #[serde(rename = "udp")]
    UDP,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Address {
    IPv4(Ipv4Addr),
    IPv6(Ipv6Addr),
    Domain(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    /// Port first. 1 = IPv4, 2 = domain, 3 = IPv6.
    VlessStyle,
    /// Port last. 1 = IPv4, 3 = domain, 4 = IPv6.
    SocksStyle,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Destination {
    pub Network: Network,
    pub Address: Address,
    pub Port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub From: u16,
    pub To: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortList(pub Vec<PortRange>);

impl From<IpAddr> for Address {
    fn from(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v) => Self::IPv4(v),
            IpAddr::V6(v) => Self::IPv6(v),
        }
    }
}
impl FromStr for Address {
    type Err = XrayError;
    fn from_str(s: &str) -> Result<Self> {
        let s = s.trim();
        let host = s
            .strip_prefix('[')
            .and_then(|v| v.strip_suffix(']'))
            .unwrap_or(s);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip.into());
        }
        if s.is_empty()
            || s.len() > 255
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(XrayError::Protocol("invalid domain name".into()));
        }
        Ok(Self::Domain(s.into()))
    }
}
impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IPv4(ip) => ip.fmt(f),
            Self::IPv6(ip) => write!(f, "[{ip}]"),
            Self::Domain(d) => f.write_str(d),
        }
    }
}
impl Address {
    pub fn IP(&self) -> Option<IpAddr> {
        match self {
            Self::IPv4(v) => Some((*v).into()),
            Self::IPv6(v) => Some((*v).into()),
            Self::Domain(_) => None,
        }
    }
    pub fn host(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::IPv4(ip) => ip.to_string().into(),
            Self::IPv6(ip) => ip.to_string().into(),
            Self::Domain(name) => name.as_str().into(),
        }
    }
    pub fn encode(&self, family: AddressFamily, out: &mut impl BufMut) -> Result<()> {
        let socks = family == AddressFamily::SocksStyle;
        match self {
            Self::IPv4(ip) => {
                out.put_u8(1);
                out.put_slice(&ip.octets());
            }
            Self::IPv6(ip) => {
                out.put_u8(if socks { 4 } else { 3 });
                out.put_slice(&ip.octets());
            }
            Self::Domain(d) => {
                let size = u8::try_from(d.len())
                    .map_err(|_| XrayError::Protocol("domain too long".into()))?;
                if size == 0 {
                    return Err(XrayError::Protocol("empty domain".into()));
                }
                out.put_u8(if socks { 3 } else { 2 });
                out.put_u8(size);
                out.put_slice(d.as_bytes());
            }
        }
        Ok(())
    }
    pub async fn read_from(
        r: &mut (impl AsyncRead + Unpin + ?Sized),
        family: AddressFamily,
    ) -> Result<Self> {
        let ty = r.read_u8().await?;
        let domain = if family == AddressFamily::SocksStyle {
            3
        } else {
            2
        };
        match ty {
            1 => Ok(Self::IPv4(r.read_u32().await?.into())),
            t if t == domain + 1 => Ok(IpAddr::V6(r.read_u128().await?.into()).into()),
            t if t == domain => {
                let len = usize::from(r.read_u8().await?);
                let mut buf = [0; 255];
                r.read_exact(&mut buf[..len]).await?;
                let name = std::str::from_utf8(&buf[..len])
                    .map_err(|_| XrayError::Protocol("invalid domain encoding".into()))?;
                if name.trim() != name {
                    return Err(XrayError::Protocol("whitespace in domain".into()));
                }
                name.parse()
            }
            _ => Err(XrayError::Protocol(format!("unknown address type {ty}"))),
        }
    }
}
impl Destination {
    pub fn from_socket(Network: Network, addr: SocketAddr) -> Self {
        Self {
            Network,
            Address: addr.ip().into(),
            Port: addr.port(),
        }
    }
    pub fn socket_addr(&self) -> Option<SocketAddr> {
        self.Address.IP().map(|ip| SocketAddr::new(ip, self.Port))
    }
    pub fn NetAddr(&self) -> String {
        format!("{}:{}", self.Address, self.Port)
    }
    pub fn encode(&self, family: AddressFamily, out: &mut impl BufMut) -> Result<()> {
        if family == AddressFamily::VlessStyle {
            out.put_u16(self.Port);
        }
        self.Address.encode(family, out)?;
        if family == AddressFamily::SocksStyle {
            out.put_u16(self.Port);
        }
        Ok(())
    }
    pub async fn read_from(
        r: &mut (impl AsyncRead + Unpin + ?Sized),
        family: AddressFamily,
        network: Network,
    ) -> Result<Self> {
        let (address, port) = match family {
            AddressFamily::VlessStyle => {
                let p = r.read_u16().await?;
                (Address::read_from(r, family).await?, p)
            }
            AddressFamily::SocksStyle => {
                (Address::read_from(r, family).await?, r.read_u16().await?)
            }
        };
        Ok(Self {
            Network: network,
            Address: address,
            Port: port,
        })
    }
}
impl FromStr for Destination {
    type Err = XrayError;
    fn from_str(s: &str) -> Result<Self> {
        let (network, addr) = if let Some(a) = s.strip_prefix("udp:") {
            (Network::UDP, a)
        } else {
            (Network::TCP, s.strip_prefix("tcp:").unwrap_or(s))
        };
        let (host, p) = addr
            .rsplit_once(':')
            .ok_or_else(|| XrayError::Config("expected host:port".into()))?;
        Ok(Self {
            Network: network,
            Address: host.parse()?,
            Port: parse_port(p)?,
        })
    }
}
impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let prefix = match self.Network {
            Network::TCP => "tcp",
            Network::UDP => "udp",
        };
        write!(f, "{prefix}:{}:{}", self.Address, self.Port)
    }
}
fn parse_port(s: &str) -> Result<u16> {
    s.trim()
        .parse()
        .map_err(|_| XrayError::Config(format!("invalid port {s:?}")))
}
impl PortRange {
    pub fn Contains(&self, port: u16) -> bool {
        (self.From..=self.To).contains(&port)
    }
}
impl PortList {
    pub fn Contains(&self, port: u16) -> bool {
        self.0.iter().any(|r| r.Contains(port))
    }
    pub fn Ports(&self) -> impl Iterator<Item = u16> + '_ {
        self.0.iter().flat_map(|r| r.From..=r.To)
    }
}
impl FromStr for PortList {
    type Err = XrayError;
    fn from_str(s: &str) -> Result<Self> {
        s.split(',')
            .map(|s| {
                let (lo, hi) = s.split_once('-').unwrap_or((s, s));
                let (from, to) = (parse_port(lo)?, parse_port(hi)?);
                if from > to {
                    return Err(XrayError::Config(format!("reversed port range {s}")));
                }
                Ok(PortRange { From: from, To: to })
            })
            .collect::<Result<Vec<_>>>()
            .map(Self)
    }
}
impl<'de> Deserialize<'de> for PortList {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Port(u16),
            List(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Port(p) => Ok(Self(vec![PortRange { From: p, To: p }])),
            Repr::List(s) => s.parse().map_err(serde::de::Error::custom),
        }
    }
}
impl Serialize for PortList {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if let [r] = self.0.as_slice()
            && r.From == r.To
        {
            return s.serialize_u16(r.From);
        }
        let parts: Vec<_> = self
            .0
            .iter()
            .map(|r| {
                if r.From == r.To {
                    r.From.to_string()
                } else {
                    format!("{}-{}", r.From, r.To)
                }
            })
            .collect();
        s.serialize_str(&parts.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AddressFamily::*;
    // common/protocol/address_test.go: TestAddressReading, TestAddressWriting.
    #[tokio::test]
    async fn address_port_wire_vectors() -> Result<()> {
        for (family, wire, text) in [
            (SocksStyle, &b"\x01\0\0\0\0\0\x35"[..], "tcp:0.0.0.0:53"),
            (VlessStyle, b"\0\x35\x01\0\0\0\0", "tcp:0.0.0.0:53"),
            (
                SocksStyle,
                b"\x03\x0bexample.com\0\x50",
                "tcp:example.com:80",
            ),
            (
                VlessStyle,
                b"\0\x50\x02\x0bexample.com",
                "tcp:example.com:80",
            ),
            (
                SocksStyle,
                b"\x04\x20\x01\x48\x60\x48\x60\0\0\0\0\0\0\0\0\x88\x88\0\x35",
                "tcp:[2001:4860:4860::8888]:53",
            ),
        ] {
            let dest = Destination::read_from(&mut &wire[..], family, Network::TCP).await?;
            assert_eq!(dest.to_string(), text);
            let mut out = vec![];
            dest.encode(family, &mut out)?;
            assert_eq!(out, wire);
            for i in 0..wire.len() {
                assert!(
                    Destination::read_from(&mut &wire[..i], family, Network::TCP)
                        .await
                        .is_err()
                );
            }
        }
        for mut invalid in [&b"\x00\0\0\0\0"[..], b"\x03\x07\n.8.8.8\0\x50"] {
            assert!(Address::read_from(&mut invalid, SocksStyle).await.is_err());
        }
        Ok(())
    }
    #[test]
    fn addresses_and_port_ranges() -> Result<()> {
        assert_eq!(
            "[::ffff:1.2.3.4]".parse::<Address>()?.to_string(),
            "1.2.3.4"
        );
        let d: Destination = "udp:[2001:4860:4860::8888]:53".parse()?;
        assert_eq!(d.Network, Network::UDP);
        assert_eq!(d.NetAddr(), "[2001:4860:4860::8888]:53");
        let list: PortList = "53,80,1000-2000".parse()?;
        assert!(
            list.Contains(53) && list.Contains(1000) && list.Contains(2000) && !list.Contains(999)
        );
        for invalid in ["80-79", "65536", "443,", "a"] {
            assert!(invalid.parse::<PortList>().is_err());
        }
        Ok(())
    }
}
