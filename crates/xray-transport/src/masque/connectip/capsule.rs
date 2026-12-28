#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! CONNECT-IP (RFC 9484) capsule codec and QUIC variable-length integers.
//! Ported from `transport/internet/masque/connectip/capsule.go`.

use ipnet::IpNet;
use std::cmp::Ordering;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use xray_common::{Result, XrayError};

pub(crate) const capsuleTypeDatagram: u64 = 0;
pub(crate) const capsuleTypeAddressAssign: u64 = 1;
pub(crate) const capsuleTypeAddressRequest: u64 = 2;
pub(crate) const capsuleTypeRouteAdvertisement: u64 = 3;

pub(crate) const maxAddressesPerCapsule: usize = 8192;
pub(crate) const maxRoutesPerCapsule: usize = 8192;

pub(crate) const errCapsuleLimit: &str = "connect-ip: capsule limit exceeded";

pub type AddressRequestID = u64;

fn err(msg: impl Into<String>) -> XrayError {
    XrayError::Protocol(msg.into())
}

/// Length of the shortest QUIC varint encoding of `value`.
pub fn varint_len(value: u64) -> usize {
    if value < (1 << 6) {
        1
    } else if value < (1 << 14) {
        2
    } else if value < (1 << 30) {
        4
    } else {
        8
    }
}

/// Append a QUIC variable-length integer using its shortest encoding.
pub fn append_varint(b: &mut Vec<u8>, value: u64) {
    if value < (1 << 6) {
        b.push(value as u8);
    } else if value < (1 << 14) {
        b.push(0x40 | (value >> 8) as u8);
        b.push(value as u8);
    } else if value < (1 << 30) {
        b.push(0x80 | (value >> 24) as u8);
        b.push((value >> 16) as u8);
        b.push((value >> 8) as u8);
        b.push(value as u8);
    } else {
        let v = value & ((1u64 << 62) - 1);
        b.push(0xc0 | (v >> 56) as u8);
        b.push((v >> 48) as u8);
        b.push((v >> 40) as u8);
        b.push((v >> 32) as u8);
        b.push((v >> 24) as u8);
        b.push((v >> 16) as u8);
        b.push((v >> 8) as u8);
        b.push(v as u8);
    }
}

/// Decode a QUIC varint from the beginning of `data`.
/// Returns `None` when the input is incomplete or exceeds the 62-bit range.
pub fn parse_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &data[1..len] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, len))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignedAddress {
    pub RequestID: AddressRequestID,
    pub IPPrefix: IpNet,
}

impl AssignedAddress {
    pub fn Rejected(&self) -> bool {
        let addr = self.IPPrefix.addr();
        addr.is_unspecified()
            && self.IPPrefix.prefix_len()
                == match addr {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                }
    }
}

pub(crate) fn rejected_prefix(ipv4: bool) -> IpNet {
    if ipv4 {
        IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 32).expect("valid ipv4 prefix")
    } else {
        IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128).expect("valid ipv6 prefix")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressAssignCapsule {
    pub AssignedAddresses: Vec<AssignedAddress>,
}

fn entry_len(request_id: u64, prefix: &IpNet) -> usize {
    varint_len(request_id) + 1 + if prefix.addr().is_ipv4() { 4 } else { 16 } + 1
}

impl AddressAssignCapsule {
    pub fn append(&self, b: &mut Vec<u8>) {
        let total_len: usize = self
            .AssignedAddresses
            .iter()
            .map(|a| entry_len(a.RequestID, &a.IPPrefix))
            .sum();
        append_varint(b, capsuleTypeAddressAssign);
        append_varint(b, total_len as u64);
        for addr in &self.AssignedAddresses {
            append_varint(b, addr.RequestID);
            match addr.IPPrefix.addr() {
                IpAddr::V4(ip) => {
                    b.push(4);
                    b.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    b.push(6);
                    b.extend_from_slice(&ip.octets());
                }
            }
            b.push(addr.IPPrefix.prefix_len());
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        self.append(&mut b);
        b
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRequestCapsule {
    pub RequestIDs: Vec<AddressRequestID>,
    pub Prefixes: Vec<IpNet>,
}

impl AddressRequestCapsule {
    pub fn append(&self, b: &mut Vec<u8>) {
        let total_len: usize = self
            .Prefixes
            .iter()
            .enumerate()
            .map(|(i, p)| entry_len(self.RequestIDs[i], p))
            .sum();
        append_varint(b, capsuleTypeAddressRequest);
        append_varint(b, total_len as u64);
        for (i, p) in self.Prefixes.iter().enumerate() {
            append_varint(b, self.RequestIDs[i]);
            match p.addr() {
                IpAddr::V4(ip) => {
                    b.push(4);
                    b.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    b.push(6);
                    b.extend_from_slice(&ip.octets());
                }
            }
            b.push(p.prefix_len());
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        self.append(&mut b);
        b
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IPRoute {
    pub StartIP: IpAddr,
    pub EndIP: IpAddr,
    pub IPProtocol: u8,
}

impl IPRoute {
    pub fn len(&self) -> usize {
        let bytes = |ip: IpAddr| if ip.is_ipv4() { 4 } else { 16 };
        1 + bytes(self.StartIP) + bytes(self.EndIP) + 1
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn Prefixes(&self) -> Vec<IpNet> {
        super::iprange::rangeToPrefixes(self.StartIP, self.EndIP)
    }

    pub fn validate(&self) -> Result<()> {
        if self.StartIP.is_ipv4() != self.EndIP.is_ipv4() {
            return Err(err(format!(
                "connect-ip: IP address range {}-{} mixes IP versions",
                self.StartIP, self.EndIP
            )));
        }
        if self.StartIP > self.EndIP {
            return Err(err(format!(
                "connect-ip: start IP {} is greater than end IP {}",
                self.StartIP, self.EndIP
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteAdvertisementCapsule {
    pub IPAddressRanges: Vec<IPRoute>,
}

impl RouteAdvertisementCapsule {
    pub fn append(&self, b: &mut Vec<u8>) {
        let total_len: usize = self.IPAddressRanges.iter().map(IPRoute::len).sum();
        append_varint(b, capsuleTypeRouteAdvertisement);
        append_varint(b, total_len as u64);
        for route in &self.IPAddressRanges {
            match route.StartIP {
                IpAddr::V4(_) => b.push(4),
                IpAddr::V6(_) => b.push(6),
            }
            match route.StartIP {
                IpAddr::V4(ip) => b.extend_from_slice(&ip.octets()),
                IpAddr::V6(ip) => b.extend_from_slice(&ip.octets()),
            }
            match route.EndIP {
                IpAddr::V4(ip) => b.extend_from_slice(&ip.octets()),
                IpAddr::V6(ip) => b.extend_from_slice(&ip.octets()),
            }
            b.push(route.IPProtocol);
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        self.append(&mut b);
        b
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    fn read_byte(&mut self) -> Result<u8> {
        let byte = *self
            .data
            .get(self.pos)
            .ok_or_else(|| err("unexpected EOF"))?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| err("unexpected EOF"))?;
        if end > self.data.len() {
            return Err(err("unexpected EOF"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_varint(&mut self) -> Result<u64> {
        let rest = &self.data[self.pos..];
        let Some((value, len)) = parse_varint(rest) else {
            if rest.is_empty() {
                return Err(err("unexpected EOF"));
            }
            let first = rest[0];
            let needed = 1usize << (first >> 6);
            if rest.len() < needed {
                return Err(err("unexpected EOF"));
            }
            return Err(err("invalid varint"));
        };
        self.pos += len;
        Ok(value)
    }
}

fn parse_address(r: &mut Reader<'_>) -> Result<(u64, IpNet)> {
    let request_id = r.read_varint()?;
    let ip_version = r.read_byte()?;
    let ip: IpAddr = match ip_version {
        4 => {
            let bytes = r.read_exact(4)?;
            IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
        }
        6 => {
            let bytes = r.read_exact(16)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(bytes);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        other => {
            return Err(err(format!("connect-ip: invalid IP version: {other}")));
        }
    };
    let prefix_len = r.read_byte()?;
    let bit_len = if ip.is_ipv4() { 32 } else { 128 };
    if u16::from(prefix_len) > bit_len {
        return Err(err(format!(
            "connect-ip: prefix length {prefix_len} exceeds IP address length ({bit_len})"
        )));
    }
    let prefix = IpNet::new(ip, prefix_len).map_err(|e| err(e.to_string()))?;
    if prefix.addr() != prefix.network() {
        return Err(err(
            "connect-ip: lower bits not covered by prefix length are not all zero",
        ));
    }
    Ok((request_id, prefix))
}

pub fn parseAddressAssignCapsule(payload: &[u8]) -> Result<AddressAssignCapsule> {
    let mut r = Reader::new(payload);
    let mut assigned = Vec::new();
    while r.remaining() > 0 {
        if assigned.len() >= maxAddressesPerCapsule {
            return Err(err(format!(
                "{errCapsuleLimit}: ADDRESS_ASSIGN capsule contains too many addresses (maximum {maxAddressesPerCapsule})"
            )));
        }
        let (request_id, prefix) = parse_address(&mut r)?;
        assigned.push(AssignedAddress {
            RequestID: request_id,
            IPPrefix: prefix,
        });
    }
    Ok(AddressAssignCapsule {
        AssignedAddresses: assigned,
    })
}

pub fn parseAddressRequestCapsule(payload: &[u8]) -> Result<AddressRequestCapsule> {
    let mut r = Reader::new(payload);
    if r.remaining() == 0 {
        return Err(err(
            "connect-ip: ADDRESS_REQUEST capsule contains no addresses",
        ));
    }
    let mut request_ids = Vec::new();
    let mut prefixes = Vec::new();
    while r.remaining() > 0 {
        if prefixes.len() >= maxAddressesPerCapsule {
            return Err(err(format!(
                "{errCapsuleLimit}: ADDRESS_REQUEST capsule contains too many addresses (maximum {maxAddressesPerCapsule})"
            )));
        }
        let (request_id, prefix) = parse_address(&mut r)?;
        if request_id == 0 {
            return Err(err(
                "connect-ip: ADDRESS_REQUEST capsule contains a zero request ID",
            ));
        }
        request_ids.push(request_id);
        prefixes.push(prefix);
    }
    Ok(AddressRequestCapsule {
        RequestIDs: request_ids,
        Prefixes: prefixes,
    })
}

pub(crate) fn check_route_order(a: &IPRoute, b: &IPRoute) -> Result<()> {
    let version_cmp = (if a.StartIP.is_ipv4() { 32 } else { 128 })
        .cmp(&(if b.StartIP.is_ipv4() { 32 } else { 128 }));
    let protocol_cmp = a.IPProtocol.cmp(&b.IPProtocol);
    let order = if version_cmp != Ordering::Equal {
        version_cmp
    } else {
        protocol_cmp
    };
    match order {
        Ordering::Greater => Err(err(format!(
            "connect-ip: routes are not ordered by IP version and IP protocol: {}-{} (protocol {}) precedes {}-{} (protocol {})",
            a.StartIP, a.EndIP, a.IPProtocol, b.StartIP, b.EndIP, b.IPProtocol
        ))),
        Ordering::Equal => {
            if a.EndIP >= b.StartIP {
                Err(err(format!(
                    "connect-ip: IP address ranges {}-{} and {}-{} (protocol {}) overlap or are not in ascending order",
                    a.StartIP, a.EndIP, b.StartIP, b.EndIP, b.IPProtocol
                )))
            } else {
                Ok(())
            }
        }
        Ordering::Less => Ok(()),
    }
}

fn parse_ip_address_range(r: &mut Reader<'_>) -> Result<IPRoute> {
    let ip_version = r.read_byte()?;
    let (start, end) = match ip_version {
        4 => {
            let s = r.read_exact(4)?;
            let e = r.read_exact(4)?;
            (
                IpAddr::V4(Ipv4Addr::new(s[0], s[1], s[2], s[3])),
                IpAddr::V4(Ipv4Addr::new(e[0], e[1], e[2], e[3])),
            )
        }
        6 => {
            let s = r.read_exact(16)?;
            let e = r.read_exact(16)?;
            let mut so = [0u8; 16];
            let mut eo = [0u8; 16];
            so.copy_from_slice(s);
            eo.copy_from_slice(e);
            (
                IpAddr::V6(Ipv6Addr::from(so)),
                IpAddr::V6(Ipv6Addr::from(eo)),
            )
        }
        other => {
            return Err(err(format!("connect-ip: invalid IP version: {other}")));
        }
    };
    if start > end {
        return Err(err("connect-ip: start IP is greater than end IP"));
    }
    let ip_protocol = r.read_byte()?;
    Ok(IPRoute {
        StartIP: start,
        EndIP: end,
        IPProtocol: ip_protocol,
    })
}

pub fn parseRouteAdvertisementCapsule(payload: &[u8]) -> Result<RouteAdvertisementCapsule> {
    let mut r = Reader::new(payload);
    let mut ranges: Vec<IPRoute> = Vec::new();
    while r.remaining() > 0 {
        if ranges.len() >= maxRoutesPerCapsule {
            return Err(err(format!(
                "{errCapsuleLimit}: ROUTE_ADVERTISEMENT capsule contains too many routes (maximum {maxRoutesPerCapsule})"
            )));
        }
        let route = parse_ip_address_range(&mut r)?;
        if let Some(prev) = ranges.last() {
            check_route_order(prev, &route)?;
        }
        ranges.push(route);
    }
    Ok(RouteAdvertisementCapsule {
        IPAddressRanges: ranges,
    })
}

/// Build the full capsule stream for a DATAGRAM capsule payload (context ID included).
pub(crate) fn datagram_capsule(payload: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(payload.len() + 8);
    append_varint(&mut b, capsuleTypeDatagram);
    append_varint(&mut b, payload.len() as u64);
    b.extend_from_slice(payload);
    b
}

/// Incremental capsule reader used by the stream tasks.
#[derive(Default)]
pub(crate) struct CapsuleDecoder {
    buffer: Vec<u8>,
}

impl CapsuleDecoder {
    pub(crate) fn feed(&mut self, data: &[u8]) {
        self.buffer.extend_from_slice(data);
    }

    /// Return the next complete capsule as `(type, payload)`.
    pub(crate) fn next(&mut self) -> Result<Option<(u64, Vec<u8>)>> {
        let Some((typ, typ_len)) = parse_varint(&self.buffer) else {
            return Ok(None);
        };
        let Some((len, len_len)) = parse_varint(&self.buffer[typ_len..]) else {
            return Ok(None);
        };
        if len > 4 * 1024 * 1024 {
            return Err(err("connect-ip: capsule payload too large"));
        }
        let total = typ_len + len_len + len as usize;
        if self.buffer.len() < total {
            return Ok(None);
        }
        let payload = self.buffer[typ_len + len_len..total].to_vec();
        self.buffer.drain(..total);
        Ok(Some((typ, payload)))
    }
}
