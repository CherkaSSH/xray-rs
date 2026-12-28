//! IPv4/IPv6 packet parsing, checksums, fragmentation and construction for the TUN stack.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{Duration, Instant},
};

pub(crate) const IPV4_HEADER_SIZE: usize = 20;
pub(crate) const IPV6_HEADER_SIZE: usize = 40;
pub(crate) const TCP_HEADER_SIZE: usize = 20;
pub(crate) const UDP_HEADER_SIZE: usize = 8;

pub(crate) const PROTO_ICMPV4: u8 = 1;
pub(crate) const PROTO_TCP: u8 = 6;
pub(crate) const PROTO_UDP: u8 = 17;
pub(crate) const PROTO_ICMPV6: u8 = 58;

const FRAGMENT_HEADER_SIZE: usize = 8;
const PROTO_FRAGMENT: u8 = 44;
const FRAGMENTS_MOST: usize = 64;
const FRAGMENTS_TIME: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
pub(crate) struct Fragment {
    pub(crate) id: u32,
    pub(crate) offset: usize,
    pub(crate) more: bool,
    /// Offset of the IPv6 fragment header, zero for IPv4.
    pub(crate) header_offset: usize,
    /// Offset of the byte in the IPv6 extension chain that names the next header.
    pub(crate) prev_next: usize,
}

#[derive(Clone, Copy)]
pub(crate) struct Header {
    pub(crate) src: IpAddr,
    pub(crate) dst: IpAddr,
    pub(crate) protocol: u8,
    /// Offset at which the transport payload starts.
    pub(crate) size: usize,
    /// Total length declared by the IP header.
    pub(crate) end: usize,
    /// Size of the fixed IPv4 header (with options) or 40 for IPv6.
    pub(crate) fixed: usize,
    pub(crate) fragment: Option<Fragment>,
}

impl Header {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < IPV4_HEADER_SIZE {
            return None;
        }
        match b[0] >> 4 {
            4 => {
                let fixed = usize::from(b[0] & 0xf) * 4;
                let end = usize::from(u16::from_be_bytes([b[2], b[3]]));
                if fixed < IPV4_HEADER_SIZE || end < fixed || end > b.len() {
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
                if b.len() < IPV6_HEADER_SIZE {
                    return None;
                }
                let end = IPV6_HEADER_SIZE + usize::from(u16::from_be_bytes([b[4], b[5]]));
                if end > b.len() {
                    return None;
                }
                let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).ok()?));
                let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[24..40]).ok()?));
                let mut next = b[6];
                let mut pos = IPV6_HEADER_SIZE;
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
                if next == PROTO_FRAGMENT {
                    if pos + FRAGMENT_HEADER_SIZE > end {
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
                        size: pos + FRAGMENT_HEADER_SIZE,
                        end,
                        fixed: IPV6_HEADER_SIZE,
                        fragment: Some(fragment),
                    })
                } else {
                    Some(Self {
                        src,
                        dst,
                        protocol: next,
                        size: pos,
                        end,
                        fixed: IPV6_HEADER_SIZE,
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
pub(crate) struct Reassembly {
    packets: HashMap<FragmentKey, PartialPacket>,
}

impl Reassembly {
    pub(crate) fn packet(&mut self, mut ip: Vec<u8>) -> Option<Vec<u8>> {
        let header = Header::parse(&ip)?;
        ip.truncate(header.end);
        if header.src.is_ipv4() && !ipv4_header_valid(&ip) {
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
            let length = u16::try_from(packet.len() - IPV6_HEADER_SIZE + payload.len()).ok()?;
            packet[4..6].copy_from_slice(&length.to_be_bytes());
        }
        packet.extend_from_slice(&payload);
        Some(packet)
    }
}

pub(crate) fn fold(mut sum: u32) -> u32 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

pub(crate) fn bytes_sum(data: &[u8]) -> u32 {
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

pub(crate) fn pseudo_sum(src: IpAddr, dst: IpAddr, protocol: u8, len: usize) -> u32 {
    let sum = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => bytes_sum(&s.octets()) + bytes_sum(&d.octets()),
        (IpAddr::V6(s), IpAddr::V6(d)) => bytes_sum(&s.octets()) + bytes_sum(&d.octets()),
        _ => return 0,
    };
    fold(sum + u32::from(protocol) + len as u32)
}

pub(crate) fn transport_checksum(src: IpAddr, dst: IpAddr, protocol: u8, data: &[u8]) -> u16 {
    let sum = fold(pseudo_sum(src, dst, protocol, data.len()) + bytes_sum(data));
    !(sum as u16)
}

pub(crate) fn complement_checksum(s: u32) -> u16 {
    !(fold(s) as u16)
}

/// Verifies an IPv4/IPv6 header checksum.
pub(crate) fn ipv4_header_valid(ip: &[u8]) -> bool {
    if ip.len() < IPV4_HEADER_SIZE || ip[0] >> 4 != 4 {
        return false;
    }
    let fixed = usize::from(ip[0] & 0xf) * 4;
    fixed >= IPV4_HEADER_SIZE && fixed <= ip.len() && fold(bytes_sum(&ip[..fixed])) == 0xffff
}

/// Verifies a transport checksum stored in `data` (UDP/TCP/ICMPv6 pseudo-header + data).
pub(crate) fn transport_valid(src: IpAddr, dst: IpAddr, protocol: u8, data: &[u8]) -> bool {
    let sum = fold(pseudo_sum(src, dst, protocol, data.len()) + bytes_sum(data));
    sum == 0xffff
}

/// Creates an IPv4 header with the checksum filled in.
pub(crate) fn put_ipv4_header(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    protocol: u8,
    payload_len: usize,
    id: u16,
    flags_fragment: u16,
) -> Option<[u8; IPV4_HEADER_SIZE]> {
    let total = IPV4_HEADER_SIZE.checked_add(payload_len)?;
    if total > usize::from(u16::MAX) {
        return None;
    }
    let mut header = [0u8; IPV4_HEADER_SIZE];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    header[4..6].copy_from_slice(&id.to_be_bytes());
    header[6..8].copy_from_slice(&flags_fragment.to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[12..16].copy_from_slice(&src.octets());
    header[16..20].copy_from_slice(&dst.octets());
    let sum = complement_checksum(bytes_sum(&header));
    header[10..12].copy_from_slice(&sum.to_be_bytes());
    Some(header)
}

/// Builds one or more IP packets carrying `payload`, fragmenting to `mtu` when needed.
pub(crate) fn build_ip_packets(
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    payload: &[u8],
    id: u32,
    mtu: usize,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let Some(total) = IPV4_HEADER_SIZE.checked_add(payload.len()) else {
                return out;
            };
            if total <= mtu || mtu <= IPV4_HEADER_SIZE {
                if let Some(header) = put_ipv4_header(
                    src,
                    dst,
                    protocol,
                    payload.len(),
                    id as u16,
                    if protocol == PROTO_TCP { 0x4000 } else { 0 },
                ) {
                    let mut packet = Vec::with_capacity(total);
                    packet.extend_from_slice(&header);
                    packet.extend_from_slice(payload);
                    out.push(packet);
                }
                return out;
            }
            let room = (mtu - IPV4_HEADER_SIZE) & !7;
            if room < 8 {
                return out;
            }
            let mut offset = 0;
            while offset < payload.len() {
                let part = room.min(payload.len() - offset);
                let last = offset + part == payload.len();
                let flags = ((offset / 8) as u16) | if last { 0 } else { 0x2000 };
                if let Some(header) = put_ipv4_header(src, dst, protocol, part, id as u16, flags) {
                    let mut packet = Vec::with_capacity(IPV4_HEADER_SIZE + part);
                    packet.extend_from_slice(&header);
                    packet.extend_from_slice(&payload[offset..offset + part]);
                    out.push(packet);
                }
                offset += part;
            }
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let Some(total) = IPV6_HEADER_SIZE.checked_add(payload.len()) else {
                return out;
            };
            if total <= mtu && payload.len() <= usize::from(u16::MAX) {
                let mut packet = Vec::with_capacity(total);
                let mut header = [0u8; IPV6_HEADER_SIZE];
                header[0] = 0x60;
                header[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
                header[6] = protocol;
                header[7] = 64;
                header[8..24].copy_from_slice(&src.octets());
                header[24..40].copy_from_slice(&dst.octets());
                packet.extend_from_slice(&header);
                packet.extend_from_slice(payload);
                out.push(packet);
                return out;
            }
            let Some(head_room) = mtu.checked_sub(IPV6_HEADER_SIZE + FRAGMENT_HEADER_SIZE) else {
                return out;
            };
            let room = head_room & !7;
            if room < 8 {
                return out;
            }
            let mut offset = 0;
            while offset < payload.len() {
                let part = room.min(payload.len() - offset);
                let last = offset + part == payload.len();
                let mut header = [0u8; IPV6_HEADER_SIZE];
                header[0] = 0x60;
                header[4..6].copy_from_slice(&((FRAGMENT_HEADER_SIZE + part) as u16).to_be_bytes());
                header[6] = PROTO_FRAGMENT;
                header[7] = 64;
                header[8..24].copy_from_slice(&src.octets());
                header[24..40].copy_from_slice(&dst.octets());
                let mut packet = Vec::with_capacity(IPV6_HEADER_SIZE + FRAGMENT_HEADER_SIZE + part);
                packet.extend_from_slice(&header);
                packet.push(protocol);
                packet.push(0);
                let flags = (offset as u16) | if last { 0 } else { 1 };
                packet.extend_from_slice(&flags.to_be_bytes());
                packet.extend_from_slice(&id.to_be_bytes());
                packet.extend_from_slice(&payload[offset..offset + part]);
                out.push(packet);
                offset += part;
            }
        }
        _ => (),
    }
    out
}

/// Builds the IP packet(s) carrying a UDP datagram from `src` to `dst`.
pub(crate) fn build_udp_packets(
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    id: u32,
    mtu: usize,
) -> Vec<Vec<u8>> {
    if src.is_ipv4() != dst.is_ipv4() {
        return Vec::new();
    }
    let Ok(length) = u16::try_from(UDP_HEADER_SIZE + payload.len()) else {
        return Vec::new();
    };
    let mut data = Vec::with_capacity(UDP_HEADER_SIZE + payload.len());
    data.extend_from_slice(&src.port().to_be_bytes());
    data.extend_from_slice(&dst.port().to_be_bytes());
    data.extend_from_slice(&length.to_be_bytes());
    data.extend_from_slice(&[0, 0]);
    data.extend_from_slice(payload);
    let sum = transport_checksum(src.ip(), dst.ip(), PROTO_UDP, &data);
    let sum = if sum == 0 { 0xffff } else { sum };
    data[6..8].copy_from_slice(&sum.to_be_bytes());
    build_ip_packets(src.ip(), dst.ip(), PROTO_UDP, &data, id, mtu)
}

/// Builds a TCP RST answering a segment to an unknown flow.
pub(crate) fn build_tcp_rst(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    has_ack: bool,
    id: u32,
) -> Vec<Vec<u8>> {
    if src.is_ipv4() != dst.is_ipv4() {
        return Vec::new();
    }
    let mut data = [0u8; TCP_HEADER_SIZE];
    data[0..2].copy_from_slice(&src.port().to_be_bytes());
    data[2..4].copy_from_slice(&dst.port().to_be_bytes());
    data[4..8].copy_from_slice(&seq.to_be_bytes());
    data[8..12].copy_from_slice(&ack.to_be_bytes());
    data[12] = ((TCP_HEADER_SIZE / 4) as u8) << 4;
    data[13] = if has_ack { 0x04 } else { 0x14 };
    data[14..16].copy_from_slice(&0u16.to_be_bytes());
    let sum = transport_checksum(src.ip(), dst.ip(), PROTO_TCP, &data);
    data[16..18].copy_from_slice(&sum.to_be_bytes());
    build_ip_packets(src.ip(), dst.ip(), PROTO_TCP, &data, id, usize::MAX)
}

/// Builds an ICMP echo reply to a request packet.
pub(crate) fn build_icmp_reply(
    header: &Header,
    ip: &[u8],
    id: u32,
    mtu: usize,
) -> Option<Vec<Vec<u8>>> {
    let payload = &ip[header.size..header.end];
    if payload.len() < 8 {
        return None;
    }
    let (request, reply) = if header.protocol == PROTO_ICMPV6 {
        (128, 129)
    } else {
        (8, 0)
    };
    if payload[0] != request || payload[1] != 0 {
        return None;
    }
    let mut message = payload.to_vec();
    message[0] = reply;
    message[2] = 0;
    message[3] = 0;
    let sum = if header.protocol == PROTO_ICMPV6 {
        transport_checksum(header.dst, header.src, PROTO_ICMPV6, &message)
    } else {
        complement_checksum(bytes_sum(&message))
    };
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    Some(build_ip_packets(
        header.dst,
        header.src,
        header.protocol,
        &message,
        id,
        mtu,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_packet_roundtrip_and_checksum() {
        let src: SocketAddr = "192.168.1.2:40000".parse().unwrap();
        let dst: SocketAddr = "198.51.100.7:53".parse().unwrap();
        let packets = build_udp_packets(src, dst, b"hello tun", 7, 1500);
        assert_eq!(packets.len(), 1);
        let ip = &packets[0];
        assert!(ipv4_header_valid(ip));
        let header = Header::parse(ip).unwrap();
        assert_eq!(header.src, src.ip());
        assert_eq!(header.dst, dst.ip());
        assert_eq!(header.protocol, PROTO_UDP);
        let udp = &ip[header.size..header.end];
        assert_eq!(u16::from_be_bytes([udp[0], udp[1]]), src.port());
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), dst.port());
        assert!(transport_valid(header.src, header.dst, PROTO_UDP, udp));
        assert_eq!(&udp[UDP_HEADER_SIZE..], b"hello tun");
    }

    #[test]
    fn ipv6_udp_packet_roundtrip() {
        let src: SocketAddr = "[fd00::2]:40000".parse().unwrap();
        let dst: SocketAddr = "[fd00::53]:53".parse().unwrap();
        let packets = build_udp_packets(src, dst, b"v6", 9, 1500);
        assert_eq!(packets.len(), 1);
        let header = Header::parse(&packets[0]).unwrap();
        assert_eq!(header.src, src.ip());
        assert_eq!(header.dst, dst.ip());
        let udp = &packets[0][header.size..header.end];
        assert!(transport_valid(header.src, header.dst, PROTO_UDP, udp));
        assert_ne!(u16::from_be_bytes([udp[6], udp[7]]), 0);
    }

    #[test]
    fn reassembles_fragmented_udp_packet() {
        let src: SocketAddr = "192.168.1.2:40000".parse().unwrap();
        let dst: SocketAddr = "198.51.100.7:53".parse().unwrap();
        let payload = vec![0x5a; 4000];
        let packets = build_udp_packets(src, dst, &payload, 11, 576);
        assert!(packets.len() > 1);
        let mut reassembly = Reassembly::default();
        let mut last = None;
        for packet in packets {
            last = reassembly.packet(packet);
        }
        let packet = last.expect("reassembled packet");
        let header = Header::parse(&packet).unwrap();
        assert!(header.fragment.is_none());
        let udp = &packet[header.size..header.end];
        assert!(transport_valid(header.src, header.dst, PROTO_UDP, udp));
        assert_eq!(&udp[UDP_HEADER_SIZE..], payload.as_slice());
    }

    #[test]
    fn rejects_bad_ipv4_header_checksum() {
        let src: SocketAddr = "192.168.1.2:40000".parse().unwrap();
        let dst: SocketAddr = "198.51.100.7:53".parse().unwrap();
        let mut packet = build_udp_packets(src, dst, b"x", 1, 1500).pop().unwrap();
        packet[10] ^= 1;
        assert!(!ipv4_header_valid(&packet));
        let mut reassembly = Reassembly::default();
        assert!(reassembly.packet(packet).is_none());
    }
}
