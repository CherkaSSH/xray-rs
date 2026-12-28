#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! ICMP "Packet Too Big" generation for CONNECT-IP. Ported from `connectip/icmp.go`.

use super::checksum::calculateIPv4Checksum;
use xray_common::{Result, XrayError};

const ipv4MinMTU: i64 = 68;
const ipv6MinMTU: i64 = 1280;

/// `connect-ip: tunnel MTU below the minimum link MTU`.
pub const ERR_MTU_TOO_SMALL: &str = "connect-ip: tunnel MTU below the minimum link MTU";

fn err(msg: impl Into<String>) -> XrayError {
    XrayError::Protocol(msg.into())
}

fn fold(mut sum: u32) -> u32 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

fn bytes_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let [byte] = remainder {
        sum += u32::from(*byte) << 8;
    }
    fold(sum)
}

fn checksum(data: &[u8]) -> u16 {
    !(fold(bytes_sum(data)) as u16)
}

fn ipv6_pseudo_sum(src: &[u8], dst: &[u8], len: usize) -> u32 {
    let mut sum = bytes_sum(src);
    sum += bytes_sum(dst);
    sum += 58;
    sum += len as u32;
    fold(sum)
}

/// Compose an ICMPv4/ICMPv6 Packet Too Big message for `b`.
pub fn composeICMPTooLargePacket(b: &[u8], mtu: i64) -> Result<Vec<u8>> {
    if b.is_empty() {
        return Err(err("connect-ip: empty packet"));
    }
    let version = b[0] >> 4;
    match version {
        4 => {
            if b.len() < 20 {
                return Err(err("connect-ip: IPv4 packet too short"));
            }
            if mtu < ipv4MinMTU {
                return Err(err(format!("{ERR_MTU_TOO_SMALL}: {mtu} bytes")));
            }
            let hdr_len = usize::from(b[0] & 0x0f) * 4;
            let data_len = b.len().min(hdr_len.max(20).saturating_add(8));
            let mut icmp = Vec::with_capacity(8 + data_len);
            icmp.extend_from_slice(&[3, 4, 0, 0, 0, 0]);
            icmp.extend_from_slice(&(mtu as u16).to_be_bytes());
            icmp.extend_from_slice(&b[..data_len]);
            let sum = checksum(&icmp);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());

            let total = 20 + icmp.len();
            let mut header = [0u8; 20];
            header[0] = 0x45;
            header[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            header[8] = 64;
            header[9] = 1;
            header[12..16].copy_from_slice(&b[16..20]);
            header[16..20].copy_from_slice(&b[12..16]);
            let header_sum = calculateIPv4Checksum(&header);
            header[10..12].copy_from_slice(&header_sum.to_be_bytes());
            let mut packet = Vec::with_capacity(total);
            packet.extend_from_slice(&header);
            packet.extend_from_slice(&icmp);
            Ok(packet)
        }
        6 => {
            if b.len() < 40 {
                return Err(err("connect-ip: IPv6 packet too short"));
            }
            if mtu < ipv6MinMTU {
                return Err(err(format!("{ERR_MTU_TOO_SMALL}: {mtu} bytes")));
            }
            let data_len = b.len().min(1232);
            let mut icmp = Vec::with_capacity(8 + data_len);
            icmp.extend_from_slice(&[2, 0, 0, 0]);
            icmp.extend_from_slice(&(mtu as u32).to_be_bytes());
            icmp.extend_from_slice(&b[..data_len]);
            let src = &b[24..40]; // reply source is the original destination
            let dst = &b[8..24]; // reply destination is the original source
            let sum = !(fold(ipv6_pseudo_sum(src, dst, icmp.len()) + bytes_sum(&icmp)) as u16);
            icmp[2..4].copy_from_slice(&sum.to_be_bytes());

            let mut header = [0u8; 40];
            header[0] = 0x60;
            header[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
            header[6] = 58;
            header[7] = 64;
            header[8..24].copy_from_slice(src);
            header[24..40].copy_from_slice(dst);
            let mut packet = Vec::with_capacity(40 + icmp.len());
            packet.extend_from_slice(&header);
            packet.extend_from_slice(&icmp);
            Ok(packet)
        }
        other => Err(err(format!("connect-ip: unknown IP version: {other}"))),
    }
}
