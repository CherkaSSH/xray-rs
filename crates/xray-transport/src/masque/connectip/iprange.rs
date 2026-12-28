#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! Prefix range decomposition. Ported from `connectip/iprange.go`.

use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn to_u128(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

fn from_u128(value: u128, ipv4: bool) -> IpAddr {
    if ipv4 {
        IpAddr::V4(Ipv4Addr::from(value as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(value))
    }
}

fn last_ip_in_prefix(addr: u128, bit_len: u8, prefix_len: u8) -> u128 {
    let host_bits = bit_len - prefix_len;
    if host_bits == 0 {
        addr
    } else if host_bits >= 128 {
        u128::MAX
    } else {
        addr | ((1u128 << host_bits) - 1)
    }
}

fn is_aligned(addr: u128, bit_len: u8, prefix_len: u8) -> bool {
    let host_bits = bit_len - prefix_len;
    if host_bits == 0 {
        true
    } else if host_bits >= 128 {
        addr == 0
    } else {
        addr & ((1u128 << host_bits) - 1) == 0
    }
}

fn prefix_from(start: u128, ipv4: bool, prefix_len: u8) -> IpNet {
    let ip = from_u128(start, ipv4);
    IpNet::new(ip, prefix_len).expect("prefix length within range")
}

fn find_largest_prefix(start: u128, end: u128, ipv4: bool, bit_len: u8) -> IpNet {
    if start == end {
        return prefix_from(start, ipv4, bit_len);
    }
    let mut prefix_len = bit_len;
    while prefix_len > 0 {
        let candidate = prefix_len - 1;
        let last = last_ip_in_prefix(start, bit_len, candidate);
        if last > end || !is_aligned(start, bit_len, candidate) {
            break;
        }
        prefix_len -= 1;
    }
    prefix_from(start, ipv4, prefix_len)
}

/// Convert an inclusive address range into the minimal list of prefixes.
pub fn rangeToPrefixes(start: IpAddr, end: IpAddr) -> Vec<IpNet> {
    let (mut current, bit_len) = to_u128(start);
    let (end_value, end_bits) = to_u128(end);
    if bit_len != end_bits {
        return Vec::new();
    }
    let ipv4 = start.is_ipv4();
    let mut prefixes = Vec::new();
    loop {
        let (prefix_len, last) = {
            let prefix = find_largest_prefix(current, end_value, ipv4, bit_len);
            let last = last_ip_in_prefix(current, bit_len, prefix.prefix_len());
            (prefix, last)
        };
        prefixes.push(prefix_len);
        if last >= end_value {
            break;
        }
        current = last + 1;
    }
    prefixes
}
