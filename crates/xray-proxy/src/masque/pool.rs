#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE client address pool. Ported from `proxy/masque/pool.go`.

use ipnet::IpNet;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use xray_common::{Result, XrayError};

struct PoolState {
    next: IpAddr,
    used: HashSet<IpAddr>,
}

pub struct AddressPool {
    prefix: IpNet,
    server: IpAddr,
    first: IpAddr,
    last: IpAddr,
    state: Mutex<PoolState>,
}

fn to_u128(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u128::from(u32::from(v)), 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

fn from_u128(value: u128, ipv4: bool) -> Option<IpAddr> {
    if ipv4 {
        u32::try_from(value)
            .ok()
            .map(|v| IpAddr::V4(Ipv4Addr::from(v)))
    } else {
        Some(IpAddr::V6(Ipv6Addr::from(value)))
    }
}

fn last_addr(prefix: IpNet) -> Option<IpAddr> {
    let (network, bit_len) = to_u128(prefix.network());
    let prefix_len = u16::from(prefix.prefix_len());
    let host_bits = bit_len - prefix_len as u8;
    let mask = if host_bits == 0 {
        0
    } else if host_bits >= 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    };
    from_u128(network | mask, prefix.addr().is_ipv4())
}

fn next_addr(ip: IpAddr) -> Option<IpAddr> {
    let (value, bit_len) = to_u128(ip);
    let max = if bit_len == 32 {
        u128::from(u32::MAX)
    } else {
        u128::MAX
    };
    if value == max {
        return None;
    }
    from_u128(value + 1, ip.is_ipv4())
}

fn prev_addr(ip: IpAddr) -> Option<IpAddr> {
    let (value, _) = to_u128(ip);
    if value == 0 {
        return None;
    }
    from_u128(value - 1, ip.is_ipv4())
}

impl AddressPool {
    pub fn new(address: IpNet) -> Result<Self> {
        let server = address.addr();
        if let IpAddr::V6(v6) = server
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(XrayError::Config(format!("invalid address {address}")));
        }
        let prefix = address.trunc();
        let mut last = last_addr(prefix)
            .ok_or_else(|| XrayError::Config(format!("invalid address {address}")))?;
        if server == prefix.addr() || (server.is_ipv4() && server == last) {
            return Err(XrayError::Config(format!(
                "address {address} is not a host address"
            )));
        }
        if server.is_ipv4() {
            last = prev_addr(last)
                .ok_or_else(|| XrayError::Config(format!("invalid address {address}")))?;
        }
        let first = next_addr(prefix.addr())
            .ok_or_else(|| XrayError::Config(format!("invalid address {address}")))?;
        if first == last {
            return Err(XrayError::Config(format!(
                "address {address} leaves no addresses to assign"
            )));
        }
        Ok(Self {
            prefix,
            server,
            first,
            last,
            state: Mutex::new(PoolState {
                next: first,
                used: HashSet::new(),
            }),
        })
    }

    pub fn allocate(&self) -> Option<IpAddr> {
        let mut state = self.state.lock().expect("address pool");
        let mut addr = state.next;
        loop {
            let mut next = next_addr(addr).unwrap_or(self.first);
            if addr == self.last {
                next = self.first;
            }
            if !state.used.contains(&addr) && addr != self.server {
                state.used.insert(addr);
                state.next = next;
                return Some(addr);
            }
            if next == state.next {
                return None;
            }
            addr = next;
        }
    }

    pub fn release(&self, addr: IpAddr) {
        let mut state = self.state.lock().expect("address pool");
        state.used.remove(&addr);
    }

    pub fn contains(&self, addr: &IpAddr) -> bool {
        self.prefix.contains(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pool(s: &str) -> AddressPool {
        AddressPool::new(s.parse().unwrap()).unwrap()
    }

    #[test]
    fn allocates_and_releases_ipv4_and_ipv6() {
        let pool = make_pool("10.0.0.1/24");
        assert_eq!(pool.allocate(), Some("10.0.0.2".parse().unwrap()));
        assert_eq!(pool.allocate(), Some("10.0.0.3".parse().unwrap()));
        let released: IpAddr = "10.0.0.2".parse().unwrap();
        pool.release(released);
        let mut seen = Vec::new();
        for _ in 0..253 {
            if let Some(addr) = pool.allocate() {
                seen.push(addr);
            }
        }
        assert!(seen.contains(&released));
        assert_eq!(pool.allocate(), None);

        let v6 = make_pool("fd00::1/64");
        assert_eq!(v6.allocate(), Some("fd00::2".parse().unwrap()));
        assert_eq!(v6.allocate(), Some("fd00::3".parse().unwrap()));
    }

    #[test]
    fn tiny_pool_and_invalid_hosts() {
        let pool = make_pool("10.0.0.1/30");
        assert_eq!(pool.allocate(), Some("10.0.0.2".parse().unwrap()));
        assert_eq!(pool.allocate(), None);
        pool.release("10.0.0.2".parse().unwrap());
        assert_eq!(pool.allocate(), Some("10.0.0.2".parse().unwrap()));

        assert!(AddressPool::new("10.0.0.0/24".parse().unwrap()).is_err());
        assert!(AddressPool::new("10.0.0.255/24".parse().unwrap()).is_err());
        assert!(AddressPool::new("10.0.0.1/31".parse().unwrap()).is_err());
        assert!(AddressPool::new("::ffff:10.0.0.1/120".parse().unwrap()).is_err());
    }
}
