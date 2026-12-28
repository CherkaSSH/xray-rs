//! FakeDNS leases expire on LRU eviction. The one-second DNS answer TTL does
//! not end a lease: a connection arriving later must still recover its name.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use ipnet::IpNet;
use lru::LruCache;
use xray_common::{Result, XrayError};
use xray_config::FakeDNSConfig;

/// One independent mapping per configured subnet, in configuration order.
pub struct HolderMulti {
    pools: Vec<Pool>,
}

struct Pool {
    subnet: IpNet,
    capacity: usize,
    state: Mutex<Mappings>,
}

struct Mappings {
    forward: LruCache<Arc<str>, IpAddr>,
    reverse: HashMap<IpAddr, Arc<str>>,
    next: IpAddr,
}

impl Pool {
    fn allocate(&self, domain: &str) -> IpAddr {
        let mut state = self.state.lock().expect("FakeDNS pool lock poisoned");
        if let Some(ip) = state.forward.get(domain) {
            return *ip;
        }
        // Capacity is strictly smaller than the subnet. Search before eviction
        // so a displaced mapping cannot immediately point to the new domain.
        let ip = loop {
            let ip = state.next;
            state.next = if ip == self.subnet.broadcast() {
                self.subnet.network()
            } else {
                match ip {
                    IpAddr::V4(v4) => IpAddr::V4((u32::from(v4) + 1).into()),
                    IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) + 1).into()),
                }
            };
            if !state.reverse.contains_key(&ip) {
                break ip;
            }
        };
        if state.forward.len() == self.capacity {
            let (_, evicted) = state.forward.pop_lru().expect("pool at nonzero capacity");
            state.reverse.remove(&evicted);
        }
        let name: Arc<str> = domain.into();
        state.reverse.insert(ip, Arc::clone(&name));
        state.forward.put(name, ip);
        ip
    }

    fn lookup(&self, ip: IpAddr) -> Option<String> {
        let mut state = self.state.lock().expect("FakeDNS pool lock poisoned");
        let Mappings {
            forward, reverse, ..
        } = &mut *state;
        let name = reverse.get(&ip)?;
        forward.promote(name);
        Some(name.to_string())
    }
}

impl HolderMulti {
    /// Reject ambiguous reverse mappings and pools with no room for a new IP.
    pub fn NewFakeDNSHolderMulti(cfg: &FakeDNSConfig) -> Result<Self> {
        let mut pools: Vec<Pool> = Vec::with_capacity(cfg.pools.len());
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        for config in &cfg.pools {
            let subnet = config
                .IPPool
                .parse::<IpNet>()
                .map_err(|e| {
                    XrayError::Config(format!("invalid FakeDNS subnet {}: {e}", config.IPPool))
                })?
                .trunc();
            let host_bits = subnet.max_prefix_len() - subnet.prefix_len();
            if config.LRUSize == 0
                || config
                    .LRUSize
                    .checked_shr(u32::from(host_bits))
                    .unwrap_or(0)
                    != 0
            {
                return Err(XrayError::Config(format!(
                    "FakeDNS poolSize must be positive and smaller than {subnet}"
                )));
            }
            if pools.iter().any(|pool| {
                pool.subnet.contains(&subnet.network()) || subnet.contains(&pool.subnet.network())
            }) {
                return Err(XrayError::Config(format!(
                    "overlapping FakeDNS subnet {subnet}"
                )));
            }
            let next = match subnet {
                IpNet::V4(net) => IpAddr::V4(
                    (u32::from(net.network()) | (seed as u32 & u32::from(net.hostmask()))).into(),
                ),
                IpNet::V6(net) => IpAddr::V6(
                    (u128::from(net.network()) | (seed & u128::from(net.hostmask()))).into(),
                ),
            };
            pools.push(Pool {
                subnet,
                capacity: config.LRUSize,
                state: Mutex::new(Mappings {
                    // Enforce capacity on insert rather than preallocating an
                    // arbitrarily large, user-supplied IPv6 pool at startup.
                    forward: LruCache::unbounded(),
                    reverse: HashMap::new(),
                    next,
                }),
            });
        }
        Ok(Self { pools })
    }

    /// Allocate or refresh one address in each enabled pool.
    pub fn GetFakeIPForDomain3(&self, domain: &str, ipv4: bool, ipv6: bool) -> Vec<IpAddr> {
        self.pools
            .iter()
            .filter(|pool| match pool.subnet {
                IpNet::V4(_) => ipv4,
                IpNet::V6(_) => ipv6,
            })
            .map(|pool| pool.allocate(domain))
            .collect()
    }

    /// Reverse lookups also keep a mapping alive under eviction pressure.
    pub fn GetDomainFromFakeDNS(&self, ip: IpAddr) -> Option<String> {
        self.pools
            .iter()
            .find(|pool| pool.subnet.contains(&ip))?
            .lookup(ip)
    }

    /// True for any address in a configured subnet, even after eviction.
    pub fn IsIPInIPPool(&self, ip: IpAddr) -> bool {
        self.pools.iter().any(|pool| pool.subnet.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use xray_config::FakeDNSPoolElementConfig;

    fn pool(cidr: &str, pool_size: usize) -> FakeDNSPoolElementConfig {
        FakeDNSPoolElementConfig {
            IPPool: cidr.into(),
            LRUSize: pool_size,
        }
    }

    fn single() -> HolderMulti {
        HolderMulti::NewFakeDNSHolderMulti(&FakeDNSConfig {
            pools: vec![pool("198.18.0.0/15", 256)],
        })
        .unwrap()
    }

    #[test]
    fn create_mapping_many_and_resolve() {
        let fake = single();
        let first = "fakednstest.example.com";
        let second = "fakednstest2.example.com";
        let ip = fake.GetFakeIPForDomain3(first, true, true)[0];
        let ip2 = fake.GetFakeIPForDomain3(second, true, true)[0];
        assert_ne!(ip, ip2);
        assert!(ip.to_string().starts_with("198.1"));
        assert_eq!(fake.GetFakeIPForDomain3(first, true, false), [ip]);
        assert_eq!(fake.GetDomainFromFakeDNS(ip).as_deref(), Some(first));
        assert_eq!(fake.GetDomainFromFakeDNS(ip2).as_deref(), Some(second));
        assert_eq!(
            fake.GetDomainFromFakeDNS("127.0.0.1".parse().unwrap()),
            None
        );
    }

    #[test]
    fn concurrent_allocations_are_distinct() {
        let fake = single();
        let ips = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|thread| {
                    let fake = &fake;
                    scope.spawn(move || {
                        (0..25)
                            .map(|n| {
                                let name = format!("fakednstest{}.example.com", thread * 25 + n);
                                let ip = fake.GetFakeIPForDomain3(&name, true, true)[0];
                                assert_eq!(fake.GetDomainFromFakeDNS(ip), Some(name));
                                ip
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap())
                .collect::<HashSet<_>>()
        });
        assert_eq!(ips.len(), 200);
    }

    #[test]
    fn reverse_lookups_survive_rollover() {
        let fake = single();
        let ip1 = fake.GetFakeIPForDomain3("one", true, false)[0];
        let ip2 = fake.GetFakeIPForDomain3("two", true, false)[0];
        let expired = fake.GetFakeIPForDomain3("old", true, false)[0];
        for n in 0..=8192 {
            assert_eq!(fake.GetDomainFromFakeDNS(ip1).as_deref(), Some("one"));
            assert_eq!(fake.GetDomainFromFakeDNS(ip2).as_deref(), Some("two"));
            let name = format!("{n}.fakednstest.example.com");
            let next = fake.GetFakeIPForDomain3(&name, true, false)[0];
            assert_eq!(fake.GetDomainFromFakeDNS(next), Some(name));
        }
        assert_eq!(fake.GetDomainFromFakeDNS(expired), None);
    }

    #[test]
    fn multi_pool_and_family_selection() {
        let fake = HolderMulti::NewFakeDNSHolderMulti(&FakeDNSConfig {
            pools: vec![
                pool("240.0.0.0/12", 256),
                pool("fddd:c5b4:ff5f:f4f0::/64", 256),
            ],
        })
        .unwrap();
        for address in ["240.0.0.5", "fddd:c5b4:ff5f:f4f0::5"] {
            assert!(fake.IsIPInIPPool(address.parse().unwrap()));
        }
        for address in ["241.0.0.5", "fcdd:c5b4:ff5f:f4f0::5"] {
            assert!(!fake.IsIPInIPPool(address.parse().unwrap()));
        }
        let name = "fakednstest.example.com";
        let both = fake.GetFakeIPForDomain3(name, true, true);
        assert!(matches!(both.as_slice(), [IpAddr::V4(_), IpAddr::V6(_)]));
        assert_eq!(fake.GetFakeIPForDomain3(name, true, false), [both[0]]);
        assert_eq!(fake.GetFakeIPForDomain3(name, false, true), [both[1]]);
        assert!(fake.GetFakeIPForDomain3(name, false, false).is_empty());
        for ip in both {
            assert_eq!(fake.GetDomainFromFakeDNS(ip).as_deref(), Some(name));
        }
    }

    #[test]
    fn wrap_at_last_ip_and_skip_live_mappings() {
        for cidr in [
            "255.255.255.252/30",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc/126",
        ] {
            let fake = HolderMulti::NewFakeDNSHolderMulti(&FakeDNSConfig {
                pools: vec![pool(cidr, 3)],
            })
            .unwrap();
            let live = fake.GetFakeIPForDomain3("live", true, true)[0];
            for i in 0..32 {
                let name = i.to_string();
                let ip = fake.GetFakeIPForDomain3(&name, true, true)[0];
                assert!(fake.IsIPInIPPool(ip));
                assert_ne!(live, ip);
                assert_eq!(fake.GetDomainFromFakeDNS(live).as_deref(), Some("live"));
            }
        }
    }

    #[test]
    fn invalid_pool_capacity() {
        for bad in [
            pool("bad", 1),
            pool("192.0.2.0/24", 0),
            pool("192.0.2.0/24", 256),
            pool("::/128", 1),
        ] {
            assert!(
                HolderMulti::NewFakeDNSHolderMulti(&FakeDNSConfig { pools: vec![bad] }).is_err()
            );
        }
    }
}
