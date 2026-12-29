//! Userspace WireGuard and AmneziaWG 3.1. The tunnel handles outer UDP only.
//! Applications see the inner TCP streams and UDP datagrams, including their
//! original destinations.
mod awg;
mod device;
mod inbound;
mod netstack;
mod noise;
pub(crate) mod obfs;
mod outbound;

use self::awg::{AwgConfig, PeerRelay};
use self::obfs::WireGuardObfs;
use crate::{InboundHandler, OutboundHandler, ProxyBuildContext};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use ipnet::IpNet;
use serde_json::Value;
use std::{collections::HashSet, net::IpAddr, sync::Arc};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_common::{
    Destination, Network, Result, XrayError,
    log::{RecordGeneral, Severity},
};
use xray_config::{AwgUintRange, InboundDetourConfig, OutboundDetourConfig, WireGuardConfig};
use zeroize::Zeroizing;

struct Peer {
    public: PublicKey,
    psk: Option<Zeroizing<[u8; 32]>>,
    endpoint: Option<Destination>,
    keepalive: Option<AwgUintRange>,
    relay: Option<PeerRelay>,
    email: String,
    level: u32,
}

struct Config {
    private: StaticSecret,
    peers: Vec<Peer>,
    routes: Vec<(IpNet, usize)>,
    locals: Vec<IpAddr>,
    dns: Vec<IpAddr>,
    reserved: [u8; 3],
    mtu: usize,
    no_kernel_tun: bool,
    awg: AwgConfig,
    obfs: Option<WireGuardObfs>,
}

pub(super) fn log_general(severity: Severity, content: &str) {
    RecordGeneral(severity, None, "proxy/wireguard", content);
}

pub(super) fn log_inner(severity: Severity, content: &str, err: impl std::fmt::Display) {
    RecordGeneral(
        severity,
        None,
        "proxy/wireguard",
        &format!("{content} > {err}"),
    );
}

fn key(s: &str) -> Result<[u8; 32]> {
    let mut result = [0; 32];
    let invalid =
        || XrayError::Config("invalid WireGuard key: expected 32 bytes in hex or base64".into());
    if s.len() == 64 {
        hex::decode_to_slice(s, &mut result).map_err(|_| invalid())?;
    } else {
        let encoding = if s.contains(['+', '/']) {
            STANDARD_NO_PAD
        } else {
            URL_SAFE_NO_PAD
        };
        let n = encoding
            .decode_slice(s.strip_suffix('=').unwrap_or(s), &mut result)
            .map_err(|_| invalid())?;
        if n != result.len() {
            return Err(invalid());
        }
    }
    Ok(result)
}

fn unicast(ip: IpAddr) -> bool {
    !ip.is_multicast()
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(v) => !v.is_broadcast(),
            IpAddr::V6(v) => v.to_ipv4_mapped().is_none(),
        }
}

impl Config {
    fn parse(settings: &Value, client: bool) -> Result<Arc<Self>> {
        let mut cfg = WireGuardConfig::deserialize(settings)
            .map_err(|e| XrayError::Config(format!("invalid WireGuard settings: {e}")))?;
        let awg = AwgConfig::from_wireguard_config(&cfg, key)?;
        let obfs = cfg
            .Obfs
            .as_ref()
            .map(WireGuardObfs::from_config)
            .transpose()?;
        if obfs.is_some()
            && (!awg.uses_standard_headers()
                || awg.jc != 0
                || awg.random_trailers)
        {
            return Err(XrayError::Config(
                "WireGuard obfuscation cannot be combined with AmneziaWG".into(),
            ));
        }
        let private = StaticSecret::from(key(&cfg.SecretKey)?);
        let public = PublicKey::from(&private);
        if client && cfg.Peers.is_empty() || cfg.Peers.len() > 0xffffff {
            return Err(XrayError::Config("invalid WireGuard peer count".into()));
        }
        if settings["address"].is_null() {
            cfg.Address = vec!["10.0.0.1".into(), "fd59:7153:2388:b5fd::1".into()];
        }
        let mut locals = Vec::new();
        for addr in cfg.Address {
            let ip = addr
                .parse::<IpAddr>()
                .ok()
                .or_else(|| addr.parse::<IpNet>().ok().map(|n| n.addr()))
                .filter(|ip| unicast(*ip))
                .ok_or_else(|| XrayError::Config(format!("invalid WireGuard address {addr}")))?;
            locals.push(ip);
        }
        if locals.is_empty() && client {
            return Err(XrayError::Config("no WireGuard tunnel address".into()));
        }
        let mut peers = Vec::with_capacity(cfg.Peers.len());
        let mut routes = Vec::new();
        let mut keys = HashSet::new();
        for (i, peer) in cfg.Peers.into_iter().enumerate() {
            let pk = PublicKey::from(key(&peer.PublicKey)?);
            if pk == public
                || !private.diffie_hellman(&pk).was_contributory()
                || !keys.insert(pk.to_bytes())
            {
                return Err(XrayError::Config(
                    "invalid or duplicate WireGuard peer key".into(),
                ));
            }
            let psk = if peer.PreSharedKey.is_empty() {
                None
            } else {
                Some(Zeroizing::new(key(&peer.PreSharedKey)?))
            };
            let keepalive = peer.KeepAlive.filter(|r| !r.is_zero());
            let relay = PeerRelay::parse(&peer.RelayKey, &peer.RelayPath, key)?;
            let endpoint = if client {
                let mut dest: Destination = peer.Endpoint.parse()?;
                if dest.Port == 0 {
                    return Err(XrayError::Config("invalid WireGuard endpoint port".into()));
                }
                dest.Network = Network::UDP;
                Some(dest)
            } else {
                None
            };
            let raw = &settings["peers"][i];
            // An omitted list means both default routes. An explicit [] grants nothing.
            if raw["allowedIPs"].is_null() && raw["allowedIps"].is_null() {
                routes.push((IpNet::V4(Default::default()), i));
                routes.push((IpNet::V6(Default::default()), i));
            } else {
                for cidr in peer.AllowedIPs {
                    let net = cidr.parse::<IpNet>().map_err(|_| {
                        XrayError::Config(format!("invalid WireGuard allowed IP {cidr}"))
                    })?;
                    routes.push((net.trunc(), i));
                }
            }
            peers.push(Peer {
                public: pk,
                psk,
                endpoint,
                keepalive,
                relay,
                email: peer.Email,
                level: peer.Level,
            });
        }
        // WireGuard replaces equal prefixes with the last peer that claimed them.
        routes.sort_unstable_by_key(|(net, i)| std::cmp::Reverse((net.prefix_len(), *i)));
        let reserved = match cfg.Reserved.as_slice() {
            [] => [0; 3],
            [a, b, c] => [*a, *b, *c],
            _ => {
                return Err(XrayError::Config(
                    "WireGuard reserved must be empty or three bytes".into(),
                ));
            }
        };
        let mtu = match cfg.MTU {
            0 => 1420,
            128..=65475 => cfg.MTU as usize,
            _ => return Err(XrayError::Config("invalid WireGuard MTU".into())),
        };
        if cfg.DNS.is_empty() {
            cfg.DNS = vec![
                [1, 1, 1, 1].into(),
                [1, 0, 0, 1].into(),
                [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111].into(),
                [0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1001].into(),
            ];
        }
        Ok(Arc::new(Self {
            private,
            peers,
            routes,
            locals,
            dns: cfg.DNS,
            reserved,
            mtu,
            no_kernel_tun: cfg.NoKernelTun,
            awg,
            obfs,
        }))
    }

    fn route(&self, addr: IpAddr) -> Option<usize> {
        self.routes
            .iter()
            .find(|(net, _)| net.contains(&addr))
            .map(|(_, i)| *i)
    }

    fn local(&self, remote: IpAddr) -> Option<IpAddr> {
        self.locals
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == remote.is_ipv4())
    }
}

use serde::Deserialize;

pub fn NewServer(
    cfg: &InboundDetourConfig,
    _ctx: &ProxyBuildContext,
) -> Result<Arc<dyn InboundHandler>> {
    Ok(Arc::new(inbound::Inbound::new(
        cfg,
        Config::parse(&cfg.Settings, false)?,
    )))
}

pub fn NewClient(
    cfg: &OutboundDetourConfig,
    ctx: &ProxyBuildContext,
) -> Result<Arc<dyn OutboundHandler>> {
    Ok(Arc::new(outbound::Outbound::new(
        cfg,
        ctx,
        Config::parse(&cfg.Settings, true)?,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn no_kernel_tun_flag_is_preserved() {
        let secret = hex::encode([9u8; 32]);
        let peer = hex::encode([8u8; 32]);
        for (flag, expected) in [
            (json!(true), true),
            (json!(false), false),
            (Value::Null, false),
        ] {
            let mut settings = json!({
                "secretKey": secret,
                "peers": [{"publicKey": peer}],
            });
            if !flag.is_null() {
                settings["noKernelTun"] = flag;
            }
            let config = Config::parse(&settings, false).unwrap();
            assert_eq!(config.no_kernel_tun, expected);
        }
    }

    #[test]
    fn kernel_tun_check_does_not_fail_without_capabilities() {
        match crate::tun::device::KernelTunSupported() {
            Ok(_) | Err(_) => {}
        }
    }

    #[test]
    fn longest_prefix_and_explicit_empty_acl() {
        let config = Config::parse(
            &json!({"secretKey":"EGs4lTSJPmgELx6YiJAmPR2meWi6bY+e9rTdCipSj10=", "peers":[
                {"publicKey":hex::encode([1;32])},
                {"publicKey":hex::encode([2;32]), "allowedIPs":["10.0.0.2/32","fd00::2/128"]},
                {"publicKey":hex::encode([3;32]), "allowedIPs":["10.0.0.0/8"]},
                {"publicKey":hex::encode([4;32]), "allowedIPs":[]}
            ]}),
            false,
        )
        .unwrap();
        for (addr, peer) in [
            ("192.0.2.1", 0),
            ("2001:db8::1", 0),
            ("10.0.0.2", 1),
            ("fd00::2", 1),
            ("10.0.1.1", 2),
        ] {
            assert_eq!(config.route(addr.parse().unwrap()), Some(peer));
        }
    }
}
