use super::{Obj, check_keys, insert, object, rename, take_object, unsupported};
use crate::{WireGuardConfig, schema::decode_wg_key};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use xray_common::{Result, XrayError};

fn push(root: &mut Obj, key: &str, value: Value) -> Result<()> {
    root.entry(key)
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| unsupported(key))?
        .push(value);
    Ok(())
}

pub(super) fn import_endpoints(root: &mut Obj) -> Result<()> {
    let Some(endpoints) = root.remove("endpoints") else {
        return Ok(());
    };
    let Value::Array(entries) = endpoints else {
        return Err(unsupported("endpoints"));
    };
    for value in entries {
        let mut fields = object(value, "endpoint")?;
        if fields.remove("type").as_ref().and_then(Value::as_str) != Some("wireguard") {
            return Err(unsupported("endpoints.type (expected wireguard)"));
        }
        let mut handler = json!({"protocol":"wireguard"});
        if let Some(tag) = fields.remove("tag") {
            handler["tag"] = tag;
        }
        let inbound = match fields.remove("listen_port") {
            None => false,
            Some(port) if port == 0 => false,
            Some(port) => {
                handler["port"] = port;
                true
            }
        };
        if let Some(detour) = fields.remove("detour") {
            handler["streamSettings"] = json!({"sockopt":{"dialerProxy":detour}});
        }
        import_settings(&mut fields, true)?;
        handler["settings"] = Value::Object(fields);
        push(
            root,
            if inbound { "inbounds" } else { "outbounds" },
            handler,
        )?;
    }
    Ok(())
}

fn join_endpoint(peer: &mut Obj) -> Result<()> {
    rename(peer, "server", "address")?;
    rename(peer, "server_port", "port")?;
    if let Some(addr) = peer.remove("address") {
        let host = addr
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| unsupported("peers.address"))?;
        let port = match peer.remove("port") {
            Some(p) => p
                .as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| unsupported("peers.port"))?,
            None => 51820,
        };
        let endpoint = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        insert(peer, "endpoint", Value::String(endpoint))?;
    }
    Ok(())
}

pub(super) fn import_settings(fields: &mut Obj, modern: bool) -> Result<()> {
    rename(fields, "private_key", "secretKey")?;
    rename(fields, "local_address", "address")?;
    if let Some(value) = fields.get_mut("address")
        && value.is_string()
    {
        *value = Value::Array(vec![value.take()]);
    }
    if let Some(value) = fields.remove(if modern { "system" } else { "system_interface" }) {
        insert(
            fields,
            "noKernelTun",
            Value::Bool(!value.as_bool().ok_or_else(|| unsupported("system"))?),
        )?;
    }
    if let Some(key) = fields.remove("peer_public_key") {
        let mut peer = json!({"public_key":key});
        for k in [
            "server",
            "server_port",
            "pre_shared_key",
            "allowed_ips",
            "persistent_keepalive_interval",
        ] {
            if let Some(v) = fields.remove(k) {
                peer[k] = v;
            }
        }
        insert(fields, "peers", Value::Array(vec![peer]))?;
    }
    let Some(Value::Array(peers)) = fields.get_mut("peers") else {
        return Err(unsupported("wireguard.peers"));
    };
    let mut reserved = None;
    for value in peers {
        let peer = value
            .as_object_mut()
            .ok_or_else(|| unsupported("wireguard.peer"))?;
        rename(peer, "public_key", "publicKey")?;
        rename(peer, "pre_shared_key", "preSharedKey")?;
        rename(peer, "persistent_keepalive_interval", "keepAlive")?;
        rename(peer, "allowed_ips", "allowedIPs")?;
        if let Some(ips) = peer.get_mut("allowedIPs")
            && ips.is_string()
        {
            *ips = Value::Array(vec![ips.take()]);
        }
        join_endpoint(peer)?;
        let bytes = peer.remove("reserved");
        if reserved.as_ref().is_some_and(|v| v != &bytes) {
            return Err(unsupported("per-peer reserved bytes differ"));
        }
        reserved = Some(bytes);
        check_keys(
            peer,
            &[
                "publicKey",
                "preSharedKey",
                "endpoint",
                "allowedIPs",
                "keepAlive",
            ],
        )?;
    }
    if let Some(Some(bytes)) = reserved {
        insert(fields, "reserved", bytes)?;
    }
    check_keys(
        fields,
        &[
            "secretKey",
            "address",
            "peers",
            "workers",
            "mtu",
            "reserved",
            "noKernelTun",
        ],
    )
}

/// The stock Xray and sing-box schemas cannot encode AWG packet transforms,
/// relay metadata or a range of keepalive intervals.
pub(super) fn standard(settings: &mut Obj) -> Result<()> {
    if let Err(e) = check_keys(
        settings,
        &[
            "secretKey",
            "address",
            "peers",
            "noKernelTun",
            "mtu",
            "reserved",
            "remoteDNS",
            "remoteDns",
            "workers",
            "domainStrategy",
        ],
    ) {
        return Err(XrayError::Config(format!(
            "WireGuard: {e}; AmneziaWG and obfuscation require xray-rs"
        )));
    }
    rename(settings, "remoteDns", "remoteDNS")?;
    if let Some(Value::Array(peers)) = settings.get_mut("peers") {
        for value in peers {
            let peer = value
                .as_object_mut()
                .ok_or_else(|| unsupported("wireguard.peer"))?;
            rename(peer, "presharedKey", "preSharedKey")?;
            rename(peer, "allowedIps", "allowedIPs")?;
            for k in [
                "keep_alive",
                "persistentKeepalive",
                "persistent_keepalive_interval",
                "PersistentKeepalive",
            ] {
                rename(peer, k, "keepAlive")?;
            }
            check_keys(
                peer,
                &[
                    "publicKey",
                    "preSharedKey",
                    "endpoint",
                    "allowedIPs",
                    "keepAlive",
                    "level",
                    "email",
                ],
            )?;
            if let Some(keep) = peer.get_mut("keepAlive")
                && let Some(s) = keep.as_str()
            {
                *keep = json!(
                    s.parse::<u32>()
                        .map_err(|_| unsupported("AmneziaWG keepAlive range"))?
                );
            }
        }
    }
    Ok(())
}

fn key(text: &str) -> Result<String> {
    decode_wg_key(text)
        .map(|k| STANDARD.encode(k))
        .ok_or_else(|| XrayError::Config("invalid WireGuard key".into()))
}

fn prefix(ip: &str) -> String {
    if ip.contains('/') {
        ip.to_owned()
    } else if ip.contains(':') {
        format!("{ip}/128")
    } else {
        format!("{ip}/32")
    }
}

fn endpoint(mut handler: Obj, inbound: bool) -> Result<Value> {
    let mut settings = take_object(&mut handler, "settings")?;
    standard(&mut settings)?;
    let cfg = WireGuardConfig::deserialize(Value::Object(settings))
        .map_err(|e| XrayError::Config(e.to_string()))?;
    if !cfg.DNS.is_empty() || !cfg.domain_strategy.is_empty() {
        return Err(unsupported("wireguard.remoteDNS/domainStrategy"));
    }
    let mut out = json!({"type":"wireguard", "private_key":key(&cfg.SecretKey)?, "mtu":if cfg.MTU == 0 {1420} else {cfg.MTU}});
    if cfg.workers != 0 {
        out["workers"] = json!(cfg.workers);
    }
    if let Some(tag) = handler.remove("tag") {
        out["tag"] = tag;
    }
    if inbound {
        if handler
            .remove("listen")
            .is_some_and(|v| v != "" && v != "0.0.0.0" && v != "::")
        {
            return Err(unsupported("wireguard.listen"));
        }
        out["listen_port"] = handler
            .remove("port")
            .filter(Value::is_number)
            .ok_or_else(|| unsupported("wireguard.port"))?;
    }
    let stream = take_object(&mut handler, "streamSettings")?;
    for (name, value) in super::stream::export(stream, inbound)? {
        if name != "detour" {
            return Err(unsupported(&name));
        }
        out[name] = value;
    }
    check_keys(&handler, &["protocol"])?;
    out["address"] = if cfg.Address.is_empty() {
        json!(["10.0.0.1/32", "fd59:7153:2388:b5fd::1/128"])
    } else {
        json!(cfg.Address.iter().map(|s| prefix(s)).collect::<Vec<_>>())
    };
    let mut peers = Vec::with_capacity(cfg.Peers.len());
    for p in cfg.Peers {
        if p.Level != 0 || !p.Email.is_empty() {
            return Err(unsupported("wireguard peer level/email"));
        }
        let mut peer = json!({"public_key":key(&p.PublicKey)?});
        if !p.Endpoint.is_empty() {
            let (host, port) = p
                .Endpoint
                .rsplit_once(':')
                .ok_or_else(|| unsupported("peers.endpoint"))?;
            peer["address"] = json!(host.trim_matches(['[', ']']));
            peer["port"] = json!(
                port.parse::<u16>()
                    .map_err(|_| unsupported("peers.endpoint"))?
            );
        }
        if !p.PreSharedKey.is_empty() {
            peer["pre_shared_key"] = json!(key(&p.PreSharedKey)?);
        }
        if let Some(interval) = p.KeepAlive {
            peer["persistent_keepalive_interval"] = json!(interval.from);
        }
        if !cfg.Reserved.is_empty() {
            peer["reserved"] = json!(cfg.Reserved);
        }
        peer["allowed_ips"] = if p.AllowedIPs.is_empty() {
            json!(["0.0.0.0/0", "::/0"])
        } else {
            json!(p.AllowedIPs.iter().map(|s| prefix(s)).collect::<Vec<_>>())
        };
        peers.push(peer);
    }
    out["peers"] = Value::Array(peers);
    Ok(out)
}

pub(super) fn export_endpoints(root: &mut Obj) -> Result<()> {
    let mut endpoints = Vec::new();
    let mut default_wg = false;
    for (name, inbound) in [("inbounds", true), ("outbounds", false)] {
        let Some(Value::Array(handlers)) = root.get_mut(name) else {
            continue;
        };
        for (i, handler) in handlers.iter_mut().enumerate() {
            if handler["protocol"] != "wireguard" {
                continue;
            }
            let wg = endpoint(object(handler.take(), name)?, inbound)
                .map_err(|e| XrayError::Config(format!("{name}[{i}]: {e}")))?;
            if !inbound && i == 0 {
                default_wg = true;
            }
            endpoints.push(wg);
        }
        if !endpoints.is_empty() {
            handlers.retain(|v| !v.is_null());
        }
    }
    if default_wg
        && root
            .get("outbounds")
            .and_then(Value::as_array)
            .is_some_and(|obs| !obs.is_empty())
    {
        let mut route = take_object(root, "route")?;
        if !route.contains_key("final") {
            let tag = endpoints
                .iter()
                .find(|e| e.get("listen_port").is_none())
                .and_then(|e| e["tag"].as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| unsupported("default WireGuard endpoint requires a tag"))?;
            route.insert("final".into(), json!(tag));
        }
        root.insert("route".into(), Value::Object(route));
    }
    if !endpoints.is_empty() {
        root.insert("endpoints".into(), Value::Array(endpoints));
    }
    Ok(())
}
