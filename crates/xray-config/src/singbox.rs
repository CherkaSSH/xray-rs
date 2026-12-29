//! Translate sing-box documents without serializing native structs and their defaults.

mod protocol;
mod routing;
mod stream;
#[cfg(test)]
mod tests;
mod wireguard;

use crate::Config;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use xray_common::{Result, XrayError};

type Obj = Map<String, Value>;

fn unsupported(path: &str) -> XrayError {
    XrayError::Config(format!("cannot convert setting {path}"))
}

fn check_keys(obj: &Obj, allowed: &[&str]) -> Result<()> {
    if let Some(key) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(unsupported(key));
    }
    Ok(())
}

fn rename(obj: &mut Obj, from: &str, to: &str) -> Result<()> {
    if let Some(value) = obj.remove(from) {
        insert(obj, to, value)?;
    }
    Ok(())
}

fn insert(obj: &mut Obj, key: &str, value: Value) -> Result<()> {
    if obj.insert(key.to_owned(), value).is_some() {
        return Err(XrayError::Config(format!("conflicting values for {key}")));
    }
    Ok(())
}

fn object(value: Value, name: &str) -> Result<Obj> {
    match value {
        Value::Object(obj) => Ok(obj),
        _ => Err(XrayError::Config(format!("expected object for {name}"))),
    }
}

fn take_object(obj: &mut Obj, key: &str) -> Result<Obj> {
    match obj.remove(key) {
        None | Some(Value::Null) => Ok(Obj::new()),
        Some(value) => object(value, key),
    }
}

fn take_name(obj: &mut Obj, key: &str) -> Result<String> {
    match obj.remove(key) {
        Some(Value::String(mut name)) if !name.is_empty() => {
            name.make_ascii_lowercase();
            Ok(name)
        }
        _ => Err(XrayError::Config(format!("missing or invalid {key}"))),
    }
}

fn handlers(root: &mut Obj, mut map: impl FnMut(Obj, bool) -> Result<Obj>) -> Result<()> {
    for (key, inbound) in [("inbounds", true), ("outbounds", false)] {
        let Some(value) = root.get_mut(key) else {
            continue;
        };
        let entries = value.as_array_mut().ok_or_else(|| unsupported(key))?;
        for (i, entry) in entries.iter_mut().enumerate() {
            let item = object(entry.take(), key)
                .and_then(|item| map(item, inbound))
                .map_err(|e| XrayError::Config(format!("{key}[{i}]: {e}")))?;
            *entry = Value::Object(item);
        }
    }
    Ok(())
}

/// Native documents can also contain `experimental.clash_api`. That key alone
/// must not cause native DNS, routing, or logging settings to be reinterpreted.
pub fn is_singbox_json(root: &Value) -> bool {
    root.get("route").is_some()
        || root.get("endpoints").is_some()
        || singbox_log(&root["log"])
        || singbox_dns(&root["dns"])
        || ["inbounds", "outbounds"].iter().any(|key| {
            root[key].as_array().is_some_and(|entries| {
                entries
                    .iter()
                    .any(|v| v.get("type").is_some() && v.get("protocol").is_none())
            })
        })
}

fn singbox_log(log: &Value) -> bool {
    ["level", "disabled", "timestamp", "output"]
        .iter()
        .any(|k| log.get(k).is_some())
}

fn singbox_dns(dns: &Value) -> bool {
    ["rules", "final", "strategy", "disable_cache"]
        .iter()
        .any(|k| dns.get(k).is_some())
        || dns["servers"].as_array().is_some_and(|servers| {
            servers.iter().any(|server| {
                server.get("type").is_some()
                    || server.get("tag").is_some()
                    || server.get("address").is_some_and(|v| v == "local")
            })
        })
}

/// Auto-detect sing-box fields for the runtime loader.
pub fn translate_if_singbox(value: Value) -> Result<Value> {
    import(value, false)
}

pub(crate) fn import(value: Value, strict: bool) -> Result<Value> {
    if !is_singbox_json(&value) {
        return Ok(value);
    }
    let mut root = object(value, "config")?;
    if root.contains_key("routing") && root.contains_key("route") {
        return Err(XrayError::Config(
            "use either routing or route, not both".into(),
        ));
    }
    handlers(&mut root, |handler, inbound| {
        import_handler(handler, inbound, strict)
    })?;
    wireguard::import_endpoints(&mut root)?;

    // Identify each section independently. A sing-box outbound must not
    // reinterpret a native log or DNS block in the same file.
    routing::import(&mut root, strict)?;
    Ok(Value::Object(root))
}

/// Parse a sing-box or native document and validate it for use by xray-rs.
pub fn parse_config_value(value: Value) -> Result<Config> {
    validate(&translate_if_singbox(value)?)
}

pub(crate) fn validate(value: &Value) -> Result<Config> {
    let mut cfg = Config::deserialize(value)
        .map_err(|e| XrayError::Config(format!("config parse error: {e}")))?;
    cfg.apply_defaults();
    cfg.validate()?;
    Ok(cfg)
}

/// Parse one document for protobuf encoding, checking that the input can be translated.
pub fn parse_conversion_input(value: Value) -> Result<Config> {
    validate(&import(value, true)?)
}

/// Normalize a mixed document into one native xray-rs config, keeping extension settings.
pub fn to_native(value: Value) -> Result<Value> {
    let value = import(value, true)?;
    validate(&value)?;
    Ok(value)
}

/// Export to stock Go Xray, not to the superset understood by xray-rs.
pub fn to_xray(value: Value) -> Result<Value> {
    let mut root = object(import(value, true)?, "config")?;
    root.remove("$schema");
    check_keys(
        &root,
        &[
            "log",
            "inbounds",
            "outbounds",
            "routing",
            "dns",
            "policy",
            "api",
            "metrics",
            "stats",
            "fakeDns",
            "fakeDNS",
            "fakedns",
            "observatory",
            "burstObservatory",
            "env",
            "version",
            "geodata",
            "transport",
        ],
    )?;
    handlers(&mut root, |mut handler, inbound| {
        let kind = take_name(&mut handler, "protocol")?;
        let name = match kind.as_str() {
            "shadowsocks_2022" | "shadowsocks-2022" => "shadowsocks",
            "hysteria2" => "hysteria",
            "redirect" | "tproxy" if inbound => "dokodemo-door",
            "direct" if !inbound => "freedom",
            "block" if !inbound => "blackhole",
            "socks" | "http" | "trojan" | "vmess" | "vless" | "masque" | "shadowsocks" => &kind,
            "mixed" | "tun" | "tunnel" | "dokodemo-door" if inbound => &kind,
            "dns" | "loopback" | "freedom" | "blackhole" if !inbound => &kind,
            "wireguard" => {
                let mut settings = take_object(&mut handler, "settings")?;
                wireguard::standard(&mut settings)?;
                check_keys(
                    &settings,
                    &[
                        "secretKey",
                        "address",
                        "peers",
                        "noKernelTun",
                        "mtu",
                        "reserved",
                        "remoteDNS",
                    ],
                )?;
                handler.insert("settings".into(), Value::Object(settings));
                "wireguard"
            }
            "hysteria" if handler.get("settings").is_some_and(|s| s["version"] == 1) => {
                return Err(unsupported("Hysteria v1"));
            }
            "hysteria" => "hysteria",
            _ => return Err(unsupported(&format!("protocol {kind} for stock Xray"))),
        };
        handler.insert("protocol".into(), json!(name));
        Ok(handler)
    })?;
    let value = Value::Object(root);
    validate(&value)?;
    Ok(value)
}

/// Export an Xray-style document. Do not silently drop native-only options.
pub fn to_singbox(value: Value) -> Result<Value> {
    let mut root = object(import(value, true)?, "config")?;
    root.remove("$schema");
    check_keys(
        &root,
        &[
            "inbounds",
            "outbounds",
            "routing",
            "dns",
            "log",
            "experimental",
        ],
    )?;
    if let Some(exp) = root.get("experimental") {
        check_keys(
            exp.as_object().ok_or_else(|| unsupported("experimental"))?,
            &["clash_api"],
        )?;
    }
    routing::export(&mut root)?;
    wireguard::export_endpoints(&mut root)?;
    handlers(&mut root, export_handler)?;
    Ok(Value::Object(root))
}

fn stream_tls(kind: &str) -> bool {
    matches!(
        kind,
        "vless" | "vmess" | "trojan" | "http" | "socks" | "mixed" | "hysteria2"
    )
}

fn import_handler(mut fields: Obj, inbound: bool, strict: bool) -> Result<Obj> {
    if fields.contains_key("protocol") && !fields.contains_key("type") {
        return Ok(fields);
    }
    if fields.contains_key("settings") {
        return Err(XrayError::Config(
            "use protocol with settings, or type with flat fields".into(),
        ));
    }
    let kind = take_name(&mut fields, "type")?;
    let mut out = Obj::new();
    if let Some(tag) = fields.remove("tag") {
        out.insert("tag".into(), tag);
    }
    if inbound {
        if let Some(listen) = fields.remove("listen") {
            out.insert("listen".into(), listen);
        }
        if let Some(port) = fields
            .remove("listen_port")
            .or_else(|| fields.remove("port"))
        {
            out.insert("port".into(), port);
        }
        let override_dest = fields.remove("sniff_override_destination");
        if fields.remove("sniff") == Some(Value::Bool(true)) {
            out.insert("sniffing".into(), json!({"enabled":true,"destOverride":["http","tls","quic"],"routeOnly":override_dest != Some(Value::Bool(true))}));
        }
    } else {
        for key in ["inet4_bind_address", "inet6_bind_address"] {
            if let Some(address) = fields.remove(key) {
                insert(&mut out, "sendThrough", address)?;
            }
        }
    }
    let native_transport = if fields.get("transport").is_some_and(Value::is_string) {
        fields.remove("transport")
    } else {
        None
    };
    if strict
        && fields.contains_key("transport")
        && !matches!(kind.as_str(), "vless" | "vmess" | "trojan")
    {
        return Err(unsupported("transport"));
    }
    let native_tls = if stream_tls(&kind) {
        None
    } else {
        fields.remove("tls")
    };
    let mut stream = stream::import(&mut fields, inbound, strict)?;
    if let Some(transport) = native_transport {
        fields.insert("transport".into(), transport);
    }
    if let Some(tls) = native_tls {
        fields.insert("tls".into(), tls);
    }
    if kind == "hysteria2" {
        stream.insert("network".into(), json!("hysteria"));
        let mut hy = json!({"version":2});
        if !inbound && let Some(auth) = fields.remove("password") {
            hy["auth"] = auth;
        }
        stream.insert("hysteriaSettings".into(), hy);
    }
    if inbound && matches!(kind.as_str(), "redirect" | "tproxy") {
        insert(&mut stream, "sockopt", json!({"tproxy": kind}))?;
    }
    let protocol = if kind == "wireguard" && !inbound {
        wireguard::import_settings(&mut fields, false)?;
        kind
    } else {
        protocol::import(&kind, inbound, &mut fields, strict)?
    };
    if !stream.is_empty() {
        out.insert("streamSettings".into(), Value::Object(stream));
    }
    out.insert("protocol".into(), Value::String(protocol));
    out.insert("settings".into(), Value::Object(fields));
    Ok(out)
}

fn export_handler(mut handler: Obj, inbound: bool) -> Result<Obj> {
    let mut protocol = take_name(&mut handler, "protocol")?;
    if matches!(protocol.as_str(), "awg" | "amneziawg") {
        return Err(unsupported(&format!("protocol {protocol} for sing-box")));
    }
    let mut fields = take_object(&mut handler, "settings")?;
    let mut stream = take_object(&mut handler, "streamSettings")?;
    if inbound
        && matches!(
            protocol.as_str(),
            "dokodemo-door" | "tunnel" | "tproxy" | "redirect"
        )
        && let Some(sockopt) = stream.get_mut("sockopt").and_then(Value::as_object_mut)
        && let Some(mode) = sockopt.remove("tproxy")
    {
        protocol = match mode.as_str() {
            Some(name @ ("tproxy" | "redirect")) => name.into(),
            Some("off" | "") => protocol,
            _ => return Err(unsupported("sockopt.tproxy")),
        };
        if sockopt.is_empty() {
            stream.remove("sockopt");
        }
    }
    let kind = protocol::export(&protocol, inbound, &mut fields)?;
    if kind == "hysteria2" {
        if stream.remove("network").is_some_and(|v| v != "hysteria") {
            return Err(unsupported("network"));
        }
        let mut hy = take_object(&mut stream, "hysteriaSettings")?;
        if hy.remove("version").is_some_and(|v| v != 2) {
            return Err(unsupported("hysteriaSettings.version"));
        }
        if !inbound && let Some(auth) = hy.remove("auth") {
            insert(&mut fields, "password", auth)?;
        }
        check_keys(&hy, &[])?;
    }
    for (key, value) in stream::export(stream, inbound)? {
        if (key == "tls" && !stream_tls(&kind))
            || (key == "transport" && !matches!(kind.as_str(), "vless" | "vmess" | "trojan"))
        {
            return Err(unsupported(&key));
        }
        insert(&mut fields, &key, value)?;
    }
    insert(&mut fields, "type", Value::String(kind))?;
    if let Some(tag) = handler.remove("tag") {
        insert(&mut fields, "tag", tag)?;
    }
    if inbound {
        if let Some(listen) = handler.remove("listen") {
            insert(&mut fields, "listen", listen)?;
        }
        if let Some(port) = handler.remove("port") {
            let port = port
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .or_else(|| port.as_str()?.parse::<u16>().ok())
                .ok_or_else(|| unsupported("port range"))?;
            insert(&mut fields, "listen_port", json!(port))?;
        }
        let mut sniff = take_object(&mut handler, "sniffing")?;
        if sniff.remove("enabled") == Some(Value::Bool(true)) {
            if let Some(dest) = sniff.remove("destOverride")
                && dest != json!(["http", "tls", "quic"])
            {
                return Err(unsupported("sniffing.destOverride"));
            }
            fields.insert("sniff".into(), Value::Bool(true));
            fields.insert(
                "sniff_override_destination".into(),
                Value::Bool(sniff.remove("routeOnly") != Some(Value::Bool(true))),
            );
            check_keys(&sniff, &[])?;
        }
    } else {
        if let Some(ip) = handler.remove("sendThrough") {
            let addr = ip
                .as_str()
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                .ok_or_else(|| unsupported("sendThrough"))?;
            insert(
                &mut fields,
                if addr.is_ipv4() {
                    "inet4_bind_address"
                } else {
                    "inet6_bind_address"
                },
                ip,
            )?;
        }
        if let Some(strategy) = handler.remove("targetStrategy")
            && !strategy
                .as_str()
                .is_some_and(|s| s.is_empty() || s.eq_ignore_ascii_case("asis"))
        {
            return Err(unsupported("targetStrategy"));
        }
        if handler
            .get("mux")
            .is_some_and(|mux| mux["enabled"] == false)
        {
            handler.remove("mux");
        }
    }
    check_keys(&handler, &[])?;
    Ok(fields)
}
