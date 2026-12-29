//! Sing-box JSON configuration auto-detection and translation to Xray-rewrite [`Config`].
//!
//! Automatically detects sing-box JSON format (inbounds/outbounds using `"type"`
//! instead of `"protocol"`, top-level `"route"` or `"experimental"`) and translates:
//! - Inbounds (`mixed`, `socks`, `http`, `direct`, `redirect`, `tproxy`, `tun`,
//!   `vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria`, `hysteria2`, `tuic`,
//!   `anytls`, `shadowtls`, `naive`, `trusttunnel`, `juicity`, `snell`, `ssh`,
//!   `mieru`, `shadowsocksr`, DNS tunnels, WebRTC/VK tunnels, etc.)
//! - Outbounds (`direct` -> `freedom`, `block` -> `blackhole`, `selector`, `urltest`,
//!   `auto-selector`, `wireguard`, plus all proxy protocols)
//! - `route` rules (`domain`, `domain_suffix`, `domain_keyword`, `domain_regex`,
//!   `ip_cidr`, `port`, `port_range`, `network`, `protocol`, `inbound`, `outbound`,
//!   `action: "reject"`, `final`)
//! - `dns` servers
//! - `experimental.clash_api` (preserved natively for the Clash REST API server)

use crate::Config;
use serde_json::{Map, Value, json};
use xray_common::{Result, XrayError};

/// Returns `true` if the JSON root object looks like a sing-box configuration.
pub fn is_singbox_json(root: &Value) -> bool {
    let Some(obj) = root.as_object() else {
        return false;
    };
    if obj.contains_key("route") || obj.contains_key("experimental") {
        return true;
    }
    for key in ["inbounds", "outbounds"] {
        if let Some(arr) = obj.get(key).and_then(Value::as_array)
            && arr
                .iter()
                .any(|item| item.get("type").is_some() && item.get("protocol").is_none())
        {
            return true;
        }
    }
    false
}

/// If `value` is a sing-box config JSON, translate it into an Xray-rewrite JSON value;
/// otherwise return `value` unchanged.
pub fn translate_if_singbox(value: Value) -> Value {
    if !is_singbox_json(&value) {
        return value;
    }
    translate_singbox_value(value)
}

/// Parse a sing-box (or standard Xray) JSON [`Value`] directly into a validated [`Config`].
pub fn parse_config_value(value: Value) -> Result<Config> {
    let translated = translate_if_singbox(value);
    let mut cfg: Config = serde_json::from_value(translated)
        .map_err(|e| XrayError::Config(format!("config parse error: {e}")))?;
    cfg.apply_defaults();
    cfg.validate()?;
    Ok(cfg)
}

fn translate_singbox_value(root: Value) -> Value {
    let Some(mut src) = root.as_object().cloned() else {
        return root;
    };
    let mut dst = Map::new();

    // Log
    if let Some(log) = src.remove("log") {
        let mut xlog = Map::new();
        if let Some(lobj) = log.as_object()
            && let Some(level) = lobj.get("level").and_then(Value::as_str)
        {
            let mapped = match level.to_ascii_lowercase().as_str() {
                "trace" | "debug" => "debug",
                "info" => "info",
                "warn" | "warning" => "warning",
                "error" | "fatal" | "panic" => "error",
                "disabled" | "none" => "none",
                _ => "warning",
            };
            xlog.insert("loglevel".into(), Value::String(mapped.into()));
        }
        dst.insert("log".into(), Value::Object(xlog));
    }

    // Experimental (clash_api)
    if let Some(exp) = src.remove("experimental") {
        dst.insert("experimental".into(), exp);
    }

    // Inbounds
    if let Some(Value::Array(inbounds)) = src.remove("inbounds") {
        let translated: Vec<Value> = inbounds.into_iter().map(translate_inbound).collect();
        dst.insert("inbounds".into(), Value::Array(translated));
    }

    // Outbounds
    let mut has_reject_outbound = false;
    let mut outbounds_out = Vec::new();
    if let Some(Value::Array(outbounds)) = src.remove("outbounds") {
        for ob in outbounds {
            let tob = translate_outbound(ob);
            if tob.get("tag").and_then(Value::as_str) == Some("block") {
                has_reject_outbound = true;
            }
            outbounds_out.push(tob);
        }
    }

    // Route -> routing
    let mut needs_block = false;
    if let Some(Value::Object(route)) = src.remove("route") {
        let mut rules_out = Vec::new();
        if let Some(Value::Array(rules)) = route.get("rules").cloned() {
            for r in rules {
                if let Some((xr, used_block)) = translate_route_rule(r) {
                    needs_block |= used_block;
                    rules_out.push(xr);
                }
            }
        }
        if let Some(final_tag) = route.get("final").and_then(Value::as_str)
            && !final_tag.is_empty()
        {
            rules_out.push(json!({
                "type": "field",
                "network": "tcp,udp",
                "outboundTag": final_tag,
            }));
        }
        dst.insert("routing".into(), json!({"rules": rules_out}));
    }

    if needs_block && !has_reject_outbound {
        outbounds_out.push(json!({
            "tag": "block",
            "protocol": "blackhole",
            "settings": {},
        }));
    }
    if !outbounds_out.is_empty() {
        dst.insert("outbounds".into(), Value::Array(outbounds_out));
    }

    // DNS
    if let Some(Value::Object(dns)) = src.remove("dns") {
        let mut servers_out = Vec::new();
        if let Some(Value::Array(servers)) = dns.get("servers").cloned() {
            for s in servers {
                if let Some(addr) = s.get("address").and_then(Value::as_str) {
                    let mapped = match addr {
                        "local" | "rcode://success" => "localhost",
                        other => other,
                    };
                    servers_out.push(Value::String(mapped.to_owned()));
                }
            }
        }
        if !servers_out.is_empty() {
            dst.insert("dns".into(), json!({"servers": servers_out}));
        }
    }

    // Preserve any standard Xray keys passed alongside sing-box fields.
    for (k, v) in src {
        dst.entry(k).or_insert(v);
    }

    Value::Object(dst)
}

fn translate_inbound(val: Value) -> Value {
    let Some(mut obj) = val.as_object().cloned() else {
        return val;
    };
    if obj.contains_key("protocol") && !obj.contains_key("type") {
        return Value::Object(obj);
    }

    let raw_type = obj
        .remove("type")
        .and_then(|v| v.as_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let tag = obj.remove("tag").unwrap_or_else(|| Value::String(String::new()));
    let listen = obj.remove("listen");
    let port = obj.remove("listen_port").or_else(|| obj.remove("port"));
    let sniff = obj.remove("sniff").and_then(|v| v.as_bool()).unwrap_or(false);
    let transport = obj.remove("transport");

    let mut out = Map::new();
    out.insert("tag".into(), tag);
    if let Some(l) = listen {
        out.insert("listen".into(), l);
    }
    if let Some(p) = port {
        out.insert("port".into(), p);
    }
    if sniff {
        out.insert(
            "sniffing".into(),
            json!({"enabled": true, "destOverride": ["http", "tls", "quic"]}),
        );
    }

    let protocol = match raw_type.as_str() {
        "direct" => "dokodemo-door",
        "hysteria2" => {
            obj.insert("version".into(), json!(2));
            "hysteria"
        }
        "hysteria" => {
            obj.entry("version").or_insert_with(|| json!(1));
            "hysteria"
        }
        other => other,
    };
    out.insert("protocol".into(), Value::String(protocol.into()));

    // Translate sing-box direct/redirect/tproxy fields cleanly.
    if matches!(raw_type.as_str(), "direct" | "redirect" | "tproxy") {
        if let Some(addr) = obj.remove("override_address") {
            obj.insert("address".into(), addr);
        }
        if let Some(p) = obj.remove("override_port") {
            obj.insert("port".into(), p);
        }
        if matches!(raw_type.as_str(), "redirect" | "tproxy") {
            obj.insert("followRedirect".into(), Value::Bool(true));
            obj.entry("network")
                .or_insert_with(|| Value::String("tcp,udp".into()));
            out.insert(
                "streamSettings".into(),
                json!({"sockopt": {"tproxy": raw_type}}),
            );
        }
    }

    // Translate sing-box TUN inbound fields.
    if raw_type == "tun" {
        if let Some(name) = obj.remove("interface_name") {
            obj.insert("name".into(), name);
        }
        if let Some(addr) = obj.remove("inet4_address").or_else(|| obj.remove("address")) {
            obj.insert("address".into(), addr);
        }
    }

    // Translate sing-box mixed/socks users.
    if matches!(raw_type.as_str(), "mixed" | "socks") {
        obj.entry("udp").or_insert(Value::Bool(true));
        if let Some(Value::Array(users)) = obj.remove("users")
            && !users.is_empty()
        {
            let accts: Vec<Value> = users
                .into_iter()
                .map(|u| {
                    json!({
                        "user": u.get("username").and_then(Value::as_str).unwrap_or(""),
                        "pass": u.get("password").and_then(Value::as_str).unwrap_or(""),
                    })
                })
                .collect();
            obj.insert("auth".into(), Value::String("password".into()));
            obj.insert("accounts".into(), Value::Array(accts));
        }
    }

    // Translate sing-box transport -> streamSettings if present and not already set.
    if let Some(tr) = transport
        && !out.contains_key("streamSettings")
    {
        out.insert("streamSettings".into(), translate_transport(tr, obj.get("tls")));
    }

    out.insert("settings".into(), Value::Object(obj));
    Value::Object(out)
}

fn translate_outbound(val: Value) -> Value {
    let Some(mut obj) = val.as_object().cloned() else {
        return val;
    };
    if obj.contains_key("protocol") && !obj.contains_key("type") {
        return Value::Object(obj);
    }

    let raw_type = obj
        .remove("type")
        .and_then(|v| v.as_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let tag = obj.remove("tag").unwrap_or_else(|| Value::String(String::new()));
    let detour = obj.remove("detour").and_then(|v| v.as_str().map(str::to_owned));
    let transport = obj.remove("transport");

    let mut out = Map::new();
    out.insert("tag".into(), tag);

    let protocol = match raw_type.as_str() {
        "direct" => {
            obj.entry("firewall")
                .or_insert_with(|| json!([{"action": "allow"}]));
            "freedom"
        }
        "block" => "blackhole",
        "auto-selector" | "autoselector" => "urltest",
        "hysteria2" => {
            obj.insert("version".into(), json!(2));
            "hysteria"
        }
        "hysteria" => {
            obj.entry("version").or_insert_with(|| json!(1));
            "hysteria"
        }
        other => other,
    };
    out.insert("protocol".into(), Value::String(protocol.into()));

    if let Some(srv) = obj.remove("server") {
        obj.insert("address".into(), srv);
    }
    if let Some(port) = obj.remove("server_port") {
        obj.insert("port".into(), port);
    }
    if let Some(uuid) = obj.remove("uuid")
        && matches!(raw_type.as_str(), "vless" | "vmess")
    {
        obj.insert("id".into(), uuid);
    }

    // WireGuard sing-box flat fields -> Xray wireguard outbound fields.
    if raw_type == "wireguard" {
        if let Some(priv_key) = obj.remove("private_key") {
            obj.insert("secretKey".into(), priv_key);
        }
        if let Some(local_addr) = obj.remove("local_address") {
            obj.insert("address".into(), local_addr);
        }
        if let Some(peer_pub) = obj.remove("peer_public_key") {
            let endpoint = format!(
                "{}:{}",
                obj.get("address").and_then(Value::as_str).unwrap_or("127.0.0.1"),
                obj.get("port").and_then(Value::as_u64).unwrap_or(51820)
            );
            obj.insert(
                "peers".into(),
                json!([{"publicKey": peer_pub, "endpoint": endpoint}]),
            );
        }
    }

    // Stream settings (transport + detour -> dialerProxy)
    let mut stream = if let Some(tr) = transport {
        translate_transport(tr, obj.get("tls"))
    } else if matches!(raw_type.as_str(), "vless" | "vmess" | "trojan")
        && let Some(tls) = obj.get("tls")
        && tls.get("enabled").and_then(Value::as_bool).unwrap_or(false)
    {
        translate_transport(json!({"type": "raw"}), Some(tls))
    } else {
        Value::Null
    };
    if let Some(proxy_tag) = detour {
        if !stream.is_object() {
            stream = json!({});
        }
        stream
            .as_object_mut()
            .unwrap()
            .insert("sockopt".into(), json!({"dialerProxy": proxy_tag}));
    }
    if stream.is_object() {
        out.insert("streamSettings".into(), stream);
    }

    out.insert("settings".into(), Value::Object(obj));
    Value::Object(out)
}

fn translate_transport(tr: Value, tls: Option<&Value>) -> Value {
    let mut stream = Map::new();
    if let Some(tobj) = tr.as_object() {
        let kind = tobj
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("raw")
            .to_ascii_lowercase();
        stream.insert("network".into(), Value::String(kind.clone()));
        match kind.as_str() {
            "ws" => {
                let mut ws = Map::new();
                if let Some(p) = tobj.get("path") {
                    ws.insert("path".into(), p.clone());
                }
                if let Some(h) = tobj.get("headers") {
                    ws.insert("headers".into(), h.clone());
                }
                stream.insert("wsSettings".into(), Value::Object(ws));
            }
            "grpc" => {
                let mut g = Map::new();
                if let Some(s) = tobj.get("service_name") {
                    g.insert("serviceName".into(), s.clone());
                }
                stream.insert("grpcSettings".into(), Value::Object(g));
            }
            "httpupgrade" => {
                let mut hu = Map::new();
                if let Some(p) = tobj.get("path") {
                    hu.insert("path".into(), p.clone());
                }
                if let Some(h) = tobj.get("host") {
                    hu.insert("host".into(), h.clone());
                }
                stream.insert("httpupgradeSettings".into(), Value::Object(hu));
            }
            _ => {}
        }
    }
    if let Some(tls_obj) = tls.and_then(Value::as_object)
        && tls_obj.get("enabled").and_then(Value::as_bool).unwrap_or(false)
    {
        stream.insert("security".into(), Value::String("tls".into()));
        let mut t = Map::new();
        if let Some(sni) = tls_obj.get("server_name") {
            t.insert("serverName".into(), sni.clone());
        }
        if let Some(insec) = tls_obj.get("insecure") {
            t.insert("allowInsecure".into(), insec.clone());
        }
        if let Some(alpn) = tls_obj.get("alpn") {
            t.insert("alpn".into(), alpn.clone());
        }
        stream.insert("tlsSettings".into(), Value::Object(t));
    }
    Value::Object(stream)
}

fn as_str_vec(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn translate_route_rule(val: Value) -> Option<(Value, bool)> {
    let obj = val.as_object()?;
    let mut rule = Map::new();
    rule.insert("type".into(), Value::String("field".into()));

    let mut domains = Vec::new();
    for d in as_str_vec(obj.get("domain")) {
        domains.push(format!("full:{d}"));
    }
    for d in as_str_vec(obj.get("domain_suffix")) {
        domains.push(format!("domain:{}", d.trim_start_matches('.')));
    }
    for d in as_str_vec(obj.get("domain_keyword")) {
        domains.push(d);
    }
    for d in as_str_vec(obj.get("domain_regex")) {
        domains.push(format!("regexp:{d}"));
    }
    if !domains.is_empty() {
        rule.insert(
            "domain".into(),
            Value::Array(domains.into_iter().map(Value::String).collect()),
        );
    }

    let ips = as_str_vec(obj.get("ip_cidr"));
    if !ips.is_empty() {
        rule.insert(
            "ip".into(),
            Value::Array(ips.into_iter().map(Value::String).collect()),
        );
    }

    let inbounds = as_str_vec(obj.get("inbound"));
    if !inbounds.is_empty() {
        rule.insert(
            "inboundTag".into(),
            Value::Array(inbounds.into_iter().map(Value::String).collect()),
        );
    }

    let protos = as_str_vec(obj.get("protocol"));
    if !protos.is_empty() {
        rule.insert(
            "protocol".into(),
            Value::Array(protos.into_iter().map(Value::String).collect()),
        );
    }

    if let Some(net) = obj.get("network").and_then(Value::as_str) {
        rule.insert("network".into(), Value::String(net.to_owned()));
    }

    if let Some(port) = obj.get("port") {
        let pstr = match port {
            Value::Number(n) => n.to_string(),
            Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_u64().map(|n| n.to_string()))
                .collect::<Vec<_>>()
                .join(","),
            Value::String(s) => s.clone(),
            _ => String::new(),
        };
        if !pstr.is_empty() {
            rule.insert("port".into(), Value::String(pstr));
        }
    }

    let mut used_block = false;
    if obj.get("action").and_then(Value::as_str) == Some("reject") {
        rule.insert("outboundTag".into(), Value::String("block".into()));
        used_block = true;
    } else {
        let out = obj.get("outbound").and_then(Value::as_str)?;
        rule.insert("outboundTag".into(), Value::String(out.to_owned()));
    }

    Some((Value::Object(rule), used_block))
}
