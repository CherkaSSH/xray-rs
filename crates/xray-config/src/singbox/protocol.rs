//! Translate protocol settings only. The enclosing detour owns listen and stream options.

use super::{Obj, check_keys, rename, unsupported};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use xray_common::{Result, XrayError};

// In mixed files an xray-rs extension may use a type + flat settings instead of
// protocol + settings. Its native options don't have a sing-box counterpart.
fn native_extension(kind: &str, inbound: bool) -> bool {
    matches!(
        kind,
        "phobos"
            | "fedarisha"
            | "s3bypass"
            | "s3-bypass"
            | "trusttunnel"
            | "juicity"
            | "shadowsocksr"
            | "ssr"
            | "mieru"
            | "hysteria1"
            | "masque"
            | "dnstt"
            | "vaydns"
            | "slipstream"
            | "masterdns"
            | "stormdns"
            | "cottendns"
            | "soar"
            | "mrtt"
            | "qwdtt"
            | "wdtt-plus"
            | "wdttplus"
            | "csqtt"
            | "freeturn"
            | "olcrtc"
            | "openflux"
    ) || (inbound && kind == "ssh")
}

// Check the sing-box side in both directions. In particular, do not pass arbitrary
// Xray settings through just because the two protocols have the same name.
fn check(kind: &str, inbound: bool, obj: &Obj) -> Result<()> {
    let fields: &[&str] = match (inbound, kind) {
        (true, "socks" | "mixed" | "http" | "vless" | "vmess" | "hysteria2") => &["users"],
        (true, "trojan") => &["users", "fallback", "fallback_for_alpn"],
        (true, "shadowsocks") => &["network", "method", "password", "users", "destinations"],
        (true, "direct") => &["network", "override_address", "override_port"],
        (true, "tproxy") => &["network"],
        (true, "redirect") | (false, "block" | "dns") => &[],
        (true, "tun") => &[
            "interface_name",
            "mtu",
            "address",
            "inet4_address",
            "inet6_address",
            "auto_route",
            "route_address",
            "inet4_route_address",
            "inet6_route_address",
        ],
        (true, "naive") => &["network", "users", "tls"],
        (true, "hysteria") => &["users", "up_mbps", "down_mbps", "obfs", "tls"],
        (true, "tuic") => &[
            "users",
            "congestion_control",
            "auth_timeout",
            "zero_rtt_handshake",
            "tls",
        ],
        (true, "anytls") => &["users", "padding_scheme", "tls"],
        (true, "shadowtls") => &["version", "password", "users", "handshake", "strict_mode"],
        (true, "snell") => &["version", "psk", "obfs_mode"],
        (false, "direct") => &["override_address", "override_port", "domain_strategy"],
        (false, "selector") => &["outbounds", "default", "interrupt_exist_connections"],
        (false, "urltest") => &[
            "outbounds",
            "url",
            "interval",
            "tolerance",
            "interrupt_exist_connections",
        ],
        (false, "socks") => &["server", "server_port", "username", "password"],
        (false, "http") => &["server", "server_port", "username", "password", "headers"],
        (false, "shadowsocks") => &["server", "server_port", "method", "password"],
        (false, "vless") => &["server", "server_port", "uuid", "flow"],
        (false, "vmess") => &[
            "server",
            "server_port",
            "uuid",
            "alter_id",
            "security",
            "authenticated_length",
        ],
        (false, "trojan") => &["server", "server_port", "password"],
        (false, "hysteria2") => &["server", "server_port"],
        (false, "hysteria") => &[
            "server",
            "server_port",
            "up_mbps",
            "down_mbps",
            "auth_str",
            "auth",
            "obfs",
            "tls",
        ],
        (false, "tuic") => &[
            "server",
            "server_port",
            "uuid",
            "password",
            "congestion_control",
            "udp_relay_mode",
            "zero_rtt_handshake",
            "heartbeat",
            "tls",
        ],
        (false, "anytls") => &[
            "server",
            "server_port",
            "password",
            "idle_session_check_interval",
            "idle_session_timeout",
            "min_idle_session",
            "tls",
        ],
        (false, "shadowtls") => &["server", "server_port", "version", "password", "tls"],
        (false, "naive") => &[
            "server",
            "server_port",
            "username",
            "password",
            "quic",
            "insecure_concurrency",
            "extra_headers",
            "tls",
        ],
        (false, "ssh") => &[
            "server",
            "server_port",
            "user",
            "password",
            "private_key",
            "client_version",
        ],
        (false, "snell") => &[
            "server",
            "server_port",
            "version",
            "psk",
            "obfs_mode",
            "obfs_host",
        ],
        _ => return Err(unsupported(kind)),
    };
    check_keys(obj, fields)?;
    if let Some(tls) = obj.get("tls") {
        let fields: &[&str] = if inbound {
            &[
                "enabled",
                "server_name",
                "alpn",
                "certificate",
                "key",
                "certificate_path",
                "key_path",
            ]
        } else {
            &[
                "enabled",
                "server_name",
                "insecure",
                "alpn",
                "certificate_path",
            ]
        };
        check_keys(tls.as_object().ok_or_else(|| unsupported("tls"))?, fields)?;
    }
    if let Some(handshake) = obj.get("handshake") {
        check_keys(
            handshake
                .as_object()
                .ok_or_else(|| unsupported("handshake"))?,
            &["server", "server_port"],
        )?;
    }
    if kind == "snell" {
        if obj.get("version").and_then(Value::as_u64) != Some(if inbound { 5 } else { 4 }) {
            return Err(unsupported("snell.version"));
        }
        if obj
            .get("obfs_mode")
            .is_some_and(|v| v != "none" && v != "http")
        {
            return Err(unsupported("snell.obfs_mode"));
        }
    }
    Ok(())
}

fn remove_default(obj: &mut Obj, key: &str, default: impl PartialEq<Value>) {
    if obj.get(key).is_some_and(|v| default.eq(v)) {
        obj.remove(key);
    }
}

fn remove_none(obj: &mut Obj, key: &str) -> Result<()> {
    if let Some(value) = obj.remove(key)
        && value != ""
        && value != "none"
    {
        return Err(unsupported(key));
    }
    Ok(())
}

fn list(obj: &mut Obj, key: &str) -> Result<Vec<Value>> {
    match obj.remove(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items),
        Some(item @ Value::String(_)) => Ok(vec![item]),
        _ => Err(unsupported(key)),
    }
}

fn join_lines(obj: &mut Obj, key: &str) -> Result<()> {
    if let Some(Value::Array(items)) = obj.get_mut(key) {
        let mut lines = String::new();
        for (index, line) in items.iter().enumerate() {
            if index != 0 {
                lines.push('\n');
            }
            lines.push_str(line.as_str().ok_or_else(|| unsupported(key))?);
        }
        obj.insert(key.into(), Value::String(lines));
    }
    Ok(())
}

fn import_headers(obj: &mut Obj, key: &str) -> Result<()> {
    let Some(value) = obj.get_mut(key) else {
        return Ok(());
    };
    let headers = value.as_object_mut().ok_or_else(|| unsupported(key))?;
    for header in headers.values_mut() {
        if let Value::Array(values) = header
            && let [Value::String(value)] = values.as_mut_slice()
        {
            *header = Value::String(std::mem::take(value));
        }
        if !header.is_string() {
            return Err(unsupported(key));
        }
    }
    Ok(())
}

fn decode_auth(obj: &mut Obj, key: &str) -> Result<()> {
    remove_default(obj, "auth", "");
    if let Some(encoded) = obj.remove("auth") {
        let bytes = STANDARD
            .decode(encoded.as_str().ok_or_else(|| unsupported("auth"))?)
            .map_err(|_| unsupported("auth"))?;
        let auth = String::from_utf8(bytes).map_err(|_| unsupported("auth"))?;
        remove_default(obj, "auth_str", "");
        if obj.insert("auth_str".into(), Value::String(auth)).is_some() {
            return Err(unsupported("auth_str"));
        }
    }
    rename(obj, "auth_str", key)
}

fn user_keys(kind: &str) -> &'static [&'static str] {
    match kind {
        "vless" => &["name", "uuid", "flow"],
        "vmess" => &["name", "uuid", "alterId", "alter_id"],
        "tuic" => &["name", "uuid", "password"],
        "hysteria" => &["name", "auth", "auth_str"],
        "destinations" => &["name", "password", "server", "server_port"],
        "socks" | "http" | "mixed" | "naive" => &["username", "password"],
        _ => &["name", "password"],
    }
}

fn import_users(kind: &str, obj: &mut Obj, strict: bool) -> Result<()> {
    let kind = if kind == "shadowsocks" && obj.contains_key("destinations") {
        rename(obj, "destinations", "users")?;
        "destinations"
    } else {
        kind
    };
    let Some(users) = obj.get_mut("users") else {
        return Ok(());
    };
    let users = users.as_array_mut().ok_or_else(|| unsupported("users"))?;
    for user in users.iter_mut() {
        let user = user.as_object_mut().ok_or_else(|| unsupported("users"))?;
        if strict {
            check_keys(user, user_keys(kind))?;
        }
        match kind {
            "socks" | "mixed" | "http" | "naive" | "trusttunnel" | "mieru" | "ssh" => {
                rename(user, "username", "user")?;
                rename(user, "password", "pass")?;
            }
            "hysteria" => decode_auth(user, "password")?,
            "vless" | "vmess" | "trojan" | "shadowsocks" | "destinations" | "hysteria2" => {
                rename(user, "name", "email")?;
                match kind {
                    "vless" | "vmess" => {
                        rename(user, "uuid", "id")?;
                        rename(user, "alter_id", "alterId")?;
                    }
                    "destinations" => {
                        rename(user, "server", "address")?;
                        rename(user, "server_port", "port")?;
                    }
                    "hysteria2" => rename(user, "password", "auth")?,
                    _ => (),
                }
            }
            _ => (),
        }
    }
    if matches!(kind, "socks" | "mixed" | "http") {
        if kind != "http" && !users.is_empty() {
            obj.insert("auth".into(), "password".into());
        }
        rename(obj, "users", "accounts")?;
    }
    Ok(())
}

fn export_users(kind: &str, obj: &mut Obj) -> Result<()> {
    if matches!(kind, "socks" | "mixed" | "http" | "naive") {
        rename(obj, "accounts", "users")?;
    } else if matches!(
        kind,
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2"
    ) {
        rename(obj, "clients", "users")?;
    }
    let has_users = obj
        .get("users")
        .and_then(Value::as_array)
        .is_some_and(|v| !v.is_empty());
    if kind == "shadowsocks"
        && has_users
        && !obj
            .get("method")
            .and_then(Value::as_str)
            .is_some_and(|m| m.starts_with("2022-blake3-aes-"))
    {
        // Only SIP022 AES has a sing-box multi-user format. A single classic
        // account can instead be expressed using the ordinary flat settings.
        flatten_one(obj, "users", false)?;
        remove_default(obj, "level", 0);
        remove_default(obj, "email", "");
        return Ok(());
    }
    if matches!(kind, "socks" | "mixed") {
        remove_default(obj, "udp", true);
        if let Some(auth) = obj.remove("auth")
            && !(if has_users {
                auth == "password"
            } else {
                auth == "" || auth == "noauth"
            })
        {
            return Err(unsupported("auth"));
        }
    }
    let flow = if kind == "vless" && has_users {
        obj.remove("flow")
    } else {
        None
    };
    let Some(users) = obj.get_mut("users") else {
        return Ok(());
    };
    let users = users.as_array_mut().ok_or_else(|| unsupported("users"))?;
    let relay = kind == "shadowsocks" && users.first().is_some_and(|u| u.get("address").is_some());
    for user in users {
        let user = user.as_object_mut().ok_or_else(|| unsupported("users"))?;
        remove_default(user, "level", 0);
        if matches!(kind, "socks" | "mixed" | "http" | "naive") {
            remove_default(user, "email", "");
            rename(user, "user", "username")?;
            rename(user, "pass", "password")?;
        } else {
            rename(user, "email", "name")?;
        }
        match kind {
            "vmess" => {
                rename(user, "id", "uuid")?;
                rename(user, "alterID", "alterId")?;
                rename(user, "alter_id", "alterId")?;
            }
            "vless" => {
                rename(user, "id", "uuid")?;
                remove_none(user, "encryption")?;
                if let Some(default) = &flow
                    && user.get("flow").is_none_or(|value| value == "")
                {
                    user.insert("flow".into(), default.clone());
                }
            }
            "shadowsocks" if relay => {
                rename(user, "address", "server")?;
                rename(user, "port", "server_port")?;
                if !user.contains_key("server") || !user.contains_key("server_port") {
                    return Err(unsupported("shadowsocks.destinations"));
                }
            }
            "hysteria" => rename(user, "password", "auth_str")?,
            "hysteria2" => rename(user, "auth", "password")?,
            _ => (),
        }
        check_keys(user, user_keys(if relay { "destinations" } else { kind }))?;
    }
    if relay {
        rename(obj, "users", "destinations")?;
    }
    Ok(())
}

// Native inbounds default to TCP; sing-box listens on both transports by default.
fn export_network(obj: &mut Obj) -> Result<()> {
    let mut tcp = false;
    let mut udp = false;
    for item in list(obj, "network")? {
        for name in item
            .as_str()
            .ok_or_else(|| unsupported("network"))?
            .split(',')
        {
            match name.trim() {
                n if n.eq_ignore_ascii_case("tcp") => tcp = true,
                n if n.eq_ignore_ascii_case("udp") => udp = true,
                _ => return Err(unsupported("network")),
            }
        }
    }
    if !tcp || !udp {
        obj.insert("network".into(), if udp { "udp" } else { "tcp" }.into());
    }
    Ok(())
}

fn import_tun(obj: &mut Obj, strict: bool) -> Result<()> {
    rename(obj, "interface_name", "name")?;
    for (field, target) in [
        ("address", "gateway"),
        ("route_address", "autoSystemRoutingTable"),
    ] {
        let mut values = list(obj, field)?;
        let legacy = if field == "address" {
            ["inet4_address", "inet6_address"]
        } else {
            ["inet4_route_address", "inet6_route_address"]
        };
        for key in legacy {
            values.extend(list(obj, key)?);
        }
        if !values.is_empty() && obj.insert(target.into(), Value::Array(values)).is_some() {
            return Err(unsupported(target));
        }
    }
    match obj.remove("auto_route") {
        Some(Value::Bool(true)) if !obj.contains_key("autoSystemRoutingTable") => {
            let Some(addresses) = obj.get("gateway").and_then(Value::as_array) else {
                return if strict {
                    Err(unsupported("auto_route"))
                } else {
                    Ok(())
                };
            };
            let mut routes = Vec::new();
            for (v6, route) in [(false, "0.0.0.0/0"), (true, "::/0")] {
                if addresses
                    .iter()
                    .any(|a| a.as_str().is_some_and(|s| s.contains(':') == v6))
                {
                    routes.push(Value::from(route));
                }
            }
            obj.insert("autoSystemRoutingTable".into(), Value::Array(routes));
        }
        Some(Value::Bool(true)) => (),
        Some(Value::Bool(false)) | None if !obj.contains_key("autoSystemRoutingTable") => (),
        _ if strict => return Err(unsupported("auto_route")),
        _ => (),
    }
    Ok(())
}

fn host_port(address: &str, port: u64) -> String {
    if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]:{port}")
    } else {
        format!("{address}:{port}")
    }
}

fn import_fallbacks(obj: &mut Obj) -> Result<()> {
    let mut rules = Vec::new();
    let mut add = |value: Value, alpn: Option<String>| -> Result<()> {
        let endpoint = value.as_object().ok_or_else(|| unsupported("fallback"))?;
        check_keys(endpoint, &["server", "server_port"])?;
        let host = endpoint
            .get("server")
            .and_then(Value::as_str)
            .ok_or_else(|| unsupported("fallback.server"))?;
        let port = endpoint
            .get("server_port")
            .and_then(Value::as_u64)
            .ok_or_else(|| unsupported("fallback.server_port"))?;
        let mut rule = Obj::new();
        rule.insert("dest".into(), host_port(host, port).into());
        if let Some(alpn) = alpn {
            rule.insert("alpn".into(), alpn.into());
        }
        rules.push(Value::Object(rule));
        Ok(())
    };
    if let Some(by_alpn) = obj.remove("fallback_for_alpn") {
        let Value::Object(by_alpn) = by_alpn else {
            return Err(unsupported("fallback_for_alpn"));
        };
        for (alpn, value) in by_alpn {
            add(value, Some(alpn))?;
        }
    }
    if let Some(value) = obj.remove("fallback") {
        add(value, None)?;
    }
    if !rules.is_empty()
        && obj
            .insert("fallbacks".into(), Value::Array(rules))
            .is_some()
    {
        return Err(unsupported("fallbacks"));
    }
    Ok(())
}

fn export_fallbacks(obj: &mut Obj) -> Result<()> {
    let mut by_alpn = Obj::new();
    for rule in list(obj, "fallbacks")? {
        let Value::Object(mut rule) = rule else {
            return Err(unsupported("fallbacks"));
        };
        remove_default(&mut rule, "name", "");
        remove_default(&mut rule, "path", "");
        remove_default(&mut rule, "xver", 0);
        remove_default(&mut rule, "type", "tcp");
        check_keys(&rule, &["dest", "alpn"])?;
        let dest = rule
            .remove("dest")
            .ok_or_else(|| unsupported("fallbacks.dest"))?;
        let (host, port) = match &dest {
            Value::String(s) => {
                let (host, port) = s.rsplit_once(':').unwrap_or(("localhost", s));
                (host.trim_matches(['[', ']']), port.parse::<u16>().ok())
            }
            Value::Number(n) => ("localhost", n.as_u64().and_then(|p| u16::try_from(p).ok())),
            _ => return Err(unsupported("fallbacks.dest")),
        };
        let port = port.ok_or_else(|| unsupported("fallbacks.dest"))?;
        let target = json!({"server":host,"server_port":port});
        remove_default(&mut rule, "alpn", "");
        let previous = match rule.remove("alpn") {
            Some(Value::String(alpn)) => by_alpn.insert(alpn, target),
            None => obj.insert("fallback".into(), target),
            _ => return Err(unsupported("fallbacks.alpn")),
        };
        if previous.is_some() {
            return Err(unsupported("duplicate Trojan fallback"));
        }
    }
    if !by_alpn.is_empty()
        && obj
            .insert("fallback_for_alpn".into(), Value::Object(by_alpn))
            .is_some()
    {
        return Err(unsupported("fallback_for_alpn"));
    }
    Ok(())
}

fn import_direct(obj: &mut Obj) -> Result<()> {
    if obj.contains_key("override_address") || obj.contains_key("override_port") {
        let address = obj
            .remove("override_address")
            .unwrap_or_else(|| Value::from(""));
        let address = address
            .as_str()
            .ok_or_else(|| unsupported("override_address"))?;
        let port = obj
            .remove("override_port")
            .unwrap_or_else(|| Value::from(0));
        let port = port
            .as_u64()
            .filter(|n| *n <= u16::MAX.into())
            .ok_or_else(|| unsupported("override_port"))?;
        let redirect = host_port(address, port);
        if obj.insert("redirect".into(), redirect.into()).is_some() {
            return Err(unsupported("redirect"));
        }
    }
    if let Some(strategy) = obj.remove("domain_strategy") {
        let strategy = match strategy.as_str() {
            Some("" | "as_is") => "AsIs",
            Some("prefer_ipv4") => "UseIPv4v6",
            Some("prefer_ipv6") => "UseIPv6v4",
            Some("ipv4_only") => "ForceIPv4",
            Some("ipv6_only") => "ForceIPv6",
            _ => return Err(unsupported("domain_strategy")),
        };
        obj.insert("domainStrategy".into(), strategy.into());
    }
    obj.entry("firewall")
        .or_insert_with(|| json!([{"action":"allow"}]));
    Ok(())
}

fn export_direct(obj: &mut Obj) -> Result<()> {
    rename(obj, "finalRules", "firewall")?;
    if let Some(rules) = obj.remove("firewall") {
        match rules.as_array().map(Vec::as_slice) {
            Some([]) => (),
            Some([Value::Object(rule)])
                if rule.len() == 1 && rule.get("action").is_some_and(|a| a == "allow") => {}
            _ => return Err(unsupported("firewall")),
        }
    }
    rename(obj, "targetStrategy", "domainStrategy")?;
    if let Some(strategy) = obj.remove("domainStrategy") {
        let value = strategy
            .as_str()
            .ok_or_else(|| unsupported("domainStrategy"))?;
        let strategy = match value.to_ascii_lowercase().as_str() {
            "" | "asis" => None,
            "useipv4v6" => Some("prefer_ipv4"),
            "useipv6v4" => Some("prefer_ipv6"),
            "forceipv4" => Some("ipv4_only"),
            "forceipv6" => Some("ipv6_only"),
            _ => return Err(unsupported("domainStrategy")),
        };
        if let Some(strategy) = strategy {
            obj.insert("domain_strategy".into(), strategy.into());
        }
    }
    remove_default(obj, "redirect", "");
    if let Some(redirect) = obj.remove("redirect") {
        let (host, port) = redirect
            .as_str()
            .and_then(|v| v.rsplit_once(':'))
            .ok_or_else(|| unsupported("redirect"))?;
        let port = port.parse::<u16>().map_err(|_| unsupported("redirect"))?;
        if !host.is_empty() {
            obj.insert(
                "override_address".into(),
                host.trim_matches(['[', ']']).into(),
            );
        }
        if port != 0 {
            obj.insert("override_port".into(), port.into());
        }
    }
    Ok(())
}

// A sing-box outbound has exactly one endpoint and one account. Never pick the
// first entry of a pool, or let a legacy wrapper overwrite a flat credential.
fn flatten_one(obj: &mut Obj, key: &str, optional: bool) -> Result<()> {
    let Some(value) = obj.remove(key) else {
        return Ok(());
    };
    let Value::Array(mut values) = value else {
        return Err(unsupported(key));
    };
    if optional && values.is_empty() {
        return Ok(());
    }
    let Some(Value::Object(fields)) = values.pop() else {
        return Err(unsupported(key));
    };
    if !values.is_empty() {
        return Err(XrayError::Config(format!(
            "cannot convert multiple {key} to one sing-box outbound"
        )));
    }
    for (name, value) in fields {
        if obj.insert(name, value).is_some() {
            return Err(unsupported(key));
        }
    }
    Ok(())
}

fn normalize_cipher(obj: &mut Obj) -> Result<()> {
    let Some(method) = obj.get_mut("method") else {
        return Ok(());
    };
    let Value::String(name) = method else {
        return Err(unsupported("method"));
    };
    name.make_ascii_lowercase();
    match name.as_str() {
        "plain" => *name = "none".into(),
        "aead_aes_128_gcm" => *name = "aes-128-gcm".into(),
        "aead_aes_256_gcm" => *name = "aes-256-gcm".into(),
        "chacha20-poly1305" | "aead_chacha20_poly1305" => *name = "chacha20-ietf-poly1305".into(),
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" => {
            *name = "xchacha20-ietf-poly1305".into()
        }
        "none"
        | "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "xchacha20-ietf-poly1305"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305" => (),
        _ => return Err(unsupported("method")),
    }
    Ok(())
}

fn import_inbound(kind: &str, obj: &mut Obj, strict: bool) -> Result<()> {
    import_users(kind, obj, strict)?;
    match kind {
        "direct" | "redirect" | "tproxy" | "shadowsocks" => {
            if kind != "shadowsocks" {
                rename(obj, "override_address", "address")?;
                rename(obj, "override_port", "port")?;
            }
            if matches!(kind, "redirect" | "tproxy") {
                obj.insert("followRedirect".into(), true.into());
            }
            remove_default(obj, "network", "");
            if kind != "redirect" || !strict {
                obj.entry("network").or_insert_with(|| "tcp,udp".into());
            }
        }
        "socks" | "mixed" => {
            obj.entry("udp").or_insert(true.into());
        }
        "vless" => {
            obj.entry("decryption").or_insert_with(|| "none".into());
        }
        "tun" => import_tun(obj, strict)?,
        "trojan" => import_fallbacks(obj)?,
        "naive" => match obj.remove("network") {
            Some(network) if network == "tcp" => (),
            Some(network) if network != "" && strict => return Err(unsupported("network")),
            _ => {
                obj.entry("quic").or_insert(true.into());
            }
        },
        _ => (),
    }
    Ok(())
}

fn import_outbound(kind: &str, obj: &mut Obj, strict: bool) -> Result<()> {
    rename(obj, "server", "address")?;
    rename(obj, "server_port", "port")?;
    match kind {
        "direct" => import_direct(obj)?,
        "socks" | "http" => {
            rename(obj, "username", "user")?;
            rename(obj, "password", "pass")?;
            if kind == "http" {
                import_headers(obj, "headers")?;
            }
        }
        "naive" => import_headers(obj, "extra_headers")?,
        "vless" => {
            rename(obj, "uuid", "id")?;
            obj.entry("encryption").or_insert_with(|| "none".into());
        }
        "vmess" => {
            rename(obj, "uuid", "id")?;
            rename(obj, "alter_id", "alterId")?;
            if let Some(value) = obj.remove("authenticated_length") {
                if value == true {
                    obj.insert("experiments".into(), "AuthenticatedLength".into());
                } else if value != false && strict {
                    return Err(unsupported("authenticated_length"));
                }
            }
        }
        "hysteria" if strict || !obj.contains_key("auth") => decode_auth(obj, "auth")?,
        "ssh" => {
            obj.entry("port").or_insert(22.into());
            obj.entry("user").or_insert_with(|| "root".into());
            join_lines(obj, "private_key")?;
        }
        _ => (),
    }
    Ok(())
}

pub(super) fn import(
    kind: &str,
    inbound: bool,
    settings: &mut Obj,
    strict: bool,
) -> Result<String> {
    let kind = match kind {
        "auto-selector" | "autoselector" => "urltest",
        other => other,
    };
    if native_extension(kind, inbound) {
        if inbound {
            import_users(kind, settings, false)?;
        } else {
            rename(settings, "server", "address")?;
            rename(settings, "server_port", "port")?;
        }
        return Ok(kind.into());
    }
    if strict {
        if kind == "vless" {
            remove_none(settings, if inbound { "decryption" } else { "encryption" })?;
        }
        if matches!(kind, "vless" | "vmess" | "trojan" | "shadowsocks")
            && let Some(mux) = settings.remove("multiplex")
        {
            let mux = mux.as_object().ok_or_else(|| unsupported("multiplex"))?;
            if !mux.is_empty()
                && !(mux.len() == 1 && mux.get("enabled").is_some_and(|v| v == false))
            {
                return Err(unsupported("multiplex"));
            }
        }
        if !inbound && kind == "socks" {
            remove_default(settings, "version", "5");
        }
        if !inbound && matches!(kind, "socks" | "shadowsocks" | "naive") {
            remove_default(settings, "udp_over_tcp", false);
        }
        if !inbound && kind == "vless" {
            remove_default(settings, "packet_encoding", "xudp");
        }
        check(kind, inbound, settings)?;
    }
    if inbound {
        import_inbound(kind, settings, strict)?;
    } else {
        import_outbound(kind, settings, strict)?;
    }
    if let Some(Value::Object(tls)) = settings.get_mut("tls") {
        if inbound {
            join_lines(tls, "certificate")?;
            join_lines(tls, "key")?;
        } else {
            rename(tls, "certificate_path", "caFile")?;
        }
        if let Some(alpn @ Value::String(_)) = tls.get_mut("alpn") {
            *alpn = Value::Array(vec![alpn.take()]);
        }
    }
    let protocol = match (inbound, kind) {
        (true, "direct") => "dokodemo-door",
        (false, "direct") => "freedom",
        (false, "block") => "blackhole",
        (_, "hysteria2") => {
            settings.insert("version".into(), 2.into());
            "hysteria"
        }
        (_, "hysteria") => {
            settings.entry("version").or_insert(1.into());
            "hysteria"
        }
        (_, "shadowtls") => {
            if strict {
                settings.entry("version").or_insert(1.into());
            }
            kind
        }
        (_, "snell") => {
            rename(settings, "obfs_mode", "obfs")?;
            kind
        }
        _ => kind,
    };
    Ok(protocol.into())
}

fn export_inbound(kind: &str, obj: &mut Obj) -> Result<()> {
    match kind {
        "direct" | "tproxy" | "redirect" => {
            rename(obj, "allowedNetwork", "network")?;
            rename(obj, "rewriteAddress", "address")?;
            rename(obj, "rewritePort", "port")?;
            if kind == "direct" {
                remove_default(obj, "followRedirect", false);
                rename(obj, "address", "override_address")?;
                rename(obj, "port", "override_port")?;
            } else {
                remove_default(obj, "followRedirect", true);
            }
            if kind == "redirect" {
                remove_default(obj, "network", "tcp");
            } else {
                export_network(obj)?;
            }
        }
        "tun" => {
            rename(obj, "name", "interface_name")?;
            rename(obj, "gateway", "address")?;
            rename(obj, "autoSystemRoutingTable", "route_address")?;
            if obj
                .get("route_address")
                .and_then(Value::as_array)
                .is_some_and(|a| !a.is_empty())
            {
                obj.insert("auto_route".into(), true.into());
            }
        }
        "shadowsocks" => export_network(obj)?,
        "vless" => remove_none(obj, "decryption")?,
        "trojan" => export_fallbacks(obj)?,
        "http" => remove_default(obj, "allowTransparent", false),
        "naive" => {
            rename(obj, "accounts", "users")?;
            rename(obj, "username", "user")?;
            rename(obj, "password", "pass")?;
            if obj.contains_key("user") || obj.contains_key("pass") {
                let mut user = Obj::new();
                for key in ["user", "pass"] {
                    if let Some(value) = obj.remove(key) {
                        user.insert(key.into(), value);
                    }
                }
                append_user(obj, Value::Object(user))?;
            }
            match obj.remove("quic") {
                Some(Value::Bool(true)) => (),
                None | Some(Value::Bool(false)) => {
                    obj.insert("network".into(), "tcp".into());
                }
                _ => return Err(unsupported("quic")),
            }
        }
        "hysteria" => {
            rename(obj, "auth_str", "auth")?;
            if let Some(auth) = obj.remove("auth") {
                append_user(obj, json!({"password": auth}))?;
            }
        }
        "shadowtls" => {
            if let Some(Value::Object(handshake)) = obj.get_mut("handshake") {
                rename(handshake, "address", "server")?;
                rename(handshake, "port", "server_port")?;
            }
            if obj.get("version").is_some_and(|version| version == 3)
                && let Some(password) = obj.remove("password")
            {
                append_user(obj, json!({"password": password}))?;
            }
        }
        _ => (),
    }
    export_users(kind, obj)
}

fn append_user(obj: &mut Obj, user: Value) -> Result<()> {
    obj.entry("users")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| unsupported("users"))?
        .push(user);
    Ok(())
}

fn export_outbound(kind: &str, obj: &mut Obj) -> Result<()> {
    if matches!(
        kind,
        "vless" | "vmess" | "trojan" | "shadowsocks" | "socks" | "http"
    ) {
        rename(obj, "vnext", "servers")?;
        flatten_one(obj, "servers", false)?;
        flatten_one(obj, "users", true)?;
        remove_default(obj, "level", 0);
        remove_default(obj, "email", "");
    }
    match kind {
        "direct" => return export_direct(obj),
        "block" => {
            if let Some(response) = obj.remove("response") {
                let response = response
                    .as_object()
                    .ok_or_else(|| unsupported("response"))?;
                check_keys(response, &["type"])?;
                if response.get("type").is_some_and(|v| v != "none" && v != "") {
                    return Err(unsupported("response.type"));
                }
            }
            return Ok(());
        }
        "selector" | "urltest" => {
            return rename(
                obj,
                "interruptExistConnections",
                "interrupt_exist_connections",
            );
        }
        "vless" => {
            remove_none(obj, "encryption")?;
            if obj
                .get("flow")
                .is_some_and(|v| v != "" && v != "xtls-rprx-vision")
            {
                return Err(unsupported("flow"));
            }
            rename(obj, "id", "uuid")?;
        }
        "vmess" => {
            rename(obj, "id", "uuid")?;
            rename(obj, "alterID", "alterId")?;
            rename(obj, "alterId", "alter_id")?;
            remove_default(obj, "experiments", "");
            if let Some(experiments) = obj.remove("experiments") {
                if experiments != "AuthenticatedLength" {
                    return Err(unsupported("experiments"));
                }
                obj.insert("authenticated_length".into(), true.into());
            }
        }
        "socks" | "http" | "naive" => {
            rename(obj, "user", "username")?;
            rename(obj, "pass", "password")?;
        }
        "ssh" => {
            rename(obj, "username", "user")?;
            rename(obj, "privateKey", "private_key")?;
            rename(obj, "clientVersion", "client_version")?;
        }
        "hysteria" => rename(obj, "auth", "auth_str")?,
        _ => (),
    }
    rename(obj, "address", "server")?;
    rename(obj, "port", "server_port")
}

pub(super) fn export(protocol: &str, inbound: bool, settings: &mut Obj) -> Result<String> {
    let kind = match (inbound, protocol) {
        (true, "dokodemo-door" | "tunnel") => "direct",
        (false, "freedom") => "direct",
        (false, "blackhole") => "block",
        (false, "auto-selector" | "autoselector") => "urltest",
        (_, "shadowsocks-2022" | "shadowsocks_2022") => "shadowsocks",
        (_, "hysteria" | "hysteria1" | "hysteria2") => {
            let version = settings
                .remove("version")
                .map(|v| v.as_u64().ok_or_else(|| unsupported("hysteria.version")))
                .transpose()?;
            match (protocol, version) {
                ("hysteria1", None | Some(1)) | ("hysteria", Some(1)) => "hysteria",
                ("hysteria" | "hysteria2", None | Some(2)) => "hysteria2",
                _ => return Err(unsupported("hysteria.version")),
            }
        }
        _ => protocol,
    };
    remove_default(settings, "userLevel", 0);
    if kind == "shadowtls" {
        remove_default(settings, "version", 0);
        settings.entry("version").or_insert(3.into());
    }
    if inbound {
        export_inbound(kind, settings)?;
    } else {
        export_outbound(kind, settings)?;
    }
    if kind == "shadowsocks" {
        normalize_cipher(settings)?;
    }
    if let Some(Value::Object(tls)) = settings.get_mut("tls") {
        rename(tls, "serverName", "server_name")?;
        rename(tls, "allowInsecure", "insecure")?;
        if inbound {
            rename(tls, "certificateFile", "certificate_path")?;
            rename(tls, "keyFile", "key_path")?;
        } else {
            rename(tls, "caFile", "certificate_path")?;
            rename(tls, "ca_path", "certificate_path")?;
        }
    }
    for (native, singbox) in [
        ("congestionControl", "congestion_control"),
        ("udpRelayMode", "udp_relay_mode"),
        ("zeroRttHandshake", "zero_rtt_handshake"),
        ("authTimeout", "auth_timeout"),
        ("idleSessionCheckInterval", "idle_session_check_interval"),
        ("idleSessionTimeout", "idle_session_timeout"),
        ("minIdleSession", "min_idle_session"),
        ("paddingScheme", "padding_scheme"),
        ("strictMode", "strict_mode"),
        ("insecureConcurrency", "insecure_concurrency"),
        ("extraHeaders", "extra_headers"),
        ("upMbps", "up_mbps"),
        ("downMbps", "down_mbps"),
        ("obfsHost", "obfs_host"),
    ] {
        rename(settings, native, singbox)?;
    }
    if kind == "snell" {
        rename(settings, "password", "psk")?;
        rename(settings, "obfs", "obfs_mode")?;
    }
    check(kind, inbound, settings)?;
    Ok(kind.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(value: Value) -> Obj {
        let Value::Object(obj) = value else {
            panic!("expected settings")
        };
        obj
    }

    #[test]
    fn legacy_proxy_requires_a_single_unambiguous_account() {
        let mut settings = object(json!({"vnext": [{
            "address": "vpn.example", "port": 443,
            "users": [{"id": "abc", "encryption": "none", "flow": "xtls-rprx-vision"}]
        }]}));
        export("vless", false, &mut settings).unwrap();
        assert_eq!(
            Value::Object(settings),
            json!({
                "server": "vpn.example", "server_port": 443, "uuid": "abc", "flow": "xtls-rprx-vision"
            })
        );

        for value in [
            json!({"servers": [{"address": "one"}, {"address": "two"}]}),
            json!({"users": [{"id":"one"}, {"id":"two"}]}),
            json!({"id":"one", "users": [{"id":"two"}]}),
            json!({"vnext": [{"users": [{"id":"one", "encryption":"mlkem768x25519plus.native.1rtt"}]}]}),
        ] {
            assert!(export("vless", false, &mut object(value)).is_err());
        }
    }

    #[test]
    fn imports_authenticated_socks_and_http_without_mixing_auth_modes() {
        let users = json!({"users": [{"username": "alice", "password": "a"}, {"username":"bob", "password":"b"}]});
        for kind in ["socks", "mixed", "http"] {
            let mut settings = object(users.clone());
            import(kind, true, &mut settings, true).unwrap();
            assert_eq!(settings["accounts"][1], json!({"user":"bob", "pass":"b"}));
            if kind == "http" {
                assert!(!settings.contains_key("auth"));
            } else {
                assert_eq!(settings["auth"], "password");
                assert_eq!(settings["udp"], true);
            }
            export(kind, true, &mut settings).unwrap();
            assert_eq!(Value::Object(settings), users);
        }
    }

    #[test]
    fn translates_inbound_identity_and_default_flow() {
        let mut settings = object(json!({
            "decryption": "none", "flow": "xtls-rprx-vision",
            "clients": [{"email":"alice", "id":"a"}, {"email":"bob", "id":"b"}]
        }));
        export("vless", true, &mut settings).unwrap();
        assert_eq!(
            settings["users"][0],
            json!({"name":"alice", "uuid":"a", "flow":"xtls-rprx-vision"})
        );
        import("vless", true, &mut settings, true).unwrap();
        assert_eq!(settings["decryption"], "none");
        assert_eq!(settings["users"][1]["id"], "b");
    }

    #[test]
    fn direct_handles_ipv6_and_port_only_overrides_but_not_firewall_rules() {
        for (redirect, expected) in [
            (
                "[2001:db8::1]:443",
                json!({"override_address":"2001:db8::1", "override_port":443}),
            ),
            (":53", json!({"override_port":53})),
            ("example.org:0", json!({"override_address":"example.org"})),
        ] {
            let mut settings = object(json!({"redirect": redirect}));
            assert_eq!(export("freedom", false, &mut settings).unwrap(), "direct");
            assert_eq!(expected.as_object(), Some(&settings));
            import("direct", false, &mut settings, true).unwrap();
            assert_eq!(settings["redirect"], redirect);
            export("freedom", false, &mut settings).unwrap();
            assert_eq!(Value::Object(settings), expected);
        }
        let mut rules = object(json!({"firewall":[{"action":"allow", "network":"tcp"}]}));
        assert!(export("freedom", false, &mut rules).is_err());
    }

    #[test]
    fn trojan_alpn_fallbacks_do_not_overwrite_each_other() {
        let mut settings =
            object(json!({"fallbacks":[{"dest":80},{"dest":"[::1]:443","alpn":"h2"}]}));
        export("trojan", true, &mut settings).unwrap();
        assert_eq!(settings["fallback"]["server_port"], 80);
        assert_eq!(settings["fallback_for_alpn"]["h2"]["server"], "::1");
        import("trojan", true, &mut settings, true).unwrap();
        assert_eq!(settings["fallbacks"][0]["dest"], "[::1]:443");

        let mut duplicate = object(json!({"fallbacks":[{"dest":80},{"dest":81}]}));
        assert!(export("trojan", true, &mut duplicate).is_err());
    }

    #[test]
    fn tun_merges_legacy_addresses_and_limits_routes_to_configured_families() {
        let mut settings = object(json!({
            "inet4_address": "192.0.2.1/30", "inet6_address": ["fd00::1/126"], "auto_route": true
        }));
        import("tun", true, &mut settings, true).unwrap();
        assert_eq!(settings["gateway"], json!(["192.0.2.1/30", "fd00::1/126"]));
        export("tun", true, &mut settings).unwrap();
        assert_eq!(settings["route_address"], json!(["0.0.0.0/0", "::/0"]));
    }

    #[test]
    fn preserves_inline_tls_and_rejects_target_only_options() {
        let mut settings = object(json!({
            "address": "vpn.example", "port": 443, "password": "secret", "minIdleSession": 1,
            "tls": {"enabled":true, "serverName":"vpn.example", "caFile":"ca.pem"}
        }));
        export("anytls", false, &mut settings).unwrap();
        assert_eq!(settings["tls"]["certificate_path"], "ca.pem");
        assert_eq!(settings["min_idle_session"], 1);
        import("anytls", false, &mut settings, true).unwrap();
        assert_eq!(settings["tls"]["caFile"], "ca.pem");

        let mut extension = object(json!({"server": "proxy", "server_port": 22, "key":"key"}));
        import("phobos", false, &mut extension, true).unwrap();
        assert_eq!(extension["address"], "proxy");
        assert!(export("phobos", false, &mut extension).is_err());
        let mut nested = object(json!({"users":[{"uuid":"a", "unknown":true}]}));
        assert!(import("vless", true, &mut nested, true).is_err());
    }
}
