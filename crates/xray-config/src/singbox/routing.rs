//! Ordered routing rules, name servers and log levels shared by the two formats.

use super::{Obj, check_keys, object, rename, unsupported};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv6Addr};
use xray_common::{PortList, Result, XrayError};

pub(super) fn import(root: &mut Obj, strict: bool) -> Result<()> {
    if let Some(route) = root.remove("route") {
        let mut route = object(route, "route")?;
        let mut rules = Vec::new();
        let mut block: Option<String> = None;
        for (i, rule) in array(&mut route, "rules")?.into_iter().enumerate() {
            let result = import_rule(rule, &mut rules, strict, || {
                if let Some(tag) = &block {
                    return Ok(Value::from(tag.as_str()));
                }
                let tag = block_tag(root)?;
                let target = Value::from(tag.as_str());
                block = Some(tag);
                Ok(target)
            });
            if strict && let Err(err) = result {
                return Err(XrayError::Config(format!("route.rules[{i}]: {err}")));
            }
        }
        if let Some(tag) = route.remove("final") {
            let tag = tag.as_str().ok_or_else(|| unsupported("route.final"))?;
            if !tag.is_empty() {
                rules.push(json!({"type":"field", "network":"tcp,udp", "outboundTag":tag}));
            }
        }
        if strict {
            check_keys(&route, &[])?;
        }
        let mut routing = Obj::new();
        routing.insert("rules".into(), Value::Array(rules));
        root.insert("routing".into(), Value::Object(routing));
    }
    if let Some(dns) = root.get_mut("dns").filter(|dns| super::singbox_dns(dns)) {
        *dns = import_dns(object(dns.take(), "dns")?, strict)?;
    }
    if let Some(log) = root.get_mut("log").filter(|log| super::singbox_log(log)) {
        let log = log.take();
        let mut log = object(log, "log")?;
        if strict {
            check_keys(&log, &["level", "disabled"])?;
        }
        let level = match log.remove("disabled") {
            Some(Value::Bool(true)) => "none",
            None | Some(Value::Bool(false)) => match log.remove("level") {
                None => "info",
                Some(Value::String(level)) => match level.to_ascii_lowercase().as_str() {
                    "info" => "info",
                    "warn" | "warning" => "warning",
                    "debug" => "debug",
                    "error" => "error",
                    "none" | "disabled" => "none",
                    "trace" if !strict => "debug",
                    "fatal" | "panic" if !strict => "error",
                    _ if !strict => "warning",
                    _ => return Err(unsupported("log.level")),
                },
                _ => return Err(unsupported("log.level")),
            },
            _ => return Err(unsupported("log.disabled")),
        };
        root.insert("log".into(), json!({"loglevel":level}));
    }
    Ok(())
}

pub(super) fn export(root: &mut Obj) -> Result<()> {
    if let Some(routing) = root.remove("routing") {
        let mut routing = object(routing, "routing")?;
        if let Some(strategy) = routing.remove("domainStrategy")
            && !strategy
                .as_str()
                .is_some_and(|s| s.eq_ignore_ascii_case("AsIs"))
        {
            return Err(unsupported("routing.domainStrategy"));
        }
        let mut rules = array(&mut routing, "rules")?;
        check_keys(&routing, &[])?;
        for (i, rule) in rules.iter_mut().enumerate() {
            *rule = export_rule(rule.take())
                .map_err(|err| XrayError::Config(format!("routing.rules[{i}]: {err}")))?;
        }
        if let Some(Value::Object(last)) = rules.last_mut()
            && last.len() == 2
            && let Some(nets) = last.get("network").and_then(Value::as_array)
            && nets.iter().any(|v| v == "tcp")
            && nets.iter().any(|v| v == "udp")
            && let Some(tag) = last.remove("outbound")
        {
            routing.insert("final".into(), tag);
            rules.pop();
        }
        if !rules.is_empty() {
            routing.insert("rules".into(), Value::Array(rules));
        }
        root.insert("route".into(), Value::Object(routing));
    }
    if let Some(dns) = root.remove("dns") {
        root.insert("dns".into(), export_dns(object(dns, "dns")?)?);
    }
    if let Some(log) = root.get_mut("log") {
        let fields = log.as_object_mut().ok_or_else(|| unsupported("log"))?;
        rename(fields, "logLevel", "loglevel")?;
        if fields.get("access").is_some_and(|v| v == "none") {
            fields.remove("access");
        }
        check_keys(fields, &["loglevel"])?;
        let level = fields
            .remove("loglevel")
            .unwrap_or_else(|| "warning".into());
        let level = level.as_str().ok_or_else(|| unsupported("log.loglevel"))?;
        *log = match level.to_ascii_lowercase().as_str() {
            "none" => json!({"disabled":true}),
            "warning" | "warn" | "" => json!({"level":"warn"}),
            s @ ("info" | "debug" | "error") => json!({"level":s}),
            _ => return Err(unsupported("log.loglevel")),
        };
    }
    Ok(())
}

fn array(obj: &mut Obj, key: &str) -> Result<Vec<Value>> {
    match obj.remove(key) {
        Some(Value::Array(values)) => Ok(values),
        None => Ok(Vec::new()),
        _ => Err(unsupported(key)),
    }
}

fn list(obj: &mut Obj, key: &str, split: bool) -> Vec<Value> {
    match obj.remove(key) {
        Some(Value::Array(items)) => items,
        Some(Value::String(s)) if split && s.contains(',') => {
            s.split(',').map(|s| Value::from(s.trim())).collect()
        }
        Some(item) => vec![item],
        None => Vec::new(),
    }
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unsupported(key))
}

fn unique_tag(items: &[Value], base: &str) -> String {
    let mut tag = base.to_owned();
    let mut suffix = 0;
    while items.iter().any(|item| item["tag"] == tag) {
        suffix += 1;
        tag = format!("{base}-{suffix}");
    }
    tag
}

fn block_tag(root: &mut Obj) -> Result<String> {
    let outbounds = root
        .entry("outbounds")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| unsupported("outbounds"))?;
    if outbounds.iter().any(|ob| {
        ob["tag"] == "block"
            && ob["protocol"] == "blackhole"
            && ob
                .get("settings")
                .is_none_or(|v| v.as_object().is_some_and(Obj::is_empty))
    }) {
        return Ok("block".into());
    }
    let tag = unique_tag(outbounds, "block");
    outbounds.push(json!({"protocol":"blackhole", "tag":tag, "settings":{}}));
    Ok(tag)
}

const DOMAINS: [(&str, &str); 4] = [
    ("domain", "full:"),
    ("domain_suffix", "domain:"),
    ("domain_keyword", "keyword:"),
    ("domain_regex", "regexp:"),
];

const PORTS: [(&str, &str, &str); 2] = [
    ("port", "port_range", "port"),
    ("source_port", "source_port_range", "sourcePort"),
];

// Xray ANDs IP with domain. Accept the two disjoint clauses we emit below.
fn logical_and(mut src: Obj) -> Result<Obj> {
    let clauses = array(&mut src, "rules")?;
    if src.remove("mode").as_ref().is_none_or(|v| v != "and") {
        return Err(unsupported("logical rule"));
    }
    check_keys(&src, &[])?;
    let [a, b]: [Value; 2] = clauses
        .try_into()
        .map_err(|_| unsupported("logical rule"))?;
    let mut fields = object(a, "logical rule")?;
    let mut ips = object(b, "logical rule")?;
    if fields.contains_key("ip_cidr") {
        std::mem::swap(&mut fields, &mut ips);
    }
    let ip = ips
        .remove("ip_cidr")
        .ok_or_else(|| unsupported("logical rule"))?;
    check_keys(&ips, &[])?;
    if fields.insert("ip_cidr".into(), ip).is_some() {
        return Err(unsupported("logical rule"));
    }
    Ok(fields)
}

fn import_rule(
    value: Value,
    rules: &mut Vec<Value>,
    strict: bool,
    reject: impl FnOnce() -> Result<Value>,
) -> Result<()> {
    let mut src = object(value, "rule")?;
    let target = match src.remove("action") {
        Some(action) if action == "reject" => None,
        Some(action) if action != "route" => return Err(unsupported("action")),
        _ => {
            let tag = src
                .remove("outbound")
                .ok_or_else(|| unsupported("outbound"))?;
            text(&tag, "outbound")?;
            Some(tag)
        }
    };
    if let Some(invert) = src.remove("invert")
        && invert != false
    {
        return Err(unsupported("invert"));
    }
    let kind = src.remove("type");
    let mut rule = Obj::new();
    let logical = kind.as_ref().is_some_and(|v| v == "logical");
    if logical {
        src = logical_and(src)?;
    } else if kind.as_ref().is_some_and(|v| v != "default") {
        return Err(unsupported("type"));
    }
    let mut domains = Vec::new();
    for (key, prefix) in DOMAINS {
        for value in list(&mut src, key, false) {
            let s = text(&value, key)?;
            let pattern = match key {
                // A leading dot excludes the apex, unlike Xray's domain: matcher.
                "domain_suffix" if s.starts_with('.') => format!("regexp:{}$", regex::escape(s)),
                "domain_keyword" if !s.contains(':') => {
                    domains.push(value);
                    continue;
                }
                _ => format!("{prefix}{s}"),
            };
            domains.push(Value::String(pattern));
        }
    }
    for (port, range, native) in PORTS {
        let mut ports = String::new();
        for item in list(&mut src, port, false) {
            let value = match item {
                Value::Number(n) => n.to_string(),
                Value::String(s) => s,
                _ => return Err(unsupported(port)),
            };
            value.parse::<PortList>()?;
            if !ports.is_empty() {
                ports.push(',');
            }
            ports.push_str(&value);
        }
        for item in list(&mut src, range, false) {
            let (lo, hi) = text(&item, range)?
                .split_once(':')
                .ok_or_else(|| unsupported(range))?;
            let lo = if lo.is_empty() { "0" } else { lo };
            let hi = if hi.is_empty() { "65535" } else { hi };
            let value = format!("{lo}-{hi}");
            value.parse::<PortList>()?;
            if !ports.is_empty() {
                ports.push(',');
            }
            ports.push_str(&value);
        }
        if !ports.is_empty() {
            rule.insert(native.into(), Value::String(ports));
        }
    }
    conditions(&mut src, &mut rule, true)?;
    if strict {
        check_keys(&src, &[])?;
    }
    if rule.is_empty() && domains.is_empty() {
        return Err(unsupported("rule without conditions"));
    }
    rule.insert("type".into(), "field".into());
    rule.insert(
        "outboundTag".into(),
        match target {
            Some(v) => v,
            None => reject()?,
        },
    );
    // In a default sing-box rule the domain and destination IP alternatives are ORed.
    if !domains.is_empty() {
        if !logical && let Some(ip) = rule.remove("ip") {
            let mut ip_rule = rule.clone();
            ip_rule.insert("ip".into(), ip);
            rule.insert("domain".into(), Value::Array(domains));
            rules.push(Value::Object(rule));
            rules.push(Value::Object(ip_rule));
            return Ok(());
        }
        rule.insert("domain".into(), Value::Array(domains));
    }
    rules.push(Value::Object(rule));
    Ok(())
}

fn conditions(src: &mut Obj, dst: &mut Obj, importing: bool) -> Result<()> {
    for (sing, native) in [
        ("ip_cidr", "ip"),
        ("source_ip_cidr", "source"),
        ("inbound", "inboundTag"),
        ("protocol", "protocol"),
        ("network", "network"),
    ] {
        let (from, to) = if importing {
            (sing, native)
        } else {
            (native, sing)
        };
        let mut values = list(src, from, !importing || sing == "network");
        for value in &mut values {
            let s = text(value, from)?;
            if matches!(native, "ip" | "source")
                && s.parse::<IpAddr>().is_err()
                && s.parse::<ipnet::IpNet>().is_err()
            {
                return Err(unsupported(from));
            }
            if native == "network"
                && let Value::String(s) = value
            {
                s.make_ascii_lowercase();
                if !matches!(s.as_str(), "tcp" | "udp") {
                    return Err(unsupported(from));
                }
            }
        }
        if !values.is_empty() {
            dst.insert(to.into(), Value::Array(values));
        }
    }
    Ok(())
}

fn export_rule(value: Value) -> Result<Value> {
    let mut src = object(value, "rule")?;
    if let Some(kind) = src.remove("type")
        && kind != "field"
    {
        return Err(unsupported("type"));
    }
    rename(&mut src, "domains", "domain")?;
    rename(&mut src, "sourceIP", "source")?;
    let tag = src
        .remove("outboundTag")
        .ok_or_else(|| unsupported("outboundTag"))?;
    text(&tag, "outboundTag")?;
    let mut rule = Obj::new();
    let mut has_domains = false;
    for domain in list(&mut src, "domain", true) {
        let s = text(&domain, "domain")?;
        let (key, pattern) = match DOMAINS
            .iter()
            .find_map(|(key, prefix)| s.strip_prefix(prefix).map(|p| (*key, p)))
        {
            Some((_, "")) => return Err(unsupported("domain")),
            Some(pair) => pair,
            None if s.contains(':') => return Err(unsupported("domain pattern")),
            None => ("domain_keyword", s),
        };
        if let Value::Array(items) = rule.entry(key).or_insert_with(|| Value::Array(Vec::new())) {
            items.push(pattern.into());
        }
        has_domains = true;
    }
    for (port, range, native) in PORTS {
        let mut ports = Vec::new();
        let mut ranges = Vec::new();
        for item in list(&mut src, native, false) {
            let parsed: PortList = serde_json::from_value(item).map_err(|_| unsupported(native))?;
            for p in parsed.0 {
                if p.From == p.To {
                    ports.push(p.From.into());
                } else {
                    ranges.push(Value::String(format!("{}:{}", p.From, p.To)));
                }
            }
        }
        if !ports.is_empty() {
            rule.insert(port.into(), Value::Array(ports));
        }
        if !ranges.is_empty() {
            rule.insert(range.into(), Value::Array(ranges));
        }
    }
    conditions(&mut src, &mut rule, false)?;
    check_keys(&src, &[])?;
    if rule.is_empty() {
        return Err(unsupported("rule without conditions"));
    }
    if has_domains && let Some(ip) = rule.remove("ip_cidr") {
        let clauses = vec![Value::Object(rule), json!({"ip_cidr":ip})];
        rule = Obj::new();
        rule.insert("type".into(), "logical".into());
        rule.insert("mode".into(), "and".into());
        rule.insert("rules".into(), Value::Array(clauses));
    }
    rule.insert("outbound".into(), tag);
    Ok(Value::Object(rule))
}

fn import_dns(mut dns: Obj, strict: bool) -> Result<Value> {
    let mut out = Obj::new();
    if let Some(disabled) = dns.remove("disable_cache") {
        if !disabled.is_boolean() {
            return Err(unsupported("dns.disable_cache"));
        }
        out.insert("disableCache".into(), disabled);
    }
    if let Some(strategy) = dns.remove("strategy") {
        match strategy.as_str() {
            Some("ipv4_only") => {
                out.insert("queryStrategy".into(), "UseIPv4".into());
            }
            Some("ipv6_only") => {
                out.insert("queryStrategy".into(), "UseIPv6".into());
            }
            Some("") => (),
            _ if strict => return Err(unsupported("dns.strategy")),
            _ => (),
        }
    }
    let default = dns.remove("final");
    let default = match &default {
        None => None,
        Some(Value::String(tag)) => (!tag.is_empty()).then_some(tag.as_str()),
        _ => return Err(unsupported("dns.final")),
    };
    let mut found = false;
    let mut servers = array(&mut dns, "servers")?;
    // Native DNS uses the system resolver to bootstrap a DNS server hostname.
    // Other explicit bootstrap policies cannot be represented.
    for i in 0..servers.len() {
        if let Some(resolver) = servers[i].get("domain_resolver")
            && servers
                .iter()
                .any(|s| s["type"] == "local" && s.get("tag") == Some(resolver))
            && let Some(server) = servers[i].as_object_mut()
        {
            server.remove("domain_resolver");
        }
    }
    for (i, server) in servers.iter_mut().enumerate() {
        let selected = default.is_some() && server.get("tag").and_then(Value::as_str) == default;
        found |= selected;
        match import_server(server.take(), default.is_some() && !selected, strict) {
            Ok(s) => *server = s,
            Err(err) if strict => {
                return Err(XrayError::Config(format!("dns.servers[{i}]: {err}")));
            }
            Err(_) => (),
        }
    }
    if strict {
        check_keys(&dns, &[])?;
        if default.is_some() && !found {
            return Err(unsupported("dns.final"));
        }
    }
    if !strict {
        servers.retain(|s| !s.is_null());
    }
    if !servers.is_empty() {
        out.insert("servers".into(), Value::Array(servers));
    }
    Ok(Value::Object(out))
}

fn import_server(server: Value, skip: bool, strict: bool) -> Result<Value> {
    let mut src = object(server, "dns.server")?;
    let mut dst = Obj::new();
    if let Some(tag) = src.remove("tag")
        && tag != ""
    {
        text(&tag, "dns.server.tag")?;
        dst.insert("id".into(), tag);
    }
    if skip {
        dst.insert("skipFallback".into(), true.into());
    }
    let address = match src.remove("type") {
        None => {
            let legacy = src
                .remove("address")
                .ok_or_else(|| unsupported("address"))?;
            match text(&legacy, "address")? {
                "local" => "localhost".into(),
                "rcode://success" if !strict => "localhost".into(),
                s if strict => {
                    parse_server(s, None)?;
                    legacy
                }
                _ => legacy,
            }
        }
        Some(kind) if kind == "local" => "localhost".into(),
        Some(kind) => {
            let kind = text(&kind, "dns.server.type")?;
            if !matches!(kind, "udp" | "tcp" | "https" | "quic") {
                return Err(unsupported("dns.server.type"));
            }
            let server = src.remove("server").ok_or_else(|| unsupported("server"))?;
            let host = text(&server, "server")?;
            if host.parse::<IpAddr>().is_err()
                && (host.contains([':', '/', '?', '#', '@']) || host.contains(char::is_whitespace))
            {
                return Err(unsupported("dns.server.server"));
            }
            if let Some(port) = src.remove("server_port") {
                dns_port(&port)?;
                dst.insert("port".into(), port);
            }
            if kind == "udp" && !matches!(host, "localhost" | "fakedns") {
                server
            } else {
                let mut address = if host.parse::<Ipv6Addr>().is_ok() {
                    format!("{kind}://[{host}]")
                } else {
                    format!("{kind}://{host}")
                };
                if kind == "https" {
                    let path = src.remove("path");
                    let path = path
                        .as_ref()
                        .map(|p| text(p, "path"))
                        .transpose()?
                        .unwrap_or("/dns-query");
                    if !path.starts_with('/') || path.contains(['?', '#']) {
                        return Err(unsupported("dns.server.path"));
                    }
                    address.push_str(path);
                }
                Value::String(address)
            }
        }
    };
    if strict {
        check_keys(&src, &[])?;
    }
    if dst.is_empty() {
        Ok(address)
    } else {
        dst.insert("address".into(), address);
        Ok(Value::Object(dst))
    }
}

fn dns_port(port: &Value) -> Result<u16> {
    port.as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n != 0)
        .ok_or_else(|| unsupported("dns.server.port"))
}

fn parse_server(address: &str, port: Option<u16>) -> Result<Value> {
    if address.eq_ignore_ascii_case("localhost") {
        return if port.is_none() {
            Ok(json!({"type":"local"}))
        } else {
            Err(unsupported("dns.server.port"))
        };
    }
    if address.eq_ignore_ascii_case("fakedns") || address.starts_with("env:") {
        return Err(unsupported("dns.server.address"));
    }
    let (kind, endpoint) = address.split_once("://").unwrap_or(("udp", address));
    if !matches!(kind, "udp" | "tcp" | "https" | "quic") {
        return Err(unsupported("dns.server.address"));
    }
    let url = if endpoint.parse::<Ipv6Addr>().is_ok() {
        reqwest::Url::parse(&format!("{kind}://[{endpoint}]"))
    } else {
        reqwest::Url::parse(&format!("{kind}://{endpoint}"))
    }
    .map_err(|_| unsupported("dns.server.address"))?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || (kind != "https" && !url.path().is_empty())
    {
        return Err(unsupported("dns.server.address"));
    }
    let host = url
        .host_str()
        .ok_or_else(|| unsupported("dns.server.address"))?;
    let mut server = json!({"type":kind, "server":host.trim_matches(['[', ']'])});
    if let Some(p) = url.port().or(port) {
        if p == 0 || port.is_some_and(|n| n != p) {
            return Err(unsupported("dns.server.port"));
        }
        server["server_port"] = p.into();
    }
    if kind == "https" {
        server["path"] = url.path().into();
    }
    Ok(server)
}

fn needs_resolver(server: &Value) -> bool {
    server["server"]
        .as_str()
        .is_some_and(|s| s.parse::<IpAddr>().is_err())
}

fn bootstrap(servers: &mut Vec<Value>) {
    if !servers.iter().any(needs_resolver) {
        return;
    }
    let local = servers.iter().position(|s| s["type"] == "local");
    let tag = match local.and_then(|i| servers[i].get("tag")) {
        Some(tag) => tag.clone(),
        None => {
            let tag = unique_tag(servers, "bootstrap");
            if let Some(i) = local {
                servers[i]["tag"] = Value::from(tag.as_str());
            } else {
                servers.push(json!({"type":"local","tag":tag}));
            }
            Value::String(tag)
        }
    };
    for server in servers.iter_mut().filter(|s| needs_resolver(s)) {
        server["domain_resolver"] = tag.clone();
    }
}

fn export_dns(mut dns: Obj) -> Result<Value> {
    check_keys(&dns, &["disableCache", "queryStrategy", "servers"])?;
    rename(&mut dns, "disableCache", "disable_cache")?;
    if let Some(strategy) = dns.remove("queryStrategy") {
        let s = text(&strategy, "dns.queryStrategy")?;
        match s.to_ascii_lowercase().as_str() {
            "useipv4" | "useip4" => {
                dns.insert("strategy".into(), "ipv4_only".into());
            }
            "useipv6" | "useip6" => {
                dns.insert("strategy".into(), "ipv6_only".into());
            }
            "useip" => (),
            _ => return Err(unsupported("dns.queryStrategy")),
        }
    }
    let mut servers = array(&mut dns, "servers")?;
    let mut skipped = false;
    let mut selected = None;
    let mut count = 0;
    for (i, server) in servers.iter_mut().enumerate() {
        let mut fields = match server.take() {
            address @ Value::String(_) => Obj::from_iter([("address".into(), address)]),
            other => object(other, "dns.server")?,
        };
        let address = fields
            .remove("address")
            .ok_or_else(|| unsupported("dns.server.address"))?;
        let port = fields.remove("port").as_ref().map(dns_port).transpose()?;
        *server = parse_server(text(&address, "dns.server.address")?, port)?;
        if let Some(tag) = fields.remove("id") {
            text(&tag, "dns.server.id")?;
            server["tag"] = tag;
        }
        match fields.remove("skipFallback") {
            Some(Value::Bool(true)) => skipped = true,
            None | Some(Value::Bool(false)) => {
                count += 1;
                selected = Some(i);
            }
            _ => return Err(unsupported("dns.server.skipFallback")),
        }
        check_keys(&fields, &[])?;
    }
    if skipped {
        let tag = selected
            .filter(|_| count == 1)
            .and_then(|i| servers[i].get("tag"))
            .ok_or_else(|| unsupported("dns.server.skipFallback"))?;
        dns.insert("final".into(), tag.clone());
    }
    if !servers.is_empty() {
        bootstrap(&mut servers);
        dns.insert("servers".into(), Value::Array(servers));
    }
    Ok(Value::Object(dns))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_preserves_alternatives_order_and_non_block_tag() {
        let mut root = json!({
            "outbounds":[{"tag":"block","protocol":"freedom"}],
            "route":{"rules":[
                {"domain_suffix":"example.net", "ip_cidr":"192.0.2.0/24", "port":443,
                 "port_range":[":80","9000:"], "inbound":"proxy", "action":"reject"},
                {"protocol":"dns", "action":"reject"}
            ], "final":"block"}
        });
        import(root.as_object_mut().unwrap(), true).unwrap();
        let rules = &root["routing"]["rules"];
        assert_eq!(rules[0]["domain"], json!(["domain:example.net"]));
        assert_eq!(rules[1]["ip"], json!(["192.0.2.0/24"]));
        assert_eq!(rules[1]["port"], "443,0-80,9000-65535");
        assert_eq!(rules[1]["inboundTag"], json!(["proxy"]));
        assert_eq!(rules[2]["outboundTag"], root["outbounds"][1]["tag"]);
        assert_ne!(rules[0]["outboundTag"], "block");
        assert_eq!(rules[3]["outboundTag"], "block");
        export(root.as_object_mut().unwrap()).unwrap();
        assert_eq!(root["route"]["final"], "block");
        assert_eq!(
            root["route"]["rules"][0]["port_range"],
            json!(["0:80", "9000:65535"])
        );
    }

    #[test]
    fn domain_and_ip_stay_conjunctive() {
        let mut root = json!({"routing":{"rules":[{
            "type":"field", "domain":["full:example.net", "regexp:^a{1,3}$"],
            "ip":["2001:db8::/32"], "sourcePort":"20-30", "outboundTag":"proxy"
        }]}});
        let original = root.clone();
        export(root.as_object_mut().unwrap()).unwrap();
        assert_eq!(root["route"]["rules"][0]["mode"], "and");
        import(root.as_object_mut().unwrap(), true).unwrap();
        assert_eq!(root, original);
    }

    #[test]
    fn dns_preserves_transport_port_tags_and_default() {
        let mut root = json!({"dns":{"servers":[
            {"address":"local", "tag":"host"},
            {"type":"https", "server":"2001:db8::1", "server_port":8443, "tag":"remote"}
        ], "final":"remote", "disable_cache":true, "strategy":"ipv6_only"}});
        import(root.as_object_mut().unwrap(), true).unwrap();
        assert_eq!(root["dns"]["servers"][0]["skipFallback"], true);
        assert_eq!(
            root["dns"]["servers"][1]["address"],
            "https://[2001:db8::1]/dns-query"
        );
        export(root.as_object_mut().unwrap()).unwrap();
        assert_eq!(root["dns"]["final"], "remote");
        assert_eq!(root["dns"]["servers"][1]["server_port"], 8443);
        assert_eq!(root["dns"]["servers"][1]["server"], "2001:db8::1");
        assert_eq!(root["dns"]["strategy"], "ipv6_only");
    }

    #[test]
    fn hostnames_use_the_existing_local_resolver_without_overwriting_tags() {
        let mut root = json!({"dns":{"servers":[
            {"address":"https://dns.example/dns-query","id":"bootstrap"}, "localhost"
        ]}});
        export(root.as_object_mut().unwrap()).unwrap();
        let servers = &root["dns"]["servers"];
        assert_ne!(servers[1]["tag"], "bootstrap");
        assert_eq!(servers[0]["domain_resolver"], servers[1]["tag"]);
        import(root.as_object_mut().unwrap(), true).unwrap();
        assert_eq!(
            root["dns"]["servers"][0]["address"],
            "https://dns.example/dns-query"
        );
    }

    #[test]
    fn disabled_logging_takes_precedence_over_threshold() {
        let mut root = json!({"log":{"disabled":true,"level":"info"}});
        import(root.as_object_mut().unwrap(), true).unwrap();
        assert_eq!(root["log"]["loglevel"], "none");
        export(root.as_object_mut().unwrap()).unwrap();
        assert_eq!(root["log"], json!({"disabled":true}));
    }

    #[test]
    fn strict_conversion_rejects_unrepresentable_conditions() {
        let mut root =
            json!({"route":{"rules":[{"port":80, "rule_set":"private", "outbound":"p"}]}});
        assert!(import(root.as_object_mut().unwrap(), true).is_err());
        let mut root = json!({"routing":{"rules":[{"domain":["geosite:cn"], "outboundTag":"p"}]}});
        assert!(export(root.as_object_mut().unwrap()).is_err());
    }
}
