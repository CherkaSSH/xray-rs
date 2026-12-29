use super::{Obj, check_keys, object, rename, take_object, unsupported};
use serde_json::{Value, json};
use xray_common::{Result, XrayError};

fn enabled(fields: &mut Obj, key: &str, strict: bool) -> Result<Option<Obj>> {
    let mut options = take_object(fields, key)?;
    match options.remove("enabled") {
        Some(Value::Bool(true)) => Ok(Some(options)),
        None | Some(Value::Bool(false)) if !strict || options.is_empty() => Ok(None),
        _ => Err(unsupported(key)),
    }
}

fn select(obj: &mut Obj, allowed: &[&str], strict: bool) -> Result<()> {
    if strict {
        check_keys(obj, allowed)
    } else {
        obj.retain(|key, _| allowed.contains(&key.as_str()));
        Ok(())
    }
}

fn omit_false(obj: &mut Obj, key: &str) {
    if obj.get(key).is_some_and(|v| v == false) {
        obj.remove(key);
    }
}

fn name(obj: &mut Obj, key: &str) -> Result<String> {
    match obj.remove(key) {
        None => Ok(String::new()),
        Some(Value::String(mut s)) => {
            s.make_ascii_lowercase();
            Ok(s)
        }
        _ => Err(unsupported(key)),
    }
}

pub(super) fn import(fields: &mut Obj, inbound: bool, strict: bool) -> Result<Obj> {
    let mut stream = Obj::new();
    if let Some(transport) = fields.remove("transport") {
        let mut tr = object(transport, "transport")?;
        let kind = name(&mut tr, "type")?;
        let network = match kind.as_str() {
            "" | "tcp" | "raw" => {
                if strict {
                    check_keys(&tr, &[])?;
                }
                "raw"
            }
            "ws" | "websocket" | "httpupgrade" => {
                let ws = kind != "httpupgrade";
                if ws {
                    import_early_data(&mut tr, strict)?;
                } else if strict && early_data(&tr).is_some() {
                    return Err(unsupported("transport.path?ed"));
                }
                select(&mut tr, &["host", "path", "headers"], strict)?;
                if let Some(Value::Object(headers)) = tr.get_mut("headers") {
                    for value in headers.values_mut() {
                        if let Value::Array(values) = value {
                            if values.len() != 1 {
                                return Err(unsupported("transport.headers"));
                            }
                            *value = values.swap_remove(0);
                        }
                    }
                }
                let (key, network) = if ws {
                    ("wsSettings", "ws")
                } else {
                    ("httpupgradeSettings", "httpupgrade")
                };
                stream.insert(key.into(), tr.into());
                network
            }
            "grpc" => {
                select(
                    &mut tr,
                    &[
                        "service_name",
                        "idle_timeout",
                        "ping_timeout",
                        "permit_without_stream",
                    ],
                    strict,
                )?;
                rename(&mut tr, "service_name", "serviceName")?;
                rename(&mut tr, "ping_timeout", "health_check_timeout")?;
                for key in ["idle_timeout", "health_check_timeout"] {
                    if let Err(err) = import_duration(&mut tr, key, 1_000_000_000) {
                        if strict {
                            return Err(err);
                        }
                        tr.remove(key);
                    }
                }
                stream.insert("grpcSettings".into(), tr.into());
                "grpc"
            }
            _ if !strict => &kind,
            _ => return Err(unsupported("transport.type")),
        };
        stream.insert("network".into(), network.into());
    }
    if let Some(tls) = enabled(fields, "tls", strict)? {
        import_tls(&mut stream, tls, inbound, strict)?;
        stream.entry("network").or_insert_with(|| "raw".into());
    }
    if let Some(tag) = fields.remove("detour") {
        if inbound && strict {
            return Err(unsupported("inbound.detour"));
        }
        if !inbound {
            let mut socket = Obj::new();
            socket.insert("dialerProxy".into(), tag);
            stream.insert("sockopt".into(), socket.into());
        }
    }
    Ok(stream)
}

pub(super) fn export(mut stream: Obj, inbound: bool) -> Result<Obj> {
    let mut fields = Obj::new();
    rename(&mut stream, "method", "network")?;
    let network = name(&mut stream, "network")?;
    let transport = match network.as_str() {
        "" | "raw" | "tcp" => {
            rename(&mut stream, "tcpSettings", "rawSettings")?;
            let mut raw = take_object(&mut stream, "rawSettings")?;
            omit_false(&mut raw, "acceptProxyProtocol");
            let mut header = take_object(&mut raw, "header")?;
            if !matches!(name(&mut header, "type")?.as_str(), "" | "none") {
                return Err(unsupported("rawSettings.header.type"));
            }
            check_keys(&header, &[])?;
            check_keys(&raw, &[])?;
            None
        }
        "ws" | "websocket" => {
            let mut ws = take_object(&mut stream, "wsSettings")?;
            omit_false(&mut ws, "acceptProxyProtocol");
            check_keys(&ws, &["path", "headers", "host"])?;
            if let Some(host) = ws.remove("host").filter(|h| h != "") {
                let mut headers = take_object(&mut ws, "headers")?;
                if headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
                    return Err(unsupported("wsSettings.host and headers.Host"));
                }
                headers.insert("Host".into(), host);
                ws.insert("headers".into(), headers.into());
            }
            export_early_data(&mut ws)?;
            Some(("ws", ws))
        }
        "httpupgrade" => {
            let mut upgrade = take_object(&mut stream, "httpupgradeSettings")?;
            omit_false(&mut upgrade, "acceptProxyProtocol");
            check_keys(&upgrade, &["path", "host", "headers"])?;
            if early_data(&upgrade).is_some() {
                return Err(unsupported("httpupgradeSettings.path?ed"));
            }
            Some(("httpupgrade", upgrade))
        }
        "grpc" => {
            let mut grpc = take_object(&mut stream, "grpcSettings")?;
            omit_false(&mut grpc, "multiMode");
            rename(&mut grpc, "idleTimeout", "idle_timeout")?;
            rename(&mut grpc, "healthCheckTimeout", "health_check_timeout")?;
            rename(&mut grpc, "permitWithoutStream", "permit_without_stream")?;
            check_keys(
                &grpc,
                &[
                    "serviceName",
                    "idle_timeout",
                    "health_check_timeout",
                    "permit_without_stream",
                ],
            )?;
            rename(&mut grpc, "serviceName", "service_name")?;
            rename(&mut grpc, "health_check_timeout", "ping_timeout")?;
            for key in ["idle_timeout", "ping_timeout"] {
                if let Some(timeout) = grpc.get_mut(key) {
                    let seconds = timeout.as_u64().ok_or_else(|| unsupported(key))?;
                    *timeout = format!("{seconds}s").into();
                }
            }
            Some(("grpc", grpc))
        }
        _ => return Err(unsupported("streamSettings.network")),
    };
    if let Some((kind, mut transport)) = transport {
        transport.insert("type".into(), kind.into());
        fields.insert("transport".into(), transport.into());
    }
    match name(&mut stream, "security")?.as_str() {
        "" | "none" => {}
        security @ ("tls" | "reality") => {
            let reality = security == "reality";
            let key = if reality {
                "realitySettings"
            } else {
                "tlsSettings"
            };
            let settings = take_object(&mut stream, key)?;
            fields.insert("tls".into(), export_tls(settings, inbound, reality)?.into());
        }
        _ => return Err(unsupported("streamSettings.security")),
    }
    let mut socket = take_object(&mut stream, "sockopt")?;
    if !inbound && let Some(tag) = socket.remove("dialerProxy") {
        fields.insert("detour".into(), tag);
    }
    check_keys(&socket, &[])?;
    check_keys(&stream, &[])?;
    Ok(fields)
}

fn import_tls(stream: &mut Obj, mut tls: Obj, inbound: bool, strict: bool) -> Result<()> {
    let reality = enabled(&mut tls, "reality", strict)?;
    let mut fingerprint = None;
    if !inbound {
        if let Some(mut utls) = enabled(&mut tls, "utls", strict)? {
            if strict {
                check_keys(&utls, &["fingerprint"])?;
            }
            let fp = name(&mut utls, "fingerprint")?;
            // sing-box maps its retired Chrome presets to the current Chrome profile.
            fingerprint = Some(match fp.as_str() {
                ""
                | "chrome_psk"
                | "chrome_psk_shuffle"
                | "chrome_padding_psk_shuffle"
                | "chrome_pq"
                | "chrome_pq_psk" => "chrome".to_owned(),
                _ => fp,
            });
        }
        if tls.get("insecure").is_some_and(|v| v == true) {
            return Err(XrayError::Config(
                "tls.insecure is unsupported: allowInsecure has been removed".into(),
            ));
        }
        omit_false(&mut tls, "disable_sni");
    }
    let (security, key, mut settings) = if let Some(reality) = reality {
        omit_false(&mut tls, "insecure");
        select(&mut tls, &["server_name"], strict)?;
        let settings = import_reality(reality, tls.remove("server_name"), inbound, strict)?;
        ("reality", "realitySettings", settings)
    } else {
        ("tls", "tlsSettings", import_cert_tls(tls, inbound, strict)?)
    };
    if let Some(fp) = fingerprint {
        settings.insert("fingerprint".into(), fp.into());
    }
    stream.insert("security".into(), security.into());
    stream.insert(key.into(), settings.into());
    Ok(())
}

fn import_reality(
    mut reality: Obj,
    sni: Option<Value>,
    inbound: bool,
    strict: bool,
) -> Result<Obj> {
    if !inbound {
        select(&mut reality, &["public_key", "short_id"], strict)?;
        rename(&mut reality, "public_key", "publicKey")?;
        rename(&mut reality, "short_id", "shortId")?;
        if let Some(sni) = sni {
            reality.insert("serverName".into(), sni);
        }
        return Ok(reality);
    }

    select(
        &mut reality,
        &[
            "handshake",
            "private_key",
            "short_id",
            "max_time_difference",
        ],
        strict,
    )?;
    let handshake = take_object(&mut reality, "handshake")?;
    if strict {
        check_keys(&handshake, &["server", "server_port"])?;
    }
    let host = handshake
        .get("server")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unsupported("reality.handshake.server"))?;
    let port = handshake
        .get("server_port")
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| unsupported("reality.handshake.server_port"))?;
    let dest = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    reality.insert("dest".into(), dest.into());
    reality.insert(
        "serverNames".into(),
        Value::Array(vec![sni.unwrap_or_else(|| "".into())]),
    );
    // An empty sing-box list permits only the all-zero ID, not arbitrary IDs.
    let ids = match reality.remove("short_id") {
        Some(Value::Array(ids)) if !ids.is_empty() => ids,
        Some(id @ Value::String(_)) => vec![id],
        None | Some(Value::Array(_)) => vec!["".into()],
        _ => return Err(unsupported("reality.short_id")),
    };
    reality.insert("shortIds".into(), Value::Array(ids));
    rename(&mut reality, "private_key", "privateKey")?;
    import_duration(&mut reality, "max_time_difference", 1_000_000)?;
    rename(&mut reality, "max_time_difference", "maxTimeDiff")?;
    Ok(reality)
}

fn import_cert_tls(mut tls: Obj, inbound: bool, strict: bool) -> Result<Obj> {
    let mut cert = Obj::new();
    for (src, dst) in [
        ("certificate_path", "certificateFile"),
        ("certificate", "certificate"),
        ("key_path", "keyFile"),
        ("key", "key"),
    ] {
        if (inbound || !src.starts_with("key"))
            && let Some(value) = tls.remove(src)
        {
            cert.insert(dst.into(), value);
        }
    }
    select(
        &mut tls,
        &[
            "server_name",
            "alpn",
            "min_version",
            "max_version",
            "cipher_suites",
            "curve_preferences",
            "insecure",
        ],
        strict,
    )?;
    rename(&mut tls, "server_name", "serverName")?;
    rename(&mut tls, "min_version", "minVersion")?;
    rename(&mut tls, "max_version", "maxVersion")?;
    rename(&mut tls, "curve_preferences", "curvePreferences")?;
    if inbound && tls.contains_key("insecure") {
        return Err(unsupported("inbound.tls.insecure"));
    }
    rename(&mut tls, "insecure", "allowInsecure")?;
    if let Some(suites) = tls.remove("cipher_suites") {
        let suites: Vec<String> =
            serde_json::from_value(suites).map_err(|_| unsupported("tls.cipher_suites"))?;
        tls.insert("cipherSuites".into(), suites.join(":").into());
    }
    if !cert.is_empty() || (inbound && strict) {
        check_certificate(&cert, inbound)?;
        if !inbound {
            // sing-box replaces rather than extends the trusted root pool.
            cert.insert("usage".into(), "verify".into());
            tls.insert("disableSystemRoot".into(), true.into());
        }
        tls.insert("certificates".into(), Value::Array(vec![cert.into()]));
    }
    Ok(tls)
}

fn check_certificate(cert: &Obj, inbound: bool) -> Result<()> {
    if cert.contains_key("certificate") == cert.contains_key("certificateFile")
        || (inbound && cert.contains_key("key") == cert.contains_key("keyFile"))
        || (!inbound && (cert.contains_key("key") || cert.contains_key("keyFile")))
    {
        return Err(unsupported("tls.certificates"));
    }
    Ok(())
}

fn single(value: Option<Value>, key: &str) -> Result<Value> {
    match value {
        Some(Value::Array(mut list)) if list.len() == 1 => Ok(list.swap_remove(0)),
        _ => Err(unsupported(key)),
    }
}

fn export_tls(mut settings: Obj, inbound: bool, reality: bool) -> Result<Obj> {
    let mut tls = Obj::new();
    if !inbound {
        let fp = name(&mut settings, "fingerprint")?;
        if reality || !fp.is_empty() {
            let fingerprint = match fp.as_str() {
                "" => "chrome",
                "chrome" | "firefox" | "safari" | "ios" | "android" | "edge" | "360" | "qq"
                | "random" | "randomized" => &fp,
                _ => return Err(unsupported("fingerprint")),
            };
            tls.insert(
                "utls".into(),
                json!({"enabled": true, "fingerprint": fingerprint}),
            );
        }
    }
    if reality {
        let options = export_reality(settings, &mut tls, inbound)?;
        tls.insert("reality".into(), options.into());
    } else {
        export_cert_tls(settings, &mut tls, inbound)?;
    }
    tls.insert("enabled".into(), true.into());
    Ok(tls)
}

fn export_reality(mut settings: Obj, tls: &mut Obj, inbound: bool) -> Result<Obj> {
    omit_false(&mut settings, "show");
    if inbound {
        rename(&mut settings, "target", "dest")?;
        rename(&mut settings, "shortIDs", "shortIds")?;
        if settings.get("xver").is_some_and(|v| v == 0) {
            settings.remove("xver");
        }
        if settings.get("type").is_some_and(|v| v == "tcp") {
            settings.remove("type");
        }
        check_keys(
            &settings,
            &[
                "dest",
                "serverNames",
                "privateKey",
                "shortIds",
                "maxTimeDiff",
            ],
        )?;
        let sni = single(
            settings.remove("serverNames"),
            "realitySettings.serverNames",
        )?;
        tls.insert("server_name".into(), sni);
        let dest = match settings.remove("dest") {
            Some(Value::String(s)) => s,
            Some(Value::Number(n)) => n.to_string(),
            _ => return Err(unsupported("realitySettings.dest")),
        };
        let (host, port) = dest.rsplit_once(':').unwrap_or(("localhost", &dest));
        if host.is_empty() || host.starts_with(['/', '@']) {
            return Err(unsupported("realitySettings.dest"));
        }
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port = port
            .parse::<u16>()
            .map_err(|_| unsupported("realitySettings.dest"))?;
        settings.insert(
            "handshake".into(),
            json!({"server": host, "server_port": port}),
        );
        rename(&mut settings, "shortIds", "short_id")?;
        rename(&mut settings, "privateKey", "private_key")?;
        if let Some(diff) = settings.remove("maxTimeDiff") {
            let ms = diff
                .as_u64()
                .filter(|v| *v <= i64::MAX as u64 / 1_000_000)
                .ok_or_else(|| unsupported("realitySettings.maxTimeDiff"))?;
            settings.insert("max_time_difference".into(), format!("{ms}ms").into());
        }
    } else {
        rename(&mut settings, "password", "publicKey")?;
        rename(&mut settings, "shortID", "shortId")?;
        if settings.get("spiderX").is_some_and(|v| v == "" || v == "/") {
            settings.remove("spiderX");
        }
        check_keys(&settings, &["serverName", "publicKey", "shortId"])?;
        if let Some(sni) = settings.remove("serverName") {
            tls.insert("server_name".into(), sni);
        }
        rename(&mut settings, "publicKey", "public_key")?;
        rename(&mut settings, "shortId", "short_id")?;
    }
    settings.insert("enabled".into(), true.into());
    Ok(settings)
}

fn export_cert_tls(mut settings: Obj, tls: &mut Obj, inbound: bool) -> Result<()> {
    if let Some(certs) = settings.remove("certificates") {
        let mut cert = object(
            single(Some(certs), "tlsSettings.certificates")?,
            "certificate",
        )?;
        check_keys(
            &cert,
            &["certificateFile", "keyFile", "certificate", "key", "usage"],
        )?;
        check_certificate(&cert, inbound)?;
        let usage = name(&mut cert, "usage")?;
        if inbound {
            if !matches!(usage.as_str(), "" | "encipherment") {
                return Err(unsupported("certificates.usage"));
            }
        } else if usage != "verify"
            || settings.remove("disableSystemRoot") != Some(Value::Bool(true))
        {
            return Err(unsupported("tlsSettings.certificates"));
        }
        rename(&mut cert, "certificateFile", "certificate_path")?;
        rename(&mut cert, "keyFile", "key_path")?;
        tls.extend(cert);
    } else if inbound {
        return Err(unsupported("tlsSettings.certificates"));
    }
    check_keys(
        &settings,
        &[
            "serverName",
            "alpn",
            "minVersion",
            "maxVersion",
            "curvePreferences",
            "cipherSuites",
            "allowInsecure",
        ],
    )?;
    if settings.get("allowInsecure").is_some_and(|v| v != false) {
        return Err(unsupported("tlsSettings.allowInsecure"));
    }
    if inbound {
        settings.remove("allowInsecure");
    }
    rename(&mut settings, "allowInsecure", "insecure")?;
    rename(&mut settings, "serverName", "server_name")?;
    rename(&mut settings, "minVersion", "min_version")?;
    rename(&mut settings, "maxVersion", "max_version")?;
    rename(&mut settings, "curvePreferences", "curve_preferences")?;
    for key in ["alpn", "curve_preferences"] {
        if let Some(Value::String(s)) = settings.get(key) {
            let values = s.split(',').map(|s| Value::from(s.trim())).collect();
            settings.insert(key.into(), Value::Array(values));
        }
    }
    if let Some(value) = settings.remove("cipherSuites") {
        let s = value
            .as_str()
            .ok_or_else(|| unsupported("tlsSettings.cipherSuites"))?;
        let values = s
            .split(':')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(Value::from)
            .collect();
        settings.insert("cipher_suites".into(), Value::Array(values));
    }
    tls.extend(settings);
    Ok(())
}

fn import_duration(obj: &mut Obj, key: &str, unit: i64) -> Result<()> {
    if let Some(value) = obj.get_mut(key) {
        let crate::Duration(nanos) =
            serde_json::from_value(value.take()).map_err(|_| unsupported(key))?;
        if nanos < 0 || nanos % unit != 0 {
            return Err(unsupported(key));
        }
        *value = (nanos / unit).into();
    }
    Ok(())
}

const WS_HEADER: &str = "Sec-WebSocket-Protocol";

fn early_data(obj: &Obj) -> Option<&str> {
    let (_, query) = obj.get("path")?.as_str()?.split_once('?')?;
    query.split('&').find_map(|s| s.strip_prefix("ed="))
}

fn import_early_data(ws: &mut Obj, strict: bool) -> Result<()> {
    let header = name(ws, "early_data_header_name")?;
    let limit = match ws.remove("max_early_data") {
        None => 0,
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| unsupported("transport.max_early_data"))?,
    };
    if early_data(ws).is_some() && strict {
        return Err(unsupported("transport.path?ed"));
    }
    if limit == 0 {
        return Ok(());
    }
    if !header.eq_ignore_ascii_case(WS_HEADER) {
        return if strict {
            Err(unsupported("transport.early_data_header_name"))
        } else {
            Ok(())
        };
    }
    let Value::String(path) = ws.entry("path").or_insert_with(|| "/".into()) else {
        return Err(unsupported("transport.path"));
    };
    path.push(if path.contains('?') { '&' } else { '?' });
    path.push_str(&format!("ed={limit}"));
    Ok(())
}

fn export_early_data(ws: &mut Obj) -> Result<()> {
    let Some(value) = early_data(ws) else {
        return Ok(());
    };
    let limit = value
        .parse::<u32>()
        .map_err(|_| unsupported("wsSettings.path?ed"))?;
    let Some(Value::String(path)) = ws.get_mut("path") else {
        return Ok(());
    };
    if let Some((base, query)) = path.split_once('?') {
        let rest = query
            .split('&')
            .filter(|p| !p.starts_with("ed="))
            .collect::<Vec<_>>();
        if rest.is_empty() {
            path.truncate(base.len());
        } else {
            *path = format!("{base}?{}", rest.join("&"));
        }
    }
    if limit != 0 {
        ws.insert("max_early_data".into(), limit.into());
        ws.insert("early_data_header_name".into(), WS_HEADER.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_host_and_early_data_survive_tls_round_trip() {
        let stream = json!({
            "network":"ws",
            "wsSettings":{"host":"site.test","path":"/a?ed=2048","headers":{"X-One":"1"}},
            "security":"tls",
            "tlsSettings":{"alpn":["http/1.1"],"serverName":"site.test","fingerprint":"firefox"},
            "sockopt":{"dialerProxy":"upstream"}
        });
        let mut fields = export(object(stream, "stream").unwrap(), false).unwrap();
        assert_eq!(fields["transport"]["path"], "/a");
        assert_eq!(fields["transport"]["headers"]["Host"], "site.test");
        assert_eq!(fields["transport"]["early_data_header_name"], WS_HEADER);
        assert_eq!(fields["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(fields["detour"], "upstream");
        fields.insert("server".into(), "test".into());
        let parsed = import(&mut fields, false, true).unwrap();
        assert_eq!(parsed["wsSettings"]["path"], "/a?ed=2048");
        assert_eq!(parsed["wsSettings"]["headers"]["X-One"], "1");
        assert_eq!(parsed["tlsSettings"]["serverName"], "site.test");
        assert_eq!(parsed["sockopt"]["dialerProxy"], "upstream");
        assert_eq!(Value::Object(fields), json!({"server":"test"}));
    }

    #[test]
    fn reality_server_uses_one_sni_and_bracketed_ipv6_destination() {
        let tls = json!({
            "enabled":true, "server_name":"site.test",
            "reality":{"enabled":true, "handshake":{"server":"2001:db8::1","server_port":443},
                "private_key":"UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc",
                "short_id":["","ab"],"max_time_difference":"1m"}
        });
        let mut fields = Obj::new();
        fields.insert("tls".into(), tls);
        let mut stream = import(&mut fields, true, true).unwrap();
        assert_eq!(stream["realitySettings"]["dest"], "[2001:db8::1]:443");
        assert_eq!(stream["realitySettings"]["maxTimeDiff"], 60_000);
        let converted = export(stream.clone(), true).unwrap();
        assert_eq!(
            converted["tls"]["reality"]["handshake"]["server"],
            "2001:db8::1"
        );
        assert_eq!(converted["tls"]["reality"]["short_id"], json!(["", "ab"]));
        stream["realitySettings"]["serverNames"] = json!(["site.test", "another.test"]);
        assert!(export(stream, true).is_err());
    }

    #[test]
    fn grpc_reality_client_converts_aliases_and_timeouts() {
        let stream = json!({
            "network":"grpc", "grpcSettings":{"serviceName":"tun", "idleTimeout":30},
            "security":"reality", "realitySettings":{
                "password":"jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
                "shortID":"ab","serverName":"site.test"
            }
        });
        let mut fields = export(object(stream, "stream").unwrap(), false).unwrap();
        assert_eq!(fields["transport"]["idle_timeout"], "30s");
        assert_eq!(fields["tls"]["utls"]["enabled"], true);
        assert_eq!(fields["tls"]["reality"]["short_id"], "ab");
        let parsed = import(&mut fields, false, true).unwrap();
        assert_eq!(parsed["grpcSettings"]["idle_timeout"], 30);
        assert_eq!(parsed["realitySettings"]["serverName"], "site.test");
        assert!(parsed["realitySettings"]["publicKey"].is_string());
    }

    #[test]
    fn reject_settings_without_equivalents() {
        for stream in [
            json!({"finalmask":{"tcpmasks":[]}}),
            json!({"network":"grpc","grpcSettings":{"multiMode":true}}),
            json!({"sockopt":{"dialerProxy":"chain","mark":10}}),
            json!({"network":"tcp","tcpSettings":{"header":{"type":"http"}}}),
        ] {
            assert!(export(object(stream, "stream").unwrap(), false).is_err());
        }
        for fields in [
            json!({"tls":{"enabled":true,"insecure":true}}),
            json!({"transport":{"type":"grpc","idle_timeout":"500ms"}}),
            json!({"transport":{"type":"ws","max_early_data":2048}}),
        ] {
            assert!(import(&mut object(fields, "fields").unwrap(), false, true).is_err());
        }
    }

    #[test]
    fn inbound_cert_pair_cannot_be_flattened_with_a_second_identity() {
        let mut fields = object(
            json!({"tls":{"enabled":true,
            "certificate_path":"cert.pem","key_path":"key.pem"}}),
            "fields",
        )
        .unwrap();
        let mut stream = import(&mut fields, true, true).unwrap();
        assert_eq!(
            stream["tlsSettings"]["certificates"][0]["keyFile"],
            "key.pem"
        );
        let certs = stream["tlsSettings"]["certificates"]
            .as_array_mut()
            .unwrap();
        certs.push(json!({"keyFile":"another.key","certificateFile":"another.crt"}));
        assert!(export(stream, true).is_err());
    }
}
