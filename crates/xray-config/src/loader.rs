use crate::Config;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes as HyperBytes;
use serde::{
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    forward_to_deserialize_any,
};
use serde_json::{Map, Value};
use std::{
    cell::RefCell,
    collections::HashMap,
    fmt, fs,
    io::{self, Read},
    path::{Path, PathBuf},
    rc::Rc,
    sync::LazyLock,
    time::Duration,
};
use tokio::io::AsyncReadExt;
use xray_common::{Result as XResult, XrayError};

/// Read explicit files first, followed by supported config files in lexical order.
pub fn load_config(files: &[PathBuf], confdir: Option<&Path>) -> XResult<Config> {
    load_config_with_format(files, confdir, "auto")
}

/// Load configuration files using an optional explicit format (`auto`, `json`,
/// `jsonc`, `yaml`, `yml`, `toml`, `protobuf` or `pb`). Explicit formats apply
/// to every input file, matching the CLI `-format` flag.
pub fn load_config_with_format(
    files: &[PathBuf],
    confdir: Option<&Path>,
    format: &str,
) -> XResult<Config> {
    let requested = RequestedFormat::parse(format)?;
    let mut extra = Vec::new();
    if let Some(dir) = confdir {
        for entry in fs::read_dir(dir).map_err(|e| file_error(dir, e))? {
            let entry = entry.map_err(|e| file_error(dir, e))?;
            let path = entry.path();
            if !entry.file_type()?.is_dir()
                && let Some(ext) = path.extension().and_then(|e| e.to_str())
                && requested.matches_extension(ext)
            {
                extra.push(path);
            }
        }
        extra.sort_unstable();
    }
    if files.is_empty()
        && extra.is_empty()
        && confdir.is_none()
        && let Some(path) = [
            "config.json",
            "config.jsonc",
            "config.toml",
            "config.yaml",
            "config.yml",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
    {
        extra.push(path);
    }
    let paths: Vec<&PathBuf> = files.iter().chain(&extra).collect();
    if paths.is_empty() {
        return Err(XrayError::Config("no configuration files found".into()));
    }
    let has_protobuf = paths
        .iter()
        .any(|path| requested.for_path(path) == Format::Protobuf);
    if has_protobuf && paths.len() != 1 {
        return Err(XrayError::Config(
            "Only one protobuf config file is allowed".into(),
        ));
    }
    let strict = std::env::var("xray.json.strict")
        .or_else(|_| std::env::var("XRAY_JSON_STRICT"))
        .is_ok_and(|v| v == "true");
    let mut merged = read_config(paths[0], strict, requested)?;
    for path in paths.into_iter().skip(1) {
        let next = read_config(path, strict, requested)?;
        let tail = path.to_string_lossy().to_ascii_lowercase().contains("tail");
        merge(&mut merged, next, tail);
    }
    merged.apply_defaults();
    merged.validate()?;
    Ok(merged)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestedFormat {
    Auto,
    Json,
    Yaml,
    Toml,
    Protobuf,
}

impl RequestedFormat {
    fn parse(format: &str) -> XResult<Self> {
        match format.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "json" | "jsonc" => Ok(Self::Json),
            "yaml" | "yml" => Ok(Self::Yaml),
            "toml" => Ok(Self::Toml),
            "protobuf" | "pb" => Ok(Self::Protobuf),
            other => Err(XrayError::Config(format!(
                "unsupported config format: {other}"
            ))),
        }
    }

    fn matches_extension(self, ext: &str) -> bool {
        let ext = ext.to_ascii_lowercase();
        match self {
            Self::Auto => matches!(
                ext.as_str(),
                "json" | "jsonc" | "yaml" | "yml" | "toml" | "pb" | "protobuf"
            ),
            Self::Json => matches!(ext.as_str(), "json" | "jsonc"),
            Self::Yaml => matches!(ext.as_str(), "yaml" | "yml"),
            Self::Toml => ext == "toml",
            Self::Protobuf => matches!(ext.as_str(), "pb" | "protobuf"),
        }
    }

    fn for_path(self, path: &Path) -> Format {
        match self {
            Self::Json => Format::Json,
            Self::Yaml => Format::Yaml,
            Self::Toml => Format::Toml,
            Self::Protobuf => Format::Protobuf,
            Self::Auto => {
                if path == Path::new("stdin:") || path == Path::new("-") {
                    return Format::Json;
                }
                match path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .map(|ext| ext.to_ascii_lowercase())
                    .as_deref()
                {
                    Some("yaml" | "yml") => Format::Yaml,
                    Some("toml") => Format::Toml,
                    Some("pb" | "protobuf") => Format::Protobuf,
                    _ => Format::Json,
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Yaml,
    Toml,
    Protobuf,
}

fn file_error(path: &Path, error: impl std::fmt::Display) -> XrayError {
    XrayError::Config(format!("{}: {error}", path.display()))
}

fn read_config(path: &Path, strict: bool, requested: RequestedFormat) -> XResult<Config> {
    let mut data = if path == Path::new("stdin:") || path == Path::new("-") {
        let mut bytes = Vec::new();
        io::stdin().lock().read_to_end(&mut bytes)?;
        bytes
    } else {
        fs::read(path).map_err(|e| file_error(path, e))?
    };
    let format = requested.for_path(path);
    match format {
        Format::Json => {
            if !strict {
                clean_jsonc(&mut data);
            }
            if let Ok(val) = serde_json::from_slice::<Value>(&data)
                && crate::singbox::is_singbox_json(&val)
            {
                let translated = crate::singbox::translate_if_singbox(val)
                    .map_err(|e| file_error(path, e))?;
                return serde_json::from_value::<Config>(translated)
                    .map_err(|e| file_error(path, e));
            }
            serde_json::from_slice::<Config>(&data).map_err(|e| file_error(path, e))
        }
        #[cfg(feature = "extra-formats")]
        Format::Yaml | Format::Toml => {
            let value = parse_document(data, format)
                .and_then(crate::singbox::translate_if_singbox)
                .map_err(|e| file_error(path, e))?;
            serde_json::from_value(value).map_err(|e| file_error(path, e))
        }
        #[cfg(feature = "extra-formats")]
        Format::Protobuf => decode_protobuf_config(&data).map_err(|e| file_error(path, e)),
        #[cfg(not(feature = "extra-formats"))]
        Format::Yaml | Format::Toml | Format::Protobuf => Err(file_error(
            path,
            "config format disabled in minimal router build (use JSON)",
        )),
    }
}

/// Decode a document for conversion, retaining explicitly set fields and
/// avoiding serde defaults that aren't part of the input dialect.
#[cfg(feature = "extra-formats")]
pub fn decode_document(data: Vec<u8>, source: &str, format: &str) -> XResult<Value> {
    parse_document(data, RequestedFormat::parse(format)?.for_path(Path::new(source)))
}

#[cfg(feature = "extra-formats")]
fn parse_document(mut data: Vec<u8>, format: Format) -> XResult<Value> {
    let invalid = |e: String| XrayError::Config(e);
    match format {
        Format::Json => {
            clean_jsonc(&mut data);
            serde_json::from_slice(&data).map_err(|e| invalid(e.to_string()))
        }
        Format::Yaml => serde_yaml_ng::from_slice(&data).map_err(|e| invalid(e.to_string())),
        Format::Toml => {
            let text = std::str::from_utf8(&data).map_err(|e| invalid(e.to_string()))?;
            let parsed: toml::Value = toml::from_str(text).map_err(|e| invalid(e.to_string()))?;
            serde_json::to_value(parsed).map_err(|e| invalid(e.to_string()))
        }
        Format::Protobuf => {
            let config = decode_protobuf_config(&data)?;
            let mut value = serde_json::to_value(&config).map_err(|e| invalid(e.to_string()))?;
            // Empty sections like stats enable an app even without any fields.
            if let Some(root) = value.as_object_mut() {
                root.retain(|_, v| !v.is_null());
                if config.Env.is_empty() { root.remove("env"); }
                for name in ["inbounds", "outbounds", "routing", "dns"] {
                    if let Some(section) = root.get_mut(name) {
                        *section = pb::prune_json(section.take());
                    }
                }
            }
            Ok(value)
        }
    }
}

/// Encode a converted text document using the selected serialization.
#[cfg(feature = "extra-formats")]
pub fn encode_document(value: &Value, format: &str) -> XResult<String> {
    match RequestedFormat::parse(format)? {
        RequestedFormat::Yaml => serde_yaml_ng::to_string(value).map_err(|e| XrayError::Config(e.to_string())),
        RequestedFormat::Toml => toml::to_string_pretty(value).map_err(|e| XrayError::Config(e.to_string())),
        RequestedFormat::Json => serde_json::to_string_pretty(value).map_err(|e| XrayError::Config(e.to_string())),
        _ => Err(XrayError::Config("expected a text config format".into())),
    }
}

/// Encode a JSON/YAML/TOML-derived [`Config`] into a real `xray.core.Config`
/// protobuf message.
#[cfg(feature = "extra-formats")]
pub fn encode_protobuf_config(cfg: &Config) -> XResult<Vec<u8>> {
    pb::encode_config(cfg)
}

/// Decode a real `xray.core.Config` protobuf message into the JSON-shaped
/// [`Config`].
#[cfg(feature = "extra-formats")]
pub fn decode_protobuf_config(bytes: &[u8]) -> XResult<Config> {
    pb::decode_config(bytes)
}

/// Encode an [`InboundDetourConfig`] as a protobuf `xray.core.InboundHandlerConfig`.
#[cfg(feature = "extra-formats")]
pub fn encode_inbound_handler_pb(
    cfg: &crate::InboundDetourConfig,
    protocol: &str,
    only_tags: bool,
) -> XResult<Vec<u8>> {
    pb::encode_inbound_handler_bytes(cfg, protocol, only_tags)
}

/// Decode a protobuf `xray.core.InboundHandlerConfig` into [`InboundDetourConfig`].
#[cfg(feature = "extra-formats")]
pub fn decode_inbound_handler_pb(bytes: &[u8]) -> XResult<crate::InboundDetourConfig> {
    pb::decode_inbound_handler_bytes(bytes)
}

/// Encode an [`OutboundDetourConfig`] as a protobuf `xray.core.OutboundHandlerConfig`
/// (preserving raw gRPC `SenderConfig` fields without `convert` migration).
#[cfg(feature = "extra-formats")]
pub fn encode_outbound_handler_pb(cfg: &crate::OutboundDetourConfig) -> XResult<Vec<u8>> {
    pb::encode_outbound_handler_bytes(cfg)
}

/// Decode a protobuf `xray.core.OutboundHandlerConfig` into [`OutboundDetourConfig`].
#[cfg(feature = "extra-formats")]
pub fn decode_outbound_handler_pb(bytes: &[u8]) -> XResult<crate::OutboundDetourConfig> {
    pb::decode_outbound_handler_bytes(bytes)
}

/// Encode a [`StreamConfig`] as a protobuf `xray.transport.internet.StreamConfig`.
#[cfg(feature = "extra-formats")]
pub fn encode_stream_config_pb(stream: &crate::StreamConfig) -> XResult<Vec<u8>> {
    pb::encode_stream_config_bytes(stream)
}

/// Decode a protobuf `xray.transport.internet.StreamConfig` into [`StreamConfig`].
#[cfg(feature = "extra-formats")]
pub fn decode_stream_config_pb(bytes: &[u8]) -> XResult<crate::StreamConfig> {
    pb::decode_stream_config_bytes(bytes)
}

/// Encode inbound proxy settings as a `(type_url, protobuf_bytes)` pair.
#[cfg(feature = "extra-formats")]
pub fn encode_inbound_proxy_pb(protocol: &str, settings: &Value) -> XResult<(String, Vec<u8>)> {
    pb::encode_inbound_proxy_bytes(protocol, settings)
}

/// Encode outbound proxy settings as a `(type_url, protobuf_bytes)` pair.
#[cfg(feature = "extra-formats")]
pub fn encode_outbound_proxy_pb(protocol: &str, settings: &Value) -> XResult<(String, Vec<u8>)> {
    pb::encode_outbound_proxy_bytes(protocol, settings)
}

/// Decode a `(type_url, protobuf_bytes)` proxy settings message into `(protocol, json_settings)`.
#[cfg(feature = "extra-formats")]
pub fn decode_proxy_settings_pb(type_url: &str, value: &[u8]) -> XResult<(String, Value)> {
    pb::decode_proxy_settings_bytes(type_url, value)
}

fn http_unix_to_canonical(target: &str) -> String {
    let raw = target.strip_prefix("http+unix://").unwrap_or(target);
    if let Some(index) = raw.find(".sock/") {
        let split = index + ".sock".len();
        return format!("{}:{}", &raw[..split], &raw[split..]);
    }
    raw.to_owned()
}

async fn is_unix_http_source(source: &str) -> bool {
    if source.is_empty() {
        return false;
    }
    if source.starts_with('@') {
        return true;
    }
    if !source.starts_with('/') {
        return false;
    }
    if source.contains(":/") {
        return true;
    }
    tokio::fs::metadata(source).await.ok().is_some_and(|meta| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;
            meta.file_type().is_socket()
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            false
        }
    })
}

async fn fetch_http(url: &str) -> XResult<Vec<u8>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| XrayError::Protocol(format!("failed to dial to {url}: {e}")))?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|e| XrayError::Protocol(format!("failed to dial to {url}: {e}")))?;
    if response.status().as_u16() != 200 {
        return Err(XrayError::Protocol(format!(
            "unexpected HTTP status code: {}",
            response.status().as_u16()
        )));
    }
    Ok(response
        .bytes()
        .await
        .map_err(|e| XrayError::Protocol(format!("failed to read HTTP response: {e}")))?
        .to_vec())
}

#[cfg(unix)]
async fn connect_unix_socket(socket: &str) -> XResult<tokio::net::UnixStream> {
    if let Some(rest) = socket.strip_prefix('@') {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            #[cfg(target_os = "android")]
            use std::os::android::net::SocketAddrExt;
            #[cfg(target_os = "linux")]
            use std::os::linux::net::SocketAddrExt;
            let mut bytes = rest.as_bytes().to_vec();
            if bytes.first() == Some(&b'@') {
                bytes.remove(0);
                const MAX_ABSTRACT: usize = 107;
                if bytes.len() > MAX_ABSTRACT {
                    return Err(XrayError::Config(
                        "abstract Unix socket name too long".into(),
                    ));
                }
                bytes.resize(MAX_ABSTRACT, 0);
            }
            if bytes.is_empty() {
                return Err(XrayError::Config("empty abstract Unix socket name".into()));
            }
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(&bytes)?;
            let stream = tokio::net::UnixStream::connect_addr(&addr.into()).await?;
            return Ok(stream);
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = rest;
            return Err(XrayError::Unsupported(
                "abstract Unix sockets on this platform".into(),
            ));
        }
    }
    Ok(tokio::net::UnixStream::connect(socket).await?)
}

async fn fetch_unix_http(target: &str) -> XResult<Vec<u8>> {
    #[cfg(not(unix))]
    {
        let _ = target;
        return Err(XrayError::Unsupported(
            "Unix sockets on this platform".into(),
        ));
    }
    #[cfg(unix)]
    {
        let (socket, path) = match target.find(":/") {
            Some(index) => (&target[..index], &target[index + 1..]),
            None => (target, "/"),
        };
        let path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        let stream = connect_unix_socket(socket).await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                .await
                .map_err(|e| XrayError::Protocol(format!("failed to dial to {target}: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let request = hyper::Request::builder()
            .method(hyper::Method::GET)
            .uri(&path)
            .header(hyper::header::HOST, "localhost")
            .header(hyper::header::CONNECTION, "close")
            .body(Full::new(HyperBytes::new()))
            .map_err(|e| XrayError::Protocol(format!("invalid Unix HTTP request: {e}")))?;
        let response = tokio::time::timeout(Duration::from_secs(30), sender.send_request(request))
            .await
            .map_err(|_| XrayError::Timeout)?
            .map_err(|e| XrayError::Protocol(format!("failed to dial to {target}: {e}")))?;
        if response.status() != hyper::StatusCode::OK {
            return Err(XrayError::Protocol(format!(
                "unexpected HTTP status code: {}",
                response.status().as_u16()
            )));
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| XrayError::Protocol(format!("failed to read HTTP response: {e}")))?
            .to_bytes();
        Ok(body.to_vec())
    }
}

/// Read raw configuration bytes from stdin, local files, HTTP(S), or a Unix
/// socket HTTP endpoint (`http+unix://`, `/path.sock[:/api]`, `@abstract[:/api]`).
pub async fn read_config_async(source: &str) -> XResult<Vec<u8>> {
    if source == "stdin:" || source == "-" {
        let mut data = Vec::new();
        tokio::io::stdin().read_to_end(&mut data).await?;
        return Ok(data);
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        return fetch_http(source).await;
    }
    let unix_target = if source.starts_with("http+unix://") {
        Some(http_unix_to_canonical(source))
    } else if is_unix_http_source(source).await {
        Some(source.to_owned())
    } else {
        None
    };
    if let Some(target) = unix_target {
        return fetch_unix_http(&target).await;
    }
    tokio::fs::read(source)
        .await
        .map_err(|e| XrayError::Config(format!("{source}: {e}")))
}

fn merge(base: &mut Config, other: Config, tail: bool) {
    // Sections are replaced wholesale except for the root environment and handlers.
    macro_rules! replace_sections {
        ($($field:ident),*) => { $(if other.$field.is_some() { base.$field = other.$field; })* };
    }
    replace_sections!(
        LogConfig,
        RouterConfig,
        DNSConfig,
        Transport,
        Policy,
        API,
        Metrics,
        Stats,
        Reverse,
        FakeDNS,
        Observatory,
        BurstObservatory,
        Version,
        Geodata,
        Experimental
    );
    base.Env.extend(other.Env);
    for inbound in other.InboundConfigs {
        if let Some(old) = base
            .InboundConfigs
            .iter_mut()
            .find(|item| item.Tag == inbound.Tag)
        {
            *old = inbound;
        } else {
            base.InboundConfigs.push(inbound);
        }
    }
    // Prepends form a batch: unlike tail appends, a new tag isn't visible to
    // later replacements in this file. Empty tags participate in matching too.
    let mut prepend = Vec::new();
    for outbound in other.OutboundConfigs {
        if let Some(old) = base
            .OutboundConfigs
            .iter_mut()
            .find(|item| item.Tag == outbound.Tag)
        {
            *old = outbound;
        } else if tail {
            base.OutboundConfigs.push(outbound);
        } else {
            prepend.push(outbound);
        }
    }
    if !prepend.is_empty() {
        prepend.append(&mut base.OutboundConfigs);
        base.OutboundConfigs = prepend;
    }
}

/// Remove comments and trailing commas while preserving byte offsets for diagnostics.
pub fn strip_jsonc(input: &str) -> String {
    let mut data = input.as_bytes().to_vec();
    clean_jsonc(&mut data);
    String::from_utf8(data)
        .expect("JSONC cleanup only replaces complete UTF-8 characters with spaces")
}

fn clean_jsonc(data: &mut [u8]) {
    let mut i = 0;
    let mut comma = None;
    let mut previous = None;
    while i < data.len() {
        let ch = data[i];
        match ch {
            b' ' | b'\n' | b'\r' | b'\t' => {
                i += 1;
                continue;
            }
            b'#' | b'/' if ch == b'#' || data.get(i + 1) == Some(&b'/') => {
                while i < data.len() && !matches!(data[i], b'\n' | b'\r') {
                    data[i] = b' ';
                    i += 1;
                }
                continue;
            }
            b'/' if data.get(i + 1) == Some(&b'*') => {
                let start = i;
                i += 2;
                while i + 1 < data.len() && !(data[i] == b'*' && data[i + 1] == b'/') {
                    i += 1;
                }
                // Leave an unterminated comment visible to serde_json.
                if i + 1 >= data.len() {
                    return;
                }
                i += 2;
                for b in &mut data[start..i] {
                    if !matches!(*b, b'\n' | b'\r') {
                        *b = b' ';
                    }
                }
                continue;
            }
            b'"' => {
                i += 1;
                while i < data.len() && data[i] != b'"' {
                    i += if data[i] == b'\\' { 2 } else { 1 };
                }
            }
            b']' | b'}' => {
                if let Some(at) = comma {
                    data[at] = b' ';
                }
            }
            _ => (),
        }
        comma = (ch == b',' && !matches!(previous, Some(b'[' | b'{' | b','))).then_some(i);
        previous = Some(ch);
        i += 1;
    }
}

/// Canonical JSON field names from the Xray v26.12.22 config schema. Go's
/// `encoding/json` matches object keys to struct fields case-insensitively;
/// this table maps any casing of a known key to the exact spelling serde
/// expects while leaving unknown keys untouched.
const SCHEMA_KEYS: &[&str] = &[
    // Root and inbound/outbound wrappers
    "inbounds",
    "outbounds",
    "dns",
    "routing",
    "policy",
    "metrics",
    "api",
    "fakeDns",
    "observatory",
    "burstObservatory",
    "stats",
    "log",
    "env",
    "version",
    "geodata",
    "reverse",
    "transport",
    "tag",
    "listen",
    "port",
    "protocol",
    "settings",
    "streamSettings",
    "sniffing",
    "sendThrough",
    "proxySettings",
    "mux",
    "targetStrategy",
    "transportLayer",
    "enabled",
    "destOverride",
    "routeOnly",
    "metadataOnly",
    "domainsExcluded",
    "ipsExcluded",
    "concurrency",
    "xudpConcurrency",
    "xudpProxyUDP443",
    // App sections
    "access",
    "error",
    "logLevel",
    "dnsLog",
    "maskAddress",
    "min",
    "max",
    "url",
    "file",
    "cron",
    "outbound",
    "assets",
    "services",
    "levels",
    "system",
    "handshake",
    "connIdle",
    "uplinkOnly",
    "downlinkOnly",
    "bufferSize",
    "statsUserUplink",
    "statsUserDownlink",
    "statsUserOnline",
    "statsInboundUplink",
    "statsInboundDownlink",
    "statsOutboundUplink",
    "statsOutboundDownlink",
    "ipPool",
    "poolSize",
    "servers",
    "script",
    "hosts",
    "clientIP",
    "queryStrategy",
    "disableCache",
    "serveStale",
    "serveExpiredTTL",
    "disableFallback",
    "disableFallbackIfMatch",
    "enableParallelQuery",
    "useSystemHosts",
    "id",
    "address",
    "skipFallback",
    "domains",
    "expectedIPs",
    "expectIPs",
    "unexpectedIPs",
    "timeoutMs",
    "finalQuery",
    "domainStrategy",
    "domainMatcher",
    "rules",
    "balancers",
    "type",
    "ruleTag",
    "outboundTag",
    "balancerTag",
    "domain",
    "ip",
    "network",
    "sourceIP",
    "source",
    "sourcePort",
    "user",
    "vlessRoute",
    "inboundTag",
    "attrs",
    "localIP",
    "localPort",
    "process",
    "localOS",
    "webhook",
    "deduplication",
    "selector",
    "strategy",
    "fallbackTag",
    "costs",
    "baselines",
    "expected",
    "maxRTT",
    "tolerance",
    "healthCheck",
    "regexp",
    "match",
    "value",
    "subjectSelector",
    "probeURL",
    "probeInterval",
    "enableConcurrency",
    "pingConfig",
    "destination",
    "connectivity",
    "interval",
    "sampling",
    "timeout",
    "httpMethod",
    // Proxy protocol settings
    "vnext",
    "multiplex",
    "maxInnerConns",
    "xudpMaxInnerConns",
    "maxReuseTimes",
    "xudpMaxReuseTimes",
    "name",
    "alpn",
    "path",
    "dest",
    "xver",
    "users",
    "clients",
    "decryption",
    "fallbacks",
    "flow",
    "testseed",
    "level",
    "email",
    "seed",
    "encryption",
    "testpre",
    "default",
    "disableInsecureEncryption",
    "alterId",
    "security",
    "experiments",
    "password",
    "method",
    "auth",
    "accounts",
    "udp",
    "userLevel",
    "allowTransparent",
    "portMap",
    "allowedNetwork",
    "rewriteNetwork",
    "rewriteAddress",
    "rewritePort",
    "followRedirect",
    "response",
    "customResponseData",
    "redirect",
    "fragment",
    "noise",
    "noises",
    "proxyProtocol",
    "ipsBlocked",
    "firewall",
    "finalRules",
    "packets",
    "length",
    "maxSplit",
    "applyTo",
    "action",
    "blockDelay",
    "reply",
    "nonIPQuery",
    "blockTypes",
    "qType",
    "rCode",
    "noKernelTun",
    "secretKey",
    "peers",
    "mtu",
    "reserved",
    "remoteDNS",
    "workers",
    "publicKey",
    "preSharedKey",
    "endpoint",
    "keepAlive",
    "allowedIPs",
    "jc",
    "jmin",
    "jmax",
    "s1",
    "s2",
    "s3",
    "s4",
    "h1",
    "h2",
    "h3",
    "h4",
    "i1",
    "i2",
    "i3",
    "i4",
    "i5",
    "header_protection_key",
    "content_padding_addition",
    "rekey_after_time",
    "rekey_timeout",
    "reject_after_time",
    "keepalive_timeout",
    "max_handshake_attempts",
    "random_trailers",
    "disable_cookies",
    "relay_key",
    "relay_path",
    "obfs",
    "masking",
    "max_dummy",
    "obfuscate_bytes",
    "media_pt",
    "media_ssrc",
    "media_clock",
    "server_port",
    "storage",
    "tuning",
    "bucket",
    "region",
    "prefix",
    "accessKey",
    "localDir",
    "sessionsDir",
    "pollIntervalMs",
    "writeIntervalMs",
    "idleTimeoutSec",
    "maxFileSizeBytes",
    "desc",
    "guid",
    "gateway",
    "autoSystemRoutingTable",
    "autoOutboundsInterface",
    "autoSystemDnsToGateway",
    "autoSystemWfpBlockLeak",
    // Transport settings
    "tlsSettings",
    "realitySettings",
    "rawSettings",
    "tcpSettings",
    "kcpSettings",
    "wsSettings",
    "grpcSettings",
    "httpupgradeSettings",
    "xhttpSettings",
    "splithttpSettings",
    "sockopt",
    "finalmask",
    "hysteriaSettings",
    "masqueSettings",
    "xdriveSettings",
    "dialerProxy",
    "mark",
    "tcpFastOpen",
    "tcpNoDelay",
    "tproxy",
    "acceptProxyProtocol",
    "tcpKeepAliveInterval",
    "tcpKeepAliveIdle",
    "tcpCongestion",
    "tcpWindowClamp",
    "tcpMaxSeg",
    "penetrate",
    "tcpUserTimeout",
    "v6only",
    "interface",
    "tcpMptcp",
    "customSockopt",
    "addressPortStrategy",
    "happyEyeballs",
    "trustedXForwardedFor",
    "prioritizeIPv6",
    "tryDelayMs",
    "interleave",
    "maxConcurrentTry",
    "system",
    "opt",
    "allowInsecure",
    "certificates",
    "serverName",
    "enableSessionResumption",
    "disableSystemRoot",
    "minVersion",
    "maxVersion",
    "cipherSuites",
    "fingerprint",
    "rejectUnknownSni",
    "curvePreferences",
    "masterKeyLog",
    "pinnedPeerCertSha256",
    "pinnedPeerCertificateChainSha256",
    "verifyPeerCertByName",
    "echServerKeys",
    "echConfigList",
    "echSockopt",
    "useSystemCA",
    "certificateFile",
    "certificate",
    "keyFile",
    "key",
    "usage",
    "ocspStapling",
    "oneTimeLoading",
    "buildChain",
    "show",
    "target",
    "target",
    "serverNames",
    "privateKey",
    "minClientVer",
    "maxClientVer",
    "maxTimeDiff",
    "shortIds",
    "mldsa65Seed",
    "limitFallbackUpload",
    "limitFallbackDownload",
    "shortId",
    "mldsa65Verify",
    "spiderX",
    "spiderY",
    "AfterBytes",
    "BytesPerSec",
    "BurstBytesPerSec",
    "header",
    "request",
    "reason",
    "version",
    "status",
    "tti",
    "uplinkCapacity",
    "downlinkCapacity",
    "cwndMultiplier",
    "maxSendingWindow",
    "congestion",
    "readBufferSize",
    "writeBufferSize",
    "serviceName",
    "multiMode",
    "idle_timeout",
    "health_check_timeout",
    "permit_without_stream",
    "initial_windows_size",
    "user_agent",
    "heartbeatPeriod",
    "host",
    "headers",
    "xPaddingBytes",
    "xPaddingObfsMode",
    "xPaddingKey",
    "xPaddingHeader",
    "xPaddingPlacement",
    "xPaddingMethod",
    "uplinkHTTPMethod",
    "sessionIDPlacement",
    "sessionIDKey",
    "sessionIDTable",
    "sessionIDLength",
    "seqPlacement",
    "seqKey",
    "uplinkDataPlacement",
    "uplinkDataKey",
    "uplinkChunkSize",
    "noGRPCHeader",
    "noSSEHeader",
    "scMaxEachPostBytes",
    "scMinPostsIntervalMs",
    "scMaxBufferedPosts",
    "scStreamUpServerSecs",
    "serverMaxHeaderBytes",
    "xmux",
    "downloadSettings",
    "h2Params",
    "extra",
    "maxConcurrency",
    "maxConnections",
    "cMaxReuseTimes",
    "hMaxRequestTimes",
    "hMaxReusableSecs",
    "hKeepAlivePeriod",
    "auth",
    "udpIdleTimeout",
    "masquerade",
    "dir",
    "rewriteHost",
    "xForwarded",
    "insecure",
    "content",
    "statusCode",
    "user",
    "pass",
    "warp",
    "remoteFolder",
    "service",
    "secrets",
    "segmentBytes",
    "flushIntervalMs",
    "pollIntervalMs",
    "maxPollIntervalMs",
    "sessionTtlSeconds",
    "eagerWindowMs",
    "holeTimeoutMs",
    "template",
    "s3",
    "bucket",
    "pathStyle",
    "tcp",
    "quicParams",
    "debug",
    "bbrProfile",
    "brutalUp",
    "brutalDown",
    "brutalDisableLossCompensation",
    "initStreamReceiveWindow",
    "maxStreamReceiveWindow",
    "initConnectionReceiveWindow",
    "maxConnectionReceiveWindow",
    "maxIdleTimeout",
    "keepAlivePeriod",
    "disablePathMTUDiscovery",
    "disableChromeParrot",
    "disableGSO",
    "maxIncomingStreams",
    "disableStatelessReset",
];

const KEY_ALIASES: &[(&str, &str)] = &[
    ("websocketsettings", "wsSettings"),
    ("mkcpsettings", "kcpSettings"),
    ("idletimeout", "idle_timeout"),
    ("healthchecktimeout", "health_check_timeout"),
    ("permitwithoutstream", "permit_without_stream"),
    ("initialwindowsize", "initial_windows_size"),
    ("useragent", "user_agent"),
    ("headerprotectionkey", "header_protection_key"),
    ("contentpaddingaddition", "content_padding_addition"),
    ("rekeyaftertime", "rekey_after_time"),
    ("rekeytimeout", "rekey_timeout"),
    ("rejectaftertime", "reject_after_time"),
    ("keepalivetimeout", "keepalive_timeout"),
    ("maxhandshakeattempts", "max_handshake_attempts"),
    ("randomtrailers", "random_trailers"),
    ("disablecookies", "disable_cookies"),
    ("relaykey", "relay_key"),
    ("relaypath", "relay_path"),
    ("persistentkeepalive", "keepAlive"),
    ("persistent_keepalive_interval", "keepAlive"),
    ("maxdummy", "max_dummy"),
    ("obfuscatebytes", "obfuscate_bytes"),
    ("mediapt", "media_pt"),
    ("mediassrc", "media_ssrc"),
    ("mediaclock", "media_clock"),
];

static CANONICAL_KEYS: LazyLock<HashMap<String, &'static str>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    for key in SCHEMA_KEYS {
        map.insert(key.to_ascii_lowercase(), *key);
    }
    for (alias, key) in KEY_ALIASES {
        map.insert((*alias).to_string(), *key);
    }
    map
});

const OPAQUE_KEYS: &[&str] = &[
    "env", "hosts", "headers", "attrs", "portmap", "template", "h2params",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CanonZone {
    Normal,
    FinalMask,
    MaskList,
    MaskEntry,
    Opaque,
}

/// Recursively canonicalize known schema keys while leaving user-data maps
/// (`dns.hosts`, `env`, `headers`, `attrs`, `portMap`, `finalmask` mask
/// settings, `template`, `h2Params`) byte-for-byte intact.
pub fn canonicalize_json_keys(value: Value) -> Value {
    canonicalize_value(value, CanonZone::Normal)
}

fn canonicalize_value(value: Value, zone: CanonZone) -> Value {
    match value {
        Value::Object(object) => {
            let mut out = Map::with_capacity(object.len());
            for (key, value) in object {
                let lower = key.to_ascii_lowercase();
                let canonical = CANONICAL_KEYS
                    .get(&lower)
                    .copied()
                    .unwrap_or(key.as_str())
                    .to_string();
                let canonical_lower = canonical.to_ascii_lowercase();
                if OPAQUE_KEYS.contains(&lower.as_str()) {
                    out.insert(canonical, value);
                    continue;
                }
                if zone == CanonZone::MaskEntry && canonical_lower == "settings" {
                    out.insert(canonical, value);
                    continue;
                }
                let child_zone = match (zone, canonical_lower.as_str()) {
                    (CanonZone::Normal, "finalmask") => CanonZone::FinalMask,
                    (CanonZone::FinalMask, "tcp" | "udp") => CanonZone::MaskList,
                    _ => CanonZone::Normal,
                };
                out.insert(canonical, canonicalize_value(value, child_zone));
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            let child_zone = if zone == CanonZone::MaskList {
                CanonZone::MaskEntry
            } else {
                zone
            };
            Value::Array(
                items
                    .into_iter()
                    .map(|item| canonicalize_value(item, child_zone))
                    .collect(),
            )
        }
        other => other,
    }
}

fn canonical_key(raw: String, zone: CanonZone) -> String {
    if zone == CanonZone::Opaque {
        return raw;
    }
    let lower = raw.to_ascii_lowercase();
    CANONICAL_KEYS
        .get(&lower)
        .copied()
        .unwrap_or(raw.as_str())
        .to_string()
}

fn child_zone(zone: CanonZone, canonical_lower: &str) -> CanonZone {
    if zone == CanonZone::Opaque || OPAQUE_KEYS.contains(&canonical_lower) {
        return CanonZone::Opaque;
    }
    if zone == CanonZone::MaskEntry && canonical_lower == "settings" {
        return CanonZone::Opaque;
    }
    match (zone, canonical_lower) {
        (CanonZone::Normal, "finalmask") => CanonZone::FinalMask,
        (CanonZone::FinalMask, "tcp" | "udp") => CanonZone::MaskList,
        _ => CanonZone::Normal,
    }
}

/// Streaming key canonicalizer used by config structs, preserving the inner
/// deserializer's positional diagnostics.
pub(crate) struct Canonicalizer<D> {
    inner: D,
    zone: CanonZone,
    record: Option<Rc<RefCell<Vec<String>>>>,
}

impl<D> Canonicalizer<D> {
    fn new(inner: D, zone: CanonZone, record: Option<Rc<RefCell<Vec<String>>>>) -> Self {
        Self {
            inner,
            zone,
            record,
        }
    }
}

/// Wrap a deserializer for canonical key matching and return the record of
/// top-level canonical keys seen (used to distinguish explicit empty values
/// from omitted legacy aliases).
pub(crate) fn canonical_deserializer<'de, D: serde::Deserializer<'de>>(
    inner: D,
) -> (Canonicalizer<D>, Rc<RefCell<Vec<String>>>) {
    let record = Rc::new(RefCell::new(Vec::new()));
    (
        Canonicalizer::new(inner, CanonZone::Normal, Some(Rc::clone(&record))),
        record,
    )
}

struct CanonicalSeed<S> {
    seed: S,
    zone: CanonZone,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for CanonicalSeed<S> {
    type Value = S::Value;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<S::Value, D::Error> {
        self.seed
            .deserialize(Canonicalizer::new(deserializer, self.zone, None))
    }
}

struct CanonMapAccess<A> {
    inner: A,
    zone: CanonZone,
    pending_zone: CanonZone,
    record: Option<Rc<RefCell<Vec<String>>>>,
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for CanonMapAccess<A> {
    type Error = A::Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        let Some(raw) = self.inner.next_key::<String>()? else {
            return Ok(None);
        };
        let canonical = canonical_key(raw, self.zone);
        if let Some(record) = &self.record {
            record.borrow_mut().push(canonical.clone());
        }
        let lower = canonical.to_ascii_lowercase();
        self.pending_zone = child_zone(self.zone, &lower);
        seed.deserialize(de::value::StringDeserializer::<Self::Error>::new(canonical))
            .map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let zone = self.pending_zone;
        self.inner.next_value_seed(CanonicalSeed { seed, zone })
    }
}

struct CanonSeqAccess<A> {
    inner: A,
    zone: CanonZone,
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for CanonSeqAccess<A> {
    type Error = A::Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        self.inner.next_element_seed(CanonicalSeed {
            seed,
            zone: self.zone,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner.size_hint()
    }
}

struct CanonVisitor<V> {
    visitor: V,
    zone: CanonZone,
    record: Option<Rc<RefCell<Vec<String>>>>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for CanonVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(formatter)
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
        self.visitor.visit_bool(v)
    }

    fn visit_i8<E: de::Error>(self, v: i8) -> Result<Self::Value, E> {
        self.visitor.visit_i8(v)
    }

    fn visit_i16<E: de::Error>(self, v: i16) -> Result<Self::Value, E> {
        self.visitor.visit_i16(v)
    }

    fn visit_i32<E: de::Error>(self, v: i32) -> Result<Self::Value, E> {
        self.visitor.visit_i32(v)
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
        self.visitor.visit_i64(v)
    }

    fn visit_i128<E: de::Error>(self, v: i128) -> Result<Self::Value, E> {
        self.visitor.visit_i128(v)
    }

    fn visit_u8<E: de::Error>(self, v: u8) -> Result<Self::Value, E> {
        self.visitor.visit_u8(v)
    }

    fn visit_u16<E: de::Error>(self, v: u16) -> Result<Self::Value, E> {
        self.visitor.visit_u16(v)
    }

    fn visit_u32<E: de::Error>(self, v: u32) -> Result<Self::Value, E> {
        self.visitor.visit_u32(v)
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
        self.visitor.visit_u64(v)
    }

    fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
        self.visitor.visit_u128(v)
    }

    fn visit_f32<E: de::Error>(self, v: f32) -> Result<Self::Value, E> {
        self.visitor.visit_f32(v)
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Self::Value, E> {
        self.visitor.visit_f64(v)
    }

    fn visit_char<E: de::Error>(self, v: char) -> Result<Self::Value, E> {
        self.visitor.visit_char(v)
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        self.visitor.visit_str(v)
    }

    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
        self.visitor.visit_borrowed_str(v)
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        self.visitor.visit_string(v)
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        self.visitor.visit_bytes(v)
    }

    fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<Self::Value, E> {
        self.visitor.visit_borrowed_bytes(v)
    }

    fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
        self.visitor.visit_byte_buf(v)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.visitor.visit_unit()
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.visitor.visit_none()
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.visitor
            .visit_some(Canonicalizer::new(deserializer, self.zone, None))
    }

    fn visit_newtype_struct<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.visitor
            .visit_newtype_struct(Canonicalizer::new(deserializer, self.zone, None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        let element_zone = if self.zone == CanonZone::MaskList {
            CanonZone::MaskEntry
        } else {
            self.zone
        };
        self.visitor.visit_seq(CanonSeqAccess {
            inner: seq,
            zone: element_zone,
        })
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.visitor.visit_map(CanonMapAccess {
            inner: map,
            zone: self.zone,
            pending_zone: self.zone,
            record: self.record,
        })
    }

    fn visit_enum<A: de::EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        self.visitor.visit_enum(data)
    }
}

struct CanonOptionVisitor<V> {
    visitor: V,
    zone: CanonZone,
    record: Option<Rc<RefCell<Vec<String>>>>,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for CanonOptionVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(formatter)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.visitor.visit_none()
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.visitor.visit_unit()
    }

    fn visit_some<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.visitor
            .visit_some(Canonicalizer::new(deserializer, self.zone, self.record))
    }
}

struct CanonNewtypeVisitor<V> {
    visitor: V,
    zone: CanonZone,
}

impl<'de, V: Visitor<'de>> Visitor<'de> for CanonNewtypeVisitor<V> {
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.visitor.expecting(formatter)
    }

    fn visit_newtype_struct<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        self.visitor
            .visit_newtype_struct(Canonicalizer::new(deserializer, self.zone, None))
    }
}

impl<'de, D: serde::Deserializer<'de>> serde::Deserializer<'de> for Canonicalizer<D> {
    type Error = D::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_any(CanonVisitor {
            visitor,
            zone: self.zone,
            record: self.record,
        })
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_option(CanonOptionVisitor {
            visitor,
            zone: self.zone,
            record: self.record,
        })
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.deserialize_newtype_struct(
            name,
            CanonNewtypeVisitor {
                visitor,
                zone: self.zone,
            },
        )
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct enum identifier
        ignored_any
    }
}

/// Conversion between the JSON-shaped config model and the real Xray-core
/// protobuf messages defined by the upstream `.proto` files.
#[cfg(feature = "extra-formats")]
mod pb {
    use super::{Config, canonicalize_json_keys};
    use crate::schema as cfg;
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    };
    use prost::Message;
    use serde::de::DeserializeOwned;
    use serde_json::{Map, Value, json};
    use std::collections::BTreeMap;
    use std::net::IpAddr;
    use xray_common::{
        PortList as CommonPortList, PortRange as CommonPortRange, Result as XResult, XrayError,
    };

    macro_rules! messages {
        ($($name:ident { $($field:ident: $ty:ty => ($($wire:tt)*)),* $(,)? })*) => {
            $(#[derive(Clone, PartialEq, prost::Message)]
            pub struct $name { $(#[prost($($wire)*)] pub $field: $ty,)* })*
        };
    }

    // Core, serial and common messages.
    messages! {
        TypedMessage {
            r#type: String => (string, tag="1"),
            value: Vec<u8> => (bytes, tag="2"),
        }
        User {
            level: u32 => (uint32, tag="1"),
            email: String => (string, tag="2"),
            account: Option<TypedMessage> => (message, optional, tag="3"),
        }
        InboundHandlerConfig {
            tag: String => (string, tag="1"),
            receiver_settings: Option<TypedMessage> => (message, optional, tag="2"),
            proxy_settings: Option<TypedMessage> => (message, optional, tag="3"),
        }
        OutboundHandlerConfig {
            tag: String => (string, tag="1"),
            sender_settings: Option<TypedMessage> => (message, optional, tag="2"),
            proxy_settings: Option<TypedMessage> => (message, optional, tag="3"),
            expire: i64 => (int64, tag="4"),
            comment: String => (string, tag="5"),
        }
        IpOrDomain {
            address: Option<Host> => (oneof="Host", tags="1,2"),
        }
        PortList {
            range: Vec<PortRange> => (message, repeated, tag="1"),
        }
        PortRange {
            from: u32 => (uint32, tag="1"),
            to: u32 => (uint32, tag="2"),
        }
        Endpoint {
            network: i32 => (int32, tag="1"),
            address: Option<IpOrDomain> => (message, optional, tag="2"),
            port: u32 => (uint32, tag="3"),
        }
        ServerEndpoint {
            address: Option<IpOrDomain> => (message, optional, tag="1"),
            port: u32 => (uint32, tag="2"),
            user: Option<User> => (message, optional, tag="3"),
        }
        Domain {
            r#type: i32 => (int32, tag="1"),
            value: String => (string, tag="2"),
            attribute: Vec<DomainAttribute> => (message, repeated, tag="3"),
        }
        DomainAttribute {
            key: String => (string, tag="1"),
            typed_value: Option<DomainAttributeValue> => (oneof="DomainAttributeValue", tags="2,3"),
        }
        GeoSiteRule {
            file: String => (string, tag="1"),
            code: String => (string, tag="2"),
            attrs: String => (string, tag="3"),
        }
        GeoIpRule {
            file: String => (string, tag="1"),
            code: String => (string, tag="2"),
            reverse_match: bool => (bool, tag="3"),
        }
        CidrRule {
            cidr: Option<Cidr> => (message, optional, tag="1"),
            reverse_match: bool => (bool, tag="2"),
        }
        Cidr {
            ip: Vec<u8> => (bytes, tag="1"),
            prefix: u32 => (uint32, tag="2"),
        }
        DomainRule {
            value: Option<DomainValue> => (oneof="DomainValue", tags="1,2"),
        }
        IpRule {
            value: Option<IpValue> => (oneof="IpValue", tags="1,2"),
        }
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Host {
        #[prost(bytes, tag = "1")]
        Ip(Vec<u8>),
        #[prost(string, tag = "2")]
        Domain(String),
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum DomainAttributeValue {
        #[prost(bool, tag = "2")]
        BoolValue(bool),
        #[prost(int64, tag = "3")]
        IntValue(i64),
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum DomainValue {
        #[prost(message, tag = "1")]
        Geosite(GeoSiteRule),
        #[prost(message, tag = "2")]
        Custom(Domain),
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum IpValue {
        #[prost(message, tag = "1")]
        Geoip(GeoIpRule),
        #[prost(message, tag = "2")]
        Custom(CidrRule),
    }

    // Proxyman / sniffing / router.
    messages! {
        SniffingConfig {
            enabled: bool => (bool, tag="1"),
            destination_override: Vec<String> => (string, repeated, tag="2"),
            domains_excluded: Vec<DomainRule> => (message, repeated, tag="3"),
            metadata_only: bool => (bool, tag="4"),
            route_only: bool => (bool, tag="5"),
            ips_excluded: Vec<IpRule> => (message, repeated, tag="6"),
        }
        ReceiverConfig {
            port_list: Option<PortList> => (message, optional, tag="1"),
            listen: Option<IpOrDomain> => (message, optional, tag="2"),
            stream_settings: Option<StreamConfig> => (message, optional, tag="3"),
            receive_original_destination: bool => (bool, tag="4"),
            sniffing_settings: Option<SniffingConfig> => (message, optional, tag="6"),
        }
        SenderConfig {
            via: Option<IpOrDomain> => (message, optional, tag="1"),
            stream_settings: Option<StreamConfig> => (message, optional, tag="2"),
            via_cidr: String => (string, tag="5"),
            target_strategy: i32 => (int32, tag="6"),
        }
        WebhookConfig {
            url: String => (string, tag="1"),
            deduplication: u32 => (uint32, tag="2"),
            headers: BTreeMap<String, String> => (btree_map="string, string", tag="3"),
        }
        RoutingRule {
            target_tag: Option<TargetTag> => (oneof="TargetTag", tags="1,12"),
            domain: Vec<DomainRule> => (message, repeated, tag="2"),
            user_email: Vec<String> => (string, repeated, tag="7"),
            inbound_tag: Vec<String> => (string, repeated, tag="8"),
            protocol: Vec<String> => (string, repeated, tag="9"),
            ip: Vec<IpRule> => (message, repeated, tag="10"),
            source_ip: Vec<IpRule> => (message, repeated, tag="11"),
            networks: Vec<i32> => (int32, repeated, tag="13"),
            port_list: Option<PortList> => (message, optional, tag="14"),
            attributes: BTreeMap<String, String> => (btree_map="string, string", tag="15"),
            source_port_list: Option<PortList> => (message, optional, tag="16"),
            local_ip: Vec<IpRule> => (message, repeated, tag="17"),
            local_port_list: Option<PortList> => (message, optional, tag="18"),
            rule_tag: String => (string, tag="19"),
            vless_route_list: Option<PortList> => (message, optional, tag="20"),
            process: Vec<String> => (string, repeated, tag="21"),
            webhook: Option<WebhookConfig> => (message, optional, tag="22"),
            local_os: Vec<String> => (string, repeated, tag="23"),
        }
        BalancingRule {
            tag: String => (string, tag="1"),
            outbound_selector: Vec<String> => (string, repeated, tag="2"),
            strategy: String => (string, tag="3"),
            strategy_settings: Option<TypedMessage> => (message, optional, tag="4"),
            fallback_tag: String => (string, tag="5"),
        }
        StrategyWeight {
            regexp: bool => (bool, tag="1"),
            r#match: String => (string, tag="2"),
            value: f32 => (float, tag="3"),
        }
        StrategyLeastLoadConfig {
            costs: Vec<StrategyWeight> => (message, repeated, tag="2"),
            baselines: Vec<i64> => (int64, repeated, tag="3"),
            expected: i32 => (int32, tag="4"),
            max_rtt: i64 => (int64, tag="5"),
            tolerance: f32 => (float, tag="6"),
        }
        RouterConfig {
            domain_strategy: i32 => (int32, tag="1"),
            rule: Vec<RoutingRule> => (message, repeated, tag="2"),
            balancing_rule: Vec<BalancingRule> => (message, repeated, tag="3"),
            script: String => (string, tag="4"),
        }
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum TargetTag {
        #[prost(string, tag = "1")]
        Tag(String),
        #[prost(string, tag = "12")]
        BalancingTag(String),
    }

    // Transport messages.
    messages! {
        TransportConfig {
            protocol_name: String => (string, tag="3"),
            settings: Option<TypedMessage> => (message, optional, tag="2"),
        }
        StreamConfig {
            address: Option<IpOrDomain> => (message, optional, tag="8"),
            port: u32 => (uint32, tag="9"),
            protocol_name: String => (string, tag="5"),
            transport_settings: Vec<TransportConfig> => (message, repeated, tag="2"),
            security_type: String => (string, tag="3"),
            security_settings: Vec<TypedMessage> => (message, repeated, tag="4"),
            udpmasks: Vec<TypedMessage> => (message, repeated, tag="10"),
            tcpmasks: Vec<TypedMessage> => (message, repeated, tag="11"),
            quic_params: Option<QuicParams> => (message, optional, tag="12"),
            socket_settings: Option<SocketConfig> => (message, optional, tag="6"),
        }
        QuicParams {
            congestion: String => (string, tag="1"),
            bbr_profile: String => (string, tag="2"),
            brutal_up: u64 => (uint64, tag="3"),
            brutal_down: u64 => (uint64, tag="4"),
            brutal_disable_loss_compensation: bool => (bool, tag="5"),
            init_stream_receive_window: u64 => (uint64, tag="6"),
            max_stream_receive_window: u64 => (uint64, tag="7"),
            init_conn_receive_window: u64 => (uint64, tag="8"),
            max_conn_receive_window: u64 => (uint64, tag="9"),
            max_idle_timeout: i64 => (int64, tag="10"),
            keep_alive_period: i64 => (int64, tag="11"),
            disable_path_mtu_discovery: bool => (bool, tag="12"),
            disable_chrome_parrot: bool => (bool, tag="13"),
            disable_gso: bool => (bool, tag="14"),
            max_incoming_streams: i64 => (int64, tag="15"),
            disable_stateless_reset: bool => (bool, tag="16"),
        }
        CustomSockopt {
            system: String => (string, tag="1"),
            network: String => (string, tag="2"),
            level: String => (string, tag="3"),
            opt: String => (string, tag="4"),
            value: String => (string, tag="5"),
            r#type: String => (string, tag="6"),
        }
        SocketConfig {
            mark: i32 => (int32, tag="1"),
            tfo: i32 => (int32, tag="2"),
            tproxy: i32 => (int32, tag="3"),
            receive_original_dest_address: bool => (bool, tag="4"),
            accept_proxy_protocol: bool => (bool, tag="7"),
            domain_strategy: i32 => (int32, tag="8"),
            dialer_proxy: String => (string, tag="9"),
            tcp_keep_alive_interval: i32 => (int32, tag="10"),
            tcp_keep_alive_idle: i32 => (int32, tag="11"),
            tcp_congestion: String => (string, tag="12"),
            interface: String => (string, tag="13"),
            v6only: bool => (bool, tag="14"),
            tcp_window_clamp: i32 => (int32, tag="15"),
            tcp_user_timeout: i32 => (int32, tag="16"),
            tcp_max_seg: i32 => (int32, tag="17"),
            penetrate: bool => (bool, tag="18"),
            tcp_mptcp: bool => (bool, tag="19"),
            custom_sockopt: Vec<CustomSockopt> => (message, repeated, tag="20"),
            address_port_strategy: i32 => (int32, tag="21"),
            happy_eyeballs: Option<HappyEyeballsConfigProto> => (message, optional, tag="22"),
            trusted_x_forwarded_for: Vec<String> => (string, repeated, tag="23"),
        }
        HappyEyeballsConfigProto {
            prioritize_ipv6: bool => (bool, tag="1"),
            interleave: u32 => (uint32, tag="2"),
            try_delay_ms: u64 => (uint64, tag="3"),
            max_concurrent_try: u32 => (uint32, tag="4"),
        }
        HeadersHttpVersion {
            value: String => (string, tag="1"),
        }
        HeadersHttpMethod {
            value: String => (string, tag="1"),
        }
        HeadersHttpStatus {
            code: String => (string, tag="1"),
            reason: String => (string, tag="2"),
        }
        HeadersHttpHeader {
            name: String => (string, tag="1"),
            value: Vec<String> => (string, repeated, tag="2"),
        }
        HeadersHttpRequest {
            version: Option<HeadersHttpVersion> => (message, optional, tag="1"),
            method: Option<HeadersHttpMethod> => (message, optional, tag="2"),
            uri: Vec<String> => (string, repeated, tag="3"),
            header: Vec<HeadersHttpHeader> => (message, repeated, tag="4"),
        }
        HeadersHttpResponse {
            version: Option<HeadersHttpVersion> => (message, optional, tag="1"),
            status: Option<HeadersHttpStatus> => (message, optional, tag="2"),
            header: Vec<HeadersHttpHeader> => (message, repeated, tag="3"),
        }
        HeadersHttpConfig {
            request: Option<HeadersHttpRequest> => (message, optional, tag="1"),
            response: Option<HeadersHttpResponse> => (message, optional, tag="2"),
        }
        RawConfigProto {
            header_settings: Option<TypedMessage> => (message, optional, tag="2"),
            accept_proxy_protocol: bool => (bool, tag="3"),
        }
        KcpConfigProto {
            mtu: u32 => (uint32, tag="1"),
            tti: u32 => (uint32, tag="2"),
            uplink_capacity: u32 => (uint32, tag="3"),
            downlink_capacity: u32 => (uint32, tag="4"),
            cwnd_multiplier: u32 => (uint32, tag="5"),
            max_sending_window: u32 => (uint32, tag="6"),
        }
        WsConfigProto {
            host: String => (string, tag="1"),
            path: String => (string, tag="2"),
            header: BTreeMap<String, String> => (btree_map="string, string", tag="3"),
            accept_proxy_protocol: bool => (bool, tag="4"),
            ed: u32 => (uint32, tag="5"),
            heartbeat_period: u32 => (uint32, tag="6"),
        }
        GrpcConfigProto {
            authority: String => (string, tag="1"),
            service_name: String => (string, tag="2"),
            multi_mode: bool => (bool, tag="3"),
            idle_timeout: i32 => (int32, tag="4"),
            health_check_timeout: i32 => (int32, tag="5"),
            permit_without_stream: bool => (bool, tag="6"),
            initial_windows_size: i32 => (int32, tag="7"),
            user_agent: String => (string, tag="8"),
        }
        HttpUpgradeConfigProto {
            host: String => (string, tag="1"),
            path: String => (string, tag="2"),
            header: BTreeMap<String, String> => (btree_map="string, string", tag="3"),
            accept_proxy_protocol: bool => (bool, tag="4"),
            ed: u32 => (uint32, tag="5"),
        }
        SplitHttpRangeProto {
            from: i32 => (int32, tag="1"),
            to: i32 => (int32, tag="2"),
        }
        SplitHttpXmuxProto {
            max_concurrency: Option<SplitHttpRangeProto> => (message, optional, tag="1"),
            max_connections: Option<SplitHttpRangeProto> => (message, optional, tag="2"),
            c_max_reuse_times: Option<SplitHttpRangeProto> => (message, optional, tag="3"),
            h_max_request_times: Option<SplitHttpRangeProto> => (message, optional, tag="4"),
            h_max_reusable_secs: Option<SplitHttpRangeProto> => (message, optional, tag="5"),
            h_keep_alive_period: i64 => (int64, tag="6"),
        }
        SplitHttpConfigProto {
            host: String => (string, tag="1"),
            path: String => (string, tag="2"),
            mode: String => (string, tag="3"),
            headers: BTreeMap<String, String> => (btree_map="string, string", tag="4"),
            x_padding_bytes: Option<SplitHttpRangeProto> => (message, optional, tag="5"),
            no_grpc_header: bool => (bool, tag="6"),
            no_sse_header: bool => (bool, tag="7"),
            sc_max_each_post_bytes: Option<SplitHttpRangeProto> => (message, optional, tag="8"),
            sc_min_posts_interval_ms: Option<SplitHttpRangeProto> => (message, optional, tag="9"),
            sc_max_buffered_posts: i64 => (int64, tag="10"),
            sc_stream_up_server_secs: Option<SplitHttpRangeProto> => (message, optional, tag="11"),
            xmux: Option<SplitHttpXmuxProto> => (message, optional, tag="12"),
            download_settings: Option<StreamConfig> => (message, optional, tag="13"),
            x_padding_obfs_mode: bool => (bool, tag="14"),
            x_padding_key: String => (string, tag="15"),
            x_padding_header: String => (string, tag="16"),
            x_padding_placement: String => (string, tag="17"),
            x_padding_method: String => (string, tag="18"),
            uplink_http_method: String => (string, tag="19"),
            session_id_placement: String => (string, tag="20"),
            session_id_key: String => (string, tag="21"),
            seq_placement: String => (string, tag="22"),
            seq_key: String => (string, tag="23"),
            uplink_data_placement: String => (string, tag="24"),
            uplink_data_key: String => (string, tag="25"),
            uplink_chunk_size: Option<SplitHttpRangeProto> => (message, optional, tag="26"),
            server_max_header_bytes: i32 => (int32, tag="27"),
            session_id_table: String => (string, tag="28"),
            session_id_length: Option<SplitHttpRangeProto> => (message, optional, tag="29"),
            h2_params: Vec<u8> => (bytes, tag="30"),
        }
        TlsCertificateProto {
            certificate: Vec<u8> => (bytes, tag="1"),
            key: Vec<u8> => (bytes, tag="2"),
            usage: i32 => (int32, tag="3"),
            ocsp_stapling: u64 => (uint64, tag="4"),
            certificate_path: String => (string, tag="5"),
            key_path: String => (string, tag="6"),
            one_time_loading: bool => (bool, tag="7"),
            build_chain: bool => (bool, tag="8"),
        }
        TlsConfigProto {
            certificate: Vec<TlsCertificateProto> => (message, repeated, tag="2"),
            server_name: String => (string, tag="3"),
            next_protocol: Vec<String> => (string, repeated, tag="4"),
            enable_session_resumption: bool => (bool, tag="5"),
            disable_system_root: bool => (bool, tag="6"),
            min_version: String => (string, tag="7"),
            max_version: String => (string, tag="8"),
            cipher_suites: String => (string, tag="9"),
            fingerprint: String => (string, tag="11"),
            reject_unknown_sni: bool => (bool, tag="12"),
            master_key_log: String => (string, tag="15"),
            curve_preferences: Vec<String> => (string, repeated, tag="16"),
            verify_peer_cert_by_name: Vec<String> => (string, repeated, tag="17"),
            ech_server_keys: Vec<u8> => (bytes, tag="18"),
            ech_config_list: String => (string, tag="19"),
            ech_socket_settings: Option<SocketConfig> => (message, optional, tag="21"),
            pinned_peer_cert_sha256: Vec<Vec<u8>> => (bytes, repeated, tag="22"),
            use_system_ca: bool => (bool, tag="23"),
        }
        RealityLimitFallbackProto {
            after_bytes: u64 => (uint64, tag="1"),
            bytes_per_sec: u64 => (uint64, tag="2"),
            burst_bytes_per_sec: u64 => (uint64, tag="3"),
        }
        RealityConfigProto {
            show: bool => (bool, tag="1"),
            dest: String => (string, tag="2"),
            r#type: String => (string, tag="3"),
            xver: u64 => (uint64, tag="4"),
            server_names: Vec<String> => (string, repeated, tag="5"),
            private_key: Vec<u8> => (bytes, tag="6"),
            min_client_ver: Vec<u8> => (bytes, tag="7"),
            max_client_ver: Vec<u8> => (bytes, tag="8"),
            max_time_diff: u64 => (uint64, tag="9"),
            short_ids: Vec<Vec<u8>> => (bytes, repeated, tag="10"),
            mldsa65_seed: Vec<u8> => (bytes, tag="11"),
            limit_fallback_upload: Option<RealityLimitFallbackProto> => (message, optional, tag="12"),
            limit_fallback_download: Option<RealityLimitFallbackProto> => (message, optional, tag="13"),
            fingerprint: String => (string, tag="21"),
            server_name: String => (string, tag="22"),
            public_key: Vec<u8> => (bytes, tag="23"),
            short_id: Vec<u8> => (bytes, tag="24"),
            mldsa65_verify: Vec<u8> => (bytes, tag="25"),
            spider_x: String => (string, tag="26"),
            spider_y: Vec<i64> => (int64, repeated, tag="27"),
            master_key_log: String => (string, tag="31"),
        }
        HysteriaTransportConfigProto {
            auth: String => (string, tag="2"),
            udp_idle_timeout: i64 => (int64, tag="3"),
            masq_type: String => (string, tag="4"),
            masq_file: String => (string, tag="5"),
            masq_url: String => (string, tag="6"),
            masq_url_rewrite_host: bool => (bool, tag="7"),
            masq_url_x_forwarded: bool => (bool, tag="8"),
            masq_url_insecure: bool => (bool, tag="9"),
            masq_string: String => (string, tag="10"),
            masq_string_headers: BTreeMap<String, String> => (btree_map="string, string", tag="11"),
            masq_string_status_code: i32 => (int32, tag="12"),
        }
        MasqueWarpProto {
            private_key: Vec<u8> => (bytes, tag="1"),
            public_key: Vec<u8> => (bytes, tag="2"),
            address: Vec<String> => (string, repeated, tag="3"),
        }
        MasqueTransportConfigProto {
            host: String => (string, tag="1"),
            path: String => (string, tag="2"),
            headers: BTreeMap<String, String> => (btree_map="string, string", tag="3"),
            warp: Option<MasqueWarpProto> => (message, optional, tag="4"),
            xmux: Option<SplitHttpXmuxProto> => (message, optional, tag="5"),
        }
        XDriveS3ConfigProto {
            endpoint: String => (string, tag="1"),
            region: String => (string, tag="2"),
            bucket: String => (string, tag="3"),
            path_style: bool => (bool, tag="4"),
        }
        XDriveTransportConfigProto {
            remote_folder: String => (string, tag="1"),
            service: String => (string, tag="2"),
            secrets: Vec<String> => (string, repeated, tag="3"),
            segment_bytes: u32 => (uint32, tag="4"),
            flush_interval_ms: u32 => (uint32, tag="5"),
            poll_interval_ms: u32 => (uint32, tag="6"),
            max_poll_interval_ms: u32 => (uint32, tag="7"),
            session_ttl_seconds: u32 => (uint32, tag="8"),
            concurrency: u32 => (uint32, tag="9"),
            eager_window_ms: u32 => (uint32, tag="10"),
            hole_timeout_ms: u32 => (uint32, tag="11"),
            template: String => (string, tag="12"),
            xmux: Option<SplitHttpXmuxProto> => (message, optional, tag="13"),
            s3: Option<XDriveS3ConfigProto> => (message, optional, tag="14"),
        }
        FilterConfigProto {
            blocked_source_ips: Vec<IpRule> => (message, repeated, tag="1"),
            allowed_source_ips: Vec<IpRule> => (message, repeated, tag="2"),
        }
        FragmentMaskConfigProto {
            packets_from: i64 => (int64, tag="1"),
            packets_to: i64 => (int64, tag="2"),
            max_split_min: i64 => (int64, tag="7"),
            max_split_max: i64 => (int64, tag="8"),
            lengths_min: Vec<i64> => (int64, repeated, tag="9"),
            lengths_max: Vec<i64> => (int64, repeated, tag="10"),
            delays_min: Vec<i64> => (int64, repeated, tag="11"),
            delays_max: Vec<i64> => (int64, repeated, tag="12"),
        }
        NoiseSegmentProto {
            kind: i32 => (int32, tag="1"),
            bytes: Vec<u8> => (bytes, tag="2"),
            min_size: i64 => (int64, tag="3"),
            max_size: i64 => (int64, tag="4"),
        }
        NoiseItemProto {
            rand_min: i64 => (int64, tag="1"),
            rand_max: i64 => (int64, tag="2"),
            rand_range_min: i32 => (int32, tag="3"),
            rand_range_max: i32 => (int32, tag="4"),
            packet: Vec<u8> => (bytes, tag="5"),
            delay_min: i64 => (int64, tag="6"),
            delay_max: i64 => (int64, tag="7"),
            segments: Vec<NoiseSegmentProto> => (message, repeated, tag="8"),
        }
        NoiseConfigProto {
            reset_min: i64 => (int64, tag="1"),
            reset_max: i64 => (int64, tag="2"),
            items: Vec<NoiseItemProto> => (message, repeated, tag="3"),
            script: String => (string, tag="4"),
        }
        ProxyProtocolConfigProto {
            version: u32 => (uint32, tag="1"),
        }
        HeaderCustomExprProto {
            op: String => (string, tag="1"),
            args: Vec<HeaderCustomExprArgProto> => (message, repeated, tag="2"),
        }
        HeaderCustomExprArgProto {
            value: Option<HeaderCustomExprArgValue> => (oneof="HeaderCustomExprArgValue", tags="1,2,3,4,5"),
        }
        HeaderCustomTcpItemProto {
            delay_min: i64 => (int64, tag="1"),
            delay_max: i64 => (int64, tag="2"),
            rand: i32 => (int32, tag="3"),
            rand_min: i32 => (int32, tag="4"),
            rand_max: i32 => (int32, tag="5"),
            packet: Vec<u8> => (bytes, tag="6"),
            save: String => (string, tag="7"),
            r#var: String => (string, tag="8"),
            expr: Option<HeaderCustomExprProto> => (message, optional, tag="9"),
        }
        HeaderCustomTcpSequenceProto {
            sequence: Vec<HeaderCustomTcpItemProto> => (message, repeated, tag="1"),
        }
        HeaderCustomTcpConfigProto {
            clients: Vec<HeaderCustomTcpSequenceProto> => (message, repeated, tag="1"),
            servers: Vec<HeaderCustomTcpSequenceProto> => (message, repeated, tag="2"),
            errors: Vec<HeaderCustomTcpSequenceProto> => (message, repeated, tag="3"),
        }
        HeaderCustomUdpItemProto {
            rand: i32 => (int32, tag="1"),
            rand_min: i32 => (int32, tag="2"),
            rand_max: i32 => (int32, tag="3"),
            packet: Vec<u8> => (bytes, tag="4"),
            save: String => (string, tag="5"),
            r#var: String => (string, tag="6"),
            expr: Option<HeaderCustomExprProto> => (message, optional, tag="7"),
        }
        HeaderCustomUdpConfigProto {
            client: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="1"),
            server: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="2"),
        }
        HeaderCustomUdpStandaloneConfigProto {
            client: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="1"),
            server: Vec<HeaderCustomUdpItemProto> => (message, repeated, tag="2"),
        }
        MkcpAes128GcmConfigProto {
            password: String => (string, tag="1"),
        }
        MkcpHeaderConfigProto {
            id: i32 => (int32, tag="1"),
            domain: String => (string, tag="2"),
        }
        MkcpOriginalConfigProto {}
        SalamanderConfigProto {
            password: String => (string, tag="1"),
        }
        SalamanderGeckoConfigProto {
            password: String => (string, tag="1"),
            min_packet_size: i32 => (int32, tag="2"),
            max_packet_size: i32 => (int32, tag="3"),
        }
        SudokuConfigProto {
            password: String => (string, tag="1"),
            ascii: String => (string, tag="2"),
            custom_table: String => (string, tag="3"),
            padding_min: u32 => (uint32, tag="4"),
            padding_max: u32 => (uint32, tag="5"),
            custom_tables: Vec<String> => (string, repeated, tag="7"),
        }
        XdnsDomainProto {
            name: String => (string, tag="1"),
            len_limit: i32 => (int32, tag="2"),
            label_limit: i32 => (int32, tag="3"),
            types: Vec<i32> => (int32, repeated, tag="4"),
            edns0: i32 => (int32, tag="5"),
            alphabet: String => (string, tag="6"),
        }
        XdnsResolverProto {
            r#type: String => (string, tag="1"),
            addr: String => (string, tag="2"),
            worker: i32 => (int32, tag="3"),
            tls_config: Option<TlsConfigProto> => (message, optional, tag="4"),
            quic_config: Option<QuicParams> => (message, optional, tag="5"),
        }
        XdnsConfigProto {
            domains: Vec<XdnsDomainProto> => (message, repeated, tag="1"),
            resolvers: Vec<XdnsResolverProto> => (message, repeated, tag="2"),
            extra_poll: i32 => (int32, tag="3"),
        }
        XicmpConfigProto {
            dgram: bool => (bool, tag="1"),
            ips: Vec<String> => (string, repeated, tag="2"),
        }
        RealmPortMappingProto {
            enabled: bool => (bool, tag="1"),
            timeout: i64 => (int64, tag="2"),
            lifetime: i64 => (int64, tag="3"),
        }
        RealmConfigProto {
            scheme: String => (string, tag="1"),
            host: String => (string, tag="2"),
            port: String => (string, tag="3"),
            token: String => (string, tag="4"),
            id: String => (string, tag="5"),
            stun_servers: Vec<String> => (string, repeated, tag="6"),
            tls_config: Option<TlsConfigProto> => (message, optional, tag="7"),
            ip_mode: String => (string, tag="8"),
            port_mapping: Option<RealmPortMappingProto> => (message, optional, tag="9"),
        }
        UdphopConfigProto {
            local: bool => (bool, tag="2"),
            remote: bool => (bool, tag="3"),
            remote_once: bool => (bool, tag="4"),
            interval_min: i64 => (int64, tag="5"),
            interval_max: i64 => (int64, tag="6"),
            remote_ips: Vec<String> => (string, repeated, tag="7"),
            remote_ports: Vec<u32> => (uint32, repeated, tag="8"),
        }
        TurnServerProto {
            server: String => (string, tag="1"),
            username: String => (string, tag="2"),
            password: String => (string, tag="3"),
        }
        TurnConfigProto {
            servers: Vec<TurnServerProto> => (message, repeated, tag="1"),
            timeout: i64 => (int64, tag="2"),
            lifetime: i64 => (int64, tag="3"),
            idle: i64 => (int64, tag="4"),
            disable_channel_bind: bool => (bool, tag="5"),
        }
        XmcProfileProto {
            username: String => (string, tag="1"),
            uuid: Vec<u8> => (bytes, tag="2"),
            textures_value: String => (string, tag="3"),
            textures_signature: String => (string, tag="4"),
        }
        XmcYggdrasilAllowProto {
            uuid: Vec<u8> => (bytes, tag="1"),
            name: String => (string, tag="2"),
        }
        XmcYggdrasilProto {
            api: String => (string, tag="1"),
            username: String => (string, tag="2"),
            password: String => (string, tag="3"),
            player: String => (string, tag="4"),
            allow: Vec<XmcYggdrasilAllowProto> => (message, repeated, tag="5"),
        }
        XmcPaddingProto {
            length_min: i64 => (int64, tag="1"),
            length_max: i64 => (int64, tag="2"),
            direction: i32 => (int32, tag="3"),
            delay_min: i64 => (int64, tag="4"),
            delay_max: i64 => (int64, tag="5"),
        }
        XmcConfigProto {
            password: String => (string, tag="1"),
            rsa_private_key: Vec<u8> => (bytes, tag="8"),
            rsa_public_key: Vec<u8> => (bytes, tag="9"),
            hostname: String => (string, tag="10"),
            profiles: Vec<XmcProfileProto> => (message, repeated, tag="11"),
            paddings: Vec<XmcPaddingProto> => (message, repeated, tag="12"),
            yggdrasil: Option<XmcYggdrasilProto> => (message, optional, tag="13"),
            no_padding: bool => (bool, tag="14"),
            data_channel: String => (string, tag="15"),
            padding_channel: String => (string, tag="16"),
            protocol_version: u32 => (uint32, tag="17"),
        }
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum HeaderCustomExprArgValue {
        #[prost(bytes, tag = "1")]
        Bytes(Vec<u8>),
        #[prost(uint64, tag = "2")]
        U64(u64),
        #[prost(string, tag = "3")]
        Var(String),
        #[prost(string, tag = "4")]
        Metadata(String),
        #[prost(message, tag = "5")]
        Expr(HeaderCustomExprProto),
    }

    // Proxy messages.
    messages! {
        FallbackProto {
            name: String => (string, tag="1"),
            alpn: String => (string, tag="2"),
            path: String => (string, tag="3"),
            r#type: String => (string, tag="4"),
            dest: String => (string, tag="5"),
            xver: u64 => (uint64, tag="6"),
        }
        VlessReverseProto {
            tag: String => (string, tag="1"),
            sniffing: Option<SniffingConfig> => (message, optional, tag="2"),
        }
        VlessAccountProto {
            id: String => (string, tag="1"),
            flow: String => (string, tag="2"),
            encryption: String => (string, tag="3"),
            xor_mode: u32 => (uint32, tag="4"),
            seconds: u32 => (uint32, tag="5"),
            padding: String => (string, tag="6"),
            reverse: Option<VlessReverseProto> => (message, optional, tag="7"),
            testpre: u32 => (uint32, tag="8"),
            testseed: Vec<u32> => (uint32, repeated, tag="9"),
        }
        VlessMultiplexProto {
            max_inner_conns: i32 => (int32, tag="1"),
            xudp_max_inner_conns: i32 => (int32, tag="2"),
            xudp_proxy_udp443: String => (string, tag="3"),
            max_reuse_times: i32 => (int32, tag="4"),
            xudp_max_reuse_times: i32 => (int32, tag="5"),
        }
        VlessInboundConfigProto {
            users: Vec<User> => (message, repeated, tag="1"),
            fallbacks: Vec<FallbackProto> => (message, repeated, tag="2"),
            decryption: String => (string, tag="3"),
            xor_mode: u32 => (uint32, tag="4"),
            seconds_from: i64 => (int64, tag="5"),
            seconds_to: i64 => (int64, tag="6"),
            padding: String => (string, tag="7"),
        }
        VlessOutboundConfigProto {
            vnext: Option<ServerEndpoint> => (message, optional, tag="1"),
            multiplex: Option<VlessMultiplexProto> => (message, optional, tag="2"),
        }
        SecurityConfigProto {
            r#type: i32 => (int32, tag="1"),
        }
        VmessAccountProto {
            id: String => (string, tag="1"),
            security_settings: Option<SecurityConfigProto> => (message, optional, tag="3"),
            tests_enabled: String => (string, tag="4"),
        }
        VmessDefaultConfigProto {
            level: u32 => (uint32, tag="2"),
        }
        VmessInboundConfigProto {
            user: Vec<User> => (message, repeated, tag="1"),
            default: Option<VmessDefaultConfigProto> => (message, optional, tag="2"),
        }
        VmessOutboundConfigProto {
            receiver: Option<ServerEndpoint> => (message, optional, tag="1"),
            multiplex: Option<VlessMultiplexProto> => (message, optional, tag="2"),
        }
        TrojanAccountProto {
            password: String => (string, tag="1"),
        }
        TrojanServerConfigProto {
            users: Vec<User> => (message, repeated, tag="1"),
            fallbacks: Vec<FallbackProto> => (message, repeated, tag="2"),
        }
        TrojanClientConfigProto {
            server: Option<ServerEndpoint> => (message, optional, tag="1"),
        }
        ShadowsocksAccountProto {
            password: String => (string, tag="1"),
            cipher_type: i32 => (int32, tag="2"),
            iv_check: bool => (bool, tag="3"),
        }
        ShadowsocksServerConfigProto {
            users: Vec<User> => (message, repeated, tag="1"),
            network: Vec<i32> => (int32, repeated, tag="2"),
        }
        ShadowsocksClientConfigProto {
            server: Option<ServerEndpoint> => (message, optional, tag="1"),
        }
        Shadowsocks2022ServerConfigProto {
            method: String => (string, tag="1"),
            key: String => (string, tag="2"),
            email: String => (string, tag="3"),
            level: i32 => (int32, tag="4"),
            network: Vec<i32> => (int32, repeated, tag="5"),
        }
        Shadowsocks2022MultiUserServerConfigProto {
            method: String => (string, tag="1"),
            key: String => (string, tag="2"),
            users: Vec<User> => (message, repeated, tag="3"),
            network: Vec<i32> => (int32, repeated, tag="4"),
        }
        Shadowsocks2022RelayDestinationProto {
            key: String => (string, tag="1"),
            address: Option<IpOrDomain> => (message, optional, tag="2"),
            port: u32 => (uint32, tag="3"),
            email: String => (string, tag="4"),
            level: i32 => (int32, tag="5"),
        }
        Shadowsocks2022RelayServerConfigProto {
            method: String => (string, tag="1"),
            key: String => (string, tag="2"),
            destinations: Vec<Shadowsocks2022RelayDestinationProto> => (message, repeated, tag="3"),
            network: Vec<i32> => (int32, repeated, tag="4"),
        }
        Shadowsocks2022AccountProto {
            key: String => (string, tag="1"),
        }
        Shadowsocks2022ClientConfigProto {
            address: Option<IpOrDomain> => (message, optional, tag="1"),
            port: u32 => (uint32, tag="2"),
            method: String => (string, tag="3"),
            key: String => (string, tag="4"),
        }
        SocksAccountProto {
            username: String => (string, tag="1"),
            password: String => (string, tag="2"),
        }
        SocksServerConfigProto {
            auth_type: i32 => (int32, tag="1"),
            accounts: BTreeMap<String, String> => (btree_map="string, string", tag="2"),
            address: Option<IpOrDomain> => (message, optional, tag="3"),
            udp_enabled: bool => (bool, tag="4"),
            user_level: u32 => (uint32, tag="6"),
        }
        SocksClientConfigProto {
            server: Option<ServerEndpoint> => (message, optional, tag="1"),
        }
        HttpServerConfigProto {
            accounts: BTreeMap<String, String> => (btree_map="string, string", tag="2"),
            allow_transparent: bool => (bool, tag="3"),
            user_level: u32 => (uint32, tag="4"),
        }
        HttpAccountProto {
            username: String => (string, tag="1"),
            password: String => (string, tag="2"),
        }
        HttpHeaderProto {
            key: String => (string, tag="1"),
            value: String => (string, tag="2"),
        }
        HttpClientConfigProto {
            server: Option<ServerEndpoint> => (message, optional, tag="1"),
            header: Vec<HttpHeaderProto> => (message, repeated, tag="2"),
        }
        DokodemoConfigProto {
            rewrite_address: Option<IpOrDomain> => (message, optional, tag="1"),
            rewrite_port: u32 => (uint32, tag="2"),
            port_map: BTreeMap<String, String> => (btree_map="string, string", tag="3"),
            follow_redirect: bool => (bool, tag="5"),
            user_level: u32 => (uint32, tag="6"),
            allowed_networks: Vec<i32> => (int32, repeated, tag="7"),
        }
        FreedomRangeProto {
            min: u64 => (uint64, tag="1"),
            max: u64 => (uint64, tag="2"),
        }
        FreedomReplyProto {
            r#type: String => (string, tag="1"),
            custom_response_data: Vec<u8> => (bytes, tag="2"),
        }
        FreedomFragmentProto {
            packets_from: u64 => (uint64, tag="1"),
            packets_to: u64 => (uint64, tag="2"),
            length_min: u64 => (uint64, tag="3"),
            length_max: u64 => (uint64, tag="4"),
            interval_min: u64 => (uint64, tag="5"),
            interval_max: u64 => (uint64, tag="6"),
            max_split_min: u64 => (uint64, tag="7"),
            max_split_max: u64 => (uint64, tag="8"),
        }
        FreedomNoiseProto {
            length_min: u64 => (uint64, tag="1"),
            length_max: u64 => (uint64, tag="2"),
            delay_min: u64 => (uint64, tag="3"),
            delay_max: u64 => (uint64, tag="4"),
            packet: Vec<u8> => (bytes, tag="5"),
            apply_to: String => (string, tag="6"),
        }
        FreedomFirewallConfigProto {
            action: i32 => (int32, tag="1"),
            networks: Vec<i32> => (int32, repeated, tag="2"),
            port_list: Option<PortList> => (message, optional, tag="3"),
            ip: Vec<IpRule> => (message, repeated, tag="4"),
            delay: Option<FreedomRangeProto> => (message, optional, tag="5"),
            log_level: Option<i32> => (int32, optional, tag="6"),
            reply: Option<FreedomReplyProto> => (message, optional, tag="7"),
        }
        FreedomDestinationOverrideProto {
            server: Option<ServerEndpoint> => (message, optional, tag="1"),
        }
        FreedomConfigProto {
            domain_strategy: i32 => (int32, tag="1"),
            destination_override: Option<FreedomDestinationOverrideProto> => (message, optional, tag="3"),
            user_level: u32 => (uint32, tag="4"),
            fragment: Option<FreedomFragmentProto> => (message, optional, tag="5"),
            noises: Vec<FreedomNoiseProto> => (message, repeated, tag="7"),
            firewall: Vec<FreedomFirewallConfigProto> => (message, repeated, tag="8"),
        }
        LoopbackConfigProto {
            inbound_tag: String => (string, tag="1"),
            sniffing: Option<SniffingConfig> => (message, optional, tag="2"),
        }
        WireguardPeerConfigProto {
            public_key: String => (string, tag="1"),
            pre_shared_key: String => (string, tag="2"),
            endpoint: String => (string, tag="3"),
            keep_alive: String => (string, tag="4"),
            allowed_ips: Vec<String> => (string, repeated, tag="5"),
            relay_key: String => (string, tag="6"),
            relay_path: String => (string, tag="7"),
        }
        WireguardDeviceConfigProto {
            secret_key: String => (string, tag="1"),
            endpoint: Vec<String> => (string, repeated, tag="2"),
            peers: Vec<WireguardPeerConfigProto> => (message, repeated, tag="3"),
            mtu: i32 => (int32, tag="4"),
            users: Vec<User> => (message, repeated, tag="5"),
            reserved: Vec<u8> => (bytes, tag="6"),
            is_client: bool => (bool, tag="8"),
            no_kernel_tun: bool => (bool, tag="9"),
            dns: Vec<String> => (string, repeated, tag="10"),
            amnezia_options: BTreeMap<String, String> => (btree_map="string, string", tag="11"),
        }
        DnsRuleConfigProto {
            action: i32 => (int32, tag="1"),
            q_type: Vec<i32> => (int32, repeated, tag="2"),
            domain: Vec<DomainRule> => (message, repeated, tag="3"),
            r_code: u32 => (uint32, tag="4"),
        }
        DnsConfigProto {
            user_level: u32 => (uint32, tag="1"),
            rule: Vec<DnsRuleConfigProto> => (message, repeated, tag="2"),
            rewrite_server: Option<Endpoint> => (message, optional, tag="3"),
        }
        HysteriaAccountProto {
            auth: String => (string, tag="1"),
        }
        HysteriaClientConfigProto {
            server: Option<ServerEndpoint> => (message, optional, tag="1"),
        }
        HysteriaServerConfigProto {
            users: Vec<User> => (message, repeated, tag="1"),
        }
        MasqueAccountProto {
            password: String => (string, tag="1"),
        }
        MasqueClientConfigProto {
            server: Option<ServerEndpoint> => (message, optional, tag="1"),
            remote_dns: Vec<String> => (string, repeated, tag="2"),
        }
        MasqueServerConfigProto {
            users: Vec<User> => (message, repeated, tag="1"),
            address: Vec<String> => (string, repeated, tag="2"),
            mtu: u32 => (uint32, tag="3"),
        }
        TunConfigProto {
            name: String => (string, tag="1"),
            mtu: u32 => (uint32, tag="2"),
            gateway: Vec<String> => (string, repeated, tag="3"),
            dns: Vec<String> => (string, repeated, tag="4"),
            user_level: u32 => (uint32, tag="5"),
            auto_system_routing_table: Vec<String> => (string, repeated, tag="6"),
            auto_outbounds_interface: String => (string, tag="7"),
            desc: String => (string, tag="8"),
            auto_system_dns_to_gateway: bool => (bool, tag="9"),
            auto_system_wfp_block_leak: Vec<String> => (string, repeated, tag="10"),
            guid: String => (string, tag="11"),
        }
    }

    // Application config messages.
    messages! {
        LogAppConfig {
            error_log_type: i32 => (int32, tag="1"),
            error_log_level: i32 => (int32, tag="2"),
            error_log_path: String => (string, tag="3"),
            access_log_type: i32 => (int32, tag="4"),
            access_log_path: String => (string, tag="5"),
            enable_dns_log: bool => (bool, tag="6"),
            mask_address: String => (string, tag="7"),
        }
        DnsNameServer {
            address: Option<Endpoint> => (message, optional, tag="1"),
            client_ip: Vec<u8> => (bytes, tag="5"),
            skip_fallback: bool => (bool, tag="6"),
            domain: Vec<DomainRule> => (message, repeated, tag="2"),
            expected_ip: Vec<IpRule> => (message, repeated, tag="3"),
            query_strategy: i32 => (int32, tag="7"),
            act_prior: bool => (bool, tag="8"),
            tag: String => (string, tag="9"),
            timeout_ms: u64 => (uint64, tag="10"),
            disable_cache: Option<bool> => (bool, optional, tag="11"),
            final_query: bool => (bool, tag="12"),
            unexpected_ip: Vec<IpRule> => (message, repeated, tag="13"),
            act_unprior: bool => (bool, tag="14"),
            serve_stale: Option<bool> => (bool, optional, tag="15"),
            serve_expired_ttl: Option<u32> => (uint32, optional, tag="16"),
            policy_id: u32 => (uint32, tag="17"),
            id: String => (string, tag="18"),
        }
        DnsHostMapping {
            domain: Option<DomainRule> => (message, optional, tag="2"),
            ip: Vec<Vec<u8>> => (bytes, repeated, tag="3"),
            proxied_domain: String => (string, tag="4"),
        }
        DnsAppConfig {
            name_server: Vec<DnsNameServer> => (message, repeated, tag="5"),
            client_ip: Vec<u8> => (bytes, tag="3"),
            static_hosts: Vec<DnsHostMapping> => (message, repeated, tag="4"),
            tag: String => (string, tag="6"),
            disable_cache: bool => (bool, tag="8"),
            query_strategy: i32 => (int32, tag="9"),
            disable_fallback: bool => (bool, tag="10"),
            disable_fallback_if_match: bool => (bool, tag="11"),
            serve_stale: bool => (bool, tag="12"),
            serve_expired_ttl: u32 => (uint32, tag="13"),
            enable_parallel_query: bool => (bool, tag="14"),
            script: String => (string, tag="15"),
        }
        FakeDnsPool {
            ip_pool: String => (string, tag="1"),
            lru_size: i64 => (int64, tag="2"),
        }
        FakeDnsPoolMulti {
            pools: Vec<FakeDnsPool> => (message, repeated, tag="1"),
        }
        SecondProto {
            value: u32 => (uint32, tag="1"),
        }
        PolicyTimeout {
            handshake: Option<SecondProto> => (message, optional, tag="1"),
            connection_idle: Option<SecondProto> => (message, optional, tag="2"),
            uplink_only: Option<SecondProto> => (message, optional, tag="3"),
            downlink_only: Option<SecondProto> => (message, optional, tag="4"),
        }
        PolicyStats {
            user_uplink: bool => (bool, tag="1"),
            user_downlink: bool => (bool, tag="2"),
            user_online: bool => (bool, tag="3"),
        }
        PolicyBuffer {
            connection: i32 => (int32, tag="1"),
        }
        PolicyProto {
            timeout: Option<PolicyTimeout> => (message, optional, tag="1"),
            stats: Option<PolicyStats> => (message, optional, tag="2"),
            buffer: Option<PolicyBuffer> => (message, optional, tag="3"),
        }
        SystemPolicyStats {
            inbound_uplink: bool => (bool, tag="1"),
            inbound_downlink: bool => (bool, tag="2"),
            outbound_uplink: bool => (bool, tag="3"),
            outbound_downlink: bool => (bool, tag="4"),
        }
        SystemPolicyProto {
            stats: Option<SystemPolicyStats> => (message, optional, tag="1"),
        }
        PolicyAppConfig {
            level: BTreeMap<u32, PolicyProto> => (btree_map="uint32, message", tag="1"),
            system: Option<SystemPolicyProto> => (message, optional, tag="2"),
        }
        MetricsAppConfig {
            tag: String => (string, tag="1"),
            listen: String => (string, tag="2"),
        }
        CommanderAppConfig {
            tag: String => (string, tag="1"),
            listen: String => (string, tag="3"),
            service: Vec<TypedMessage> => (message, repeated, tag="2"),
        }
        ObservatoryAppConfig {
            subject_selector: Vec<String> => (string, repeated, tag="2"),
            probe_url: String => (string, tag="3"),
            probe_interval: i64 => (int64, tag="4"),
            enable_concurrency: bool => (bool, tag="5"),
        }
        HealthPingConfigProto {
            destination: String => (string, tag="1"),
            connectivity: String => (string, tag="2"),
            interval: i64 => (int64, tag="3"),
            sampling_count: i32 => (int32, tag="4"),
            timeout: i64 => (int64, tag="5"),
            http_method: String => (string, tag="6"),
        }
        BurstObservatoryAppConfig {
            subject_selector: Vec<String> => (string, repeated, tag="2"),
            ping_config: Option<HealthPingConfigProto> => (message, optional, tag="3"),
        }
        VersionAppConfig {
            core_version: String => (string, tag="1"),
            min_version: String => (string, tag="2"),
            max_version: String => (string, tag="3"),
        }
        GeodataAssetProto {
            url: String => (string, tag="1"),
            file: String => (string, tag="2"),
        }
        GeodataAppConfig {
            cron: String => (string, tag="1"),
            outbound: String => (string, tag="2"),
            assets: Vec<GeodataAssetProto> => (message, repeated, tag="3"),
        }
        DispatcherConfigProto {
            settings: Option<SessionConfigProto> => (message, optional, tag="1"),
        }
        SessionConfigProto {}
    }

    fn err(message: impl std::fmt::Display) -> XrayError {
        XrayError::Config(format!("protobuf config: {message}"))
    }

    fn canonical_type(name: &str) -> String {
        name.strip_prefix("v2ray.core.")
            .map_or_else(|| name.to_owned(), |rest| format!("xray.{rest}"))
    }

    fn decode_msg<M: Message + Default>(tm: &TypedMessage, expected: &str) -> XResult<M> {
        if canonical_type(&tm.r#type) != expected {
            return Err(err(format!("expected {expected}, got {}", tm.r#type)));
        }
        M::decode(tm.value.as_slice()).map_err(err)
    }

    fn encode_msg(name: &str, message: &impl Message) -> TypedMessage {
        TypedMessage {
            r#type: name.to_owned(),
            value: message.encode_to_vec(),
        }
    }

    fn decode_settings<T: DeserializeOwned + Default>(value: &Value) -> XResult<T> {
        if value.is_null() {
            return Ok(T::default());
        }
        if !value.is_object() {
            return Err(err("settings must be an object"));
        }
        let canonical = canonicalize_json_keys(value.clone());
        serde_json::from_value(canonical).map_err(|e| err(format!("invalid settings: {e}")))
    }

    fn to_value<T: serde::Serialize>(value: T) -> XResult<Value> {
        serde_json::to_value(value).map_err(err)
    }

    fn ip_string(bytes: &[u8]) -> XResult<String> {
        match bytes.len() {
            4 => Ok(IpAddr::from(<[u8; 4]>::try_from(bytes).map_err(err)?).to_string()),
            16 => Ok(IpAddr::from(<[u8; 16]>::try_from(bytes).map_err(err)?).to_string()),
            _ => Err(err("expected a 4 or 16 byte IP")),
        }
    }

    fn ip_octets(ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        }
    }

    fn decode_ip_or_domain(value: &Option<IpOrDomain>) -> XResult<String> {
        match value.as_ref().and_then(|v| v.address.as_ref()) {
            None => Ok(String::new()),
            Some(Host::Ip(bytes)) => ip_string(bytes),
            Some(Host::Domain(domain)) => Ok(domain.clone()),
        }
    }

    fn encode_ip_or_domain(value: &str) -> Option<IpOrDomain> {
        if value.is_empty() {
            return None;
        }
        let host = if let Ok(ip) = value.parse::<IpAddr>() {
            Host::Ip(ip_octets(ip))
        } else {
            Host::Domain(value.to_owned())
        };
        Some(IpOrDomain {
            address: Some(host),
        })
    }

    fn decode_port_list(list: Option<PortList>) -> XResult<CommonPortList> {
        let mut ranges = Vec::new();
        if let Some(list) = list {
            ranges.reserve(list.range.len());
            for range in list.range {
                if range.from > range.to {
                    return Err(err("reversed port range"));
                }
                ranges.push(CommonPortRange {
                    From: range.from.try_into().map_err(err)?,
                    To: range.to.try_into().map_err(err)?,
                });
            }
        }
        Ok(CommonPortList(ranges))
    }

    fn encode_port_list(list: &CommonPortList) -> PortList {
        PortList {
            range: list
                .0
                .iter()
                .map(|r| PortRange {
                    from: r.From.into(),
                    to: r.To.into(),
                })
                .collect(),
        }
    }

    fn network_id(name: &str) -> i32 {
        match name.to_ascii_lowercase().as_str() {
            "tcp" => 2,
            "udp" => 3,
            "unix" => 4,
            _ => 0,
        }
    }

    fn network_name(id: i32) -> XResult<&'static str> {
        match id {
            2 => Ok("tcp"),
            3 => Ok("udp"),
            4 => Ok("unix"),
            _ => Err(err("invalid network")),
        }
    }

    fn network_names(ids: &[i32]) -> XResult<Vec<String>> {
        ids.iter()
            .map(|&id| network_name(id).map(str::to_owned))
            .collect()
    }

    fn network_ids(names: &[String]) -> XResult<Vec<i32>> {
        names
            .iter()
            .map(|name| {
                let id = network_id(name);
                if id == 0 && !name.is_empty() {
                    Err(err(format!("invalid network {name}")))
                } else {
                    Ok(id)
                }
            })
            .collect()
    }

    fn strategy_name(id: i32) -> &'static str {
        match id {
            0 => "",
            1 => "UseIP",
            2 => "UseIPv4",
            3 => "UseIPv6",
            4 => "UseIPv4v6",
            5 => "UseIPv6v4",
            6 => "ForceIP",
            7 => "ForceIPv4",
            8 => "ForceIPv6",
            9 => "ForceIPv4v6",
            10 => "ForceIPv6v4",
            _ => "",
        }
    }

    fn strategy_id(name: &str) -> i32 {
        match name.to_ascii_lowercase().as_str() {
            "useip" => 1,
            "useipv4" => 2,
            "useipv6" => 3,
            "useipv4v6" | "useip46" => 4,
            "useipv6v4" | "useip64" => 5,
            "forceip" => 6,
            "forceipv4" => 7,
            "forceipv6" => 8,
            "forceipv4v6" | "forceip46" => 9,
            "forceipv6v4" | "forceip64" => 10,
            _ => 0,
        }
    }

    fn parse_domain_rule_with(raw: &str, default_type: i32) -> XResult<DomainRule> {
        let mut rule = raw.to_owned();
        if let Some(rest) = rule.strip_prefix("geosite:") {
            rule = format!("ext:geosite.dat:{rest}");
        }
        let ext = ["ext:", "ext-domain:", "ext-site:"]
            .into_iter()
            .find_map(|prefix| rule.strip_prefix(prefix).map(str::to_owned));
        let value = if let Some(rest) = ext {
            let (file, code_with_attrs) = rest
                .split_once(':')
                .ok_or_else(|| err("illegal domain rule: syntax error"))?;
            if file.is_empty() {
                return Err(err("illegal domain rule: empty file"));
            }
            if code_with_attrs.ends_with('@') || code_with_attrs.contains("@@") {
                return Err(err("illegal domain rule: empty attr"));
            }
            let (code, attrs) = code_with_attrs
                .split_once('@')
                .unwrap_or((code_with_attrs, ""));
            if code.is_empty() {
                return Err(err("illegal domain rule: empty code"));
            }
            DomainValue::Geosite(GeoSiteRule {
                file: file.to_owned(),
                code: code.to_ascii_uppercase(),
                attrs: attrs.to_ascii_lowercase(),
            })
        } else {
            let (kind, text) = if let Some(v) = rule.strip_prefix("regexp:") {
                (1, v)
            } else if let Some(v) = rule.strip_prefix("domain:") {
                (2, v)
            } else if let Some(v) = rule.strip_prefix("full:") {
                (3, v)
            } else if let Some(v) = rule.strip_prefix("keyword:") {
                (0, v)
            } else if let Some(substr) = rule.strip_prefix("dotless:") {
                let value = if substr.is_empty() {
                    "^[^.]*$".to_owned()
                } else if !substr.contains('.') {
                    format!("^[^.]*{substr}[^.]*$")
                } else {
                    return Err(err("illegal domain rule: dotless contains dot"));
                };
                return Ok(DomainRule {
                    value: Some(DomainValue::Custom(Domain {
                        r#type: 1,
                        value,
                        attribute: Vec::new(),
                    })),
                });
            } else {
                (default_type, rule.as_str())
            };
            DomainValue::Custom(Domain {
                r#type: kind,
                value: text.to_owned(),
                attribute: Vec::new(),
            })
        };
        Ok(DomainRule { value: Some(value) })
    }

    fn parse_domain_rules(values: &[String], default_type: i32) -> XResult<Vec<DomainRule>> {
        values
            .iter()
            .map(|value| parse_domain_rule_with(value, default_type))
            .collect()
    }

    fn domain_rule_strings(rules: Vec<DomainRule>) -> XResult<Vec<String>> {
        rules
            .into_iter()
            .map(|rule| match rule.value {
                Some(DomainValue::Geosite(geo)) => {
                    let mut value = match geo.file.as_str() {
                        "" | "geosite.dat" => format!("geosite:{}", geo.code),
                        file => format!("ext:{file}:{}", geo.code),
                    };
                    if !geo.attrs.is_empty() {
                        value.push('@');
                        value.push_str(&geo.attrs);
                    }
                    Ok(value)
                }
                Some(DomainValue::Custom(domain)) => {
                    let prefix = match domain.r#type {
                        0 => "keyword",
                        1 => "regexp",
                        2 => "domain",
                        3 => "full",
                        _ => return Err(err("invalid domain rule type")),
                    };
                    Ok(format!("{prefix}:{}", domain.value))
                }
                None => Err(err("missing domain rule")),
            })
            .collect()
    }

    fn parse_ip_rule(raw: &str) -> XResult<IpRule> {
        let mut text = raw;
        let mut reverse = false;
        while let Some(rest) = text.strip_prefix('!') {
            text = rest;
            reverse = !reverse;
        }
        let mut normalized = text.to_owned();
        if let Some(rest) = normalized.strip_prefix("geoip:") {
            normalized = format!("ext:geoip.dat:{rest}");
        }
        let ext = ["ext:", "ext-ip:"]
            .into_iter()
            .find_map(|prefix| normalized.strip_prefix(prefix).map(str::to_owned));
        let value = if let Some(rest) = ext {
            let (file, code) = rest
                .split_once(':')
                .ok_or_else(|| err("illegal ip rule: syntax error"))?;
            if file.is_empty() {
                return Err(err("illegal ip rule: empty file"));
            }
            let mut code = code;
            let mut code_reverse = false;
            while let Some(rest) = code.strip_prefix('!') {
                code = rest;
                code_reverse = !code_reverse;
            }
            if code.is_empty() {
                return Err(err("illegal ip rule: empty code"));
            }
            IpValue::Geoip(GeoIpRule {
                file: file.to_owned(),
                code: code.to_ascii_uppercase(),
                reverse_match: reverse != code_reverse,
            })
        } else {
            let (address, prefix) = text.split_once('/').unwrap_or((text, ""));
            let address: IpAddr = address
                .trim_matches(['[', ']'])
                .parse()
                .map_err(|_| err(format!("illegal ip rule: {raw}")))?;
            let max_prefix = if address.is_ipv4() { 32 } else { 128 };
            let prefix = if prefix.is_empty() {
                max_prefix
            } else {
                let parsed: u32 = prefix
                    .parse()
                    .map_err(|_| err(format!("invalid CIDR prefix: {prefix}")))?;
                if parsed > max_prefix {
                    return Err(err(format!("CIDR prefix {parsed} exceeds {max_prefix}")));
                }
                parsed
            };
            IpValue::Custom(CidrRule {
                cidr: Some(Cidr {
                    ip: ip_octets(address),
                    prefix,
                }),
                reverse_match: reverse,
            })
        };
        Ok(IpRule { value: Some(value) })
    }

    fn parse_ip_rules(values: &[String]) -> XResult<Vec<IpRule>> {
        values.iter().map(|value| parse_ip_rule(value)).collect()
    }

    fn ip_rule_strings(rules: Vec<IpRule>) -> XResult<Vec<String>> {
        rules
            .into_iter()
            .map(|rule| match rule.value {
                Some(IpValue::Geoip(geo)) => {
                    let inverse = if geo.reverse_match { "!" } else { "" };
                    Ok(match geo.file.as_str() {
                        "" | "geoip.dat" => format!("geoip:{inverse}{}", geo.code),
                        file => format!("ext-ip:{file}:{inverse}{}", geo.code),
                    })
                }
                Some(IpValue::Custom(custom)) => {
                    let cidr = custom.cidr.ok_or_else(|| err("missing CIDR"))?;
                    let address = ip_string(&cidr.ip)?;
                    let inverse = if custom.reverse_match { "!" } else { "" };
                    Ok(format!("{inverse}{address}/{}", cidr.prefix))
                }
                None => Err(err("missing IP rule")),
            })
            .collect()
    }

    fn decode_sniffing(sniffing: SniffingConfig) -> XResult<cfg::SniffingConfig> {
        Ok(cfg::SniffingConfig {
            Enabled: sniffing.enabled,
            DestOverride: sniffing.destination_override,
            RouteOnly: sniffing.route_only,
            MetadataOnly: sniffing.metadata_only,
            DomainsExcluded: domain_rule_strings(sniffing.domains_excluded)?,
            IPsExcluded: ip_rule_strings(sniffing.ips_excluded)?,
        })
    }

    fn encode_sniffing(sniffing: &cfg::SniffingConfig) -> XResult<SniffingConfig> {
        Ok(SniffingConfig {
            enabled: sniffing.Enabled,
            destination_override: sniffing.DestOverride.clone(),
            domains_excluded: parse_domain_rules(&sniffing.DomainsExcluded, 0)?,
            metadata_only: sniffing.MetadataOnly,
            route_only: sniffing.RouteOnly,
            ips_excluded: parse_ip_rules(&sniffing.IPsExcluded)?,
        })
    }

    fn decode_socket(socket: SocketConfig) -> cfg::SocketConfig {
        cfg::SocketConfig {
            DialerProxy: socket.dialer_proxy,
            Mark: socket.mark,
            TFO: socket.tfo,
            tcp_no_delay: None,
            TProxy: match socket.tproxy {
                1 => "tproxy",
                2 => "redirect",
                _ => "",
            }
            .into(),
            ReceiveOriginalDestAddress: socket.receive_original_dest_address,
            AcceptProxyProtocol: socket.accept_proxy_protocol,
            DomainStrategy: strategy_name(socket.domain_strategy).into(),
            TCPKeepAliveInterval: socket.tcp_keep_alive_interval,
            TCPKeepAliveIdle: socket.tcp_keep_alive_idle,
            TCPCongestion: socket.tcp_congestion,
            TCPWindowClamp: socket.tcp_window_clamp,
            TCPMaxSeg: socket.tcp_max_seg,
            Penetrate: socket.penetrate,
            TCPUserTimeout: socket.tcp_user_timeout,
            V6only: socket.v6only,
            Interface: socket.interface,
            TcpMptcp: socket.tcp_mptcp,
            CustomSockopt: socket
                .custom_sockopt
                .into_iter()
                .map(|c| cfg::CustomSockoptConfig {
                    System: c.system,
                    Network: c.network,
                    Level: c.level,
                    Opt: c.opt,
                    Value: c.value,
                    Type: c.r#type,
                })
                .collect(),
            AddressPortStrategy: match socket.address_port_strategy {
                1 => "srvPortOnly",
                2 => "srvAddressOnly",
                3 => "srvPortAndAddress",
                4 => "txtPortOnly",
                5 => "txtAddressOnly",
                6 => "txtPortAndAddress",
                _ => "",
            }
            .into(),
            HappyEyeballsSettings: socket.happy_eyeballs.map_or_else(
                cfg::HappyEyeballsConfig::default,
                |h| cfg::HappyEyeballsConfig {
                    PrioritizeIPv6: h.prioritize_ipv6,
                    TryDelayMs: h.try_delay_ms,
                    Interleave: h.interleave,
                    MaxConcurrentTry: h.max_concurrent_try,
                },
            ),
            TrustedXForwardedFor: socket.trusted_x_forwarded_for,
        }
    }

    fn encode_socket(socket: &cfg::SocketConfig) -> SocketConfig {
        let address_port_strategy = match socket.AddressPortStrategy.to_ascii_lowercase().as_str() {
            "srvportonly" => 1,
            "srvaddressonly" => 2,
            "srvportandaddress" => 3,
            "txtportonly" => 4,
            "txtaddressonly" => 5,
            "txtportandaddress" => 6,
            _ => 0,
        };
        SocketConfig {
            mark: socket.Mark,
            tfo: socket.TFO,
            tproxy: match socket.TProxy.to_ascii_lowercase().as_str() {
                "tproxy" => 1,
                "redirect" => 2,
                _ => 0,
            },
            receive_original_dest_address: socket.ReceiveOriginalDestAddress,
            accept_proxy_protocol: socket.AcceptProxyProtocol,
            domain_strategy: strategy_id(&socket.DomainStrategy),
            dialer_proxy: socket.DialerProxy.clone(),
            tcp_keep_alive_interval: socket.TCPKeepAliveInterval,
            tcp_keep_alive_idle: socket.TCPKeepAliveIdle,
            tcp_congestion: socket.TCPCongestion.clone(),
            interface: socket.Interface.clone(),
            v6only: socket.V6only,
            tcp_window_clamp: socket.TCPWindowClamp,
            tcp_user_timeout: socket.TCPUserTimeout,
            tcp_max_seg: socket.TCPMaxSeg,
            penetrate: socket.Penetrate,
            tcp_mptcp: socket.TcpMptcp,
            custom_sockopt: socket
                .CustomSockopt
                .iter()
                .map(|c| CustomSockopt {
                    system: c.System.clone(),
                    network: c.Network.clone(),
                    level: c.Level.clone(),
                    opt: c.Opt.clone(),
                    value: c.Value.clone(),
                    r#type: c.Type.clone(),
                })
                .collect(),
            address_port_strategy,
            happy_eyeballs: Some(HappyEyeballsConfigProto {
                prioritize_ipv6: socket.HappyEyeballsSettings.PrioritizeIPv6,
                interleave: socket.HappyEyeballsSettings.Interleave,
                try_delay_ms: socket.HappyEyeballsSettings.TryDelayMs,
                max_concurrent_try: socket.HappyEyeballsSettings.MaxConcurrentTry,
            }),
            trusted_x_forwarded_for: socket.TrustedXForwardedFor.clone(),
        }
    }

    fn read_file_or_string(file: &str, lines: &[String]) -> XResult<Vec<u8>> {
        if !file.is_empty() {
            return std::fs::read(file).map_err(|e| err(format!("failed to read {file}: {e}")));
        }
        if !lines.is_empty() {
            return Ok(lines.join("\n").into_bytes());
        }
        Ok(Vec::new())
    }

    fn decode_tls_config(config: TlsConfigProto) -> cfg::TLSConfig {
        cfg::TLSConfig {
            AllowInsecure: false,
            Certs: config
                .certificate
                .into_iter()
                .map(|cert| cfg::TLSCertConfig {
                    CertFile: cert.certificate_path.clone(),
                    KeyFile: cert.key_path.clone(),
                    CertStr: if cert.certificate.is_empty() {
                        Vec::new()
                    } else {
                        vec![String::from_utf8_lossy(&cert.certificate).into_owned()]
                    },
                    KeyStr: if cert.key.is_empty() {
                        Vec::new()
                    } else {
                        vec![String::from_utf8_lossy(&cert.key).into_owned()]
                    },
                    Usage: match cert.usage {
                        1 => "verify",
                        2 => "issue",
                        _ => "encipherment",
                    }
                    .into(),
                    OcspStapling: cert.ocsp_stapling,
                    OneTimeLoading: cert.one_time_loading,
                    BuildChain: cert.build_chain,
                })
                .collect(),
            ServerName: config.server_name,
            ALPN: config.next_protocol,
            EnableSessionResumption: config.enable_session_resumption,
            DisableSystemRoot: config.disable_system_root,
            MinVersion: config.min_version,
            MaxVersion: config.max_version,
            CipherSuites: config.cipher_suites,
            Fingerprint: config.fingerprint,
            RejectUnknownSNI: config.reject_unknown_sni,
            CurvePreferences: config.curve_preferences,
            MasterKeyLog: config.master_key_log,
            PinnedPeerCertSha256: config
                .pinned_peer_cert_sha256
                .into_iter()
                .map(hex::encode)
                .collect(),
            pinned_peer_certificate_chain_sha256: Vec::new(),
            VerifyPeerCertByName: config.verify_peer_cert_by_name,
            ECHServerKeys: if config.ech_server_keys.is_empty() {
                String::new()
            } else {
                STANDARD.encode(&config.ech_server_keys)
            },
            ECHConfigList: config.ech_config_list,
            ECHSocketSettings: config
                .ech_socket_settings
                .map(|socket| Box::new(decode_socket(socket))),
            UseSystemCA: config.use_system_ca,
        }
    }

    fn encode_tls_config(config: &cfg::TLSConfig) -> XResult<TlsConfigProto> {
        let mut certificate = Vec::with_capacity(config.Certs.len());
        for cert in &config.Certs {
            let cert_bytes = read_file_or_string(&cert.CertFile, &cert.CertStr)?;
            let key_bytes = if !cert.KeyFile.is_empty() || !cert.KeyStr.is_empty() {
                read_file_or_string(&cert.KeyFile, &cert.KeyStr)?
            } else {
                Vec::new()
            };
            certificate.push(TlsCertificateProto {
                certificate: cert_bytes,
                key: key_bytes,
                usage: match cert.Usage.to_ascii_lowercase().as_str() {
                    "verify" => 1,
                    "issue" => 2,
                    _ => 0,
                },
                ocsp_stapling: cert.OcspStapling,
                certificate_path: cert.CertFile.clone(),
                key_path: cert.KeyFile.clone(),
                one_time_loading: cert.OneTimeLoading
                    || (cert.CertFile.is_empty() && cert.KeyFile.is_empty()),
                build_chain: cert.BuildChain,
            });
        }
        let mut pinned = Vec::new();
        for value in &config.PinnedPeerCertSha256 {
            for item in value.split(',') {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                let bytes = hex::decode(item.replace(':', ""))
                    .map_err(|e| err(format!("invalid pinnedPeerCertSha256: {e}")))?;
                if bytes.len() != 32 {
                    return Err(err("incorrect pinnedPeerCertSha256 length"));
                }
                pinned.push(bytes);
            }
        }
        let mut verify_names = Vec::new();
        for value in &config.VerifyPeerCertByName {
            for item in value.split(',') {
                let item = item.trim();
                if !item.is_empty() {
                    verify_names.push(item.to_owned());
                }
            }
        }
        let ech_server_keys = if config.ECHServerKeys.is_empty() {
            Vec::new()
        } else {
            STANDARD
                .decode(&config.ECHServerKeys)
                .map_err(|e| err(format!("invalid ECH server keys: {e}")))?
        };
        Ok(TlsConfigProto {
            certificate,
            server_name: config.ServerName.clone(),
            next_protocol: config.ALPN.clone(),
            enable_session_resumption: config.EnableSessionResumption,
            disable_system_root: config.DisableSystemRoot,
            min_version: config.MinVersion.clone(),
            max_version: config.MaxVersion.clone(),
            cipher_suites: config.CipherSuites.clone(),
            fingerprint: config.Fingerprint.to_ascii_lowercase(),
            reject_unknown_sni: config.RejectUnknownSNI,
            master_key_log: config.MasterKeyLog.clone(),
            curve_preferences: config.CurvePreferences.clone(),
            verify_peer_cert_by_name: verify_names,
            ech_server_keys,
            ech_config_list: config.ECHConfigList.clone(),
            ech_socket_settings: config.ECHSocketSettings.as_deref().map(encode_socket),
            pinned_peer_cert_sha256: pinned,
            use_system_ca: config.UseSystemCA,
        })
    }

    fn trim_zeros(bytes: &[u8]) -> &[u8] {
        let end = bytes
            .iter()
            .rposition(|b| *b != 0)
            .map_or(0, |index| index + 1);
        &bytes[..end]
    }

    fn decode_reality_config(config: RealityConfigProto) -> cfg::REALITYConfig {
        let version = |bytes: &[u8]| {
            bytes
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(".")
        };
        let fallback = |value: Option<RealityLimitFallbackProto>| {
            value.map_or_default(|v| cfg::LimitFallback {
                AfterBytes: v.after_bytes,
                BytesPerSec: v.bytes_per_sec,
                BurstBytesPerSec: v.burst_bytes_per_sec,
            })
        };
        cfg::REALITYConfig {
            MasterKeyLog: config.master_key_log,
            Show: config.show,
            Dest: config.dest,
            Type: config.r#type,
            Xver: config.xver,
            ServerNames: config.server_names,
            PrivateKey: if config.private_key.is_empty() {
                String::new()
            } else {
                URL_SAFE_NO_PAD.encode(&config.private_key)
            },
            MinClientVer: version(&config.min_client_ver),
            MaxClientVer: version(&config.max_client_ver),
            MaxTimeDiff: config.max_time_diff,
            ShortIds: config
                .short_ids
                .iter()
                .map(|bytes| hex::encode(trim_zeros(bytes)))
                .collect(),
            Mldsa65Seed: if config.mldsa65_seed.is_empty() {
                String::new()
            } else {
                URL_SAFE_NO_PAD.encode(&config.mldsa65_seed)
            },
            LimitFallbackUpload: fallback(config.limit_fallback_upload),
            LimitFallbackDownload: fallback(config.limit_fallback_download),
            Fingerprint: config.fingerprint,
            ServerName: config.server_name,
            PublicKey: if config.public_key.is_empty() {
                String::new()
            } else {
                URL_SAFE_NO_PAD.encode(&config.public_key)
            },
            ShortId: hex::encode(trim_zeros(&config.short_id)),
            Mldsa65Verify: if config.mldsa65_verify.is_empty() {
                String::new()
            } else {
                URL_SAFE_NO_PAD.encode(&config.mldsa65_verify)
            },
            SpiderX: config.spider_x,
            SpiderY: config.spider_y,
            Target: None,
            Password: String::new(),
        }
    }

    fn encode_fixed_short_id(value: &str) -> XResult<Vec<u8>> {
        let mut bytes =
            hex::decode(value).map_err(|e| err(format!("invalid short id {value}: {e}")))?;
        if bytes.len() > 8 {
            return Err(err("short id is longer than 8 bytes"));
        }
        bytes.resize(8, 0);
        Ok(bytes)
    }

    fn encode_version(value: &str) -> Vec<u8> {
        if value.is_empty() {
            return Vec::new();
        }
        value
            .split('.')
            .map(|part| part.parse::<u8>().unwrap_or_default())
            .collect()
    }

    fn decode_b64url(value: &str) -> XResult<Vec<u8>> {
        if value.is_empty() {
            return Ok(Vec::new());
        }
        URL_SAFE_NO_PAD
            .decode(value)
            .map_err(|e| err(format!("invalid base64url: {e}")))
    }

    fn reality_spider_y(spider_x: &str) -> Vec<i64> {
        let mut y = vec![0i64; 10];
        let Some((_, query)) = spider_x.split_once('?') else {
            return y;
        };
        let mut values = std::collections::HashMap::new();
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                values.insert(key, value);
            }
        }
        for (param, index) in [("p", 0usize), ("c", 2), ("t", 4), ("i", 6), ("r", 8)] {
            if let Some(value) = values.get(param) {
                let mut parts = value.split('-');
                let first = parts
                    .next()
                    .and_then(|part| part.parse::<i64>().ok())
                    .unwrap_or(0);
                let second = parts
                    .next()
                    .and_then(|part| part.parse::<i64>().ok())
                    .unwrap_or(first);
                y[index] = first;
                y[index + 1] = second;
            }
        }
        y
    }

    fn encode_reality_config(config: &cfg::REALITYConfig) -> XResult<RealityConfigProto> {
        let fallback = |value: &cfg::LimitFallback| RealityLimitFallbackProto {
            after_bytes: value.AfterBytes,
            bytes_per_sec: value.BytesPerSec,
            burst_bytes_per_sec: value.BurstBytesPerSec,
        };
        let server = !config.Dest.is_empty();
        if server {
            let mut dest = config.Dest.clone();
            let mut kind = config.Type.clone();
            if kind.is_empty() && !dest.is_empty() {
                if dest.starts_with('@') || dest.starts_with('/') {
                    kind = "unix".into();
                } else {
                    if dest.parse::<u16>().is_ok() {
                        dest = format!("localhost:{dest}");
                    }
                    if dest.rsplit_once(':').is_some_and(|(host, port)| {
                        !host.contains(':') && port.parse::<u16>().is_ok()
                    }) {
                        kind = "tcp".into();
                    }
                }
            }
            Ok(RealityConfigProto {
                show: config.Show,
                dest,
                r#type: kind,
                xver: config.Xver,
                server_names: config.ServerNames.clone(),
                private_key: decode_b64url(&config.PrivateKey)?,
                min_client_ver: encode_version(&config.MinClientVer),
                max_client_ver: encode_version(&config.MaxClientVer),
                max_time_diff: config.MaxTimeDiff,
                short_ids: config
                    .ShortIds
                    .iter()
                    .map(|value| encode_fixed_short_id(value))
                    .collect::<XResult<_>>()?,
                mldsa65_seed: decode_b64url(&config.Mldsa65Seed)?,
                limit_fallback_upload: Some(fallback(&config.LimitFallbackUpload)),
                limit_fallback_download: Some(fallback(&config.LimitFallbackDownload)),
                fingerprint: String::new(),
                server_name: String::new(),
                public_key: Vec::new(),
                short_id: Vec::new(),
                mldsa65_verify: Vec::new(),
                spider_x: String::new(),
                spider_y: config.SpiderY.clone(),
                master_key_log: config.MasterKeyLog.clone(),
            })
        } else {
            let spider_x = if config.SpiderX.is_empty() {
                "/".to_owned()
            } else {
                config.SpiderX.clone()
            };
            let spider_y = if config.SpiderY.is_empty() {
                reality_spider_y(&spider_x)
            } else {
                config.SpiderY.clone()
            };
            // Go removes the spider parameters from the query string.
            let mut clean_spider_x = spider_x.clone();
            if let Some((base, query)) = spider_x.split_once('?') {
                let kept: Vec<&str> = query
                    .split('&')
                    .filter(|pair| {
                        let key = pair.split_once('=').map_or(*pair, |(k, _)| k);
                        !matches!(key, "p" | "c" | "t" | "i" | "r")
                    })
                    .filter(|pair| !pair.is_empty())
                    .collect();
                clean_spider_x = if kept.is_empty() {
                    base.to_owned()
                } else {
                    format!("{base}?{}", kept.join("&"))
                };
            }
            Ok(RealityConfigProto {
                show: config.Show,
                dest: String::new(),
                r#type: String::new(),
                xver: 0,
                server_names: Vec::new(),
                private_key: Vec::new(),
                min_client_ver: Vec::new(),
                max_client_ver: Vec::new(),
                max_time_diff: 0,
                short_ids: Vec::new(),
                mldsa65_seed: Vec::new(),
                limit_fallback_upload: None,
                limit_fallback_download: None,
                fingerprint: config.Fingerprint.to_ascii_lowercase(),
                server_name: config.ServerName.clone(),
                public_key: decode_b64url(&config.PublicKey)?,
                short_id: encode_fixed_short_id(&config.ShortId)?,
                mldsa65_verify: decode_b64url(&config.Mldsa65Verify)?,
                spider_x: clean_spider_x,
                spider_y,
                master_key_log: config.MasterKeyLog.clone(),
            })
        }
    }

    fn decode_http_header_config(config: HeadersHttpConfig) -> cfg::HeaderConfig {
        cfg::HeaderConfig {
            Type: "http".into(),
            Domain: String::new(),
            Request: config.request.map(|r| {
                Box::new(cfg::HttpHeaderConfig {
                    Version: r.version.map(|v| v.value).unwrap_or_default(),
                    Method: r.method.map(|v| v.value).unwrap_or_default(),
                    Path: r.uri,
                    Status: String::new(),
                    Reason: String::new(),
                    Headers: r.header.into_iter().map(|h| (h.name, h.value)).collect(),
                })
            }),
            Response: config.response.map(|r| {
                Box::new(cfg::HttpHeaderConfig {
                    Version: r.version.map(|v| v.value).unwrap_or_default(),
                    Method: String::new(),
                    Path: Vec::new(),
                    Status: r
                        .status
                        .as_ref()
                        .map(|s| s.code.clone())
                        .unwrap_or_default(),
                    Reason: r.status.map(|s| s.reason).unwrap_or_default(),
                    Headers: r.header.into_iter().map(|h| (h.name, h.value)).collect(),
                })
            }),
        }
    }

    fn encode_http_header_config(config: &cfg::HeaderConfig) -> HeadersHttpConfig {
        let headers = |map: &BTreeMap<String, Vec<String>>| {
            map.iter()
                .map(|(name, value)| HeadersHttpHeader {
                    name: name.clone(),
                    value: value.clone(),
                })
                .collect()
        };
        HeadersHttpConfig {
            request: config.Request.as_ref().map(|r| HeadersHttpRequest {
                version: Some(HeadersHttpVersion {
                    value: r.Version.clone(),
                }),
                method: Some(HeadersHttpMethod {
                    value: r.Method.clone(),
                }),
                uri: r.Path.clone(),
                header: headers(&r.Headers),
            }),
            response: config.Response.as_ref().map(|r| HeadersHttpResponse {
                version: Some(HeadersHttpVersion {
                    value: r.Version.clone(),
                }),
                status: Some(HeadersHttpStatus {
                    code: r.Status.clone(),
                    reason: r.Reason.clone(),
                }),
                header: headers(&r.Headers),
            }),
        }
    }

    fn decode_raw_config(config: RawConfigProto) -> XResult<cfg::TCPConfig> {
        let header = match config.header_settings.as_ref() {
            Some(tm)
                if canonical_type(&tm.r#type) == "xray.transport.internet.headers.http.Config" =>
            {
                Some(decode_http_header_config(decode_msg(
                    tm,
                    "xray.transport.internet.headers.http.Config",
                )?))
            }
            _ => None,
        };
        Ok(cfg::TCPConfig {
            HeaderConfig: header,
            AcceptProxyProtocol: config.accept_proxy_protocol,
        })
    }

    fn encode_raw_config(config: &cfg::TCPConfig) -> RawConfigProto {
        let header_settings = config.HeaderConfig.as_ref().and_then(|header| {
            (header.Type.eq_ignore_ascii_case("http") || header.Type.is_empty()).then(|| {
                encode_msg(
                    "xray.transport.internet.headers.http.Config",
                    &encode_http_header_config(header),
                )
            })
        });
        RawConfigProto {
            header_settings,
            accept_proxy_protocol: config.AcceptProxyProtocol,
        }
    }

    fn split_ed(path: &str, ed: u32) -> String {
        if ed == 0 {
            return path.to_owned();
        }
        let separator = if path.contains('?') { '&' } else { '?' };
        format!("{path}{separator}ed={ed}")
    }

    fn take_ed(path: &str) -> (String, u32) {
        let Some((base, query)) = path.split_once('?') else {
            return (path.to_owned(), 0);
        };
        let mut kept = Vec::new();
        let mut ed = 0;
        for pair in query.split('&') {
            if let Some(value) = pair.strip_prefix("ed=") {
                ed = value.parse().unwrap_or_default();
            } else if !pair.is_empty() {
                kept.push(pair);
            }
        }
        if kept.is_empty() {
            (base.to_owned(), ed)
        } else {
            (format!("{base}?{}", kept.join("&")), ed)
        }
    }

    fn split_range(range: Option<SplitHttpRangeProto>) -> cfg::Int32Range {
        range.map_or_default(|r| cfg::Int32Range {
            From: r.from,
            To: r.to,
        })
    }

    fn encode_split_range(range: &cfg::Int32Range) -> SplitHttpRangeProto {
        SplitHttpRangeProto {
            from: range.From,
            to: range.To,
        }
    }

    fn decode_xmux(xmux: Option<SplitHttpXmuxProto>) -> cfg::XmuxConfig {
        xmux.map_or_default(|x| cfg::XmuxConfig {
            MaxConcurrency: split_range(x.max_concurrency),
            MaxConnections: split_range(x.max_connections),
            CMaxReuseTimes: split_range(x.c_max_reuse_times),
            HMaxRequestTimes: split_range(x.h_max_request_times),
            HMaxReusableSecs: split_range(x.h_max_reusable_secs),
            HKeepAlivePeriod: x.h_keep_alive_period,
        })
    }

    fn encode_xmux(xmux: &cfg::XmuxConfig) -> SplitHttpXmuxProto {
        SplitHttpXmuxProto {
            max_concurrency: Some(encode_split_range(&xmux.MaxConcurrency)),
            max_connections: Some(encode_split_range(&xmux.MaxConnections)),
            c_max_reuse_times: Some(encode_split_range(&xmux.CMaxReuseTimes)),
            h_max_request_times: Some(encode_split_range(&xmux.HMaxRequestTimes)),
            h_max_reusable_secs: Some(encode_split_range(&xmux.HMaxReusableSecs)),
            h_keep_alive_period: xmux.HKeepAlivePeriod,
        }
    }

    fn xmux_is_zero(xmux: &cfg::XmuxConfig) -> bool {
        xmux.MaxConcurrency == cfg::Int32Range::default()
            && xmux.MaxConnections == cfg::Int32Range::default()
            && xmux.CMaxReuseTimes == cfg::Int32Range::default()
            && xmux.HMaxRequestTimes == cfg::Int32Range::default()
            && xmux.HMaxReusableSecs == cfg::Int32Range::default()
            && xmux.HKeepAlivePeriod == 0
    }

    fn decode_split_http(config: SplitHttpConfigProto) -> XResult<cfg::SplitHTTPConfig> {
        Ok(cfg::SplitHTTPConfig {
            Host: config.host,
            Path: config.path,
            Mode: config.mode,
            Headers: config.headers.into_iter().collect(),
            XPaddingBytes: split_range(config.x_padding_bytes),
            XPaddingObfsMode: config.x_padding_obfs_mode,
            XPaddingKey: config.x_padding_key,
            XPaddingHeader: config.x_padding_header,
            XPaddingPlacement: config.x_padding_placement,
            XPaddingMethod: config.x_padding_method,
            UplinkHTTPMethod: config.uplink_http_method,
            SessionIDPlacement: config.session_id_placement,
            SessionIDKey: config.session_id_key,
            SessionIDTable: config.session_id_table,
            SessionIDLength: split_range(config.session_id_length),
            SeqPlacement: config.seq_placement,
            SeqKey: config.seq_key,
            UplinkDataPlacement: config.uplink_data_placement,
            UplinkDataKey: config.uplink_data_key,
            UplinkChunkSize: split_range(config.uplink_chunk_size),
            NoGRPCHeader: config.no_grpc_header,
            NoSSEHeader: config.no_sse_header,
            ScMaxEachPostBytes: split_range(config.sc_max_each_post_bytes),
            ScMinPostsIntervalMs: split_range(config.sc_min_posts_interval_ms),
            ScMaxBufferedPosts: config.sc_max_buffered_posts,
            ScStreamUpServerSecs: split_range(config.sc_stream_up_server_secs),
            ServerMaxHeaderBytes: config.server_max_header_bytes,
            Xmux: decode_xmux(config.xmux),
            DownloadSettings: config
                .download_settings
                .map(|down| decode_stream_config(down).map(Box::new))
                .transpose()?,
            H2Params: if config.h2_params.is_empty() {
                None
            } else {
                serde_json::from_slice(&config.h2_params).ok()
            },
            Extra: None,
        })
    }

    fn encode_split_http(config: &cfg::SplitHTTPConfig) -> XResult<SplitHttpConfigProto> {
        let mut mode = config.Mode.clone();
        if mode.is_empty() {
            mode = "auto".into();
        }
        let mut headers: BTreeMap<String, String> = config.Headers.clone().into_iter().collect();
        if headers.keys().any(|k| k.eq_ignore_ascii_case("host")) {
            return Err(err("XHTTP headers cannot contain Host"));
        }
        let x_padding_key = if config.XPaddingKey.is_empty() {
            "x_padding".to_owned()
        } else {
            config.XPaddingKey.clone()
        };
        let x_padding_header = if config.XPaddingHeader.is_empty() {
            "X-Padding".to_owned()
        } else {
            config.XPaddingHeader.clone()
        };
        let x_padding_placement = if config.XPaddingPlacement.is_empty() {
            "queryInHeader".to_owned()
        } else {
            config.XPaddingPlacement.clone()
        };
        let x_padding_method = if config.XPaddingMethod.is_empty() {
            "repeat-x".to_owned()
        } else {
            config.XPaddingMethod.clone()
        };
        let uplink_data_placement = if config.UplinkDataPlacement.is_empty() {
            "auto".to_owned()
        } else {
            config.UplinkDataPlacement.clone()
        };
        let uplink_http_method = if config.UplinkHTTPMethod.is_empty() {
            "POST".to_owned()
        } else {
            config.UplinkHTTPMethod.to_ascii_uppercase()
        };
        let session_id_placement = if config.SessionIDPlacement.is_empty() {
            "path".to_owned()
        } else {
            config.SessionIDPlacement.clone()
        };
        let seq_placement = if config.SeqPlacement.is_empty() {
            "path".to_owned()
        } else {
            config.SeqPlacement.clone()
        };
        let mut session_id_key = config.SessionIDKey.clone();
        if session_id_placement != "path" && session_id_key.is_empty() {
            session_id_key = match session_id_placement.as_str() {
                "cookie" | "query" => "x_session".into(),
                "header" => "X-Session".into(),
                _ => String::new(),
            };
        }
        let mut seq_key = config.SeqKey.clone();
        if seq_placement != "path" && seq_key.is_empty() {
            seq_key = match seq_placement.as_str() {
                "cookie" | "query" => "x_seq".into(),
                "header" => "X-Seq".into(),
                _ => String::new(),
            };
        }
        let mut uplink_data_key = config.UplinkDataKey.clone();
        if uplink_data_placement != "body" && uplink_data_key.is_empty() {
            uplink_data_key = match uplink_data_placement.as_str() {
                "cookie" => "x_data".into(),
                "auto" | "header" => "X-Data".into(),
                _ => String::new(),
            };
        }
        let mut xmux = config.Xmux.clone();
        if xmux_is_zero(&xmux) {
            xmux.MaxConnections = cfg::Int32Range { From: 3, To: 3 };
            xmux.HMaxRequestTimes = cfg::Int32Range { From: 600, To: 900 };
            xmux.HMaxReusableSecs = cfg::Int32Range {
                From: 1800,
                To: 3000,
            };
        }
        if xmux.MaxConnections.To > 0 && xmux.MaxConcurrency.To > 0 {
            return Err(err(
                "maxConnections cannot be specified together with maxConcurrency",
            ));
        }
        // silence unused mut warning when no header removal happens
        let _ = &mut headers;
        Ok(SplitHttpConfigProto {
            host: config.Host.clone(),
            path: config.Path.clone(),
            mode,
            headers,
            x_padding_bytes: Some(encode_split_range(&config.XPaddingBytes)),
            no_grpc_header: config.NoGRPCHeader,
            no_sse_header: config.NoSSEHeader,
            sc_max_each_post_bytes: Some(encode_split_range(&config.ScMaxEachPostBytes)),
            sc_min_posts_interval_ms: Some(encode_split_range(&config.ScMinPostsIntervalMs)),
            sc_max_buffered_posts: config.ScMaxBufferedPosts,
            sc_stream_up_server_secs: Some(encode_split_range(&config.ScStreamUpServerSecs)),
            xmux: Some(encode_xmux(&xmux)),
            download_settings: config
                .DownloadSettings
                .as_deref()
                .map(encode_stream_config)
                .transpose()?,
            x_padding_obfs_mode: config.XPaddingObfsMode,
            x_padding_key,
            x_padding_header,
            x_padding_placement,
            x_padding_method,
            uplink_http_method,
            session_id_placement,
            session_id_key,
            seq_key,
            seq_placement,
            uplink_data_placement,
            uplink_data_key,
            uplink_chunk_size: Some(encode_split_range(&config.UplinkChunkSize)),
            server_max_header_bytes: config.ServerMaxHeaderBytes,
            session_id_table: config.SessionIDTable.clone(),
            session_id_length: Some(encode_split_range(&config.SessionIDLength)),
            h2_params: config
                .H2Params
                .as_ref()
                .and_then(|params| serde_json::to_vec(params).ok())
                .unwrap_or_default(),
        })
    }

    fn decode_hysteria_transport(proto: HysteriaTransportConfigProto) -> cfg::HysteriaConfig {
        cfg::HysteriaConfig {
            Version: 2,
            Auth: proto.auth,
            UdpIdleTimeout: if proto.udp_idle_timeout == 0 {
                60
            } else {
                proto.udp_idle_timeout
            },
            Masquerade: cfg::Masquerade {
                Type: proto.masq_type,
                Dir: proto.masq_file,
                Url: proto.masq_url,
                RewriteHost: proto.masq_url_rewrite_host,
                XForwarded: proto.masq_url_x_forwarded,
                Insecure: proto.masq_url_insecure,
                Content: proto.masq_string,
                Headers: proto.masq_string_headers.into_iter().collect(),
                StatusCode: proto.masq_string_status_code,
            },
        }
    }

    fn encode_hysteria_transport(config: &cfg::HysteriaConfig) -> HysteriaTransportConfigProto {
        HysteriaTransportConfigProto {
            auth: config.Auth.clone(),
            udp_idle_timeout: if config.UdpIdleTimeout == 0 {
                60
            } else {
                config.UdpIdleTimeout
            },
            masq_type: config.Masquerade.Type.clone(),
            masq_file: config.Masquerade.Dir.clone(),
            masq_url: config.Masquerade.Url.clone(),
            masq_url_rewrite_host: config.Masquerade.RewriteHost,
            masq_url_x_forwarded: config.Masquerade.XForwarded,
            masq_url_insecure: config.Masquerade.Insecure,
            masq_string: config.Masquerade.Content.clone(),
            masq_string_headers: config.Masquerade.Headers.clone().into_iter().collect(),
            masq_string_status_code: config.Masquerade.StatusCode,
        }
    }

    fn decode_key_bytes(value: &str) -> XResult<Vec<u8>> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(Vec::new());
        }
        let decoded = if value.contains("-----BEGIN") {
            let body: String = value
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<Vec<_>>()
                .join("")
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            STANDARD
                .decode(body.as_bytes())
                .or_else(|_| URL_SAFE_NO_PAD.decode(body.trim_end_matches('=')))
        } else {
            STANDARD
                .decode(value)
                .or_else(|_| URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')))
        };
        decoded.map_err(|e| err(format!("invalid key: {e}")))
    }

    fn encode_masque_transport(config: &cfg::MasqueConfig) -> XResult<MasqueTransportConfigProto> {
        let mut headers: BTreeMap<String, String> = config.Headers.clone().into_iter().collect();
        if !config.User.is_empty() || !config.Pass.is_empty() {
            if config.User.contains(':') {
                return Err(err("invalid masque user"));
            }
            let token = STANDARD.encode(format!("{}:{}", config.User, config.Pass));
            headers.insert("Authorization".into(), format!("Basic {token}"));
        }
        let mut host = config.Host.clone();
        let mut path = config.Path.clone();
        let warp = match &config.Warp {
            Some(warp) => {
                if host.is_empty() {
                    host = "cloudflareaccess.com".into();
                }
                if path.is_empty() {
                    path = "/".into();
                }
                if warp.Address.is_empty() {
                    return Err(err("masque warp address is not set"));
                }
                Some(MasqueWarpProto {
                    private_key: decode_key_bytes(&warp.PrivateKey)?,
                    public_key: decode_key_bytes(&warp.PublicKey)?,
                    address: warp.Address.clone(),
                })
            }
            None => None,
        };
        if path.is_empty() {
            path = "/.well-known/masque/ip/*/*/".into();
        }
        let path = path
            .replace("{target}", "*")
            .replace("{ipproto}", "*")
            .replace("{?target,ipproto}", "?target=*&ipproto=*")
            .replace("{?ipproto,target}", "?ipproto=*&target=*")
            .replace("{&target,ipproto}", "&target=*&ipproto=*")
            .replace("{&ipproto,target}", "&ipproto=*&target=*");
        if !path.starts_with('/') || path.contains(['{', '}']) {
            return Err(err("invalid masque path"));
        }
        let mut xmux = config.Xmux.clone();
        if xmux_is_zero(&xmux) {
            xmux.MaxConnections = cfg::Int32Range { From: 1, To: 1 };
            xmux.HMaxReusableSecs = cfg::Int32Range {
                From: 1800,
                To: 3000,
            };
        }
        Ok(MasqueTransportConfigProto {
            host,
            path,
            headers,
            warp,
            xmux: Some(encode_xmux(&xmux)),
        })
    }

    fn decode_masque_transport(config: MasqueTransportConfigProto) -> XResult<cfg::MasqueConfig> {
        Ok(cfg::MasqueConfig {
            Host: config.host,
            Path: config.path,
            User: String::new(),
            Pass: String::new(),
            Headers: config.headers.into_iter().collect(),
            Warp: config.warp.map(|warp| cfg::MasqueWarpConfig {
                PrivateKey: STANDARD.encode(warp.private_key),
                PublicKey: STANDARD.encode(warp.public_key),
                Address: warp.address,
            }),
            Xmux: decode_xmux(config.xmux),
        })
    }

    fn encode_xdrive_transport(
        config: &cfg::XDriveConfig,
        h3: bool,
    ) -> XResult<XDriveTransportConfigProto> {
        let service = match config.Service.as_str() {
            "Google Drive" => "google-drive".to_owned(),
            other => other.to_owned(),
        };
        match service.as_str() {
            "local" => {}
            "google-drive" => {
                if config.Secrets.len() != 3 {
                    return Err(err(
                        "Google Drive needs 3 secrets in order of ClientID, ClientSecret, RefreshToken",
                    ));
                }
            }
            "template" => {
                if config.Template.is_none() {
                    return Err(err("service \"template\" needs a \"template\" object"));
                }
            }
            "s3" => {
                if config.S3.is_none() {
                    return Err(err("service \"s3\" needs an \"s3\" object"));
                }
            }
            other => return Err(err(format!("unknown \"service\": \"{other}\""))),
        }
        let mut xmux = config.Xmux.clone();
        if xmux_is_zero(&xmux) {
            xmux.MaxConnections = if service == "google-drive" && !h3 {
                cfg::Int32Range { From: 4, To: 4 }
            } else {
                cfg::Int32Range { From: 1, To: 1 }
            };
            xmux.HMaxReusableSecs = cfg::Int32Range {
                From: 1800,
                To: 3000,
            };
        }
        let template = match &config.Template {
            None | Some(Value::Null) => String::new(),
            Some(value) => serde_json::to_string(value).map_err(err)?,
        };
        Ok(XDriveTransportConfigProto {
            remote_folder: config.RemoteFolder.clone(),
            service,
            secrets: config.Secrets.clone(),
            segment_bytes: config.SegmentBytes,
            flush_interval_ms: config.FlushIntervalMs,
            poll_interval_ms: config.PollIntervalMs,
            max_poll_interval_ms: config.MaxPollIntervalMs,
            session_ttl_seconds: config.SessionTTLSeconds,
            concurrency: config.Concurrency,
            eager_window_ms: config.EagerWindowMs,
            hole_timeout_ms: config.HoleTimeoutMs,
            template,
            xmux: Some(encode_xmux(&xmux)),
            s3: config.S3.as_ref().map(|s3| XDriveS3ConfigProto {
                endpoint: s3.Endpoint.clone(),
                region: s3.Region.clone(),
                bucket: s3.Bucket.clone(),
                path_style: s3.PathStyle.unwrap_or(true),
            }),
        })
    }

    fn decode_xdrive_transport(config: XDriveTransportConfigProto) -> XResult<cfg::XDriveConfig> {
        Ok(cfg::XDriveConfig {
            RemoteFolder: config.remote_folder,
            Service: config.service,
            Secrets: config.secrets,
            SegmentBytes: config.segment_bytes,
            FlushIntervalMs: config.flush_interval_ms,
            PollIntervalMs: config.poll_interval_ms,
            MaxPollIntervalMs: config.max_poll_interval_ms,
            SessionTTLSeconds: config.session_ttl_seconds,
            Concurrency: config.concurrency,
            EagerWindowMs: config.eager_window_ms,
            HoleTimeoutMs: config.hole_timeout_ms,
            Template: if config.template.is_empty() {
                None
            } else {
                serde_json::from_str(&config.template).ok()
            },
            S3: config.s3.map(|s3| cfg::XDriveS3Config {
                Endpoint: s3.endpoint,
                Region: s3.region,
                Bucket: s3.bucket,
                PathStyle: Some(s3.path_style),
            }),
            Xmux: decode_xmux(config.xmux),
        })
    }

    fn parse_bandwidth(value: &Value) -> XResult<u64> {
        let text = match value {
            Value::Null => return Ok(0),
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => return Err(err("invalid bandwidth")),
        };
        let text = text.trim().to_ascii_lowercase();
        if text.is_empty() {
            return Ok(0);
        }
        let index = text
            .char_indices()
            .find(|(_, c)| !c.is_ascii_digit() && *c != '.')
            .map_or(text.len(), |(i, _)| i);
        let number: f64 = text[..index]
            .parse()
            .map_err(|_| err("invalid bandwidth"))?;
        let unit = text[index..].trim();
        let multiplier = match unit {
            "" | "b" | "bps" => 1.0,
            "k" | "kb" | "kbps" => 1_000.0,
            "m" | "mb" | "mbps" => 1_000_000.0,
            "g" | "gb" | "gbps" => 1_000_000_000.0,
            "t" | "tb" | "tbps" => 1_000_000_000_000.0,
            _ => return Err(err(format!("unsupported bandwidth unit: {unit}"))),
        };
        Ok((number * multiplier / 8.0) as u64)
    }

    fn encode_quic_params(config: &cfg::QuicParamsConfig) -> XResult<QuicParams> {
        let profile = config.BbrProfile.to_ascii_lowercase();
        let profile = match profile.as_str() {
            "" => "standard".to_owned(),
            "conservative" | "standard" | "aggressive" => profile,
            _ => return Err(err("unknown bbr profile")),
        };
        let up = parse_bandwidth(&config.BrutalUp)?;
        let down = parse_bandwidth(&config.BrutalDown)?;
        if up > 0 && up < 65536 {
            return Err(err("BrutalUp must be at least 65536 bytes per second"));
        }
        if down > 0 && down < 65536 {
            return Err(err("BrutalDown must be at least 65536 bytes per second"));
        }
        let congestion = config.Congestion.to_ascii_lowercase();
        match congestion.as_str() {
            "" | "brutal" | "reno" | "bbr" => {}
            "force-brutal" => {
                if up == 0 {
                    return Err(err("force-brutal requires up"));
                }
            }
            _ => return Err(err("unknown congestion control")),
        }
        for window in [
            config.InitStreamReceiveWindow,
            config.MaxStreamReceiveWindow,
            config.InitConnectionReceiveWindow,
            config.MaxConnectionReceiveWindow,
        ] {
            if window > 0 && window < 16384 {
                return Err(err("receive window must be at least 16384"));
            }
        }
        if config.MaxIdleTimeout != 0 && !(4..=120).contains(&config.MaxIdleTimeout) {
            return Err(err("MaxIdleTimeout must be between 4 and 120"));
        }
        if config.KeepAlivePeriod != 0 && !(2..=60).contains(&config.KeepAlivePeriod) {
            return Err(err("KeepAlivePeriod must be between 2 and 60"));
        }
        if config.MaxIncomingStreams != 0 && config.MaxIncomingStreams < 8 {
            return Err(err("MaxIncomingStreams must be at least 8"));
        }
        Ok(QuicParams {
            congestion,
            bbr_profile: profile,
            brutal_up: up,
            brutal_down: down,
            brutal_disable_loss_compensation: config.BrutalDisableLossCompensation,
            init_stream_receive_window: config.InitStreamReceiveWindow,
            max_stream_receive_window: config.MaxStreamReceiveWindow,
            init_conn_receive_window: config.InitConnectionReceiveWindow,
            max_conn_receive_window: config.MaxConnectionReceiveWindow,
            max_idle_timeout: config.MaxIdleTimeout,
            keep_alive_period: config.KeepAlivePeriod,
            disable_path_mtu_discovery: config.DisablePathMTUDiscovery,
            disable_chrome_parrot: config.DisableChromeParrot,
            disable_gso: config.DisableGSO,
            max_incoming_streams: config.MaxIncomingStreams,
            disable_stateless_reset: config.DisableStatelessReset,
        })
    }

    fn decode_quic_params(params: QuicParams) -> cfg::QuicParamsConfig {
        cfg::QuicParamsConfig {
            Congestion: params.congestion,
            Debug: false,
            BbrProfile: params.bbr_profile,
            BrutalUp: if params.brutal_up == 0 {
                Value::Null
            } else {
                Value::String(format!("{} bps", params.brutal_up.saturating_mul(8)))
            },
            BrutalDown: if params.brutal_down == 0 {
                Value::Null
            } else {
                Value::String(format!("{} bps", params.brutal_down.saturating_mul(8)))
            },
            BrutalDisableLossCompensation: params.brutal_disable_loss_compensation,
            InitStreamReceiveWindow: params.init_stream_receive_window,
            MaxStreamReceiveWindow: params.max_stream_receive_window,
            InitConnectionReceiveWindow: params.init_conn_receive_window,
            MaxConnectionReceiveWindow: params.max_conn_receive_window,
            MaxIdleTimeout: params.max_idle_timeout,
            KeepAlivePeriod: params.keep_alive_period,
            DisablePathMTUDiscovery: params.disable_path_mtu_discovery,
            DisableChromeParrot: params.disable_chrome_parrot,
            DisableGSO: params.disable_gso,
            MaxIncomingStreams: params.max_incoming_streams,
            DisableStatelessReset: params.disable_stateless_reset,
        }
    }

    fn encode_finalmask(
        finalmask: Option<&Value>,
    ) -> XResult<(Vec<TypedMessage>, Vec<TypedMessage>, Option<QuicParams>)> {
        let Some(value) = finalmask.filter(|value| !value.is_null()) else {
            return Ok((Vec::new(), Vec::new(), None));
        };
        let masks: cfg::FinalMask = decode_settings(value)?;
        let udpmasks = masks
            .Udp
            .iter()
            .map(|mask| encode_mask(mask, false))
            .collect::<XResult<Vec<_>>>()?;
        let tcpmasks = masks
            .Tcp
            .iter()
            .map(|mask| encode_mask(mask, true))
            .collect::<XResult<Vec<_>>>()?;
        let quic_params = masks
            .QuicParams
            .as_ref()
            .map(encode_quic_params)
            .transpose()?;
        Ok((udpmasks, tcpmasks, quic_params))
    }

    fn decode_finalmask(
        udpmasks: Vec<TypedMessage>,
        tcpmasks: Vec<TypedMessage>,
        quic_params: Option<QuicParams>,
    ) -> XResult<Option<Value>> {
        if udpmasks.is_empty() && tcpmasks.is_empty() && quic_params.is_none() {
            return Ok(None);
        }
        let mut map = Map::new();
        if !tcpmasks.is_empty() {
            let masks = tcpmasks
                .iter()
                .map(decode_mask)
                .collect::<XResult<Vec<_>>>()?;
            map.insert("tcp".into(), to_value(masks)?);
        }
        if !udpmasks.is_empty() {
            let masks = udpmasks
                .iter()
                .map(decode_mask)
                .collect::<XResult<Vec<_>>>()?;
            map.insert("udp".into(), to_value(masks)?);
        }
        if let Some(quic) = quic_params {
            map.insert("quicParams".into(), to_value(decode_quic_params(quic))?);
        }
        Ok(Some(Value::Object(map)))
    }

    fn decode_stream_config(stream: StreamConfig) -> XResult<cfg::StreamConfig> {
        let mut out = cfg::StreamConfig {
            Address: decode_ip_or_domain(&stream.address)?,
            Port: stream.port.try_into().map_err(err)?,
            ..Default::default()
        };
        let primitive = if !stream.protocol_name.is_empty() {
            stream.protocol_name.clone()
        } else {
            stream
                .transport_settings
                .first()
                .map(|t| t.protocol_name.clone())
                .unwrap_or_default()
        };
        out.Network = match primitive.to_ascii_lowercase().as_str() {
            "" => String::new(),
            "tcp" | "raw" => "raw".into(),
            "kcp" | "mkcp" => "kcp".into(),
            "ws" | "websocket" => "ws".into(),
            "xhttp" | "splithttp" => "xhttp".into(),
            other => other.into(),
        };
        let security = stream.security_type.to_ascii_lowercase();
        out.Security = if security.is_empty() || security == "none" {
            String::new()
        } else if security.ends_with("tls.config") || security == "tls" {
            "tls".into()
        } else if security.ends_with("reality.config") || security == "reality" {
            "reality".into()
        } else {
            security
        };
        for setting in &stream.security_settings {
            match canonical_type(&setting.r#type).as_str() {
                "xray.transport.internet.tls.Config" => {
                    out.TLSSettings = Some(decode_tls_config(decode_msg(
                        setting,
                        "xray.transport.internet.tls.Config",
                    )?));
                }
                "xray.transport.internet.reality.Config" => {
                    out.REALITYSettings = Some(decode_reality_config(decode_msg(
                        setting,
                        "xray.transport.internet.reality.Config",
                    )?));
                }
                _ => {}
            }
        }
        for transport in stream.transport_settings {
            let Some(settings) = transport.settings.as_ref() else {
                continue;
            };
            match transport.protocol_name.to_ascii_lowercase().as_str() {
                "raw" | "tcp" => {
                    let raw: RawConfigProto =
                        decode_msg(settings, "xray.transport.internet.raw.Config")?;
                    out.RAWSettings = Some(decode_raw_config(raw)?);
                }
                "kcp" | "mkcp" => {
                    let kcp: KcpConfigProto =
                        decode_msg(settings, "xray.transport.internet.kcp.Config")?;
                    let mut config = cfg::KCPConfig::default();
                    if kcp.mtu != 0 {
                        config.Mtu = kcp.mtu;
                    }
                    if kcp.tti != 0 {
                        config.Tti = kcp.tti;
                    }
                    if kcp.uplink_capacity != 0 {
                        config.UpCap = kcp.uplink_capacity;
                    }
                    if kcp.downlink_capacity != 0 {
                        config.DownCap = kcp.downlink_capacity;
                    }
                    if kcp.cwnd_multiplier != 0 {
                        config.CwndMultiplier = kcp.cwnd_multiplier;
                    }
                    if kcp.max_sending_window != 0 {
                        config.MaxSendingWindow = kcp.max_sending_window;
                    }
                    out.KCPSettings = Some(config);
                }
                "websocket" | "ws" => {
                    let ws: WsConfigProto =
                        decode_msg(settings, "xray.transport.internet.websocket.Config")?;
                    out.WSSettings = Some(cfg::WebSocketConfig {
                        Host: ws.host,
                        Path: split_ed(&ws.path, ws.ed),
                        Headers: ws.header.into_iter().collect(),
                        AcceptProxyProtocol: ws.accept_proxy_protocol,
                        HeartbeatPeriod: ws.heartbeat_period,
                    });
                }
                "grpc" => {
                    let grpc: GrpcConfigProto =
                        decode_msg(settings, "xray.transport.internet.grpc.encoding.Config")?;
                    out.GRPCSettings = Some(cfg::GRPCConfig {
                        Authority: grpc.authority,
                        ServiceName: grpc.service_name,
                        MultiMode: grpc.multi_mode,
                        IdleTimeout: grpc.idle_timeout,
                        HealthCheckTimeout: grpc.health_check_timeout,
                        PermitWithoutStream: grpc.permit_without_stream,
                        InitialWindowsSize: grpc.initial_windows_size,
                        UserAgent: grpc.user_agent,
                    });
                }
                "httpupgrade" => {
                    let upgrade: HttpUpgradeConfigProto =
                        decode_msg(settings, "xray.transport.internet.httpupgrade.Config")?;
                    out.HTTPUPGRADESettings = Some(cfg::HttpUpgradeConfig {
                        Host: upgrade.host,
                        Path: split_ed(&upgrade.path, upgrade.ed),
                        Headers: upgrade.header.into_iter().collect(),
                        AcceptProxyProtocol: upgrade.accept_proxy_protocol,
                    });
                }
                "xhttp" | "splithttp" => {
                    let split: SplitHttpConfigProto =
                        decode_msg(settings, "xray.transport.internet.splithttp.Config")?;
                    out.XHTTPSettings = Some(decode_split_http(split)?);
                }
                "hysteria" => {
                    let hysteria: HysteriaTransportConfigProto =
                        decode_msg(settings, "xray.transport.internet.hysteria.Config")?;
                    out.HysteriaSettings = Some(Box::new(decode_hysteria_transport(hysteria)));
                }
                "masque" => {
                    let masque: MasqueTransportConfigProto =
                        decode_msg(settings, "xray.transport.internet.masque.Config")?;
                    out.MASQUESettings = Some(Box::new(decode_masque_transport(masque)?));
                }
                "xdrive" => {
                    let xdrive: XDriveTransportConfigProto =
                        decode_msg(settings, "xray.transport.internet.xdrive.Config")?;
                    out.XDRIVESettings = Some(Box::new(decode_xdrive_transport(xdrive)?));
                }
                _ => {}
            }
        }
        out.FinalMask = decode_finalmask(stream.udpmasks, stream.tcpmasks, stream.quic_params)?;
        out.SocketSettings = stream.socket_settings.map(decode_socket);
        Ok(out)
    }

    fn encode_stream_config(stream: &cfg::StreamConfig) -> XResult<StreamConfig> {
        let network = stream.Network.to_ascii_lowercase();
        let protocol_name = match network.as_str() {
            "" | "tcp" | "raw" => "raw",
            "kcp" | "mkcp" => "mkcp",
            "ws" | "websocket" => "websocket",
            "grpc" => "grpc",
            "httpupgrade" => "httpupgrade",
            "xhttp" | "splithttp" => "xhttp",
            "hysteria" => "hysteria",
            "masque" => "masque",
            "xdrive" => "xdrive",
            _ => "raw",
        }
        .to_owned();
        let mut transport_settings = Vec::new();
        if let Some(raw) = &stream.RAWSettings {
            transport_settings.push(TransportConfig {
                protocol_name: "raw".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.raw.Config",
                    &encode_raw_config(raw),
                )),
            });
        }
        if let Some(kcp) = &stream.KCPSettings {
            transport_settings.push(TransportConfig {
                protocol_name: "mkcp".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.kcp.Config",
                    &KcpConfigProto {
                        mtu: kcp.Mtu,
                        tti: kcp.Tti,
                        uplink_capacity: kcp.UpCap,
                        downlink_capacity: kcp.DownCap,
                        cwnd_multiplier: kcp.CwndMultiplier,
                        max_sending_window: kcp.MaxSendingWindow,
                    },
                )),
            });
        }
        if let Some(ws) = &stream.WSSettings {
            let mut headers = ws.Headers.clone();
            let mut host = ws.Host.clone();
            if let Some(key) = headers
                .keys()
                .find(|key| key.eq_ignore_ascii_case("host"))
                .cloned()
            {
                let value = headers.remove(&key).unwrap_or_default();
                if host.is_empty() {
                    host = value;
                }
            }
            let (path, ed) = take_ed(&ws.Path);
            transport_settings.push(TransportConfig {
                protocol_name: "websocket".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.websocket.Config",
                    &WsConfigProto {
                        host,
                        path,
                        header: headers.into_iter().collect(),
                        accept_proxy_protocol: ws.AcceptProxyProtocol,
                        ed,
                        heartbeat_period: ws.HeartbeatPeriod,
                    },
                )),
            });
        }
        if let Some(grpc) = &stream.GRPCSettings {
            transport_settings.push(TransportConfig {
                protocol_name: "grpc".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.grpc.encoding.Config",
                    &GrpcConfigProto {
                        authority: grpc.Authority.clone(),
                        service_name: grpc.ServiceName.clone(),
                        multi_mode: grpc.MultiMode,
                        idle_timeout: grpc.IdleTimeout.max(0),
                        health_check_timeout: grpc.HealthCheckTimeout.max(0),
                        permit_without_stream: grpc.PermitWithoutStream,
                        initial_windows_size: grpc.InitialWindowsSize.max(0),
                        user_agent: grpc.UserAgent.clone(),
                    },
                )),
            });
        }
        if let Some(upgrade) = &stream.HTTPUPGRADESettings {
            if upgrade
                .Headers
                .keys()
                .any(|key| key.eq_ignore_ascii_case("host"))
            {
                return Err(err("httpupgrade headers cannot contain Host"));
            }
            let (path, ed) = take_ed(&upgrade.Path);
            transport_settings.push(TransportConfig {
                protocol_name: "httpupgrade".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.httpupgrade.Config",
                    &HttpUpgradeConfigProto {
                        host: upgrade.Host.clone(),
                        path,
                        header: upgrade.Headers.clone().into_iter().collect(),
                        accept_proxy_protocol: upgrade.AcceptProxyProtocol,
                        ed,
                    },
                )),
            });
        }
        if let Some(split) = &stream.XHTTPSettings {
            transport_settings.push(TransportConfig {
                protocol_name: "xhttp".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.splithttp.Config",
                    &encode_split_http(split)?,
                )),
            });
        }
        if let Some(hysteria) = &stream.HysteriaSettings {
            transport_settings.push(TransportConfig {
                protocol_name: "hysteria".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.hysteria.Config",
                    &encode_hysteria_transport(hysteria),
                )),
            });
        }
        if let Some(masque) = &stream.MASQUESettings {
            transport_settings.push(TransportConfig {
                protocol_name: "masque".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.masque.Config",
                    &encode_masque_transport(masque)?,
                )),
            });
        }
        let mut security_settings = Vec::new();
        let security_type = match stream.Security.to_ascii_lowercase().as_str() {
            "tls" => {
                let tls = stream.TLSSettings.clone().unwrap_or_default();
                security_settings.push(encode_msg(
                    "xray.transport.internet.tls.Config",
                    &encode_tls_config(&tls)?,
                ));
                "xray.transport.internet.tls.Config".to_owned()
            }
            "reality" => {
                let reality = stream
                    .REALITYSettings
                    .clone()
                    .ok_or_else(|| err("REALITY: Empty \"realitySettings\""))?;
                security_settings.push(encode_msg(
                    "xray.transport.internet.reality.Config",
                    &encode_reality_config(&reality)?,
                ));
                "xray.transport.internet.reality.Config".to_owned()
            }
            _ => String::new(),
        };
        if let Some(xdrive) = &stream.XDRIVESettings {
            let h3 = security_type == "xray.transport.internet.tls.Config"
                && stream
                    .TLSSettings
                    .as_ref()
                    .is_some_and(|tls| tls.ALPN.len() == 1 && tls.ALPN[0] == "h3");
            transport_settings.push(TransportConfig {
                protocol_name: "xdrive".into(),
                settings: Some(encode_msg(
                    "xray.transport.internet.xdrive.Config",
                    &encode_xdrive_transport(xdrive, h3)?,
                )),
            });
        }
        let (udpmasks, tcpmasks, quic_params) = encode_finalmask(stream.FinalMask.as_ref())?;
        Ok(StreamConfig {
            address: encode_ip_or_domain(&stream.Address),
            port: stream.Port.into(),
            protocol_name,
            transport_settings,
            security_type,
            security_settings,
            udpmasks,
            tcpmasks,
            quic_params,
            socket_settings: stream.SocketSettings.as_ref().map(encode_socket),
        })
    }

    fn j_str(value: &Value, key: &str) -> String {
        match value.get(key) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        }
    }

    fn j_str_list(value: &Value, key: &str) -> Vec<String> {
        match value.get(key) {
            Some(Value::Array(items)) => items
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .collect(),
            Some(Value::String(s)) => s
                .split(',')
                .map(|part| part.trim().to_owned())
                .filter(|part| !part.is_empty())
                .collect(),
            _ => Vec::new(),
        }
    }

    fn j_bool(value: &Value, key: &str) -> bool {
        value.get(key).and_then(Value::as_bool).unwrap_or(false)
    }

    fn j_i64(value: &Value, key: &str) -> i64 {
        match value.get(key) {
            Some(Value::Number(n)) => n
                .as_i64()
                .or_else(|| n.as_f64().map(|f| f as i64))
                .unwrap_or(0),
            Some(Value::String(s)) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }

    fn j_i32(value: &Value, key: &str) -> i32 {
        j_i64(value, key) as i32
    }

    fn j_u32(value: &Value, key: &str) -> u32 {
        match value.get(key) {
            Some(Value::Number(n)) => n
                .as_u64()
                .or_else(|| n.as_i64().and_then(|v| u64::try_from(v).ok()))
                .unwrap_or(0) as u32,
            Some(Value::String(s)) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }

    fn parse_range_value(value: Option<&Value>) -> XResult<cfg::Int32Range> {
        match value {
            None | Some(Value::Null) => Ok(cfg::Int32Range::default()),
            Some(Value::Number(n)) => {
                let v = n
                    .as_i64()
                    .or_else(|| n.as_f64().map(|f| f as i64))
                    .unwrap_or(0) as i32;
                Ok(cfg::Int32Range { From: v, To: v })
            }
            Some(Value::String(s)) => s
                .parse::<cfg::Int32Range>()
                .map_err(|_| err(format!("invalid range string: {s}"))),
            _ => Err(err("invalid range")),
        }
    }

    fn j_range(value: &Value, key: &str) -> cfg::Int32Range {
        parse_range_value(value.get(key)).unwrap_or_default()
    }

    fn range_json(from: i64, to: i64) -> Value {
        let range = cfg::Int32Range {
            From: from as i32,
            To: to as i32,
        };
        serde_json::to_value(range).unwrap_or(Value::Null)
    }

    fn range_list_json(mins: &[i64], maxs: &[i64]) -> Vec<Value> {
        mins.iter()
            .enumerate()
            .map(|(index, min)| range_json(*min, maxs.get(index).copied().unwrap_or(0)))
            .collect()
    }

    fn parse_mask_bytes(raw: Option<&Value>, kind: &str) -> XResult<Vec<u8>> {
        let Some(raw) = raw.filter(|value| !value.is_null()) else {
            return Ok(Vec::new());
        };
        match kind.to_ascii_lowercase().as_str() {
            "" | "array" => {
                if let Some(text) = raw.as_str() {
                    return STANDARD.decode(text).map_err(err);
                }
                serde_json::from_value(raw.clone()).map_err(err)
            }
            "str" => raw
                .as_str()
                .map(|text| text.as_bytes().to_vec())
                .ok_or_else(|| err("packet must be a string")),
            "hex" => raw
                .as_str()
                .ok_or_else(|| err("packet must be a string"))
                .and_then(|text| hex::decode(text).map_err(err)),
            "base64" => raw
                .as_str()
                .ok_or_else(|| err("packet must be a string"))
                .and_then(|text| STANDARD.decode(text).map_err(err)),
            _ => Err(err("unknown packet type")),
        }
    }

    fn encode_mask(mask: &cfg::Mask, tcp: bool) -> XResult<TypedMessage> {
        let kind = mask.Type.to_ascii_lowercase();
        let settings = if mask.Settings.is_null() {
            Value::Object(Map::new())
        } else {
            mask.Settings.clone()
        };
        Ok(match kind.as_str() {
            "filter" => encode_filter_mask(&settings)?,
            "fragment" if tcp => encode_fragment_mask(&settings)?,
            "proxy-protocol" if tcp => encode_proxy_protocol_mask(&settings)?,
            "header-custom" if tcp => encode_header_custom_tcp_mask(&settings)?,
            "header-custom" => encode_header_custom_udp_mask(&settings)?,
            "mkcp-legacy" if !tcp => encode_mkcp_legacy_mask(&settings)?,
            "noise" if !tcp => encode_noise_mask(&settings)?,
            "salamander" if !tcp => encode_salamander_mask(&settings)?,
            "sudoku" => encode_sudoku_mask(&settings)?,
            "xdns" if !tcp => encode_xdns_mask(&settings)?,
            "xicmp" if !tcp => encode_xicmp_mask(&settings)?,
            "realm" if !tcp => encode_realm_mask(&settings)?,
            "udphop" if !tcp => encode_udphop_mask(&settings)?,
            "turn" if !tcp => encode_turn_mask(&settings)?,
            "xmc" if tcp => encode_xmc_mask(&settings)?,
            _ => {
                return Err(err(format!(
                    "unknown {} mask type: {}",
                    if tcp { "tcp" } else { "udp" },
                    mask.Type
                )));
            }
        })
    }

    fn decode_mask(tm: &TypedMessage) -> XResult<cfg::Mask> {
        let name = canonical_type(&tm.r#type);
        let (kind, settings) = match name.as_str() {
            "xray.transport.internet.finalmask.filter.Config" => {
                let proto: FilterConfigProto = decode_msg(tm, &name)?;
                ("filter", decode_filter_mask(proto)?)
            }
            "xray.transport.internet.finalmask.fragment.Config" => {
                let proto: FragmentMaskConfigProto = decode_msg(tm, &name)?;
                ("fragment", decode_fragment_mask(proto))
            }
            "xray.transport.internet.finalmask.proxyprotocol.Config" => {
                let proto: ProxyProtocolConfigProto = decode_msg(tm, &name)?;
                ("proxy-protocol", json!({ "version": proto.version }))
            }
            "xray.transport.internet.finalmask.header.custom.TCPConfig" => {
                let proto: HeaderCustomTcpConfigProto = decode_msg(tm, &name)?;
                ("header-custom", decode_header_custom_tcp_mask(proto)?)
            }
            "xray.transport.internet.finalmask.header.custom.UDPConfig" => {
                let proto: HeaderCustomUdpConfigProto = decode_msg(tm, &name)?;
                (
                    "header-custom",
                    decode_header_custom_udp_items(proto.client, proto.server, None)?,
                )
            }
            "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig" => {
                let proto: HeaderCustomUdpStandaloneConfigProto = decode_msg(tm, &name)?;
                (
                    "header-custom",
                    decode_header_custom_udp_items(proto.client, proto.server, Some("standalone"))?,
                )
            }
            "xray.transport.internet.finalmask.mkcp.original.Config" => {
                let _: MkcpOriginalConfigProto = decode_msg(tm, &name)?;
                ("mkcp-legacy", json!({ "header": "", "value": "" }))
            }
            "xray.transport.internet.finalmask.mkcp.aes128gcm.Config" => {
                let proto: MkcpAes128GcmConfigProto = decode_msg(tm, &name)?;
                (
                    "mkcp-legacy",
                    json!({ "header": "", "value": proto.password }),
                )
            }
            "xray.transport.internet.finalmask.mkcp.header.Config" => {
                let proto: MkcpHeaderConfigProto = decode_msg(tm, &name)?;
                let header = match proto.id {
                    0 => "dns",
                    1 => "dtls",
                    2 => "srtp",
                    3 => "utp",
                    4 => "wechat",
                    5 => "wireguard",
                    _ => return Err(err("invalid mkcp header id")),
                };
                (
                    "mkcp-legacy",
                    json!({
                        "header": header,
                        "value": if proto.id == 0 { proto.domain } else { String::new() },
                    }),
                )
            }
            "xray.transport.internet.finalmask.noise.Config" => {
                let proto: NoiseConfigProto = decode_msg(tm, &name)?;
                ("noise", decode_noise_mask(proto))
            }
            "xray.transport.internet.finalmask.salamander.Config" => {
                let proto: SalamanderConfigProto = decode_msg(tm, &name)?;
                ("salamander", json!({ "password": proto.password }))
            }
            "xray.transport.internet.finalmask.salamander.GeckoConfig" => {
                let proto: SalamanderGeckoConfigProto = decode_msg(tm, &name)?;
                (
                    "salamander",
                    json!({
                        "password": proto.password,
                        "packetSize": range_json(proto.min_packet_size.into(), proto.max_packet_size.into()),
                    }),
                )
            }
            "xray.transport.internet.finalmask.sudoku.Config" => {
                let proto: SudokuConfigProto = decode_msg(tm, &name)?;
                ("sudoku", decode_sudoku_mask(proto))
            }
            "xray.transport.internet.finalmask.xdns.Config" => {
                let proto: XdnsConfigProto = decode_msg(tm, &name)?;
                ("xdns", decode_xdns_mask(proto)?)
            }
            "xray.transport.internet.finalmask.xicmp.Config" => {
                let proto: XicmpConfigProto = decode_msg(tm, &name)?;
                ("xicmp", json!({ "dgram": proto.dgram, "ips": proto.ips }))
            }
            "xray.transport.internet.finalmask.realm.Config" => {
                let proto: RealmConfigProto = decode_msg(tm, &name)?;
                ("realm", decode_realm_mask(proto)?)
            }
            "xray.transport.internet.finalmask.udphop.Config" => {
                let proto: UdphopConfigProto = decode_msg(tm, &name)?;
                ("udphop", decode_udphop_mask(proto)?)
            }
            "xray.transport.internet.finalmask.turn.Config" => {
                let proto: TurnConfigProto = decode_msg(tm, &name)?;
                ("turn", decode_turn_mask(proto))
            }
            "xray.transport.internet.finalmask.xmc.Config" => {
                let proto: XmcConfigProto = decode_msg(tm, &name)?;
                ("xmc", decode_xmc_mask(proto)?)
            }
            _ => return Err(err(format!("unsupported mask type: {}", tm.r#type))),
        };
        Ok(cfg::Mask {
            Type: kind.into(),
            Settings: settings,
        })
    }

    fn encode_filter_mask(settings: &Value) -> XResult<TypedMessage> {
        Ok(encode_msg(
            "xray.transport.internet.finalmask.filter.Config",
            &FilterConfigProto {
                blocked_source_ips: parse_ip_rules(&j_str_list(settings, "blockedSourceIPs"))?,
                allowed_source_ips: parse_ip_rules(&j_str_list(settings, "allowedSourceIPs"))?,
            },
        ))
    }

    fn decode_filter_mask(proto: FilterConfigProto) -> XResult<Value> {
        Ok(json!({
            "blockedSourceIPs": ip_rule_strings(proto.blocked_source_ips)?,
            "allowedSourceIPs": ip_rule_strings(proto.allowed_source_ips)?,
        }))
    }

    fn encode_fragment_mask(settings: &Value) -> XResult<TypedMessage> {
        let packets = j_str(settings, "packets");
        let (packets_from, packets_to) = match packets.to_ascii_lowercase().as_str() {
            "tlshello" => (0i64, 1i64),
            "" => (0, 0),
            _ => {
                let range = packets
                    .parse::<cfg::Int32Range>()
                    .map_err(|_| err("Invalid PacketsFrom"))?;
                if range.From == 0 {
                    return Err(err("PacketsFrom can't be 0"));
                }
                (range.From.into(), range.To.into())
            }
        };
        let mut lengths_min = Vec::new();
        let mut lengths_max = Vec::new();
        if let Some(Value::Array(items)) = settings.get("lengths").filter(|value| !value.is_null())
        {
            for item in items {
                let range = parse_range_value(Some(item))?;
                lengths_min.push(range.From.into());
                lengths_max.push(range.To.into());
            }
        }
        if lengths_min.is_empty() {
            let range = j_range(settings, "length");
            lengths_min.push(range.From.into());
            lengths_max.push(range.To.into());
        }
        if lengths_min.last().copied() == Some(0) {
            return Err(err("last lengths entry min can't be 0"));
        }
        let mut delays_min = Vec::new();
        let mut delays_max = Vec::new();
        if let Some(Value::Array(items)) = settings.get("delays").filter(|value| !value.is_null()) {
            for item in items {
                let range = parse_range_value(Some(item))?;
                delays_min.push(range.From.into());
                delays_max.push(range.To.into());
            }
        }
        if delays_min.is_empty() {
            let range = j_range(settings, "delay");
            delays_min.push(range.From.into());
            delays_max.push(range.To.into());
        }
        let max_split = j_range(settings, "maxSplit");
        Ok(encode_msg(
            "xray.transport.internet.finalmask.fragment.Config",
            &FragmentMaskConfigProto {
                packets_from,
                packets_to,
                max_split_min: max_split.From.into(),
                max_split_max: max_split.To.into(),
                lengths_min,
                lengths_max,
                delays_min,
                delays_max,
            },
        ))
    }

    fn decode_fragment_mask(proto: FragmentMaskConfigProto) -> Value {
        let packets = match (proto.packets_from, proto.packets_to) {
            (0, 0) => Value::String(String::new()),
            (0, 1) => Value::String("tlshello".into()),
            (from, to) if from == to => json!(from),
            (from, to) => Value::String(format!("{from}-{to}")),
        };
        json!({
            "packets": packets,
            "lengths": range_list_json(&proto.lengths_min, &proto.lengths_max),
            "delays": range_list_json(&proto.delays_min, &proto.delays_max),
            "maxSplit": range_json(proto.max_split_min, proto.max_split_max),
        })
    }

    fn encode_proxy_protocol_mask(settings: &Value) -> XResult<TypedMessage> {
        let version = match j_u32(settings, "version") {
            0 => 2,
            version @ (1 | 2) => version,
            _ => return Err(err("PROXY protocol version must be 1 or 2")),
        };
        Ok(encode_msg(
            "xray.transport.internet.finalmask.proxyprotocol.Config",
            &ProxyProtocolConfigProto { version },
        ))
    }

    fn parse_custom_expr(value: &Value) -> XResult<HeaderCustomExprProto> {
        let op = j_str(value, "op");
        if op.is_empty() {
            return Err(err("transform op is required"));
        }
        let args_value = value
            .get("args")
            .and_then(Value::as_array)
            .filter(|args| !args.is_empty())
            .ok_or_else(|| err("transform args are required"))?;
        let mut args = Vec::with_capacity(args_value.len());
        for arg in args_value {
            let bytes_present = arg.get("bytes").is_some_and(|value| !value.is_null());
            let u64_present = arg.get("u64").is_some_and(|value| !value.is_null());
            let reuse = j_str(arg, "reuse");
            let metadata = j_str(arg, "metadata");
            let transform = arg.get("transform").filter(|value| value.is_object());
            let count = usize::from(bytes_present)
                + usize::from(u64_present)
                + usize::from(!reuse.is_empty())
                + usize::from(!metadata.is_empty())
                + usize::from(transform.is_some());
            if count != 1 {
                return Err(err("transform arg must set exactly one value"));
            }
            let value = if bytes_present {
                HeaderCustomExprArgValue::Bytes(parse_mask_bytes(
                    arg.get("bytes"),
                    &j_str(arg, "type"),
                )?)
            } else if u64_present {
                let number = arg
                    .get("u64")
                    .and_then(|value| {
                        value
                            .as_u64()
                            .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
                    })
                    .ok_or_else(|| err("invalid transform u64"))?;
                HeaderCustomExprArgValue::U64(number)
            } else if !reuse.is_empty() {
                HeaderCustomExprArgValue::Var(reuse)
            } else if !metadata.is_empty() {
                HeaderCustomExprArgValue::Metadata(metadata)
            } else {
                HeaderCustomExprArgValue::Expr(parse_custom_expr(transform.unwrap())?)
            };
            args.push(HeaderCustomExprArgProto { value: Some(value) });
        }
        Ok(HeaderCustomExprProto { op, args })
    }

    fn custom_expr_json(expr: &HeaderCustomExprProto) -> XResult<Value> {
        let mut args = Vec::with_capacity(expr.args.len());
        for arg in &expr.args {
            let Some(value) = &arg.value else {
                return Err(err("missing transform arg"));
            };
            args.push(match value {
                HeaderCustomExprArgValue::Bytes(bytes) => {
                    json!({ "type": "array", "bytes": bytes })
                }
                HeaderCustomExprArgValue::U64(number) => json!({ "u64": number }),
                HeaderCustomExprArgValue::Var(var) => json!({ "reuse": var }),
                HeaderCustomExprArgValue::Metadata(metadata) => json!({ "metadata": metadata }),
                HeaderCustomExprArgValue::Expr(expr) => {
                    json!({ "transform": custom_expr_json(expr)? })
                }
            });
        }
        Ok(json!({ "op": expr.op, "args": args }))
    }

    fn encode_custom_tcp_item(item: &Value) -> XResult<HeaderCustomTcpItemProto> {
        let delay = j_range(item, "delay");
        let rand = j_i32(item, "rand");
        let rand_range = match item.get("randRange").filter(|value| !value.is_null()) {
            Some(value) => parse_range_value(Some(value))?,
            None => cfg::Int32Range { From: 0, To: 255 },
        };
        if rand_range.From < 0 || rand_range.To > 255 {
            return Err(err("invalid randRange"));
        }
        let packet = parse_mask_bytes(item.get("packet"), &j_str(item, "type"))?;
        let transform = item
            .get("transform")
            .filter(|value| value.is_object())
            .map(parse_custom_expr)
            .transpose()?;
        let save = j_str(item, "capture");
        let var = j_str(item, "reuse");
        let kinds = usize::from(!packet.is_empty())
            + usize::from(rand > 0)
            + usize::from(!var.is_empty())
            + usize::from(transform.is_some());
        if kinds > 1 || (kinds == 0 && !save.is_empty()) {
            return Err(err("exactly one item kind must be set"));
        }
        Ok(HeaderCustomTcpItemProto {
            delay_min: delay.From.into(),
            delay_max: delay.To.into(),
            rand,
            rand_min: rand_range.From,
            rand_max: rand_range.To,
            packet,
            save,
            var,
            expr: transform,
        })
    }

    fn encode_custom_udp_item(item: &Value) -> XResult<HeaderCustomUdpItemProto> {
        let rand = j_i32(item, "rand");
        let rand_range = match item.get("randRange").filter(|value| !value.is_null()) {
            Some(value) => parse_range_value(Some(value))?,
            None => cfg::Int32Range { From: 0, To: 255 },
        };
        if rand_range.From < 0 || rand_range.To > 255 {
            return Err(err("invalid randRange"));
        }
        let packet = parse_mask_bytes(item.get("packet"), &j_str(item, "type"))?;
        let transform = item
            .get("transform")
            .filter(|value| value.is_object())
            .map(parse_custom_expr)
            .transpose()?;
        let save = j_str(item, "capture");
        let var = j_str(item, "reuse");
        let kinds = usize::from(!packet.is_empty())
            + usize::from(rand > 0)
            + usize::from(!var.is_empty())
            + usize::from(transform.is_some());
        if kinds > 1 || (kinds == 0 && !save.is_empty()) {
            return Err(err("exactly one item kind must be set"));
        }
        Ok(HeaderCustomUdpItemProto {
            rand,
            rand_min: rand_range.From,
            rand_max: rand_range.To,
            packet,
            save,
            var,
            expr: transform,
        })
    }

    fn encode_custom_tcp_sequences(
        value: Option<&Value>,
    ) -> XResult<Vec<HeaderCustomTcpSequenceProto>> {
        let Some(Value::Array(sequences)) = value.filter(|value| !value.is_null()) else {
            return Ok(Vec::new());
        };
        sequences
            .iter()
            .map(|sequence| {
                let items = sequence
                    .as_array()
                    .ok_or_else(|| err("custom header sequence must be an array"))?;
                Ok(HeaderCustomTcpSequenceProto {
                    sequence: items
                        .iter()
                        .map(encode_custom_tcp_item)
                        .collect::<XResult<Vec<_>>>()?,
                })
            })
            .collect()
    }

    fn encode_header_custom_tcp_mask(settings: &Value) -> XResult<TypedMessage> {
        Ok(encode_msg(
            "xray.transport.internet.finalmask.header.custom.TCPConfig",
            &HeaderCustomTcpConfigProto {
                clients: encode_custom_tcp_sequences(settings.get("clients"))?,
                servers: encode_custom_tcp_sequences(settings.get("servers"))?,
                errors: encode_custom_tcp_sequences(settings.get("errors"))?,
            },
        ))
    }

    fn encode_custom_udp_items(value: Option<&Value>) -> XResult<Vec<HeaderCustomUdpItemProto>> {
        let Some(Value::Array(items)) = value.filter(|value| !value.is_null()) else {
            return Ok(Vec::new());
        };
        items.iter().map(encode_custom_udp_item).collect()
    }

    fn encode_header_custom_udp_mask(settings: &Value) -> XResult<TypedMessage> {
        let mode = j_str(settings, "mode");
        match mode.to_ascii_lowercase().as_str() {
            "" | "prefix" | "standalone" => {}
            _ => return Err(err("unknown udp mode")),
        }
        let client = encode_custom_udp_items(settings.get("client"))?;
        let server = encode_custom_udp_items(settings.get("server"))?;
        if mode.eq_ignore_ascii_case("standalone") {
            Ok(encode_msg(
                "xray.transport.internet.finalmask.header.custom.UDPStandaloneConfig",
                &HeaderCustomUdpStandaloneConfigProto { client, server },
            ))
        } else {
            Ok(encode_msg(
                "xray.transport.internet.finalmask.header.custom.UDPConfig",
                &HeaderCustomUdpConfigProto { client, server },
            ))
        }
    }

    fn custom_tcp_item_json(item: &HeaderCustomTcpItemProto) -> XResult<Value> {
        let mut map = Map::new();
        if item.delay_min != 0 || item.delay_max != 0 {
            map.insert("delay".into(), range_json(item.delay_min, item.delay_max));
        }
        if item.rand != 0 {
            map.insert("rand".into(), json!(item.rand));
        }
        if item.rand_min != 0 || item.rand_max != 255 {
            map.insert(
                "randRange".into(),
                range_json(item.rand_min.into(), item.rand_max.into()),
            );
        }
        if !item.packet.is_empty() {
            map.insert("packet".into(), json!(item.packet));
        }
        if !item.save.is_empty() {
            map.insert("capture".into(), json!(item.save));
        }
        if !item.r#var.is_empty() {
            map.insert("reuse".into(), json!(item.r#var));
        }
        if let Some(expr) = &item.expr {
            map.insert("transform".into(), custom_expr_json(expr)?);
        }
        Ok(Value::Object(map))
    }

    fn custom_udp_item_json(item: &HeaderCustomUdpItemProto) -> XResult<Value> {
        let mut map = Map::new();
        if item.rand != 0 {
            map.insert("rand".into(), json!(item.rand));
        }
        if item.rand_min != 0 || item.rand_max != 255 {
            map.insert(
                "randRange".into(),
                range_json(item.rand_min.into(), item.rand_max.into()),
            );
        }
        if !item.packet.is_empty() {
            map.insert("packet".into(), json!(item.packet));
        }
        if !item.save.is_empty() {
            map.insert("capture".into(), json!(item.save));
        }
        if !item.r#var.is_empty() {
            map.insert("reuse".into(), json!(item.r#var));
        }
        if let Some(expr) = &item.expr {
            map.insert("transform".into(), custom_expr_json(expr)?);
        }
        Ok(Value::Object(map))
    }

    fn decode_header_custom_tcp_mask(proto: HeaderCustomTcpConfigProto) -> XResult<Value> {
        let sequences = |sequences: Vec<HeaderCustomTcpSequenceProto>| -> XResult<Value> {
            let mut out = Vec::with_capacity(sequences.len());
            for sequence in sequences {
                out.push(
                    sequence
                        .sequence
                        .iter()
                        .map(custom_tcp_item_json)
                        .collect::<XResult<Vec<_>>>()?,
                );
            }
            Ok(json!(out))
        };
        Ok(json!({
            "clients": sequences(proto.clients)?,
            "servers": sequences(proto.servers)?,
            "errors": sequences(proto.errors)?,
        }))
    }

    fn decode_header_custom_udp_items(
        client: Vec<HeaderCustomUdpItemProto>,
        server: Vec<HeaderCustomUdpItemProto>,
        mode: Option<&str>,
    ) -> XResult<Value> {
        let mut map = Map::new();
        if let Some(mode) = mode {
            map.insert("mode".into(), Value::String(mode.into()));
        }
        map.insert(
            "client".into(),
            Value::Array(
                client
                    .iter()
                    .map(custom_udp_item_json)
                    .collect::<XResult<Vec<_>>>()?,
            ),
        );
        map.insert(
            "server".into(),
            Value::Array(
                server
                    .iter()
                    .map(custom_udp_item_json)
                    .collect::<XResult<Vec<_>>>()?,
            ),
        );
        Ok(Value::Object(map))
    }

    fn encode_mkcp_legacy_mask(settings: &Value) -> XResult<TypedMessage> {
        let header = j_str(settings, "header");
        let value = j_str(settings, "value");
        if header.is_empty() {
            if value.is_empty() {
                return Ok(encode_msg(
                    "xray.transport.internet.finalmask.mkcp.original.Config",
                    &MkcpOriginalConfigProto {},
                ));
            }
            return Ok(encode_msg(
                "xray.transport.internet.finalmask.mkcp.aes128gcm.Config",
                &MkcpAes128GcmConfigProto { password: value },
            ));
        }
        let id = match header.to_ascii_lowercase().as_str() {
            "dns" => 0,
            "dtls" => 1,
            "srtp" => 2,
            "utp" => 3,
            "wechat" => 4,
            "wireguard" => 5,
            other => return Err(err(format!("invalid header {other}"))),
        };
        let domain = if id == 0 {
            if value.is_empty() {
                "www.baidu.com".to_owned()
            } else {
                value
            }
        } else {
            String::new()
        };
        Ok(encode_msg(
            "xray.transport.internet.finalmask.mkcp.header.Config",
            &MkcpHeaderConfigProto { id, domain },
        ))
    }

    fn parse_noise_segment(key: &str, arg: &str) -> XResult<NoiseSegmentProto> {
        let size = |kind: i32| -> XResult<NoiseSegmentProto> {
            if arg.is_empty() {
                return Err(err(format!("<{key}> in noise exp needs a size")));
            }
            let range = arg
                .parse::<cfg::Int32Range>()
                .map_err(|_| err(format!("invalid size in noise exp: {arg}")))?;
            if range.From < 0 || range.To < range.From || range.To > 65535 {
                return Err(err(format!("invalid size in noise exp: {arg}")));
            }
            Ok(NoiseSegmentProto {
                kind,
                bytes: Vec::new(),
                min_size: range.From.into(),
                max_size: range.To.into(),
            })
        };
        match key {
            "b" => {
                let hex_text: String = arg.chars().filter(|c| !c.is_whitespace()).collect();
                let hex_text = hex_text
                    .strip_prefix("0x")
                    .or_else(|| hex_text.strip_prefix("0X"))
                    .unwrap_or(&hex_text);
                if hex_text.is_empty() {
                    return Err(err("empty bytes in noise exp"));
                }
                Ok(NoiseSegmentProto {
                    kind: 0,
                    bytes: hex::decode(hex_text)
                        .map_err(|_| err(format!("invalid hex in noise exp: {arg}")))?,
                    min_size: 0,
                    max_size: 0,
                })
            }
            "r" => size(1),
            "rc" => size(2),
            "rd" => size(3),
            "t" | "c" | "n" => {
                if !arg.is_empty() {
                    return Err(err(format!("<{key}> in noise exp takes no argument")));
                }
                let kind = match key {
                    "t" => 4,
                    "c" => 5,
                    _ => 6,
                };
                Ok(NoiseSegmentProto {
                    kind,
                    bytes: Vec::new(),
                    min_size: 0,
                    max_size: 0,
                })
            }
            _ => Err(err(format!("unknown <{key}> in noise exp"))),
        }
    }

    fn parse_noise_exp(exp: &str) -> XResult<Vec<NoiseSegmentProto>> {
        let mut segments = Vec::new();
        let mut rest = exp;
        loop {
            let trimmed = rest.trim_start();
            if trimmed.is_empty() {
                break;
            }
            let Some(stripped) = trimmed.strip_prefix('<') else {
                return Err(err(format!("invalid noise exp near {trimmed}")));
            };
            let Some((content, after)) = stripped.split_once('>') else {
                return Err(err(format!("invalid noise exp near {trimmed}")));
            };
            let content = content.trim();
            let (key, arg) = match content.find(char::is_whitespace) {
                Some(index) => (&content[..index], content[index..].trim()),
                None => (content, ""),
            };
            segments.push(parse_noise_segment(key, arg)?);
            rest = after;
        }
        if segments.is_empty() {
            return Err(err(format!("empty noise exp: {exp}")));
        }
        Ok(segments)
    }

    fn encode_noise_mask(settings: &Value) -> XResult<TypedMessage> {
        let reset = j_range(settings, "reset");
        let script = j_str(settings, "script");
        let items_value = settings.get("noise").and_then(Value::as_array);
        if !script.is_empty() {
            if items_value.is_some_and(|items| !items.is_empty()) {
                return Err(err("\"script\" and \"noise\" can't be used together"));
            }
            return Ok(encode_msg(
                "xray.transport.internet.finalmask.noise.Config",
                &NoiseConfigProto {
                    reset_min: reset.From.into(),
                    reset_max: reset.To.into(),
                    items: Vec::new(),
                    script,
                },
            ));
        }
        let mut items = Vec::new();
        for item in items_value.into_iter().flatten() {
            let kind = j_str(item, "type");
            let delay = j_range(item, "delay");
            if kind.eq_ignore_ascii_case("exp") {
                let expression = item
                    .get("packet")
                    .and_then(Value::as_str)
                    .ok_or_else(|| err("\"packet\" of noise \"type\": \"exp\" must be a string"))?;
                items.push(NoiseItemProto {
                    rand_min: 0,
                    rand_max: 0,
                    rand_range_min: 0,
                    rand_range_max: 0,
                    packet: Vec::new(),
                    delay_min: delay.From.into(),
                    delay_max: delay.To.into(),
                    segments: parse_noise_exp(expression)?,
                });
                continue;
            }
            let rand = j_range(item, "rand");
            let rand_range = match item.get("randRange").filter(|value| !value.is_null()) {
                Some(value) => parse_range_value(Some(value))?,
                None => cfg::Int32Range { From: 0, To: 255 },
            };
            if rand_range.From < 0 || rand_range.To > 255 {
                return Err(err("invalid randRange"));
            }
            let packet = parse_mask_bytes(item.get("packet"), &kind)?;
            if !packet.is_empty() && rand.To > 0 {
                return Err(err("len(item.Packet) > 0 && item.Rand.To > 0"));
            }
            items.push(NoiseItemProto {
                rand_min: rand.From.into(),
                rand_max: rand.To.into(),
                rand_range_min: rand_range.From,
                rand_range_max: rand_range.To,
                packet,
                delay_min: delay.From.into(),
                delay_max: delay.To.into(),
                segments: Vec::new(),
            });
        }
        Ok(encode_msg(
            "xray.transport.internet.finalmask.noise.Config",
            &NoiseConfigProto {
                reset_min: reset.From.into(),
                reset_max: reset.To.into(),
                items,
                script: String::new(),
            },
        ))
    }

    fn noise_segments_exp(segments: &[NoiseSegmentProto]) -> String {
        let range = |min: i64, max: i64| {
            if min == max {
                min.to_string()
            } else {
                format!("{min}-{max}")
            }
        };
        segments
            .iter()
            .map(|segment| match segment.kind {
                0 => format!("<b {}>", hex::encode(&segment.bytes)),
                1 => format!("<r {}>", range(segment.min_size, segment.max_size)),
                2 => format!("<rc {}>", range(segment.min_size, segment.max_size)),
                3 => format!("<rd {}>", range(segment.min_size, segment.max_size)),
                4 => "<t>".into(),
                5 => "<c>".into(),
                _ => "<n>".into(),
            })
            .collect()
    }

    fn decode_noise_mask(proto: NoiseConfigProto) -> Value {
        let mut map = Map::new();
        map.insert("reset".into(), range_json(proto.reset_min, proto.reset_max));
        if !proto.script.is_empty() {
            map.insert("script".into(), Value::String(proto.script));
            return Value::Object(map);
        }
        let mut items = Vec::with_capacity(proto.items.len());
        for item in proto.items {
            let mut obj = Map::new();
            if !item.segments.is_empty() {
                obj.insert("type".into(), Value::String("exp".into()));
                obj.insert(
                    "packet".into(),
                    Value::String(noise_segments_exp(&item.segments)),
                );
            } else {
                if item.rand_min != 0 || item.rand_max != 0 {
                    obj.insert("rand".into(), range_json(item.rand_min, item.rand_max));
                }
                if item.rand_range_min != 0 || item.rand_range_max != 255 {
                    obj.insert(
                        "randRange".into(),
                        range_json(item.rand_range_min.into(), item.rand_range_max.into()),
                    );
                }
                if !item.packet.is_empty() {
                    obj.insert("packet".into(), json!(item.packet));
                }
            }
            if item.delay_min != 0 || item.delay_max != 0 {
                obj.insert("delay".into(), range_json(item.delay_min, item.delay_max));
            }
            items.push(Value::Object(obj));
        }
        map.insert("noise".into(), Value::Array(items));
        Value::Object(map)
    }

    fn encode_salamander_mask(settings: &Value) -> XResult<TypedMessage> {
        let password = j_str(settings, "password");
        let packet_size = settings
            .get("packetSize")
            .filter(|value| !value.is_null())
            .map(|value| parse_range_value(Some(value)))
            .transpose()?;
        if let Some(range) = packet_size.filter(|range| range.To > 0) {
            if range.From <= 0 || range.To > 2048 {
                return Err(err("gecko: invalid min/max packet size"));
            }
            return Ok(encode_msg(
                "xray.transport.internet.finalmask.salamander.GeckoConfig",
                &SalamanderGeckoConfigProto {
                    password,
                    min_packet_size: range.From,
                    max_packet_size: range.To,
                },
            ));
        }
        Ok(encode_msg(
            "xray.transport.internet.finalmask.salamander.Config",
            &SalamanderConfigProto { password },
        ))
    }

    fn encode_sudoku_mask(settings: &Value) -> XResult<TypedMessage> {
        let custom_table = {
            let value = j_str(settings, "customTable");
            if value.is_empty() {
                j_str(settings, "custom_table")
            } else {
                value
            }
        };
        let custom_tables = {
            let value = j_str_list(settings, "customTables");
            if value.is_empty() {
                j_str_list(settings, "custom_tables")
            } else {
                value
            }
        };
        let padding_min = {
            let value = j_u32(settings, "paddingMin");
            if value == 0 {
                j_u32(settings, "padding_min")
            } else {
                value
            }
        };
        let padding_max = {
            let value = j_u32(settings, "paddingMax");
            if value == 0 {
                j_u32(settings, "padding_max")
            } else {
                value
            }
        };
        Ok(encode_msg(
            "xray.transport.internet.finalmask.sudoku.Config",
            &SudokuConfigProto {
                password: j_str(settings, "password"),
                ascii: j_str(settings, "ascii"),
                custom_table,
                padding_min,
                padding_max,
                custom_tables,
            },
        ))
    }

    fn decode_sudoku_mask(proto: SudokuConfigProto) -> Value {
        json!({
            "password": proto.password,
            "ascii": proto.ascii,
            "customTable": proto.custom_table,
            "customTables": proto.custom_tables,
            "paddingMin": proto.padding_min,
            "paddingMax": proto.padding_max,
        })
    }

    fn parse_host_url(
        raw: &str,
        default_scheme: &str,
        default_port: u16,
    ) -> XResult<(String, String, u16)> {
        let (scheme, rest) = match raw.split_once("://") {
            Some((scheme, rest)) => (scheme.to_owned(), rest),
            None => (default_scheme.to_owned(), raw),
        };
        let authority = rest.split('/').next().unwrap_or(rest);
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        if let Some((host, port)) = authority.rsplit_once(':')
            && (!host.contains(':') || host.starts_with('['))
        {
            let port = port
                .parse()
                .map_err(|_| err(format!("invalid port in {raw}")))?;
            let host = host.trim_matches(['[', ']']).to_owned();
            return Ok((scheme, host, port));
        }
        let host = authority.trim_matches(['[', ']']).to_owned();
        if host.is_empty() {
            return Err(err("invalid host"));
        }
        Ok((scheme, host, default_port))
    }

    fn encode_xdns_mask(settings: &Value) -> XResult<TypedMessage> {
        let mut domains = Vec::new();
        if let Some(Value::Array(domain_values)) = settings.get("domains") {
            for domain in domain_values {
                let len_limit = match j_i32(domain, "lenLimit") {
                    0 => 255,
                    value => value,
                };
                let label_limit = match j_i32(domain, "labelLimit") {
                    0 => 63,
                    value => value,
                };
                let types = domain
                    .get("types")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_i64().map(|value| value as i32))
                            .collect::<Vec<i32>>()
                    })
                    .unwrap_or_default();
                let edns0 = j_i32(domain, "edns0");
                let alphabet = j_str(domain, "alphabet");
                for name in j_str_list(domain, "names") {
                    domains.push(XdnsDomainProto {
                        name,
                        len_limit,
                        label_limit,
                        types: types.clone(),
                        edns0,
                        alphabet: alphabet.clone(),
                    });
                }
            }
        }
        let mut resolvers = Vec::new();
        if let Some(Value::Array(resolver_values)) = settings.get("resolvers") {
            for resolver in resolver_values {
                let worker = match j_i32(resolver, "worker") {
                    0 => 32,
                    value => value,
                };
                let tls_config = resolver
                    .get("tlsConfig")
                    .filter(|value| !value.is_null())
                    .map(|value| {
                        decode_settings::<cfg::TLSConfig>(value).and_then(|c| encode_tls_config(&c))
                    })
                    .transpose()?;
                let quic_config = resolver
                    .get("quicConfig")
                    .filter(|value| !value.is_null())
                    .map(|value| {
                        decode_settings::<cfg::QuicParamsConfig>(value)
                            .and_then(|c| encode_quic_params(&c))
                    })
                    .transpose()?;
                for raw in j_str_list(resolver, "addrs") {
                    let (scheme, host, port) = parse_host_url(&raw, "udp", 53)?;
                    if !matches!(scheme.as_str(), "tcp" | "udp" | "https") {
                        return Err(err("invalid protocol"));
                    }
                    let addr = if scheme == "https" {
                        raw.clone()
                    } else if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
                        format!("[{host}]:{port}")
                    } else {
                        format!("{host}:{port}")
                    };
                    resolvers.push(XdnsResolverProto {
                        r#type: scheme,
                        addr,
                        worker,
                        tls_config: tls_config.clone(),
                        quic_config: quic_config.clone(),
                    });
                }
            }
        }
        let extra_poll = j_i32(settings, "extraPoll");
        if !(0..=3).contains(&extra_poll) {
            return Err(err("c.ExtraPoll < 0 || c.ExtraPoll > 3"));
        }
        Ok(encode_msg(
            "xray.transport.internet.finalmask.xdns.Config",
            &XdnsConfigProto {
                domains,
                resolvers,
                extra_poll,
            },
        ))
    }

    fn decode_xdns_mask(proto: XdnsConfigProto) -> XResult<Value> {
        let domains = proto
            .domains
            .into_iter()
            .map(|domain| {
                json!({
                    "names": [domain.name],
                    "lenLimit": domain.len_limit,
                    "labelLimit": domain.label_limit,
                    "types": domain.types,
                    "edns0": domain.edns0,
                    "alphabet": domain.alphabet,
                })
            })
            .collect::<Vec<_>>();
        let mut resolvers = Vec::with_capacity(proto.resolvers.len());
        for resolver in proto.resolvers {
            let addr = if resolver.addr.contains("://") {
                resolver.addr
            } else {
                format!("{}://{}", resolver.r#type, resolver.addr)
            };
            let mut obj = Map::new();
            obj.insert("addrs".into(), json!([addr]));
            obj.insert("worker".into(), json!(resolver.worker));
            if let Some(tls) = resolver.tls_config {
                obj.insert("tlsConfig".into(), to_value(decode_tls_config(tls))?);
            }
            if let Some(quic) = resolver.quic_config {
                obj.insert("quicConfig".into(), to_value(decode_quic_params(quic))?);
            }
            resolvers.push(Value::Object(obj));
        }
        Ok(json!({
            "domains": domains,
            "resolvers": resolvers,
            "extraPoll": proto.extra_poll,
        }))
    }

    fn encode_xicmp_mask(settings: &Value) -> XResult<TypedMessage> {
        let ips = j_str_list(settings, "ips");
        for ip in &ips {
            ip.parse::<IpAddr>()
                .map_err(|_| err(format!("invalid IP: {ip}")))?;
        }
        Ok(encode_msg(
            "xray.transport.internet.finalmask.xicmp.Config",
            &XicmpConfigProto {
                dgram: j_bool(settings, "dgram"),
                ips,
            },
        ))
    }

    fn encode_realm_mask(settings: &Value) -> XResult<TypedMessage> {
        let raw_url = j_str(settings, "url");
        let (raw_scheme, rest) = raw_url
            .split_once("://")
            .ok_or_else(|| err("invalid realm url"))?;
        let scheme = match raw_scheme {
            "realm" => "https",
            "realm+http" => "http",
            other => return Err(err(format!("invalid scheme {other}"))),
        };
        let (auth, after) = rest
            .split_once('@')
            .ok_or_else(|| err("invalid realm token"))?;
        let (authority, path) = after.split_once('/').unwrap_or((after, ""));
        if auth.is_empty() {
            return Err(err("invalid token"));
        }
        if path.is_empty() {
            return Err(err("invalid id"));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') || host.starts_with('[') => {
                (host.trim_matches(['[', ']']), port.to_owned())
            }
            _ => (
                authority.trim_matches(['[', ']']),
                if scheme == "http" {
                    "80".into()
                } else {
                    "443".into()
                },
            ),
        };
        if host.is_empty() {
            return Err(err("invalid host"));
        }
        let stun_servers = j_str_list(settings, "stunServers");
        if stun_servers.is_empty() {
            return Err(err("empty stunServers"));
        }
        let tls_config = settings
            .get("tlsConfig")
            .filter(|value| !value.is_null())
            .map(|value| {
                decode_settings::<cfg::TLSConfig>(value).and_then(|c| encode_tls_config(&c))
            })
            .transpose()?;
        let port_mapping = settings
            .get("portMapping")
            .filter(|value| value.is_object())
            .map(|value| RealmPortMappingProto {
                enabled: j_bool(value, "enabled"),
                timeout: j_i64(value, "timeout"),
                lifetime: j_i64(value, "lifetime"),
            });
        Ok(encode_msg(
            "xray.transport.internet.finalmask.realm.Config",
            &RealmConfigProto {
                scheme: scheme.into(),
                host: host.into(),
                port,
                token: auth.into(),
                id: path.into(),
                stun_servers,
                tls_config,
                ip_mode: j_str(settings, "ipMode").to_ascii_lowercase(),
                port_mapping,
            },
        ))
    }

    fn decode_realm_mask(proto: RealmConfigProto) -> XResult<Value> {
        let scheme = if proto.scheme == "http" {
            "realm+http"
        } else {
            "realm"
        };
        let host = if proto.host.contains(':') && !proto.host.starts_with('[') {
            format!("[{}]", proto.host)
        } else {
            proto.host
        };
        let url = format!(
            "{scheme}://{}@{host}:{}/{}",
            proto.token, proto.port, proto.id
        );
        let mut obj = Map::new();
        obj.insert("url".into(), Value::String(url));
        obj.insert("stunServers".into(), json!(proto.stun_servers));
        if let Some(tls) = proto.tls_config {
            obj.insert("tlsConfig".into(), to_value(decode_tls_config(tls))?);
        }
        if !proto.ip_mode.is_empty() {
            obj.insert("ipMode".into(), Value::String(proto.ip_mode));
        }
        if let Some(mapping) = proto.port_mapping {
            obj.insert(
                "portMapping".into(),
                json!({
                    "enabled": mapping.enabled,
                    "timeout": mapping.timeout,
                    "lifetime": mapping.lifetime,
                }),
            );
        }
        Ok(Value::Object(obj))
    }

    fn parse_port_numbers(value: Option<&Value>) -> XResult<Vec<u32>> {
        let Some(value) = value.filter(|value| !value.is_null()) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        match value {
            Value::Number(number) => {
                out.push(number.as_u64().ok_or_else(|| err("invalid port"))? as u32);
            }
            Value::String(text) => {
                for part in text
                    .split(',')
                    .map(str::trim)
                    .filter(|part| !part.is_empty())
                {
                    let (lo, hi) = part.split_once('-').unwrap_or((part, part));
                    let lo: u32 = lo.parse().map_err(|_| err("invalid port"))?;
                    let hi: u32 = hi.parse().map_err(|_| err("invalid port"))?;
                    if lo > hi {
                        return Err(err("reversed port range"));
                    }
                    for port in lo..=hi {
                        out.push(port);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    out.extend(parse_port_numbers(Some(item))?);
                }
            }
            _ => return Err(err("invalid port list")),
        }
        Ok(out)
    }

    fn ports_json(ports: &[u32]) -> Value {
        let mut sorted = ports.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut parts = Vec::new();
        let mut index = 0;
        while index < sorted.len() {
            let start = sorted[index];
            let mut end = start;
            while index + 1 < sorted.len() && sorted[index + 1] == end + 1 {
                index += 1;
                end = sorted[index];
            }
            parts.push(if start == end {
                start.to_string()
            } else {
                format!("{start}-{end}")
            });
            index += 1;
        }
        if parts.len() == 1 && parts[0].parse::<u32>().is_ok() {
            json!(parts[0].parse::<u32>().unwrap_or(0))
        } else {
            Value::String(parts.join(","))
        }
    }

    fn encode_udphop_mask(settings: &Value) -> XResult<TypedMessage> {
        let mode = j_str(settings, "mode");
        let mut local = false;
        let mut remote = false;
        let mut remote_once = false;
        for part in mode.split(',') {
            match part.trim().to_ascii_lowercase().as_str() {
                "" => {}
                "local" | "intervallocal" => local = true,
                "remote" | "intervalremote" => remote = true,
                "remoteonce" | "perconnremote" => remote_once = true,
                other => return Err(err(format!("invalid mode {other}"))),
            }
        }
        let mut remote_ips = Vec::new();
        for ip in j_str_list(settings, "remoteIPs") {
            if let Ok(addr) = ip.parse::<IpAddr>() {
                remote_ips.push(addr.to_string());
            } else if ip.contains(':') {
                remote_ips.push(ip);
            } else {
                return Err(err(format!("invalid ip {ip}")));
            }
        }
        let mut interval = j_range(settings, "interval");
        if interval.From == 0 && interval.To == 0 {
            interval = cfg::Int32Range { From: 30, To: 30 };
        }
        if interval.From < 5 {
            return Err(err("interval must be at least 5"));
        }
        let remote_ports = parse_port_numbers(settings.get("remotePorts"))?;
        Ok(encode_msg(
            "xray.transport.internet.finalmask.udphop.Config",
            &UdphopConfigProto {
                local,
                remote,
                remote_once,
                interval_min: interval.From.into(),
                interval_max: interval.To.into(),
                remote_ips,
                remote_ports,
            },
        ))
    }

    fn decode_udphop_mask(proto: UdphopConfigProto) -> XResult<Value> {
        let mut mode = Vec::new();
        if proto.local {
            mode.push("local");
        }
        if proto.remote {
            mode.push("remote");
        }
        if proto.remote_once {
            mode.push("remoteOnce");
        }
        Ok(json!({
            "mode": mode.join(","),
            "remoteIPs": proto.remote_ips,
            "remotePorts": ports_json(&proto.remote_ports),
            "interval": range_json(proto.interval_min, proto.interval_max),
        }))
    }

    fn encode_turn_mask(settings: &Value) -> XResult<TypedMessage> {
        let mut servers = Vec::new();
        for raw in j_str_list(settings, "servers") {
            let value = raw.trim();
            let lower = value.to_ascii_lowercase();
            if lower.starts_with("turns:") {
                return Err(err("TURN over TLS is not supported"));
            }
            let value = if let Some(rest) = value.strip_prefix("turn://") {
                rest
            } else if let Some(rest) = value.strip_prefix("turn:") {
                rest
            } else {
                value
            };
            if value.to_ascii_lowercase().starts_with("stun:") {
                return Err(err("a STUN server cannot allocate a relay"));
            }
            let (username, password, hostport) = match value.rsplit_once('@') {
                Some((creds, hostport)) => match creds.split_once(':') {
                    Some((u, p)) => (u.to_owned(), p.to_owned(), hostport.to_owned()),
                    None => (creds.to_owned(), String::new(), hostport.to_owned()),
                },
                None => (String::new(), String::new(), value.to_owned()),
            };
            servers.push(TurnServerProto {
                server: hostport,
                username,
                password,
            });
        }
        Ok(encode_msg(
            "xray.transport.internet.finalmask.turn.Config",
            &TurnConfigProto {
                servers,
                timeout: j_i64(settings, "timeout"),
                lifetime: j_i64(settings, "lifetime"),
                idle: j_i64(settings, "idle"),
                disable_channel_bind: j_bool(settings, "noChannelBind"),
            },
        ))
    }

    fn decode_turn_mask(proto: TurnConfigProto) -> Value {
        json!({
            "servers": proto.servers.into_iter().map(|server| {
                let mut value = server.server;
                if !server.username.is_empty() {
                    value = format!("{}:{}@{}", server.username, server.password, value);
                }
                format!("turn:{value}")
            }).collect::<Vec<_>>(),
            "timeout": proto.timeout,
            "lifetime": proto.lifetime,
            "idle": proto.idle,
            "noChannelBind": proto.disable_channel_bind,
        })
    }

    fn range_string(min: i64, max: i64) -> String {
        if min == max {
            min.to_string()
        } else {
            format!("{min}-{max}")
        }
    }

    fn encode_xmc_mask(settings: &Value) -> XResult<TypedMessage> {
        let mut profiles = Vec::new();
        if let Some(Value::Array(values)) = settings.get("profiles") {
            for value in values {
                let username = j_str(value, "username");
                let uuid = hex::decode(j_str(value, "uuid")).map_err(err)?;
                let textures_value = j_str(value, "texturesValue");
                let textures_signature = j_str(value, "texturesSignature");
                if textures_value.is_empty() != textures_signature.is_empty() {
                    return Err(err("incomplete minecraft profile textures"));
                }
                profiles.push(XmcProfileProto {
                    username,
                    uuid,
                    textures_value,
                    textures_signature,
                });
            }
        }
        let yggdrasil = settings
            .get("yggdrasil")
            .filter(|v| v.is_object())
            .map(|v| {
                let mut allow = Vec::new();
                if let Some(Value::Array(items)) = v.get("allow") {
                    for item in items {
                        allow.push(XmcYggdrasilAllowProto {
                            uuid: hex::decode(j_str(item, "uuid")).unwrap_or_default(),
                            name: j_str(item, "name"),
                        });
                    }
                }
                XmcYggdrasilProto {
                    api: j_str(v, "api"),
                    username: j_str(v, "username"),
                    password: j_str(v, "password"),
                    player: j_str(v, "player"),
                    allow,
                }
            });
        let mut paddings = Vec::new();
        if let Some(Value::Array(values)) = settings.get("paddings") {
            for value in values {
                let length = parse_range_value(value.get("length"))?;
                let delay = parse_range_value(value.get("delay"))?;
                let direction = match j_str(value, "direction").to_ascii_lowercase().as_str() {
                    "" | "c2s" | "client-to-server" => 0,
                    "s2c" | "server-to-client" => 1,
                    other => return Err(err(format!("invalid direction {other}"))),
                };
                paddings.push(XmcPaddingProto {
                    length_min: length.From.into(),
                    length_max: length.To.into(),
                    direction,
                    delay_min: delay.From.into(),
                    delay_max: delay.To.into(),
                });
            }
        }
        let explicit_paddings = settings.get("paddings").is_some();
        let no_padding =
            j_bool(settings, "noPadding") || (explicit_paddings && paddings.is_empty());
        let data_channel = match j_str(settings, "dataChannel").to_ascii_lowercase().as_str() {
            "" | "default" => "default".to_owned(),
            other => other.to_owned(),
        };
        let padding_channel = match j_str(settings, "paddingChannel")
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "default" => "default".to_owned(),
            other => other.to_owned(),
        };
        Ok(encode_msg(
            "xray.transport.internet.finalmask.xmc.Config",
            &XmcConfigProto {
                password: if yggdrasil.is_some() {
                    String::new()
                } else {
                    j_str(settings, "password")
                },
                rsa_private_key: Vec::new(),
                rsa_public_key: Vec::new(),
                hostname: j_str(settings, "hostname"),
                profiles,
                paddings,
                yggdrasil,
                no_padding,
                data_channel,
                padding_channel,
                protocol_version: j_u32(settings, "protocolVersion"),
            },
        ))
    }

    fn decode_xmc_mask(proto: XmcConfigProto) -> XResult<Value> {
        let mut obj = Map::new();
        if !proto.password.is_empty() {
            obj.insert("password".into(), Value::String(proto.password));
        }
        if !proto.hostname.is_empty() {
            obj.insert("hostname".into(), Value::String(proto.hostname));
        }
        let profiles = proto
            .profiles
            .into_iter()
            .map(|profile| {
                json!({
                    "username": profile.username,
                    "uuid": hex::encode(profile.uuid),
                    "texturesValue": profile.textures_value,
                    "texturesSignature": profile.textures_signature,
                })
            })
            .collect::<Vec<_>>();
        if !profiles.is_empty() {
            obj.insert("profiles".into(), json!(profiles));
        }
        if !proto.paddings.is_empty() {
            let paddings = proto
                .paddings
                .into_iter()
                .map(|padding| {
                    json!({
                        "length": range_string(padding.length_min, padding.length_max),
                        "direction": if padding.direction == 1 { "s2c" } else { "c2s" },
                        "delay": range_string(padding.delay_min, padding.delay_max),
                    })
                })
                .collect::<Vec<_>>();
            obj.insert("paddings".into(), json!(paddings));
        }
        if proto.no_padding {
            obj.insert("noPadding".into(), Value::Bool(true));
        }
        if !proto.data_channel.is_empty() && proto.data_channel != "default" {
            obj.insert("dataChannel".into(), Value::String(proto.data_channel));
        }
        if !proto.padding_channel.is_empty() && proto.padding_channel != "default" {
            obj.insert(
                "paddingChannel".into(),
                Value::String(proto.padding_channel),
            );
        }
        if proto.protocol_version != 0 {
            obj.insert("protocolVersion".into(), json!(proto.protocol_version));
        }
        if let Some(ygg) = proto.yggdrasil {
            obj.insert(
                "yggdrasil".into(),
                json!({
                    "api": ygg.api,
                    "username": ygg.username,
                    "password": ygg.password,
                    "player": ygg.player,
                    "allow": ygg.allow.into_iter().map(|a| json!({
                        "uuid": hex::encode(a.uuid),
                        "name": a.name,
                    })).collect::<Vec<_>>(),
                }),
            );
        }
        Ok(Value::Object(obj))
    }

    fn parse_wireguard_key(value: &str) -> XResult<String> {
        if value.is_empty() {
            return Err(err("wireguard key must not be empty"));
        }
        if value.len() == 64 && hex::decode(value).is_ok() {
            return Ok(value.to_owned());
        }
        let trimmed = value.trim_end_matches('=');
        let decoded = if trimmed.contains('+') || trimmed.contains('/') {
            STANDARD_NO_PAD.decode(trimmed)
        } else {
            URL_SAFE_NO_PAD
                .decode(trimmed)
                .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        }
        .map_err(|e| err(format!("failed to deserialize wireguard key: {e}")))?;
        if decoded.len() != 32 {
            return Err(err("wireguard key must contain exactly 32 bytes"));
        }
        Ok(hex::encode(decoded))
    }

    fn parse_vless_encryption(
        raw: &str,
        is_outbound: bool,
    ) -> XResult<(String, String, u32, u32, i64, i64)> {
        let field = if is_outbound {
            "encryption"
        } else {
            "decryption"
        };
        let scope = if is_outbound { "users" } else { "settings" };
        if raw.is_empty() {
            return Err(err(format!(
                "VLESS {scope}: please add/set \"{field}\":\"none\""
            )));
        }
        if raw == "none" {
            return Ok(("none".into(), String::new(), 0, 0, 0, 0));
        }
        let parts: Vec<&str> = raw.split('.').collect();
        if parts.len() < 4 || parts[0] != "mlkem768x25519plus" {
            return Err(err(format!(
                "VLESS {scope}: unsupported \"{field}\": {raw}"
            )));
        }
        let xor_mode = match parts[1] {
            "native" => 0,
            "xorpub" => 1,
            "random" => 2,
            other => {
                return Err(err(format!(
                    "VLESS {scope}: unsupported \"{field}\" mode: {other}"
                )));
            }
        };
        let mut seconds = 0u32;
        let mut seconds_from = 0i64;
        let mut seconds_to = 0i64;
        if is_outbound {
            match parts[2] {
                "1rtt" => {}
                "0rtt" => seconds = 1,
                other => {
                    return Err(err(format!(
                        "VLESS {scope}: unsupported \"{field}\" rtt: {other}"
                    )));
                }
            }
        } else {
            let trimmed = parts[2].trim_end_matches('s');
            let mut split = trimmed.splitn(2, '-');
            seconds_from = split
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(|_| err(format!("VLESS {scope}: invalid \"{field}\" seconds")))?;
            if let Some(to) = split.next() {
                seconds_to = to
                    .parse()
                    .map_err(|_| err(format!("VLESS {scope}: invalid \"{field}\" seconds")))?;
            }
        }
        let alt_key_len = if is_outbound { 1184 } else { 64 };
        let mut padding_len = 0usize;
        let mut found = false;
        for (index, segment) in parts[3..].iter().enumerate() {
            if segment.len() < 20 {
                padding_len += segment.len() + 1;
                continue;
            }
            for segment in &parts[3 + index..] {
                let bytes = URL_SAFE_NO_PAD
                    .decode(segment)
                    .map_err(|_| err(format!("VLESS {scope}: invalid \"{field}\" key segment")))?;
                if bytes.len() != 32 && bytes.len() != alt_key_len {
                    return Err(err(format!(
                        "VLESS {scope}: invalid \"{field}\" key segment"
                    )));
                }
            }
            found = true;
            break;
        }
        if !found {
            return Err(err(format!(
                "VLESS {scope}: missing \"{field}\" key segment"
            )));
        }
        let start = 27 + parts[2].len();
        if start > raw.len() || !raw.is_char_boundary(start) {
            return Err(err(format!(
                "VLESS {scope}: unsupported \"{field}\": {raw}"
            )));
        }
        let mut rest = &raw[start..];
        let padding = if padding_len > 0 {
            if padding_len - 1 > rest.len() || !rest.is_char_boundary(padding_len) {
                return Err(err(format!(
                    "VLESS {scope}: invalid \"{field}\" key segment"
                )));
            }
            let pad = rest[..padding_len - 1].to_owned();
            rest = &rest[padding_len..];
            pad
        } else {
            String::new()
        };
        Ok((
            rest.to_owned(),
            padding,
            xor_mode,
            seconds,
            seconds_from,
            seconds_to,
        ))
    }

    fn vless_encryption_string(
        key: &str,
        padding: &str,
        xor_mode: u32,
        seconds: u32,
        seconds_from: i64,
        seconds_to: i64,
        is_outbound: bool,
    ) -> String {
        if key.is_empty() || key == "none" {
            return "none".into();
        }
        let mode = match xor_mode {
            1 => "xorpub",
            2 => "random",
            _ => "native",
        };
        let time = if is_outbound {
            if seconds == 1 {
                "0rtt".to_owned()
            } else {
                "1rtt".to_owned()
            }
        } else if seconds_to != 0 {
            format!("{seconds_from}-{seconds_to}s")
        } else if seconds_from != 0 {
            format!("{seconds_from}s")
        } else {
            "0s".to_owned()
        };
        let mut out = format!("mlkem768x25519plus.{mode}.{time}");
        if !padding.is_empty() {
            out.push('.');
            out.push_str(padding);
        }
        out.push('.');
        out.push_str(key);
        out
    }

    fn decode_multiplex(multiplex: VlessMultiplexProto) -> XResult<cfg::MultiplexConfig> {
        Ok(cfg::MultiplexConfig {
            MaxInnerConns: multiplex.max_inner_conns.try_into().map_err(err)?,
            XudpMaxInnerConns: multiplex.xudp_max_inner_conns.try_into().map_err(err)?,
            XudpProxyUDP443: multiplex.xudp_proxy_udp443,
            MaxReuseTimes: multiplex.max_reuse_times,
            XudpMaxReuseTimes: multiplex.xudp_max_reuse_times,
        })
    }

    fn encode_multiplex(multiplex: &cfg::MultiplexConfig) -> VlessMultiplexProto {
        VlessMultiplexProto {
            max_inner_conns: multiplex.MaxInnerConns.into(),
            xudp_max_inner_conns: multiplex.XudpMaxInnerConns.into(),
            xudp_proxy_udp443: multiplex.XudpProxyUDP443.clone(),
            max_reuse_times: multiplex.MaxReuseTimes,
            xudp_max_reuse_times: multiplex.XudpMaxReuseTimes,
        }
    }

    fn encode_fallback(fallback: &cfg::FallbackConfig) -> FallbackProto {
        let dest = if fallback.Dest.parse::<u16>().is_ok() {
            format!("localhost:{}", fallback.Dest)
        } else {
            fallback.Dest.clone()
        };
        FallbackProto {
            name: fallback.Name.clone(),
            alpn: fallback.Alpn.clone(),
            path: fallback.Path.clone(),
            r#type: if fallback.Type.is_empty() {
                fallback.transport().to_owned()
            } else {
                fallback.Type.clone()
            },
            dest,
            xver: fallback.Xver.into(),
        }
    }

    fn decode_fallback(fallback: FallbackProto) -> XResult<cfg::FallbackConfig> {
        Ok(cfg::FallbackConfig {
            Name: fallback.name,
            Alpn: fallback.alpn,
            Path: fallback.path,
            Type: fallback.r#type,
            Dest: fallback.dest,
            Xver: fallback.xver.try_into().map_err(err)?,
        })
    }

    fn encode_vless_reverse(reverse: &cfg::VLessReverseConfig) -> XResult<VlessReverseProto> {
        Ok(VlessReverseProto {
            tag: reverse.Tag.clone(),
            sniffing: reverse.Sniffing.as_ref().map(encode_sniffing).transpose()?,
        })
    }

    fn encode_vless_account(
        user: &cfg::VLessUser,
        default_flow: &str,
        outbound: bool,
    ) -> XResult<VlessAccountProto> {
        let (encryption, padding, xor_mode, seconds, seconds_from, seconds_to) = if outbound {
            let raw = if user.Encryption.is_empty() {
                "none"
            } else {
                user.Encryption.as_str()
            };
            parse_vless_encryption(raw, true)?
        } else {
            (String::new(), String::new(), 0, 0, 0, 0)
        };
        let _ = (seconds_from, seconds_to);
        Ok(VlessAccountProto {
            id: user.Id.clone(),
            flow: if user.Flow.is_empty() {
                default_flow.to_owned()
            } else {
                user.Flow.clone()
            },
            encryption,
            xor_mode,
            seconds,
            padding,
            reverse: user
                .Reverse
                .as_ref()
                .map(encode_vless_reverse)
                .transpose()?,
            testpre: user.Testpre,
            testseed: user.Testseed.clone(),
        })
    }

    fn encode_vless_user(
        user: &cfg::VLessUser,
        default_flow: &str,
        outbound: bool,
    ) -> XResult<User> {
        Ok(User {
            level: user.Level,
            email: user.Email.clone(),
            account: Some(encode_msg(
                "xray.proxy.vless.Account",
                &encode_vless_account(user, default_flow, outbound)?,
            )),
        })
    }

    fn decode_vless_user(user: &User, outbound: bool) -> XResult<cfg::VLessUser> {
        let account = decode_msg::<VlessAccountProto>(
            user.account
                .as_ref()
                .ok_or_else(|| err("missing VLESS account"))?,
            "xray.proxy.vless.Account",
        )?;
        let encryption = if outbound {
            vless_encryption_string(
                &account.encryption,
                &account.padding,
                account.xor_mode,
                account.seconds,
                0,
                0,
                true,
            )
        } else {
            String::new()
        };
        let reverse = account
            .reverse
            .map(|reverse| {
                Ok::<_, XrayError>(cfg::VLessReverseConfig {
                    Tag: reverse.tag,
                    Sniffing: reverse.sniffing.map(decode_sniffing).transpose()?,
                })
            })
            .transpose()?;
        Ok(cfg::VLessUser {
            Level: user.level,
            Email: user.email.clone(),
            Id: account.id,
            Flow: account.flow,
            Seed: String::new(),
            Encryption: encryption,
            Reverse: reverse,
            Testpre: account.testpre,
            Testseed: account.testseed,
        })
    }

    fn encode_vless_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::VLessInboundConfig = decode_settings(settings)?;
        let decryption = if config.Decryption.is_empty() {
            "none".to_owned()
        } else {
            config.Decryption.clone()
        };
        let (key, padding, xor_mode, _, seconds_from, seconds_to) =
            parse_vless_encryption(&decryption, false)?;
        let mut users = Vec::with_capacity(config.Users.len());
        for user in &config.Users {
            let mut account = encode_vless_account(user, &config.Flow, false)?;
            if account.testseed.len() < 4 {
                account.testseed = config.Testseed.clone();
            }
            users.push(User {
                level: user.Level,
                email: user.Email.clone(),
                account: Some(encode_msg("xray.proxy.vless.Account", &account)),
            });
        }
        let proto = VlessInboundConfigProto {
            users,
            fallbacks: config.Fallbacks.iter().map(encode_fallback).collect(),
            decryption: key,
            xor_mode,
            seconds_from,
            seconds_to,
            padding,
        };
        Ok(encode_msg("xray.proxy.vless.inbound.Config", &proto))
    }

    fn decode_vless_inbound(proto: VlessInboundConfigProto) -> XResult<(String, Value)> {
        let mut users = Vec::with_capacity(proto.users.len());
        for user in &proto.users {
            users.push(decode_vless_user(user, false)?);
        }
        let decryption = vless_encryption_string(
            &proto.decryption,
            &proto.padding,
            proto.xor_mode,
            0,
            proto.seconds_from,
            proto.seconds_to,
            false,
        );
        let config = cfg::VLessInboundConfig {
            Users: users,
            Clients: None,
            Decryption: decryption,
            Fallbacks: proto
                .fallbacks
                .into_iter()
                .map(decode_fallback)
                .collect::<XResult<_>>()?,
            Flow: String::new(),
            Testseed: Vec::new(),
        };
        Ok(("vless".into(), prune_json(to_value(config)?)))
    }

    fn encode_vless_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::VLessOutboundConfig = decode_settings(settings)?;
        let server = config
            .endpoints()
            .first()
            .ok_or_else(|| err("missing VLESS server"))?;
        let proto = VlessOutboundConfigProto {
            vnext: Some(ServerEndpoint {
                address: encode_ip_or_domain(&server.Address),
                port: server.Port.into(),
                user: Some(encode_vless_user(&server.account, "", true)?),
            }),
            multiplex: config.Multiplex.as_ref().map(encode_multiplex),
        };
        Ok(encode_msg("xray.proxy.vless.outbound.Config", &proto))
    }

    fn decode_vless_outbound(proto: VlessOutboundConfigProto) -> XResult<(String, Value)> {
        let vnext = proto.vnext.ok_or_else(|| err("missing VLESS server"))?;
        let user = vnext
            .user
            .as_ref()
            .ok_or_else(|| err("missing VLESS outbound user"))?;
        let config = cfg::RemoteConfig {
            endpoint: cfg::RemoteEndpoint {
                Address: decode_ip_or_domain(&vnext.address)?,
                Port: vnext.port.try_into().map_err(err)?,
                account: decode_vless_user(user, true)?,
                users: Vec::new(),
                Headers: BTreeMap::new(),
            },
            servers: Vec::new(),
            Multiplex: proto.multiplex.map(decode_multiplex).transpose()?,
        };
        Ok(("vless".into(), prune_json(to_value(config)?)))
    }

    fn security_from_proto(id: i32) -> &'static str {
        match id {
            3 => "aes-128-gcm",
            4 => "chacha20-poly1305",
            _ => "auto",
        }
    }

    fn security_to_proto(name: &str) -> i32 {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => 3,
            "chacha20-poly1305" => 4,
            _ => 2,
        }
    }

    fn encode_vmess_user(user: &cfg::VMessUser) -> User {
        let account = VmessAccountProto {
            id: user.ID.clone(),
            security_settings: Some(SecurityConfigProto {
                r#type: security_to_proto(&user.Security),
            }),
            tests_enabled: user.Experiments.clone(),
        };
        User {
            level: user.Level,
            email: user.Email.clone(),
            account: Some(encode_msg("xray.proxy.vmess.Account", &account)),
        }
    }

    fn decode_vmess_user(user: &User) -> XResult<cfg::VMessUser> {
        let account = decode_msg::<VmessAccountProto>(
            user.account
                .as_ref()
                .ok_or_else(|| err("missing VMess account"))?,
            "xray.proxy.vmess.Account",
        )?;
        Ok(cfg::VMessUser {
            Level: user.level,
            Email: user.email.clone(),
            ID: account.id,
            alter_id: 0,
            Security: security_from_proto(
                account
                    .security_settings
                    .as_ref()
                    .map_or(0, |settings| settings.r#type),
            )
            .into(),
            Experiments: account.tests_enabled,
        })
    }

    fn encode_vmess_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::VMessInboundConfig = decode_settings(settings)?;
        let proto = VmessInboundConfigProto {
            user: config.Users.iter().map(encode_vmess_user).collect(),
            default: config.Defaults.map(|default| VmessDefaultConfigProto {
                level: default.Level.into(),
            }),
        };
        Ok(encode_msg("xray.proxy.vmess.inbound.Config", &proto))
    }

    fn decode_vmess_inbound(proto: VmessInboundConfigProto) -> XResult<(String, Value)> {
        let mut users = Vec::with_capacity(proto.user.len());
        for user in &proto.user {
            users.push(decode_vmess_user(user)?);
        }
        let config = cfg::VMessInboundConfig {
            Users: users,
            Clients: None,
            Defaults: proto.default.map(|default| cfg::VMessDefaultConfig {
                Level: default.level.try_into().unwrap_or(u8::MAX),
                alter_id: 0,
            }),
            disable_insecure_encryption: false,
        };
        Ok(("vmess".into(), prune_json(to_value(config)?)))
    }

    fn encode_vmess_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::VMessOutboundConfig = decode_settings(settings)?;
        let server = config
            .endpoints()
            .first()
            .ok_or_else(|| err("missing VMess server"))?;
        let proto = VmessOutboundConfigProto {
            receiver: Some(ServerEndpoint {
                address: encode_ip_or_domain(&server.Address),
                port: server.Port.into(),
                user: Some(encode_vmess_user(&server.account)),
            }),
            multiplex: config.Multiplex.as_ref().map(encode_multiplex),
        };
        Ok(encode_msg("xray.proxy.vmess.outbound.Config", &proto))
    }

    fn decode_vmess_outbound(proto: VmessOutboundConfigProto) -> XResult<(String, Value)> {
        let receiver = proto.receiver.ok_or_else(|| err("missing VMess server"))?;
        let user = receiver
            .user
            .as_ref()
            .ok_or_else(|| err("missing VMess outbound user"))?;
        let config = cfg::RemoteConfig {
            endpoint: cfg::RemoteEndpoint {
                Address: decode_ip_or_domain(&receiver.address)?,
                Port: receiver.port.try_into().map_err(err)?,
                account: decode_vmess_user(user)?,
                users: Vec::new(),
                Headers: BTreeMap::new(),
            },
            servers: Vec::new(),
            Multiplex: proto.multiplex.map(decode_multiplex).transpose()?,
        };
        Ok(("vmess".into(), prune_json(to_value(config)?)))
    }

    fn encode_trojan_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::TrojanServerConfig = decode_settings(settings)?;
        let mut users = Vec::with_capacity(config.Users.len());
        for user in &config.Users {
            users.push(User {
                level: user.Level,
                email: user.Email.clone(),
                account: Some(encode_msg(
                    "xray.proxy.trojan.Account",
                    &TrojanAccountProto {
                        password: user.Password.clone(),
                    },
                )),
            });
        }
        let proto = TrojanServerConfigProto {
            users,
            fallbacks: config.Fallbacks.iter().map(encode_fallback).collect(),
        };
        Ok(encode_msg("xray.proxy.trojan.ServerConfig", &proto))
    }

    fn decode_trojan_inbound(proto: TrojanServerConfigProto) -> XResult<(String, Value)> {
        let mut users = Vec::with_capacity(proto.users.len());
        for user in proto.users {
            let account = decode_msg::<TrojanAccountProto>(
                user.account
                    .as_ref()
                    .ok_or_else(|| err("missing Trojan account"))?,
                "xray.proxy.trojan.Account",
            )?;
            users.push(cfg::TrojanUserConfig {
                Level: user.level,
                Email: user.email,
                Password: account.password,
            });
        }
        let config = cfg::TrojanServerConfig {
            Users: users,
            Clients: None,
            Fallbacks: proto
                .fallbacks
                .into_iter()
                .map(decode_fallback)
                .collect::<XResult<_>>()?,
        };
        Ok(("trojan".into(), prune_json(to_value(config)?)))
    }

    fn encode_trojan_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::TrojanClientConfig = decode_settings(settings)?;
        let server = config
            .endpoints()
            .first()
            .ok_or_else(|| err("missing Trojan server"))?;
        let proto = TrojanClientConfigProto {
            server: Some(ServerEndpoint {
                address: encode_ip_or_domain(&server.Address),
                port: server.Port.into(),
                user: Some(User {
                    level: server.account.Level,
                    email: server.account.Email.clone(),
                    account: Some(encode_msg(
                        "xray.proxy.trojan.Account",
                        &TrojanAccountProto {
                            password: server.account.Password.clone(),
                        },
                    )),
                }),
            }),
        };
        Ok(encode_msg("xray.proxy.trojan.ClientConfig", &proto))
    }

    fn decode_trojan_outbound(proto: TrojanClientConfigProto) -> XResult<(String, Value)> {
        let server = proto.server.ok_or_else(|| err("missing Trojan server"))?;
        let user = server
            .user
            .as_ref()
            .ok_or_else(|| err("missing Trojan outbound user"))?;
        let account = decode_msg::<TrojanAccountProto>(
            user.account
                .as_ref()
                .ok_or_else(|| err("missing Trojan account"))?,
            "xray.proxy.trojan.Account",
        )?;
        let config = cfg::RemoteConfig {
            endpoint: cfg::RemoteEndpoint {
                Address: decode_ip_or_domain(&server.address)?,
                Port: server.port.try_into().map_err(err)?,
                account: cfg::TrojanUserConfig {
                    Level: user.level,
                    Email: user.email.clone(),
                    Password: account.password,
                },
                users: Vec::new(),
                Headers: BTreeMap::new(),
            },
            servers: Vec::new(),
            Multiplex: None,
        };
        Ok(("trojan".into(), prune_json(to_value(config)?)))
    }

    fn cipher_from_proto(id: i32) -> XResult<&'static str> {
        match id {
            5 => Ok("aes-128-gcm"),
            6 => Ok("aes-256-gcm"),
            7 => Ok("chacha20-ietf-poly1305"),
            8 => Ok("xchacha20-ietf-poly1305"),
            0 => Ok("none"),
            _ => Err(err("unknown Shadowsocks cipher")),
        }
    }

    fn cipher_to_proto(name: &str) -> XResult<i32> {
        match name.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(5),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(6),
            "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => Ok(7),
            "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => Ok(8),
            "none" | "plain" => Ok(0),
            _ => Err(err("unsupported Shadowsocks cipher")),
        }
    }

    fn shadowsocks_network(ids: &[i32]) -> XResult<Vec<String>> {
        if ids.is_empty() {
            return Ok(vec!["tcp".into()]);
        }
        network_names(ids)
    }

    fn encode_shadowsocks_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::ShadowsocksServerConfig = decode_settings(settings)?;
        let network = {
            let ids = network_ids(&config.NetworkList)?;
            if ids.is_empty() { vec![2] } else { ids }
        };
        if config
            .account
            .Cipher
            .to_ascii_lowercase()
            .starts_with("2022-")
        {
            let users = config.Users.as_deref().unwrap_or_default();
            if users.is_empty() {
                return Ok(encode_msg(
                    "xray.proxy.shadowsocks_2022.ServerConfig",
                    &Shadowsocks2022ServerConfigProto {
                        method: config.account.Cipher,
                        key: config.account.Password,
                        email: config.account.Email,
                        level: config.account.Level.try_into().map_err(err)?,
                        network,
                    },
                ));
            }
            if users.first().is_some_and(|u| !u.Address.is_empty()) {
                let destinations = users
                    .iter()
                    .map(|user| {
                        Ok::<_, XrayError>(Shadowsocks2022RelayDestinationProto {
                            key: user.account.Password.clone(),
                            address: encode_ip_or_domain(&user.Address),
                            port: user.Port.into(),
                            email: user.account.Email.clone(),
                            level: user.account.Level.try_into().map_err(err)?,
                        })
                    })
                    .collect::<XResult<Vec<_>>>()?;
                return Ok(encode_msg(
                    "xray.proxy.shadowsocks_2022.RelayServerConfig",
                    &Shadowsocks2022RelayServerConfigProto {
                        method: config.account.Cipher,
                        key: config.account.Password,
                        destinations,
                        network,
                    },
                ));
            }
            let mut proto_users = Vec::with_capacity(users.len());
            for user in users {
                proto_users.push(User {
                    level: user.account.Level,
                    email: user.account.Email.clone(),
                    account: Some(encode_msg(
                        "xray.proxy.shadowsocks_2022.Account",
                        &Shadowsocks2022AccountProto {
                            key: user.account.Password.clone(),
                        },
                    )),
                });
            }
            return Ok(encode_msg(
                "xray.proxy.shadowsocks_2022.MultiUserServerConfig",
                &Shadowsocks2022MultiUserServerConfigProto {
                    method: config.account.Cipher,
                    key: config.account.Password,
                    users: proto_users,
                    network,
                },
            ));
        }
        let mut users = Vec::new();
        if let Some(list) = &config.Users {
            for user in list {
                let password = if user.account.Password.is_empty() {
                    config.account.Password.clone()
                } else {
                    user.account.Password.clone()
                };
                let method = if user.account.Cipher.is_empty() {
                    config.account.Cipher.clone()
                } else {
                    user.account.Cipher.clone()
                };
                users.push(User {
                    level: user.account.Level,
                    email: user.account.Email.clone(),
                    account: Some(encode_msg(
                        "xray.proxy.shadowsocks.Account",
                        &ShadowsocksAccountProto {
                            password,
                            cipher_type: cipher_to_proto(&method)?,
                            iv_check: false,
                        },
                    )),
                });
            }
        }
        if users.is_empty() {
            users.push(User {
                level: config.account.Level,
                email: config.account.Email.clone(),
                account: Some(encode_msg(
                    "xray.proxy.shadowsocks.Account",
                    &ShadowsocksAccountProto {
                        password: config.account.Password.clone(),
                        cipher_type: cipher_to_proto(&config.account.Cipher)?,
                        iv_check: false,
                    },
                )),
            });
        }
        Ok(encode_msg(
            "xray.proxy.shadowsocks.ServerConfig",
            &ShadowsocksServerConfigProto { users, network },
        ))
    }

    fn decode_shadowsocks_inbound(tm: &TypedMessage, name: &str) -> XResult<(String, Value)> {
        let proto = decode_msg::<ShadowsocksServerConfigProto>(tm, name)?;
        let network = shadowsocks_network(&proto.network)?;
        let mut users = Vec::with_capacity(proto.users.len());
        for user in proto.users {
            let account = decode_msg::<ShadowsocksAccountProto>(
                user.account
                    .as_ref()
                    .ok_or_else(|| err("missing Shadowsocks account"))?,
                "xray.proxy.shadowsocks.Account",
            )?;
            users.push(cfg::ShadowsocksUserConfig {
                account: cfg::ShadowsocksAccount {
                    Level: user.level,
                    Email: user.email,
                    Cipher: cipher_from_proto(account.cipher_type)?.into(),
                    Password: account.password,
                },
                Address: String::new(),
                Port: 0,
            });
        }
        let config = if users.len() == 1 {
            let user = users.pop().unwrap();
            cfg::ShadowsocksServerConfig {
                account: user.account,
                Users: None,
                Clients: None,
                NetworkList: network,
            }
        } else {
            let account = users.first().map(|u| u.account.clone()).unwrap_or_default();
            cfg::ShadowsocksServerConfig {
                account,
                Users: Some(users),
                Clients: None,
                NetworkList: network,
            }
        };
        Ok(("shadowsocks".into(), prune_json(to_value(config)?)))
    }

    fn decode_shadowsocks_2022_inbound(tm: &TypedMessage, name: &str) -> XResult<(String, Value)> {
        match name {
            "xray.proxy.shadowsocks_2022.ServerConfig" => {
                let proto: Shadowsocks2022ServerConfigProto = decode_msg(tm, name)?;
                let config = cfg::ShadowsocksServerConfig {
                    account: cfg::ShadowsocksAccount {
                        Level: proto.level.try_into().map_err(err)?,
                        Email: proto.email,
                        Cipher: proto.method,
                        Password: proto.key,
                    },
                    Users: None,
                    Clients: None,
                    NetworkList: shadowsocks_network(&proto.network)?,
                };
                Ok(("shadowsocks".into(), prune_json(to_value(config)?)))
            }
            "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
                let proto: Shadowsocks2022MultiUserServerConfigProto = decode_msg(tm, name)?;
                let mut users = Vec::with_capacity(proto.users.len());
                for user in &proto.users {
                    let account = decode_msg::<Shadowsocks2022AccountProto>(
                        user.account
                            .as_ref()
                            .ok_or_else(|| err("missing Shadowsocks 2022 account"))?,
                        "xray.proxy.shadowsocks_2022.Account",
                    )?;
                    users.push(cfg::ShadowsocksUserConfig {
                        account: cfg::ShadowsocksAccount {
                            Level: user.level,
                            Email: user.email.clone(),
                            Cipher: String::new(),
                            Password: account.key,
                        },
                        Address: String::new(),
                        Port: 0,
                    });
                }
                let config = cfg::ShadowsocksServerConfig {
                    account: cfg::ShadowsocksAccount {
                        Level: 0,
                        Email: String::new(),
                        Cipher: proto.method,
                        Password: proto.key,
                    },
                    Users: Some(users),
                    Clients: None,
                    NetworkList: shadowsocks_network(&proto.network)?,
                };
                Ok(("shadowsocks".into(), prune_json(to_value(config)?)))
            }
            _ => {
                let proto: Shadowsocks2022RelayServerConfigProto = decode_msg(tm, name)?;
                let mut users = Vec::with_capacity(proto.destinations.len());
                for destination in proto.destinations {
                    users.push(cfg::ShadowsocksUserConfig {
                        account: cfg::ShadowsocksAccount {
                            Level: destination.level.try_into().map_err(err)?,
                            Email: destination.email,
                            Cipher: String::new(),
                            Password: destination.key,
                        },
                        Address: decode_ip_or_domain(&destination.address)?,
                        Port: destination.port.try_into().map_err(err)?,
                    });
                }
                let config = cfg::ShadowsocksServerConfig {
                    account: cfg::ShadowsocksAccount {
                        Level: 0,
                        Email: String::new(),
                        Cipher: proto.method,
                        Password: proto.key,
                    },
                    Users: Some(users),
                    Clients: None,
                    NetworkList: shadowsocks_network(&proto.network)?,
                };
                Ok(("shadowsocks".into(), prune_json(to_value(config)?)))
            }
        }
    }

    fn encode_shadowsocks_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::ShadowsocksClientConfig = decode_settings(settings)?;
        let server = config
            .endpoints()
            .first()
            .ok_or_else(|| err("missing Shadowsocks server"))?;
        if server
            .account
            .Cipher
            .to_ascii_lowercase()
            .starts_with("2022-")
        {
            Ok(encode_msg(
                "xray.proxy.shadowsocks_2022.ClientConfig",
                &Shadowsocks2022ClientConfigProto {
                    address: encode_ip_or_domain(&server.Address),
                    port: server.Port.into(),
                    method: server.account.Cipher.clone(),
                    key: server.account.Password.clone(),
                },
            ))
        } else {
            Ok(encode_msg(
                "xray.proxy.shadowsocks.ClientConfig",
                &ShadowsocksClientConfigProto {
                    server: Some(ServerEndpoint {
                        address: encode_ip_or_domain(&server.Address),
                        port: server.Port.into(),
                        user: Some(User {
                            level: server.account.Level,
                            email: server.account.Email.clone(),
                            account: Some(encode_msg(
                                "xray.proxy.shadowsocks.Account",
                                &ShadowsocksAccountProto {
                                    password: server.account.Password.clone(),
                                    cipher_type: cipher_to_proto(&server.account.Cipher)?,
                                    iv_check: false,
                                },
                            )),
                        }),
                    }),
                },
            ))
        }
    }

    fn decode_shadowsocks_outbound(tm: &TypedMessage, name: &str) -> XResult<(String, Value)> {
        if name == "xray.proxy.shadowsocks_2022.ClientConfig" {
            let proto: Shadowsocks2022ClientConfigProto = decode_msg(tm, name)?;
            let config = cfg::RemoteConfig {
                endpoint: cfg::RemoteEndpoint {
                    Address: decode_ip_or_domain(&proto.address)?,
                    Port: proto.port.try_into().map_err(err)?,
                    account: cfg::ShadowsocksAccount {
                        Level: 0,
                        Email: String::new(),
                        Cipher: proto.method,
                        Password: proto.key,
                    },
                    users: Vec::new(),
                    Headers: BTreeMap::new(),
                },
                servers: Vec::new(),
                Multiplex: None,
            };
            return Ok(("shadowsocks".into(), prune_json(to_value(config)?)));
        }
        let proto: ShadowsocksClientConfigProto = decode_msg(tm, name)?;
        let server = proto
            .server
            .ok_or_else(|| err("missing Shadowsocks server"))?;
        let user = server
            .user
            .as_ref()
            .ok_or_else(|| err("missing Shadowsocks outbound user"))?;
        let account = decode_msg::<ShadowsocksAccountProto>(
            user.account
                .as_ref()
                .ok_or_else(|| err("missing Shadowsocks account"))?,
            "xray.proxy.shadowsocks.Account",
        )?;
        let config = cfg::RemoteConfig {
            endpoint: cfg::RemoteEndpoint {
                Address: decode_ip_or_domain(&server.address)?,
                Port: server.port.try_into().map_err(err)?,
                account: cfg::ShadowsocksAccount {
                    Level: user.level,
                    Email: user.email.clone(),
                    Cipher: cipher_from_proto(account.cipher_type)?.into(),
                    Password: account.password,
                },
                users: Vec::new(),
                Headers: BTreeMap::new(),
            },
            servers: Vec::new(),
            Multiplex: None,
        };
        Ok(("shadowsocks".into(), prune_json(to_value(config)?)))
    }

    fn encode_socks_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::SocksServerConfig = decode_settings(settings)?;
        let proto = SocksServerConfigProto {
            auth_type: if config.AuthMethod.eq_ignore_ascii_case("password") {
                1
            } else {
                0
            },
            accounts: config
                .Accounts
                .into_iter()
                .map(|account| (account.Username, account.Password))
                .collect(),
            address: encode_ip_or_domain(&config.Host),
            udp_enabled: config.UDP,
            user_level: config.UserLevel,
        };
        Ok(encode_msg("xray.proxy.socks.ServerConfig", &proto))
    }

    fn decode_socks_inbound(proto: SocksServerConfigProto) -> XResult<(String, Value)> {
        let accounts = proto
            .accounts
            .into_iter()
            .map(|(user, pass)| cfg::PasswordAccount {
                Username: user,
                Password: pass,
                Level: 0,
                Email: String::new(),
            })
            .collect();
        let config = cfg::SocksServerConfig {
            AuthMethod: if proto.auth_type == 1 {
                "password"
            } else {
                "noauth"
            }
            .into(),
            Accounts: accounts,
            Users: None,
            UDP: proto.udp_enabled,
            Host: decode_ip_or_domain(&proto.address)?,
            UserLevel: proto.user_level,
        };
        Ok(("socks".into(), prune_json(to_value(config)?)))
    }

    fn encode_socks_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::SocksClientConfig = decode_settings(settings)?;
        let server = config
            .endpoints()
            .first()
            .ok_or_else(|| err("missing SOCKS server"))?;
        let user = if server.account.Username.is_empty() {
            None
        } else {
            Some(User {
                level: server.account.Level,
                email: server.account.Email.clone(),
                account: Some(encode_msg(
                    "xray.proxy.socks.Account",
                    &SocksAccountProto {
                        username: server.account.Username.clone(),
                        password: server.account.Password.clone(),
                    },
                )),
            })
        };
        Ok(encode_msg(
            "xray.proxy.socks.ClientConfig",
            &SocksClientConfigProto {
                server: Some(ServerEndpoint {
                    address: encode_ip_or_domain(&server.Address),
                    port: server.Port.into(),
                    user,
                }),
            },
        ))
    }

    fn decode_socks_outbound(proto: SocksClientConfigProto) -> XResult<(String, Value)> {
        let server = proto.server.ok_or_else(|| err("missing SOCKS server"))?;
        let account = match server.user.as_ref() {
            Some(user) => {
                let account = decode_msg::<SocksAccountProto>(
                    user.account
                        .as_ref()
                        .ok_or_else(|| err("missing SOCKS account"))?,
                    "xray.proxy.socks.Account",
                )?;
                cfg::PasswordAccount {
                    Level: user.level,
                    Email: user.email.clone(),
                    Username: account.username,
                    Password: account.password,
                }
            }
            None => cfg::PasswordAccount::default(),
        };
        let config = cfg::RemoteConfig {
            endpoint: cfg::RemoteEndpoint {
                Address: decode_ip_or_domain(&server.address)?,
                Port: server.port.try_into().map_err(err)?,
                account,
                users: Vec::new(),
                Headers: BTreeMap::new(),
            },
            servers: Vec::new(),
            Multiplex: None,
        };
        Ok(("socks".into(), prune_json(to_value(config)?)))
    }

    fn encode_http_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::HTTPServerConfig = decode_settings(settings)?;
        let proto = HttpServerConfigProto {
            accounts: config
                .Accounts
                .into_iter()
                .map(|account| (account.Username, account.Password))
                .collect(),
            allow_transparent: config.Transparent,
            user_level: config.UserLevel,
        };
        Ok(encode_msg("xray.proxy.http.ServerConfig", &proto))
    }

    fn decode_http_inbound(proto: HttpServerConfigProto) -> XResult<(String, Value)> {
        let config = cfg::HTTPServerConfig {
            Accounts: proto
                .accounts
                .into_iter()
                .map(|(user, pass)| cfg::PasswordAccount {
                    Username: user,
                    Password: pass,
                    Level: 0,
                    Email: String::new(),
                })
                .collect(),
            Users: None,
            Transparent: proto.allow_transparent,
            UserLevel: proto.user_level,
            timeout: 0,
        };
        Ok(("http".into(), prune_json(to_value(config)?)))
    }

    fn encode_http_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::HTTPClientConfig = decode_settings(settings)?;
        let server = config
            .endpoints()
            .first()
            .ok_or_else(|| err("missing HTTP server"))?;
        let user = if server.account.Username.is_empty() {
            None
        } else {
            Some(User {
                level: server.account.Level,
                email: server.account.Email.clone(),
                account: Some(encode_msg(
                    "xray.proxy.http.Account",
                    &HttpAccountProto {
                        username: server.account.Username.clone(),
                        password: server.account.Password.clone(),
                    },
                )),
            })
        };
        Ok(encode_msg(
            "xray.proxy.http.ClientConfig",
            &HttpClientConfigProto {
                server: Some(ServerEndpoint {
                    address: encode_ip_or_domain(&server.Address),
                    port: server.Port.into(),
                    user,
                }),
                header: server
                    .Headers
                    .iter()
                    .map(|(key, value)| HttpHeaderProto {
                        key: key.clone(),
                        value: value.clone(),
                    })
                    .collect(),
            },
        ))
    }

    fn decode_http_outbound(proto: HttpClientConfigProto) -> XResult<(String, Value)> {
        let server = proto.server.ok_or_else(|| err("missing HTTP server"))?;
        let account = match server.user.as_ref() {
            Some(user) => {
                let account = decode_msg::<HttpAccountProto>(
                    user.account
                        .as_ref()
                        .ok_or_else(|| err("missing HTTP account"))?,
                    "xray.proxy.http.Account",
                )?;
                cfg::PasswordAccount {
                    Level: user.level,
                    Email: user.email.clone(),
                    Username: account.username,
                    Password: account.password,
                }
            }
            None => cfg::PasswordAccount::default(),
        };
        let config = cfg::RemoteConfig {
            endpoint: cfg::RemoteEndpoint {
                Address: decode_ip_or_domain(&server.address)?,
                Port: server.port.try_into().map_err(err)?,
                account,
                users: Vec::new(),
                Headers: proto.header.into_iter().map(|h| (h.key, h.value)).collect(),
            },
            servers: Vec::new(),
            Multiplex: None,
        };
        Ok(("http".into(), prune_json(to_value(config)?)))
    }

    fn encode_dokodemo(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::DokodemoConfig = decode_settings(settings)?;
        let mut allowed = network_ids(&config.Network)?;
        if allowed.is_empty() {
            allowed.push(2);
        }
        let proto = DokodemoConfigProto {
            rewrite_address: encode_ip_or_domain(&config.Address),
            rewrite_port: config.Port.into(),
            port_map: config.PortMap.into_iter().collect(),
            follow_redirect: config.FollowRedirect,
            user_level: config.UserLevel,
            allowed_networks: allowed,
        };
        Ok(encode_msg("xray.proxy.dokodemo.Config", &proto))
    }

    fn decode_dokodemo(proto: DokodemoConfigProto) -> XResult<(String, Value)> {
        let config = cfg::DokodemoConfig {
            Network: network_names(&proto.allowed_networks)?,
            AllowedNetwork: None,
            Address: decode_ip_or_domain(&proto.rewrite_address)?,
            RewriteAddress: None,
            Port: proto.rewrite_port.try_into().map_err(err)?,
            RewritePort: 0,
            PortMap: proto.port_map.into_iter().collect(),
            FollowRedirect: proto.follow_redirect,
            UserLevel: proto.user_level,
            timeout: 0,
        };
        Ok(("dokodemo-door".into(), prune_json(to_value(config)?)))
    }

    fn encode_freedom_firewall(
        rule: &cfg::FreedomFirewallConfig,
    ) -> XResult<FreedomFirewallConfigProto> {
        let action = if rule.Action.eq_ignore_ascii_case("block") {
            1
        } else {
            0
        };
        let mut ip = Vec::new();
        if !rule.IP.is_empty() {
            ip = parse_ip_rules(&rule.IP)?;
        }
        let delay = rule
            .Delay
            .map(|delay| {
                Ok::<_, XrayError>(FreedomRangeProto {
                    min: delay.From.try_into().map_err(err)?,
                    max: delay.To.try_into().map_err(err)?,
                })
            })
            .transpose()?;
        let reply = rule
            .Reply
            .as_ref()
            .map(|reply| {
                let kind = reply.Type.to_ascii_lowercase();
                Ok::<_, XrayError>(FreedomReplyProto {
                    r#type: if kind.is_empty() { "none".into() } else { kind },
                    custom_response_data: STANDARD
                        .decode(&reply.CustomResponseData)
                        .unwrap_or_default(),
                })
            })
            .transpose()?;
        let log_level = if action == 1 {
            Some(match rule.LogLevel.to_ascii_lowercase().as_str() {
                "" | "info" => 3,
                "none" => 0,
                "error" => 1,
                "warning" => 2,
                "debug" => 4,
                _ => 3,
            })
        } else {
            None
        };
        Ok(FreedomFirewallConfigProto {
            action,
            networks: network_ids(&rule.Network)?,
            port_list: (!rule.Port.0.is_empty()).then(|| encode_port_list(&rule.Port)),
            ip,
            delay,
            log_level,
            reply,
        })
    }

    fn decode_freedom_firewall(
        rule: FreedomFirewallConfigProto,
    ) -> XResult<cfg::FreedomFirewallConfig> {
        Ok(cfg::FreedomFirewallConfig {
            Action: if rule.action == 1 { "block" } else { "allow" }.into(),
            Network: network_names(&rule.networks)?,
            Port: decode_port_list(rule.port_list)?,
            IP: ip_rule_strings(rule.ip)?,
            Delay: rule
                .delay
                .map(|delay| {
                    Ok::<_, XrayError>(cfg::Int32Range {
                        From: delay.min.try_into().map_err(err)?,
                        To: delay.max.try_into().map_err(err)?,
                    })
                })
                .transpose()?,
            BlockDelay: None,
            LogLevel: rule
                .log_level
                .map(|level| match level {
                    1 => "error",
                    2 => "warning",
                    3 => "info",
                    4 => "debug",
                    _ => "none",
                })
                .unwrap_or_default()
                .into(),
            Reply: rule.reply.map(|reply| cfg::ReplyConfig {
                Type: reply.r#type,
                CustomResponseData: STANDARD.encode(reply.custom_response_data),
            }),
        })
    }

    fn encode_freedom(settings: &Value) -> XResult<FreedomConfigProto> {
        let config: cfg::FreedomConfig = decode_settings(settings)?;
        let redirect = if config.Redirect.is_empty() {
            None
        } else {
            let (host, port) = config
                .Redirect
                .rsplit_once(':')
                .ok_or_else(|| err("invalid freedom redirect"))?;
            let host = host.trim_start_matches('[').trim_end_matches(']');
            Some(FreedomDestinationOverrideProto {
                server: Some(ServerEndpoint {
                    address: encode_ip_or_domain(host),
                    port: port
                        .parse()
                        .map_err(|_| err("invalid freedom redirect port"))?,
                    user: None,
                }),
            })
        };
        let fragment = config
            .Fragment
            .as_ref()
            .map(|f| {
                Ok::<_, XrayError>(FreedomFragmentProto {
                    packets_from: match f.Packets.to_ascii_lowercase().as_str() {
                        "tlshello" => 0,
                        "" => 0,
                        other => other
                            .split('-')
                            .next()
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0),
                    },
                    packets_to: match f.Packets.to_ascii_lowercase().as_str() {
                        "tlshello" => 1,
                        "" => 0,
                        other => {
                            let mut parts = other.split('-');
                            let first = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                            parts.next().and_then(|s| s.parse().ok()).unwrap_or(first)
                        }
                    },
                    length_min: f.Length.From.try_into().map_err(err)?,
                    length_max: f.Length.To.try_into().map_err(err)?,
                    interval_min: f.Interval.From.try_into().map_err(err)?,
                    interval_max: f.Interval.To.try_into().map_err(err)?,
                    max_split_min: f.MaxSplit.map_or(0, |r| r.From.max(0) as u64),
                    max_split_max: f.MaxSplit.map_or(0, |r| r.To.max(0) as u64),
                })
            })
            .transpose()?;
        let mut noises = Vec::new();
        for noise in &config.Noises {
            let delay = noise.Delay.map_or((0, 0), |r| (r.From.max(0), r.To.max(0)));
            let packet = match noise.Type.as_str() {
                "rand" => Vec::new(),
                "str" => noise.Packet.as_bytes().to_vec(),
                "hex" => hex::decode(&noise.Packet).map_err(err)?,
                _ => URL_SAFE_NO_PAD
                    .decode(
                        noise
                            .Packet
                            .replace('+', "-")
                            .replace('/', "_")
                            .trim_end_matches('='),
                    )
                    .map_err(err)?,
            };
            noises.push(FreedomNoiseProto {
                delay_min: delay.0.try_into().map_err(err)?,
                delay_max: delay.1.try_into().map_err(err)?,
                packet,
                apply_to: match noise.ApplyTo.to_ascii_lowercase().as_str() {
                    "" | "ip" | "all" => "ip",
                    "ipv4" => "ipv4",
                    "ipv6" => "ipv6",
                    other => return Err(err(format!("Invalid applyTo: {other}"))),
                }
                .into(),
                ..Default::default()
            });
        }
        let mut firewall = Vec::with_capacity(config.Firewall.len());
        for rule in &config.Firewall {
            firewall.push(encode_freedom_firewall(rule)?);
        }
        let strategy = if config.TargetStrategy.is_empty() {
            &config.DomainStrategy
        } else {
            &config.TargetStrategy
        };
        Ok(FreedomConfigProto {
            domain_strategy: strategy_id(strategy),
            destination_override: redirect,
            user_level: config.UserLevel,
            fragment,
            noises,
            firewall,
        })
    }

    fn decode_freedom(proto: FreedomConfigProto) -> XResult<(String, Value)> {
        let redirect = proto
            .destination_override
            .and_then(|v| v.server)
            .map(|server| -> XResult<String> {
                let host = decode_ip_or_domain(&server.address)?;
                let port: u16 = server.port.try_into().map_err(err)?;
                if host.is_empty() {
                    Ok(format!("127.0.0.1:{port}"))
                } else if host.contains(':') && !host.starts_with('[') {
                    Ok(format!("[{host}]:{port}"))
                } else {
                    Ok(format!("{host}:{port}"))
                }
            })
            .transpose()?
            .unwrap_or_default();
        let fragment = proto
            .fragment
            .map(|f| {
                Ok::<_, XrayError>(cfg::Fragment {
                    Packets: match (f.packets_from, f.packets_to) {
                        (0, 1) => "tlshello".into(),
                        (0, 0) => String::new(),
                        (from, to) if from == to => from.to_string(),
                        (from, to) => format!("{from}-{to}"),
                    },
                    Length: cfg::Int32Range {
                        From: f.length_min.try_into().map_err(err)?,
                        To: f.length_max.try_into().map_err(err)?,
                    },
                    Interval: cfg::Int32Range {
                        From: f.interval_min.try_into().map_err(err)?,
                        To: f.interval_max.try_into().map_err(err)?,
                    },
                    MaxSplit: (f.max_split_min != 0 || f.max_split_max != 0)
                        .then(|| {
                            Ok::<_, XrayError>(cfg::Int32Range {
                                From: f.max_split_min.try_into().map_err(err)?,
                                To: f.max_split_max.try_into().map_err(err)?,
                            })
                        })
                        .transpose()?,
                })
            })
            .transpose()?;
        let noises = proto
            .noises
            .into_iter()
            .map(|noise| cfg::Noise {
                Type: if noise.length_min != 0 || noise.length_max != 0 {
                    "rand".into()
                } else {
                    "base64".into()
                },
                Packet: if noise.length_min != 0 || noise.length_max != 0 {
                    if noise.length_min == noise.length_max {
                        noise.length_min.to_string()
                    } else {
                        format!("{}-{}", noise.length_min, noise.length_max)
                    }
                } else {
                    STANDARD.encode(noise.packet)
                },
                Delay: (noise.delay_min != 0 || noise.delay_max != 0).then(|| cfg::Int32Range {
                    From: noise.delay_min.try_into().unwrap_or_default(),
                    To: noise.delay_max.try_into().unwrap_or_default(),
                }),
                ApplyTo: noise.apply_to,
            })
            .collect();
        let firewall = proto
            .firewall
            .into_iter()
            .map(decode_freedom_firewall)
            .collect::<XResult<Vec<_>>>()?;
        let config = cfg::FreedomConfig {
            TargetStrategy: String::new(),
            DomainStrategy: strategy_name(proto.domain_strategy).into(),
            Redirect: redirect,
            UserLevel: proto.user_level,
            Fragment: fragment,
            Noise: None,
            Noises: noises,
            ProxyProtocol: 0,
            IPsBlocked: Vec::new(),
            Firewall: firewall,
            FinalRules: None,
        };
        Ok(("freedom".into(), prune_json(to_value(config)?)))
    }

    fn encode_loopback(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::LoopbackConfig = decode_settings(settings)?;
        Ok(encode_msg(
            "xray.proxy.loopback.Config",
            &LoopbackConfigProto {
                inbound_tag: config.InboundTag,
                sniffing: config.Sniffing.as_ref().map(encode_sniffing).transpose()?,
            },
        ))
    }

    fn decode_loopback(proto: LoopbackConfigProto) -> XResult<(String, Value)> {
        let config = cfg::LoopbackConfig {
            InboundTag: proto.inbound_tag,
            Sniffing: proto.sniffing.map(decode_sniffing).transpose()?,
        };
        Ok(("loopback".into(), prune_json(to_value(config)?)))
    }

    fn encode_wireguard_peer(peer: &cfg::WireGuardPeerConfig) -> XResult<WireguardPeerConfigProto> {
        Ok(WireguardPeerConfigProto {
            public_key: if peer.PublicKey.is_empty() {
                String::new()
            } else {
                parse_wireguard_key(&peer.PublicKey)?
            },
            pre_shared_key: if peer.PreSharedKey.is_empty() {
                String::new()
            } else {
                parse_wireguard_key(&peer.PreSharedKey)?
            },
            endpoint: peer.Endpoint.clone(),
            keep_alive: match peer.KeepAlive {
                Some(r) if !r.is_zero() => r.to_string(),
                _ => String::new(),
            },
            allowed_ips: if peer.AllowedIPs.is_empty() {
                vec!["0.0.0.0/0".into(), "::0/0".into()]
            } else {
                peer.AllowedIPs.clone()
            },
            relay_key: if peer.RelayKey.is_empty() {
                String::new()
            } else {
                parse_wireguard_key(&peer.RelayKey)?
            },
            relay_path: peer.RelayPath.clone(),
        })
    }

    fn encode_amnezia_options(config: &cfg::WireGuardConfig) -> XResult<BTreeMap<String, String>> {
        let mut opts = BTreeMap::new();
        for (name, val) in [("jc", config.Jc), ("jmin", config.Jmin), ("jmax", config.Jmax)] {
            if let Some(v) = val {
                opts.insert(name.into(), v.to_string());
            }
        }
        for (name, val) in [
            ("s1", config.S1),
            ("s2", config.S2),
            ("s3", config.S3),
            ("s4", config.S4),
        ] {
            if let Some(v) = val {
                opts.insert(name.into(), v.to_string());
            }
        }
        for (name, val) in [
            ("h1", config.H1),
            ("h2", config.H2),
            ("h3", config.H3),
            ("h4", config.H4),
            ("content_padding_addition", config.ContentPaddingAddition),
            ("rekey_after_time", config.RekeyAfterTime),
            ("rekey_timeout", config.RekeyTimeout),
            ("reject_after_time", config.RejectAfterTime),
            ("keepalive_timeout", config.KeepaliveTimeout),
            ("max_handshake_attempts", config.MaxHandshakeAttempts),
        ] {
            if let Some(v) = val {
                opts.insert(name.into(), v.to_string());
            }
        }
        for (name, val) in [
            ("random_trailers", config.RandomTrailers),
            ("disable_cookies", config.DisableCookies),
        ] {
            if let Some(v) = val {
                opts.insert(name.into(), v.to_string());
            }
        }
        if !config.HeaderProtectionKey.is_empty() {
            opts.insert(
                "header_protection_key".into(),
                parse_wireguard_key(&config.HeaderProtectionKey)?,
            );
        }
        for (name, val) in [
            ("i1", &config.I1),
            ("i2", &config.I2),
            ("i3", &config.I3),
            ("i4", &config.I4),
            ("i5", &config.I5),
        ] {
            if !val.is_empty() {
                opts.insert(name.into(), val.clone());
            }
        }
        if let Some(obfs) = &config.Obfs {
            opts.insert(
                "obfs".into(),
                serde_json::to_string(obfs).map_err(err)?,
            );
        }
        Ok(opts)
    }

    fn encode_wireguard(settings: &Value, is_client: bool) -> XResult<TypedMessage> {
        let config: cfg::WireGuardConfig = decode_settings(settings)?;
        let amnezia_options = encode_amnezia_options(&config)?;
        let mut peers = Vec::new();
        let proto = WireguardDeviceConfigProto {
            secret_key: parse_wireguard_key(&config.SecretKey)?,
            endpoint: if config.Address.is_empty() {
                vec![
                    "10.0.0.1".into(),
                    "fd59:7153:2388:b5fd:0000:0000:0000:0001".into(),
                ]
            } else {
                config.Address.clone()
            },
            peers: Vec::new(),
            mtu: if config.MTU == 0 {
                1420
            } else {
                config.MTU as i32
            },
            users: Vec::new(),
            reserved: config.Reserved.clone(),
            is_client,
            no_kernel_tun: config.NoKernelTun,
            dns: config.DNS.iter().map(ToString::to_string).collect(),
            amnezia_options,
        };
        let mut proto = proto;
        for peer in &config.Peers {
            let peer_proto = encode_wireguard_peer(peer)?;
            if is_client {
                peers.push(peer_proto);
            } else {
                proto.users.push(User {
                    level: peer.Level,
                    email: peer.Email.clone(),
                    account: Some(encode_msg("xray.proxy.wireguard.PeerConfig", &peer_proto)),
                });
            }
        }
        proto.peers = peers;
        Ok(encode_msg("xray.proxy.wireguard.DeviceConfig", &proto))
    }

    fn decode_wireguard(proto: WireguardDeviceConfigProto) -> XResult<(String, Value)> {
        let mut peers = Vec::new();
        if proto.is_client {
            for peer in proto.peers {
                peers.push(peer_from_proto(peer, 0, String::new())?);
            }
        } else {
            for user in proto.users {
                let account: WireguardPeerConfigProto = decode_msg(
                    user.account
                        .as_ref()
                        .ok_or_else(|| err("missing WireGuard account"))?,
                    "xray.proxy.wireguard.PeerConfig",
                )?;
                peers.push(peer_from_proto(account, user.level, user.email)?);
            }
        }
        let dns = proto
            .dns
            .iter()
            .map(|value| value.parse::<IpAddr>().map_err(err))
            .collect::<XResult<Vec<_>>>()?;
        let opts = &proto.amnezia_options;
        let opt_u32 = |k: &str| opts.get(k).map(|v| v.parse::<u32>().map_err(err)).transpose();
        let opt_u16 = |k: &str| opts.get(k).map(|v| v.parse::<u16>().map_err(err)).transpose();
        let opt_range = |k: &str| {
            opts.get(k)
                .map(|v| v.parse::<cfg::AwgUintRange>())
                .transpose()
        };
        let opt_bool = |k: &str| opts.get(k).map(|v| v.parse::<bool>().map_err(err)).transpose();
        let config = cfg::WireGuardConfig {
            NoKernelTun: proto.no_kernel_tun,
            SecretKey: proto.secret_key,
            Address: proto.endpoint,
            Peers: peers,
            MTU: proto.mtu.try_into().unwrap_or_default(),
            Reserved: proto.reserved,
            DNS: dns,
            domain_strategy: String::new(),
            workers: 0,
            Jc: opt_u32("jc")?,
            Jmin: opt_u32("jmin")?,
            Jmax: opt_u32("jmax")?,
            S1: opt_u16("s1")?,
            S2: opt_u16("s2")?,
            S3: opt_u16("s3")?,
            S4: opt_u16("s4")?,
            H1: opt_range("h1")?,
            H2: opt_range("h2")?,
            H3: opt_range("h3")?,
            H4: opt_range("h4")?,
            I1: opts.get("i1").cloned().unwrap_or_default(),
            I2: opts.get("i2").cloned().unwrap_or_default(),
            I3: opts.get("i3").cloned().unwrap_or_default(),
            I4: opts.get("i4").cloned().unwrap_or_default(),
            I5: opts.get("i5").cloned().unwrap_or_default(),
            HeaderProtectionKey: opts
                .get("header_protection_key")
                .cloned()
                .unwrap_or_default(),
            ContentPaddingAddition: opt_range("content_padding_addition")?,
            RekeyAfterTime: opt_range("rekey_after_time")?,
            RekeyTimeout: opt_range("rekey_timeout")?,
            RejectAfterTime: opt_range("reject_after_time")?,
            KeepaliveTimeout: opt_range("keepalive_timeout")?,
            MaxHandshakeAttempts: opt_range("max_handshake_attempts")?,
            RandomTrailers: opt_bool("random_trailers")?,
            DisableCookies: opt_bool("disable_cookies")?,
            Obfs: opts
                .get("obfs")
                .map(|raw| serde_json::from_str(raw).map_err(err))
                .transpose()?,
        };
        Ok(("wireguard".into(), prune_json(to_value(config)?)))
    }

    fn peer_from_proto(
        proto: WireguardPeerConfigProto,
        level: u32,
        email: String,
    ) -> XResult<cfg::WireGuardPeerConfig> {
        let keep_alive = if proto.keep_alive.is_empty() {
            None
        } else {
            Some(proto.keep_alive.parse::<cfg::AwgUintRange>()?)
        };
        Ok(cfg::WireGuardPeerConfig {
            PublicKey: proto.public_key,
            PreSharedKey: proto.pre_shared_key,
            Endpoint: proto.endpoint,
            KeepAlive: keep_alive,
            AllowedIPs: proto.allowed_ips,
            Level: level,
            Email: email,
            RelayKey: proto.relay_key,
            RelayPath: proto.relay_path,
        })
    }

    fn encode_dns_outbound_rule(rule: &cfg::DNSOutboundRuleConfig) -> XResult<DnsRuleConfigProto> {
        let action = match rule.Action.to_ascii_lowercase().as_str() {
            "direct" => 0,
            "drop" => 1,
            "return" => 2,
            "hijack" => 3,
            _ => return Err(err(format!("unknown action: {}", rule.Action))),
        };
        let mut q_type = Vec::new();
        for range in &rule.QType.0 {
            for value in range.From..=range.To {
                q_type.push(i32::from(value));
            }
        }
        let domain = parse_domain_rules(&rule.Domain, 0)?;
        Ok(DnsRuleConfigProto {
            action,
            q_type,
            domain,
            r_code: rule.RCode.into(),
        })
    }

    fn encode_dns_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::DNSOutboundConfig = decode_settings(settings)?;
        let mut rules = Vec::new();
        if let Some(configured) = &config.Rules {
            for rule in configured {
                rules.push(encode_dns_outbound_rule(rule)?);
            }
        } else if config.NonIPQuery.is_some() || config.BlockTypes.is_some() {
            let mode = config
                .NonIPQuery
                .as_deref()
                .filter(|v| !v.is_empty())
                .unwrap_or("reject");
            if !matches!(mode, "reject" | "drop" | "skip") {
                return Err(err(format!("unknown nonIPQuery: {mode}")));
            }
            if let Some(types) = &config.BlockTypes
                && !types.is_empty()
            {
                let mut rule = DnsRuleConfigProto {
                    action: 1,
                    q_type: types.iter().map(|v| i32::from(*v)).collect(),
                    domain: Vec::new(),
                    r_code: 0,
                };
                if mode == "reject" {
                    rule.action = 2;
                    rule.r_code = 5;
                }
                rules.push(rule);
            }
            rules.push(DnsRuleConfigProto {
                action: 3,
                q_type: vec![1, 28],
                domain: Vec::new(),
                r_code: 0,
            });
            let mut rule = DnsRuleConfigProto {
                action: 2,
                q_type: Vec::new(),
                domain: Vec::new(),
                r_code: 0,
            };
            if mode == "reject" {
                rule.r_code = 5;
            } else if mode == "drop" {
                rule.action = 1;
            } else if mode == "skip" {
                rule.action = 0;
            }
            rules.push(rule);
        }
        let network = match config.Network.to_ascii_lowercase().as_str() {
            "tcp" => 2,
            "udp" => 3,
            "unix" => 4,
            _ => 0,
        };
        Ok(encode_msg(
            "xray.proxy.dns.Config",
            &DnsConfigProto {
                user_level: config.UserLevel,
                rule: rules,
                rewrite_server: Some(Endpoint {
                    network,
                    address: encode_ip_or_domain(&config.Address),
                    port: config.Port.into(),
                }),
            },
        ))
    }

    fn types_to_ranges(values: &[i32]) -> XResult<CommonPortList> {
        let mut ports = values
            .iter()
            .map(|&value| u16::try_from(value).map_err(|_| err("invalid DNS qType")))
            .collect::<XResult<Vec<_>>>()?;
        ports.sort_unstable();
        ports.dedup();
        let mut ranges = Vec::new();
        let mut index = 0;
        while index < ports.len() {
            let start = ports[index];
            let mut end = start;
            index += 1;
            while index < ports.len() && end.checked_add(1) == Some(ports[index]) {
                end = ports[index];
                index += 1;
            }
            ranges.push(CommonPortRange {
                From: start,
                To: end,
            });
        }
        Ok(CommonPortList(ranges))
    }

    fn decode_dns_outbound(proto: DnsConfigProto) -> XResult<(String, Value)> {
        let (network, address, port) = match proto.rewrite_server {
            Some(server) => {
                let network = match server.network {
                    0 => String::new(),
                    2 => "tcp".into(),
                    3 => "udp".into(),
                    4 => "unix".into(),
                    other => return Err(err(format!("invalid DNS rewrite network {other}"))),
                };
                (
                    network,
                    decode_ip_or_domain(&server.address)?,
                    server.port.try_into().map_err(err)?,
                )
            }
            None => (String::new(), String::new(), 0),
        };
        let mut rules = Vec::with_capacity(proto.rule.len());
        for rule in proto.rule {
            let action = match rule.action {
                0 => "direct",
                1 => "drop",
                2 => "return",
                3 => "hijack",
                other => return Err(err(format!("invalid DNS rule action {other}"))),
            };
            rules.push(cfg::DNSOutboundRuleConfig {
                Action: action.into(),
                QType: types_to_ranges(&rule.q_type)?,
                Domain: domain_rule_strings(rule.domain)?,
                RCode: u16::try_from(rule.r_code).map_err(err)?,
            });
        }
        let config = cfg::DNSOutboundConfig {
            Network: network,
            RewriteNetwork: String::new(),
            Address: address,
            RewriteAddress: None,
            Port: port,
            RewritePort: 0,
            UserLevel: proto.user_level,
            Rules: (!rules.is_empty()).then_some(rules),
            NonIPQuery: None,
            BlockTypes: None,
        };
        Ok(("dns".into(), prune_json(to_value(config)?)))
    }

    fn encode_hysteria_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::HysteriaServerConfig = decode_settings(settings)?;
        if config.Version != 2 {
            return Err(err("hysteria version != 2"));
        }
        Ok(encode_msg(
            "xray.proxy.hysteria.ServerConfig",
            &HysteriaServerConfigProto {
                users: config
                    .Users
                    .iter()
                    .map(|user| User {
                        level: user.Level,
                        email: user.Email.clone(),
                        account: Some(encode_msg(
                            "xray.proxy.hysteria.account.Account",
                            &HysteriaAccountProto {
                                auth: user.Auth.clone(),
                            },
                        )),
                    })
                    .collect(),
            },
        ))
    }

    fn decode_hysteria_inbound(proto: HysteriaServerConfigProto) -> XResult<(String, Value)> {
        let mut users = Vec::with_capacity(proto.users.len());
        for user in proto.users {
            let account: HysteriaAccountProto = decode_msg(
                user.account
                    .as_ref()
                    .ok_or_else(|| err("missing Hysteria account"))?,
                "xray.proxy.hysteria.account.Account",
            )?;
            users.push(cfg::HysteriaUserConfig {
                Auth: account.auth,
                Level: user.level,
                Email: user.email,
            });
        }
        let config = cfg::HysteriaServerConfig {
            Version: 2,
            Users: users,
            Clients: None,
        };
        Ok(("hysteria".into(), prune_json(to_value(config)?)))
    }

    fn encode_hysteria_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::HysteriaClientConfig = decode_settings(settings)?;
        if config.Version != 2 {
            return Err(err("hysteria version != 2"));
        }
        Ok(encode_msg(
            "xray.proxy.hysteria.ClientConfig",
            &HysteriaClientConfigProto {
                server: Some(ServerEndpoint {
                    address: encode_ip_or_domain(&config.Address),
                    port: config.Port.into(),
                    user: None,
                }),
            },
        ))
    }

    fn decode_hysteria_outbound(proto: HysteriaClientConfigProto) -> XResult<(String, Value)> {
        let server = proto.server.ok_or_else(|| err("missing Hysteria server"))?;
        let config = cfg::HysteriaClientConfig {
            Version: 2,
            Address: decode_ip_or_domain(&server.address)?,
            Port: server.port.try_into().map_err(err)?,
        };
        Ok(("hysteria".into(), prune_json(to_value(config)?)))
    }

    fn encode_masque_inbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::MasqueServerConfig = decode_settings(settings)?;
        Ok(encode_msg(
            "xray.proxy.masque.ServerConfig",
            &MasqueServerConfigProto {
                users: config
                    .Users
                    .iter()
                    .map(|user| User {
                        level: user.Level,
                        email: user.Email.clone(),
                        account: Some(encode_msg(
                            "xray.proxy.masque.Account",
                            &MasqueAccountProto {
                                password: user.Password.clone(),
                            },
                        )),
                    })
                    .collect(),
                address: config.Address.clone(),
                mtu: config.MTU,
            },
        ))
    }

    fn decode_masque_inbound(proto: MasqueServerConfigProto) -> XResult<(String, Value)> {
        let mut users = Vec::with_capacity(proto.users.len());
        for user in proto.users {
            let account: MasqueAccountProto = decode_msg(
                user.account
                    .as_ref()
                    .ok_or_else(|| err("missing MASQUE account"))?,
                "xray.proxy.masque.Account",
            )?;
            users.push(cfg::PasswordAccount {
                Level: user.level,
                Email: user.email,
                Username: String::new(),
                Password: account.password,
            });
        }
        let config = cfg::MasqueServerConfig {
            Users: users,
            Clients: None,
            Address: proto.address,
            MTU: proto.mtu,
        };
        Ok(("masque".into(), prune_json(to_value(config)?)))
    }

    fn encode_masque_outbound(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::MasqueClientConfig = decode_settings(settings)?;
        if config.Port == 0 {
            return Err(err("MASQUE: \"port\" is not set"));
        }
        Ok(encode_msg(
            "xray.proxy.masque.ClientConfig",
            &MasqueClientConfigProto {
                server: Some(ServerEndpoint {
                    address: encode_ip_or_domain(&config.Address),
                    port: config.Port.into(),
                    user: None,
                }),
                remote_dns: config.RemoteDNS.iter().map(ToString::to_string).collect(),
            },
        ))
    }

    fn decode_masque_outbound(proto: MasqueClientConfigProto) -> XResult<(String, Value)> {
        let server = proto.server.ok_or_else(|| err("missing MASQUE server"))?;
        let remote_dns = proto
            .remote_dns
            .iter()
            .map(|value| value.parse::<IpAddr>().map_err(err))
            .collect::<XResult<Vec<_>>>()?;
        let config = cfg::MasqueClientConfig {
            Address: decode_ip_or_domain(&server.address)?,
            Port: server.port.try_into().map_err(err)?,
            RemoteDNS: remote_dns,
        };
        Ok(("masque".into(), prune_json(to_value(config)?)))
    }

    fn encode_tun(settings: &Value) -> XResult<TypedMessage> {
        let config: cfg::TunConfig = decode_settings(settings)?;
        let auto_routing = !config.AutoSystemRoutingTable.is_empty();
        Ok(encode_msg(
            "xray.proxy.tun.Config",
            &TunConfigProto {
                name: if config.Name.is_empty() {
                    "utun10".into()
                } else {
                    config.Name.clone()
                },
                mtu: if config.MTU == 0 { 1500 } else { config.MTU },
                gateway: config.Gateway.clone(),
                dns: config.DNS.clone(),
                user_level: config.UserLevel,
                auto_system_routing_table: config.AutoSystemRoutingTable.clone(),
                auto_outbounds_interface: config.AutoOutboundsInterface.clone().unwrap_or_else(
                    || {
                        if auto_routing {
                            "auto".into()
                        } else {
                            String::new()
                        }
                    },
                ),
                desc: if config.Desc.is_empty() {
                    "Wintun".into()
                } else {
                    config.Desc.clone()
                },
                auto_system_dns_to_gateway: config.AutoSystemDnsToGateway,
                auto_system_wfp_block_leak: config.AutoSystemWfpBlockLeak.clone(),
                guid: config.GUID.to_ascii_lowercase(),
            },
        ))
    }

    fn decode_tun(proto: TunConfigProto) -> XResult<(String, Value)> {
        let config = cfg::TunConfig {
            Name: proto.name,
            Desc: proto.desc,
            GUID: proto.guid,
            MTU: proto.mtu,
            Gateway: proto.gateway,
            DNS: proto.dns,
            UserLevel: proto.user_level,
            AutoSystemRoutingTable: proto.auto_system_routing_table,
            AutoOutboundsInterface: if proto.auto_outbounds_interface.is_empty() {
                None
            } else {
                Some(proto.auto_outbounds_interface)
            },
            AutoSystemDnsToGateway: proto.auto_system_dns_to_gateway,
            AutoSystemWfpBlockLeak: proto.auto_system_wfp_block_leak,
        };
        Ok(("tun".into(), prune_json(to_value(config)?)))
    }

    fn encode_inbound_proxy(protocol: &str, settings: &Value) -> XResult<TypedMessage> {
        match protocol.to_ascii_lowercase().as_str() {
            "vless" => encode_vless_inbound(settings),
            "vmess" => encode_vmess_inbound(settings),
            "trojan" => encode_trojan_inbound(settings),
            "shadowsocks" | "shadowsocks-2022" | "shadowsocks_2022" => {
                encode_shadowsocks_inbound(settings)
            }
            "socks" | "mixed" => encode_socks_inbound(settings),
            "http" => encode_http_inbound(settings),
            "dokodemo-door" | "tunnel" => encode_dokodemo(settings),
            "loopback" => encode_loopback(settings),
            "wireguard" | "amneziawg" | "awg" => encode_wireguard(settings, false),
            "hysteria" => encode_hysteria_inbound(settings),
            "masque" => encode_masque_inbound(settings),
            "tun" => encode_tun(settings),
            other => Err(err(format!("unsupported inbound protocol: {other}"))),
        }
    }

    fn encode_outbound_proxy(protocol: &str, settings: &Value) -> XResult<TypedMessage> {
        match protocol.to_ascii_lowercase().as_str() {
            "vless" => encode_vless_outbound(settings),
            "vmess" => encode_vmess_outbound(settings),
            "trojan" => encode_trojan_outbound(settings),
            "shadowsocks" | "shadowsocks-2022" | "shadowsocks_2022" => {
                encode_shadowsocks_outbound(settings)
            }
            "socks" | "mixed" => encode_socks_outbound(settings),
            "http" => encode_http_outbound(settings),
            "freedom" | "direct" => Ok(encode_msg(
                "xray.proxy.freedom.Config",
                &encode_freedom(settings)?,
            )),
            "blackhole" | "block" => {
                let config: cfg::BlackholeConfig = decode_settings(settings)?;
                let reply = match config.Response {
                    Some(response) => {
                        let kind = response.Type.to_ascii_lowercase();
                        let r#type = if kind.is_empty() { "none".into() } else { kind };
                        let data = if r#type == "custom" {
                            STANDARD.decode(&response.CustomResponseData).map_err(|e| {
                                err(format!("failed to decode custom reply data: {e}"))
                            })?
                        } else {
                            Vec::new()
                        };
                        Some(FreedomReplyProto {
                            r#type,
                            custom_response_data: data,
                        })
                    }
                    None => None,
                };
                Ok(encode_msg(
                    "xray.proxy.freedom.Config",
                    &FreedomConfigProto {
                        firewall: vec![FreedomFirewallConfigProto {
                            action: 1,
                            delay: Some(FreedomRangeProto { min: 0, max: 0 }),
                            log_level: Some(0),
                            reply,
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                ))
            }
            "loopback" => encode_loopback(settings),
            "wireguard" | "amneziawg" | "awg" => encode_wireguard(settings, true),
            "dns" => encode_dns_outbound(settings),
            "hysteria" => encode_hysteria_outbound(settings),
            "masque" => encode_masque_outbound(settings),
            other => Err(err(format!("unsupported outbound protocol: {other}"))),
        }
    }

    fn decode_proxy_settings(tm: &TypedMessage) -> XResult<(String, Value)> {
        let name = canonical_type(&tm.r#type);
        match name.as_str() {
            "xray.proxy.vless.inbound.Config" => decode_vless_inbound(decode_msg(tm, &name)?),
            "xray.proxy.vless.outbound.Config" => decode_vless_outbound(decode_msg(tm, &name)?),
            "xray.proxy.vmess.inbound.Config" => decode_vmess_inbound(decode_msg(tm, &name)?),
            "xray.proxy.vmess.outbound.Config" => decode_vmess_outbound(decode_msg(tm, &name)?),
            "xray.proxy.trojan.ServerConfig" => decode_trojan_inbound(decode_msg(tm, &name)?),
            "xray.proxy.trojan.ClientConfig" => decode_trojan_outbound(decode_msg(tm, &name)?),
            "xray.proxy.shadowsocks.ServerConfig" => decode_shadowsocks_inbound(tm, &name),
            "xray.proxy.shadowsocks.ClientConfig" => decode_shadowsocks_outbound(tm, &name),
            "xray.proxy.shadowsocks_2022.ServerConfig"
            | "xray.proxy.shadowsocks_2022.MultiUserServerConfig"
            | "xray.proxy.shadowsocks_2022.RelayServerConfig" => {
                decode_shadowsocks_2022_inbound(tm, &name)
            }
            "xray.proxy.shadowsocks_2022.ClientConfig" => decode_shadowsocks_outbound(tm, &name),
            "xray.proxy.socks.ServerConfig" => decode_socks_inbound(decode_msg(tm, &name)?),
            "xray.proxy.socks.ClientConfig" => decode_socks_outbound(decode_msg(tm, &name)?),
            "xray.proxy.http.ServerConfig" => decode_http_inbound(decode_msg(tm, &name)?),
            "xray.proxy.http.ClientConfig" => decode_http_outbound(decode_msg(tm, &name)?),
            "xray.proxy.dokodemo.Config" => decode_dokodemo(decode_msg(tm, &name)?),
            "xray.proxy.freedom.Config" => {
                let proto: FreedomConfigProto = decode_msg(tm, &name)?;
                let is_blackhole = proto.domain_strategy == 0
                    && proto.destination_override.is_none()
                    && proto.user_level == 0
                    && proto.fragment.is_none()
                    && proto.noises.is_empty()
                    && proto.firewall.len() == 1
                    && proto.firewall[0].action == 1
                    && proto.firewall[0].log_level == Some(0)
                    && proto.firewall[0]
                        .delay
                        .as_ref()
                        .is_some_and(|d| d.min == 0 && d.max == 0)
                    && proto.firewall[0].networks.is_empty()
                    && proto.firewall[0].port_list.is_none()
                    && proto.firewall[0].ip.is_empty();
                if is_blackhole {
                    let reply = proto.firewall[0].reply.as_ref();
                    let settings = match reply {
                        Some(reply) => json!({
                            "response": {
                                "type": if reply.r#type == "none" { "" } else { &reply.r#type },
                                "customResponseData": STANDARD.encode(&reply.custom_response_data),
                            }
                        }),
                        None => json!({}),
                    };
                    Ok(("blackhole".into(), prune_json(settings)))
                } else {
                    decode_freedom(proto)
                }
            }
            "xray.proxy.loopback.Config" => decode_loopback(decode_msg(tm, &name)?),
            "xray.proxy.wireguard.DeviceConfig" => decode_wireguard(decode_msg(tm, &name)?),
            "xray.proxy.dns.Config" => decode_dns_outbound(decode_msg(tm, &name)?),
            "xray.proxy.hysteria.ServerConfig" => decode_hysteria_inbound(decode_msg(tm, &name)?),
            "xray.proxy.hysteria.ClientConfig" => decode_hysteria_outbound(decode_msg(tm, &name)?),
            "xray.proxy.masque.ServerConfig" => decode_masque_inbound(decode_msg(tm, &name)?),
            "xray.proxy.masque.ClientConfig" => decode_masque_outbound(decode_msg(tm, &name)?),
            "xray.proxy.tun.Config" => decode_tun(decode_msg(tm, &name)?),
            _ => Err(err(format!(
                "unsupported proxy settings type: {}",
                tm.r#type
            ))),
        }
    }

    pub(super) fn prune_json(value: Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut out = Map::new();
                for (key, item) in map {
                    let item = prune_json(item);
                    if item.is_null() {
                        continue;
                    }
                    if let Value::String(s) = &item
                        && s.is_empty()
                    {
                        continue;
                    }
                    if let Value::Array(items) = &item
                        && items.is_empty()
                    {
                        continue;
                    }
                    if let Value::Object(items) = &item
                        && items.is_empty()
                    {
                        continue;
                    }
                    if let Value::Bool(false) = item {
                        continue;
                    }
                    if let Value::Number(n) = &item
                        && (n.as_i64() == Some(0) || n.as_u64() == Some(0))
                    {
                        continue;
                    }
                    out.insert(key, item);
                }
                Value::Object(out)
            }
            Value::Array(items) => Value::Array(items.into_iter().map(prune_json).collect()),
            other => other,
        }
    }

    // Application config conversions.
    fn encode_log_app(value: &Value) -> XResult<LogAppConfig> {
        let config: cfg::LogConfig = decode_settings(value)?;
        let mut proto = LogAppConfig {
            error_log_type: 1,
            error_log_level: 2,
            error_log_path: String::new(),
            access_log_type: 1,
            access_log_path: String::new(),
            enable_dns_log: config.DNSLog,
            mask_address: config.MaskAddress,
        };
        if config.AccessLog.eq_ignore_ascii_case("none") {
            proto.access_log_type = 0;
        } else if !config.AccessLog.is_empty() {
            proto.access_log_path = config.AccessLog;
            proto.access_log_type = 2;
        }
        if config.ErrorLog.eq_ignore_ascii_case("none") {
            proto.error_log_type = 0;
        } else if !config.ErrorLog.is_empty() {
            proto.error_log_path = config.ErrorLog;
            proto.error_log_type = 2;
        }
        match config.LogLevel.to_ascii_lowercase().as_str() {
            "debug" => proto.error_log_level = 4,
            "info" => proto.error_log_level = 3,
            "error" => proto.error_log_level = 1,
            "none" => {
                proto.error_log_type = 0;
                proto.access_log_type = 0;
            }
            _ => proto.error_log_level = 2,
        }
        Ok(proto)
    }

    fn decode_log_app(proto: LogAppConfig) -> Value {
        let mut map = Map::new();
        let access = match proto.access_log_type {
            0 => "none".to_owned(),
            2 => proto.access_log_path.clone(),
            _ => String::new(),
        };
        let error = match proto.error_log_type {
            0 => "none".to_owned(),
            2 => proto.error_log_path.clone(),
            _ => String::new(),
        };
        let level = match proto.error_log_level {
            1 => "error",
            3 => "info",
            4 => "debug",
            2 => "warning",
            _ => "",
        };
        if !access.is_empty() {
            map.insert("access".into(), Value::String(access));
        }
        if !error.is_empty() {
            map.insert("error".into(), Value::String(error));
        }
        if !level.is_empty() {
            map.insert("logLevel".into(), Value::String(level.into()));
        }
        if proto.enable_dns_log {
            map.insert("dnsLog".into(), Value::Bool(true));
        }
        if !proto.mask_address.is_empty() {
            map.insert("maskAddress".into(), Value::String(proto.mask_address));
        }
        Value::Object(map)
    }

    fn query_strategy_id(name: &str) -> i32 {
        match name.to_ascii_lowercase().replace(['_', '-'], "").as_str() {
            "useip4" | "useipv4" => 1,
            "useip6" | "useipv6" => 2,
            "usesys" | "usesystem" => 3,
            _ => 0,
        }
    }

    fn query_strategy_name(id: i32) -> &'static str {
        match id {
            1 => "UseIPv4",
            2 => "UseIPv6",
            3 => "UseSystem",
            _ => "",
        }
    }

    fn encode_dns_app(config: &cfg::DNSConfig) -> XResult<DnsAppConfig> {
        let mut proto = DnsAppConfig {
            name_server: Vec::new(),
            client_ip: config.ClientIP.map(ip_octets).unwrap_or_default(),
            static_hosts: Vec::new(),
            tag: config.Tag.clone(),
            disable_cache: config.DisableCache,
            query_strategy: query_strategy_id(&config.QueryStrategy),
            disable_fallback: config.DisableFallback,
            disable_fallback_if_match: config.DisableFallbackIfMatch,
            serve_stale: config.ServeStale,
            serve_expired_ttl: config.ServeExpiredTTL,
            enable_parallel_query: config.EnableParallelQuery,
            script: config.Script.clone(),
        };
        let mut policy_map: BTreeMap<String, u32> = BTreeMap::new();
        let mut next_id = 1u32;
        for server in &config.Servers {
            let expected = if server.ExpectedIPs.is_empty() {
                &server.ExpectIPs
            } else {
                &server.ExpectedIPs
            };
            let (act_prior, expected_plain): (bool, Vec<String>) =
                expected
                    .iter()
                    .fold((false, Vec::new()), |(prior, mut list), item| {
                        if item == "*" {
                            (true, list)
                        } else {
                            list.push(item.clone());
                            (prior, list)
                        }
                    });
            let (act_unprior, unexpected_plain) =
                server
                    .UnexpectedIPs
                    .iter()
                    .fold((false, Vec::new()), |(prior, mut list), item| {
                        if item == "*" {
                            (true, list)
                        } else {
                            list.push(item.clone());
                            (prior, list)
                        }
                    });
            let key = {
                let mut parts = Vec::new();
                parts.push(format!(
                    "client={}|",
                    server
                        .ClientIP
                        .map_or_else(|| "none".into(), |ip| ip.to_string())
                ));
                parts.push(format!("skip={}|", u8::from(server.SkipFallback)));
                parts.push(format!(
                    "qs={}|",
                    server.QueryStrategy.trim().to_ascii_lowercase()
                ));
                parts.push(format!("tag={}|", server.Tag.trim().to_ascii_lowercase()));
                let list = |tag: &str, values: &[String]| {
                    let mut cp: Vec<String> = values
                        .iter()
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect();
                    cp.sort();
                    format!("{tag}=[{}]|", cp.join(","))
                };
                parts.push(list("domains", &server.Domains));
                parts.push(list("expected", &server.ExpectedIPs));
                parts.push(list("expect", &server.ExpectIPs));
                parts.push(list("unexpected", &server.UnexpectedIPs));
                parts.join("")
            };
            let policy_id = *policy_map.entry(key).or_insert_with(|| {
                let id = next_id;
                next_id += 1;
                id
            });
            proto.name_server.push(DnsNameServer {
                address: Some(Endpoint {
                    network: 3,
                    address: encode_ip_or_domain(&server.Address),
                    port: server.Port.into(),
                }),
                client_ip: server.ClientIP.map(ip_octets).unwrap_or_default(),
                skip_fallback: server.SkipFallback,
                domain: parse_domain_rules(&server.Domains, 0)?,
                expected_ip: parse_ip_rules(&expected_plain)?,
                query_strategy: query_strategy_id(&server.QueryStrategy),
                act_prior,
                tag: server.Tag.clone(),
                timeout_ms: server.TimeoutMs,
                disable_cache: server.DisableCache,
                final_query: server.FinalQuery,
                unexpected_ip: parse_ip_rules(&unexpected_plain)?,
                act_unprior,
                serve_stale: server.ServeStale,
                serve_expired_ttl: server.ServeExpiredTTL,
                policy_id,
                id: server.ID.clone(),
            });
        }
        for (domain, addresses) in &config.Hosts {
            let mut mapping = DnsHostMapping {
                domain: Some(parse_domain_rule_with(domain, 3)?),
                ip: Vec::new(),
                proxied_domain: String::new(),
            };
            let mut proxied = None;
            let mut ips = Vec::new();
            for address in addresses {
                if let Ok(ip) = address.parse::<IpAddr>() {
                    ips.push(ip_octets(ip));
                } else {
                    proxied = Some(address.clone());
                    break;
                }
            }
            if let Some(domain) = proxied {
                mapping.proxied_domain = domain;
            } else {
                mapping.ip = ips;
            }
            proto.static_hosts.push(mapping);
        }
        Ok(proto)
    }

    fn decode_dns_app(proto: DnsAppConfig) -> XResult<cfg::DNSConfig> {
        let mut servers = Vec::with_capacity(proto.name_server.len());
        for server in proto.name_server {
            let (address, port) = match server.address {
                Some(endpoint) => (
                    decode_ip_or_domain(&endpoint.address)?,
                    endpoint.port.try_into().map_err(err)?,
                ),
                None => (String::new(), 0),
            };
            let mut expected = ip_rule_strings(server.expected_ip)?;
            if server.act_prior {
                expected.push("*".into());
            }
            let mut unexpected = ip_rule_strings(server.unexpected_ip)?;
            if server.act_unprior {
                unexpected.push("*".into());
            }
            servers.push(cfg::NameServerConfig {
                ID: server.id,
                Address: address,
                ClientIP: if server.client_ip.is_empty() {
                    None
                } else {
                    Some(ip_string(&server.client_ip)?.parse().map_err(err)?)
                },
                Port: port,
                SkipFallback: server.skip_fallback,
                Domains: domain_rule_strings(server.domain)?,
                ExpectedIPs: expected,
                ExpectIPs: Vec::new(),
                UnexpectedIPs: unexpected,
                QueryStrategy: query_strategy_name(server.query_strategy).into(),
                Tag: server.tag,
                TimeoutMs: server.timeout_ms,
                DisableCache: server.disable_cache,
                ServeStale: server.serve_stale,
                ServeExpiredTTL: server.serve_expired_ttl,
                FinalQuery: server.final_query,
            });
        }
        let mut hosts = BTreeMap::new();
        for mapping in proto.static_hosts {
            let key = match mapping.domain.and_then(|rule| rule.value) {
                Some(DomainValue::Custom(domain)) if domain.r#type == 3 => domain.value,
                Some(DomainValue::Custom(domain)) => {
                    let prefix = match domain.r#type {
                        0 => "keyword",
                        1 => "regexp",
                        2 => "domain",
                        3 => "full",
                        _ => return Err(err("invalid domain rule type")),
                    };
                    format!("{prefix}:{}", domain.value)
                }
                Some(DomainValue::Geosite(geo)) => match geo.file.as_str() {
                    "" | "geosite.dat" => format!("geosite:{}", geo.code),
                    file => format!("ext:{file}:{}", geo.code),
                },
                None => String::new(),
            };
            let mut values = Vec::new();
            for ip in mapping.ip {
                values.push(ip_string(&ip)?);
            }
            if !mapping.proxied_domain.is_empty() {
                values.push(mapping.proxied_domain);
            }
            if !key.is_empty() {
                hosts.insert(key, values);
            }
        }
        Ok(cfg::DNSConfig {
            Servers: servers,
            Script: proto.script,
            Hosts: hosts,
            ClientIP: if proto.client_ip.is_empty() {
                None
            } else {
                Some(ip_string(&proto.client_ip)?.parse().map_err(err)?)
            },
            Tag: proto.tag,
            QueryStrategy: query_strategy_name(proto.query_strategy).into(),
            DisableCache: proto.disable_cache,
            ServeStale: proto.serve_stale,
            ServeExpiredTTL: proto.serve_expired_ttl,
            DisableFallback: proto.disable_fallback,
            DisableFallbackIfMatch: proto.disable_fallback_if_match,
            EnableParallelQuery: proto.enable_parallel_query,
            UseSystemHosts: false,
        })
    }

    fn encode_port_list_proto(list: &CommonPortList) -> Option<PortList> {
        (!list.0.is_empty()).then(|| encode_port_list(list))
    }

    fn encode_router_rule(rule: &cfg::RouterRule) -> XResult<RoutingRule> {
        let target_tag = if !rule.OutboundTag.is_empty() {
            Some(TargetTag::Tag(rule.OutboundTag.clone()))
        } else if !rule.BalancerTag.is_empty() {
            Some(TargetTag::BalancingTag(rule.BalancerTag.clone()))
        } else {
            return Err(err("missing route target"));
        };
        Ok(RoutingRule {
            target_tag,
            domain: parse_domain_rules(&rule.Domain, 0)?,
            user_email: rule.User.clone(),
            inbound_tag: rule.InboundTag.clone(),
            protocol: rule.Protocols.clone(),
            ip: parse_ip_rules(&rule.IP)?,
            source_ip: parse_ip_rules(&rule.Source)?,
            networks: network_ids(&rule.Network)?,
            port_list: encode_port_list_proto(&rule.Port),
            attributes: rule.Attributes.clone(),
            source_port_list: encode_port_list_proto(&rule.SourcePort),
            local_ip: parse_ip_rules(&rule.LocalIP)?,
            local_port_list: encode_port_list_proto(&rule.LocalPort),
            rule_tag: rule.RuleTag.clone(),
            vless_route_list: encode_port_list_proto(&rule.VlessRoute),
            process: rule.Process.clone(),
            webhook: rule.Webhook.as_ref().map(|webhook| WebhookConfig {
                url: webhook.URL.clone(),
                deduplication: webhook.Deduplication,
                headers: webhook.Headers.clone(),
            }),
            local_os: rule.LocalOS.clone(),
        })
    }

    fn decode_router_rule(rule: RoutingRule) -> XResult<cfg::RouterRule> {
        let (outbound_tag, balancer_tag) = match rule.target_tag {
            Some(TargetTag::Tag(tag)) => (tag, String::new()),
            Some(TargetTag::BalancingTag(tag)) => (String::new(), tag),
            None => return Err(err("missing route target")),
        };
        Ok(cfg::RouterRule {
            kind: String::new(),
            OutboundTag: outbound_tag,
            BalancerTag: balancer_tag,
            RuleTag: rule.rule_tag,
            Domain: domain_rule_strings(rule.domain)?,
            Domains: None,
            IP: ip_rule_strings(rule.ip)?,
            Source: ip_rule_strings(rule.source_ip)?,
            SourceIP: None,
            Port: decode_port_list(rule.port_list)?,
            SourcePort: decode_port_list(rule.source_port_list)?,
            LocalIP: ip_rule_strings(rule.local_ip)?,
            LocalPort: decode_port_list(rule.local_port_list)?,
            VlessRoute: decode_port_list(rule.vless_route_list)?,
            Network: network_names(&rule.networks)?,
            User: rule.user_email,
            InboundTag: rule.inbound_tag,
            Attributes: rule.attributes,
            Protocols: rule.protocol,
            Process: rule.process,
            LocalOS: rule.local_os,
            Webhook: rule.webhook.map(|w| cfg::WebhookRuleConfig {
                URL: w.url,
                Deduplication: w.deduplication,
                Headers: w.headers,
            }),
        })
    }

    fn encode_balancer(rule: &cfg::BalancingRule) -> XResult<BalancingRule> {
        let kind = rule.Strategy.Type.to_ascii_lowercase();
        let strategy = match kind.as_str() {
            "" => "random".to_owned(),
            "random" | "leastload" | "leastping" | "roundrobin" => kind,
            _ => {
                return Err(err(format!(
                    "unknown balancing strategy: {}",
                    rule.Strategy.Type
                )));
            }
        };
        let strategy_settings = if strategy == "leastload" {
            let settings = &rule.Strategy.Settings;
            Some(encode_msg(
                "xray.app.router.StrategyLeastLoadConfig",
                &StrategyLeastLoadConfig {
                    costs: settings
                        .Costs
                        .iter()
                        .map(|weight| StrategyWeight {
                            regexp: weight.Regexp,
                            r#match: weight.Match.clone(),
                            value: weight.Value,
                        })
                        .collect(),
                    baselines: settings
                        .Baselines
                        .iter()
                        .map(|value| value.0)
                        .filter(|value| *value > 0)
                        .collect(),
                    expected: settings.Expected.max(0),
                    max_rtt: settings.MaxRTT.0.max(0),
                    tolerance: settings.Tolerance.clamp(0.0, 1.0) as f32,
                },
            ))
        } else {
            None
        };
        Ok(BalancingRule {
            tag: rule.Tag.clone(),
            outbound_selector: rule.Selectors.clone(),
            strategy,
            strategy_settings,
            fallback_tag: rule.FallbackTag.clone(),
        })
    }

    fn decode_balancer(rule: BalancingRule) -> XResult<cfg::BalancingRule> {
        let settings = if let Some(settings) = rule.strategy_settings {
            let proto: StrategyLeastLoadConfig =
                decode_msg(&settings, "xray.app.router.StrategyLeastLoadConfig")?;
            cfg::LeastLoadSettings {
                Costs: proto
                    .costs
                    .into_iter()
                    .map(|w| cfg::StrategyWeight {
                        Regexp: w.regexp,
                        Match: w.r#match,
                        Value: w.value,
                    })
                    .collect(),
                Baselines: proto.baselines.into_iter().map(cfg::Duration).collect(),
                Expected: proto.expected,
                MaxRTT: cfg::Duration(proto.max_rtt),
                Tolerance: proto.tolerance.into(),
                health_check: None,
            }
        } else {
            cfg::LeastLoadSettings::default()
        };
        Ok(cfg::BalancingRule {
            Tag: rule.tag,
            Selectors: rule.outbound_selector,
            FallbackTag: rule.fallback_tag,
            Strategy: cfg::StrategyConfig {
                Type: rule.strategy,
                Settings: settings,
            },
        })
    }

    fn encode_router_app(config: &cfg::RouterConfig) -> XResult<RouterConfig> {
        let domain_strategy = match config
            .DomainStrategy
            .as_deref()
            .unwrap_or("AsIs")
            .to_ascii_lowercase()
            .as_str()
        {
            "" | "asis" => 0,
            "ipifnonmatch" => 2,
            "ipondemand" => 3,
            other => return Err(err(format!("unknown domain strategy {other}"))),
        };
        Ok(RouterConfig {
            domain_strategy,
            rule: config
                .RuleList
                .iter()
                .map(encode_router_rule)
                .collect::<XResult<Vec<_>>>()?,
            balancing_rule: config
                .Balancers
                .iter()
                .map(encode_balancer)
                .collect::<XResult<Vec<_>>>()?,
            script: config.Script.clone(),
        })
    }

    fn decode_router_app(proto: RouterConfig) -> XResult<cfg::RouterConfig> {
        Ok(cfg::RouterConfig {
            DomainStrategy: match proto.domain_strategy {
                0 => None,
                2 => Some("IPIfNonMatch".into()),
                3 => Some("IPOnDemand".into()),
                _ => None,
            },
            domain_matcher: String::new(),
            RuleList: proto
                .rule
                .into_iter()
                .map(decode_router_rule)
                .collect::<XResult<Vec<_>>>()?,
            Balancers: proto
                .balancing_rule
                .into_iter()
                .map(decode_balancer)
                .collect::<XResult<Vec<_>>>()?,
            Script: proto.script,
        })
    }

    fn encode_policy_app(config: &cfg::PolicyConfig) -> XResult<PolicyAppConfig> {
        let mut levels = BTreeMap::new();
        for (level, policy) in &config.Levels {
            let timeout = PolicyTimeout {
                handshake: policy.Handshake.map(|value| SecondProto { value }),
                connection_idle: policy.ConnectionIdle.map(|value| SecondProto { value }),
                uplink_only: policy.UplinkOnly.map(|value| SecondProto { value }),
                downlink_only: policy.DownlinkOnly.map(|value| SecondProto { value }),
            };
            let buffer = policy.BufferSize.map(|size| PolicyBuffer {
                connection: if size < 0 {
                    -1
                } else {
                    size.saturating_mul(1024)
                },
            });
            levels.insert(
                *level,
                PolicyProto {
                    timeout: Some(timeout),
                    stats: Some(PolicyStats {
                        user_uplink: policy.StatsUserUplink,
                        user_downlink: policy.StatsUserDownlink,
                        user_online: policy.StatsUserOnline,
                    }),
                    buffer,
                },
            );
        }
        let system = Some(SystemPolicyProto {
            stats: Some(SystemPolicyStats {
                inbound_uplink: config.System.StatsInboundUplink,
                inbound_downlink: config.System.StatsInboundDownlink,
                outbound_uplink: config.System.StatsOutboundUplink,
                outbound_downlink: config.System.StatsOutboundDownlink,
            }),
        });
        Ok(PolicyAppConfig {
            level: levels,
            system,
        })
    }

    fn decode_policy_app(proto: PolicyAppConfig) -> XResult<cfg::PolicyConfig> {
        let mut levels = BTreeMap::new();
        for (level, policy) in proto.level {
            let timeout = policy.timeout.unwrap_or_default();
            let stats = policy.stats.unwrap_or_default();
            let buffer = policy.buffer.map(|buffer| {
                if buffer.connection < 0 {
                    -1
                } else {
                    buffer.connection / 1024
                }
            });
            levels.insert(
                level,
                cfg::Policy {
                    Handshake: timeout.handshake.map(|v| v.value),
                    ConnectionIdle: timeout.connection_idle.map(|v| v.value),
                    UplinkOnly: timeout.uplink_only.map(|v| v.value),
                    DownlinkOnly: timeout.downlink_only.map(|v| v.value),
                    BufferSize: buffer,
                    StatsUserUplink: stats.user_uplink,
                    StatsUserDownlink: stats.user_downlink,
                    StatsUserOnline: stats.user_online,
                },
            );
        }
        let stats = proto
            .system
            .and_then(|system| system.stats)
            .unwrap_or_default();
        Ok(cfg::PolicyConfig {
            Levels: levels,
            System: cfg::SystemPolicy {
                StatsInboundUplink: stats.inbound_uplink,
                StatsInboundDownlink: stats.inbound_downlink,
                StatsOutboundUplink: stats.outbound_uplink,
                StatsOutboundDownlink: stats.outbound_downlink,
            },
        })
    }

    fn encode_metrics_app(config: &cfg::MetricsConfig) -> MetricsAppConfig {
        MetricsAppConfig {
            tag: if config.Tag.is_empty() && !config.Listen.is_empty() {
                "Metrics".into()
            } else {
                config.Tag.clone()
            },
            listen: config.Listen.clone(),
        }
    }

    fn encode_api_app(config: &cfg::APIConfig) -> CommanderAppConfig {
        let mut service = Vec::new();
        for item in &config.Services {
            let name = match item.to_ascii_lowercase().as_str() {
                "reflectionservice" => Some("xray.app.commander.ReflectionConfig"),
                "handlerservice" => Some("xray.app.proxyman.command.Config"),
                "loggerservice" => Some("xray.app.log.command.Config"),
                "statsservice" => Some("xray.app.stats.command.Config"),
                "observatoryservice" => Some("xray.core.app.observatory.command.Config"),
                "routingservice" => Some("xray.app.router.command.Config"),
                _ => None,
            };
            if let Some(name) = name {
                service.push(encode_msg(name, &EmptyProto {}));
            }
        }
        CommanderAppConfig {
            tag: config.Tag.clone(),
            listen: config.Listen.clone(),
            service,
        }
    }

    fn decode_api_app(proto: CommanderAppConfig) -> cfg::APIConfig {
        let services = proto
            .service
            .into_iter()
            .filter_map(|service| match canonical_type(&service.r#type).as_str() {
                "xray.app.commander.ReflectionConfig" => Some("ReflectionService"),
                "xray.app.proxyman.command.Config" => Some("HandlerService"),
                "xray.app.log.command.Config" => Some("LoggerService"),
                "xray.app.stats.command.Config" => Some("StatsService"),
                "xray.core.app.observatory.command.Config" => Some("ObservatoryService"),
                "xray.app.router.command.Config" => Some("RoutingService"),
                _ => None,
            })
            .map(str::to_owned)
            .collect();
        cfg::APIConfig {
            Tag: proto.tag,
            Listen: proto.listen,
            Services: services,
        }
    }

    fn encode_observatory_app(config: &cfg::ObservatoryConfig) -> ObservatoryAppConfig {
        ObservatoryAppConfig {
            subject_selector: config.SubjectSelector.clone(),
            probe_url: config.ProbeURL.clone(),
            probe_interval: config.ProbeInterval.0,
            enable_concurrency: config.EnableConcurrency,
        }
    }

    fn encode_burst_app(
        config: &cfg::BurstObservatoryConfig,
    ) -> XResult<BurstObservatoryAppConfig> {
        let health = config
            .HealthCheck
            .as_ref()
            .ok_or_else(|| err("BurstObservatory requires a valid pingConfig"))?;
        Ok(BurstObservatoryAppConfig {
            subject_selector: config.SubjectSelector.clone(),
            ping_config: Some(HealthPingConfigProto {
                destination: health.Destination.clone(),
                connectivity: health.Connectivity.clone(),
                interval: health.Interval.0,
                sampling_count: health.SamplingCount,
                timeout: health.Timeout.0,
                http_method: if health.HttpMethod.is_empty() {
                    "HEAD".into()
                } else {
                    health.HttpMethod.trim().to_owned()
                },
            }),
        })
    }

    fn encode_geodata_app(config: &cfg::GeodataConfig) -> GeodataAppConfig {
        GeodataAppConfig {
            cron: config.Cron.clone().unwrap_or_default(),
            outbound: config.Outbound.clone(),
            assets: config
                .Assets
                .iter()
                .map(|asset| GeodataAssetProto {
                    url: crate::schema::migrate_geodata_url(&asset.URL),
                    file: asset.File.clone(),
                })
                .collect(),
        }
    }

    #[derive(Clone, PartialEq, prost::Message)]
    struct EmptyProto {}

    fn encode_inbound_handler_with(
        config: &cfg::InboundDetourConfig,
        protocol_override: &str,
        only_tags: bool,
    ) -> XResult<InboundHandlerConfig> {
        if only_tags {
            return Ok(InboundHandlerConfig {
                tag: config.Tag.clone(),
                receiver_settings: None,
                proxy_settings: None,
            });
        }
        let mut receiver = ReceiverConfig::default();
        let protocol = protocol_override.to_ascii_lowercase();
        if protocol != "tun" {
            if config.ListenOn.is_empty() {
                receiver.port_list = Some(encode_port_list(&config.PortList));
            } else {
                receiver.listen = encode_ip_or_domain(&config.ListenOn);
                let is_unix = config.ListenOn.starts_with('/') || config.ListenOn.starts_with('@');
                if !is_unix {
                    receiver.port_list = Some(encode_port_list(&config.PortList));
                }
            }
        }
        if let Some(stream) = &config.StreamSetting {
            receiver.stream_settings = Some(encode_stream_config(stream)?);
        }
        if protocol == "dokodemo-door" || protocol == "tunnel" {
            receiver.receive_original_destination = config
                .Settings
                .get("followRedirect")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        }
        if let Some(sniffing) = &config.SniffingConfig {
            receiver.sniffing_settings = Some(encode_sniffing(sniffing)?);
        }
        Ok(InboundHandlerConfig {
            tag: config.Tag.clone(),
            receiver_settings: Some(encode_msg("xray.app.proxyman.ReceiverConfig", &receiver)),
            proxy_settings: Some(encode_inbound_proxy(protocol_override, &config.Settings)?),
        })
    }

    fn encode_inbound_handler(config: &cfg::InboundDetourConfig) -> XResult<InboundHandlerConfig> {
        encode_inbound_handler_with(config, &config.Protocol, false)
    }

    fn encode_outbound_handler_inner(
        config: &cfg::OutboundDetourConfig,
        migrate_freedom: bool,
    ) -> XResult<OutboundHandlerConfig> {
        let (via, via_cidr) = match config.SendThrough.as_deref() {
            Some(value) if !value.is_empty() => {
                let (host, cidr) = value
                    .split_once('/')
                    .map_or((value, String::new()), |(host, cidr)| {
                        (host, cidr.to_owned())
                    });
                (encode_ip_or_domain(host), cidr)
            }
            _ => (None, String::new()),
        };
        let mut sender = SenderConfig {
            via,
            stream_settings: config
                .StreamSetting
                .as_ref()
                .map(encode_stream_config)
                .transpose()?,
            via_cidr,
            target_strategy: strategy_id(&config.TargetStrategy),
        };
        let protocol = config.Protocol.to_ascii_lowercase();
        let proxy = encode_outbound_proxy(&config.Protocol, &config.Settings)?;
        if migrate_freedom {
            if protocol == "blackhole" || protocol == "block" {
                sender.stream_settings = None;
            } else if protocol == "freedom" || protocol == "direct" {
                let mut migrated = sender.target_strategy;
                if migrated != 0 {
                    sender.target_strategy = 0;
                } else if let Ok(proto) = FreedomConfigProto::decode(proxy.value.as_slice())
                    && proto.domain_strategy != 0
                {
                    migrated = proto.domain_strategy;
                }
                if migrated != 0 {
                    let stream = sender
                        .stream_settings
                        .get_or_insert_with(StreamConfig::default);
                    let socket = stream
                        .socket_settings
                        .get_or_insert_with(SocketConfig::default);
                    socket.domain_strategy = migrated;
                }
            }
        }
        Ok(OutboundHandlerConfig {
            tag: config.Tag.clone(),
            sender_settings: Some(encode_msg("xray.app.proxyman.SenderConfig", &sender)),
            proxy_settings: Some(proxy),
            expire: 0,
            comment: String::new(),
        })
    }

    pub(super) fn encode_inbound_handler_bytes(
        config: &cfg::InboundDetourConfig,
        protocol: &str,
        only_tags: bool,
    ) -> XResult<Vec<u8>> {
        let proto = encode_inbound_handler_with(config, protocol, only_tags)?;
        Ok(proto.encode_to_vec())
    }

    pub(super) fn decode_inbound_handler_bytes(
        bytes: &[u8],
    ) -> XResult<cfg::InboundDetourConfig> {
        let handler = InboundHandlerConfig::decode(bytes).map_err(err)?;
        decode_inbound_handler_config(handler)
    }

    pub(super) fn encode_outbound_handler_bytes(
        config: &cfg::OutboundDetourConfig,
    ) -> XResult<Vec<u8>> {
        let proto = encode_outbound_handler_inner(config, false)?;
        Ok(proto.encode_to_vec())
    }

    pub(super) fn decode_outbound_handler_bytes(
        bytes: &[u8],
    ) -> XResult<cfg::OutboundDetourConfig> {
        let handler = OutboundHandlerConfig::decode(bytes).map_err(err)?;
        decode_outbound_handler_config(handler, false)
    }

    pub(super) fn encode_stream_config_bytes(stream: &cfg::StreamConfig) -> XResult<Vec<u8>> {
        let proto = encode_stream_config(stream)?;
        Ok(proto.encode_to_vec())
    }

    pub(super) fn decode_stream_config_bytes(bytes: &[u8]) -> XResult<cfg::StreamConfig> {
        let proto = StreamConfig::decode(bytes).map_err(err)?;
        decode_stream_config(proto)
    }

    pub(super) fn encode_inbound_proxy_bytes(
        protocol: &str,
        settings: &Value,
    ) -> XResult<(String, Vec<u8>)> {
        let tm = encode_inbound_proxy(protocol, settings)?;
        Ok((tm.r#type, tm.value))
    }

    pub(super) fn encode_outbound_proxy_bytes(
        protocol: &str,
        settings: &Value,
    ) -> XResult<(String, Vec<u8>)> {
        let tm = encode_outbound_proxy(protocol, settings)?;
        Ok((tm.r#type, tm.value))
    }

    pub(super) fn decode_proxy_settings_bytes(
        type_url: &str,
        value: &[u8],
    ) -> XResult<(String, Value)> {
        let tm = TypedMessage {
            r#type: type_url.to_owned(),
            value: value.to_vec(),
        };
        decode_proxy_settings(&tm)
    }

    pub(super) fn encode_config(config: &Config) -> XResult<Vec<u8>> {
        let mut proto = ProtoConfig::default();
        for inbound in &config.InboundConfigs {
            proto.inbound.push(encode_inbound_handler(inbound)?);
        }
        for outbound in &config.OutboundConfigs {
            proto
                .outbound
                .push(encode_outbound_handler_inner(outbound, true)?);
        }
        let mut apps = Vec::new();
        apps.push(encode_msg(
            "xray.app.dispatcher.Config",
            &DispatcherConfigProto::default(),
        ));
        apps.push(encode_msg(
            "xray.app.proxyman.OutboundConfig",
            &EmptyProto {},
        ));
        if let Some(api) = &config.API {
            apps.push(encode_msg(
                "xray.app.commander.Config",
                &encode_api_app(api),
            ));
        }
        if let Some(metrics) = &config.Metrics {
            apps.push(encode_msg(
                "xray.app.metrics.Config",
                &encode_metrics_app(metrics),
            ));
        }
        if config.Stats.is_some() {
            apps.push(encode_msg("xray.app.stats.Config", &EmptyProto {}));
        }
        let log_proto = if let Some(log) = &config.LogConfig {
            encode_log_app(log)?
        } else {
            LogAppConfig {
                error_log_type: 1,
                error_log_level: 2,
                error_log_path: String::new(),
                access_log_type: 0,
                access_log_path: String::new(),
                enable_dns_log: false,
                mask_address: String::new(),
            }
        };
        apps.insert(0, encode_msg("xray.app.log.Config", &log_proto));
        if let Some(router) = &config.RouterConfig {
            apps.push(encode_msg(
                "xray.app.router.Config",
                &encode_router_app(router)?,
            ));
        }
        if let Some(dns) = &config.DNSConfig {
            apps.push(encode_msg("xray.app.dns.Config", &encode_dns_app(dns)?));
        }
        if let Some(policy) = &config.Policy {
            apps.push(encode_msg(
                "xray.app.policy.Config",
                &encode_policy_app(policy)?,
            ));
        }
        if let Some(fake) = &config.FakeDNS {
            let pools = fake
                .pools
                .iter()
                .map(|pool| FakeDnsPool {
                    ip_pool: pool.IPPool.clone(),
                    lru_size: pool.LRUSize as i64,
                })
                .collect();
            apps.insert(
                0,
                encode_msg(
                    "xray.app.dns.fakedns.FakeDnsPoolMulti",
                    &FakeDnsPoolMulti { pools },
                ),
            );
        }
        if let Some(observatory) = &config.Observatory {
            apps.push(encode_msg(
                "xray.core.app.observatory.Config",
                &encode_observatory_app(observatory),
            ));
        }
        if let Some(burst) = &config.BurstObservatory {
            apps.push(encode_msg(
                "xray.core.app.observatory.burst.Config",
                &encode_burst_app(burst)?,
            ));
        }
        if let Some(version) = &config.Version {
            apps.push(encode_msg(
                "xray.app.version.Config",
                &VersionAppConfig {
                    core_version: "26.12.22".into(),
                    min_version: version.MinVersion.clone(),
                    max_version: version.MaxVersion.clone(),
                },
            ));
        }
        if let Some(geodata) = &config.Geodata {
            apps.push(encode_msg(
                "xray.app.geodata.Config",
                &encode_geodata_app(geodata),
            ));
        }
        apps.push(encode_msg(
            "xray.app.proxyman.InboundConfig",
            &EmptyProto {},
        ));
        proto.app = apps;
        let mut bytes = Vec::with_capacity(proto.encoded_len());
        proto.encode(&mut bytes).map_err(err)?;
        Ok(bytes)
    }

    fn decode_inbound_handler_config(
        handler: InboundHandlerConfig,
    ) -> XResult<cfg::InboundDetourConfig> {
        let receiver = match handler.receiver_settings.as_ref() {
            Some(tm) => decode_msg::<ReceiverConfig>(tm, "xray.app.proxyman.ReceiverConfig")?,
            None => ReceiverConfig::default(),
        };
        let proxy = handler
            .proxy_settings
            .as_ref()
            .ok_or_else(|| err("missing inbound proxy settings"))?;
        let (protocol, mut settings) = decode_proxy_settings(proxy)?;
        if receiver.receive_original_destination
            && protocol == "dokodemo-door"
            && let Some(object) = settings.as_object_mut()
        {
            object.insert("followRedirect".into(), Value::Bool(true));
        }
        Ok(cfg::InboundDetourConfig {
            Tag: handler.tag,
            ListenOn: decode_ip_or_domain(&receiver.listen)?,
            PortList: decode_port_list(receiver.port_list)?,
            Protocol: protocol,
            Settings: settings,
            StreamSetting: receiver
                .stream_settings
                .map(decode_stream_config)
                .transpose()?,
            SniffingConfig: receiver
                .sniffing_settings
                .map(decode_sniffing)
                .transpose()?,
        })
    }

    fn decode_inbound_handler(handler: InboundHandlerConfig) -> XResult<Value> {
        to_value(decode_inbound_handler_config(handler)?)
    }

    fn decode_outbound_handler_config(
        handler: OutboundHandlerConfig,
        lower_as_is: bool,
    ) -> XResult<cfg::OutboundDetourConfig> {
        let sender: Option<SenderConfig> = match handler.sender_settings.as_ref() {
            Some(tm) => Some(decode_msg(tm, "xray.app.proxyman.SenderConfig")?),
            None => None,
        };
        let proxy = handler
            .proxy_settings
            .as_ref()
            .ok_or_else(|| err("missing outbound proxy settings"))?;
        let (protocol, settings) = decode_proxy_settings(proxy)?;
        let send_through = if let Some(sender) = &sender {
            let via = decode_ip_or_domain(&sender.via)?;
            if via.is_empty() && sender.via_cidr.is_empty() {
                None
            } else if sender.via_cidr.is_empty() {
                Some(via)
            } else {
                Some(format!("{via}/{}", sender.via_cidr))
            }
        } else {
            None
        };
        let stream_settings = sender
            .as_ref()
            .and_then(|sender| sender.stream_settings.clone())
            .map(decode_stream_config)
            .transpose()?;
        let target_strategy = sender
            .as_ref()
            .map(|sender| {
                if lower_as_is && sender.target_strategy == 0 {
                    "asIs".to_owned()
                } else {
                    strategy_name(sender.target_strategy).to_owned()
                }
            })
            .unwrap_or_default();
        Ok(cfg::OutboundDetourConfig {
            Tag: handler.tag,
            Protocol: protocol,
            Settings: settings,
            SendThrough: send_through,
            StreamSetting: stream_settings,
            ProxySettings: None,
            LegacyMux: None,
            TargetStrategy: target_strategy,
        })
    }

    fn decode_outbound_handler(handler: OutboundHandlerConfig) -> XResult<Value> {
        to_value(decode_outbound_handler_config(handler, true)?)
    }

    pub(super) fn decode_config(bytes: &[u8]) -> XResult<Config> {
        let proto = ProtoConfig::decode(bytes).map_err(err)?;
        let mut root = Map::new();
        let inbounds = proto
            .inbound
            .into_iter()
            .map(decode_inbound_handler)
            .collect::<XResult<Vec<_>>>()?;
        root.insert("inbounds".into(), Value::Array(inbounds));
        let outbounds = proto
            .outbound
            .into_iter()
            .map(decode_outbound_handler)
            .collect::<XResult<Vec<_>>>()?;
        root.insert("outbounds".into(), Value::Array(outbounds));
        for app in proto.app {
            match canonical_type(&app.r#type).as_str() {
                "xray.app.log.Config" => {
                    let log: LogAppConfig = decode_msg(&app, "xray.app.log.Config")?;
                    let value = decode_log_app(log);
                    if value.as_object().is_some_and(|map| !map.is_empty()) {
                        root.insert("log".into(), value);
                    }
                }
                "xray.app.commander.Config" => {
                    let api: CommanderAppConfig = decode_msg(&app, "xray.app.commander.Config")?;
                    root.insert("api".into(), to_value(decode_api_app(api))?);
                }
                "xray.app.metrics.Config" => {
                    let metrics: MetricsAppConfig = decode_msg(&app, "xray.app.metrics.Config")?;
                    root.insert(
                        "metrics".into(),
                        to_value(cfg::MetricsConfig {
                            Tag: metrics.tag,
                            Listen: metrics.listen,
                        })?,
                    );
                }
                "xray.app.stats.Config" => {
                    let _: EmptyProto = decode_msg(&app, "xray.app.stats.Config")?;
                    root.insert("stats".into(), Value::Object(Map::new()));
                }
                "xray.app.router.Config" => {
                    let router: RouterConfig = decode_msg(&app, "xray.app.router.Config")?;
                    root.insert("routing".into(), to_value(decode_router_app(router)?)?);
                }
                "xray.app.dns.Config" => {
                    let dns: DnsAppConfig = decode_msg(&app, "xray.app.dns.Config")?;
                    root.insert("dns".into(), to_value(decode_dns_app(dns)?)?);
                }
                "xray.app.policy.Config" => {
                    let policy: PolicyAppConfig = decode_msg(&app, "xray.app.policy.Config")?;
                    root.insert("policy".into(), to_value(decode_policy_app(policy)?)?);
                }
                "xray.app.dns.fakedns.FakeDnsPoolMulti" => {
                    let fake: FakeDnsPoolMulti =
                        decode_msg(&app, "xray.app.dns.fakedns.FakeDnsPoolMulti")?;
                    let config = cfg::FakeDNSConfig {
                        pools: fake
                            .pools
                            .into_iter()
                            .map(|pool| cfg::FakeDNSPoolElementConfig {
                                IPPool: pool.ip_pool,
                                LRUSize: pool.lru_size.try_into().unwrap_or_default(),
                            })
                            .collect(),
                    };
                    root.insert("fakeDns".into(), to_value(config)?);
                }
                "xray.app.dns.fakedns.FakeDnsPool" => {
                    let pool: FakeDnsPool = decode_msg(&app, "xray.app.dns.fakedns.FakeDnsPool")?;
                    let config = cfg::FakeDNSConfig {
                        pools: vec![cfg::FakeDNSPoolElementConfig {
                            IPPool: pool.ip_pool,
                            LRUSize: pool.lru_size.try_into().unwrap_or_default(),
                        }],
                    };
                    root.insert("fakeDns".into(), to_value(config)?);
                }
                "xray.core.app.observatory.Config" => {
                    let obs: ObservatoryAppConfig =
                        decode_msg(&app, "xray.core.app.observatory.Config")?;
                    root.insert(
                        "observatory".into(),
                        to_value(cfg::ObservatoryConfig {
                            SubjectSelector: obs.subject_selector,
                            ProbeURL: obs.probe_url,
                            ProbeInterval: cfg::Duration(obs.probe_interval),
                            EnableConcurrency: obs.enable_concurrency,
                        })?,
                    );
                }
                "xray.core.app.observatory.burst.Config" => {
                    let burst: BurstObservatoryAppConfig =
                        decode_msg(&app, "xray.core.app.observatory.burst.Config")?;
                    let health = burst.ping_config.map(|ping| cfg::HealthCheckSettings {
                        Destination: ping.destination,
                        Connectivity: ping.connectivity,
                        Interval: cfg::Duration(ping.interval),
                        SamplingCount: ping.sampling_count,
                        Timeout: cfg::Duration(ping.timeout),
                        HttpMethod: ping.http_method,
                    });
                    root.insert(
                        "burstObservatory".into(),
                        to_value(cfg::BurstObservatoryConfig {
                            SubjectSelector: burst.subject_selector,
                            HealthCheck: health,
                        })?,
                    );
                }
                "xray.app.version.Config" => {
                    let version: VersionAppConfig = decode_msg(&app, "xray.app.version.Config")?;
                    root.insert(
                        "version".into(),
                        to_value(cfg::VersionConfig {
                            MinVersion: version.min_version,
                            MaxVersion: version.max_version,
                        })?,
                    );
                }
                "xray.app.geodata.Config" => {
                    let geo: GeodataAppConfig = decode_msg(&app, "xray.app.geodata.Config")?;
                    root.insert(
                        "geodata".into(),
                        to_value(cfg::GeodataConfig {
                            Cron: (!geo.cron.is_empty()).then_some(geo.cron),
                            Outbound: geo.outbound,
                            Assets: geo
                                .assets
                                .into_iter()
                                .map(|asset| cfg::GeodataAssetConfig {
                                    URL: asset.url,
                                    File: asset.file,
                                })
                                .collect(),
                        })?,
                    );
                }
                _ => {}
            }
        }
        let bytes = serde_json::to_vec(&Value::Object(root)).map_err(err)?;
        serde_json::from_slice(&bytes).map_err(err)
    }

    // Core config message.
    messages! {
        ProtoConfig {
            inbound: Vec<InboundHandlerConfig> => (message, repeated, tag="1"),
            outbound: Vec<OutboundHandlerConfig> => (message, repeated, tag="2"),
            app: Vec<TypedMessage> => (message, repeated, tag="4"),
            extension: Vec<TypedMessage> => (message, repeated, tag="6"),
        }
    }
}

#[cfg(all(test, feature = "extra-formats"))]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    #[test]
    fn comments_escapes_and_trailing_commas() {
        let input = r##"{ # ignored
          "url": "https://example.test/a/*b*/#c", // don't strip quoted slashes
          "text": "\" // \\ #", /* outer
          * **/ "unicode": ["雪", "a,}", /* 雪 */ ],
        }"##;
        let clean = strip_jsonc(input);
        assert_eq!(clean.len(), input.len());
        assert_eq!(clean.lines().count(), input.lines().count());
        assert_eq!(
            serde_json::from_str::<Value>(&clean).unwrap(),
            json!({
                "url":"https://example.test/a/*b*/#c", "text":"\" // \\ #", "unicode":["雪", "a,}"]
            })
        );
        for bad in ["1/**/2", "{} /*", "[,]", "[0,,]", "{,}"] {
            assert!(
                serde_json::from_str::<Value>(&strip_jsonc(bad)).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn override_handlers_in_place_and_prepend_in_file_order() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base.json");
        fs::write(&base, r#"{
            "log":{"access":"keep"},"env":{"keep":"1","update":"old"},
            "routing":{"rules":[{"outboundTag":"first","port":80}]},
            "inbounds":[{"tag":"old","protocol":"socks","port":80},{"protocol":"http","port":81}],
            "outbounds":[{"tag":"first","protocol":"freedom"},{"tag":"second","protocol":"blackhole"}]
        }"#).unwrap();
        let conf = dir.path().join("parts");
        fs::create_dir(&conf).unwrap();
        fs::write(
            conf.join("30_TaIl.json"),
            r#"{"outbounds":[{"tag":"last","protocol":"blackhole"}]}"#,
        )
        .unwrap();
        fs::write(conf.join("20.jsonc"), r#"{
            "env":{"update":"new"},"routing":{"domainStrategy":"IPIfNonMatch"},
            "outbounds":[{"tag":"second","protocol":"freedom"},{"tag":"a","protocol":"direct"},{"tag":"b","protocol":"block"},],
            "inbounds":[{"protocol":"socks","port":"100-102"},{"tag":"added","protocol":"http","port":89}]
        }"#).unwrap();
        fs::write(
            conf.join("10.json"),
            r#"{"outbounds":[{"tag":"c","protocol":"freedom"}]}"#,
        )
        .unwrap();
        fs::write(conf.join("ignored.txt"), "not JSON").unwrap();
        let cfg = load_config(&[base], Some(&conf)).unwrap();
        assert_eq!(cfg.Env["keep"], "1");
        assert_eq!(cfg.Env["update"], "new");
        assert_eq!(cfg.LogConfig.unwrap()["access"], "keep");
        assert!(cfg.RouterConfig.unwrap().RuleList.is_empty());
        assert_eq!(
            cfg.InboundConfigs
                .iter()
                .map(|i| i.Tag.as_str())
                .collect::<Vec<_>>(),
            ["old", "", "added"]
        );
        assert!(cfg.InboundConfigs[1].PortList.Contains(101));
        assert_eq!(
            cfg.OutboundConfigs
                .iter()
                .map(|o| o.Tag.as_str())
                .collect::<Vec<_>>(),
            ["a", "b", "c", "first", "second", "last"]
        );
        assert_eq!(cfg.OutboundConfigs[4].Protocol, "freedom");
    }

    #[test]
    fn preserve_first_file_duplicate_tags_and_validate_after_override() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.json");
        let next = dir.path().join("next.json");
        fs::write(&first, r#"{"inbounds":[{"protocol":"trojan"},{"protocol":"socks","port":42}],"dns":{"servers":["fakedns"]}}"#).unwrap();
        fs::write(
            &next,
            r#"{"inbounds":[{"protocol":"http","port":123}],"dns":{"servers":["localhost"]}}"#,
        )
        .unwrap();
        let config = load_config(&[first, next], None).unwrap();
        assert!(config.InboundConfigs[0].PortList.Contains(123));
        assert!(config.InboundConfigs[1].PortList.Contains(42));
        assert!(config.FakeDNS.is_none());
    }

    #[test]
    fn path_and_line_are_reported_for_malformed_input() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(file.path(), "{ /* multi\nline */\n \"inbounds\": false }").unwrap();
        let err = load_config(&[file.path().to_owned()], None)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&file.path().display().to_string()) && err.contains("line 3"),
            "{err}"
        );
    }

    #[test]
    fn yaml_and_toml_formats_and_explicit_override() {
        let dir = tempfile::tempdir().unwrap();
        let yaml = dir.path().join("config.yaml");
        fs::write(
            &yaml,
            r#"
log:
  logLevel: debug
inbounds:
  - protocol: socks
    listen: 127.0.0.1
    port: 1080
outbounds:
  - protocol: freedom
"#,
        )
        .unwrap();
        let cfg = load_config(std::slice::from_ref(&yaml), None).unwrap();
        assert_eq!(cfg.LogConfig.unwrap()["logLevel"], "debug");
        assert_eq!(cfg.InboundConfigs[0].Protocol, "socks");
        assert!(cfg.InboundConfigs[0].PortList.Contains(1080));

        let toml = dir.path().join("config.toml");
        fs::write(
            &toml,
            r#"
[log]
logLevel = "warning"

[[inbounds]]
protocol = "socks"
listen = "127.0.0.1"
port = 1081

[[outbounds]]
protocol = "freedom"
"#,
        )
        .unwrap();
        let cfg = load_config(std::slice::from_ref(&toml), None).unwrap();
        assert_eq!(cfg.LogConfig.unwrap()["logLevel"], "warning");
        assert!(cfg.InboundConfigs[0].PortList.Contains(1081));

        // Explicit format overrides the file extension.
        let odd = dir.path().join("config.txt");
        fs::write(&odd, "inbounds:\n  - protocol: socks\n    port: 1082\n").unwrap();
        let cfg = load_config_with_format(&[odd], None, "yaml").unwrap();
        assert!(cfg.InboundConfigs[0].PortList.Contains(1082));
        assert!(load_config_with_format(std::slice::from_ref(&toml), None, "bogus").is_err());

        // Confdir discovery includes YAML/TOML and respects explicit formats.
        let conf = dir.path().join("parts");
        fs::create_dir(&conf).unwrap();
        fs::write(
            conf.join("20.json"),
            r#"{"outbounds":[{"tag":"json","protocol":"freedom"}]}"#,
        )
        .unwrap();
        fs::write(
            conf.join("30.toml"),
            "[[outbounds]]\ntag = \"toml\"\nprotocol = \"freedom\"\n",
        )
        .unwrap();
        fs::write(
            conf.join("40.yaml"),
            "outbounds:\n  - tag: yaml\n    protocol: freedom\n",
        )
        .unwrap();
        let cfg = load_config(&[toml], Some(&conf)).unwrap();
        let tags: Vec<_> = cfg.OutboundConfigs.iter().map(|o| o.Tag.as_str()).collect();
        assert!(tags.contains(&"toml") && tags.contains(&"yaml") && tags.contains(&"json"));
        let cfg = load_config_with_format(&[conf.join("20.json")], Some(&conf), "yaml").unwrap();
        assert_eq!(cfg.OutboundConfigs.len(), 2);
    }

    #[test]
    fn case_insensitive_schema_keys_preserve_user_maps() {
        let file = tempfile::NamedTempFile::new().unwrap();
        fs::write(
            file.path(),
            r#"{
            "LOG": {"LogLevel": "debug"},
            "INBOUNDS": [{
                "PROTOCOL": "Socks",
                "LISTEN": "127.0.0.1",
                "PORT": 1080,
                "SETTINGS": {"AUTH": "noauth"},
                "STREAMSETTINGS": {
                    "NETWORK": "WS",
                    "WsSettings": {"Path": "/ws", "Headers": {"Host": "Example.COM"}},
                    "FINALMASK": {
                        "TCP": [{"Type": "Filter", "Settings": {"KeepCase": 1}}],
                        "UDP": [{"Type": "Noise", "Settings": {"customKey": "v"}}]
                    }
                }
            }],
            "OUTBOUNDS": [{
                "PROTOCOL": "freedom",
                "SETTINGS": {
                    "FIREWALL": [{"ACTION": "block", "IP": ["10.0.0.0/8"], "BLOCKDELAY": 5}]
                }
            }],
            "DNS": {
                "SERVERS": [{"ADDRESS": "8.8.8.8", "EXPECTIPS": ["geoip:us"]}],
                "HOSTS": {"Example.COM": "127.0.0.1"}
            },
            "ROUTING": {"RULES": [{"OUTBOUNDTAG": "d", "DOMAINS": ["b.example"]}]},
            "FAKEDNS": {"ipPool": "198.18.0.0/15", "poolSize": 1024}
        }"#,
        )
        .unwrap();
        let cfg = load_config(&[file.path().to_owned()], None).unwrap();
        assert_eq!(cfg.LogConfig.unwrap()["logLevel"], "debug");
        let inbound = &cfg.InboundConfigs[0];
        assert_eq!(inbound.Protocol, "socks");
        let stream = inbound.StreamSetting.as_ref().unwrap();
        assert_eq!(stream.Network, "ws");
        let ws = stream.WSSettings.as_ref().unwrap();
        assert_eq!(ws.Headers["Host"], "Example.COM");
        assert_eq!(ws.Path, "/ws");
        let finalmask = stream.FinalMask.as_ref().unwrap();
        assert_eq!(finalmask["tcp"][0]["settings"]["KeepCase"], 1);
        assert_eq!(finalmask["udp"][0]["settings"]["customKey"], "v");
        let dns = cfg.DNSConfig.as_ref().unwrap();
        assert_eq!(dns.Servers[0].ExpectedIPs, ["geoip:us"]);
        assert_eq!(dns.Hosts["Example.COM"], ["127.0.0.1"]);
        let routing = cfg.RouterConfig.as_ref().unwrap();
        assert_eq!(routing.RuleList[0].Domain, ["b.example"]);
        let freedom: crate::FreedomConfig = cfg.OutboundConfigs[0].settings_as().unwrap();
        assert_eq!(
            freedom.Firewall[0].Delay,
            Some(crate::Int32Range { From: 5, To: 5 })
        );
        assert_eq!(
            cfg.FakeDNS.as_ref().unwrap().pools[0].IPPool,
            "198.18.0.0/15"
        );
    }

    #[test]
    fn protobuf_roundtrip_and_single_file_restriction() {
        let dir = tempfile::tempdir().unwrap();
        let text = r#"{
            "log": {"logLevel": "debug"},
            "stats": {},
            "inbounds": [{
                "tag": "in",
                "listen": "127.0.0.1",
                "port": 1080,
                "protocol": "socks",
                "settings": {"udp": true, "auth": "noauth"},
                "streamSettings": {
                    "network": "ws",
                    "wsSettings": {"path": "/ws"},
                    "sockopt": {"receiveOriginalDestAddress": true}
                },
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
            }],
            "outbounds": [{
                "tag": "direct",
                "protocol": "freedom",
                "settings": {},
                "sendThrough": "127.0.0.1",
                "streamSettings": {"network": "raw"},
                "targetStrategy": "asIs"
            }],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"outboundTag": "direct", "port": "53"}]},
            "dns": {"servers": ["8.8.8.8"]}
        }"#;
        let raw: Config = serde_json::from_str(text).unwrap();
        let bytes = encode_protobuf_config(&raw).unwrap();
        let decoded = decode_protobuf_config(&bytes).unwrap();
        assert_eq!(
            serde_json::to_value(&raw).unwrap(),
            serde_json::to_value(&decoded).unwrap()
        );

        let json_path = dir.path().join("config.json");
        fs::write(&json_path, text).unwrap();
        let pb_path = dir.path().join("config.pb");
        fs::write(&pb_path, &bytes).unwrap();
        let expected = load_config(std::slice::from_ref(&json_path), None).unwrap();
        let loaded = load_config(std::slice::from_ref(&pb_path), None).unwrap();
        assert_eq!(
            serde_json::to_value(&expected).unwrap(),
            serde_json::to_value(&loaded).unwrap()
        );
        let loaded =
            load_config_with_format(std::slice::from_ref(&pb_path), None, "protobuf").unwrap();
        assert_eq!(
            serde_json::to_value(&expected).unwrap(),
            serde_json::to_value(&loaded).unwrap()
        );

        let second = dir.path().join("second.protobuf");
        fs::write(&second, &bytes).unwrap();
        let error = load_config(&[pb_path.clone(), second], None)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Only one protobuf config file is allowed"),
            "{error}"
        );
        let error = load_config(&[json_path, pb_path], None)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Only one protobuf config file is allowed"),
            "{error}"
        );
    }

    #[test]
    fn decodes_go_generated_protobuf_config() {
        // `xray convert pb` output for a socks inbound + freedom outbound config.
        let bytes = hex::decode(concat!(
            "0a610a02696e12360a20787261792e6170702e70726f78796d616e2e52656365697665",
            "72436f6e66696712120a080a0608b80810b80812060a047f0000011a230a1d787261792e",
            "70726f78792e736f636b732e536572766572436f6e6669671202200112440a036f7574",
            "12200a1e787261792e6170702e70726f78796d616e2e53656e646572436f6e6669671a",
            "1b0a19787261792e70726f78792e66726565646f6d2e436f6e666967221d0a13787261",
            "792e6170702e6c6f672e436f6e6669671206080110022001221c0a1a787261792e6170",
            "702e646973706174636865722e436f6e66696722220a20787261792e6170702e70726f",
            "78796d616e2e4f7574626f756e64436f6e66696722210a1f787261792e6170702e7072",
            "6f78796d616e2e496e626f756e64436f6e666967"
        ))
        .unwrap();
        let cfg = decode_protobuf_config(&bytes).unwrap();
        assert_eq!(cfg.InboundConfigs.len(), 1);
        let inbound = &cfg.InboundConfigs[0];
        assert_eq!(inbound.Tag, "in");
        assert_eq!(inbound.Protocol, "socks");
        assert_eq!(inbound.ListenOn, "127.0.0.1");
        assert!(inbound.PortList.Contains(1080));
        assert_eq!(inbound.Settings["udp"], json!(true));
        assert_eq!(cfg.OutboundConfigs.len(), 1);
        let outbound = &cfg.OutboundConfigs[0];
        assert_eq!(outbound.Tag, "out");
        assert_eq!(outbound.Protocol, "freedom");
        assert_eq!(outbound.Settings, json!({}));
    }

    async fn serve_once(
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        body: &'static str,
    ) -> io::Result<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut read, mut write) = tokio::io::split(stream);
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let count = read.read(&mut buffer).await?;
            if count == 0 {
                break;
            }
            request.extend_from_slice(&buffer[..count]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        write.write_all(response.as_bytes()).await?;
        write.flush().await?;
        Ok(String::from_utf8_lossy(&request).into_owned())
    }

    #[tokio::test]
    async fn read_config_async_local_http_and_unix_sockets() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("local.json");
        fs::write(&file, b"local-config").unwrap();
        assert_eq!(
            read_config_async(file.to_str().unwrap()).await.unwrap(),
            b"local-config"
        );

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let http_server = tokio::spawn(async move {
            let (stream, _) = tcp.accept().await.unwrap();
            serve_once(stream, "remote-config").await.unwrap()
        });
        let url = format!("http://{addr}/config.json");
        let data = read_config_async(&url).await.unwrap();
        assert_eq!(data, b"remote-config");
        let request = http_server.await.unwrap();
        assert!(
            request.starts_with("GET /config.json HTTP/1.1"),
            "{request}"
        );

        let sock = dir.path().join("config.sock");
        let unix = tokio::net::UnixListener::bind(&sock).unwrap();
        let unix_server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..3 {
                let (stream, _) = unix.accept().await.unwrap();
                requests.push(serve_once(stream, "unix-config").await.unwrap());
            }
            requests
        });
        let data = read_config_async(&format!("{}:/api", sock.display()))
            .await
            .unwrap();
        assert_eq!(data, b"unix-config");
        let data = read_config_async(sock.to_str().unwrap()).await.unwrap();
        assert_eq!(data, b"unix-config");
        let legacy = format!("http+unix://{}/api", sock.display());
        let data = read_config_async(&legacy).await.unwrap();
        assert_eq!(data, b"unix-config");
        let requests = unix_server.await.unwrap();
        assert!(
            requests[0].starts_with("GET /api HTTP/1.1"),
            "{}",
            requests[0]
        );
        assert!(requests[1].starts_with("GET / HTTP/1.1"), "{}", requests[1]);
        assert!(
            requests[2].starts_with("GET /api HTTP/1.1"),
            "{}",
            requests[2]
        );

        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let name = format!(
                "xray-config-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
            let abstract_listener = tokio::net::UnixListener::bind_addr(&addr.into()).unwrap();
            let abstract_server = tokio::spawn(async move {
                let (stream, _) = abstract_listener.accept().await.unwrap();
                serve_once(stream, "abstract-config").await.unwrap()
            });
            let data = read_config_async(&format!("@{name}:/api")).await.unwrap();
            assert_eq!(data, b"abstract-config");
            let request = abstract_server.await.unwrap();
            assert!(request.starts_with("GET /api HTTP/1.1"), "{request}");
        }
    }

    #[test]
    fn real_protobuf_roundtrips_protocols_and_apps() {
        let text = r#"{
            "log": {"logLevel": "info", "access": "none", "dnsLog": true},
            "stats": {},
            "inbounds": [
                {
                    "tag": "vless-in",
                    "listen": "127.0.0.1",
                    "port": 20443,
                    "protocol": "vless",
                    "settings": {
                        "users": [{"id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision", "level": 1, "email": "a@b"}],
                        "decryption": "none"
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "tlsSettings": {"serverName": "example.com", "alpn": ["h2", "http/1.1"]},
                        "wsSettings": {"path": "/ws", "host": "example.com", "headers": {"X-Test": "1"}},
                        "sockopt": {"mark": 255, "domainStrategy": "UseIPv4"}
                    },
                    "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "routeOnly": true}
                },
                {"tag": "vmess-in", "listen": "127.0.0.1", "port": 20444, "protocol": "vmess", "settings": {"users": [{"id": "22222222-2222-2222-2222-222222222222", "security": "auto"}]}},
                {"tag": "trojan-in", "listen": "127.0.0.1", "port": 20445, "protocol": "trojan", "settings": {"users": [{"password": "secret"}]}},
                {"tag": "ss-in", "listen": "127.0.0.1", "port": 20446, "protocol": "shadowsocks", "settings": {"method": "aes-128-gcm", "password": "pass", "network": "tcp,udp"}},
                {"tag": "ss2022-in", "listen": "127.0.0.1", "port": 20447, "protocol": "shadowsocks", "settings": {"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA=="}},
                {"tag": "socks-in", "listen": "127.0.0.1", "port": 20448, "protocol": "socks", "settings": {"auth": "noauth", "udp": true}},
                {"tag": "doko-in", "listen": "127.0.0.1", "port": 20449, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1", "port": 20450, "network": "tcp,udp", "portMap": {"20451": "127.0.0.1:20452"}}}
            ],
            "outbounds": [
                {"tag": "free", "protocol": "freedom", "settings": {}},
                {"tag": "vmess-out", "protocol": "vmess", "settings": {"address": "127.0.0.1", "port": 443, "id": "22222222-2222-2222-2222-222222222222", "security": "aes-128-gcm"}},
                {"tag": "trojan-out", "protocol": "trojan", "settings": {"address": "127.0.0.1", "port": 443, "password": "secret"}},
                {"tag": "ss-out", "protocol": "shadowsocks", "settings": {"address": "127.0.0.1", "port": 443, "method": "chacha20-ietf-poly1305", "password": "pass"}},
                {"tag": "socks-out", "protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1080, "user": "u", "pass": "p"}}
            ],
            "dns": {"servers": ["8.8.8.8", {"address": "1.1.1.1", "domains": ["geosite:cn"], "expectedIPs": ["192.0.2.0/24"], "queryStrategy": "UseIPv4"}], "queryStrategy": "UseIP"},
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"outboundTag": "free", "domain": ["geosite:cn", "full:example.com"], "ip": ["geoip:private", "10.0.0.0/8"], "port": "53,80-90"}]},
            "policy": {"levels": {"0": {"handshake": 4, "connIdle": 300, "bufferSize": 512, "statsUserUplink": true}}, "system": {"statsInboundUplink": true}},
            "metrics": {"listen": "127.0.0.1:20500"},
            "api": {"tag": "api", "listen": "127.0.0.1:20501", "services": ["HandlerService", "StatsService", "RoutingService"]},
            "observatory": {"subjectSelector": ["free"], "probeURL": "https://example.com", "probeInterval": "30s"},
            "version": {"min": "26.0.0", "max": "27.0.0"}
        }"#;
        let raw: Config = serde_json::from_str(text).unwrap();
        let bytes = encode_protobuf_config(&raw).unwrap();
        let decoded = decode_protobuf_config(&bytes).unwrap();
        assert_eq!(decoded.InboundConfigs.len(), 7);
        let vless = &decoded.InboundConfigs[0];
        assert_eq!(vless.Tag, "vless-in");
        assert_eq!(vless.Protocol, "vless");
        assert_eq!(vless.ListenOn, "127.0.0.1");
        assert!(vless.PortList.Contains(20443));
        assert_eq!(vless.Settings["decryption"], json!("none"));
        assert_eq!(
            vless.Settings["users"][0]["id"],
            json!("11111111-1111-1111-1111-111111111111")
        );
        let stream = vless.StreamSetting.as_ref().unwrap();
        assert_eq!(stream.Network, "ws");
        assert_eq!(stream.Security, "tls");
        assert_eq!(
            stream.TLSSettings.as_ref().unwrap().ALPN,
            ["h2", "http/1.1"]
        );
        assert_eq!(stream.WSSettings.as_ref().unwrap().Path, "/ws");
        let sniffing = vless.SniffingConfig.as_ref().unwrap();
        assert!(sniffing.Enabled);
        assert_eq!(sniffing.DestOverride, ["http", "tls"]);
        assert!(sniffing.RouteOnly);
        let protocols: Vec<&str> = decoded
            .OutboundConfigs
            .iter()
            .map(|o| o.Protocol.as_str())
            .collect();
        assert_eq!(
            protocols,
            ["freedom", "vmess", "trojan", "shadowsocks", "socks"]
        );
        assert_eq!(decoded.OutboundConfigs[0].Settings, json!({}));
        assert_eq!(
            decoded.OutboundConfigs[2].Settings["password"],
            json!("secret")
        );
        let log = decoded.LogConfig.as_ref().unwrap();
        assert_eq!(log["logLevel"], json!("info"));
        assert_eq!(log["access"], json!("none"));
        assert_eq!(log["dnsLog"], json!(true));
        let dns = decoded.DNSConfig.as_ref().unwrap();
        assert_eq!(dns.Servers.len(), 2);
        assert_eq!(dns.Servers[1].Address, "1.1.1.1");
        assert_eq!(dns.Servers[1].ExpectedIPs, ["192.0.2.0/24"]);
        let router = decoded.RouterConfig.as_ref().unwrap();
        assert_eq!(router.DomainStrategy.as_deref(), Some("IPIfNonMatch"));
        assert_eq!(
            router.RuleList[0].Domain,
            ["geosite:CN", "full:example.com"]
        );
        assert_eq!(router.RuleList[0].IP, ["geoip:PRIVATE", "10.0.0.0/8"]);
        let policy = decoded.Policy.as_ref().unwrap();
        assert_eq!(policy.Levels[&0].Handshake, Some(4));
        assert_eq!(policy.Levels[&0].BufferSize, Some(512));
        assert!(policy.Levels[&0].StatsUserUplink);
        assert!(policy.System.StatsInboundUplink);
        assert_eq!(decoded.Metrics.as_ref().unwrap().Listen, "127.0.0.1:20500");
        assert_eq!(
            decoded.API.as_ref().unwrap().Services,
            ["HandlerService", "StatsService", "RoutingService"]
        );
        assert_eq!(
            decoded.Observatory.as_ref().unwrap().ProbeURL,
            "https://example.com"
        );
        assert_eq!(decoded.Version.as_ref().unwrap().MinVersion, "26.0.0");
    }

    #[test]
    fn real_go_xray_protobuf_interop() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .to_path_buf();
        let go = root.join(".cache/xray-upstream/xray");
        if !go.is_file() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let json_path = dir.path().join("config.json");
        let go_pb = dir.path().join("go.pb");
        let rust_pb = dir.path().join("rust.pb");
        let text = r#"{
            "log": {"logLevel": "debug"},
            "inbounds": [{
                "tag": "in",
                "listen": "127.0.0.1",
                "port": 20443,
                "protocol": "vless",
                "settings": {"users": [{"id": "11111111-1111-1111-1111-111111111111", "flow": "xtls-rprx-vision"}], "decryption": "none"},
                "streamSettings": {
                    "network": "ws",
                    "security": "tls",
                    "tlsSettings": {"serverName": "example.com", "alpn": ["h2"]},
                    "wsSettings": {"path": "/ws", "host": "example.com"}
                },
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"]}
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
            "routing": {"domainStrategy": "IPIfNonMatch", "rules": [{"outboundTag": "direct", "domain": ["geosite:cn"], "port": "53"}]},
            "dns": {"servers": ["8.8.8.8"]},
            "policy": {"levels": {"0": {"handshake": 4, "bufferSize": 512}}, "system": {"statsInboundUplink": true}},
            "stats": {}
        }"#;
        std::fs::write(&json_path, text).unwrap();

        let status = std::process::Command::new(&go)
            .args(["convert", "pb", "-outpbfile"])
            .arg(&go_pb)
            .arg(&json_path)
            .status()
            .unwrap();
        assert!(status.success(), "go convert pb failed");
        let go_bytes = std::fs::read(&go_pb).unwrap();
        let from_go = decode_protobuf_config(&go_bytes).unwrap();
        assert_eq!(from_go.InboundConfigs[0].Protocol, "vless");
        assert_eq!(
            from_go.InboundConfigs[0]
                .StreamSetting
                .as_ref()
                .unwrap()
                .Security,
            "tls"
        );
        assert_eq!(
            from_go.InboundConfigs[0]
                .StreamSetting
                .as_ref()
                .unwrap()
                .Network,
            "ws"
        );
        assert_eq!(from_go.RouterConfig.as_ref().unwrap().RuleList.len(), 1);
        assert_eq!(
            from_go.Policy.as_ref().unwrap().Levels[&0].BufferSize,
            Some(512)
        );

        let raw: Config = serde_json::from_str(text).unwrap();
        let rust_bytes = encode_protobuf_config(&raw).unwrap();
        std::fs::write(&rust_pb, &rust_bytes).unwrap();
        let debug = std::process::Command::new(&go)
            .args(["convert", "pb", "-debug"])
            .arg(&rust_pb)
            .output()
            .unwrap();
        assert!(
            debug.status.success(),
            "go convert pb -debug failed: {}",
            String::from_utf8_lossy(&debug.stderr)
        );
        let debug_text = String::from_utf8_lossy(&debug.stdout);
        assert!(debug_text.contains("\"protocolName\": \"websocket\""));
        assert!(debug_text.contains("\"securityType\": \"xray.transport.internet.tls.Config\""));
        let run = std::process::Command::new(&go)
            .args(["run", "-test", "-format", "protobuf", "-c"])
            .arg(&rust_pb)
            .output()
            .unwrap();
        assert!(
            run.status.success(),
            "go run -test failed: {}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
    }
}
