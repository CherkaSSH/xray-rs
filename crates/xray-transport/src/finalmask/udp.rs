#![allow(non_snake_case)]
#![cfg_attr(not(feature = "extra-transports"), allow(dead_code, unused_imports))]

//! UDP finalmask composition (`ApplyUdpClient`, `ApplyUdpServer`,
//! `ValidateUdpMasks`) plus the self-contained UDP-only mask codecs that share
//! no TCP stream contract (`filter`, `header-custom`, `sudoku` via
//! `super::sudoku`, and the `mkcp-legacy` pass-through marker).
//!
//! Mask order matches upstream `internet.NewFinalMask`: the first configured
//! mask is the outermost layer on the wire, so masking wraps in reverse order.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use rand::RngCore;
use serde_json::Value;
use xray_common::{PacketConn, Result, UdpPacket, XrayError};
use xray_config::Mask;
use xray_config::geodata::{GeoDataLoader, IPMatcher};

/// Validates every configured UDP finalmask.
pub fn ValidateUdpMasks(masks: &[Mask]) -> Result<()> {
    for mask in masks {
        validate_mask(mask)?;
    }
    Ok(())
}

/// Applies the UDP finalmask chain to a client packet connection.
pub fn ApplyUdpClient(
    mut conn: Box<dyn PacketConn>,
    masks: &[Mask],
) -> Result<Box<dyn PacketConn>> {
    ValidateUdpMasks(masks)?;
    let last = masks.len().saturating_sub(1);
    for (index, mask) in masks.iter().enumerate() {
        if index < last && is_dial_only(&mask.Type) {
            return Err(XrayError::Config(format!(
                "incorrect index: {index} {}",
                mask.Type
            )));
        }
    }
    for mask in masks.iter().rev() {
        conn = wrap_client(conn, mask)?;
    }
    Ok(conn)
}

/// Applies the UDP finalmask chain to a server packet connection.
pub fn ApplyUdpServer(
    mut conn: Box<dyn PacketConn>,
    masks: &[Mask],
) -> Result<Box<dyn PacketConn>> {
    ValidateUdpMasks(masks)?;
    let last = masks.len().saturating_sub(1);
    for (index, mask) in masks.iter().enumerate() {
        if index < last && is_listen_only(&mask.Type) {
            return Err(XrayError::Config(format!(
                "incorrect index: {index} {}",
                mask.Type
            )));
        }
    }
    for mask in masks.iter().rev() {
        conn = wrap_server(conn, mask)?;
    }
    Ok(conn)
}

fn is_dial_only(kind: &str) -> bool {
    matches!(
        kind.to_ascii_lowercase().as_str(),
        "udphop" | "turn" | "xicmp"
    )
}

fn is_listen_only(kind: &str) -> bool {
    kind.eq_ignore_ascii_case("xicmp")
}

fn validate_mask(mask: &Mask) -> Result<()> {
    let kind = mask.Type.to_ascii_lowercase();
    let settings = &mask.Settings;
    match kind.as_str() {
        "salamander" => super::salamander::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "noise" => super::noise::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "udphop" => super::udphop::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "realm" => super::realm::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "xdns" => super::xdns::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "xicmp" => super::xicmp::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "turn" => super::turn::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "filter" => validate_filter(settings),
        #[cfg(feature = "extra-transports")]
        "header-custom" => parse_custom_udp(settings).map(|_| ()),
        #[cfg(feature = "extra-transports")]
        "sudoku" => super::sudoku::Validate(settings),
        #[cfg(feature = "extra-transports")]
        "mkcp-legacy" => validate_mkcp_legacy(settings),
        _ => Err(XrayError::Config(format!(
            "unknown finalmask udp type: {}",
            mask.Type
        ))),
    }
}

fn wrap_client(conn: Box<dyn PacketConn>, mask: &Mask) -> Result<Box<dyn PacketConn>> {
    let kind = mask.Type.to_ascii_lowercase();
    let settings = &mask.Settings;
    match kind.as_str() {
        "salamander" => super::salamander::WrapClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "noise" => super::noise::WrapClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "udphop" => super::udphop::WrapClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "realm" => super::realm::WrapClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "xdns" => super::xdns::WrapClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "xicmp" => super::xicmp::WrapClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "turn" => super::turn::WrapClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "filter" => {
            validate_filter(settings)?;
            Ok(conn)
        }
        #[cfg(feature = "extra-transports")]
        "header-custom" => wrap_custom_udp_client(conn, settings),
        #[cfg(feature = "extra-transports")]
        "sudoku" => super::sudoku::WrapUdpClient(conn, settings),
        #[cfg(feature = "extra-transports")]
        "mkcp-legacy" => {
            validate_mkcp_legacy(settings)?;
            Ok(conn)
        }
        _ => Err(XrayError::Config(format!(
            "unknown finalmask udp type: {}",
            mask.Type
        ))),
    }
}

fn wrap_server(conn: Box<dyn PacketConn>, mask: &Mask) -> Result<Box<dyn PacketConn>> {
    let kind = mask.Type.to_ascii_lowercase();
    let settings = &mask.Settings;
    match kind.as_str() {
        "salamander" => super::salamander::WrapServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "noise" => super::noise::WrapServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "udphop" => super::udphop::WrapServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "realm" => super::realm::WrapServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "xdns" => super::xdns::WrapServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "xicmp" => super::xicmp::WrapServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "turn" => super::turn::WrapServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "filter" => wrap_udp_filter_server(conn, settings),
        #[cfg(feature = "extra-transports")]
        "header-custom" => wrap_custom_udp_server(conn, settings),
        #[cfg(feature = "extra-transports")]
        "sudoku" => super::sudoku::WrapUdpServer(conn, settings),
        #[cfg(feature = "extra-transports")]
        "mkcp-legacy" => {
            validate_mkcp_legacy(settings)?;
            Ok(conn)
        }
        _ => Err(XrayError::Config(format!(
            "unknown finalmask udp type: {}",
            mask.Type
        ))),
    }
}

fn validate_mkcp_legacy(settings: &Value) -> Result<()> {
    let empty = serde_json::Map::new();
    let object = match settings {
        Value::Null => &empty,
        Value::Object(object) => object,
        _ => {
            return Err(XrayError::Config(
                "mkcp-legacy settings must be an object".into(),
            ));
        }
    };
    let header = field(object, "header")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if header.is_empty() {
        if let Some(value) = field(object, "value")
            && !value.is_null()
            && !value.is_string()
        {
            return Err(XrayError::Config(
                "mkcp-legacy value must be a string".into(),
            ));
        }
        return Ok(());
    }
    match header.as_str() {
        "dns" | "dtls" | "srtp" | "utp" | "wechat" | "wireguard" => Ok(()),
        _ => Err(XrayError::Config(format!("invalid header {header}"))),
    }
}

// ---------------------------------------------------------------------------
// Source-IP filter (`finalmask/filter` UDP path).
// ---------------------------------------------------------------------------

fn field<'a>(object: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(value) = object.get(name) {
        return Some(value);
    }
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

static GEODATA_LOADER: LazyLock<Mutex<GeoDataLoader>> =
    LazyLock::new(|| Mutex::new(GeoDataLoader::default()));

struct UdpFilter {
    blocked: Option<IPMatcher>,
    allowed: Option<IPMatcher>,
}

impl UdpFilter {
    fn rejects(&self, source: Option<SocketAddr>) -> bool {
        let Some(source) = source else {
            return self.allowed.is_some();
        };
        let ip = source.ip();
        if let Some(blocked) = &self.blocked
            && blocked.Match(ip)
        {
            return true;
        }
        self.allowed
            .as_ref()
            .is_some_and(|allowed| !allowed.Match(ip))
    }
}

fn string_list(object: &serde_json::Map<String, Value>, key: &str) -> Result<Vec<String>> {
    match field(object, key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| XrayError::Config(format!("invalid finalmask filter {key}")))
            })
            .collect(),
        Some(_) => Err(XrayError::Config(format!("invalid finalmask filter {key}"))),
    }
}

fn parse_filter(settings: &Value) -> Result<Option<UdpFilter>> {
    let empty = serde_json::Map::new();
    let object = match settings {
        Value::Null => &empty,
        Value::Object(object) => object,
        _ => {
            return Err(XrayError::Config(
                "invalid finalmask filter settings".into(),
            ));
        }
    };
    let blocked_rules = string_list(object, "blockedSourceIPs")?;
    let allowed_rules = string_list(object, "allowedSourceIPs")?;
    if blocked_rules.is_empty() && allowed_rules.is_empty() {
        return Ok(None);
    }
    let loader = GEODATA_LOADER
        .lock()
        .map_err(|_| XrayError::Config("geodata loader poisoned".into()))?;
    let blocked = if blocked_rules.is_empty() {
        None
    } else {
        Some(
            loader
                .compile_ips(&blocked_rules)
                .map_err(|e| XrayError::Config(format!("invalid blockedSourceIPs: {e}")))?,
        )
    };
    let allowed = if allowed_rules.is_empty() {
        None
    } else {
        Some(
            loader
                .compile_ips(&allowed_rules)
                .map_err(|e| XrayError::Config(format!("invalid allowedSourceIPs: {e}")))?,
        )
    };
    Ok(Some(UdpFilter { blocked, allowed }))
}

fn validate_filter(settings: &Value) -> Result<()> {
    parse_filter(settings).map(|_| ())
}

struct FilterPacketConn {
    inner: Box<dyn PacketConn>,
    filter: UdpFilter,
}

#[async_trait::async_trait]
impl PacketConn for FilterPacketConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let packet = self.inner.read_packet().await?;
            if self.filter.rejects(packet.source) {
                continue;
            }
            return Ok(packet);
        }
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.inner.write_packet(packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

fn wrap_udp_filter_server(
    conn: Box<dyn PacketConn>,
    settings: &Value,
) -> Result<Box<dyn PacketConn>> {
    let Some(filter) = parse_filter(settings)? else {
        return Ok(conn);
    };
    Ok(Box::new(FilterPacketConn {
        inner: conn,
        filter,
    }))
}

// ---------------------------------------------------------------------------
// `header-custom` UDP codec (port of finalmask/header/custom/udp.go).
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum ExprArg {
    Bytes(Vec<u8>),
    U64(u64),
    Var(String),
    Metadata(String),
    Expr(Box<Expr>),
}

#[derive(Clone)]
struct Expr {
    op: String,
    args: Vec<ExprArg>,
}

#[derive(Clone)]
struct CustomUdpItem {
    rand: i32,
    rand_min: u8,
    rand_max: u8,
    packet: Vec<u8>,
    save: String,
    var: String,
    expr: Option<Expr>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CustomUdpMode {
    Prefix,
    Standalone,
}

#[derive(Clone)]
struct CustomUdpConfig {
    mode: CustomUdpMode,
    client: Vec<CustomUdpItem>,
    server: Vec<CustomUdpItem>,
}

fn parse_byte_slice(raw: Option<&Value>, kind: &str) -> Result<Vec<u8>> {
    match kind.to_ascii_lowercase().as_str() {
        "" | "array" => match raw {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let byte = item
                        .as_u64()
                        .filter(|n| *n <= 255)
                        .ok_or_else(|| XrayError::Config("invalid byte array".into()))?;
                    out.push(byte as u8);
                }
                Ok(out)
            }
            Some(_) => Err(XrayError::Config("invalid byte array".into())),
        },
        "str" => match raw {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => Ok(s.as_bytes().to_vec()),
            Some(_) => Err(XrayError::Config("invalid string packet".into())),
        },
        "hex" => match raw {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => {
                hex::decode(s).map_err(|e| XrayError::Config(format!("invalid hex: {e}")))
            }
            Some(_) => Err(XrayError::Config("invalid hex packet".into())),
        },
        "base64" => match raw {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::String(s)) => {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s)
                    .map_err(|e| XrayError::Config(format!("invalid base64: {e}")))
            }
            Some(_) => Err(XrayError::Config("invalid base64 packet".into())),
        },
        _ => Err(XrayError::Config("unknown type".into())),
    }
}

fn valid_var_name(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return true;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_int32_range(value: Option<&Value>) -> Result<(i32, i32)> {
    let Some(value) = value else {
        return Ok((0, 0));
    };
    if value.is_null() {
        return Ok((0, 0));
    }
    let range: xray_config::Int32Range = serde_json::from_value(value.clone())
        .map_err(|e| XrayError::Config(format!("invalid range: {e}")))?;
    Ok((range.From, range.To))
}

fn parse_custom_transform(value: &Value) -> Result<Expr> {
    let object = value
        .as_object()
        .ok_or_else(|| XrayError::Config("transform must be an object".into()))?;
    let op = field(object, "op")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if op.is_empty() {
        return Err(XrayError::Config("transform op is required".into()));
    }
    let args_value = field(object, "args")
        .and_then(Value::as_array)
        .ok_or_else(|| XrayError::Config("transform args are required".into()))?;
    if args_value.is_empty() {
        return Err(XrayError::Config("transform args are required".into()));
    }
    let mut args = Vec::with_capacity(args_value.len());
    for arg in args_value {
        let arg_object = arg
            .as_object()
            .ok_or_else(|| XrayError::Config("transform arg must be an object".into()))?;
        let bytes_present = field(arg_object, "bytes").is_some_and(|v| !v.is_null());
        let u64_present = field(arg_object, "u64").is_some_and(|v| !v.is_null());
        let reuse = field(arg_object, "reuse")
            .and_then(Value::as_str)
            .unwrap_or("");
        let metadata = field(arg_object, "metadata")
            .and_then(Value::as_str)
            .unwrap_or("");
        let nested = field(arg_object, "transform").filter(|v| !v.is_null());
        let kinds = usize::from(bytes_present)
            + usize::from(u64_present)
            + usize::from(!reuse.is_empty())
            + usize::from(!metadata.is_empty())
            + usize::from(nested.is_some());
        if kinds != 1 {
            return Err(XrayError::Config(
                "transform arg must set exactly one value".into(),
            ));
        }
        let parsed = if bytes_present {
            let kind = field(arg_object, "type")
                .and_then(Value::as_str)
                .unwrap_or("");
            let bytes = parse_byte_slice(field(arg_object, "bytes"), kind)?;
            ExprArg::Bytes(bytes)
        } else if u64_present {
            let number = field(arg_object, "u64")
                .and_then(Value::as_u64)
                .ok_or_else(|| XrayError::Config("invalid u64 transform arg".into()))?;
            ExprArg::U64(number)
        } else if !reuse.is_empty() {
            if !valid_var_name(reuse) {
                return Err(XrayError::Config("invalid variable name".into()));
            }
            ExprArg::Var(reuse.to_string())
        } else if !metadata.is_empty() {
            ExprArg::Metadata(metadata.to_string())
        } else {
            let nested = nested.ok_or_else(|| {
                XrayError::Config("transform arg must set exactly one value".into())
            })?;
            ExprArg::Expr(Box::new(parse_custom_transform(nested)?))
        };
        args.push(parsed);
    }
    Ok(Expr { op, args })
}

fn parse_custom_udp_item(value: &Value) -> Result<CustomUdpItem> {
    let object = value
        .as_object()
        .ok_or_else(|| XrayError::Config("custom UDP item must be an object".into()))?;
    let rand = match field(object, "rand") {
        Some(Value::Null) | None => 0,
        Some(value) => value
            .as_i64()
            .filter(|n| *n >= i32::MIN as i64 && *n <= i32::MAX as i64)
            .ok_or_else(|| XrayError::Config("invalid rand".into()))? as i32,
    };
    let (range_from, range_to) = match field(object, "randRange") {
        Some(Value::Null) | None => (0, 255),
        Some(value) => parse_int32_range(Some(value))?,
    };
    if range_from < 0 || range_to > 255 || range_from > range_to {
        return Err(XrayError::Config("invalid randRange".into()));
    }
    let capture = field(object, "capture")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let reuse = field(object, "reuse")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !valid_var_name(&capture) || !valid_var_name(&reuse) {
        return Err(XrayError::Config("invalid variable name".into()));
    }
    let kind = field(object, "type").and_then(Value::as_str).unwrap_or("");
    let packet_field = field(object, "packet");
    let packet_present = packet_field.is_some();
    let transform = field(object, "transform").filter(|v| !v.is_null());
    let kinds = usize::from(packet_present)
        + usize::from(rand > 0)
        + usize::from(!reuse.is_empty())
        + usize::from(transform.is_some());
    if kinds > 1 {
        return Err(XrayError::Config(
            "exactly one item kind must be set".into(),
        ));
    }
    if kinds == 0 && !capture.is_empty() {
        return Err(XrayError::Config(
            "exactly one item kind must be set".into(),
        ));
    }
    let packet = parse_byte_slice(packet_field, kind)?;
    let expr = match transform {
        Some(value) => Some(parse_custom_transform(value)?),
        None => None,
    };
    Ok(CustomUdpItem {
        rand,
        rand_min: range_from as u8,
        rand_max: range_to as u8,
        packet,
        save: capture,
        var: reuse,
        expr,
    })
}

fn parse_custom_udp(settings: &Value) -> Result<CustomUdpConfig> {
    let empty = serde_json::Map::new();
    let object = match settings {
        Value::Null => &empty,
        Value::Object(object) => object,
        _ => {
            return Err(XrayError::Config(
                "header-custom settings must be an object".into(),
            ));
        }
    };
    let mode = match field(object, "mode").and_then(Value::as_str).unwrap_or("") {
        "" | "prefix" => CustomUdpMode::Prefix,
        "standalone" => CustomUdpMode::Standalone,
        _ => return Err(XrayError::Config("unknown udp mode".into())),
    };
    let parse_items = |key: &str| -> Result<Vec<CustomUdpItem>> {
        match field(object, key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => items.iter().map(parse_custom_udp_item).collect(),
            Some(_) => Err(XrayError::Config(format!("{key} must be an array"))),
        }
    };
    let client = parse_items("client")?;
    let server = parse_items("server")?;
    Ok(CustomUdpConfig {
        mode,
        client,
        server,
    })
}

// --- evaluator port ---------------------------------------------------------

#[derive(Clone)]
enum EvalValue {
    Bytes(Vec<u8>),
    U64(u64),
}

impl EvalValue {
    fn as_bytes(&self) -> std::result::Result<Vec<u8>, String> {
        match self {
            Self::Bytes(bytes) => Ok(bytes.clone()),
            Self::U64(_) => Err("expr value is not bytes".into()),
        }
    }

    fn as_u64(&self) -> std::result::Result<u64, String> {
        match self {
            Self::U64(value) => Ok(*value),
            Self::Bytes(_) => Err("expr value is not u64".into()),
        }
    }
}

struct EvalContext {
    vars: HashMap<String, Vec<u8>>,
    metadata: HashMap<String, EvalValue>,
}

impl EvalContext {
    fn new() -> Self {
        Self {
            vars: HashMap::new(),
            metadata: HashMap::new(),
        }
    }

    fn with_addrs(local: Option<SocketAddr>, remote: Option<SocketAddr>) -> Self {
        let mut ctx = Self::new();
        if let Some(addr) = local {
            load_ip_port_metadata(&mut ctx.metadata, "local", addr);
        }
        if let Some(addr) = remote {
            load_ip_port_metadata(&mut ctx.metadata, "remote", addr);
        }
        ctx
    }

    fn size_map(&self) -> HashMap<String, usize> {
        let mut map: HashMap<String, usize> = self
            .vars
            .iter()
            .map(|(k, v)| (k.clone(), v.len()))
            .collect();
        for (name, value) in &self.metadata {
            let width = match value {
                EvalValue::Bytes(bytes) => bytes.len(),
                EvalValue::U64(_) => metadata_static_width(name).unwrap_or(0),
            };
            map.insert(name.clone(), width);
        }
        map
    }
}

fn metadata_static_width(name: &str) -> Option<usize> {
    if name.ends_with("_port") || name.ends_with("_port_u16") {
        Some(2)
    } else if name.ends_with("_ip4_u32") {
        Some(4)
    } else if name.ends_with("_addr") {
        Some(6)
    } else if name.ends_with("_ip") {
        Some(4)
    } else {
        None
    }
}

fn binary_addr(ip: IpAddr, port: u16) -> Vec<u8> {
    let mut out = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    out.extend_from_slice(&port.to_be_bytes());
    out
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn load_ip_port_metadata(dst: &mut HashMap<String, EvalValue>, prefix: &str, addr: SocketAddr) {
    let port = u64::from(addr.port());
    let ip = addr.ip();
    dst.insert(format!("{prefix}_port"), EvalValue::U64(port));
    dst.insert(
        format!("{prefix}_addr"),
        EvalValue::Bytes(binary_addr(ip, addr.port())),
    );
    dst.insert(format!("{prefix}_ip"), EvalValue::Bytes(ip_bytes(ip)));
    let alias = if prefix == "remote" {
        Some("src")
    } else if prefix == "local" {
        Some("dst")
    } else {
        None
    };
    if let Some(alias) = alias {
        dst.insert(format!("{alias}_port"), EvalValue::U64(port));
        dst.insert(format!("{alias}_port_u16"), EvalValue::U64(port));
        dst.insert(
            format!("{alias}_addr"),
            EvalValue::Bytes(binary_addr(ip, addr.port())),
        );
        dst.insert(format!("{alias}_ip"), EvalValue::Bytes(ip_bytes(ip)));
    }
    let ip4 = match ip {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    if let Some(v4) = ip4 {
        let value = u64::from(u32::from_be_bytes(v4.octets()));
        dst.insert(format!("{prefix}_ip4_u32"), EvalValue::U64(value));
        if let Some(alias) = alias {
            dst.insert(format!("{alias}_ip4_u32"), EvalValue::U64(value));
        }
    }
}

fn receive_metadata(packet: &UdpPacket) -> HashMap<String, EvalValue> {
    let destination = packet.destination.socket_addr();
    let remote = packet.source.or(destination);
    let local = if packet.source.is_some() {
        destination
    } else {
        None
    };
    EvalContext::with_addrs(local, remote).metadata
}

fn rand_bytes_between(len: usize, from: u8, to: u8) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let diff = to as i32 - from as i32;
    if diff == 255 {
        return buf;
    }
    let modulo = (diff + 1) as u8;
    for b in buf.iter_mut() {
        *b = from + (*b % modulo);
    }
    buf
}

fn evaluate_item(
    item: &CustomUdpItem,
    ctx: &mut EvalContext,
) -> std::result::Result<Vec<u8>, String> {
    let value = if item.rand > 0 {
        rand_bytes_between(item.rand as usize, item.rand_min, item.rand_max)
    } else if !item.packet.is_empty() {
        item.packet.clone()
    } else if !item.var.is_empty() {
        ctx.vars
            .get(&item.var)
            .ok_or_else(|| format!("unknown variable: {}", item.var))?
            .clone()
    } else if let Some(expr) = &item.expr {
        evaluate_expr(expr, ctx)?.as_bytes()?
    } else {
        Vec::new()
    };
    if !item.save.is_empty() {
        ctx.vars.insert(item.save.clone(), value.clone());
    }
    Ok(value)
}

fn evaluate_items(
    items: &[CustomUdpItem],
    ctx: &mut EvalContext,
) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&evaluate_item(item, ctx)?);
    }
    Ok(out)
}

fn evaluate_expr_arg(
    arg: &ExprArg,
    ctx: &mut EvalContext,
) -> std::result::Result<EvalValue, String> {
    match arg {
        ExprArg::Bytes(bytes) => Ok(EvalValue::Bytes(bytes.clone())),
        ExprArg::U64(value) => Ok(EvalValue::U64(*value)),
        ExprArg::Var(name) => ctx
            .vars
            .get(name)
            .cloned()
            .map(EvalValue::Bytes)
            .ok_or_else(|| format!("unknown variable: {name}")),
        ExprArg::Metadata(name) => ctx
            .metadata
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unknown metadata: {name}")),
        ExprArg::Expr(expr) => evaluate_expr(expr, ctx),
    }
}

fn evaluate_pack(
    args: &[ExprArg],
    name: &str,
    width: usize,
    big_endian: bool,
    ctx: &mut EvalContext,
) -> std::result::Result<EvalValue, String> {
    if args.len() != 1 {
        return Err(format!("{name} expects 1 arg"));
    }
    let value = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    match width {
        2 => {
            if value > 0xffff {
                return Err(format!("{name} overflow"));
            }
            let bytes = (value as u16).to_be_bytes();
            Ok(EvalValue::Bytes(if big_endian {
                bytes.to_vec()
            } else {
                bytes.iter().rev().copied().collect()
            }))
        }
        4 => {
            if value > 0xffff_ffff {
                return Err(format!("{name} overflow"));
            }
            let bytes = (value as u32).to_be_bytes();
            Ok(EvalValue::Bytes(if big_endian {
                bytes.to_vec()
            } else {
                bytes.iter().rev().copied().collect()
            }))
        }
        8 => {
            let bytes = value.to_be_bytes();
            Ok(EvalValue::Bytes(if big_endian {
                bytes.to_vec()
            } else {
                bytes.iter().rev().copied().collect()
            }))
        }
        _ => Err("unsupported pack width".into()),
    }
}

fn evaluate_binary(
    args: &[ExprArg],
    name: &str,
    ctx: &mut EvalContext,
    op: impl FnOnce(u64, u64) -> std::result::Result<u64, String>,
) -> std::result::Result<EvalValue, String> {
    if args.len() != 2 {
        return Err(format!("{name} expects 2 args"));
    }
    let left = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let right = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    Ok(EvalValue::U64(op(left, right)?))
}

fn evaluate_expr(expr: &Expr, ctx: &mut EvalContext) -> std::result::Result<EvalValue, String> {
    match expr.op.as_str() {
        "concat" => {
            let mut out = Vec::new();
            for arg in &expr.args {
                out.extend_from_slice(&evaluate_expr_arg(arg, ctx)?.as_bytes()?);
            }
            Ok(EvalValue::Bytes(out))
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err("slice expects 3 args".into());
            }
            let source = evaluate_expr_arg(&expr.args[0], ctx)?.as_bytes()?;
            let offset = evaluate_expr_arg(&expr.args[1], ctx)?.as_u64()?;
            let length = evaluate_expr_arg(&expr.args[2], ctx)?.as_u64()?;
            let end = offset
                .checked_add(length)
                .ok_or_else(|| "slice out of bounds".to_string())?;
            if end > source.len() as u64 {
                return Err("slice out of bounds".into());
            }
            Ok(EvalValue::Bytes(
                source[offset as usize..end as usize].to_vec(),
            ))
        }
        "xor16" | "xor32" => {
            if expr.args.len() != 2 {
                return Err("xor expects 2 args".into());
            }
            let left = evaluate_expr_arg(&expr.args[0], ctx)?.as_u64()?;
            let right = evaluate_expr_arg(&expr.args[1], ctx)?.as_u64()?;
            let (limit, mask, name) = if expr.op == "xor16" {
                (0xffff, 0xffff, "xor16")
            } else {
                (0xffff_ffff, 0xffff_ffff, "xor32")
            };
            if left > limit || right > limit {
                return Err(format!("{name} overflow"));
            }
            Ok(EvalValue::U64((left ^ right) & mask))
        }
        "be16" => evaluate_pack(&expr.args, "be16", 2, true, ctx),
        "be32" => evaluate_pack(&expr.args, "be32", 4, true, ctx),
        "le16" => evaluate_pack(&expr.args, "le16", 2, false, ctx),
        "le32" => evaluate_pack(&expr.args, "le32", 4, false, ctx),
        "le64" => evaluate_pack(&expr.args, "le64", 8, false, ctx),
        "pad" => {
            if expr.args.len() != 3 {
                return Err("pad expects 3 args".into());
            }
            let source = evaluate_expr_arg(&expr.args[0], ctx)?.as_bytes()?;
            let target = evaluate_expr_arg(&expr.args[1], ctx)?.as_u64()?;
            let fill = evaluate_expr_arg(&expr.args[2], ctx)?.as_bytes()?;
            if fill.is_empty() {
                return Err("pad fill must not be empty".into());
            }
            if target < source.len() as u64 {
                return Err("pad target shorter than source".into());
            }
            let mut out = source;
            while (out.len() as u64) < target {
                let remaining = target as usize - out.len();
                if remaining >= fill.len() {
                    out.extend_from_slice(&fill);
                } else {
                    out.extend_from_slice(&fill[..remaining]);
                }
            }
            Ok(EvalValue::Bytes(out))
        }
        "truncate" => {
            if expr.args.len() != 2 {
                return Err("truncate expects 2 args".into());
            }
            let source = evaluate_expr_arg(&expr.args[0], ctx)?.as_bytes()?;
            let length = evaluate_expr_arg(&expr.args[1], ctx)?.as_u64()?;
            if length > source.len() as u64 {
                return Err("truncate out of bounds".into());
            }
            Ok(EvalValue::Bytes(source[..length as usize].to_vec()))
        }
        "add" => evaluate_binary(&expr.args, "add", ctx, |a, b| {
            a.checked_add(b).ok_or_else(|| "add overflow".to_string())
        }),
        "sub" => evaluate_binary(&expr.args, "sub", ctx, |a, b| {
            a.checked_sub(b).ok_or_else(|| "sub underflow".to_string())
        }),
        "and" => evaluate_binary(&expr.args, "and", ctx, |a, b| Ok(a & b)),
        "or" => evaluate_binary(&expr.args, "or", ctx, |a, b| Ok(a | b)),
        "shl" => evaluate_binary(&expr.args, "shl", ctx, |value, shift| {
            if shift >= 64 {
                return Err("shift out of range".into());
            }
            if value > (u64::MAX >> shift) {
                return Err("shl overflow".into());
            }
            Ok(value << shift)
        }),
        "shr" => evaluate_binary(&expr.args, "shr", ctx, |value, shift| {
            if shift >= 64 {
                return Err("shift out of range".into());
            }
            Ok(value >> shift)
        }),
        other => Err(format!("unsupported expr op: {other}")),
    }
}

fn measure_expr_arg(
    arg: &ExprArg,
    sizes: &HashMap<String, usize>,
) -> std::result::Result<usize, String> {
    match arg {
        ExprArg::Bytes(bytes) => Ok(bytes.len()),
        ExprArg::U64(_) => Err("u64 arg has no byte width".into()),
        ExprArg::Var(name) => sizes
            .get(name)
            .copied()
            .ok_or_else(|| format!("unknown variable: {name}")),
        ExprArg::Metadata(name) => sizes
            .get(name)
            .copied()
            .or_else(|| metadata_static_width(name))
            .ok_or_else(|| format!("metadata not implemented: {name}")),
        ExprArg::Expr(expr) => measure_expr(expr, sizes),
    }
}

fn measure_expr(expr: &Expr, sizes: &HashMap<String, usize>) -> std::result::Result<usize, String> {
    match expr.op.as_str() {
        "concat" => {
            let mut total = 0;
            for arg in &expr.args {
                total += measure_expr_arg(arg, sizes)?;
            }
            Ok(total)
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err("slice expects 3 args".into());
            }
            if let ExprArg::U64(length) = &expr.args[2] {
                return Ok(*length as usize);
            }
            Err("slice length must be u64".into())
        }
        "be16" | "le16" => Ok(2),
        "be32" | "le32" => Ok(4),
        "le64" => Ok(8),
        "pad" => {
            if expr.args.len() != 3 {
                return Err("pad expects 3 args".into());
            }
            if let ExprArg::U64(length) = &expr.args[1] {
                return Ok(*length as usize);
            }
            Err("pad length must be u64".into())
        }
        "truncate" => {
            if expr.args.len() != 2 {
                return Err("truncate expects 2 args".into());
            }
            if let ExprArg::U64(length) = &expr.args[1] {
                return Ok(*length as usize);
            }
            Err("truncate length must be u64".into())
        }
        other => Err(format!("expr size is not bytes for op: {other}")),
    }
}

fn measure_item(
    item: &CustomUdpItem,
    sizes: &mut HashMap<String, usize>,
) -> std::result::Result<usize, String> {
    let size = if item.rand > 0 {
        item.rand as usize
    } else if !item.packet.is_empty() {
        item.packet.len()
    } else if !item.var.is_empty() {
        sizes
            .get(&item.var)
            .copied()
            .ok_or_else(|| format!("unknown variable: {}", item.var))?
    } else if let Some(expr) = &item.expr {
        measure_expr(expr, sizes)?
    } else {
        0
    };
    if !item.save.is_empty() {
        sizes.insert(item.save.clone(), size);
    }
    Ok(size)
}

fn measure_items_with_fallback(
    items: &[CustomUdpItem],
    fallback: Option<&HashMap<String, usize>>,
) -> std::result::Result<usize, String> {
    let mut sizes = fallback.cloned().unwrap_or_default();
    let mut total = 0;
    for item in items {
        total += measure_item(item, &mut sizes)?;
    }
    Ok(total)
}

fn collect_saved_sizes(items: &[CustomUdpItem]) -> HashMap<String, usize> {
    let mut sizes = HashMap::new();
    for item in items {
        let mut scratch = sizes.clone();
        if let Ok(size) = measure_item(item, &mut scratch)
            && !item.save.is_empty()
        {
            sizes.insert(item.save.clone(), size);
        }
    }
    sizes
}

fn match_items(
    items: &[CustomUdpItem],
    data: &[u8],
    total_size: usize,
    initial: &HashMap<String, Vec<u8>>,
    metadata: &HashMap<String, EvalValue>,
) -> Option<HashMap<String, Vec<u8>>> {
    if data.len() < total_size {
        return None;
    }
    let mut ctx = EvalContext::new();
    ctx.vars = initial.clone();
    ctx.metadata = metadata.clone();
    let mut offset = 0usize;
    for item in items {
        let mut size_ctx = ctx.size_map();
        let length = measure_item(item, &mut size_ctx).ok()?;
        if data.len() - offset < length {
            return None;
        }
        let segment = &data[offset..offset + length];
        if item.rand > 0 {
            // random bytes need no validation
        } else if !item.packet.is_empty() {
            if item.packet.as_slice() != segment {
                return None;
            }
        } else if !item.var.is_empty() {
            let saved = ctx.vars.get(&item.var)?;
            if saved.as_slice() != segment {
                return None;
            }
        } else if let Some(expr) = &item.expr {
            let expected = evaluate_expr(expr, &mut ctx).ok()?.as_bytes().ok()?;
            if expected.as_slice() != segment {
                return None;
            }
        }
        if !item.save.is_empty() {
            ctx.vars.insert(item.save.clone(), segment.to_vec());
        }
        offset += length;
    }
    Some(ctx.vars)
}

struct CustomHeaderState {
    vars: HashMap<String, Vec<u8>>,
    expires_at: Instant,
}

struct CustomStateStore {
    ttl: Duration,
    entries: HashMap<String, CustomHeaderState>,
}

impl CustomStateStore {
    fn new() -> Self {
        Self {
            ttl: Duration::from_secs(5),
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: &str) -> Option<HashMap<String, Vec<u8>>> {
        if let Some(entry) = self.entries.get(key) {
            if Instant::now() > entry.expires_at {
                self.entries.remove(key);
                return None;
            }
            return Some(entry.vars.clone());
        }
        None
    }

    fn set(&mut self, key: String, vars: HashMap<String, Vec<u8>>) {
        self.entries.insert(
            key,
            CustomHeaderState {
                vars,
                expires_at: Instant::now() + self.ttl,
            },
        );
    }
}

fn addr_key(addr: Option<SocketAddr>, fallback: &xray_common::Destination) -> String {
    addr.map(|a| a.to_string())
        .unwrap_or_else(|| fallback.NetAddr())
}

// --- prefix mode ------------------------------------------------------------

struct CustomPrefixClient {
    inner: Box<dyn PacketConn>,
    config: CustomUdpConfig,
    merged: Vec<u8>,
    read: usize,
    state: CustomStateStore,
    vars: HashMap<String, Vec<u8>>,
}

struct CustomPrefixServer {
    inner: Box<dyn PacketConn>,
    config: CustomUdpConfig,
    merged: Vec<u8>,
    read: usize,
    state: CustomStateStore,
    vars: HashMap<String, Vec<u8>>,
}

fn wrap_custom_udp_client(
    conn: Box<dyn PacketConn>,
    settings: &Value,
) -> Result<Box<dyn PacketConn>> {
    let config = parse_custom_udp(settings)?;
    if config.mode == CustomUdpMode::Standalone {
        let client_saved = collect_saved_sizes(&config.client);
        let read = measure_items_with_fallback(&config.server, Some(&client_saved))
            .map_err(XrayError::Config)?;
        let read_size =
            measure_items_with_fallback(&config.client, None).map_err(XrayError::Config)?;
        return Ok(Box::new(CustomStandaloneClient {
            inner: conn,
            config,
            read,
            request_size: read_size,
            state: CustomStateStore::new(),
            pending: VecDeque::new(),
        }));
    }
    let client_saved = collect_saved_sizes(&config.client);
    let merged_size =
        measure_items_with_fallback(&config.client, None).map_err(XrayError::Config)?;
    let read = measure_items_with_fallback(&config.server, Some(&client_saved))
        .map_err(XrayError::Config)?;
    let merged = vec![0u8; merged_size];
    Ok(Box::new(CustomPrefixClient {
        inner: conn,
        config,
        merged,
        read,
        state: CustomStateStore::new(),
        vars: HashMap::new(),
    }))
}

fn wrap_custom_udp_server(
    conn: Box<dyn PacketConn>,
    settings: &Value,
) -> Result<Box<dyn PacketConn>> {
    let config = parse_custom_udp(settings)?;
    if config.mode == CustomUdpMode::Standalone {
        let read = measure_items_with_fallback(&config.client, None).map_err(XrayError::Config)?;
        return Ok(Box::new(CustomStandaloneServer {
            inner: conn,
            config,
            read,
            state: CustomStateStore::new(),
        }));
    }
    let client_saved = collect_saved_sizes(&config.client);
    let merged_size = measure_items_with_fallback(&config.server, Some(&client_saved))
        .map_err(XrayError::Config)?;
    let read = measure_items_with_fallback(&config.client, None).map_err(XrayError::Config)?;
    let merged = vec![0u8; merged_size];
    Ok(Box::new(CustomPrefixServer {
        inner: conn,
        config,
        merged,
        read,
        state: CustomStateStore::new(),
        vars: HashMap::new(),
    }))
}

#[async_trait::async_trait]
impl PacketConn for CustomPrefixClient {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let mut packet = self.inner.read_packet().await?;
            let key = addr_key(packet.source, &packet.destination);
            let initial = self.state.get(&key).unwrap_or_default();
            let payload = packet.payload.to_vec();
            if payload.len() < self.read {
                tracing::debug!(%key, "custom UDP header mismatch, dropping packet");
                continue;
            }
            let metadata = receive_metadata(&packet);
            let Some(vars) = match_items(
                &self.config.server,
                &payload,
                self.read,
                &initial,
                &metadata,
            ) else {
                tracing::debug!(%key, "custom UDP header mismatch, dropping packet");
                continue;
            };
            self.vars = vars.clone();
            self.state.set(key, vars);
            packet.payload = bytes::Bytes::copy_from_slice(&payload[self.read..]);
            return Ok(packet);
        }
    }

    async fn write_packet(&mut self, mut packet: UdpPacket) -> Result<()> {
        let key = addr_key(None, &packet.destination).to_string();
        let remote = packet.destination.socket_addr();
        let mut ctx = EvalContext::with_addrs(packet.source, remote);
        if let Some(vars) = self.state.get(&key) {
            ctx.vars = vars;
        } else if !self.vars.is_empty() {
            ctx.vars = self.vars.clone();
        }
        let evaluated = match evaluate_items(&self.config.client, &mut ctx) {
            Ok(value) => value,
            Err(error) => {
                tracing::debug!(%key, error = %error, "custom UDP header evaluation failed, dropping packet");
                return Ok(());
            }
        };
        if evaluated.len() != self.merged.len() || evaluated.len() + packet.payload.len() > 4096 {
            tracing::debug!(%key, "custom UDP header size mismatch, dropping packet");
            return Ok(());
        }
        self.state.set(key, ctx.vars);
        let mut wire = Vec::with_capacity(evaluated.len() + packet.payload.len());
        wire.extend_from_slice(&evaluated);
        wire.extend_from_slice(&packet.payload);
        packet.payload = bytes::Bytes::from(wire);
        self.inner.write_packet(packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

#[async_trait::async_trait]
impl PacketConn for CustomPrefixServer {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let mut packet = self.inner.read_packet().await?;
            let key = addr_key(packet.source, &packet.destination);
            let initial = self.state.get(&key).unwrap_or_default();
            let payload = packet.payload.to_vec();
            if payload.len() < self.read {
                tracing::debug!(%key, "custom UDP header mismatch, dropping packet");
                continue;
            }
            let metadata = receive_metadata(&packet);
            let Some(vars) = match_items(
                &self.config.client,
                &payload,
                self.read,
                &initial,
                &metadata,
            ) else {
                tracing::debug!(%key, "custom UDP header mismatch, dropping packet");
                continue;
            };
            self.vars = vars.clone();
            self.state.set(key, vars);
            packet.payload = bytes::Bytes::copy_from_slice(&payload[self.read..]);
            return Ok(packet);
        }
    }

    async fn write_packet(&mut self, mut packet: UdpPacket) -> Result<()> {
        let key = addr_key(None, &packet.destination).to_string();
        let remote = packet.destination.socket_addr();
        let mut ctx = EvalContext::with_addrs(packet.source, remote);
        if let Some(vars) = self.state.get(&key) {
            ctx.vars = vars;
        } else if !self.vars.is_empty() {
            ctx.vars = self.vars.clone();
        }
        let evaluated = match evaluate_items(&self.config.server, &mut ctx) {
            Ok(value) => value,
            Err(error) => {
                tracing::debug!(%key, error = %error, "custom UDP header evaluation failed, dropping packet");
                return Ok(());
            }
        };
        if evaluated.len() != self.merged.len() || evaluated.len() + packet.payload.len() > 4096 {
            tracing::debug!(%key, "custom UDP header size mismatch, dropping packet");
            return Ok(());
        }
        self.state.set(key, ctx.vars);
        let mut wire = Vec::with_capacity(evaluated.len() + packet.payload.len());
        wire.extend_from_slice(&evaluated);
        wire.extend_from_slice(&packet.payload);
        packet.payload = bytes::Bytes::from(wire);
        self.inner.write_packet(packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

// --- standalone mode --------------------------------------------------------

struct CustomStandaloneClient {
    inner: Box<dyn PacketConn>,
    config: CustomUdpConfig,
    read: usize,
    request_size: usize,
    state: CustomStateStore,
    pending: VecDeque<UdpPacket>,
}

struct CustomStandaloneServer {
    inner: Box<dyn PacketConn>,
    config: CustomUdpConfig,
    read: usize,
    state: CustomStateStore,
}

#[async_trait::async_trait]
impl PacketConn for CustomStandaloneClient {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if let Some(packet) = self.pending.pop_front() {
            return Ok(packet);
        }
        self.inner.read_packet().await
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        let key = addr_key(None, &packet.destination);
        if self.state.get(&key).is_none() {
            let remote = packet.destination.socket_addr();
            let mut ctx = EvalContext::with_addrs(packet.source, remote);
            let request =
                evaluate_items(&self.config.client, &mut ctx).map_err(XrayError::Protocol)?;
            if request.len() != self.request_size {
                return Err(XrayError::Protocol(
                    "custom UDP standalone request size mismatch".into(),
                ));
            }
            let waiter_vars = ctx.vars.clone();
            let request_packet = UdpPacket {
                payload: bytes::Bytes::from(request),
                source: packet.source,
                destination: packet.destination.clone(),
            };
            self.inner.write_packet(request_packet).await?;
            loop {
                let incoming = self.inner.read_packet().await?;
                let incoming_key = addr_key(incoming.source, &packet.destination);
                if incoming_key == key && incoming.payload.len() == self.read {
                    let metadata = receive_metadata(&incoming);
                    if let Some(vars) = match_items(
                        &self.config.server,
                        &incoming.payload,
                        self.read,
                        &waiter_vars,
                        &metadata,
                    ) {
                        self.state.set(key.clone(), vars);
                        break;
                    }
                }
                self.pending.push_back(incoming);
            }
        }
        self.inner.write_packet(packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

#[async_trait::async_trait]
impl PacketConn for CustomStandaloneServer {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let mut packet = self.inner.read_packet().await?;
            let key = addr_key(packet.source, &packet.destination);
            let metadata = receive_metadata(&packet);
            if packet.payload.len() == self.read
                && let Some(vars) = match_items(
                    &self.config.client,
                    &packet.payload,
                    self.read,
                    &HashMap::new(),
                    &metadata,
                )
            {
                let destination_addr = packet.destination.socket_addr();
                let remote = packet.source.or(destination_addr);
                let local = if packet.source.is_some() {
                    destination_addr
                } else {
                    None
                };
                let mut ctx = EvalContext::with_addrs(local, remote);
                ctx.vars = vars.clone();
                let response =
                    evaluate_items(&self.config.server, &mut ctx).map_err(XrayError::Protocol)?;
                let destination = packet
                    .source
                    .map(|addr| xray_common::Destination {
                        Network: xray_common::Network::UDP,
                        Address: addr.ip().into(),
                        Port: addr.port(),
                    })
                    .unwrap_or_else(|| packet.destination.clone());
                let _ = self
                    .inner
                    .write_packet(UdpPacket {
                        payload: bytes::Bytes::from(response),
                        source: None,
                        destination,
                    })
                    .await;
                self.state.set(key, ctx.vars);
                continue;
            }
            // Server standalone WriteTo is raw pass-through; the payload is
            // returned untouched when it is not a handshake.
            let _ = &mut packet;
            return Ok(packet);
        }
    }

    async fn write_packet(&mut self, packet: UdpPacket) -> Result<()> {
        self.inner.write_packet(packet).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    struct Mock {
        rx: mpsc::UnboundedReceiver<UdpPacket>,
        tx: mpsc::UnboundedSender<UdpPacket>,
    }

    impl Mock {
        fn pair() -> (
            Box<dyn PacketConn>,
            mpsc::UnboundedSender<UdpPacket>,
            mpsc::UnboundedReceiver<UdpPacket>,
        ) {
            let (in_tx, in_rx) = mpsc::unbounded_channel();
            let (out_tx, out_rx) = mpsc::unbounded_channel();
            (
                Box::new(Mock {
                    rx: in_rx,
                    tx: out_tx,
                }),
                in_tx,
                out_rx,
            )
        }
    }

    #[async_trait::async_trait]
    impl PacketConn for Mock {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            self.rx.recv().await.ok_or(XrayError::Closed)
        }

        async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
            self.tx.send(pkt).map_err(|_| XrayError::Closed)
        }
    }

    fn dest(port: u16) -> xray_common::Destination {
        xray_common::Destination {
            Network: xray_common::Network::UDP,
            Address: "127.0.0.1".parse().unwrap(),
            Port: port,
        }
    }

    #[test]
    fn validates_kinds_and_ordering() {
        let masks = vec![Mask {
            Type: "salamander".into(),
            Settings: serde_json::json!({"password": "1234"}),
        }];
        assert!(ValidateUdpMasks(&masks).is_ok());

        let bad = vec![Mask {
            Type: "salamander".into(),
            Settings: serde_json::json!({"password": "12"}),
        }];
        assert!(ValidateUdpMasks(&bad).is_err());

        let unknown = vec![Mask {
            Type: "nope".into(),
            Settings: serde_json::json!({}),
        }];
        assert!(ValidateUdpMasks(&unknown).is_err());

        // udphop is dial-only and must be innermost (last in config order).
        let misplaced = vec![
            Mask {
                Type: "udphop".into(),
                Settings: serde_json::json!({"mode": "intervalLocal"}),
            },
            Mask {
                Type: "salamander".into(),
                Settings: serde_json::json!({"password": "1234"}),
            },
        ];
        let (inner, _inject, _out) = Mock::pair();
        assert!(ApplyUdpClient(inner, &misplaced).is_err());
    }

    #[tokio::test]
    async fn custom_prefix_roundtrip_with_random_and_transform() {
        let settings = serde_json::json!({
            "mode": "prefix",
            "client": [
                {"packet": [0xAA, 0xBB]},
                {"rand": 2, "randRange": "16-32"}
            ],
            "server": [{"packet": [0xCC]}]
        });
        let (client_inner, client_inject, mut client_out) = Mock::pair();
        let (server_inner, server_inject, mut server_out) = Mock::pair();
        let mut client = wrap_custom_udp_client(client_inner, &settings).unwrap();
        let mut server = wrap_custom_udp_server(server_inner, &settings).unwrap();

        client
            .write_packet(UdpPacket {
                payload: bytes::Bytes::from_static(b"hello"),
                source: None,
                destination: dest(1),
            })
            .await
            .unwrap();
        let wire = client_out.recv().await.unwrap();
        assert_eq!(&wire.payload[..2], &[0xAA, 0xBB]);
        assert!((16..=32).contains(&wire.payload[2]));
        assert_eq!(&wire.payload[4..], b"hello");
        server_inject
            .send(UdpPacket {
                payload: wire.payload,
                source: None,
                destination: dest(2),
            })
            .unwrap();
        let plain = server.read_packet().await.unwrap();
        assert_eq!(&plain.payload[..], b"hello");

        server
            .write_packet(UdpPacket {
                payload: bytes::Bytes::from_static(b"world"),
                source: None,
                destination: dest(1),
            })
            .await
            .unwrap();
        let reply = server_out.recv().await.unwrap();
        assert_eq!(&reply.payload[..], b"\xCCworld");
        client_inject
            .send(UdpPacket {
                payload: reply.payload,
                source: None,
                destination: dest(2),
            })
            .unwrap();
        let reply = client.read_packet().await.unwrap();
        assert_eq!(&reply.payload[..], b"world");
        drop((client_inject, server_inject));
    }

    #[tokio::test]
    async fn custom_standalone_handshake_then_raw_payload() {
        let settings = serde_json::json!({
            "mode": "standalone",
            "client": [
                {"packet": [0xAA]},
                {"rand": 2, "capture": "txid"}
            ],
            "server": [
                {"packet": [0xBB]},
                {"reuse": "txid"}
            ]
        });
        let (client_inner, client_inject, mut client_out) = Mock::pair();
        let (server_inner, server_inject, mut server_out) = Mock::pair();
        let mut client = wrap_custom_udp_client(client_inner, &settings).unwrap();
        let mut server = wrap_custom_udp_server(server_inner, &settings).unwrap();

        let server_task = tokio::spawn(async move { server.read_packet().await });
        let write = tokio::spawn(async move {
            client
                .write_packet(UdpPacket {
                    payload: bytes::Bytes::from_static(b"payload"),
                    source: None,
                    destination: dest(1),
                })
                .await
        });
        let handshake = client_out.recv().await.unwrap();
        assert_eq!(handshake.payload.len(), 3);
        assert_eq!(handshake.payload[0], 0xAA);
        let txid = handshake.payload[1..3].to_vec();
        server_inject
            .send(UdpPacket {
                payload: handshake.payload,
                source: Some("127.0.0.1:9".parse().unwrap()),
                destination: dest(2),
            })
            .unwrap();
        let response = server_out.recv().await.unwrap();
        assert_eq!(response.payload[0], 0xBB);
        assert_eq!(&response.payload[1..], &txid[..]);
        client_inject
            .send(UdpPacket {
                payload: response.payload,
                source: None,
                destination: dest(2),
            })
            .unwrap();
        write.await.unwrap().unwrap();
        let payload = client_out.recv().await.unwrap();
        assert_eq!(&payload.payload[..], b"payload");
        server_inject
            .send(UdpPacket {
                payload: bytes::Bytes::from_static(b"payload"),
                source: Some("127.0.0.1:9".parse().unwrap()),
                destination: dest(2),
            })
            .unwrap();
        let raw = server_task.await.unwrap().unwrap();
        assert_eq!(&raw.payload[..], b"payload");
    }

    #[tokio::test]
    async fn filter_drops_blocked_sources_and_mkcp_legacy_validates() {
        let settings = serde_json::json!({
            "blockedSourceIPs": ["203.0.113.0/24"],
            "allowedSourceIPs": ["192.0.2.0/24", "203.0.113.0/24"]
        });
        assert!(validate_filter(&settings).is_ok());
        let (inner, inject, mut out) = Mock::pair();
        let mut server = wrap_udp_filter_server(inner, &settings).unwrap();
        inject
            .send(UdpPacket {
                payload: bytes::Bytes::from_static(b"blocked"),
                source: Some("203.0.113.5:1000".parse().unwrap()),
                destination: dest(1),
            })
            .unwrap();
        inject
            .send(UdpPacket {
                payload: bytes::Bytes::from_static(b"allowed"),
                source: Some("192.0.2.5:1000".parse().unwrap()),
                destination: dest(1),
            })
            .unwrap();
        let packet = server.read_packet().await.unwrap();
        assert_eq!(&packet.payload[..], b"allowed");
        assert!(out.try_recv().is_err());

        // Client side filter is a validation-only no-op.
        let (inner2, _inject2, _out2) = Mock::pair();
        let mut client = wrap_client(
            inner2,
            &Mask {
                Type: "filter".into(),
                Settings: settings,
            },
        )
        .unwrap();
        client.close().await.unwrap();

        assert!(validate_mkcp_legacy(&serde_json::json!({})).is_ok());
        assert!(validate_mkcp_legacy(&serde_json::json!({"header": "dns"})).is_ok());
        assert!(validate_mkcp_legacy(&serde_json::json!({"header": "bogus"})).is_err());
        assert!(validate_mkcp_legacy(&serde_json::json!({"value": 123})).is_err());
    }

    #[test]
    fn custom_transform_evaluator_matches_upstream_ops() {
        let expr = parse_custom_transform(&serde_json::json!({
            "op": "be16",
            "args": [{
                "transform": {
                    "op": "xor16",
                    "args": [{"metadata": "src_port_u16"}, {"u64": 0x2112}]
                }
            }]
        }))
        .unwrap();
        let mut ctx = EvalContext::with_addrs(None, Some("127.0.0.1:12345".parse().unwrap()));
        let value = evaluate_expr(&expr, &mut ctx).unwrap().as_bytes().unwrap();
        let expected = (12345u16 ^ 0x2112).to_be_bytes();
        assert_eq!(value, expected);
    }

    #[test]
    fn custom_metadata_evaluates_and_measures_alias_fields() {
        let local: SocketAddr = "10.0.0.1:3478".parse().unwrap();
        let remote: SocketAddr = "203.0.113.9:54321".parse().unwrap();
        let mut ctx = EvalContext::with_addrs(Some(local), Some(remote));
        let concat = Expr {
            op: "concat".into(),
            args: vec![
                ExprArg::Expr(Box::new(Expr {
                    op: "be16".into(),
                    args: vec![ExprArg::Metadata("src_port_u16".into())],
                })),
                ExprArg::Expr(Box::new(Expr {
                    op: "be32".into(),
                    args: vec![ExprArg::Metadata("dst_ip4_u32".into())],
                })),
                ExprArg::Metadata("local_ip".into()),
            ],
        };
        let out = evaluate_expr(&concat, &mut ctx)
            .unwrap()
            .as_bytes()
            .unwrap();
        assert_eq!(out, vec![0xD4, 0x31, 10, 0, 0, 1, 10, 0, 0, 1]);
        let sizes = ctx.size_map();
        assert_eq!(
            measure_expr_arg(&ExprArg::Metadata("src_port_u16".into()), &sizes),
            Ok(2)
        );
        assert_eq!(
            measure_expr_arg(&ExprArg::Metadata("local_port".into()), &sizes),
            Ok(2)
        );
        assert_eq!(
            measure_expr_arg(&ExprArg::Metadata("local_ip".into()), &sizes),
            Ok(4)
        );
        assert_eq!(
            measure_expr_arg(&ExprArg::Metadata("remote_addr".into()), &sizes),
            Ok(6)
        );
        let empty = HashMap::new();
        assert_eq!(
            measure_expr_arg(&ExprArg::Metadata("dst_port_u16".into()), &empty),
            Ok(2)
        );
        assert_eq!(
            measure_expr_arg(&ExprArg::Metadata("remote_ip4_u32".into()), &empty),
            Ok(4)
        );
        assert!(measure_expr_arg(&ExprArg::Metadata("nope".into()), &empty).is_err());
    }
}
