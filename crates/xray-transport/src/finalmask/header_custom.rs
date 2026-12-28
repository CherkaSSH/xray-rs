//! Custom header TCP mask (`header-custom`).

#![allow(non_snake_case)]
//!
//! Matches the `v26.12.22` DSL: an ordered sequence of client/server items
//! that emit fixed packets, random byte runs or evaluated expressions, and
//! capture values that later items can reuse. The expression evaluator is a
//! direct port of `transport/internet/finalmask/header/custom/evaluator.go`.

use base64::Engine;
use rand::RngCore;
use serde_json::Value;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};

type EvalResult<T> = std::result::Result<T, String>;

#[derive(Clone, Debug)]
enum ExprArg {
    Bytes(Vec<u8>),
    U64(u64),
    Var(String),
    Metadata(String),
    Expr(Box<Expr>),
}

#[derive(Clone, Debug)]
struct Expr {
    op: String,
    args: Vec<ExprArg>,
}

#[derive(Clone, Debug)]
struct TcpItem {
    delay_min: i64,
    delay_max: i64,
    rand: i32,
    rand_min: i32,
    rand_max: i32,
    packet: Vec<u8>,
    save: String,
    var: String,
    expr: Option<Expr>,
}

#[derive(Clone, Debug, Default)]
struct TcpSequence {
    sequence: Vec<TcpItem>,
}

#[derive(Clone, Debug, Default)]
struct TcpConfig {
    clients: Vec<TcpSequence>,
    servers: Vec<TcpSequence>,
    errors: Vec<TcpSequence>,
}

fn config_err(msg: impl Into<String>) -> XrayError {
    XrayError::Config(msg.into())
}

fn parse_range_i32(value: Option<&Value>) -> Result<(i32, i32)> {
    let (mut from, mut to) = match value {
        None | Some(Value::Null) => (0, 0),
        Some(Value::Number(n)) => {
            let v = n
                .as_i64()
                .ok_or_else(|| config_err("invalid integer range"))?;
            let v = i32::try_from(v).map_err(|_| config_err("invalid integer range"))?;
            (v, v)
        }
        Some(Value::String(s)) => {
            let (a, b) = parse_range_string(s)?;
            (
                i32::try_from(a).map_err(|_| config_err("invalid integer range"))?,
                i32::try_from(b).map_err(|_| config_err("invalid integer range"))?,
            )
        }
        Some(_) => return Err(config_err("invalid integer range")),
    };
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    Ok((from, to))
}

fn split_from_second_dash(s: &str) -> Vec<String> {
    let parts: Vec<&str> = s.splitn(3, '-').collect();
    if parts.len() < 3 {
        vec![s.to_owned()]
    } else {
        vec![format!("{}-{}", parts[0], parts[1]), parts[2].to_owned()]
    }
}

fn parse_range_string(s: &str) -> Result<(i64, i64)> {
    if let Ok(v) = s.parse::<i64>() {
        return Ok((v, v));
    }
    if s.is_empty() {
        return Ok((0, 0));
    }
    let pair = if s.starts_with('-') {
        split_from_second_dash(s)
    } else {
        s.splitn(2, '-').map(str::to_owned).collect()
    };
    if pair.len() == 2
        && let (Ok(a), Ok(b)) = (pair[0].parse::<i64>(), pair[1].parse::<i64>())
    {
        return Ok((a, b));
    }
    Err(config_err(format!("invalid range string: {s}")))
}

fn parse_byte_slice(raw: Option<&Value>, typ: &str) -> Result<Vec<u8>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.is_null() {
        return Ok(Vec::new());
    }
    match typ.to_ascii_lowercase().as_str() {
        "" | "array" => {
            let items = raw
                .as_array()
                .ok_or_else(|| config_err("invalid packet byte array"))?;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let n = item
                    .as_u64()
                    .ok_or_else(|| config_err("invalid packet byte array"))?;
                out.push(u8::try_from(n).map_err(|_| config_err("invalid packet byte array"))?);
            }
            Ok(out)
        }
        "str" => raw
            .as_str()
            .map(|s| s.as_bytes().to_vec())
            .ok_or_else(|| config_err("invalid packet string")),
        "hex" => {
            let s = raw
                .as_str()
                .ok_or_else(|| config_err("invalid packet hex"))?;
            hex::decode(s).map_err(|e| config_err(format!("invalid packet hex: {e}")))
        }
        "base64" => {
            let s = raw
                .as_str()
                .ok_or_else(|| config_err("invalid packet base64"))?;
            base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(|e| config_err(format!("invalid packet base64: {e}")))
        }
        _ => Err(config_err("unknown type")),
    }
}

fn valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_var_name(name: &str) -> Result<()> {
    if name.is_empty() || valid_var_name(name) {
        Ok(())
    } else {
        Err(config_err("invalid variable name"))
    }
}

fn parse_u64_arg(value: &Value) -> Result<u64> {
    let n = value
        .as_u64()
        .ok_or_else(|| config_err("transform arg u64 must be a non-negative integer"))?;
    Ok(n)
}

fn build_transform(value: Option<&Value>) -> Result<Option<Expr>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    let obj = value
        .as_object()
        .ok_or_else(|| config_err("transform must be an object"))?;
    let op = match obj.get("op") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err(config_err("invalid transform op")),
    };
    if op.is_empty() {
        return Err(config_err("transform op is required"));
    }
    let raw_args = obj
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| config_err("transform args are required"))?;
    if raw_args.is_empty() {
        return Err(config_err("transform args are required"));
    }
    let mut args = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        args.push(build_transform_arg(arg)?);
    }
    Ok(Some(Expr { op, args }))
}

fn build_transform_arg(arg: &Value) -> Result<ExprArg> {
    let obj = arg
        .as_object()
        .ok_or_else(|| config_err("transform arg must be an object"))?;
    let has_bytes = obj.contains_key("bytes");
    let has_u64 = obj.get("u64").is_some_and(|v| !v.is_null());
    let reuse = opt_str(obj, "reuse")?;
    let metadata = opt_str(obj, "metadata")?;
    let transform = obj.get("transform").filter(|v| !v.is_null());
    let kind_count = usize::from(has_bytes)
        + usize::from(has_u64)
        + usize::from(!reuse.is_empty())
        + usize::from(!metadata.is_empty())
        + usize::from(transform.is_some());
    if kind_count != 1 {
        return Err(config_err("transform arg must set exactly one value"));
    }
    if has_bytes {
        let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let bytes = parse_byte_slice(obj.get("bytes"), typ)?;
        return Ok(ExprArg::Bytes(bytes));
    }
    if has_u64 {
        return Ok(ExprArg::U64(parse_u64_arg(
            obj.get("u64").expect("checked presence"),
        )?));
    }
    if !reuse.is_empty() {
        return Ok(ExprArg::Var(reuse));
    }
    if !metadata.is_empty() {
        return Ok(ExprArg::Metadata(metadata));
    }
    if let Some(transform) = transform {
        let expr = build_transform(Some(transform))?
            .ok_or_else(|| config_err("transform arg is empty"))?;
        return Ok(ExprArg::Expr(Box::new(expr)));
    }
    Err(config_err("transform arg must set exactly one value"))
}

fn opt_str(obj: &serde_json::Map<String, Value>, key: &str) -> Result<String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(_) => Err(config_err(format!("invalid header-custom {key}"))),
    }
}

fn parse_tcp_item(value: &Value) -> Result<TcpItem> {
    let obj = value
        .as_object()
        .ok_or_else(|| config_err("header-custom item must be an object"))?;
    let (delay_min, delay_max) = parse_range_i32(obj.get("delay"))?;
    let rand = match obj.get("rand") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| config_err("invalid rand"))?,
    };
    let (rand_min, rand_max) = match obj.get("randRange") {
        None | Some(Value::Null) => (0, 255),
        Some(v) => parse_range_i32(Some(v))?,
    };
    let capture = opt_str(obj, "capture")?;
    let typ = opt_str(obj, "type")?;
    let reuse = opt_str(obj, "reuse")?;
    let transform = obj.get("transform").filter(|v| !v.is_null());
    let raw_packet = obj.get("packet");
    let has_packet = raw_packet.is_some();

    validate_var_name(&capture)?;
    validate_var_name(&reuse)?;
    let kind_count = usize::from(has_packet)
        + usize::from(rand > 0)
        + usize::from(!reuse.is_empty())
        + usize::from(transform.is_some());
    if kind_count > 1 {
        return Err(config_err("exactly one item kind must be set"));
    }
    if kind_count == 0 && !capture.is_empty() {
        return Err(config_err("exactly one item kind must be set"));
    }
    if rand_min < 0 || rand_max > 255 {
        return Err(config_err("invalid randRange"));
    }
    let packet = parse_byte_slice(raw_packet, &typ)?;
    let expr = build_transform(transform)?;
    Ok(TcpItem {
        delay_min: i64::from(delay_min),
        delay_max: i64::from(delay_max),
        rand,
        rand_min,
        rand_max,
        packet,
        save: capture,
        var: reuse,
        expr,
    })
}

fn parse_sequences(value: Option<&Value>, key: &str) -> Result<Vec<TcpSequence>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let list = value
        .as_array()
        .ok_or_else(|| config_err(format!("invalid header-custom {key}")))?;
    let mut sequences = Vec::with_capacity(list.len());
    for seq in list {
        let items = seq
            .as_array()
            .ok_or_else(|| config_err(format!("invalid header-custom {key} sequence")))?;
        let mut sequence = Vec::with_capacity(items.len());
        for item in items {
            sequence.push(parse_tcp_item(item)?);
        }
        sequences.push(TcpSequence { sequence });
    }
    Ok(sequences)
}

fn parse_config(settings: &Value) -> Result<TcpConfig> {
    let empty = Value::Object(Default::default());
    let settings = if settings.is_null() { &empty } else { settings };
    if !settings.is_object() {
        return Err(config_err("invalid finalmask header-custom settings"));
    }
    Ok(TcpConfig {
        clients: parse_sequences(settings.get("clients"), "clients")?,
        servers: parse_sequences(settings.get("servers"), "servers")?,
        errors: parse_sequences(settings.get("errors"), "errors")?,
    })
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum EvalValue {
    Bytes(Vec<u8>),
    U64(u64),
}

impl EvalValue {
    fn into_bytes(self) -> EvalResult<Vec<u8>> {
        match self {
            EvalValue::Bytes(bytes) => Ok(bytes),
            EvalValue::U64(_) => Err("expr value is not bytes".into()),
        }
    }

    fn as_u64(&self) -> EvalResult<u64> {
        match self {
            EvalValue::U64(v) => Ok(*v),
            EvalValue::Bytes(_) => Err("expr value is not u64".into()),
        }
    }
}

#[derive(Clone, Debug, Default)]
struct EvalContext {
    vars: HashMap<String, Vec<u8>>,
    metadata: HashMap<String, EvalValue>,
}

impl EvalContext {
    fn new() -> Self {
        Self::default()
    }

    fn with_addrs(local: Option<SocketAddr>, remote: Option<SocketAddr>) -> Self {
        let mut ctx = Self::new();
        if let Some(local) = local {
            load_ip_port_metadata(&mut ctx.metadata, "local", local);
        }
        if let Some(remote) = remote {
            load_ip_port_metadata(&mut ctx.metadata, "remote", remote);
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
        let ip_value = u64::from(u32::from_be_bytes(v4.octets()));
        dst.insert(format!("{prefix}_ip4_u32"), EvalValue::U64(ip_value));
        if let Some(alias) = alias {
            dst.insert(format!("{alias}_ip4_u32"), EvalValue::U64(ip_value));
        }
    }
}

fn rand_bytes_between(buf: &mut [u8], from: i32, to: i32) {
    rand::thread_rng().fill_bytes(buf);
    let mut from = from as u8;
    let mut to = to as u8;
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    if to.wrapping_sub(from) == 255 {
        return;
    }
    let span = u16::from(to) - u16::from(from) + 1;
    for b in buf {
        *b = from + (*b % span as u8);
    }
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (mut from, mut to) = (from, to);
    if from > to {
        std::mem::swap(&mut from, &mut to);
    }
    let d = to - from;
    if d == 0 || d == 1 {
        return from;
    }
    rand::thread_rng().gen_range(from..to)
}

use rand::Rng;

fn evaluate_expr_arg(arg: &ExprArg, ctx: &EvalContext) -> EvalResult<EvalValue> {
    match arg {
        ExprArg::Bytes(b) => Ok(EvalValue::Bytes(b.clone())),
        ExprArg::U64(v) => Ok(EvalValue::U64(*v)),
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

fn evaluate_expr(expr: &Expr, ctx: &EvalContext) -> EvalResult<EvalValue> {
    match expr.op.as_str() {
        "concat" => {
            let mut out = Vec::new();
            for arg in &expr.args {
                let value = evaluate_expr_arg(arg, ctx)?;
                out.extend_from_slice(&value.into_bytes()?);
            }
            Ok(EvalValue::Bytes(out))
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err("slice expects 3 args".into());
            }
            let source = evaluate_expr_arg(&expr.args[0], ctx)?.into_bytes()?;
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
        "xor16" => evaluate_xor(&expr.args, 0xFFFF, 2, ctx),
        "xor32" => evaluate_xor(&expr.args, 0xFFFF_FFFF, 4, ctx),
        "be16" => evaluate_pack(&expr.args, "be16", 2, true, ctx),
        "be32" => evaluate_pack(&expr.args, "be32", 4, true, ctx),
        "le16" => evaluate_pack(&expr.args, "le16", 2, false, ctx),
        "le32" => evaluate_pack(&expr.args, "le32", 4, false, ctx),
        "le64" => evaluate_pack(&expr.args, "le64", 8, false, ctx),
        "pad" => evaluate_pad(&expr.args, ctx),
        "truncate" => evaluate_truncate(&expr.args, ctx),
        "add" => evaluate_binary_u64_op(&expr.args, "add", ctx, |left, right| {
            left.checked_add(right)
                .ok_or_else(|| "add overflow".to_string())
        }),
        "sub" => evaluate_binary_u64_op(&expr.args, "sub", ctx, |left, right| {
            left.checked_sub(right)
                .ok_or_else(|| "sub underflow".to_string())
        }),
        "and" => evaluate_binary_u64_op(&expr.args, "and", ctx, |l, r| Ok(l & r)),
        "or" => evaluate_binary_u64_op(&expr.args, "or", ctx, |l, r| Ok(l | r)),
        "shl" => evaluate_shift(&expr.args, "shl", ctx, |value, shift| {
            if shift >= 64 {
                return Err("shift out of range".into());
            }
            if value > (u64::MAX >> shift) {
                return Err("shl overflow".into());
            }
            Ok(value << shift)
        }),
        "shr" => evaluate_shift(&expr.args, "shr", ctx, |value, shift| {
            if shift >= 64 {
                return Err("shift out of range".into());
            }
            Ok(value >> shift)
        }),
        other => Err(format!("unsupported expr op: {other}")),
    }
}

fn evaluate_pack(
    args: &[ExprArg],
    name: &str,
    width: usize,
    big_endian: bool,
    ctx: &EvalContext,
) -> EvalResult<EvalValue> {
    if args.len() != 1 {
        return Err(format!("{name} expects 1 arg"));
    }
    let value = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    match width {
        2 => {
            if value > 0xFFFF {
                return Err(format!("{name} overflow"));
            }
            let v = value as u16;
            let out = if big_endian {
                v.to_be_bytes().to_vec()
            } else {
                v.to_le_bytes().to_vec()
            };
            Ok(EvalValue::Bytes(out))
        }
        4 => {
            if value > 0xFFFF_FFFF {
                return Err(format!("{name} overflow"));
            }
            let v = value as u32;
            let out = if big_endian {
                v.to_be_bytes().to_vec()
            } else {
                v.to_le_bytes().to_vec()
            };
            Ok(EvalValue::Bytes(out))
        }
        8 => {
            let out = if big_endian {
                value.to_be_bytes().to_vec()
            } else {
                value.to_le_bytes().to_vec()
            };
            Ok(EvalValue::Bytes(out))
        }
        _ => Err("unsupported pack width".into()),
    }
}

fn evaluate_pad(args: &[ExprArg], ctx: &EvalContext) -> EvalResult<EvalValue> {
    if args.len() != 3 {
        return Err("pad expects 3 args".into());
    }
    let source = evaluate_expr_arg(&args[0], ctx)?.into_bytes()?;
    let target = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    let fill = evaluate_expr_arg(&args[2], ctx)?.into_bytes()?;
    if fill.is_empty() {
        return Err("pad fill must not be empty".into());
    }
    if target < source.len() as u64 {
        return Err("pad target shorter than source".into());
    }
    let mut out = source;
    while (out.len() as u64) < target {
        let remaining = (target - out.len() as u64) as usize;
        if remaining >= fill.len() {
            out.extend_from_slice(&fill);
        } else {
            out.extend_from_slice(&fill[..remaining]);
        }
    }
    Ok(EvalValue::Bytes(out))
}

fn evaluate_truncate(args: &[ExprArg], ctx: &EvalContext) -> EvalResult<EvalValue> {
    if args.len() != 2 {
        return Err("truncate expects 2 args".into());
    }
    let source = evaluate_expr_arg(&args[0], ctx)?.into_bytes()?;
    let length = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    if length > source.len() as u64 {
        return Err("truncate out of bounds".into());
    }
    Ok(EvalValue::Bytes(source[..length as usize].to_vec()))
}

fn evaluate_binary_u64_op<F>(
    args: &[ExprArg],
    name: &str,
    ctx: &EvalContext,
    op: F,
) -> EvalResult<EvalValue>
where
    F: FnOnce(u64, u64) -> EvalResult<u64>,
{
    if args.len() != 2 {
        return Err(format!("{name} expects 2 args"));
    }
    let left = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let right = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    Ok(EvalValue::U64(op(left, right)?))
}

fn evaluate_shift<F>(
    args: &[ExprArg],
    name: &str,
    ctx: &EvalContext,
    op: F,
) -> EvalResult<EvalValue>
where
    F: FnOnce(u64, u32) -> EvalResult<u64>,
{
    if args.len() != 2 {
        return Err(format!("{name} expects 2 args"));
    }
    let value = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let shift = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    if shift >= 64 {
        return Err("shift out of range".into());
    }
    Ok(EvalValue::U64(op(value, shift as u32)?))
}

fn evaluate_xor(
    args: &[ExprArg],
    mask: u64,
    width: usize,
    ctx: &EvalContext,
) -> EvalResult<EvalValue> {
    if args.len() != 2 {
        return Err("xor expects 2 args".into());
    }
    let left = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let right = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    if width == 2 && (left > 0xFFFF || right > 0xFFFF) {
        return Err("xor16 overflow".into());
    }
    if width == 4 && (left > 0xFFFF_FFFF || right > 0xFFFF_FFFF) {
        return Err("xor32 overflow".into());
    }
    Ok(EvalValue::U64((left ^ right) & mask))
}

fn measure_expr_arg(arg: &ExprArg, size_ctx: &HashMap<String, usize>) -> EvalResult<usize> {
    match arg {
        ExprArg::Bytes(b) => Ok(b.len()),
        ExprArg::U64(_) => Err("u64 arg has no byte width".into()),
        ExprArg::Var(name) => size_ctx
            .get(name)
            .copied()
            .ok_or_else(|| format!("unknown variable: {name}")),
        ExprArg::Metadata(name) => size_ctx
            .get(name)
            .copied()
            .or_else(|| metadata_static_width(name))
            .ok_or_else(|| format!("metadata not implemented: {name}")),
        ExprArg::Expr(expr) => measure_expr(expr, size_ctx),
    }
}

fn measure_expr(expr: &Expr, size_ctx: &HashMap<String, usize>) -> EvalResult<usize> {
    match expr.op.as_str() {
        "concat" => {
            let mut total = 0usize;
            for arg in &expr.args {
                total += measure_expr_arg(arg, size_ctx)?;
            }
            Ok(total)
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err("slice expects 3 args".into());
            }
            match &expr.args[2] {
                ExprArg::U64(v) => Ok(*v as usize),
                _ => Err("slice length must be u64".into()),
            }
        }
        "be16" | "le16" => Ok(2),
        "be32" | "le32" => Ok(4),
        "le64" => Ok(8),
        "pad" => {
            if expr.args.len() != 3 {
                return Err("pad expects 3 args".into());
            }
            match &expr.args[1] {
                ExprArg::U64(v) => Ok(*v as usize),
                _ => Err("pad length must be u64".into()),
            }
        }
        "truncate" => {
            if expr.args.len() != 2 {
                return Err("truncate expects 2 args".into());
            }
            match &expr.args[1] {
                ExprArg::U64(v) => Ok(*v as usize),
                _ => Err("truncate length must be u64".into()),
            }
        }
        other => Err(format!("expr size is not bytes for op: {other}")),
    }
}

fn measure_item(
    rand_len: i32,
    packet: &[u8],
    save: &str,
    var_name: &str,
    expr: Option<&Expr>,
    size_ctx: &mut HashMap<String, usize>,
) -> EvalResult<usize> {
    let size = if rand_len > 0 {
        rand_len as usize
    } else if !packet.is_empty() {
        packet.len()
    } else if !var_name.is_empty() {
        *size_ctx
            .get(var_name)
            .ok_or_else(|| format!("unknown variable: {var_name}"))?
    } else if let Some(expr) = expr {
        measure_expr(expr, size_ctx)?
    } else {
        0
    };
    if !save.is_empty() {
        size_ctx.insert(save.to_owned(), size);
    }
    Ok(size)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_item(
    rand_len: i32,
    rand_min: i32,
    rand_max: i32,
    packet: &[u8],
    save: &str,
    var_name: &str,
    expr: Option<&Expr>,
    ctx: &mut EvalContext,
) -> EvalResult<Vec<u8>> {
    let value = if rand_len > 0 {
        let mut buf = vec![0u8; rand_len as usize];
        rand_bytes_between(&mut buf, rand_min, rand_max);
        buf
    } else if !packet.is_empty() {
        packet.to_vec()
    } else if !var_name.is_empty() {
        ctx.vars
            .get(var_name)
            .cloned()
            .ok_or_else(|| format!("unknown variable: {var_name}"))?
    } else if let Some(expr) = expr {
        evaluate_expr(expr, ctx)?.into_bytes()?
    } else {
        Vec::new()
    };
    if !save.is_empty() {
        ctx.vars.insert(save.to_owned(), value.clone());
    }
    Ok(value)
}

#[cfg(test)]
fn evaluate_sequence(sequence: &TcpSequence, ctx: &mut EvalContext) -> EvalResult<Vec<u8>> {
    let mut out = Vec::new();
    for item in &sequence.sequence {
        let value = evaluate_item(
            item.rand,
            item.rand_min,
            item.rand_max,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            ctx,
        )?;
        out.extend_from_slice(&value);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Runtime handshake
// ---------------------------------------------------------------------------

async fn write_sequence(
    stream: &mut BoxedStream,
    sequence: &TcpSequence,
    ctx: &mut EvalContext,
) -> bool {
    let mut merged = Vec::new();
    for item in &sequence.sequence {
        if item.delay_max > 0 {
            if !merged.is_empty() {
                if stream.write_all(&merged).await.is_err() || stream.flush().await.is_err() {
                    return false;
                }
                merged.clear();
            }
            let ms = rand_between(item.delay_min, item.delay_max).max(0) as u64;
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
        let Ok(value) = evaluate_item(
            item.rand,
            item.rand_min,
            item.rand_max,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            ctx,
        ) else {
            return false;
        };
        merged.extend_from_slice(&value);
    }
    merged.is_empty()
        || (stream.write_all(&merged).await.is_ok() && stream.flush().await.is_ok())
}

async fn read_sequence(
    stream: &mut BoxedStream,
    sequence: &TcpSequence,
    ctx: &mut EvalContext,
) -> bool {
    for item in &sequence.sequence {
        let mut sizes = ctx.size_map();
        let Ok(length) = measure_item(
            item.rand,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            &mut sizes,
        ) else {
            return false;
        };
        let mut buf = vec![0u8; length];
        if stream.read_exact(&mut buf).await.is_err() {
            return false;
        }
        if item.rand <= 0 {
            if !item.packet.is_empty() {
                if item.packet != buf {
                    return false;
                }
            } else if !item.var.is_empty() {
                match ctx.vars.get(&item.var) {
                    Some(saved) if *saved == buf => {}
                    _ => return false,
                }
            } else if let Some(expr) = &item.expr {
                let evaluated = match evaluate_expr(expr, ctx) {
                    Ok(v) => match v.into_bytes() {
                        Ok(bytes) => bytes,
                        Err(_) => return false,
                    },
                    Err(_) => return false,
                };
                if evaluated != buf {
                    return false;
                }
            }
        }
        if !item.save.is_empty() {
            ctx.vars.insert(item.save.clone(), buf);
        }
    }
    true
}

async fn client_handshake(
    stream: &mut BoxedStream,
    cfg: &TcpConfig,
    ctx: &mut EvalContext,
) -> std::result::Result<(), String> {
    let mut j = 0usize;
    for seq in &cfg.clients {
        if !write_sequence(stream, seq, ctx).await {
            return Err("header auth failed".into());
        }
        if j < cfg.servers.len() {
            if !read_sequence(stream, &cfg.servers[j], ctx).await {
                return Err("header auth failed".into());
            }
            j += 1;
        }
    }
    while j < cfg.servers.len() {
        if !read_sequence(stream, &cfg.servers[j], ctx).await {
            return Err("header auth failed".into());
        }
        j += 1;
    }
    Ok(())
}

async fn server_handshake(
    stream: &mut BoxedStream,
    cfg: &TcpConfig,
    ctx: &mut EvalContext,
) -> std::result::Result<(), String> {
    let mut j = 0usize;
    for (i, seq) in cfg.clients.iter().enumerate() {
        if !read_sequence(stream, seq, ctx).await {
            if i < cfg.errors.len() {
                let _ = write_sequence(stream, &cfg.errors[i], ctx).await;
            }
            return Err("header auth failed".into());
        }
        if j < cfg.servers.len() {
            if !write_sequence(stream, &cfg.servers[j], ctx).await {
                return Err("header auth failed".into());
            }
            j += 1;
        }
    }
    while j < cfg.servers.len() {
        if !write_sequence(stream, &cfg.servers[j], ctx).await {
            return Err("header auth failed".into());
        }
        j += 1;
    }
    Ok(())
}

pub fn Validate(settings: &Value) -> Result<()> {
    parse_config(settings).map(|_| ())
}

type BoxFuture = Pin<Box<dyn Future<Output = Result<BoxedStream>> + Send>>;

struct LazyStream {
    future: Option<BoxFuture>,
    ready: Option<BoxedStream>,
    original_local: Option<SocketAddr>,
    original_peer: Option<SocketAddr>,
    original_dst: Option<SocketAddr>,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    failed: bool,
}

impl LazyStream {
    fn new(
        future: BoxFuture,
        original_local: Option<SocketAddr>,
        original_peer: Option<SocketAddr>,
        original_dst: Option<SocketAddr>,
        alpn: Option<Vec<u8>>,
        server_name: Option<String>,
    ) -> Self {
        Self {
            future: Some(future),
            ready: None,
            original_local,
            original_peer,
            original_dst,
            alpn,
            server_name,
            failed: false,
        }
    }

    fn make_future(mut stream: BoxedStream, cfg: TcpConfig, client: bool) -> BoxFuture {
        Box::pin(async move {
            let local = stream.local_addr();
            let remote = stream.peer_addr();
            let mut ctx = EvalContext::with_addrs(local, remote);
            let result = if client {
                client_handshake(&mut stream, &cfg, &mut ctx).await
            } else {
                server_handshake(&mut stream, &cfg, &mut ctx).await
            };
            result.map_err(XrayError::Auth)?;
            Ok(stream)
        })
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut BoxedStream>> {
        if self.ready.is_none() {
            if self.failed {
                return Poll::Ready(Err(io::Error::other("header auth failed")));
            }
            let Some(future) = self.future.as_mut() else {
                return Poll::Ready(Err(io::Error::other("header-custom mask not initialized")));
            };
            match future.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(stream)) => {
                    self.future = None;
                    self.ready = Some(stream);
                }
                Poll::Ready(Err(e)) => {
                    self.future = None;
                    self.failed = true;
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
            }
        }
        Poll::Ready(Ok(self.ready.as_mut().expect("ready stream")))
    }
}

impl AsyncStream for LazyStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.original_dst
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        None
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.ready
            .as_ref()
            .and_then(|s| s.local_addr())
            .or(self.original_local)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.ready
            .as_ref()
            .and_then(|s| s.peer_addr())
            .or(self.original_peer)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
}

impl AsyncRead for LazyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LazyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_shutdown(cx)
    }
}

pub fn WrapClient(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings)?;
    let local = stream.local_addr();
    let peer = stream.peer_addr();
    let dst = stream.original_dst();
    let alpn = stream.alpn().map(<[u8]>::to_vec);
    let sni = stream.server_name().map(str::to_owned);
    let future = LazyStream::make_future(stream, cfg, true);
    Ok(Box::new(LazyStream::new(
        future, local, peer, dst, alpn, sni,
    )))
}

pub fn WrapServer(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings)?;
    let local = stream.local_addr();
    let peer = stream.peer_addr();
    let dst = stream.original_dst();
    let alpn = stream.alpn().map(<[u8]>::to_vec);
    let sni = stream.server_name().map(str::to_owned);
    let future = LazyStream::make_future(stream, cfg, false);
    Ok(Box::new(LazyStream::new(
        future, local, peer, dst, alpn, sni,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn evaluator_matches_upstream_vectors() {
        let mut ctx = EvalContext::new();
        let seq = TcpSequence {
            sequence: vec![
                TcpItem {
                    delay_min: 0,
                    delay_max: 0,
                    rand: 4,
                    rand_min: 0x2A,
                    rand_max: 0x2A,
                    packet: vec![],
                    save: "txid".into(),
                    var: String::new(),
                    expr: None,
                },
                TcpItem {
                    delay_min: 0,
                    delay_max: 0,
                    rand: 0,
                    rand_min: 0,
                    rand_max: 0,
                    packet: vec![],
                    save: String::new(),
                    var: "txid".into(),
                    expr: None,
                },
            ],
        };
        assert_eq!(evaluate_sequence(&seq, &mut ctx).unwrap(), vec![0x2Au8; 8]);

        let slice = Expr {
            op: "slice".into(),
            args: vec![
                ExprArg::Bytes(vec![1, 2, 3, 4]),
                ExprArg::U64(1),
                ExprArg::U64(2),
            ],
        };
        assert_eq!(
            evaluate_expr(&slice, &ctx).unwrap().into_bytes().unwrap(),
            vec![2, 3]
        );

        let concat = Expr {
            op: "concat".into(),
            args: vec![
                ExprArg::Bytes(b"ab".to_vec()),
                ExprArg::Bytes(b"cd".to_vec()),
                ExprArg::Bytes(b"ef".to_vec()),
            ],
        };
        assert_eq!(
            evaluate_expr(&concat, &ctx).unwrap().into_bytes().unwrap(),
            b"abcdef"
        );

        let xor = Expr {
            op: "be16".into(),
            args: vec![ExprArg::Expr(Box::new(Expr {
                op: "xor16".into(),
                args: vec![ExprArg::U64(0x1234), ExprArg::U64(0xFFFF)],
            }))],
        };
        assert_eq!(
            evaluate_expr(&xor, &ctx).unwrap().into_bytes().unwrap(),
            vec![0xED, 0xCB]
        );

        let little = Expr {
            op: "concat".into(),
            args: vec![
                ExprArg::Expr(Box::new(Expr {
                    op: "le16".into(),
                    args: vec![ExprArg::U64(0x1234)],
                })),
                ExprArg::Expr(Box::new(Expr {
                    op: "le32".into(),
                    args: vec![ExprArg::U64(0xA1B2C3D4)],
                })),
                ExprArg::Expr(Box::new(Expr {
                    op: "le64".into(),
                    args: vec![ExprArg::U64(0x0102030405060708)],
                })),
            ],
        };
        assert_eq!(
            evaluate_expr(&little, &ctx).unwrap().into_bytes().unwrap(),
            vec![
                0x34, 0x12, 0xD4, 0xC3, 0xB2, 0xA1, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01
            ]
        );

        let pad = Expr {
            op: "concat".into(),
            args: vec![
                ExprArg::Expr(Box::new(Expr {
                    op: "pad".into(),
                    args: vec![
                        ExprArg::Bytes(vec![0xAA, 0xBB]),
                        ExprArg::U64(5),
                        ExprArg::Bytes(vec![0xCC, 0xDD]),
                    ],
                })),
                ExprArg::Expr(Box::new(Expr {
                    op: "truncate".into(),
                    args: vec![ExprArg::Bytes(vec![1, 2, 3, 4]), ExprArg::U64(2)],
                })),
            ],
        };
        assert_eq!(
            evaluate_expr(&pad, &ctx).unwrap().into_bytes().unwrap(),
            vec![0xAA, 0xBB, 0xCC, 0xDD, 0xCC, 0x01, 0x02]
        );

        let items = [
            TcpItem {
                delay_min: 0,
                delay_max: 0,
                rand: 0,
                rand_min: 0,
                rand_max: 0,
                packet: vec![],
                save: String::new(),
                var: String::new(),
                expr: Some(Expr {
                    op: "pad".into(),
                    args: vec![
                        ExprArg::Bytes(vec![0xAA]),
                        ExprArg::U64(4),
                        ExprArg::Bytes(vec![0x00]),
                    ],
                }),
            },
            TcpItem {
                delay_min: 0,
                delay_max: 0,
                rand: 0,
                rand_min: 0,
                rand_max: 0,
                packet: vec![],
                save: String::new(),
                var: String::new(),
                expr: Some(Expr {
                    op: "truncate".into(),
                    args: vec![ExprArg::Bytes(vec![1, 2, 3, 4]), ExprArg::U64(3)],
                }),
            },
        ];
        let mut sizes = HashMap::new();
        let mut total = 0;
        for item in &items {
            total += measure_item(
                item.rand,
                &item.packet,
                &item.save,
                &item.var,
                item.expr.as_ref(),
                &mut sizes,
            )
            .unwrap();
        }
        assert_eq!(total, 7);
    }

    #[test]
    fn evaluator_rejects_unknown_metadata_and_bad_args() {
        let ctx = EvalContext::new();
        let expr = Expr {
            op: "be16".into(),
            args: vec![ExprArg::Metadata("nope".into())],
        };
        assert!(
            evaluate_expr(&expr, &ctx)
                .unwrap_err()
                .contains("unknown metadata")
        );
        let bad = Expr {
            op: "be16".into(),
            args: vec![ExprArg::Bytes(vec![1]), ExprArg::Bytes(vec![1])],
        };
        assert!(evaluate_expr(&bad, &ctx).is_err());
        // Metadata aliases match the upstream evaluator.
        let remote: SocketAddr = "203.0.113.9:54321".parse().unwrap();
        let local: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let ctx = EvalContext::with_addrs(Some(local), Some(remote));
        let concat = Expr {
            op: "concat".into(),
            args: vec![
                ExprArg::Expr(Box::new(Expr {
                    op: "be16".into(),
                    args: vec![ExprArg::Metadata("src_port_u16".into())],
                })),
                ExprArg::Expr(Box::new(Expr {
                    op: "be32".into(),
                    args: vec![ExprArg::Metadata("src_ip4_u32".into())],
                })),
            ],
        };
        let out = evaluate_expr(&concat, &ctx).unwrap().into_bytes().unwrap();
        assert_eq!(out, vec![0xD4, 0x31, 203, 0, 113, 9]);
        assert!(
            evaluate_expr(
                &Expr {
                    op: "nope".into(),
                    args: vec![]
                },
                &ctx
            )
            .is_err()
        );
    }

    #[test]
    fn metadata_fields_evaluate_and_measure_with_addresses() {
        let local: SocketAddr = "10.0.0.1:3478".parse().unwrap();
        let remote: SocketAddr = "203.0.113.9:54321".parse().unwrap();
        let ctx = EvalContext::with_addrs(Some(local), Some(remote));
        let expr = Expr {
            op: "concat".into(),
            args: vec![
                ExprArg::Expr(Box::new(Expr {
                    op: "be16".into(),
                    args: vec![ExprArg::Metadata("remote_port".into())],
                })),
                ExprArg::Expr(Box::new(Expr {
                    op: "be32".into(),
                    args: vec![ExprArg::Metadata("dst_ip4_u32".into())],
                })),
                ExprArg::Metadata("local_ip".into()),
                ExprArg::Expr(Box::new(Expr {
                    op: "be16".into(),
                    args: vec![ExprArg::Metadata("dst_port_u16".into())],
                })),
            ],
        };
        let out = evaluate_expr(&expr, &ctx).unwrap().into_bytes().unwrap();
        assert_eq!(out, vec![0xD4, 0x31, 10, 0, 0, 1, 10, 0, 0, 1, 0x0D, 0x96]);
        let sizes = ctx.size_map();
        for (name, width) in [
            ("src_port_u16", 2usize),
            ("dst_port_u16", 2),
            ("local_port", 2),
            ("remote_ip4_u32", 4),
            ("local_ip", 4),
            ("remote_addr", 6),
        ] {
            assert_eq!(
                measure_expr_arg(&ExprArg::Metadata(name.into()), &sizes),
                Ok(width),
                "{name}"
            );
        }
        let mut empty = HashMap::new();
        let width = measure_expr(
            &Expr {
                op: "concat".into(),
                args: vec![
                    ExprArg::Metadata("src_port_u16".into()),
                    ExprArg::Metadata("local_ip".into()),
                ],
            },
            &empty,
        )
        .unwrap();
        assert_eq!(width, 6);
        empty.insert("saved".into(), 1);
        assert!(measure_expr_arg(&ExprArg::Metadata("nope".into()), &empty).is_err());
    }

    #[test]
    fn parses_json_settings_and_validates() {
        let cfg = json!({
            "clients": [[
                {"rand": 4, "randRange": "42", "capture": "txid"},
                {"type": "str", "packet": "GET "},
                {"type": "hex", "packet": "00ff"}
            ]],
            "servers": [[{"reuse": "txid"}]]
        });
        Validate(&cfg).unwrap();
        let parsed = parse_config(&cfg).unwrap();
        assert_eq!(parsed.clients.len(), 1);
        assert_eq!(parsed.clients[0].sequence[0].rand_min, 42);
        assert_eq!(parsed.clients[0].sequence[1].packet, b"GET ");
        assert_eq!(parsed.clients[0].sequence[2].packet, vec![0x00, 0xff]);

        assert!(Validate(&json!({"clients": [[{"packet": [1], "reuse": "x"}]]})).is_err());
        assert!(Validate(&json!({"clients": [[{"capture": "x"}]]})).is_err());
        assert!(Validate(&json!({"clients": [[{"capture": "1bad", "packet": [1]}]]})).is_err());
        assert!(Validate(&json!({"clients": [[{"rand": 1, "randRange": "0-300"}]]})).is_err());
        assert!(Validate(&json!({"clients": [[{"type": "bogus", "packet": "x"}]]})).is_err());
        assert!(Validate(&json!({"clients": [[{"transform": {"op": "be16", "args": [{"u64": 1, "reuse": "x"}]}}]]})).is_err());
        Validate(&json!({"clients": [[{"transform": {"op": "be16", "args": [{"u64": 1}]}}]]}))
            .unwrap();
    }

    #[tokio::test]
    async fn tcp_handshake_reuses_captured_value() {
        let client_cfg = json!({
            "clients": [[{"rand": 1, "randRange": "42", "capture": "txid"}]],
            "servers": [[{"reuse": "txid"}]]
        });
        let server_cfg = client_cfg.clone();
        let (a, b) = tokio::io::duplex(1024);
        let mut client = WrapClient(Box::new(a), &client_cfg).unwrap();
        let mut server = WrapServer(Box::new(b), &server_cfg).unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            server.write_all(b"world").await.unwrap();
            server.flush().await.unwrap();
        });
        client.write_all(b"hello").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_client_rejects_mismatched_server_sequence() {
        let client_cfg = json!({
            "clients": [[{"rand": 1, "randRange": "42", "capture": "txid"}]],
            "servers": [[{"reuse": "txid"}]]
        });
        let server_cfg = json!({
            "clients": [[{"packet": [42], "capture": "txid"}]],
            "servers": [[{"packet": [1, 2]}]]
        });
        let (a, b) = tokio::io::duplex(1024);
        let mut client = WrapClient(Box::new(a), &client_cfg).unwrap();
        let mut server = WrapServer(Box::new(b), &server_cfg).unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 7];
            let _ = server.read_exact(&mut buf).await;
        });
        let err = client.write_all(b"hello").await.unwrap_err();
        assert!(err.to_string().contains("header auth failed"));
        let _ = tokio::time::timeout(Duration::from_millis(50), server_task).await;
    }
}
