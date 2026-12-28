//! `noise` UDP finalmask (port of `transport/internet/finalmask/noise`).
//!
//! Emits configurable decoy packets before the real payload on a per-peer
//! cadence. Supports both the static `noise` item list (including `<exp>`
//! segment expressions) and Lua 5.1 scripts (`HandleNoise(plan, address)`)
//! executed through `xray_common::lua`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use mlua::{AnyUserData, Function, Lua, Table, UserData, UserDataMethods, Value};
use rand::{Rng, RngCore};
use serde_json::Value as Json;
use tokio::time::sleep;
use xray_common::lua::{Pool, Program, ReadError};
use xray_common::{PacketConn, Result, UdpPacket, XrayError};

const ASCII_LETTERS: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const VALUE_LIMIT: i64 = 65535;
const PACKET_LIMIT: usize = 64;
const PLAN_KEY: &str = "xray.finalmask.noise.plan";

/// Per-mask validation hook matching the shared finalmask contract.
pub fn Validate(settings: &Json) -> Result<()> {
    parse_config(settings, true)?;
    Ok(())
}

/// Wraps the client-side packet connection.
pub fn WrapClient(conn: Box<dyn PacketConn>, settings: &Json) -> Result<Box<dyn PacketConn>> {
    wrap(conn, settings)
}

/// Wraps the server-side packet connection.
pub fn WrapServer(conn: Box<dyn PacketConn>, settings: &Json) -> Result<Box<dyn PacketConn>> {
    wrap(conn, settings)
}

fn wrap(conn: Box<dyn PacketConn>, settings: &Json) -> Result<Box<dyn PacketConn>> {
    let config = parse_config(settings, true)?;
    let engine = match &config.script {
        Some(script) => Some(Arc::new(ScriptEngine::new(script)?)),
        None => None,
    };
    Ok(Box::new(NoiseConn {
        inner: conn,
        config,
        engine,
        expiry: HashMap::new(),
        counter: 0,
    }))
}

#[derive(Debug, Clone)]
struct ScriptSource {
    name: String,
    source: String,
}

#[derive(Debug, Clone)]
struct NoiseConfig {
    reset_min: i64,
    reset_max: i64,
    items: Vec<Item>,
    script: Option<ScriptSource>,
}

#[derive(Debug, Clone)]
struct Item {
    rand_min: i64,
    rand_max: i64,
    rand_range_min: u8,
    rand_range_max: u8,
    packet: Vec<u8>,
    delay_min: i64,
    delay_max: i64,
    segments: Vec<Segment>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentKind {
    Bytes,
    Random,
    RandomAscii,
    RandomDigit,
    Timestamp,
    Counter,
    Nonce,
}

#[derive(Debug, Clone)]
struct Segment {
    kind: SegmentKind,
    bytes: Vec<u8>,
    min_size: i64,
    max_size: i64,
}

#[derive(Debug, Clone)]
struct ScriptPacket {
    packet: Vec<u8>,
    delay: Duration,
}

struct NoiseConn {
    inner: Box<dyn PacketConn>,
    config: NoiseConfig,
    engine: Option<Arc<ScriptEngine>>,
    expiry: HashMap<String, Instant>,
    counter: u32,
}

impl NoiseConn {
    fn build_packet(&mut self, item: &Item) -> Vec<u8> {
        if item.segments.is_empty() {
            if item.rand_max > 0 {
                let len = rand_between(item.rand_min, item.rand_max).max(0) as usize;
                let mut buf = vec![0u8; len];
                fill_rand_bytes_between(&mut buf, item.rand_range_min, item.rand_range_max);
                return buf;
            }
            return item.packet.clone();
        }
        let mut out = Vec::new();
        for seg in &item.segments {
            out.extend_from_slice(&self.build_segment(seg));
        }
        out
    }

    fn build_segment(&mut self, seg: &Segment) -> Vec<u8> {
        match seg.kind {
            SegmentKind::Bytes => seg.bytes.clone(),
            SegmentKind::Timestamp => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0);
                now.to_be_bytes().to_vec()
            }
            SegmentKind::Counter => {
                self.counter = self.counter.wrapping_add(1);
                self.counter.to_be_bytes().to_vec()
            }
            SegmentKind::Nonce => {
                let mut b = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut b);
                b.to_vec()
            }
            kind => {
                let size = rand_between(seg.min_size, seg.max_size + 1);
                if size <= 0 {
                    return Vec::new();
                }
                let mut buf = vec![0u8; size as usize];
                rand::thread_rng().fill_bytes(&mut buf);
                match kind {
                    SegmentKind::RandomAscii => {
                        for b in &mut buf {
                            *b = ASCII_LETTERS[(*b as usize) % ASCII_LETTERS.len()];
                        }
                    }
                    SegmentKind::RandomDigit => {
                        for b in &mut buf {
                            *b = b'0' + (*b % 10);
                        }
                    }
                    _ => {}
                }
                buf
            }
        }
    }

    async fn send_noise(&mut self, pkt: &UdpPacket, addr: &str) -> Result<()> {
        if let Some(engine) = self.engine.clone() {
            match engine.packets(addr) {
                Ok(packets) => {
                    for item in packets {
                        let noise = UdpPacket {
                            payload: bytes::Bytes::from(item.packet),
                            source: pkt.source,
                            destination: pkt.destination.clone(),
                        };
                        let _ = self.inner.write_packet(noise).await;
                        if !item.delay.is_zero() {
                            sleep(item.delay).await;
                        }
                    }
                }
                Err(err) => {
                    tracing::warn!(error = %err, "the noise script produced no packets");
                }
            }
            return Ok(());
        }
        let items = self.config.items.clone();
        for item in &items {
            let packet = self.build_packet(item);
            let noise = UdpPacket {
                payload: bytes::Bytes::from(packet),
                source: pkt.source,
                destination: pkt.destination.clone(),
            };
            let _ = self.inner.write_packet(noise).await;
            let delay = rand_between(item.delay_min, item.delay_max);
            if delay > 0 {
                sleep(Duration::from_millis(delay as u64)).await;
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl PacketConn for NoiseConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        self.inner.read_packet().await
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        let addr = pkt.destination.NetAddr();
        let now = Instant::now();
        let should_send = match self.expiry.get(&addr) {
            None => true,
            Some(deadline) => self.config.reset_max > 0 && now > *deadline,
        };
        if should_send {
            self.send_noise(&pkt, &addr).await?;
        }
        let reset = rand_between(self.config.reset_min, self.config.reset_max);
        let next = if reset > 0 {
            now.checked_add(Duration::from_secs(reset as u64))
                .unwrap_or(now)
        } else {
            now
        };
        self.expiry.insert(addr, next);
        self.inner.write_packet(pkt).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

fn rand_between(from: i64, to: i64) -> i64 {
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let diff = to - from;
    if diff == 0 || diff == 1 {
        return from;
    }
    from + rand::thread_rng().gen_range(0..diff)
}

fn fill_rand_bytes_between(buf: &mut [u8], from: u8, to: u8) {
    let mut rng = rand::thread_rng();
    rng.fill_bytes(buf);
    let (from, to) = if from > to { (to, from) } else { (from, to) };
    let diff = to as i32 - from as i32;
    if diff == 255 {
        return;
    }
    let modulo = (diff + 1) as u8;
    for b in buf.iter_mut() {
        *b = from + (*b % modulo);
    }
}

fn field<'a>(object: &'a serde_json::Map<String, Json>, name: &str) -> Option<&'a Json> {
    if let Some(value) = object.get(name) {
        return Some(value);
    }
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn parse_range(value: Option<&Json>) -> Result<(i32, i32)> {
    let Some(value) = value else {
        return Ok((0, 0));
    };
    if value.is_null() {
        return Ok((0, 0));
    }
    let range: xray_config::Int32Range = serde_json::from_value(value.clone())
        .map_err(|e| XrayError::Config(format!("invalid integer range: {e}")))?;
    Ok((range.From, range.To))
}

fn parse_config(settings: &Json, resolve_script: bool) -> Result<NoiseConfig> {
    let empty = serde_json::Map::new();
    let object = match settings {
        Json::Null => &empty,
        Json::Object(object) => object,
        _ => {
            return Err(XrayError::Config("noise settings must be an object".into()));
        }
    };
    let (reset_min, reset_max) = parse_range(field(object, "reset"))?;
    let script = match field(object, "script") {
        Some(Json::String(s)) => s.clone(),
        Some(Json::Null) | None => String::new(),
        Some(_) => return Err(XrayError::Config("noise script must be a string".into())),
    };
    let items_value = field(object, "noise");
    let has_items = match items_value {
        Some(Json::Array(items)) => !items.is_empty(),
        Some(Json::Null) | None => false,
        Some(_) => return Err(XrayError::Config("noise items must be an array".into())),
    };
    if !script.is_empty() {
        if has_items {
            return Err(XrayError::Config(
                "\"script\" and \"noise\" can't be used together".into(),
            ));
        }
        if resolve_script {
            let resolved = resolve_lua_file(&script)?;
            let source = std::fs::read_to_string(&resolved).map_err(|e| {
                XrayError::Config(format!("failed to read noise script {resolved}: {e}"))
            })?;
            Program::Compile(&resolved, source.clone())?;
            return Ok(NoiseConfig {
                reset_min: i64::from(reset_min),
                reset_max: i64::from(reset_max),
                items: Vec::new(),
                script: Some(ScriptSource {
                    name: resolved,
                    source,
                }),
            });
        }
        return Ok(NoiseConfig {
            reset_min: i64::from(reset_min),
            reset_max: i64::from(reset_max),
            items: Vec::new(),
            script: None,
        });
    }

    let mut items = Vec::new();
    if let Some(Json::Array(array)) = items_value {
        for item_value in array {
            let item_object = item_value
                .as_object()
                .ok_or_else(|| XrayError::Config("noise item must be an object".into()))?;
            let (rand_min, rand_max) = parse_range(field(item_object, "rand"))?;
            let (range_from, range_to) = match field(item_object, "randRange") {
                Some(Json::Null) | None => (0, 255),
                Some(value) => {
                    let (from, to) = parse_range(Some(value))?;
                    (i64::from(from), i64::from(to))
                }
            };
            if range_from < 0 || range_to > 255 || range_from > range_to {
                return Err(XrayError::Config("invalid randRange".into()));
            }
            let kind = match field(item_object, "type") {
                Some(Json::String(s)) => s.clone(),
                Some(Json::Null) | None => String::new(),
                Some(_) => return Err(XrayError::Config("noise type must be a string".into())),
            };
            let (delay_min, delay_max) = parse_range(field(item_object, "delay"))?;
            let packet_value = field(item_object, "packet");
            let packet_present = !matches!(packet_value, None | Some(Json::Null));
            if packet_present && rand_max > 0 {
                return Err(XrayError::Config(
                    "len(item.Packet) > 0 && item.Rand.To > 0".into(),
                ));
            }
            if kind.eq_ignore_ascii_case("exp") {
                let exp = match packet_value {
                    Some(Json::String(s)) => s.clone(),
                    _ => {
                        return Err(XrayError::Config(
                            "\"packet\" of noise \"type\": \"exp\" must be a string".into(),
                        ));
                    }
                };
                let segments = parse_noise_exp(&exp)?;
                items.push(Item {
                    rand_min: 0,
                    rand_max: 0,
                    rand_range_min: 0,
                    rand_range_max: 255,
                    packet: Vec::new(),
                    delay_min: i64::from(delay_min),
                    delay_max: i64::from(delay_max),
                    segments,
                });
                continue;
            }
            let packet = parse_byte_slice(packet_value, &kind)?;
            items.push(Item {
                rand_min: i64::from(rand_min),
                rand_max: i64::from(rand_max),
                rand_range_min: range_from as u8,
                rand_range_max: range_to as u8,
                packet,
                delay_min: i64::from(delay_min),
                delay_max: i64::from(delay_max),
                segments: Vec::new(),
            });
        }
    }
    Ok(NoiseConfig {
        reset_min: i64::from(reset_min),
        reset_max: i64::from(reset_max),
        items,
        script: None,
    })
}

fn parse_byte_slice(value: Option<&Json>, kind: &str) -> Result<Vec<u8>> {
    match kind.to_ascii_lowercase().as_str() {
        "" | "array" => match value {
            None | Some(Json::Null) => Ok(Vec::new()),
            Some(Json::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let number = item
                        .as_u64()
                        .filter(|n| *n <= 255)
                        .ok_or_else(|| XrayError::Config("invalid byte in packet array".into()))?;
                    out.push(number as u8);
                }
                Ok(out)
            }
            Some(_) => Err(XrayError::Config(
                "noise packet must be a byte array".into(),
            )),
        },
        "str" => match value {
            None | Some(Json::Null) => Ok(Vec::new()),
            Some(Json::String(s)) => Ok(s.as_bytes().to_vec()),
            Some(_) => Err(XrayError::Config("noise packet must be a string".into())),
        },
        "hex" => match value {
            None | Some(Json::Null) => Ok(Vec::new()),
            Some(Json::String(s)) => {
                hex::decode(s).map_err(|e| XrayError::Config(format!("invalid hex packet: {e}")))
            }
            Some(_) => Err(XrayError::Config(
                "noise packet must be a hex string".into(),
            )),
        },
        "base64" => match value {
            None | Some(Json::Null) => Ok(Vec::new()),
            Some(Json::String(s)) => base64::engine::general_purpose::STANDARD
                .decode(s)
                .map_err(|e| XrayError::Config(format!("invalid base64 packet: {e}"))),
            Some(_) => Err(XrayError::Config(
                "noise packet must be a base64 string".into(),
            )),
        },
        _ => Err(XrayError::Config(format!("unknown type {kind}"))),
    }
}

fn parse_noise_exp(exp: &str) -> Result<Vec<Segment>> {
    let pattern = regex::Regex::new(r"<\s*([a-z]+)(?:\s+([^>]*?))?\s*>").unwrap();
    let mut segments = Vec::new();
    let mut last = 0usize;
    for captures in pattern.captures_iter(exp) {
        let whole = captures.get(0).unwrap();
        if !exp[last..whole.start()].trim().is_empty() {
            return Err(XrayError::Config(format!(
                "invalid noise exp near {}",
                &exp[last..whole.start()]
            )));
        }
        last = whole.end();
        let key = captures.get(1).unwrap().as_str();
        let arg = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        segments.push(build_noise_segment(key, arg)?);
    }
    if !exp[last..].trim().is_empty() {
        return Err(XrayError::Config(format!(
            "invalid noise exp near {}",
            &exp[last..]
        )));
    }
    if segments.is_empty() {
        return Err(XrayError::Config(format!("empty noise exp: {exp}")));
    }
    Ok(segments)
}

fn build_noise_segment(key: &str, arg: &str) -> Result<Segment> {
    let size_segment = |kind| -> Result<Segment> {
        if arg.is_empty() {
            return Err(XrayError::Config(format!(
                "<{key}> in noise exp needs a size"
            )));
        }
        let (lo, hi) = parse_range_string(arg)?;
        if lo < 0 || hi < lo || hi > 65535 {
            return Err(XrayError::Config(format!(
                "invalid size in noise exp: {arg}"
            )));
        }
        Ok(Segment {
            kind,
            bytes: Vec::new(),
            min_size: lo,
            max_size: hi,
        })
    };
    match key {
        "b" => {
            let joined = arg.split_whitespace().collect::<String>();
            let trimmed = joined
                .strip_prefix("0x")
                .or_else(|| joined.strip_prefix("0X"))
                .unwrap_or(&joined);
            if trimmed.is_empty() {
                return Err(XrayError::Config("empty bytes in noise exp".into()));
            }
            let raw = hex::decode(trimmed)
                .map_err(|e| XrayError::Config(format!("invalid hex in noise exp: {arg} ({e})")))?;
            Ok(Segment {
                kind: SegmentKind::Bytes,
                bytes: raw,
                min_size: 0,
                max_size: 0,
            })
        }
        "r" => size_segment(SegmentKind::Random),
        "rc" => size_segment(SegmentKind::RandomAscii),
        "rd" => size_segment(SegmentKind::RandomDigit),
        "t" => {
            if !arg.is_empty() {
                return Err(XrayError::Config(
                    "<t> in noise exp takes no argument".into(),
                ));
            }
            Ok(Segment {
                kind: SegmentKind::Timestamp,
                bytes: Vec::new(),
                min_size: 0,
                max_size: 0,
            })
        }
        "c" => {
            if !arg.is_empty() {
                return Err(XrayError::Config(
                    "<c> in noise exp takes no argument".into(),
                ));
            }
            Ok(Segment {
                kind: SegmentKind::Counter,
                bytes: Vec::new(),
                min_size: 0,
                max_size: 0,
            })
        }
        "n" => {
            if !arg.is_empty() {
                return Err(XrayError::Config(
                    "<n> in noise exp takes no argument".into(),
                ));
            }
            Ok(Segment {
                kind: SegmentKind::Nonce,
                bytes: Vec::new(),
                min_size: 0,
                max_size: 0,
            })
        }
        _ => Err(XrayError::Config(format!("unknown <{key}> in noise exp"))),
    }
}

fn parse_range_string(input: &str) -> Result<(i64, i64)> {
    let range = xray_config::Int32Range::from_str(input)
        .map_err(|_| XrayError::Config(format!("invalid range string: {input}")))?;
    Ok((i64::from(range.From), i64::from(range.To)))
}

fn resolve_lua_file(script: &str) -> Result<String> {
    if script.starts_with("base64+gzip:") || script.starts_with("base64:") {
        return Err(XrayError::Config("currently unavailable".into()));
    }
    let path = std::path::Path::new(script);
    let is_lua = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("lua"));
    if !is_lua {
        return Err(XrayError::Config("Lua file extension must be .lua".into()));
    }
    if path.is_absolute() {
        if path.exists() {
            return Ok(path.to_string_lossy().into_owned());
        }
        return Err(XrayError::Config(format!(
            "noise script {script} does not exist"
        )));
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    for key in ["XRAY_LOCATION_CONFDIR", "XRAY_LOCATION_CONFIG"] {
        if let Ok(dir) = std::env::var(key)
            && !dir.is_empty()
        {
            candidates.push(PathBuf::from(dir).join(script));
        }
    }
    candidates.push(PathBuf::from(".").join(script));
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join(script));
    }
    for candidate in candidates {
        if candidate.exists() {
            let absolute = std::fs::canonicalize(&candidate).unwrap_or(candidate);
            return Ok(absolute.to_string_lossy().into_owned());
        }
    }
    Err(XrayError::Config(format!(
        "noise script {script} does not exist"
    )))
}

// ---------------------------------------------------------------------------
// Lua script engine (port of noise/lua.go and noise/script.go).
// ---------------------------------------------------------------------------

struct ScriptEngine {
    pool: Pool,
}

impl ScriptEngine {
    fn new(script: &ScriptSource) -> Result<Self> {
        let program = Program::Compile(script.name.clone(), script.source.clone())?;
        let pool = Pool::New(program, |lua| {
            xray_common::log_lua::RegisterLua(lua)?;
            register_noise_module(lua)?;
            register_plan(lua)?;
            Ok(())
        })
        .map_err(|e| {
            XrayError::Config(format!(
                "failed to initialize the noise script {}: {e}",
                script.name
            ))
        })?;
        let engine = Self { pool };
        engine.pool.WithState(|lua| {
            let hook: Value = lua
                .globals()
                .get("HandleNoise")
                .map_err(|e| XrayError::Protocol(e.to_string()))?;
            if !matches!(hook, Value::Function(_)) {
                return Err(XrayError::Protocol(
                    "noise script must define HandleNoise(...)".into(),
                ));
            }
            Ok(())
        })?;
        Ok(engine)
    }

    fn packets(&self, addr: &str) -> Result<Vec<ScriptPacket>> {
        let (packets, reported) = self.pool.WithState(|lua| call_hook(lua, addr))?;
        if let Some(err) = reported {
            return Err(err);
        }
        Ok(packets)
    }
}

fn package_preload(lua: &Lua) -> mlua::Result<Table> {
    let package = match lua.globals().get::<Table>("package") {
        Ok(package) => package,
        Err(_) => {
            let loaded: Table = lua.named_registry_value("_LOADED")?;
            loaded.get::<Table>("package")?
        }
    };
    match package.get::<Table>("preload") {
        Ok(preload) => Ok(preload),
        Err(_) => {
            let preload = lua.create_table()?;
            package.set("preload", preload.clone())?;
            Ok(preload)
        }
    }
}

fn check_number(value: &Value) -> Option<f64> {
    match value {
        Value::Integer(number) => Some(*number as f64),
        Value::Number(number) => Some(*number),
        _ => None,
    }
}

fn register_noise_module(lua: &Lua) -> mlua::Result<()> {
    let loader = lua.create_function(|lua, ()| {
        let module = lua.create_table()?;
        module.set(
            "Random",
            lua.create_function(|lua, size: Value| {
                let number = check_number(&size).ok_or_else(|| {
                    mlua::Error::RuntimeError(format!(
                        "noise.Random requires a size of 0 to {VALUE_LIMIT}"
                    ))
                })?;
                if !(0.0..=(VALUE_LIMIT as f64)).contains(&number) {
                    return Err(mlua::Error::RuntimeError(format!(
                        "noise.Random requires a size of 0 to {VALUE_LIMIT}"
                    )));
                }
                let mut buf = vec![0u8; number as usize];
                rand::thread_rng().fill_bytes(&mut buf);
                lua.create_string(&buf)
            })?,
        )?;
        module.set(
            "RandomBetween",
            lua.create_function(|_, (from, to): (Value, Value)| {
                let from_num = check_number(&from).ok_or_else(|| {
                    mlua::Error::RuntimeError(format!(
                        "noise.RandomBetween requires 0 <= from <= to <= {VALUE_LIMIT}"
                    ))
                })?;
                let to_num = check_number(&to).ok_or_else(|| {
                    mlua::Error::RuntimeError(format!(
                        "noise.RandomBetween requires 0 <= from <= to <= {VALUE_LIMIT}"
                    ))
                })?;
                if !(from_num >= 0.0 && from_num <= to_num && to_num <= VALUE_LIMIT as f64) {
                    return Err(mlua::Error::RuntimeError(format!(
                        "noise.RandomBetween requires 0 <= from <= to <= {VALUE_LIMIT}"
                    )));
                }
                let from_i = from_num as i64;
                let to_i = to_num as i64;
                if to_i <= from_i {
                    Ok(from_i)
                } else {
                    Ok(rand::thread_rng().gen_range(from_i..=to_i))
                }
            })?,
        )?;
        Ok(module)
    })?;
    package_preload(lua)?.set("xray.finalmask.noise", loader)?;
    Ok(())
}

struct Plan {
    packets: Vec<ScriptPacket>,
    bytes: i64,
    open: bool,
}

struct PlanUserData {
    plan: Arc<Mutex<Plan>>,
}

fn lua_error(message: impl Into<String>) -> mlua::Error {
    mlua::Error::RuntimeError(message.into())
}

fn plan_for(plan: &Plan, size: usize) -> mlua::Result<()> {
    if !plan.open {
        return Err(lua_error(
            "the plan only takes packets while HandleNoise runs",
        ));
    }
    if plan.packets.len() >= PACKET_LIMIT {
        return Err(lua_error(format!(
            "the plan takes at most {PACKET_LIMIT} packets per call"
        )));
    }
    if plan.bytes + size as i64 > VALUE_LIMIT {
        return Err(lua_error(format!(
            "the plan takes at most {VALUE_LIMIT} bytes of noise per call"
        )));
    }
    Ok(())
}

fn plan_delay(delay: Option<Value>) -> mlua::Result<Duration> {
    match delay {
        None | Some(Value::Nil) => Ok(Duration::ZERO),
        Some(value) => {
            let Some(number) = check_number(&value) else {
                return Err(lua_error("the delay must be a number of milliseconds"));
            };
            if !(0.0..=(VALUE_LIMIT as f64)).contains(&number) {
                return Err(lua_error(format!(
                    "the delay must be 0 to {VALUE_LIMIT} milliseconds"
                )));
            }
            Ok(Duration::from_millis(number as u64))
        }
    }
}

impl UserData for PlanUserData {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Add", |_, this, (packet, delay): (Value, Option<Value>)| {
            let packet = match packet {
                Value::String(string) => string.as_bytes().to_vec(),
                _ => return Err(lua_error("Add requires a packet string")),
            };
            let delay = plan_delay(delay)?;
            let mut plan = this.plan.lock().unwrap();
            plan_for(&plan, packet.len())?;
            plan.bytes += packet.len() as i64;
            plan.packets.push(ScriptPacket { packet, delay });
            Ok(())
        });
        methods.add_method(
            "AddRandom",
            |_, this, (size, delay): (Value, Option<Value>)| {
                let number = check_number(&size).ok_or_else(|| {
                    lua_error(format!("AddRandom requires a size of 0 to {VALUE_LIMIT}"))
                })?;
                if !(0.0..=(VALUE_LIMIT as f64)).contains(&number) {
                    return Err(lua_error(format!(
                        "AddRandom requires a size of 0 to {VALUE_LIMIT}"
                    )));
                }
                let size = number as usize;
                let delay = plan_delay(delay)?;
                let mut plan = this.plan.lock().unwrap();
                plan_for(&plan, size)?;
                let mut packet = vec![0u8; size];
                rand::thread_rng().fill_bytes(&mut packet);
                plan.bytes += size as i64;
                plan.packets.push(ScriptPacket { packet, delay });
                Ok(())
            },
        );
    }
}

fn register_plan(lua: &Lua) -> mlua::Result<()> {
    let data = lua.create_userdata(PlanUserData {
        plan: Arc::new(Mutex::new(Plan {
            packets: Vec::new(),
            bytes: 0,
            open: false,
        })),
    })?;
    lua.set_named_registry_value(PLAN_KEY, data)?;
    Ok(())
}

fn plan_from_registry(lua: &Lua) -> Result<(AnyUserData, Arc<Mutex<Plan>>)> {
    let data: AnyUserData = lua
        .named_registry_value(PLAN_KEY)
        .map_err(|_| XrayError::Protocol("noise script has no plan".into()))?;
    let plan = data
        .borrow::<PlanUserData>()
        .map_err(|_| XrayError::Protocol("noise script has no plan".into()))?
        .plan
        .clone();
    Ok((data, plan))
}

fn call_hook(lua: &Lua, addr: &str) -> Result<(Vec<ScriptPacket>, Option<XrayError>)> {
    let (data, plan) = plan_from_registry(lua)?;
    {
        let mut plan = plan.lock().unwrap();
        plan.packets.clear();
        plan.bytes = 0;
        plan.open = true;
    }
    let hook_value: Value = lua
        .globals()
        .get("HandleNoise")
        .map_err(|e| XrayError::Protocol(e.to_string()))?;
    let hook: Function = match hook_value {
        Value::Function(function) => function,
        _ => {
            let mut plan = plan.lock().unwrap();
            plan.open = false;
            return Err(XrayError::Protocol(
                "noise script must define HandleNoise(...)".into(),
            ));
        }
    };
    let address = lua
        .create_string(addr)
        .map_err(|e| XrayError::Protocol(e.to_string()))?;
    let result = hook.call::<Value>((data, address));
    let packets = {
        let mut plan = plan.lock().unwrap();
        plan.open = false;
        if result.is_err() {
            plan.packets.clear();
            plan.bytes = 0;
        }
        let packets = plan.packets.clone();
        plan.packets.clear();
        plan.bytes = 0;
        packets
    };
    let value = result.map_err(|e| XrayError::Protocol(e.to_string()))?;
    let reported = ReadError(value, "noise script error must be an error or a string").err();
    Ok((packets, reported))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    struct MockConn {
        tx: mpsc::UnboundedSender<UdpPacket>,
        rx: mpsc::UnboundedReceiver<UdpPacket>,
        closed: AtomicUsize,
    }

    impl MockConn {
        fn pair() -> (Box<dyn PacketConn>, mpsc::UnboundedReceiver<UdpPacket>) {
            let (_in_tx, in_rx) = mpsc::unbounded_channel();
            let (out_tx, out_rx) = mpsc::unbounded_channel();
            (
                Box::new(MockConn {
                    tx: out_tx,
                    rx: in_rx,
                    closed: AtomicUsize::new(0),
                }),
                out_rx,
            )
        }
    }

    #[async_trait::async_trait]
    impl PacketConn for MockConn {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            self.rx.recv().await.ok_or(XrayError::Closed)
        }

        async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
            self.tx.send(pkt).map_err(|_| XrayError::Closed)
        }

        async fn close(&mut self) -> Result<()> {
            self.closed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn dest(port: u16) -> xray_common::Destination {
        xray_common::Destination {
            Network: xray_common::Network::UDP,
            Address: "127.0.0.1".parse().unwrap(),
            Port: port,
        }
    }

    #[tokio::test]
    async fn legacy_items_emit_noise_then_payload_once_per_peer() {
        let (inner, mut raw) = MockConn::pair();
        let settings = serde_json::json!({
            "noise": [
                {"type": "str", "packet": "static"},
                {"rand": "4-5"}
            ]
        });
        let mut conn = WrapClient(inner, &settings).unwrap();
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"payload"),
            source: None,
            destination: dest(1),
        })
        .await
        .unwrap();
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"payload"),
            source: None,
            destination: dest(1),
        })
        .await
        .unwrap();
        let first = raw.recv().await.unwrap();
        assert_eq!(&first.payload[..], b"static");
        let second = raw.recv().await.unwrap();
        assert_eq!(second.payload.len(), 4);
        let third = raw.recv().await.unwrap();
        assert_eq!(&third.payload[..], b"payload");
        let fourth = raw.recv().await.unwrap();
        assert_eq!(&fourth.payload[..], b"payload");
    }

    #[tokio::test]
    async fn exp_segments_encode_bytes_timestamp_and_counter() {
        let (inner, mut raw) = MockConn::pair();
        let settings = serde_json::json!({
            "noise": [{"type": "exp", "packet": "<b 0x0d0a> <t> <c> <n> <rd 4>"}]
        });
        let mut conn = WrapClient(inner, &settings).unwrap();
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"p"),
            source: None,
            destination: dest(2),
        })
        .await
        .unwrap();
        let noise = raw.recv().await.unwrap();
        assert_eq!(&noise.payload[..2], &[0x0d, 0x0a]);
        assert_eq!(noise.payload.len(), 2 + 4 + 4 + 8 + 4);
        let counter = u32::from_be_bytes(noise.payload[6..10].try_into().unwrap());
        assert_eq!(counter, 1);
        for b in &noise.payload[18..] {
            assert!(b.is_ascii_digit());
        }
    }

    #[tokio::test]
    async fn rejects_invalid_settings() {
        assert!(Validate(&serde_json::json!({"script": "missing.lua"})).is_err());
        assert!(Validate(&serde_json::json!({"script": "missing.lua", "noise": [{}]})).is_err());
        assert!(Validate(&serde_json::json!({"noise": [{"type": "bogus"}]})).is_err());
        assert!(Validate(&serde_json::json!({"noise": [{"randRange": "0-300"}]})).is_err());
        assert!(
            Validate(&serde_json::json!({"noise": [{"type": "exp", "packet": "<oops>"}]})).is_err()
        );
        let (_dir, path) = write_script("function HandleNoise(plan, address) end");
        assert!(Validate(&serde_json::json!({ "script": path })).is_ok());
        assert!(Validate(&serde_json::json!({"script": path, "noise": [{}]})).is_err());
    }

    fn write_script(source: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("noise.lua");
        std::fs::write(&path, source).unwrap();
        (dir, path.to_string_lossy().into_owned())
    }

    #[tokio::test]
    async fn lua_script_sends_packets_random_and_delays() {
        let (_dir, path) = write_script(
            r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add("first")
    plan:Add(noise.Random(noise.RandomBetween(4, 4)), 5)
    plan:AddRandom(2)
end
"#,
        );
        let (inner, mut raw) = MockConn::pair();
        let mut conn = WrapClient(inner, &serde_json::json!({ "script": path })).unwrap();
        let start = Instant::now();
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"data"),
            source: None,
            destination: dest(3),
        })
        .await
        .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(5));
        let first = raw.recv().await.unwrap();
        assert_eq!(&first.payload[..], b"first");
        let second = raw.recv().await.unwrap();
        assert_eq!(second.payload.len(), 4);
        let third = raw.recv().await.unwrap();
        assert_eq!(third.payload.len(), 2);
        let payload = raw.recv().await.unwrap();
        assert_eq!(&payload.payload[..], b"data");
    }

    #[tokio::test]
    async fn lua_script_failure_still_sends_payload_and_limits_apply() {
        let (_dir, path) = write_script(
            r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    plan:Add("queued")
    return "refused"
end
"#,
        );
        let (inner, mut raw) = MockConn::pair();
        let mut conn = WrapClient(inner, &serde_json::json!({ "script": path })).unwrap();
        conn.write_packet(UdpPacket {
            payload: bytes::Bytes::from_static(b"p"),
            source: None,
            destination: dest(4),
        })
        .await
        .unwrap();
        let packet = raw.recv().await.unwrap();
        assert_eq!(&packet.payload[..], b"p");

        let (_dir2, path2) = write_script(
            r#"
local noise = require("xray.finalmask.noise")
function HandleNoise(plan, address)
    for i = 1, 65 do plan:Add("n") end
end
"#,
        );
        let (inner2, mut raw2) = MockConn::pair();
        let mut conn2 = WrapServer(inner2, &serde_json::json!({ "script": path2 })).unwrap();
        conn2
            .write_packet(UdpPacket {
                payload: bytes::Bytes::from_static(b"p"),
                source: None,
                destination: dest(5),
            })
            .await
            .unwrap();
        let packet = raw2.recv().await.unwrap();
        assert_eq!(&packet.payload[..], b"p");
    }
}
