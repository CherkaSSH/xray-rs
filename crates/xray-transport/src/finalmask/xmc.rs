//! XMC TCP mask (`xmc`): a Minecraft Java Edition login and configuration-state
#![allow(non_snake_case)]
//! stream framed custom payload tunnel, matching `v26.12.22` `xmc/*.go`.
//!
//! The mask performs a real online-mode Minecraft handshake (RSA encrypted
//! shared secret, optional zlib compression framing), optional startup padding
//! presets, and carries the proxy byte stream in 20 Hz custom payload ticks.

use aes::{
    Aes128,
    cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray},
};
use base64::Engine;
use flate2::read::ZlibDecoder;
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    io::{self, Read as StdRead},
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, LazyLock, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::mpsc,
};
use xray_common::{AsyncStream, BoxedStream, RawBypassHandle, Result, XrayError};

type XResult<T> = std::result::Result<T, String>;

const DEFAULT_DATA_CHANNEL: &str = "xmc:data";
const DEFAULT_PADDING_CHANNEL: &str = "xmc:pad";
const MAX_CHANNEL_ID_LENGTH: usize = 128;
const MAX_LEGACY_PASSWORD_LENGTH: usize = 128 - 11 - 4;
const AES_KEY_LENGTH: usize = 16;
const MAX_PACKET_DATA_LENGTH: usize = 1024 * 1024;
const MAX_PACKET_BODY_LENGTH: usize = MAX_PACKET_DATA_LENGTH + 5;
const MAX_COMPRESSED_FRAME_LENGTH: usize = (1 << 21) - 1;
const MAX_UNCOMPRESSED_FRAME_BODY: usize = 1 << 23;
const HANDSHAKE_TIMEOUT_MS: i64 = 2 * 60 * 1000;
const MAX_PADDING_CHUNK_LENGTH: usize = 48 * 1024;
const MAX_PADDING_TURN_LENGTH: usize = 8 * 1024 * 1024;
const MAX_PADDING_TURNS: usize = 256;
const MAX_PADDING_TOTAL_LENGTH: usize = 64 << 20;
const MAX_PADDING_SCHEDULE_DELAY_MS: i64 = HANDSHAKE_TIMEOUT_MS - 10 * 1000;
const MAX_PADDING_DELAY_MILLISECONDS: i64 = i64::MAX / 1_000_000;
const MAX_PADDING_FRAME_DATA_LENGTH: usize = 32767;
const PADDING_BUFFER_LENGTH: usize = 16 * 1024;
const MAX_PACKET_DATA: usize = 24 * 1024;
const TICK_INTERVAL_MS: u64 = 50;
const KEEP_ALIVE_PERIOD_SECS: u64 = 15;
const MAX_PLAYER_NAME_LENGTH: usize = 16;
const MAX_PLAYER_NAME_ENCODED_LENGTH: usize = 3 * MAX_PLAYER_NAME_LENGTH;
const YGGDRASIL_REQUEST_TIMEOUT_SECS: u64 = 15;
const YGGDRASIL_VERIFY_TIMEOUT_MS: u64 = 10_000;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ProfileConfig {
    username: String,
    uuid: [u8; 16],
    textures_value: String,
    textures_signature: String,
}

#[derive(Clone, Debug)]
struct PaddingConfig {
    length_min: i64,
    length_max: i64,
    direction: i32,
    delay_min: i64,
    delay_max: i64,
}

#[derive(Clone, Debug)]
struct YggAllow {
    uuid: [u8; 16],
    name: String,
}

#[derive(Clone, Debug)]
struct YggConfig {
    api: String,
    username: String,
    password: String,
    player: String,
    allow: Vec<YggAllow>,
}

#[derive(Clone, Debug)]
struct XmcConfig {
    password: String,
    hostname: String,
    profiles: Vec<ProfileConfig>,
    paddings: Vec<PaddingConfig>,
    no_padding: bool,
    data_channel: String,
    padding_channel: String,
    protocol_version: u32,
    yggdrasil: Option<YggConfig>,
}

fn valid_username(name: &str) -> bool {
    let len = name.len();
    (3..=16).contains(&len) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn normalize_uuid(value: &str) -> XResult<[u8; 16]> {
    let stripped: String = value.chars().filter(|c| *c != '-').collect();
    let decoded =
        hex::decode(&stripped).map_err(|e| format!("invalid minecraft UUID {value:?}: {e}"))?;
    if decoded.len() != 16 {
        return Err(format!(
            "invalid minecraft UUID {value:?}: bad length {}",
            decoded.len()
        ));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn parse_range_string(s: &str) -> XResult<(i64, i64)> {
    if let Ok(v) = s.parse::<i64>() {
        return Ok((v, v));
    }
    if s.is_empty() {
        return Ok((0, 0));
    }
    let part = |rest: &str| -> XResult<(i64, i64)> {
        let parts: Vec<&str> = rest.splitn(2, '-').collect();
        if parts.len() == 2
            && let (Ok(a), Ok(b)) = (parts[0].parse::<i64>(), parts[1].parse::<i64>())
        {
            return Ok((a, b));
        }
        Err(format!("invalid range string: {s}"))
    };
    if let Some(rest) = s.strip_prefix('-') {
        let parts: Vec<&str> = rest.splitn(2, '-').collect();
        if parts.len() != 2 {
            return Err(format!("invalid range string: {s}"));
        }
        let left = format!("-{}", parts[0]);
        if let (Ok(a), Ok(b)) = (left.parse::<i64>(), parts[1].parse::<i64>()) {
            return Ok((a, b));
        }
        return Err(format!("invalid range string: {s}"));
    }
    part(s)
}

fn validate_channel_id(id: &str) -> XResult<()> {
    if id.is_empty() {
        return Err("empty channel id".into());
    }
    if id.len() > MAX_CHANNEL_ID_LENGTH {
        return Err(format!(
            "channel id {id:?} is longer than {MAX_CHANNEL_ID_LENGTH} bytes"
        ));
    }
    let Some((namespace, path)) = id.split_once(':') else {
        return Err(format!("channel id {id:?} is not namespace:path"));
    };
    if path.contains(':') {
        return Err(format!("channel id {id:?} is not namespace:path"));
    }
    if namespace.is_empty()
        || namespace == ".."
        || !namespace.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
    {
        return Err(format!(
            "channel id {id:?} has an invalid namespace: only a-z, 0-9, '_', '.' and '-' are allowed, and it cannot be \"..\""
        ));
    }
    if namespace == "minecraft" {
        return Err(format!(
            "channel id {id:?} uses the vanilla \"minecraft\" namespace; vanilla custom payload ids belong to the game"
        ));
    }
    if path.is_empty()
        || !path.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(format!(
            "channel id {id:?} has an invalid path: only a-z, 0-9, '_', '-', '.' and '/' are allowed"
        ));
    }
    Ok(())
}

fn parse_config(settings: &Value) -> XResult<XmcConfig> {
    let empty = Value::Object(Default::default());
    let settings = if settings.is_null() { &empty } else { settings };
    if !settings.is_object() {
        return Err("invalid finalmask xmc settings".into());
    }
    let str_of = |key: &str| -> XResult<String> {
        match settings.get(key) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(_) => Err(format!("invalid minecraft {key}")),
        }
    };
    let password = str_of("password")?;
    let hostname = str_of("hostname")?;
    let no_padding_flag = match settings.get("noPadding") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("invalid minecraft noPadding".into()),
    };
    let protocol_version = match settings.get("protocolVersion") {
        None | Some(Value::Null) => 0,
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| "invalid minecraft protocolVersion".to_string())?,
        Some(_) => return Err("invalid minecraft protocolVersion".into()),
    };
    let raw_paddings = settings.get("paddings");
    let has_paddings = raw_paddings.is_some_and(|v| !v.is_null());
    let mut paddings = Vec::new();
    if let Some(Value::Array(items)) = raw_paddings {
        for (i, item) in items.iter().enumerate() {
            let obj = item
                .as_object()
                .ok_or_else(|| format!("minecraft padding turn {i}: must be an object"))?;
            let length = obj
                .get("length")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("minecraft padding turn {i}: missing length"))?;
            let (length_min, length_max) = parse_range_string(length)
                .map_err(|e| format!("minecraft padding turn {i} length: {e}"))?;
            let delay = obj.get("delay").and_then(Value::as_str).unwrap_or("");
            let (delay_min, delay_max) = parse_range_string(delay)
                .map_err(|e| format!("minecraft padding turn {i} delay: {e}"))?;
            let direction = match obj.get("direction").and_then(Value::as_str).unwrap_or("") {
                "c2s" | "client-to-server" => 1,
                "s2c" | "server-to-client" => 2,
                other => {
                    return Err(format!(
                        "minecraft padding turn {i}: invalid direction {other:?} (must be \"c2s\" or \"s2c\")"
                    ));
                }
            };
            paddings.push(PaddingConfig {
                length_min,
                length_max,
                direction,
                delay_min,
                delay_max,
            });
        }
    } else if let Some(v) = raw_paddings
        && !v.is_null()
    {
        return Err("minecraft paddings must be an array".into());
    }
    let no_padding = no_padding_flag || (has_paddings && paddings.is_empty());
    if no_padding && !paddings.is_empty() {
        return Err("minecraft padding: noPadding and paddings are exclusive".into());
    }
    validate_protocol_version(protocol_version)?;

    let mut data_channel = str_of("dataChannel")?;
    if data_channel.is_empty() {
        data_channel = DEFAULT_DATA_CHANNEL.to_owned();
    }
    let mut padding_channel = str_of("paddingChannel")?;
    if padding_channel.is_empty() {
        padding_channel = DEFAULT_PADDING_CHANNEL.to_owned();
    }
    validate_channel_id(&data_channel).map_err(|e| format!("data channel: {e}"))?;
    validate_channel_id(&padding_channel).map_err(|e| format!("padding channel: {e}"))?;
    if data_channel == padding_channel {
        return Err(format!(
            "data and padding channels must differ: {data_channel:?}"
        ));
    }

    if no_padding {
        // No schedule validation beyond the mutual exclusion above.
    } else {
        padding_schedule_from_config(&paddings)?;
    }

    let mut profiles = Vec::new();
    if let Some(Value::Array(items)) = settings.get("profiles") {
        for (i, item) in items.iter().enumerate() {
            let obj = item
                .as_object()
                .ok_or_else(|| format!("build minecraft profile {i}: invalid profile"))?;
            let username = obj
                .get("username")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if !valid_username(&username) {
                return Err(format!(
                    "build minecraft profile {i}: invalid minecraft profile username: {username:?}"
                ));
            }
            let uuid_str = obj.get("uuid").and_then(Value::as_str).unwrap_or("");
            let uuid = normalize_uuid(uuid_str)
                .map_err(|e| format!("build minecraft profile {i}: {e}"))?;
            let textures_value = obj
                .get("texturesValue")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let textures_signature = obj
                .get("texturesSignature")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if textures_value.is_empty() || textures_signature.is_empty() {
                return Err(format!(
                    "build minecraft profile {i}: incomplete minecraft profile textures"
                ));
            }
            profiles.push(ProfileConfig {
                username,
                uuid,
                textures_value,
                textures_signature,
            });
        }
    } else if let Some(v) = settings.get("profiles")
        && !v.is_null()
    {
        return Err("minecraft profiles must be an array".into());
    }

    let mut yggdrasil = None;
    if let Some(v) = settings.get("yggdrasil").filter(|v| !v.is_null()) {
        let obj = v
            .as_object()
            .ok_or_else(|| "invalid minecraft yggdrasil configuration".to_string())?;
        let api = obj
            .get("api")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        if api.is_empty() {
            return Err("empty minecraft yggdrasil api".into());
        }
        let parsed =
            url::Url::parse(&api).map_err(|e| format!("invalid minecraft yggdrasil api: {e}"))?;
        if parsed.scheme() != "http" && parsed.scheme() != "https" {
            return Err(format!(
                "invalid minecraft yggdrasil api scheme: {:?}",
                parsed.scheme()
            ));
        }
        if parsed.host_str().unwrap_or("").is_empty() {
            return Err("invalid minecraft yggdrasil api: missing host".into());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(
                "invalid minecraft yggdrasil api: query and fragment are not allowed".into(),
            );
        }
        let username = obj
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let ygg_password = obj
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if username.is_empty() != ygg_password.is_empty() {
            return Err("minecraft yggdrasil username and password must be set together".into());
        }
        let player = obj
            .get("player")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if !player.is_empty() && !valid_username(&player) {
            return Err(format!("invalid minecraft yggdrasil player: {player:?}"));
        }
        let mut allow = Vec::new();
        let mut seen = HashSet::new();
        if let Some(Value::Array(items)) = obj.get("allow") {
            for (i, item) in items.iter().enumerate() {
                let entry = item
                    .as_object()
                    .ok_or_else(|| format!("minecraft yggdrasil allow {i}: invalid entry"))?;
                let uuid_str = entry.get("uuid").and_then(Value::as_str).unwrap_or("");
                let uuid = normalize_uuid(uuid_str).map_err(|e| {
                    format!("minecraft yggdrasil allow {i}: invalid UUID {uuid_str:?}: {e}")
                })?;
                let name = entry
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                if seen.insert(uuid) {
                    allow.push(YggAllow { uuid, name });
                }
            }
        }
        let api = api.trim_end_matches('/').to_owned();
        yggdrasil = Some(YggConfig {
            api,
            username,
            password: ygg_password,
            player,
            allow,
        });
    }

    if yggdrasil.is_some() {
        // Yggdrasil mode ignores profiles/password for authentication.
    } else {
        if profiles.is_empty() {
            return Err("minecraft profiles are required".into());
        }
        if password.is_empty() {
            return Err("empty password".into());
        }
        if password.len() > MAX_LEGACY_PASSWORD_LENGTH {
            return Err(format!(
                "minecraft password is longer than {MAX_LEGACY_PASSWORD_LENGTH} bytes"
            ));
        }
    }

    Ok(XmcConfig {
        password,
        hostname,
        profiles,
        paddings,
        no_padding,
        data_channel,
        padding_channel,
        protocol_version,
        yggdrasil,
    })
}

pub fn Validate(settings: &Value) -> Result<()> {
    parse_config(settings)
        .map(|_| ())
        .map_err(XrayError::Config)
}

// ---------------------------------------------------------------------------
// Protocol table / varints / packets
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProtocolVersion {
    number: i32,
    name: &'static str,
    login_finished_session_id: bool,
}

const PROTOCOL_VERSIONS: &[ProtocolVersion] = &[
    ProtocolVersion {
        number: 767,
        name: "1.21.1",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 768,
        name: "1.21.3",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 769,
        name: "1.21.4",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 770,
        name: "1.21.5",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 771,
        name: "1.21.6",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 772,
        name: "1.21.8",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 773,
        name: "1.21.9",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 774,
        name: "1.21.11",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 775,
        name: "26.1",
        login_finished_session_id: false,
    },
    ProtocolVersion {
        number: 776,
        name: "26.2",
        login_finished_session_id: true,
    },
    ProtocolVersion {
        number: 777,
        name: "26.3",
        login_finished_session_id: true,
    },
];

fn latest_protocol_version() -> ProtocolVersion {
    PROTOCOL_VERSIONS[PROTOCOL_VERSIONS.len() - 1]
}

fn protocol_version_by_number(number: i32) -> Option<ProtocolVersion> {
    PROTOCOL_VERSIONS
        .iter()
        .copied()
        .find(|v| v.number == number)
}

fn validate_protocol_version(number: u32) -> XResult<()> {
    if number == 0 {
        return Ok(());
    }
    if protocol_version_by_number(number as i32).is_none() {
        return Err(format!(
            "unsupported protocol version {number} (supported: {} ({}) to {} ({}))",
            PROTOCOL_VERSIONS[0].number,
            PROTOCOL_VERSIONS[0].name,
            PROTOCOL_VERSIONS[PROTOCOL_VERSIONS.len() - 1].number,
            PROTOCOL_VERSIONS[PROTOCOL_VERSIONS.len() - 1].name
        ));
    }
    Ok(())
}

// Packet ids shared by 767..777.
const HANDSHAKE_SERVERBOUND_INTENTION: i32 = 0x00;
const STATUS_SERVERBOUND_REQUEST: i32 = 0x00;
const STATUS_SERVERBOUND_PING: i32 = 0x01;
const STATUS_CLIENTBOUND_RESPONSE: i32 = 0x00;
const STATUS_CLIENTBOUND_PONG: i32 = 0x01;

const LOGIN_SB_START: i32 = 0x00;
const LOGIN_SB_KEY: i32 = 0x01;
const LOGIN_SB_CUSTOM_QUERY_ANSWER: i32 = 0x02;
const LOGIN_SB_ACKNOWLEDGED: i32 = 0x03;
const LOGIN_SB_COOKIE_RESPONSE: i32 = 0x04;
const LOGIN_CB_DISCONNECT: i32 = 0x00;
const LOGIN_CB_HELLO: i32 = 0x01;
const LOGIN_CB_FINISHED: i32 = 0x02;
const LOGIN_CB_COMPRESSION: i32 = 0x03;
const LOGIN_CB_CUSTOM_QUERY: i32 = 0x04;
const LOGIN_CB_COOKIE_REQUEST: i32 = 0x05;

const CFG_SB_COOKIE_RESPONSE: i32 = 0x01;
const CFG_SB_CUSTOM_PAYLOAD: i32 = 0x02;
const CFG_SB_KEEP_ALIVE: i32 = 0x04;
const CFG_SB_PONG: i32 = 0x05;
const CFG_CB_COOKIE_REQUEST: i32 = 0x00;
const CFG_CB_CUSTOM_PAYLOAD: i32 = 0x01;
const CFG_CB_DISCONNECT: i32 = 0x02;
const CFG_CB_KEEP_ALIVE: i32 = 0x04;
const CFG_CB_PING: i32 = 0x05;

const DISCONNECT_TRANSFERS_DISABLED: &str =
    r#"{"translate":"multiplayer.disconnect.transfers_disabled"}"#;
const DISCONNECT_UNVERIFIED_USERNAME: &str =
    r#"{"translate":"multiplayer.disconnect.unverified_username"}"#;
const DISCONNECT_AUTH_SERVERS_DOWN: &str =
    r#"{"translate":"multiplayer.disconnect.authservers_down"}"#;
const DISCONNECT_NOT_WHITELISTED: &str =
    r#"{"translate":"multiplayer.disconnect.not_whitelisted"}"#;

fn generic_reason(exception: &str) -> String {
    format!(
        r#"{{"translate":"disconnect.genericReason","with":["{}"]}}"#,
        json_escape(exception)
    )
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

const EXCEPTION_INVALID_USERNAME: &str =
    "Internal Exception: java.lang.IllegalStateException: Invalid characters in username";
const EXCEPTION_NAME_TOO_LONG: &str = "Internal Exception: io.netty.handler.codec.DecoderException: Failed to decode packet 'serverbound/minecraft:hello'";
const EXCEPTION_UNEXPECTED_HELLO: &str =
    "Internal Exception: java.lang.IllegalStateException: Unexpected hello packet";
const EXCEPTION_UNEXPECTED_KEY: &str =
    "Internal Exception: java.lang.IllegalStateException: Unexpected key packet";
const EXCEPTION_PROTOCOL_ERROR: &str =
    "Internal Exception: java.lang.IllegalStateException: Protocol error";

fn login_reject_reason(server: ProtocolVersion, client_protocol: i32) -> String {
    let key = if client_protocol < 754 {
        "multiplayer.disconnect.outdated_client"
    } else {
        "multiplayer.disconnect.incompatible"
    };
    format!(
        r#"{{"translate":"{key}","with":["{}"]}}"#,
        json_escape(server.name)
    )
}

fn is_protocol_version_reject(reason: &str) -> bool {
    reason.contains("multiplayer.disconnect.incompatible")
        || reason.contains("multiplayer.disconnect.outdated_client")
}

fn encode_varint(value: i32, out: &mut Vec<u8>) {
    let mut u = value as u32;
    loop {
        let mut b = (u & 0x7f) as u8;
        u >>= 7;
        if u != 0 {
            b |= 0x80;
        }
        out.push(b);
        if u == 0 {
            break;
        }
    }
}

fn varint_size(value: i32) -> usize {
    let mut u = value as u32;
    let mut size = 0;
    for _ in 0..5 {
        size += 1;
        u >>= 7;
        if u == 0 {
            break;
        }
    }
    size
}

fn decode_varint_slice(input: &[u8], pos: &mut usize) -> XResult<i32> {
    let mut value = 0u32;
    for index in 0..5 {
        if *pos >= input.len() {
            return Err("read varint: missing byte".into());
        }
        let b = input[*pos];
        *pos += 1;
        if index == 4 && (b & 0xf0) != 0 {
            return Err("read varint: too large".into());
        }
        value |= u32::from(b & 0x7f) << (7 * index);
        if b & 0x80 == 0 {
            let parsed = value as i32;
            let length = index + 1;
            if length != varint_size(parsed) {
                return Err("read varint: non-canonical encoding".into());
            }
            return Ok(parsed);
        }
    }
    Err("read varint: too large".into())
}

struct SliceReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn rest(&mut self) -> Vec<u8> {
        let out = self.data[self.pos..].to_vec();
        self.pos = self.data.len();
        out
    }

    fn read_exact(&mut self, n: usize) -> XResult<Vec<u8>> {
        if self.pos + n > self.data.len() {
            return Err("read field: unexpected end".into());
        }
        let out = self.data[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(out)
    }

    fn read_varint(&mut self) -> XResult<i32> {
        decode_varint_slice(self.data, &mut self.pos)
    }

    fn read_string(&mut self) -> XResult<String> {
        let length = self.read_varint()?;
        if !(0..=4096).contains(&length) {
            return Err(format!("read string: bad length: {length}"));
        }
        let bytes = self.read_exact(length as usize)?;
        String::from_utf8(bytes).map_err(|_| "read string: invalid utf-8".to_string())
    }

    fn read_bytes(&mut self) -> XResult<Vec<u8>> {
        let length = self.read_varint()?;
        if !(0..1024).contains(&length) {
            return Err(format!("read bytes: invalid size: {length}"));
        }
        self.read_exact(length as usize)
    }

    fn read_u16(&mut self) -> XResult<u16> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_i64(&mut self) -> XResult<i64> {
        let b = self.read_exact(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(&b);
        Ok(i64::from_be_bytes(arr))
    }

    fn read_i32(&mut self) -> XResult<i32> {
        let b = self.read_exact(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_bool(&mut self) -> XResult<bool> {
        let b = self.read_exact(1)?;
        match b[0] {
            0 => Ok(false),
            1 => Ok(true),
            v => Err(format!("read boolean: invalid value: {v}")),
        }
    }

    fn read_uuid(&mut self) -> XResult<[u8; 16]> {
        let b = self.read_exact(16)?;
        let mut out = [0u8; 16];
        out.copy_from_slice(&b);
        Ok(out)
    }
}

fn put_varint(value: i32, out: &mut Vec<u8>) {
    encode_varint(value, out);
}

fn put_string(value: &str, out: &mut Vec<u8>) {
    put_varint(value.len() as i32, out);
    out.extend_from_slice(value.as_bytes());
}

fn put_bytes(value: &[u8], out: &mut Vec<u8>) {
    put_varint(value.len() as i32, out);
    out.extend_from_slice(value);
}

fn put_u16(value: u16, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_i64(value: i64, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_i32(value: i32, out: &mut Vec<u8>) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_bool(value: bool, out: &mut Vec<u8>) {
    out.push(u8::from(value));
}

fn encode_packet_body(packet_id: i32, data: &[u8]) -> XResult<Vec<u8>> {
    if data.len() > MAX_PACKET_DATA_LENGTH {
        return Err(format!("write packet: bad length: {}", data.len()));
    }
    let mut body = Vec::with_capacity(varint_size(packet_id) + data.len());
    put_varint(packet_id, &mut body);
    body.extend_from_slice(data);
    if body.len() > MAX_PACKET_BODY_LENGTH {
        return Err(format!("write packet: bad length: {}", body.len()));
    }
    Ok(body)
}

fn decode_packet_body(body: &[u8]) -> XResult<(i32, Vec<u8>)> {
    if body.is_empty() || body.len() > MAX_PACKET_BODY_LENGTH {
        return Err(format!("read packet: bad length: {}", body.len()));
    }
    let mut pos = 0;
    let id = decode_varint_slice(body, &mut pos)?;
    let data = body[pos..].to_vec();
    if data.len() > MAX_PACKET_DATA_LENGTH {
        return Err(format!("read packet: bad length: {}", data.len()));
    }
    Ok((id, data))
}

// ---------------------------------------------------------------------------
// CFB8 AES stream cipher
// ---------------------------------------------------------------------------

struct Cfb8 {
    cipher: Aes128,
    iv: [u8; 16],
    decrypt: bool,
}

impl Cfb8 {
    fn new(key: &[u8], decrypt: bool) -> XResult<Self> {
        if key.len() != 16 {
            return Err("new aes cipher: invalid key size".into());
        }
        let key_arr: [u8; 16] = key.try_into().map_err(|_| "invalid aes key")?;
        let mut iv = [0u8; 16];
        iv.copy_from_slice(key);
        Ok(Self {
            cipher: Aes128::new(GenericArray::from_slice(&key_arr)),
            iv,
            decrypt,
        })
    }

    fn xor(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            let mut block = GenericArray::clone_from_slice(&self.iv);
            self.cipher.encrypt_block(&mut block);
            let ks = block[0];
            let new_byte = if self.decrypt {
                let c = *b;
                *b ^= ks;
                c
            } else {
                let p = *b ^ ks;
                *b = p;
                p
            };
            self.iv.copy_within(1..16, 0);
            self.iv[15] = new_byte;
        }
    }
}

// ---------------------------------------------------------------------------
// RSA math
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn one() -> Self {
        Self { limbs: vec![1] }
    }

    fn from_u64(v: u64) -> Self {
        let mut s = Self { limbs: vec![v] };
        s.normalize();
        s
    }

    fn from_limbs(limbs: Vec<u64>) -> Self {
        let mut s = Self { limbs };
        s.normalize();
        s
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        let mut end = bytes.len();
        while end > 0 {
            let start = end.saturating_sub(8);
            let mut v = 0u64;
            for &b in &bytes[start..end] {
                v = (v << 8) | u64::from(b);
            }
            limbs.push(v);
            end = start;
        }
        Self::from_limbs(limbs)
    }

    fn to_be_bytes_fixed(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut idx = len;
        for &limb in &self.limbs {
            let bytes = limb.to_be_bytes();
            for j in (0..8).rev() {
                if idx == 0 {
                    return out;
                }
                idx -= 1;
                out[idx] = bytes[j];
            }
        }
        out
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|l| l & 1 == 1)
    }

    fn cmp_u64(&self, v: u64) -> std::cmp::Ordering {
        if self.limbs.len() > 1 {
            return std::cmp::Ordering::Greater;
        }
        self.limbs.first().copied().unwrap_or(0).cmp(&v)
    }

    fn cmp_big(&self, other: &Self) -> std::cmp::Ordering {
        self.limbs.len().cmp(&other.limbs.len()).then_with(|| {
            for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                match a.cmp(b) {
                    std::cmp::Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            std::cmp::Ordering::Equal
        })
    }

    fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(last) => (self.limbs.len() - 1) * 64 + (64 - last.leading_zeros() as usize),
        }
    }

    fn get_bit(&self, index: usize) -> bool {
        let limb = index / 64;
        if limb >= self.limbs.len() {
            return false;
        }
        (self.limbs[limb] >> (index % 64)) & 1 == 1
    }

    fn add(&self, other: &Self) -> Self {
        let len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry = 0u128;
        for i in 0..len {
            let a = self.limbs.get(i).copied().unwrap_or(0) as u128;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u128;
            let s = a + b + carry;
            out.push(s as u64);
            carry = s >> 64;
        }
        if carry != 0 {
            out.push(carry as u64);
        }
        Self::from_limbs(out)
    }

    fn add_u64(&self, v: u64) -> Self {
        self.add(&Self::from_u64(v))
    }

    fn sub(&self, other: &Self) -> Self {
        let mut out = vec![0u64; self.limbs.len()];
        let mut borrow = 0u128;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as u128;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u128 + borrow;
            if a >= b {
                out[i] = (a - b) as u64;
                borrow = 0;
            } else {
                out[i] = ((1u128 << 64) + a - b) as u64;
                borrow = 1;
            }
        }
        Self::from_limbs(out)
    }

    fn sub_u64(&self, v: u64) -> Self {
        self.sub(&Self::from_u64(v))
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut res = vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.limbs.iter().enumerate() {
                let s = res[i + j] as u128 + (a as u128) * (b as u128) + carry;
                res[i + j] = s as u64;
                carry = s >> 64;
            }
            let mut k = i + other.limbs.len();
            while carry != 0 && k < res.len() {
                let s = res[k] as u128 + carry;
                res[k] = s as u64;
                carry = s >> 64;
                k += 1;
            }
        }
        Self::from_limbs(res)
    }

    fn mul_small(&self, m: u64) -> Self {
        self.mul(&Self::from_u64(m))
    }

    fn shl1(&self) -> Self {
        let mut out = Vec::with_capacity(self.limbs.len() + 1);
        let mut carry = 0u64;
        for &limb in &self.limbs {
            let next_carry = limb >> 63;
            out.push((limb << 1) | carry);
            carry = next_carry;
        }
        if carry != 0 {
            out.push(carry);
        }
        Self::from_limbs(out)
    }

    fn shr_bits(&self, bits: usize) -> Self {
        let limb_shift = bits / 64;
        let bit_shift = bits % 64;
        if limb_shift >= self.limbs.len() {
            return Self::zero();
        }
        let mut out = Vec::with_capacity(self.limbs.len() - limb_shift);
        for i in limb_shift..self.limbs.len() {
            let mut v = self.limbs[i] >> bit_shift;
            if bit_shift > 0
                && let Some(&next) = self.limbs.get(i + 1)
            {
                v |= next << (64 - bit_shift);
            }
            out.push(v);
        }
        Self::from_limbs(out)
    }

    fn trailing_zeros(&self) -> usize {
        for (i, &limb) in self.limbs.iter().enumerate() {
            if limb != 0 {
                return i * 64 + limb.trailing_zeros() as usize;
            }
        }
        0
    }

    fn mod_small(&self, m: u64) -> u64 {
        let mut rem = 0u128;
        for &limb in self.limbs.iter().rev() {
            rem = ((rem << 64) | limb as u128) % m as u128;
        }
        rem as u64
    }

    fn div_small(&self, d: u64) -> (Self, u64) {
        let mut q = vec![0u64; self.limbs.len()];
        let mut rem = 0u128;
        for i in (0..self.limbs.len()).rev() {
            let cur = (rem << 64) | self.limbs[i] as u128;
            q[i] = (cur / d as u128) as u64;
            rem = cur % d as u128;
        }
        (Self::from_limbs(q), rem as u64)
    }

    fn div_mod(&self, divisor: &Self) -> (Self, Self) {
        if divisor.is_zero() {
            return (Self::zero(), Self::zero());
        }
        use std::cmp::Ordering;
        if self.cmp_big(divisor) == Ordering::Less {
            return (Self::zero(), self.clone());
        }
        let mut quotient = Self::zero();
        let mut rem = Self::zero();
        let bits = self.bit_len();
        for bit in (0..bits).rev() {
            rem = rem.shl1();
            if self.get_bit(bit) {
                rem = rem.add_u64(1);
            }
            if rem.cmp_big(divisor) != Ordering::Less {
                rem = rem.sub(divisor);
                let limb = bit / 64;
                if quotient.limbs.len() <= limb {
                    quotient.limbs.resize(limb + 1, 0);
                }
                quotient.limbs[limb] |= 1 << (bit % 64);
            }
        }
        quotient.normalize();
        (quotient, rem)
    }
}

fn pad_limbs(input: &[u64], k: usize) -> Vec<u64> {
    let mut out = vec![0u64; k];
    let n = input.len().min(k);
    out[..n].copy_from_slice(&input[..n]);
    out
}

fn cmp_limbs(a: &[u64], b: &[u64]) -> std::cmp::Ordering {
    for i in (0..a.len().max(b.len())).rev() {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn sub_limbs_assign(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u128;
    for (i, slot) in a.iter_mut().enumerate() {
        let av = *slot as u128;
        let bv = b.get(i).copied().unwrap_or(0) as u128 + borrow;
        if av >= bv {
            *slot = (av - bv) as u64;
            borrow = 0;
        } else {
            *slot = ((1u128 << 64) + av - bv) as u64;
            borrow = 1;
        }
    }
}

struct Mont {
    n: Vec<u64>,
    k: usize,
    n0inv: u64,
    r2: Vec<u64>,
}

impl Mont {
    fn new(n: &BigUint) -> Option<Self> {
        if n.is_zero() || !n.is_odd() {
            return None;
        }
        let k = n.limbs.len();
        let n_limbs = pad_limbs(&n.limbs, k);
        let n0 = n_limbs[0];
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
        }
        let n0inv = inv.wrapping_neg();
        let mut x = BigUint::one();
        for _ in 0..(2 * 64 * k) {
            x = x.shl1();
            if x.cmp_big(n) != std::cmp::Ordering::Less {
                x = x.sub(n);
            }
        }
        let r2 = pad_limbs(&x.limbs, k);
        Some(Self {
            n: n_limbs,
            k,
            n0inv,
            r2,
        })
    }

    fn mul_limbs(&self, a: &[u64], b: &[u64]) -> Vec<u64> {
        let k = self.k;
        let mut t = vec![0u64; k + 2];
        for i in 0..k {
            let mut carry = 0u128;
            let ai = a.get(i).copied().unwrap_or(0) as u128;
            for (j, tj) in t.iter_mut().enumerate().take(k) {
                let s = *tj as u128 + ai * b.get(j).copied().unwrap_or(0) as u128 + carry;
                *tj = s as u64;
                carry = s >> 64;
            }
            let s = t[k] as u128 + carry;
            t[k] = s as u64;
            t[k + 1] = (s >> 64) as u64;
            let m = t[0].wrapping_mul(self.n0inv) as u128;
            let mut carry = (t[0] as u128 + m * self.n[0] as u128) >> 64;
            for j in 1..k {
                let s = t[j] as u128 + m * self.n[j] as u128 + carry;
                t[j - 1] = s as u64;
                carry = s >> 64;
            }
            let s = t[k] as u128 + carry;
            t[k - 1] = s as u64;
            t[k] = t[k + 1] + (s >> 64) as u64;
            t[k + 1] = 0;
        }
        let mut result = t[..k].to_vec();
        if t[k] != 0 || cmp_limbs(&result, &self.n) != std::cmp::Ordering::Less {
            sub_limbs_assign(&mut result, &self.n);
        }
        result
    }

    fn to_mont(&self, a: &[u64]) -> Vec<u64> {
        let padded = pad_limbs(a, self.k);
        self.mul_limbs(&padded, &self.r2)
    }

    fn unmont(&self, a: &[u64]) -> Vec<u64> {
        let mut one = vec![0u64; self.k];
        one[0] = 1;
        self.mul_limbs(a, &one)
    }

    fn pow_mont(&self, base: &BigUint, exp: &BigUint) -> Vec<u64> {
        let mut result = self.to_mont(&[1]);
        let base_m = self.to_mont(&base.limbs);
        let bits = exp.bit_len();
        for bit in (0..bits).rev() {
            result = self.mul_limbs(&result, &result);
            if exp.get_bit(bit) {
                result = self.mul_limbs(&result, &base_m);
            }
        }
        result
    }

    fn pow(&self, base: &BigUint, exp: &BigUint) -> BigUint {
        let base = if base.cmp_big(&BigUint::from_limbs(self.n.clone())) != std::cmp::Ordering::Less
        {
            let n = BigUint::from_limbs(self.n.clone());
            base.div_mod(&n).1
        } else {
            base.clone()
        };
        let m = self.pow_mont(&base, exp);
        BigUint::from_limbs(self.unmont(&m))
    }
}

fn pow_mod(base: &BigUint, exp: &BigUint, modulus: &BigUint) -> XResult<BigUint> {
    if modulus.is_zero() {
        return Err("modulus is zero".into());
    }
    if modulus.cmp_u64(1) == std::cmp::Ordering::Equal {
        return Ok(BigUint::zero());
    }
    let ctx = Mont::new(modulus).ok_or_else(|| "modulus must be odd".to_string())?;
    Ok(ctx.pow(base, exp))
}

fn pow_mod_u64(base: &BigUint, exp: u64, modulus: &BigUint) -> XResult<BigUint> {
    pow_mod(base, &BigUint::from_u64(exp), modulus)
}

const SMALL_PRIMES: [u64; 20] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
];

fn probably_prime(n: &BigUint) -> bool {
    if n.is_zero() {
        return false;
    }
    for &p in &SMALL_PRIMES {
        match n.cmp_u64(p) {
            std::cmp::Ordering::Equal => return true,
            std::cmp::Ordering::Less => return false,
            std::cmp::Ordering::Greater => {}
        }
        if n.mod_small(p) == 0 {
            return false;
        }
    }
    let n_minus_1 = n.sub_u64(1);
    let s = n_minus_1.trailing_zeros();
    if s == 0 {
        return false;
    }
    let d = n_minus_1.shr_bits(s);
    let Some(ctx) = Mont::new(n) else {
        return false;
    };
    let one_m = ctx.to_mont(&[1]);
    let neg1_m = ctx.to_mont(&n_minus_1.limbs);
    for &a in &SMALL_PRIMES {
        let a_big = BigUint::from_u64(a);
        if a_big.cmp_big(n) != std::cmp::Ordering::Less {
            continue;
        }
        let mut x = ctx.pow_mont(&a_big, &d);
        if x == one_m || x == neg1_m {
            continue;
        }
        let mut passed = false;
        for _ in 1..s {
            x = ctx.mul_limbs(&x, &x);
            if x == neg1_m {
                passed = true;
                break;
            }
            if x == one_m {
                break;
            }
        }
        if !passed {
            return false;
        }
    }
    true
}

struct Sha256Stream {
    seed: Vec<u8>,
    counter: u64,
    buf: Vec<u8>,
    off: usize,
}

impl Sha256Stream {
    fn new(seed: Vec<u8>) -> Self {
        Self {
            seed,
            counter: 0,
            buf: Vec::new(),
            off: 0,
        }
    }

    fn fill(&mut self, out: &mut [u8]) {
        let mut written = 0usize;
        while written < out.len() {
            if self.off >= self.buf.len() {
                let mut hasher = Sha256::new();
                hasher.update(&self.seed);
                hasher.update(format!("-{}", self.counter).as_bytes());
                self.counter += 1;
                self.buf = hasher.finalize().to_vec();
                self.off = 0;
            }
            let avail = self.buf.len() - self.off;
            let take = avail.min(out.len() - written);
            out[written..written + take].copy_from_slice(&self.buf[self.off..self.off + take]);
            self.off += take;
            written += take;
        }
    }

    fn read64(&mut self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.fill(&mut out);
        out
    }
}

fn derive_prime(stream: &mut Sha256Stream) -> BigUint {
    let mut p_bytes = stream.read64();
    p_bytes[0] |= 0xc0;
    p_bytes[63] |= 0x01;
    let mut p = BigUint::from_be_bytes(&p_bytes);
    loop {
        if probably_prime(&p) && p.sub_u64(1).mod_small(65537) != 0 {
            return p;
        }
        p = p.add_u64(2);
    }
}

#[derive(Clone, Debug)]
struct RsaKey {
    n: BigUint,
    e: u64,
    d: BigUint,
    public_der: Vec<u8>,
}

#[derive(Clone, Debug)]
struct RsaPublic {
    n: BigUint,
    e: u64,
}

impl RsaKey {
    fn public(&self) -> RsaPublic {
        RsaPublic {
            n: self.n.clone(),
            e: self.e,
        }
    }

    fn byte_len(&self) -> usize {
        self.n.bit_len().div_ceil(8)
    }
}

fn derive_key_from_streams(mut p_stream: Sha256Stream, mut q_stream: Sha256Stream) -> RsaKey {
    let p = derive_prime(&mut p_stream);
    let mut q = derive_prime(&mut q_stream);
    while p == q {
        q = q.add_u64(2);
        loop {
            if probably_prime(&q) && q.sub_u64(1).mod_small(65537) != 0 {
                break;
            }
            q = q.add_u64(2);
        }
    }
    let n = p.mul(&q);
    let phi = p.sub_u64(1).mul(&q.sub_u64(1));
    let phi_mod = phi.mod_small(65537);
    let mut d = BigUint::zero();
    for k in 1..=65537u64 {
        if (phi_mod * k + 1).is_multiple_of(65537) {
            let num = phi.mul_small(k).add_u64(1);
            d = num.div_small(65537).0;
            break;
        }
    }
    let key = RsaKey {
        n,
        e: 65537,
        d,
        public_der: Vec::new(),
    };
    let der = encode_pkix_public(&key.public());
    RsaKey {
        public_der: der,
        ..key
    }
}

fn derive_rsa_key(password: &str) -> RsaKey {
    let p_seed = format!("{password}-p-prime").into_bytes();
    let q_seed = format!("{password}-q-prime").into_bytes();
    derive_key_from_streams(Sha256Stream::new(p_seed), Sha256Stream::new(q_seed))
}

static RSA_CACHE: LazyLock<Mutex<HashMap<String, Arc<RsaKey>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn cached_rsa_key(key: &str, yggdrasil: bool) -> Arc<RsaKey> {
    let cache_key = if yggdrasil {
        format!("ygg\0{key}")
    } else {
        format!("pwd\0{key}")
    };
    if let Ok(cache) = RSA_CACHE.lock()
        && let Some(found) = cache.get(&cache_key)
    {
        return Arc::clone(found);
    }
    let key = if yggdrasil {
        let mut ps = [0u8; 32];
        let mut qs = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut ps);
        rand::thread_rng().fill_bytes(&mut qs);
        derive_key_from_streams(
            Sha256Stream::new(ps.to_vec()),
            Sha256Stream::new(qs.to_vec()),
        )
    } else {
        derive_rsa_key(key)
    };
    let key = Arc::new(key);
    if let Ok(mut cache) = RSA_CACHE.lock() {
        cache.insert(cache_key, Arc::clone(&key));
    }
    key
}

// DER helpers.
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let mut bytes = Vec::new();
        let mut v = len;
        while v > 0 {
            bytes.push((v & 0xff) as u8);
            v >>= 8;
        }
        bytes.reverse();
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend_from_slice(&bytes);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + content.len() + 4);
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_uint_bytes(bytes_be: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start + 1 < bytes_be.len() && bytes_be[start] == 0 {
        start += 1;
    }
    let mut out = Vec::with_capacity(bytes_be.len() - start + 1);
    if bytes_be[start] & 0x80 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&bytes_be[start..]);
    out
}

fn encode_pkix_public(pubkey: &RsaPublic) -> Vec<u8> {
    let n_bytes = pubkey.n.to_be_bytes_fixed(pubkey.n.bit_len().div_ceil(8));
    let e_bytes = pubkey.e.to_be_bytes();
    let mut rsa_seq = Vec::new();
    rsa_seq.extend_from_slice(&der_tlv(0x02, &der_uint_bytes(&n_bytes)));
    rsa_seq.extend_from_slice(&der_tlv(0x02, &der_uint_bytes(&e_bytes)));
    let rsa_seq = der_tlv(0x30, &rsa_seq);
    let mut bitstr_content = vec![0u8];
    bitstr_content.extend_from_slice(&rsa_seq);
    let bitstr = der_tlv(0x03, &bitstr_content);
    // OID 1.2.840.113549.1.1.1 + NULL
    let oid = der_tlv(
        0x06,
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
    );
    let null = der_tlv(0x05, &[]);
    let mut alg = Vec::new();
    alg.extend_from_slice(&oid);
    alg.extend_from_slice(&null);
    let alg = der_tlv(0x30, &alg);
    let mut outer = Vec::new();
    outer.extend_from_slice(&alg);
    outer.extend_from_slice(&bitstr);
    der_tlv(0x30, &outer)
}

fn parse_der_tlv(input: &[u8]) -> XResult<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return Err("malformed DER".into());
    }
    let tag = input[0];
    let first = input[1];
    let (len, header) = if first & 0x80 == 0 {
        (first as usize, 2usize)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err("malformed DER length".into());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        (len, 2 + n)
    };
    if input.len() < header + len {
        return Err("malformed DER value".into());
    }
    Ok((tag, &input[header..header + len], &input[header + len..]))
}

fn parse_pkix_public(der: &[u8]) -> XResult<RsaPublic> {
    let (tag, outer, _) = parse_der_tlv(der)?;
    if tag != 0x30 {
        return Err("parse server public key: not a sequence".into());
    }
    let (alg_tag, _, rest) = parse_der_tlv(outer)?;
    if alg_tag != 0x30 {
        return Err("parse server public key: bad algorithm".into());
    }
    let (bit_tag, bit_content, _) = parse_der_tlv(rest)?;
    if bit_tag != 0x03 || bit_content.is_empty() || bit_content[0] != 0 {
        return Err("parse server public key: bad bit string".into());
    }
    let (seq_tag, seq_content, _) = parse_der_tlv(&bit_content[1..])?;
    if seq_tag != 0x30 {
        return Err("parse server public key: bad rsa key".into());
    }
    let (n_tag, n_content, rest) = parse_der_tlv(seq_content)?;
    if n_tag != 0x02 || n_content.is_empty() || n_content[0] & 0x80 != 0 {
        return Err("parse server public key: bad modulus".into());
    }
    let (e_tag, e_content, _) = parse_der_tlv(rest)?;
    if e_tag != 0x02 || e_content.is_empty() || e_content[0] & 0x80 != 0 {
        return Err("parse server public key: bad exponent".into());
    }
    let n = BigUint::from_be_bytes(n_content);
    if e_content.len() > 8 {
        return Err("parse server public key: exponent too large".into());
    }
    let mut e = 0u64;
    for &b in e_content {
        e = (e << 8) | u64::from(b);
    }
    Ok(RsaPublic { n, e })
}

fn rsa_encrypt(pubkey: &RsaPublic, msg: &[u8]) -> XResult<Vec<u8>> {
    let k = pubkey.n.bit_len().div_ceil(8);
    if k < 11 || msg.len() > k - 11 {
        return Err("encrypt message too long".into());
    }
    let ps_len = k - 3 - msg.len();
    let mut em = vec![0u8; k];
    em[1] = 2;
    let mut rng = rand::thread_rng();
    for b in &mut em[2..2 + ps_len] {
        loop {
            let v = rng.gen_range(1..=255u8);
            *b = v;
            if v != 0 {
                break;
            }
        }
    }
    em[2 + ps_len] = 0;
    em[3 + ps_len..].copy_from_slice(msg);
    let m = BigUint::from_be_bytes(&em);
    let c = pow_mod_u64(&m, pubkey.e, &pubkey.n)?;
    Ok(c.to_be_bytes_fixed(k))
}

fn rsa_decrypt(key: &RsaKey, ciphertext: &[u8]) -> XResult<Vec<u8>> {
    let k = key.byte_len();
    if ciphertext.is_empty() || ciphertext.len() > k {
        return Err("decryption error".into());
    }
    let mut padded = vec![0u8; k];
    padded[k - ciphertext.len()..].copy_from_slice(ciphertext);
    let c = BigUint::from_be_bytes(&padded);
    let m = pow_mod(&c, &key.d, &key.n)?;
    let em = m.to_be_bytes_fixed(k);
    if em.len() < 11 || em[0] != 0 || em[1] != 2 {
        return Err("decryption error".into());
    }
    let sep = em[2..]
        .iter()
        .position(|&b| b == 0)
        .map(|p| p + 2)
        .ok_or_else(|| "decryption error".to_string())?;
    if sep < 10 || em[2..sep].contains(&0) {
        return Err("decryption error".into());
    }
    Ok(em[sep + 1..].to_vec())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn challenges_equal(want: &[u8], got: &[u8]) -> bool {
    if got.len() < want.len() {
        return false;
    }
    constant_time_eq(want, &got[..want.len()])
}

fn rsa_verify_sha1(pubkey: &RsaPublic, value: &str, signature: &str) -> XResult<()> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(signature)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(signature))
        .map_err(|e| format!("decode property signature: {e}"))?;
    let k = pubkey.n.bit_len().div_ceil(8);
    if raw.len() > k {
        return Err("verify property signature: signature too long".into());
    }
    let mut padded = vec![0u8; k];
    padded[k - raw.len()..].copy_from_slice(&raw);
    let s = BigUint::from_be_bytes(&padded);
    let m = pow_mod_u64(&s, pubkey.e, &pubkey.n)?;
    let em = m.to_be_bytes_fixed(k);
    let digest = Sha1::digest(value.as_bytes());
    let prefix: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    let tlen = prefix.len() + digest.len();
    if k < tlen + 11 {
        return Err("verify property signature: key too small".into());
    }
    let ps_len = k - 3 - tlen;
    let mut expected = vec![0u8; k];
    expected[1] = 1;
    for b in &mut expected[2..2 + ps_len] {
        *b = 0xff;
    }
    expected[2 + ps_len] = 0;
    expected[3 + ps_len..3 + ps_len + prefix.len()].copy_from_slice(&prefix);
    expected[3 + ps_len + prefix.len()..].copy_from_slice(&digest);
    if em != expected {
        return Err("verify property signature: invalid signature".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Login profiles / Yggdrasil
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct LoginProperty {
    name: String,
    value: String,
    signature: String,
    signed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LoginProfile {
    username: String,
    uuid: [u8; 16],
    properties: Vec<LoginProperty>,
}

impl LoginProfile {
    fn textures(&self) -> Option<&LoginProperty> {
        self.properties.iter().find(|p| p.name == "textures")
    }
}

fn same_profile_identity(a: &LoginProfile, b_username: &str, b_uuid: &[u8; 16]) -> bool {
    a.username == b_username && &a.uuid == b_uuid
}

fn same_login_profile(a: &LoginProfile, b: &LoginProfile) -> bool {
    if a.username != b.username || a.uuid != b.uuid {
        return false;
    }
    match (a.textures(), b.textures()) {
        (None, None) => true,
        (Some(at), Some(bt)) => at.value == bt.value && at.signature == bt.signature,
        _ => false,
    }
}

fn profiles_from_config(configured: &[ProfileConfig]) -> XResult<Vec<LoginProfile>> {
    let mut profiles = Vec::with_capacity(configured.len());
    for p in configured {
        if p.username.is_empty() {
            return Err("invalid profile".into());
        }
        profiles.push(LoginProfile {
            username: p.username.clone(),
            uuid: p.uuid,
            properties: vec![LoginProperty {
                name: "textures".into(),
                value: p.textures_value.clone(),
                signature: p.textures_signature.clone(),
                signed: true,
            }],
        });
    }
    Ok(profiles)
}

fn find_profile(
    profiles: &[LoginProfile],
    username: &str,
    uuid: &[u8; 16],
) -> Option<LoginProfile> {
    profiles
        .iter()
        .find(|p| same_profile_identity(p, username, uuid))
        .cloned()
}

fn write_login_finished(
    profile: &LoginProfile,
    version: ProtocolVersion,
    out: &mut Vec<u8>,
) -> XResult<()> {
    let mut data = Vec::new();
    data.extend_from_slice(&profile.uuid);
    put_string(&profile.username, &mut data);
    put_varint(profile.properties.len() as i32, &mut data);
    for prop in &profile.properties {
        put_string(&prop.name, &mut data);
        put_string(&prop.value, &mut data);
        put_bool(prop.signed, &mut data);
        if prop.signed {
            put_string(&prop.signature, &mut data);
        }
    }
    if version.login_finished_session_id {
        data.extend_from_slice(&server_session_id());
    }
    *out = encode_packet_body(LOGIN_CB_FINISHED, &data)?;
    Ok(())
}

fn server_session_id() -> [u8; 16] {
    static SESSION: LazyLock<[u8; 16]> = LazyLock::new(|| {
        let mut id = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut id);
        id
    });
    *SESSION
}

fn minecraft_server_id(server_id: &str, shared_secret: &[u8], public_key: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(server_id.as_bytes());
    hasher.update(shared_secret);
    hasher.update(public_key);
    let mut digest = hasher.finalize().to_vec();
    let negative = digest[0] & 0x80 != 0;
    if negative {
        let mut carry = true;
        for b in digest.iter_mut().rev() {
            *b = !*b;
            if carry {
                let (v, overflow) = b.overflowing_add(1);
                *b = v;
                carry = overflow;
            }
        }
    }
    let rendered = hex::encode(&digest);
    let trimmed = rendered.trim_start_matches('0');
    let rendered = if trimmed.is_empty() { "0" } else { trimmed };
    if negative {
        format!("-{rendered}")
    } else {
        rendered.to_owned()
    }
}

#[derive(Serialize)]
struct YggAgent {
    name: &'static str,
    version: i32,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct YggAuthRequest<'a> {
    agent: YggAgent,
    username: &'a str,
    password: &'a str,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct YggProfile {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct YggAuthResponse {
    access_token: String,
    client_token: Option<String>,
    available_profiles: Option<Vec<YggProfile>>,
    selected_profile: Option<YggProfile>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct YggRefreshRequest<'a> {
    access_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selected_profile: Option<&'a YggProfile>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct YggRefreshResponse {
    access_token: String,
    client_token: Option<String>,
    selected_profile: Option<YggProfile>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct YggJoinRequest<'a> {
    access_token: &'a str,
    selected_profile: String,
    server_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct YggProperty {
    name: String,
    value: String,
    #[serde(default)]
    signature: String,
}

#[derive(Deserialize)]
struct YggAccountProfile {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    properties: Vec<YggProperty>,
}

#[derive(Deserialize)]
struct YggMetadata {
    #[serde(rename = "signaturePublickey", default)]
    signature_public_key: String,
}

fn normalize_minecraft_uuid_str(value: &str) -> XResult<[u8; 16]> {
    normalize_uuid(value).map_err(|e| format!("invalid minecraft UUID {value:?}: {e}"))
}

#[derive(Clone)]
struct YggToken {
    access_token: String,
    client_token: Option<String>,
    profile: YggProfile,
}

struct YggClient {
    client: reqwest::Client,
    token: Option<YggToken>,
    signature_key: Option<RsaPublic>,
}

impl YggClient {
    fn new() -> Self {
        Self {
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(YGGDRASIL_REQUEST_TIMEOUT_SECS))
                .build()
                .expect("http client"),
            token: None,
            signature_key: None,
        }
    }

    fn endpoint(api: &str, parts: &[&str]) -> String {
        let base = api.trim_end_matches('/');
        format!("{base}/{}", parts.join("/"))
    }

    async fn request_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<Vec<u8>>,
    ) -> XResult<T> {
        let mut req = self
            .client
            .request(method, url)
            .header("Accept", "application/json");
        if let Some(body) = body {
            req = req.header("Content-Type", "application/json").body(body);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("yggdrasil request: {e}"))?;
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("read yggdrasil response: {e}"))?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes);
            return Err(format!("yggdrasil request failed ({status}): {text}"));
        }
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            return serde_json::from_slice(b"null")
                .map_err(|e| format!("decode yggdrasil response: {e}"));
        }
        serde_json::from_slice(&bytes).map_err(|e| format!("decode yggdrasil response: {e}"))
    }

    async fn request_empty(
        &self,
        method: reqwest::Method,
        url: &str,
        body: Option<Vec<u8>>,
    ) -> XResult<()> {
        let mut req = self
            .client
            .request(method, url)
            .header("Accept", "application/json");
        if let Some(body) = body {
            req = req.header("Content-Type", "application/json").body(body);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("yggdrasil request: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let bytes = resp.bytes().await.unwrap_or_default();
            return Err(format!(
                "yggdrasil request failed ({status}): {}",
                String::from_utf8_lossy(&bytes)
            ));
        }
        Ok(())
    }

    fn select_profile(cfg: &YggConfig, resp: &YggAuthResponse) -> XResult<YggProfile> {
        let available = resp.available_profiles.clone().unwrap_or_default();
        if !cfg.player.is_empty() {
            if let Some(p) = available.iter().find(|p| p.name == cfg.player) {
                return Ok(p.clone());
            }
            if let Some(p) = available
                .iter()
                .find(|p| p.name.eq_ignore_ascii_case(&cfg.player))
            {
                return Ok(p.clone());
            }
            return Err(format!(
                "yggdrasil profile {:?} is not available for this account",
                cfg.player
            ));
        }
        if let Some(selected) = &resp.selected_profile {
            return Ok(selected.clone());
        }
        if available.len() == 1 {
            return Ok(available[0].clone());
        }
        if available.is_empty() {
            return Err("yggdrasil account has no available profiles".into());
        }
        let names: Vec<_> = available.iter().map(|p| p.name.clone()).collect();
        Err(format!(
            "yggdrasil account has multiple profiles ({}), set \"player\" to choose one",
            names.join(", ")
        ))
    }

    fn same_ygg_id(a: &str, b: &str) -> bool {
        a.replace('-', "").eq_ignore_ascii_case(&b.replace('-', ""))
    }

    async fn login_locked(&mut self, cfg: &YggConfig) -> XResult<YggToken> {
        if let Some(token) = &self.token
            && !token.access_token.is_empty()
            && !token.profile.id.is_empty()
        {
            return Ok(token.clone());
        }
        let body = serde_json::to_vec(&YggAuthRequest {
            agent: YggAgent {
                name: "Minecraft",
                version: 1,
            },
            username: &cfg.username,
            password: &cfg.password,
        })
        .map_err(|e| format!("encode yggdrasil request: {e}"))?;
        let url = Self::endpoint(&cfg.api, &["authserver", "authenticate"]);
        let resp: YggAuthResponse = self
            .request_json(reqwest::Method::POST, &url, Some(body))
            .await
            .map_err(|e| format!("yggdrasil authenticate: {e}"))?;
        if resp.access_token.is_empty() {
            return Err("yggdrasil authenticate: empty access token".into());
        }
        let profile = Self::select_profile(cfg, &resp)?;
        let _ = normalize_minecraft_uuid_str(&profile.id)?;
        let mut token = YggToken {
            access_token: resp.access_token.clone(),
            client_token: resp.client_token.clone(),
            profile: profile.clone(),
        };
        let selected_matches = resp
            .selected_profile
            .as_ref()
            .is_some_and(|s| Self::same_ygg_id(&s.id, &profile.id));
        if !selected_matches {
            let body = serde_json::to_vec(&YggRefreshRequest {
                access_token: &token.access_token,
                client_token: token.client_token.as_deref(),
                selected_profile: Some(&profile),
            })
            .map_err(|e| format!("encode yggdrasil request: {e}"))?;
            let url = Self::endpoint(&cfg.api, &["authserver", "refresh"]);
            let refreshed: YggRefreshResponse = self
                .request_json(reqwest::Method::POST, &url, Some(body))
                .await
                .map_err(|e| format!("yggdrasil refresh: {e}"))?;
            if refreshed.access_token.is_empty() {
                return Err("yggdrasil refresh: empty access token".into());
            }
            token.access_token = refreshed.access_token;
            if let Some(ct) = refreshed.client_token
                && !ct.is_empty()
            {
                token.client_token = Some(ct);
            }
            if let Some(p) = refreshed.selected_profile {
                token.profile = p;
            }
        }
        self.token = Some(token.clone());
        Ok(token)
    }

    async fn login(&mut self, cfg: &YggConfig) -> XResult<YggToken> {
        self.login_locked(cfg).await
    }

    async fn join(&mut self, cfg: &YggConfig, server_id: &str) -> XResult<YggToken> {
        let mut last_err = String::new();
        for _ in 0..2 {
            let token = self.login_locked(cfg).await?;
            let body = serde_json::to_vec(&YggJoinRequest {
                access_token: &token.access_token,
                selected_profile: token.profile.id.replace('-', ""),
                server_id,
            })
            .map_err(|e| format!("encode yggdrasil request: {e}"))?;
            let url = Self::endpoint(&cfg.api, &["sessionserver", "session", "minecraft", "join"]);
            match self
                .request_empty(reqwest::Method::POST, &url, Some(body))
                .await
            {
                Ok(()) => return Ok(token),
                Err(e) => {
                    let retry = e.contains("403") || e.contains("ForbiddenOperationException");
                    last_err = e;
                    if !retry {
                        break;
                    }
                    self.token = None;
                }
            }
        }
        Err(format!("yggdrasil join: {last_err}"))
    }

    fn parse_public_key(value: &str) -> XResult<RsaPublic> {
        let value = value.trim();
        if value.is_empty() {
            return Err("yggdrasil api does not expose signaturePublickey".into());
        }
        let der = if value.contains("BEGIN") {
            let b64: String = value
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect::<Vec<_>>()
                .concat();
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| format!("decode signaturePublickey: {e}"))?
        } else {
            let joined: String = value.split_whitespace().collect();
            base64::engine::general_purpose::STANDARD
                .decode(joined)
                .map_err(|e| format!("decode signaturePublickey: {e}"))?
        };
        parse_pkix_public(&der).map_err(|e| format!("parse signaturePublickey: {e}"))
    }

    async fn fetch_signature_key(&self, cfg: &YggConfig) -> XResult<RsaPublic> {
        let base = cfg.api.trim_end_matches('/');
        let mut endpoints = vec![cfg.api.clone()];
        if !base.is_empty() && !cfg.api.ends_with('/') {
            endpoints.push(format!("{base}/"));
        }
        let mut last_err = String::new();
        for endpoint in endpoints {
            match self
                .request_json::<YggMetadata>(reqwest::Method::GET, &endpoint, None)
                .await
            {
                Ok(meta) => {
                    return Self::parse_public_key(&meta.signature_public_key);
                }
                Err(e) => last_err = e,
            }
        }
        Err(format!("yggdrasil metadata: {last_err}"))
    }

    async fn verify_login_profile(
        &mut self,
        cfg: &YggConfig,
        profile: &LoginProfile,
    ) -> XResult<()> {
        let Some(textures) = profile.textures() else {
            return Err("login success has no textures property".into());
        };
        if !textures.signed || textures.signature.is_empty() {
            return Err("textures property is not signed".into());
        }
        if let Some(key) = self.signature_key.clone()
            && rsa_verify_sha1(&key, &textures.value, &textures.signature).is_ok()
        {
            return Ok(());
        }
        let key = self
            .fetch_signature_key(cfg)
            .await
            .map_err(|e| format!("fetch texture signature key: {e}"))?;
        if rsa_verify_sha1(&key, &textures.value, &textures.signature).is_ok() {
            self.signature_key = Some(key);
            return Ok(());
        }
        let key = self
            .fetch_signature_key(cfg)
            .await
            .map_err(|e| format!("refresh texture signature key: {e}"))?;
        rsa_verify_sha1(&key, &textures.value, &textures.signature)
            .map_err(|e| format!("invalid textures signature: {e}"))?;
        self.signature_key = Some(key);
        Ok(())
    }
}

async fn ygg_has_joined(
    client: &reqwest::Client,
    api: &str,
    username: &str,
    server_id: &str,
) -> XResult<Option<YggAccountProfile>> {
    let url = format!(
        "{}/sessionserver/session/minecraft/hasJoined",
        api.trim_end_matches('/')
    );
    let resp = client
        .get(&url)
        .query(&[("serverId", server_id), ("username", username)])
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| format!("yggdrasil hasJoined: {e}"))?;
    let status = resp.status();
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("read yggdrasil response: {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "yggdrasil hasJoined: status {}: {}",
            status,
            String::from_utf8_lossy(&bytes)
        ));
    }
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let profile: YggAccountProfile =
        serde_json::from_slice(&bytes).map_err(|e| format!("decode yggdrasil response: {e}"))?;
    if profile.id.is_empty() && profile.name.is_empty() {
        return Ok(None);
    }
    Ok(Some(profile))
}

// ---------------------------------------------------------------------------
// Padding schedule
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PadDirection {
    ClientToServer,
    ServerToClient,
}

#[derive(Clone, Copy, Debug, Default)]
struct PadDelay {
    min_ms: i64,
    max_ms: i64,
}

impl PadDelay {
    fn new(min_ms: i64, max_ms: i64) -> Self {
        Self { min_ms, max_ms }
    }
}

#[derive(Clone, Debug)]
struct PadVariant {
    chunks: Vec<usize>,
    delays: Vec<PadDelay>,
}

#[derive(Clone, Debug)]
struct PadTurn {
    direction: PadDirection,
    min_length: usize,
    max_length: usize,
    delay: PadDelay,
    variants: Vec<PadVariant>,
    start_delay: PadDelay,
    chunk_delay: PadDelay,
    write_chunk_min_length: usize,
    write_chunk_length: usize,
    send_min_length: usize,
    send_max_length: usize,
    send_variants: Vec<usize>,
}

impl PadTurn {
    fn empty(direction: PadDirection) -> Self {
        Self {
            direction,
            min_length: 0,
            max_length: 0,
            delay: PadDelay::default(),
            variants: Vec::new(),
            start_delay: PadDelay::default(),
            chunk_delay: PadDelay::default(),
            write_chunk_min_length: 0,
            write_chunk_length: 0,
            send_min_length: 0,
            send_max_length: 0,
            send_variants: Vec::new(),
        }
    }
}

fn padding_variant_from_chunks(chunks: &[usize]) -> PadVariant {
    PadVariant {
        chunks: chunks.to_vec(),
        delays: Vec::new(),
    }
}

fn paced_padding_variant(chunks: &[usize], pauses: &[(usize, PadDelay)]) -> PadVariant {
    let mut delays = vec![PadDelay::default(); chunks.len()];
    for (idx, delay) in pauses {
        if *idx < delays.len() {
            delays[*idx] = *delay;
        }
    }
    PadVariant {
        chunks: chunks.to_vec(),
        delays,
    }
}

fn registry_padding_variant() -> PadVariant {
    paced_padding_variant(
        &[
            1590, 226, 329, 229, 186, 151, 78, 81, 79, 235, 67, 67, 78, 71, 82, 74, 982, 117, 1118,
            1038, 970, 400, 239, 49, 50, 95, 65, 104, 32320, 2,
        ],
        &[(28, PadDelay::new(1, 4)), (29, PadDelay::new(44, 61))],
    )
}

fn play_start_padding_variant(chunks: &[usize]) -> PadVariant {
    let pauses = if chunks.len() >= 2 {
        vec![
            (chunks.len() / 2, PadDelay::new(1, 5)),
            (chunks.len() - 1, PadDelay::new(9, 20)),
        ]
    } else {
        Vec::new()
    };
    paced_padding_variant(chunks, &pauses)
}

fn startup_padding_schedule() -> Vec<PadTurn> {
    let mut s = Vec::new();
    // 1
    let mut t = PadTurn::empty(PadDirection::ClientToServer);
    t.variants = vec![padding_variant_from_chunks(&[2, 26, 16])];
    s.push(t);
    // 2
    let mut t = PadTurn::empty(PadDirection::ServerToClient);
    t.variants = vec![padding_variant_from_chunks(&[26, 21, 25])];
    t.start_delay = PadDelay::new(0, 20);
    s.push(t);
    // 3
    let mut t = PadTurn::empty(PadDirection::ClientToServer);
    t.variants = vec![padding_variant_from_chunks(&[25])];
    t.start_delay = PadDelay::new(2, 22);
    s.push(t);
    // 4
    let mut t = PadTurn::empty(PadDirection::ServerToClient);
    t.variants = vec![registry_padding_variant()];
    t.start_delay = PadDelay::new(20, 50);
    s.push(t);
    // 5
    let mut t = PadTurn::empty(PadDirection::ClientToServer);
    t.variants = vec![padding_variant_from_chunks(&[2])];
    t.start_delay = PadDelay::new(10, 35);
    s.push(t);
    // 6
    let mut t = PadTurn::empty(PadDirection::ServerToClient);
    t.start_delay = PadDelay::new(35, 50);
    t.variants = vec![
        play_start_padding_variant(&[4941, 252, 259, 267, 268, 251, 303, 259, 264, 54, 346]),
        play_start_padding_variant(&[
            4941, 262, 284, 272, 260, 260, 313, 264, 151, 224, 207, 215, 224, 390,
        ]),
        play_start_padding_variant(&[
            4941, 257, 272, 275, 260, 260, 313, 283, 274, 226, 207, 230, 215, 204, 221, 352,
        ]),
        play_start_padding_variant(&[
            4941, 259, 272, 288, 260, 260, 311, 270, 70, 236, 223, 201, 210, 352,
        ]),
        play_start_padding_variant(&[4941, 255, 269, 277, 263, 260, 136, 207, 210, 232, 325]),
        play_start_padding_variant(&[4941, 259, 270, 274, 263, 258, 327, 170, 210, 375]),
        play_start_padding_variant(&[
            4941, 257, 275, 291, 260, 260, 325, 269, 70, 230, 226, 207, 221, 352,
        ]),
        play_start_padding_variant(&[4941, 252, 273, 262, 252, 254, 306, 93]),
        play_start_padding_variant(&[4941, 273, 270, 269, 258, 256, 322, 221, 207, 215, 438]),
        play_start_padding_variant(&[
            4941, 259, 275, 274, 250, 258, 308, 267, 154, 233, 209, 207, 213, 393,
        ]),
        play_start_padding_variant(&[
            4941, 254, 267, 272, 260, 253, 311, 167, 204, 232, 207, 481, 8,
        ]),
        play_start_padding_variant(&[4941, 259, 269, 272, 261, 313, 207, 213, 500, 19]),
        play_start_padding_variant(&[
            4941, 262, 269, 274, 263, 274, 311, 270, 242, 210, 229, 221, 210, 431,
        ]),
        play_start_padding_variant(&[
            4941, 259, 265, 277, 263, 277, 316, 269, 156, 204, 210, 226, 207, 413,
        ]),
        play_start_padding_variant(&[4941, 215, 251, 249, 317, 260, 270, 249, 52]),
        play_start_padding_variant(&[
            4941, 224, 263, 277, 316, 267, 272, 260, 138, 230, 226, 207, 204, 352,
        ]),
        play_start_padding_variant(&[
            4941, 221, 258, 263, 319, 269, 288, 263, 136, 204, 210, 220, 207, 378,
        ]),
        play_start_padding_variant(&[
            4941, 221, 258, 260, 316, 273, 291, 226, 204, 229, 213, 489, 8,
        ]),
        play_start_padding_variant(&[
            4941, 238, 260, 261, 306, 272, 277, 260, 224, 241, 212, 207, 204, 393,
        ]),
        play_start_padding_variant(&[
            4941, 224, 260, 260, 309, 272, 277, 277, 138, 207, 207, 212, 241, 352,
        ]),
    ];
    s.push(t);
    s
}

fn client_play_padding_turn(min: usize, max: usize) -> PadTurn {
    let mut t = PadTurn::empty(PadDirection::ClientToServer);
    t.min_length = min;
    t.max_length = max;
    t.start_delay = PadDelay::new(1, 30);
    t.write_chunk_length = 1024;
    t
}

fn server_play_padding_turn(min: usize, max: usize) -> PadTurn {
    let mut t = PadTurn::empty(PadDirection::ServerToClient);
    t.min_length = min;
    t.max_length = max;
    t.start_delay = PadDelay::new(1, 45);
    t.chunk_delay = PadDelay::new(1, 4);
    t.write_chunk_min_length = 32 * 1024;
    t.write_chunk_length = MAX_PADDING_CHUNK_LENGTH;
    t
}

fn play_join_padding_schedule() -> Vec<PadTurn> {
    vec![
        client_play_padding_turn(6, 883),
        server_play_padding_turn(346, 58638),
        client_play_padding_turn(6, 887),
        server_play_padding_turn(388, 61077),
        client_play_padding_turn(2, 50),
        server_play_padding_turn(575, 65584),
        client_play_padding_turn(6, 45),
        server_play_padding_turn(86, 63563),
        client_play_padding_turn(2, 44),
        server_play_padding_turn(42, 51983),
        client_play_padding_turn(2, 851),
        server_play_padding_turn(309, 25083),
        client_play_padding_turn(2, 19),
        server_play_padding_turn(74, 63885),
        client_play_padding_turn(8, 24),
        server_play_padding_turn(30, 66128),
        client_play_padding_turn(2, 19),
        server_play_padding_turn(26, 35818),
        client_play_padding_turn(6, 19),
        server_play_padding_turn(35, 59407),
        client_play_padding_turn(6, 19),
        server_play_padding_turn(37, 65328),
        client_play_padding_turn(2, 19),
        server_play_padding_turn(26, 60622),
        client_play_padding_turn(6, 19),
        server_play_padding_turn(11, 60808),
        client_play_padding_turn(8, 43),
        server_play_padding_turn(55, 62027),
        client_play_padding_turn(2, 19),
        server_play_padding_turn(427, 65622),
        client_play_padding_turn(5, 19),
        server_play_padding_turn(35, 59401),
        client_play_padding_turn(6, 19),
    ]
}

fn full_padding_schedule() -> Vec<PadTurn> {
    let mut s = startup_padding_schedule();
    s.extend(play_join_padding_schedule());
    s
}

fn client_play_burst_choices() -> &'static [usize] {
    &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2]
}

fn new_client_padding_schedule() -> XResult<Vec<PadTurn>> {
    let choices = client_play_burst_choices();
    let selected = rand::thread_rng().gen_range(0..choices.len());
    let selected_burst = choices[selected];
    let mut schedule = full_padding_schedule();
    let startup_len = startup_padding_schedule().len();
    type BurstSpec = (usize, (usize, usize), (usize, usize));
    let bursts: [BurstSpec; 3] = [
        (0, (6, 44), (877, 883)),
        (2, (6, 45), (884, 887)),
        (10, (2, 19), (851, 851)),
    ];
    for (i, (play_index, regular, burst)) in bursts.iter().enumerate() {
        let range = if i == selected_burst {
            *burst
        } else {
            *regular
        };
        let turn = &mut schedule[startup_len + *play_index];
        turn.send_min_length = range.0;
        turn.send_max_length = range.1;
    }
    Ok(schedule)
}

fn new_server_padding_schedule() -> XResult<Vec<PadTurn>> {
    const MASKS: [u32; 20] = [
        0x011c, 0x090a, 0x0821, 0xe921, 0x2102, 0x0844, 0xa101, 0x1106, 0x2e00, 0xab01, 0xe900,
        0xac01, 0xab01, 0x8b80, 0x0808, 0x2001, 0x0901, 0x000a, 0x2c01, 0x0801,
    ];
    const BRANCHES: [((usize, usize), (usize, usize)); 20] = [
        ((346, 18812), (51702, 58638)),
        ((388, 20689), (51445, 61077)),
        ((575, 20915), (41428, 65584)),
        ((86, 2772), (41428, 63563)),
        ((42, 26813), (51983, 51983)),
        ((309, 19484), (24837, 25083)),
        ((74, 40686), (63885, 63885)),
        ((30, 44114), (66128, 66128)),
        ((26, 1464), (9941, 35818)),
        ((35, 42885), (52194, 59407)),
        ((37, 47553), (61765, 65328)),
        ((26, 1121), (16162, 60622)),
        ((11, 45629), (60808, 60808)),
        ((55, 10035), (30237, 62027)),
        ((427, 52536), (64014, 65622)),
        ((35, 22708), (38987, 59401)),
        ((0, 0), (0, 0)),
        ((0, 0), (0, 0)),
        ((0, 0), (0, 0)),
        ((0, 0), (0, 0)),
    ];
    let profile = MASKS[rand::thread_rng().gen_range(0..MASKS.len())];
    let mut schedule = full_padding_schedule();
    let startup_len = startup_padding_schedule().len();
    // Go iterates serverPlayBranches2612 (16 entries in upstream for masks 16 bits);
    // the masks above cover 20 positions, with branches present for the first 16.
    for (i, (small, large)) in BRANCHES.iter().enumerate().take(16) {
        let range = if profile & (1 << i) != 0 {
            *large
        } else {
            *small
        };
        let idx = startup_len + 1 + i * 2;
        if idx < schedule.len() {
            schedule[idx].send_min_length = range.0;
            schedule[idx].send_max_length = range.1;
        }
    }
    Ok(schedule)
}

fn padding_schedule_from_config(paddings: &[PaddingConfig]) -> XResult<Vec<PadTurn>> {
    if paddings.is_empty() {
        return Ok(Vec::new());
    }
    if paddings.len() > MAX_PADDING_TURNS {
        return Err(format!(
            "too many padding turns: {} (at most {MAX_PADDING_TURNS})",
            paddings.len()
        ));
    }
    let mut total_length: i64 = 0;
    let mut total_delay: i64 = 0;
    let mut schedule = Vec::with_capacity(paddings.len());
    for (i, turn) in paddings.iter().enumerate() {
        if turn.length_min < 1
            || turn.length_max < turn.length_min
            || turn.length_max > MAX_PADDING_TURN_LENGTH as i64
        {
            return Err(format!("invalid padding length range at turn {i}"));
        }
        if turn.delay_min < 0 || turn.delay_max < turn.delay_min {
            return Err(format!(
                "invalid padding delay range {}-{} at turn {i} (must be non-negative and ordered)",
                turn.delay_min, turn.delay_max
            ));
        }
        if turn.delay_max > MAX_PADDING_DELAY_MILLISECONDS {
            return Err(format!(
                "padding delay range {}-{} at turn {i} is too large",
                turn.delay_min, turn.delay_max
            ));
        }
        total_length += turn.length_max;
        if total_length > MAX_PADDING_TOTAL_LENGTH as i64 {
            return Err(format!(
                "padding turns are longer than {MAX_PADDING_TOTAL_LENGTH} bytes in total"
            ));
        }
        total_delay += turn.delay_max;
        if total_delay > MAX_PADDING_SCHEDULE_DELAY_MS {
            return Err(format!(
                "padding pauses are longer than {}s in total",
                MAX_PADDING_SCHEDULE_DELAY_MS / 1000
            ));
        }
        let direction = match turn.direction {
            1 => PadDirection::ClientToServer,
            2 => PadDirection::ServerToClient,
            other => {
                return Err(format!(
                    "invalid padding direction {other} at turn {i} (1=client-to-server, 2=server-to-client)"
                ));
            }
        };
        let mut t = PadTurn::empty(direction);
        t.min_length = turn.length_min as usize;
        t.max_length = turn.length_max as usize;
        t.delay = PadDelay::new(turn.delay_min, turn.delay_max);
        schedule.push(t);
    }
    validate_padding_schedule(&schedule, 2)?;
    Ok(schedule)
}

fn validate_padding_delay_range(delay: PadDelay) -> XResult<()> {
    if delay.min_ms < 0 || delay.max_ms < delay.min_ms {
        return Err(format!(
            "invalid range: {}ms-{}ms",
            delay.min_ms, delay.max_ms
        ));
    }
    Ok(())
}

fn padding_variant_length(variant: &PadVariant) -> usize {
    variant.chunks.iter().sum()
}

fn padding_turn_bounds(turn: &PadTurn) -> XResult<(usize, usize)> {
    if turn.variants.is_empty() {
        if turn.min_length < 1
            || turn.max_length < turn.min_length
            || turn.max_length > MAX_PADDING_TURN_LENGTH
        {
            return Err(format!(
                "invalid range: {}-{}",
                turn.min_length, turn.max_length
            ));
        }
        return Ok((turn.min_length, turn.max_length));
    }
    if turn.min_length != 0 || turn.max_length != 0 {
        return Err("variants cannot be combined with a length range".into());
    }
    let mut min_length = MAX_PADDING_TURN_LENGTH + 1;
    let mut max_length = 0usize;
    for (i, variant) in turn.variants.iter().enumerate() {
        if variant.chunks.is_empty() {
            return Err(format!("variant {i} has no chunks"));
        }
        if !variant.delays.is_empty() && variant.delays.len() != variant.chunks.len() {
            return Err(format!(
                "variant {i} has {} chunks and {} delays",
                variant.chunks.len(),
                variant.delays.len()
            ));
        }
        for (j, &chunk_len) in variant.chunks.iter().enumerate() {
            if !(1..=MAX_PADDING_CHUNK_LENGTH).contains(&chunk_len) {
                return Err(format!(
                    "variant {i} chunk {j} has invalid length: {chunk_len}"
                ));
            }
            if !variant.delays.is_empty() {
                validate_padding_delay_range(variant.delays[j])
                    .map_err(|e| format!("variant {i} chunk {j} has an invalid delay: {e}"))?;
            }
        }
        let length = padding_variant_length(variant);
        if length > MAX_PADDING_TURN_LENGTH {
            return Err(format!("variant {i} is too long: {length}"));
        }
        min_length = min_length.min(length);
        max_length = max_length.max(length);
    }
    for &index in &turn.send_variants {
        if index >= turn.variants.len() {
            return Err(format!("invalid send variant index: {index}"));
        }
    }
    Ok((min_length, max_length))
}

fn trim_padding_prefix(
    variant: &PadVariant,
    prefix_length: usize,
) -> XResult<(Vec<usize>, Vec<PadDelay>)> {
    let mut remaining = prefix_length;
    let mut first_chunk = 0;
    while first_chunk < variant.chunks.len() && remaining > 0 {
        let chunk_len = variant.chunks[first_chunk];
        if remaining < chunk_len {
            return Err(format!(
                "prefix length {prefix_length} splits chunk {first_chunk}"
            ));
        }
        remaining -= chunk_len;
        first_chunk += 1;
    }
    if remaining != 0 || first_chunk == variant.chunks.len() {
        return Err(format!(
            "prefix length {prefix_length} leaves no padding record"
        ));
    }
    let chunks = variant.chunks[first_chunk..].to_vec();
    let mut delays = vec![PadDelay::default(); chunks.len()];
    if !variant.delays.is_empty() {
        let src = &variant.delays[first_chunk..];
        let n = src.len().min(delays.len());
        delays[..n].copy_from_slice(&src[..n]);
    }
    Ok((chunks, delays))
}

fn validate_padding_schedule(schedule: &[PadTurn], first_turn_prefix_length: i64) -> XResult<()> {
    if schedule.is_empty() {
        return Err("empty padding schedule".into());
    }
    if first_turn_prefix_length < 0 {
        return Err(format!(
            "negative first turn prefix length: {first_turn_prefix_length}"
        ));
    }
    if first_turn_prefix_length > 0 && schedule[0].direction != PadDirection::ClientToServer {
        return Err("first prefixed padding turn is not client-to-server".into());
    }
    for (i, turn) in schedule.iter().enumerate() {
        if turn.direction != PadDirection::ClientToServer
            && turn.direction != PadDirection::ServerToClient
        {
            return Err(format!("padding turn {i} has an invalid direction"));
        }
        validate_padding_delay_range(turn.start_delay)
            .map_err(|e| format!("padding turn {i} has an invalid start delay: {e}"))?;
        validate_padding_delay_range(turn.chunk_delay)
            .map_err(|e| format!("padding turn {i} has an invalid chunk delay: {e}"))?;
        validate_padding_delay_range(turn.delay)
            .map_err(|e| format!("padding turn {i} has an invalid inter-turn delay: {e}"))?;
        if turn.write_chunk_min_length > turn.write_chunk_length
            || turn.write_chunk_length > MAX_PADDING_CHUNK_LENGTH
        {
            return Err(format!(
                "padding turn {i} has an invalid write chunk range: {}-{}",
                turn.write_chunk_min_length, turn.write_chunk_length
            ));
        }
        if !turn.variants.is_empty() && turn.write_chunk_length != 0 {
            return Err(format!(
                "padding turn {i} combines variants with generated write chunks"
            ));
        }
        let (min_length, max_length) =
            padding_turn_bounds(turn).map_err(|e| format!("padding turn {i}: {e}"))?;
        let has_send_range = turn.send_min_length != 0 || turn.send_max_length != 0;
        if has_send_range {
            if !turn.variants.is_empty() {
                return Err(format!(
                    "padding turn {i} combines variants with a send range"
                ));
            }
            if turn.send_min_length < min_length
                || turn.send_max_length < turn.send_min_length
                || turn.send_max_length > max_length
            {
                return Err(format!(
                    "padding turn {i} has an invalid send range: {}-{}",
                    turn.send_min_length, turn.send_max_length
                ));
            }
        }
        if i == 0 && min_length as i64 - first_turn_prefix_length < 1 {
            return Err(format!(
                "padding turn 0 is too short for {first_turn_prefix_length} prefix bytes"
            ));
        }
        if i == 0 && !turn.variants.is_empty() {
            for (j, variant) in turn.variants.iter().enumerate() {
                trim_padding_prefix(variant, first_turn_prefix_length as usize)
                    .map_err(|e| format!("padding turn 0 variant {j}: {e}"))?;
            }
        }
    }
    Ok(())
}

fn random_padding_delay(delay: PadDelay) -> XResult<Duration> {
    validate_padding_delay_range(delay)?;
    if delay.min_ms == delay.max_ms {
        return Ok(Duration::from_millis(delay.min_ms.max(0) as u64));
    }
    let v = rand::thread_rng().gen_range(delay.min_ms..=delay.max_ms);
    Ok(Duration::from_millis(v.max(0) as u64))
}

fn random_padding_index(length: usize) -> XResult<usize> {
    if length == 0 {
        return Err("select from empty padding choices".into());
    }
    if length == 1 {
        return Ok(0);
    }
    Ok(rand::thread_rng().gen_range(0..length))
}

fn random_padding_target(min_length: usize, max_length: usize) -> XResult<usize> {
    if min_length == max_length {
        return Ok(min_length);
    }
    Ok(rand::thread_rng().gen_range(min_length..=max_length))
}

#[derive(Clone, Debug)]
struct PaddingFraming {
    channel: String,
}

impl PaddingFraming {
    fn new(channel: &str) -> Self {
        Self {
            channel: channel.to_owned(),
        }
    }

    fn overhead(&self) -> usize {
        3 + self.channel.len()
    }

    fn frame_length(&self, data_length: usize) -> usize {
        let body_length = 1 + 1 + self.channel.len() + data_length;
        varint_size(body_length as i32) + body_length
    }

    fn max_frame_length(&self) -> usize {
        self.frame_length(MAX_PADDING_FRAME_DATA_LENGTH)
    }

    fn frame_data_length(&self, frame_length: usize) -> Option<usize> {
        for overhead in self.overhead()..=self.overhead() + 2 {
            let Some(data_length) = frame_length.checked_sub(overhead) else {
                continue;
            };
            if data_length > MAX_PADDING_FRAME_DATA_LENGTH {
                continue;
            }
            if self.frame_length(data_length) == frame_length {
                return Some(data_length);
            }
        }
        None
    }

    fn plan(&self, length: usize) -> XResult<Vec<usize>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let overhead = self.overhead();
        if length < overhead {
            return Ok(vec![overhead]);
        }
        let max_frame = self.max_frame_length();
        let mut out = Vec::with_capacity(length / PADDING_BUFFER_LENGTH + 1);
        let mut remaining = length;
        while remaining > 0 {
            let mut candidate = remaining.min(max_frame);
            let mut picked = 0usize;
            while candidate >= overhead {
                if self.frame_data_length(candidate).is_none() {
                    candidate -= 1;
                    continue;
                }
                let rest = remaining - candidate;
                if rest > 0 && rest < overhead {
                    candidate -= 1;
                    continue;
                }
                picked = candidate;
                break;
            }
            if picked == 0 {
                return Err(format!("cannot frame {length} padding bytes"));
            }
            out.push(picked);
            remaining -= picked;
        }
        Ok(out)
    }
}

fn default_padding_chunks(record_length: usize, write_chunk_length: usize) -> Vec<usize> {
    let mut chunks = Vec::new();
    let mut remaining = record_length;
    while remaining > 0 {
        let chunk = remaining.min(write_chunk_length);
        chunks.push(chunk);
        remaining -= chunk;
    }
    chunks
}

fn select_padding_variant(
    turn: &PadTurn,
    prefix_length: usize,
) -> XResult<(usize, Vec<usize>, Vec<PadDelay>)> {
    if turn.variants.is_empty() {
        let (mut minimum, mut maximum) = (turn.min_length, turn.max_length);
        if turn.send_min_length != 0 || turn.send_max_length != 0 {
            minimum = turn.send_min_length;
            maximum = turn.send_max_length;
        }
        return Ok((
            random_padding_target(minimum, maximum)?,
            Vec::new(),
            Vec::new(),
        ));
    }
    let mut indices: Vec<usize> = if turn.send_variants.is_empty() {
        (0..turn.variants.len()).collect()
    } else {
        turn.send_variants.clone()
    };
    let selected = random_padding_index(indices.len())?;
    let variant_index = indices.swap_remove(selected);
    if variant_index >= turn.variants.len() {
        return Err(format!("invalid send variant index: {variant_index}"));
    }
    let variant = &turn.variants[variant_index];
    let target_length = padding_variant_length(variant);
    let (chunks, delays) = trim_padding_prefix(variant, prefix_length)?;
    Ok((target_length, chunks, delays))
}

fn padding_frame_packet_id(is_client: bool) -> i32 {
    if is_client {
        CFG_SB_CUSTOM_PAYLOAD
    } else {
        CFG_CB_CUSTOM_PAYLOAD
    }
}

async fn write_padding_turn_frames(
    w: &mut McWrite,
    turn: &PadTurn,
    prefix_length: usize,
    packet_id: i32,
    framing: &PaddingFraming,
) -> XResult<()> {
    let start_delay = random_padding_delay(turn.start_delay)?;
    if !start_delay.is_zero() {
        tokio::time::sleep(start_delay).await;
    }
    let (target_length, mut chunks, delays) = select_padding_variant(turn, prefix_length)?;
    let payload_length = target_length
        .checked_sub(prefix_length)
        .ok_or_else(|| format!("target length {target_length} is shorter than prefix"))?;
    if payload_length < 1 {
        return Err(format!(
            "target length {target_length} leaves an invalid padding payload of {payload_length} bytes"
        ));
    }
    if chunks.is_empty() {
        let mut write_chunk_length = turn.write_chunk_length;
        if write_chunk_length == 0 {
            write_chunk_length = PADDING_BUFFER_LENGTH;
        } else if turn.write_chunk_min_length > 0 {
            write_chunk_length =
                random_padding_target(turn.write_chunk_min_length, write_chunk_length)?;
        }
        chunks = default_padding_chunks(payload_length, write_chunk_length);
        let mut ds = vec![PadDelay::default(); chunks.len()];
        for d in ds.iter_mut().skip(1) {
            *d = turn.chunk_delay;
        }
        return write_chunks_with_delays(w, &chunks, &ds, packet_id, framing).await;
    }
    write_chunks_with_delays(w, &chunks, &delays, packet_id, framing).await
}

async fn write_chunks_with_delays(
    w: &mut McWrite,
    chunks: &[usize],
    delays: &[PadDelay],
    packet_id: i32,
    framing: &PaddingFraming,
) -> XResult<()> {
    let zeros = vec![0u8; MAX_PADDING_FRAME_DATA_LENGTH];
    for (i, &chunk_length) in chunks.iter().enumerate() {
        if i < delays.len() {
            let delay = random_padding_delay(delays[i])?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        let frame_lengths = framing.plan(chunk_length)?;
        for frame_length in frame_lengths {
            let data_length = framing
                .frame_data_length(frame_length)
                .ok_or_else(|| format!("unframed padding length {frame_length}"))?;
            let mut data = Vec::new();
            put_string(&framing.channel, &mut data);
            data.extend_from_slice(&zeros[..data_length]);
            w.write_packet(packet_id, &data).await?;
        }
    }
    Ok(())
}

async fn run_padding_schedule(
    w: &mut McWrite,
    is_client: bool,
    first_turn_prefix_length: i64,
    schedule: &[PadTurn],
    padding_channel: &str,
) -> XResult<()> {
    if schedule.is_empty() {
        return Ok(());
    }
    validate_padding_schedule(schedule, first_turn_prefix_length)?;
    let framing = PaddingFraming::new(padding_channel);
    let packet_id = padding_frame_packet_id(is_client);
    for (i, turn) in schedule.iter().enumerate() {
        let prefix_length = if i == 0 {
            first_turn_prefix_length.max(0) as usize
        } else {
            0
        };
        if is_client != (turn.direction == PadDirection::ClientToServer) {
            let delay = Duration::from_millis(turn.delay.min_ms.max(0) as u64);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            continue;
        }
        let delay = random_padding_delay(turn.delay)?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        write_padding_turn_frames(w, turn, prefix_length, packet_id, &framing)
            .await
            .map_err(|e| format!("write padding turn {i}: {e}"))?;
    }
    Ok(())
}

async fn read_past_padding(
    r: &mut McRead,
    peer_padding_packet_id: i32,
    padding_channel: &str,
) -> XResult<(i32, Vec<u8>)> {
    loop {
        let (packet_id, data) = r.read_packet().await?;
        if packet_id == peer_padding_packet_id {
            let mut sr = SliceReader::new(&data);
            if let Ok(channel) = sr.read_string()
                && channel == padding_channel
            {
                continue;
            }
        }
        return Ok((packet_id, data));
    }
}

// ---------------------------------------------------------------------------
// Minecraft stream reader/writer
// ---------------------------------------------------------------------------

struct McRead {
    inner: tokio::io::ReadHalf<BoxedStream>,
    plain: Vec<u8>,
    decrypt: Option<Cfb8>,
    compression: bool,
}

impl McRead {
    fn new(inner: tokio::io::ReadHalf<BoxedStream>) -> Self {
        Self {
            inner,
            plain: Vec::new(),
            decrypt: None,
            compression: false,
        }
    }

    async fn fill_until(&mut self, needed: usize) -> XResult<()> {
        let mut temp = [0u8; 8192];
        while self.plain.len() < needed {
            let n = self
                .inner
                .read(&mut temp)
                .await
                .map_err(|e| format!("read minecraft stream: {e}"))?;
            if n == 0 {
                return Err("read minecraft stream: unexpected eof".into());
            }
            if let Some(cipher) = self.decrypt.as_mut() {
                cipher.xor(&mut temp[..n]);
            }
            self.plain.extend_from_slice(&temp[..n]);
        }
        Ok(())
    }

    async fn read_bytes(&mut self, n: usize) -> XResult<Vec<u8>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        self.fill_until(n).await?;
        Ok(self.plain.drain(..n).collect())
    }

    async fn read_varint(&mut self) -> XResult<i32> {
        let mut value = 0u32;
        for index in 0..5 {
            let b = self.read_bytes(1).await?[0];
            if index == 4 && (b & 0xf0) != 0 {
                return Err("read varint: too large".into());
            }
            value |= u32::from(b & 0x7f) << (7 * index);
            if b & 0x80 == 0 {
                let parsed = value as i32;
                if index + 1 != varint_size(parsed) {
                    return Err("read varint: non-canonical encoding".into());
                }
                return Ok(parsed);
            }
        }
        Err("read varint: too large".into())
    }

    async fn read_packet(&mut self) -> XResult<(i32, Vec<u8>)> {
        let body = if self.compression {
            let packet_length = self.read_varint().await?;
            if packet_length < 1 || packet_length as usize > MAX_COMPRESSED_FRAME_LENGTH {
                return Err(format!(
                    "read compressed packet: bad length: {packet_length}"
                ));
            }
            let data_length = self.read_varint().await?;
            if data_length < 0 || data_length as usize > MAX_UNCOMPRESSED_FRAME_BODY {
                return Err(format!(
                    "read compressed packet: bad uncompressed length: {data_length}"
                ));
            }
            let data_length_size = varint_size(data_length);
            let payload_length = packet_length as i64 - data_length_size as i64;
            if payload_length < 0 {
                return Err(format!(
                    "read compressed packet: bad length: {packet_length}"
                ));
            }
            let payload = self.read_bytes(payload_length as usize).await?;
            if data_length > 0 {
                let mut decoder = ZlibDecoder::new(payload.as_slice());
                let mut body = vec![0u8; data_length as usize];
                StdRead::read_exact(&mut decoder, &mut body)
                    .map_err(|e| format!("decompress packet: {e}"))?;
                body
            } else {
                payload
            }
        } else {
            let length = self.read_varint().await?;
            if length < 1 || length as usize > MAX_PACKET_BODY_LENGTH {
                return Err(format!("read packet: bad length: {length}"));
            }
            self.read_bytes(length as usize).await?
        };
        decode_packet_body(&body)
    }

    async fn read_packet_with_length(&mut self) -> XResult<(i32, Vec<u8>, usize)> {
        // The masking frame length is the logical plain packet length.
        let (id, data) = self.read_packet().await?;
        let body_len = varint_size(id) + data.len();
        let logical_len = varint_size(body_len as i32) + body_len;
        Ok((id, data, logical_len))
    }
}

struct McWrite {
    inner: tokio::io::WriteHalf<BoxedStream>,
    encrypt: Option<Cfb8>,
    compression: bool,
}

impl McWrite {
    fn new(inner: tokio::io::WriteHalf<BoxedStream>) -> Self {
        Self {
            inner,
            encrypt: None,
            compression: false,
        }
    }

    async fn write_packet(&mut self, packet_id: i32, data: &[u8]) -> XResult<usize> {
        let body = encode_packet_body(packet_id, data)?;
        let logical_len = varint_size(body.len() as i32) + body.len();
        let mut frame = Vec::new();
        if self.compression {
            let packet_length = 1 + body.len();
            put_varint(packet_length as i32, &mut frame);
            frame.push(0);
            frame.extend_from_slice(&body);
        } else {
            put_varint(body.len() as i32, &mut frame);
            frame.extend_from_slice(&body);
        }
        if let Some(cipher) = self.encrypt.as_mut() {
            cipher.xor(&mut frame);
        }
        self.inner
            .write_all(&frame)
            .await
            .map_err(|e| format!("write packet data: {e}"))?;
        self.inner
            .flush()
            .await
            .map_err(|e| format!("write packet data: {e}"))?;
        Ok(logical_len)
    }
}

fn split_mc(stream: BoxedStream) -> (McRead, McWrite) {
    let (r, w) = tokio::io::split(stream);
    (McRead::new(r), McWrite::new(w))
}

// ---------------------------------------------------------------------------
// Tick stream
// ---------------------------------------------------------------------------

enum WriteCmd {
    Data(Vec<u8>),
    Packet { id: i32, data: Vec<u8> },
    Flush,
    Close,
}

enum ReadEvent {
    Data(Vec<u8>),
    Error(String),
}

async fn write_custom_payload(
    w: &mut McWrite,
    packet_id: i32,
    channel: &str,
    payload: &[u8],
) -> XResult<()> {
    let mut data = Vec::new();
    put_string(channel, &mut data);
    data.extend_from_slice(payload);
    w.write_packet(packet_id, &data).await?;
    Ok(())
}

async fn write_data_packets(
    w: &mut McWrite,
    packet_id: i32,
    channel: &str,
    mut data: Vec<u8>,
) -> XResult<()> {
    while !data.is_empty() {
        let n = data.len().min(MAX_PACKET_DATA);
        write_custom_payload(w, packet_id, channel, &data[..n]).await?;
        data.drain(..n);
    }
    Ok(())
}

fn local_custom_payload_id(is_client: bool) -> i32 {
    if is_client {
        CFG_SB_CUSTOM_PAYLOAD
    } else {
        CFG_CB_CUSTOM_PAYLOAD
    }
}

fn remote_custom_payload_id(is_client: bool) -> i32 {
    if is_client {
        CFG_CB_CUSTOM_PAYLOAD
    } else {
        CFG_SB_CUSTOM_PAYLOAD
    }
}

async fn writer_task(
    mut w: McWrite,
    mut rx: mpsc::UnboundedReceiver<WriteCmd>,
    is_client: bool,
    data_channel: String,
    padding_channel: String,
) {
    let local_id = local_custom_payload_id(is_client);
    let mut queue: Vec<u8> = Vec::new();
    let mut ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_millis(TICK_INTERVAL_MS),
        Duration::from_millis(TICK_INTERVAL_MS),
    );
    let mut keepalive = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(KEEP_ALIVE_PERIOD_SECS),
        Duration::from_secs(KEEP_ALIVE_PERIOD_SECS),
    );
    let mut keepalive_id: i64 = 0;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let data = std::mem::take(&mut queue);
                if write_data_packets(&mut w, local_id, &data_channel, data).await.is_err() {
                    return;
                }
                if write_custom_payload(&mut w, local_id, &padding_channel, &[0]).await.is_err() {
                    return;
                }
            }
            _ = keepalive.tick(), if !is_client => {
                keepalive_id = keepalive_id.wrapping_add(1);
                let mut data = Vec::new();
                put_i64(keepalive_id, &mut data);
                if w.write_packet(CFG_CB_KEEP_ALIVE, &data).await.is_err() {
                    return;
                }
            }
            cmd = rx.recv() => {
                match cmd {
                    Some(WriteCmd::Data(bytes)) => queue.extend_from_slice(&bytes),
                    Some(WriteCmd::Packet { id, data }) => {
                        if w.write_packet(id, &data).await.is_err() {
                            return;
                        }
                    }
                    Some(WriteCmd::Flush) => {
                        let data = std::mem::take(&mut queue);
                        if !data.is_empty()
                            && write_data_packets(&mut w, local_id, &data_channel, data).await.is_err()
                        {
                            return;
                        }
                        if w.inner.flush().await.is_err() {
                            return;
                        }
                    }
                    Some(WriteCmd::Close) | None => {
                        let data = std::mem::take(&mut queue);
                        if !data.is_empty() {
                            let _ = write_data_packets(&mut w, local_id, &data_channel, data).await;
                        }
                        let _ = w.inner.flush().await;
                        return;
                    }
                }
            }
        }
    }
}

type DrainResult = XResult<(McRead, Option<(i32, Vec<u8>)>)>;

async fn reader_task(
    drain: tokio::task::JoinHandle<DrainResult>,
    is_client: bool,
    data_channel: String,
    write_tx: mpsc::UnboundedSender<WriteCmd>,
    read_tx: mpsc::UnboundedSender<ReadEvent>,
) {
    let (mut r, mut initial) = match drain.await {
        Ok(Ok((r, first))) => (r, first),
        Ok(Err(e)) => {
            let _ = read_tx.send(ReadEvent::Error(e));
            return;
        }
        Err(e) => {
            let _ = read_tx.send(ReadEvent::Error(format!("padding reader: {e}")));
            return;
        }
    };
    let remote_id = remote_custom_payload_id(is_client);
    loop {
        let packet = match initial.take() {
            Some(p) => Ok(p),
            None => r.read_packet().await,
        };
        let (packet_id, data) = match packet {
            Ok(p) => p,
            Err(e) => {
                let _ = read_tx.send(ReadEvent::Error(format!(
                    "read minecraft packet stream: {e}"
                )));
                return;
            }
        };
        if packet_id == remote_id {
            let mut sr = SliceReader::new(&data);
            let Ok(channel) = sr.read_string() else {
                let _ = read_tx.send(ReadEvent::Error(
                    "read minecraft custom payload channel: invalid".into(),
                ));
                return;
            };
            if channel == data_channel {
                let payload = sr.rest();
                if !payload.is_empty() {
                    let _ = read_tx.send(ReadEvent::Data(payload));
                }
                continue;
            }
        }
        if !is_client {
            continue;
        }
        match packet_id {
            CFG_CB_KEEP_ALIVE => {
                let mut sr = SliceReader::new(&data);
                if let Ok(id) = sr.read_i64() {
                    let mut payload = Vec::new();
                    put_i64(id, &mut payload);
                    let _ = write_tx.send(WriteCmd::Packet {
                        id: CFG_SB_KEEP_ALIVE,
                        data: payload,
                    });
                }
            }
            CFG_CB_PING => {
                let mut sr = SliceReader::new(&data);
                if let Ok(id) = sr.read_i32() {
                    let mut payload = Vec::new();
                    put_i32(id, &mut payload);
                    let _ = write_tx.send(WriteCmd::Packet {
                        id: CFG_SB_PONG,
                        data: payload,
                    });
                }
            }
            CFG_CB_COOKIE_REQUEST => {
                let mut sr = SliceReader::new(&data);
                if let Ok(key) = sr.read_string() {
                    let mut payload = Vec::new();
                    put_string(&key, &mut payload);
                    put_bool(false, &mut payload);
                    let _ = write_tx.send(WriteCmd::Packet {
                        id: CFG_SB_COOKIE_RESPONSE,
                        data: payload,
                    });
                }
            }
            CFG_CB_DISCONNECT => {
                let mut sr = SliceReader::new(&data);
                let reason = sr.read_string().unwrap_or_default();
                let _ = read_tx.send(ReadEvent::Error(format!(
                    "minecraft disconnected: {reason}"
                )));
                return;
            }
            _ => {}
        }
    }
}

struct TickStream {
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
    original_dst: Option<SocketAddr>,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
    read_rx: mpsc::UnboundedReceiver<ReadEvent>,
    write_tx: mpsc::UnboundedSender<WriteCmd>,
    pending: Vec<u8>,
}

#[derive(Clone)]
struct StreamMeta {
    local: Option<SocketAddr>,
    peer: Option<SocketAddr>,
    original_dst: Option<SocketAddr>,
    alpn: Option<Vec<u8>>,
    server_name: Option<String>,
}

impl StreamMeta {
    fn from_stream(stream: &BoxedStream) -> Self {
        Self {
            local: stream.local_addr(),
            peer: stream.peer_addr(),
            original_dst: stream.original_dst(),
            alpn: stream.alpn().map(<[u8]>::to_vec),
            server_name: stream.server_name().map(str::to_owned),
        }
    }
}

impl AsyncStream for TickStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.original_dst
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        None
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    fn server_name(&self) -> Option<&str> {
        self.server_name.as_deref()
    }
}

impl AsyncRead for TickStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending.is_empty() {
            let n = buf.remaining().min(self.pending.len());
            buf.put_slice(&self.pending[..n]);
            self.pending.drain(..n);
            return Poll::Ready(Ok(()));
        }
        loop {
            match Pin::new(&mut self.read_rx).poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(ReadEvent::Error(e))) => {
                    return Poll::Ready(Err(io::Error::other(e)));
                }
                Poll::Ready(Some(ReadEvent::Data(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    let n = buf.remaining().min(bytes.len());
                    buf.put_slice(&bytes[..n]);
                    if n < bytes.len() {
                        self.pending.extend_from_slice(&bytes[n..]);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for TickStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_tx.send(WriteCmd::Data(buf.to_vec())).is_err() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "minecraft stream closed",
            )));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.write_tx.send(WriteCmd::Flush);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.write_tx.send(WriteCmd::Close);
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// Client handshake
// ---------------------------------------------------------------------------

struct ClientLogin {
    protocol: ProtocolVersion,
    profiles: Vec<LoginProfile>,
    password: String,
    rsa_der: Vec<u8>,
    hostname: String,
    ygg: Option<YggConfig>,
}

async fn client_handshake(
    r: &mut McRead,
    w: &mut McWrite,
    cfg: &ClientLogin,
    peer_addr: Option<SocketAddr>,
) -> XResult<i64> {
    let mut server_address = cfg.hostname.clone();
    let mut server_port: u16 = 25565;
    if let Some(peer) = peer_addr {
        server_port = peer.port();
        if server_address.is_empty() {
            server_address = peer.ip().to_string();
        }
    }
    let mut hs = Vec::new();
    put_varint(cfg.protocol.number, &mut hs);
    put_string(&server_address, &mut hs);
    put_u16(server_port, &mut hs);
    put_varint(2, &mut hs); // login
    w.write_packet(HANDSHAKE_SERVERBOUND_INTENTION, &hs).await?;

    let mut ygg_client = cfg.ygg.as_ref().map(|_| YggClient::new());
    let mut selected_profile: LoginProfile;
    if let Some(ygg_cfg) = &cfg.ygg {
        let token = ygg_client
            .as_mut()
            .expect("ygg client")
            .login(ygg_cfg)
            .await?;
        let uuid = normalize_minecraft_uuid_str(&token.profile.id)?;
        selected_profile = LoginProfile {
            username: token.profile.name,
            uuid,
            properties: Vec::new(),
        };
    } else {
        let idx = rand::thread_rng().gen_range(0..cfg.profiles.len());
        selected_profile = cfg.profiles[idx].clone();
    }
    let mut login_start = Vec::new();
    put_string(&selected_profile.username, &mut login_start);
    login_start.extend_from_slice(&selected_profile.uuid);
    w.write_packet(LOGIN_SB_START, &login_start).await?;

    let mut handled_encryption = false;
    let mut joined_session = false;
    loop {
        let (packet_id, data) = r.read_packet().await?;
        match packet_id {
            LOGIN_CB_HELLO => {
                if handled_encryption {
                    return Err("duplicate encryption request".into());
                }
                handled_encryption = true;
                let mut sr = SliceReader::new(&data);
                let server_id = sr.read_string()?;
                let public_key_bytes = sr.read_bytes()?;
                let mut verify_token = sr.read_bytes()?;
                let should_authenticate = sr.read_bool()?;
                if cfg.ygg.is_some() && !should_authenticate {
                    return Err(
                        "server asked the client not to authenticate: offline-mode servers are not supported"
                            .into(),
                    );
                }
                if cfg.ygg.is_none() && public_key_bytes != cfg.rsa_der {
                    return Err("server public key mismatch".into());
                }
                let pubkey = parse_pkix_public(&public_key_bytes)?;
                if pubkey.n.bit_len() < 1024 {
                    return Err(format!(
                        "server public key is too short: {} bits",
                        pubkey.n.bit_len()
                    ));
                }
                let mut shared_secret = [0u8; AES_KEY_LENGTH];
                rand::thread_rng().fill_bytes(&mut shared_secret);
                let encrypted_shared = rsa_encrypt(&pubkey, &shared_secret)?;
                if cfg.ygg.is_none() {
                    verify_token.extend_from_slice(cfg.password.as_bytes());
                }
                let encrypted_verify = rsa_encrypt(&pubkey, &verify_token)?;
                let mut response = Vec::new();
                put_bytes(&encrypted_shared, &mut response);
                put_bytes(&encrypted_verify, &mut response);
                w.write_packet(LOGIN_SB_KEY, &response).await?;
                r.decrypt = Some(Cfb8::new(&shared_secret, true)?);
                w.encrypt = Some(Cfb8::new(&shared_secret, false)?);
                if let Some(ygg_cfg) = &cfg.ygg {
                    let server_id_hash =
                        minecraft_server_id(&server_id, &shared_secret, &public_key_bytes);
                    let token = ygg_client
                        .as_mut()
                        .expect("ygg client")
                        .join(ygg_cfg, &server_id_hash)
                        .await?;
                    let uuid = normalize_minecraft_uuid_str(&token.profile.id)?;
                    selected_profile = LoginProfile {
                        username: token.profile.name,
                        uuid,
                        properties: Vec::new(),
                    };
                    joined_session = true;
                }
            }
            LOGIN_CB_COMPRESSION => {
                let mut sr = SliceReader::new(&data);
                let threshold = sr.read_varint()?;
                if threshold >= 0 {
                    r.compression = true;
                    w.compression = true;
                }
            }
            LOGIN_CB_CUSTOM_QUERY => {
                let mut sr = SliceReader::new(&data);
                let transaction_id = sr.read_varint()?;
                let mut answer = Vec::new();
                put_varint(transaction_id, &mut answer);
                put_bool(false, &mut answer);
                w.write_packet(LOGIN_SB_CUSTOM_QUERY_ANSWER, &answer)
                    .await?;
            }
            LOGIN_CB_COOKIE_REQUEST => {
                let mut sr = SliceReader::new(&data);
                let key = sr.read_string()?;
                let mut answer = Vec::new();
                put_string(&key, &mut answer);
                put_bool(false, &mut answer);
                w.write_packet(LOGIN_SB_COOKIE_RESPONSE, &answer).await?;
            }
            LOGIN_CB_DISCONNECT => {
                let mut sr = SliceReader::new(&data);
                let reason = sr.read_string().unwrap_or_default();
                if is_protocol_version_reject(&reason) {
                    // Probe cache is not kept in this implementation.
                }
                return Err(format!("authentication rejected: {reason}"));
            }
            LOGIN_CB_FINISHED => {
                if !handled_encryption {
                    return Err(
                        "server finished the login without an encryption request: offline-mode servers are not supported"
                            .into(),
                    );
                }
                let mut sr = SliceReader::new(&data);
                let uuid = sr.read_uuid()?;
                let username = sr.read_string()?;
                let count = sr.read_varint()?;
                if !(0..=16).contains(&count) {
                    return Err(format!("read property count: bad value: {count}"));
                }
                let mut properties = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let name = sr.read_string()?;
                    let value = sr.read_string()?;
                    let signed = sr.read_bool()?;
                    let signature = if signed {
                        sr.read_string()?
                    } else {
                        String::new()
                    };
                    properties.push(LoginProperty {
                        name,
                        value,
                        signature,
                        signed,
                    });
                }
                if cfg.protocol.login_finished_session_id {
                    let _session_id = sr.read_uuid()?;
                }
                let received = LoginProfile {
                    username,
                    uuid,
                    properties,
                };
                if joined_session {
                    if !same_profile_identity(
                        &received,
                        &selected_profile.username,
                        &selected_profile.uuid,
                    ) {
                        return Err("login profile mismatch".into());
                    }
                    if let Some(ygg_cfg) = &cfg.ygg {
                        ygg_client
                            .as_mut()
                            .expect("ygg client")
                            .verify_login_profile(ygg_cfg, &received)
                            .await
                            .map_err(|e| format!("verify login profile: {e}"))?;
                    }
                } else if !same_login_profile(&received, &selected_profile) {
                    return Err("login profile mismatch".into());
                }
                selected_profile = received;
                let login_ack_len = w.write_packet(LOGIN_SB_ACKNOWLEDGED, &[]).await?;
                let _ = selected_profile;
                return Ok(login_ack_len as i64);
            }
            other => return Err(format!("unexpected login packet: 0x{other:02x}")),
        }
    }
}

// ---------------------------------------------------------------------------
// Server handshake
// ---------------------------------------------------------------------------

struct ServerLogin {
    protocol: ProtocolVersion,
    profiles: Vec<LoginProfile>,
    password: String,
    rsa_key: Arc<RsaKey>,
    ygg: Option<YggConfig>,
    ygg_allow: Option<HashMap<[u8; 16], String>>,
}

fn status_response(version: ProtocolVersion) -> String {
    format!(
        "{{\"description\":\"A Minecraft Server\",\"players\":{{\"max\":20,\"online\":0}},\"version\":{{\"name\":\"{}\",\"protocol\":{}}},\"enforcesSecureChat\":true}}",
        version.name, version.number
    )
}

async fn server_status(r: &mut McRead, w: &mut McWrite, protocol: ProtocolVersion) -> XResult<()> {
    let mut responded = false;
    loop {
        let (packet_id, data) = r.read_packet().await?;
        match packet_id {
            STATUS_SERVERBOUND_REQUEST => {
                if responded {
                    return Err("duplicate status request".into());
                }
                responded = true;
                let mut payload = Vec::new();
                put_string(&status_response(protocol), &mut payload);
                w.write_packet(STATUS_CLIENTBOUND_RESPONSE, &payload)
                    .await?;
            }
            STATUS_SERVERBOUND_PING => {
                let mut sr = SliceReader::new(&data);
                let payload = sr.read_i64()?;
                let mut out = Vec::new();
                put_i64(payload, &mut out);
                w.write_packet(STATUS_CLIENTBOUND_PONG, &out).await?;
                return Err("ping".into());
            }
            other => return Err(format!("bad status packet id: {other}")),
        }
    }
}

async fn read_player_name(sr: &mut SliceReader<'_>) -> XResult<String> {
    let length = sr.read_varint()?;
    if length < 0 || length as usize > MAX_PLAYER_NAME_ENCODED_LENGTH {
        return Err("player name longer than sixteen characters".into());
    }
    let bytes = sr.read_exact(length as usize)?;
    let name =
        String::from_utf8(bytes).map_err(|_| "read player name: invalid utf-8".to_string())?;
    if name.encode_utf16().count() > MAX_PLAYER_NAME_LENGTH {
        return Err("player name longer than sixteen characters".into());
    }
    Ok(name)
}

fn valid_player_name(name: &str) -> bool {
    if name.len() > MAX_PLAYER_NAME_LENGTH {
        return false;
    }
    name.bytes().all(|b| b > 32 && b < 127)
}

async fn server_login(
    r: &mut McRead,
    w: &mut McWrite,
    cfg: &ServerLogin,
    username_opt: Option<String>,
    uuid_opt: Option<[u8; 16]>,
) -> XResult<i64> {
    let (username, uuid) = match (username_opt, uuid_opt) {
        (Some(u), Some(id)) => (u, id),
        _ => {
            let (packet_id, data) = r.read_packet().await?;
            if packet_id != LOGIN_SB_START {
                return Err("bad login start packet id".into());
            }
            let mut sr = SliceReader::new(&data);
            let username = match read_player_name(&mut sr).await {
                Ok(name) => name,
                Err(e) if e.contains("longer than sixteen") => {
                    let mut reason = Vec::new();
                    put_string(&generic_reason(EXCEPTION_NAME_TOO_LONG), &mut reason);
                    let _ = w.write_packet(LOGIN_CB_DISCONNECT, &reason).await;
                    return Err(format!("login rejected: {e}"));
                }
                Err(e) => return Err(format!("read login start packet: {e}")),
            };
            if !valid_player_name(&username) {
                let mut reason = Vec::new();
                put_string(&generic_reason(EXCEPTION_INVALID_USERNAME), &mut reason);
                let _ = w.write_packet(LOGIN_CB_DISCONNECT, &reason).await;
                return Err("login rejected: invalid username".into());
            }
            let uuid = sr.read_uuid()?;
            (username, uuid)
        }
    };
    let profile = find_profile(&cfg.profiles, &username, &uuid);

    let mut verify_token = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut verify_token);
    let mut hello = Vec::new();
    put_string("", &mut hello);
    put_bytes(&cfg.rsa_key.public_der, &mut hello);
    put_bytes(&verify_token, &mut hello);
    put_bool(true, &mut hello);
    w.write_packet(LOGIN_CB_HELLO, &hello).await?;

    let (packet_id, data) = r.read_packet().await?;
    if packet_id == LOGIN_SB_START {
        let mut reason = Vec::new();
        put_string(&generic_reason(EXCEPTION_UNEXPECTED_HELLO), &mut reason);
        let _ = w.write_packet(LOGIN_CB_DISCONNECT, &reason).await;
        return Err("login rejected: unexpected hello".into());
    }
    if packet_id != LOGIN_SB_KEY {
        return Err("bad encrypt response packet id".into());
    }
    let mut sr = SliceReader::new(&data);
    let encrypted_shared = sr.read_bytes()?;
    let encrypted_verify = sr.read_bytes()?;
    let decrypted_verify = match rsa_decrypt(&cfg.rsa_key, &encrypted_verify) {
        Ok(v) => v,
        Err(_) => {
            let mut reason = Vec::new();
            put_string(&generic_reason(EXCEPTION_PROTOCOL_ERROR), &mut reason);
            let _ = w.write_packet(LOGIN_CB_DISCONNECT, &reason).await;
            return Err("login rejected: protocol error".into());
        }
    };
    if !challenges_equal(&verify_token, &decrypted_verify) {
        let mut reason = Vec::new();
        put_string(&generic_reason(EXCEPTION_PROTOCOL_ERROR), &mut reason);
        let _ = w.write_packet(LOGIN_CB_DISCONNECT, &reason).await;
        return Err("login rejected: protocol error".into());
    }

    // Constant-time session-key decryption: reach for a random secret first.
    let mut shared_secret = [0u8; AES_KEY_LENGTH];
    rand::thread_rng().fill_bytes(&mut shared_secret);
    if let Ok(pt) = rsa_decrypt(&cfg.rsa_key, &encrypted_shared)
        && pt.len() == AES_KEY_LENGTH
    {
        shared_secret.copy_from_slice(&pt);
    }
    r.decrypt = Some(Cfb8::new(&shared_secret, true)?);
    w.encrypt = Some(Cfb8::new(&shared_secret, false)?);

    let mut reason: Option<String> = None;
    let mut final_profile = profile.clone();
    if let Some(ygg_cfg) = &cfg.ygg {
        if decrypted_verify.len() != verify_token.len() {
            let mut out = Vec::new();
            put_string(&generic_reason(EXCEPTION_PROTOCOL_ERROR), &mut out);
            let _ = w.write_packet(LOGIN_CB_DISCONNECT, &out).await;
            return Err("login rejected: protocol error".into());
        }
        let server_id_hash = minecraft_server_id("", &shared_secret, &cfg.rsa_key.public_der);
        match verify_yggdrasil_login(ygg_cfg, &username, &uuid, &server_id_hash).await {
            Ok(profile) => {
                let allowed = cfg
                    .ygg_allow
                    .as_ref()
                    .is_none_or(|allow| allow.contains_key(&profile.uuid));
                if !allowed {
                    reason = Some(DISCONNECT_NOT_WHITELISTED.into());
                } else {
                    final_profile = Some(profile);
                }
            }
            Err(e) => {
                let key = if e.contains("not_joined")
                    || e.contains("mismatch")
                    || e.contains("does not match")
                    || e.contains("did not join")
                {
                    DISCONNECT_UNVERIFIED_USERNAME
                } else {
                    DISCONNECT_AUTH_SERVERS_DOWN
                };
                reason = Some(key.into());
            }
        }
    } else {
        let received_password = if decrypted_verify.len() >= verify_token.len() {
            &decrypted_verify[verify_token.len()..]
        } else {
            &[][..]
        };
        if !constant_time_eq(received_password, cfg.password.as_bytes()) {
            reason = Some(DISCONNECT_UNVERIFIED_USERNAME.into());
        } else if profile.is_none() {
            reason = Some(DISCONNECT_NOT_WHITELISTED.into());
        }
    }
    if let Some(reason) = reason {
        let mut out = Vec::new();
        put_string(&reason, &mut out);
        let _ = w.write_packet(LOGIN_CB_DISCONNECT, &out).await;
        return Err("authentication rejected".into());
    }
    let profile = final_profile.ok_or_else(|| "authentication rejected".to_string())?;
    let mut finished = Vec::new();
    write_login_finished(&profile, cfg.protocol, &mut finished)?;
    // write_login_finished builds a packet body; strip and send the packet id.
    let (pid, pdata) = decode_packet_body(&finished)?;
    w.write_packet(pid, &pdata).await?;

    let (packet_id, data, ack_len) = r.read_packet_with_length().await?;
    if packet_id == LOGIN_SB_START {
        let mut out = Vec::new();
        put_string(&generic_reason(EXCEPTION_UNEXPECTED_HELLO), &mut out);
        let _ = w.write_packet(LOGIN_CB_DISCONNECT, &out).await;
        return Err("login rejected: unexpected hello".into());
    }
    if packet_id == LOGIN_SB_KEY {
        let mut out = Vec::new();
        put_string(&generic_reason(EXCEPTION_UNEXPECTED_KEY), &mut out);
        let _ = w.write_packet(LOGIN_CB_DISCONNECT, &out).await;
        return Err("login rejected: unexpected key".into());
    }
    if packet_id != LOGIN_SB_ACKNOWLEDGED {
        return Err(format!("bad login acknowledged packet id: {packet_id}"));
    }
    if !data.is_empty() {
        return Err(format!(
            "bad login acknowledged packet data length: {}",
            data.len()
        ));
    }
    Ok(ack_len as i64)
}

async fn verify_yggdrasil_login(
    cfg: &YggConfig,
    username: &str,
    uuid: &[u8; 16],
    server_id: &str,
) -> XResult<LoginProfile> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(YGGDRASIL_REQUEST_TIMEOUT_SECS))
        .build()
        .map_err(|e| format!("http client: {e}"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(YGGDRASIL_VERIFY_TIMEOUT_MS);
    let mut poll = Duration::from_millis(10);
    loop {
        match ygg_has_joined(&client, &cfg.api, username, server_id).await {
            Ok(Some(account)) => {
                let profile_uuid = normalize_minecraft_uuid_str(&account.id)?;
                if &profile_uuid != uuid {
                    return Err("yggdrasil profile does not match the login: uuid".into());
                }
                if account.name != username {
                    return Err("yggdrasil profile does not match the login: name".into());
                }
                let properties = account
                    .properties
                    .into_iter()
                    .map(|p| LoginProperty {
                        signed: !p.signature.is_empty(),
                        name: p.name,
                        value: p.value,
                        signature: p.signature,
                    })
                    .collect();
                return Ok(LoginProfile {
                    username: account.name,
                    uuid: profile_uuid,
                    properties,
                });
            }
            Ok(None) => {}
            Err(e) => return Err(format!("yggdrasil hasJoined: {e}")),
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "player did not join the minecraft session: {username:?}"
            ));
        }
        tokio::time::sleep(poll).await;
        poll = (poll * 2).min(Duration::from_millis(200));
    }
}

// ---------------------------------------------------------------------------
// Connection entry points
// ---------------------------------------------------------------------------

async fn run_client(stream: BoxedStream, cfg: XmcConfig) -> XResult<TickStream> {
    let meta = StreamMeta::from_stream(&stream);
    let protocol = if cfg.protocol_version == 0 {
        latest_protocol_version()
    } else {
        protocol_version_by_number(cfg.protocol_version as i32)
            .ok_or_else(|| "unsupported protocol version".to_string())?
    };
    let profiles = profiles_from_config(&cfg.profiles)?;
    let padding_schedule = if cfg.no_padding {
        Vec::new()
    } else if !cfg.paddings.is_empty() {
        padding_schedule_from_config(&cfg.paddings)?
    } else {
        new_client_padding_schedule()?
    };
    let rsa_key = if cfg.yggdrasil.is_none() {
        Some(cached_rsa_key(&cfg.password, false))
    } else {
        None
    };
    let rsa_der = rsa_key
        .as_ref()
        .map(|k| k.public_der.clone())
        .unwrap_or_default();
    let login = ClientLogin {
        protocol,
        profiles,
        password: cfg.password.clone(),
        rsa_der,
        hostname: cfg.hostname.clone(),
        ygg: cfg.yggdrasil.clone(),
    };
    let (mut r, mut w) = split_mc(stream);
    let peer_addr = meta.peer;
    let login_ack_len = client_handshake(&mut r, &mut w, &login, peer_addr).await?;
    // Drain peer padding concurrently while writing startup padding.
    let dc = cfg.data_channel.clone();
    let pc = cfg.padding_channel.clone();
    let pc_drain = pc.clone();
    let drain_task = tokio::spawn(async move {
        let first = read_past_padding(&mut r, CFG_CB_CUSTOM_PAYLOAD, &pc_drain).await?;
        Ok::<_, String>((r, Some(first)))
    });
    run_padding_schedule(&mut w, true, login_ack_len, &padding_schedule, &pc).await?;
    Ok(TickStream::from_drain(drain_task, w, true, dc, pc, meta))
}

async fn run_server(stream: BoxedStream, cfg: XmcConfig) -> XResult<TickStream> {
    let meta = StreamMeta::from_stream(&stream);
    let protocol = if cfg.protocol_version == 0 {
        latest_protocol_version()
    } else {
        protocol_version_by_number(cfg.protocol_version as i32)
            .ok_or_else(|| "unsupported protocol version".to_string())?
    };
    let profiles = profiles_from_config(&cfg.profiles)?;
    let padding_schedule = if cfg.no_padding {
        Vec::new()
    } else if !cfg.paddings.is_empty() {
        padding_schedule_from_config(&cfg.paddings)?
    } else {
        new_server_padding_schedule()?
    };
    let rsa_key = if let Some(ygg) = &cfg.yggdrasil {
        cached_rsa_key(&ygg.api, true)
    } else {
        cached_rsa_key(&cfg.password, false)
    };
    let ygg_allow = cfg.yggdrasil.as_ref().and_then(|y| {
        if y.allow.is_empty() {
            None
        } else {
            Some(
                y.allow
                    .iter()
                    .map(|a| (a.uuid, a.name.clone()))
                    .collect::<HashMap<_, _>>(),
            )
        }
    });
    let server = ServerLogin {
        protocol,
        profiles,
        password: cfg.password.clone(),
        rsa_key,
        ygg: cfg.yggdrasil.clone(),
        ygg_allow,
    };
    let (mut r, mut w) = split_mc(stream);
    let (packet_id, data) = r.read_packet().await?;
    if packet_id != HANDSHAKE_SERVERBOUND_INTENTION {
        return Err("bad handshake packet id".into());
    }
    let mut sr = SliceReader::new(&data);
    let protocol_number = sr.read_varint()?;
    let _server_address = sr.read_string()?;
    let _server_port = sr.read_u16()?;
    let next_state = sr.read_varint()?;
    match next_state {
        1 => {
            let _ = server_status(&mut r, &mut w, protocol).await;
            Err("status complete".into())
        }
        2 | 3 => {
            if next_state == 3 {
                let mut out = Vec::new();
                put_string(DISCONNECT_TRANSFERS_DISABLED, &mut out);
                let _ = w.write_packet(LOGIN_CB_DISCONNECT, &out).await;
                return Err("transfers are disabled".into());
            }
            let known = protocol_version_by_number(protocol_number);
            if known != Some(protocol) {
                let reason = login_reject_reason(protocol, protocol_number);
                let mut out = Vec::new();
                put_string(&reason, &mut out);
                let _ = w.write_packet(LOGIN_CB_DISCONNECT, &out).await;
                return Err(format!(
                    "unsupported protocol version: {protocol_number} (server presents {})",
                    protocol.number
                ));
            }
            let login_ack_len = server_login(&mut r, &mut w, &server, None, None).await?;
            let dc = cfg.data_channel.clone();
            let pc = cfg.padding_channel.clone();
            let pc_drain = pc.clone();
            let drain_task = tokio::spawn(async move {
                let first = read_past_padding(&mut r, CFG_SB_CUSTOM_PAYLOAD, &pc_drain).await?;
                Ok::<_, String>((r, Some(first)))
            });
            run_padding_schedule(&mut w, false, login_ack_len, &padding_schedule, &pc).await?;
            Ok(TickStream::from_drain(drain_task, w, false, dc, pc, meta))
        }
        other => Err(format!("bad handshake packet: bad next state: {other}")),
    }
}

impl TickStream {
    fn from_drain(
        drain: tokio::task::JoinHandle<DrainResult>,
        w: McWrite,
        is_client: bool,
        data_channel: String,
        padding_channel: String,
        metadata: StreamMeta,
    ) -> Self {
        let (write_tx, write_rx) = mpsc::unbounded_channel();
        let (read_tx, read_rx) = mpsc::unbounded_channel();
        let pc_writer = padding_channel.clone();
        let dc_writer = data_channel.clone();
        tokio::spawn(async move {
            writer_task(w, write_rx, is_client, dc_writer, pc_writer).await;
        });
        let wtx = write_tx.clone();
        let dc = data_channel;
        tokio::spawn(async move {
            reader_task(drain, is_client, dc, wtx, read_tx).await;
        });
        Self {
            local_addr: metadata.local,
            peer_addr: metadata.peer,
            original_dst: metadata.original_dst,
            alpn: metadata.alpn,
            server_name: metadata.server_name,
            read_rx,
            write_tx,
            pending: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Lazy wrapper
// ---------------------------------------------------------------------------

type BoxFuture = Pin<Box<dyn Future<Output = XResult<BoxedStream>> + Send>>;

struct LazyStream {
    future: Option<BoxFuture>,
    ready: Option<BoxedStream>,
    meta: StreamMeta,
    failed: bool,
}

impl LazyStream {
    fn new(stream: BoxedStream, cfg: XmcConfig, client: bool) -> Self {
        let meta = StreamMeta::from_stream(&stream);
        let future: BoxFuture = Box::pin(async move {
            let ts = if client {
                run_client(stream, cfg).await?
            } else {
                run_server(stream, cfg).await?
            };
            Ok(Box::new(ts) as BoxedStream)
        });
        Self {
            future: Some(future),
            ready: None,
            meta,
            failed: false,
        }
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut BoxedStream>> {
        if self.ready.is_none() {
            if self.failed {
                return Poll::Ready(Err(io::Error::other("minecraft handshake failed")));
            }
            let Some(future) = self.future.as_mut() else {
                return Poll::Ready(Err(io::Error::other("minecraft mask not initialized")));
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
                    return Poll::Ready(Err(io::Error::other(e)));
                }
            }
        }
        Poll::Ready(Ok(self.ready.as_mut().expect("ready stream")))
    }
}

impl AsyncStream for LazyStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.meta.original_dst
    }
    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        None
    }
    fn local_addr(&self) -> Option<SocketAddr> {
        self.ready
            .as_ref()
            .and_then(|s| s.local_addr())
            .or(self.meta.local)
    }
    fn peer_addr(&self) -> Option<SocketAddr> {
        self.ready
            .as_ref()
            .and_then(|s| s.peer_addr())
            .or(self.meta.peer)
    }
    fn alpn(&self) -> Option<&[u8]> {
        self.meta.alpn.as_deref()
    }
    fn server_name(&self) -> Option<&str> {
        self.meta.server_name.as_deref()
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
        if self.ready.is_none() && self.future.is_some() && !self.failed {
            // Nothing was started yet; do not drive a handshake on shutdown.
            self.future = None;
            return Poll::Ready(Ok(()));
        }
        let stream = match self.poll_ready(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Ok(stream)) => stream,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
        };
        Pin::new(stream).poll_shutdown(cx)
    }
}

pub fn WrapClient(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings).map_err(XrayError::Config)?;
    Ok(Box::new(LazyStream::new(stream, cfg, true)))
}

pub fn WrapServer(stream: BoxedStream, settings: &Value) -> Result<BoxedStream> {
    let cfg = parse_config(settings).map_err(XrayError::Config)?;
    Ok(Box::new(LazyStream::new(stream, cfg, false)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn crypto_math_and_rsa_roundtrip() {
        let key = derive_rsa_key("test-password");
        assert_eq!(key.n.bit_len(), 1024);
        let pubkey = key.public();
        let der = encode_pkix_public(&pubkey);
        let parsed = parse_pkix_public(&der).unwrap();
        assert_eq!(parsed.n, pubkey.n);
        assert_eq!(parsed.e, pubkey.e);
        let secret = [0x42u8; 16];
        let enc = rsa_encrypt(&parsed, &secret).unwrap();
        assert_eq!(rsa_decrypt(&key, &enc).unwrap(), secret);
        // Reference key derived by Go 1.27 math/big + crypto/x509 for
        // password "test-password".
        assert_eq!(
            hex::encode(Sha256::digest(&der)),
            "5729a52ac93d43e3f599e639b8e7f9c3ee849bb83fce0fc17ca6d50a64cce33a"
        );

        // Small modular exponentiation sanity.
        let base = BigUint::from_u64(2);
        let modulus = BigUint::from_u64(1009);
        let got = pow_mod_u64(&base, 10, &modulus).unwrap();
        assert_eq!(got, BigUint::from_u64(1024 % 1009));
        assert!(probably_prime(&BigUint::from_u64(65537)));
        assert!(!probably_prime(&BigUint::from_u64(65535)));
    }

    #[test]
    fn varints_and_protocol_validation() {
        let mut buf = Vec::new();
        for v in [0, 1, 127, 128, 255, 2147483647, -1] {
            buf.clear();
            encode_varint(v, &mut buf);
            assert_eq!(buf.len(), varint_size(v));
            let mut pos = 0;
            assert_eq!(decode_varint_slice(&buf, &mut pos).unwrap(), v);
            assert_eq!(pos, buf.len());
        }
        validate_protocol_version(0).unwrap();
        validate_protocol_version(777).unwrap();
        assert!(validate_protocol_version(766).is_err());
        assert!(validate_protocol_version(778).is_err());
    }

    #[test]
    fn validates_channels_padding_and_config() {
        let base = json!({
            "password": "pass",
            "profiles": [{
                "username": "Player",
                "uuid": "00000000-0000-0000-0000-000000000001",
                "texturesValue": "v",
                "texturesSignature": "s"
            }]
        });
        Validate(&base).unwrap();
        let mut bad = base.clone();
        bad["dataChannel"] = json!("minecraft:data");
        assert!(Validate(&bad).is_err());
        let mut stored = base.clone();
        stored["dataChannel"] = json!("xmc:data");
        stored["paddingChannel"] = json!("xmc:data");
        assert!(Validate(&stored).is_err());
        let mut no_pad = base.clone();
        no_pad["paddings"] = json!([]);
        Validate(&no_pad).unwrap();
        let mut both = base.clone();
        both["noPadding"] = json!(true);
        both["paddings"] = json!([{"length": "10", "direction": "c2s"}]);
        assert!(Validate(&both).is_err());
        let mut custom = base.clone();
        custom["paddings"] = json!([{"length": "10-20", "direction": "c2s", "delay": "1-2"}]);
        Validate(&custom).unwrap();
        let mut bad_turn = base.clone();
        bad_turn["paddings"] = json!([{"length": "0", "direction": "c2s"}]);
        assert!(Validate(&bad_turn).is_err());
        let mut bad_ver = base;
        bad_ver["protocolVersion"] = json!(999);
        assert!(Validate(&bad_ver).is_err());
    }

    #[test]
    fn cfb8_matches_roundtrip() {
        let key = [7u8; 16];
        let mut enc = Cfb8::new(&key, false).unwrap();
        let mut dec = Cfb8::new(&key, true).unwrap();
        let plain = b"the quick brown fox jumps over the lazy dog";
        let mut data = plain.to_vec();
        enc.xor(&mut data);
        assert_ne!(&data[..], &plain[..]);
        dec.xor(&mut data);
        assert_eq!(&data[..], &plain[..]);
    }

    #[tokio::test]
    async fn compression_framing_roundtrip_and_zlib_decode() {
        let (a, b) = tokio::io::duplex(1 << 20);
        let (mut cr, mut cw) = split_mc(Box::new(a));
        let (mut sr, mut sw) = split_mc(Box::new(b));
        let mut threshold = Vec::new();
        put_varint(256, &mut threshold);
        sw.write_packet(LOGIN_CB_COMPRESSION, &threshold)
            .await
            .unwrap();
        let (id, data) = cr.read_packet().await.unwrap();
        assert_eq!(id, LOGIN_CB_COMPRESSION);
        assert_eq!(SliceReader::new(&data).read_varint().unwrap(), 256);
        cr.compression = true;
        cw.compression = true;
        sr.compression = true;
        sw.compression = true;
        sw.write_packet(LOGIN_CB_FINISHED, b"body123")
            .await
            .unwrap();
        let (id, data) = cr.read_packet().await.unwrap();
        assert_eq!(id, LOGIN_CB_FINISHED);
        assert_eq!(data, b"body123");
        cw.write_packet(LOGIN_SB_ACKNOWLEDGED, &[]).await.unwrap();
        let (id, data, len) = sr.read_packet_with_length().await.unwrap();
        assert_eq!(id, LOGIN_SB_ACKNOWLEDGED);
        assert!(data.is_empty());
        assert_eq!(len, 2);

        // Real zlib compressed frame (data_length > 0).
        let (a, mut client_wire) = tokio::io::duplex(1 << 20);
        let (mut r, _w) = split_mc(Box::new(a));
        r.compression = true;
        let mut body = Vec::new();
        put_varint(LOGIN_CB_FINISHED, &mut body);
        body.extend_from_slice(b"compressed body");
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &body).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut frame = Vec::new();
        let packet_len = varint_size(body.len() as i32) + compressed.len();
        put_varint(packet_len as i32, &mut frame);
        put_varint(body.len() as i32, &mut frame);
        frame.extend_from_slice(&compressed);
        client_wire.write_all(&frame).await.unwrap();
        let (id, data) = r.read_packet().await.unwrap();
        assert_eq!(id, LOGIN_CB_FINISHED);
        assert_eq!(data, b"compressed body");
    }

    #[test]
    fn padding_presets_validate() {
        for _ in 0..8 {
            let client = new_client_padding_schedule().unwrap();
            validate_padding_schedule(&client, 2).unwrap();
            let server = new_server_padding_schedule().unwrap();
            validate_padding_schedule(&server, 2).unwrap();
        }
    }

    #[tokio::test]
    async fn client_server_default_preset_roundtrip() {
        let settings = json!({
            "password": "password123",
            "hostname": "example.com",
            "profiles": [{
                "username": "Player",
                "uuid": "00000000-0000-0000-0000-000000000001",
                "texturesValue": "value",
                "texturesSignature": "sig"
            }]
        });
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut client = WrapClient(Box::new(a), &settings).unwrap();
        let mut server = WrapServer(Box::new(b), &settings).unwrap();
        let result = tokio::time::timeout(Duration::from_secs(20), async {
            let server_task = tokio::spawn(async move {
                let mut buf = [0u8; 4];
                server.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"ping");
                server.write_all(b"pong").await.unwrap();
                server.flush().await.unwrap();
            });
            client.write_all(b"ping").await.unwrap();
            client.flush().await.unwrap();
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");
            server_task.await.unwrap();
        })
        .await;
        assert!(result.is_ok(), "default padding roundtrip timed out");
    }

    #[tokio::test]
    async fn client_server_custom_padding_roundtrip() {
        let settings = json!({
            "password": "password123",
            "hostname": "example.com",
            "paddings": [
                {"length": "10-20", "direction": "c2s", "delay": "0-0"},
                {"length": "10-20", "direction": "s2c", "delay": "0-0"}
            ],
            "profiles": [{
                "username": "Player",
                "uuid": "00000000-0000-0000-0000-000000000001",
                "texturesValue": "value",
                "texturesSignature": "sig"
            }]
        });
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut client = WrapClient(Box::new(a), &settings).unwrap();
        let mut server = WrapServer(Box::new(b), &settings).unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 32];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf[..], &[0x5Au8; 32]);
            server.write_all(b"padded reply").await.unwrap();
            server.flush().await.unwrap();
        });
        client.write_all(&[0x5Au8; 32]).await.unwrap();
        client.flush().await.unwrap();
        let mut buf = vec![0u8; 12];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"padded reply");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn client_server_legacy_roundtrip() {
        let settings = json!({
            "password": "password123",
            "hostname": "example.com",
            "noPadding": true,
            "profiles": [{
                "username": "Player",
                "uuid": "00000000-0000-0000-0000-000000000001",
                "texturesValue": "value",
                "texturesSignature": "sig"
            }]
        });
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut client = WrapClient(Box::new(a), &settings).unwrap();
        let mut server = WrapServer(Box::new(b), &settings).unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let mut got = 0;
            while got < buf.len() {
                let n = server.read(&mut buf[got..]).await.unwrap();
                assert!(n > 0);
                got += n;
            }
            assert_eq!(&buf[..], &[0xABu8; 128]);

            // Tick stream flushes queued data every 50ms.
            tokio::time::sleep(Duration::from_millis(80)).await;
            server.write_all(b"hello from server").await.unwrap();
            server.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
        });
        client.write_all(&[0xABu8; 128]).await.unwrap();
        client.flush().await.unwrap();
        let mut buf = vec![0u8; 17];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf, b"hello from server");
        server_task.await.unwrap();
    }
}
