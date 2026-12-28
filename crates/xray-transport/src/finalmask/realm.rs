#![allow(non_snake_case)]

//! `realm` UDP finalmask (port of `transport/internet/finalmask/realm`).
//!
//! Implements the exact wire helpers from upstream:
//! - STUN Binding requests/responses (`stun.go`, RFC 5389 XOR-MAPPED-ADDRESS)
//! - Punch packets (`punch.go`): `[8B salt][8B magic][type][16B nonce][random padding]`
//!   XORed with `SHA256(obfs_key || salt)`
//! - HTTP JSON API + SSE event stream (`http.go`)
//! - Candidate filtering and symmetric NAT expansion (`stun.go`)
//! - NAT-PMP port mapping helper (`portmap.go`)
//!
//! The client wraps outbound datagrams to the punched peer; the server
//! registers via HTTP, answers punch events, and strips STUN/punch packets
//! from the inbound path.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use rand::{Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use xray_common::{Destination, Network, PacketConn, Result, UdpPacket, XrayError};

const STUN_TIMEOUT: Duration = Duration::from_secs(4);
const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
const PUNCH_INTERVAL: Duration = Duration::from_millis(100);
const STUN_MAGIC_COOKIE: u32 = 0x2112_a442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const MAX_PUNCH_PADDING: usize = 1024;
const PUNCH_SALT_LEN: usize = 8;
const PUNCH_HEADER_LEN: usize = 25;
const PUNCH_MIN_WIRE_LEN: usize = PUNCH_SALT_LEN + PUNCH_HEADER_LEN;
const PUNCH_MAX_WIRE_LEN: usize = PUNCH_MIN_WIRE_LEN + MAX_PUNCH_PADDING;
const PUNCH_MAGIC: [u8; 8] = [b'H', b'Y', b'R', b'L', b'M', b'v', b'1', 0];
const PUNCH_NONCE_SIZE: usize = 16;
const PUNCH_OBFS_KEY_SIZE: usize = 32;
const PUNCH_PACKET_HELLO: u8 = 0x01;
const PUNCH_PACKET_ACK: u8 = 0x02;

const SYMMETRIC_NAT_PORT_GAP: u16 = 4;
const SYMMETRIC_NAT_EXTRA_PORTS: u16 = 4;
const SYMMETRIC_NAT_MAX_PORTS_PER_HOST: usize = 32;

const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const DEFAULT_PORT_MAP_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PORT_MAP_LIFETIME: Duration = Duration::from_secs(600);

/// Validates the mask settings.
pub fn Validate(settings: &serde_json::Value) -> Result<()> {
    parse_config(settings).map(|_| ())
}

/// Wraps the client packet connection.
pub fn WrapClient(
    conn: Box<dyn PacketConn>,
    settings: &serde_json::Value,
) -> Result<Box<dyn PacketConn>> {
    wrap_conn(conn, settings, false, None)
}

/// Wraps the server packet connection.
pub fn WrapServer(
    conn: Box<dyn PacketConn>,
    settings: &serde_json::Value,
) -> Result<Box<dyn PacketConn>> {
    wrap_conn(conn, settings, true, None)
}

/// Wraps the client packet connection with the local UDP port exposed by the
/// underlying socket, enabling `portMapping` NAT-PMP allocation/renewal.
pub fn WrapClientWithLocalPort(
    conn: Box<dyn PacketConn>,
    settings: &serde_json::Value,
    local_port: u16,
) -> Result<Box<dyn PacketConn>> {
    wrap_conn(conn, settings, false, Some(local_port))
}

/// Wraps the server packet connection with the listening UDP port exposed by
/// the underlying socket, enabling `portMapping` NAT-PMP allocation/renewal.
pub fn WrapServerWithLocalPort(
    conn: Box<dyn PacketConn>,
    settings: &serde_json::Value,
    local_port: u16,
) -> Result<Box<dyn PacketConn>> {
    wrap_conn(conn, settings, true, Some(local_port))
}

fn wrap_conn(
    conn: Box<dyn PacketConn>,
    settings: &serde_json::Value,
    is_server: bool,
    local_port: Option<u16>,
) -> Result<Box<dyn PacketConn>> {
    let config = parse_config(settings)?;
    Ok(Box::new(RealmConn::new(
        conn, config, is_server, local_port,
    )))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Dual,
    V4,
    V6,
}

#[derive(Debug, Clone, Copy)]
struct PortMappingConfig {
    enabled: bool,
    timeout: Duration,
    lifetime: Duration,
    gateway: Option<SocketAddr>,
}

#[derive(Debug, Clone)]
struct RealmConfig {
    scheme: String,
    host: String,
    port: String,
    token: String,
    id: String,
    stun_servers: Vec<String>,
    tls_config: Option<xray_config::TLSConfig>,
    family: Family,
    port_mapping: Option<PortMappingConfig>,
}

fn field<'a>(
    object: &'a serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Option<&'a serde_json::Value> {
    if let Some(value) = object.get(name) {
        return Some(value);
    }
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let high = (bytes[i + 1] as char)
                .to_digit(16)
                .ok_or_else(|| XrayError::Config("invalid URL escape".into()))?;
            let low = (bytes[i + 2] as char)
                .to_digit(16)
                .ok_or_else(|| XrayError::Config("invalid URL escape".into()))?;
            out.push(((high << 4) | low) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| XrayError::Config("invalid URL escape".into()))
}

fn path_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn split_host_port(input: &str) -> Option<(&str, &str)> {
    if let Some(rest) = input.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = rest[end + 1..].strip_prefix(':')?;
        if host.is_empty() || after.is_empty() {
            return None;
        }
        Some((host, after))
    } else {
        let (host, port) = input.rsplit_once(':')?;
        if host.is_empty() || port.is_empty() || host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

fn parse_config(settings: &serde_json::Value) -> Result<RealmConfig> {
    let empty = serde_json::Map::new();
    let object = match settings {
        serde_json::Value::Null => &empty,
        serde_json::Value::Object(object) => object,
        _ => {
            return Err(XrayError::Config("realm settings must be an object".into()));
        }
    };
    let url_string = match field(object, "url") {
        Some(serde_json::Value::String(s)) => s.clone(),
        _ => return Err(XrayError::Config("realm url is required".into())),
    };
    let url = url::Url::parse(&url_string)
        .map_err(|e| XrayError::Config(format!("invalid realm url: {e}")))?;
    let scheme = match url.scheme() {
        "realm" => "https",
        "realm+http" => "http",
        other => {
            return Err(XrayError::Config(format!("invalid scheme {other}")));
        }
    };
    let host = url.host_str().unwrap_or("").to_string();
    if host.is_empty() {
        return Err(XrayError::Config("invalid host".into()));
    }
    let port = match url.port() {
        Some(port) => port.to_string(),
        None => {
            if scheme == "http" {
                "80".into()
            } else {
                "443".into()
            }
        }
    };
    let user = url.username();
    let user = if let Some(password) = url.password() {
        format!("{user}:{password}")
    } else {
        user.to_string()
    };
    let token = percent_decode(&user)?;
    if token.is_empty() {
        return Err(XrayError::Config("invalid token".into()));
    }
    let raw_id = url.path().trim_start_matches('/');
    let id = percent_decode(raw_id)?;
    if id.is_empty() {
        return Err(XrayError::Config("invalid id".into()));
    }
    let stun_servers = match field(object, "stunServers") {
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let server = item
                    .as_str()
                    .ok_or_else(|| XrayError::Config("invalid stun server".into()))?;
                if split_host_port(server).is_none() {
                    return Err(XrayError::Config(format!(
                        "invalid stun server address: {server}"
                    )));
                }
                out.push(server.to_string());
            }
            out
        }
        _ => Vec::new(),
    };
    if stun_servers.is_empty() {
        return Err(XrayError::Config("empty stunServers".into()));
    }
    let tls_config = match field(object, "tlsConfig") {
        Some(serde_json::Value::Null) | None => None,
        Some(value) => {
            let canon = xray_config::loader::canonicalize_json_keys(value.clone());
            let cfg: xray_config::TLSConfig = serde_json::from_value(canon)
                .map_err(|e| XrayError::Config(format!("invalid realm tlsConfig: {e}")))?;
            Some(cfg)
        }
    };
    let family = match field(object, "ipMode")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "v4" => Family::V4,
        "v6" => Family::V6,
        _ => Family::Dual,
    };
    let port_mapping = match field(object, "portMapping") {
        Some(serde_json::Value::Null) | None => None,
        Some(serde_json::Value::Object(map)) => {
            let enabled = field(map, "enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let timeout = field(map, "timeout")
                .and_then(|v| v.as_i64())
                .unwrap_or(DEFAULT_PORT_MAP_TIMEOUT.as_secs() as i64);
            let lifetime = field(map, "lifetime")
                .and_then(|v| v.as_i64())
                .unwrap_or(DEFAULT_PORT_MAP_LIFETIME.as_secs() as i64);
            if timeout < 0 || lifetime < 0 {
                return Err(XrayError::Config(
                    "invalid port mapping config: timeout and lifetime must not be negative".into(),
                ));
            }
            let timeout = if timeout == 0 {
                DEFAULT_PORT_MAP_TIMEOUT
            } else {
                Duration::from_secs(timeout as u64)
            };
            let lifetime = if lifetime == 0 {
                DEFAULT_PORT_MAP_LIFETIME
            } else {
                Duration::from_secs(lifetime as u64)
            };
            let gateway = match field(map, "gateway") {
                Some(serde_json::Value::String(value)) => Some(
                    value
                        .parse::<SocketAddr>()
                        .map_err(|_| XrayError::Config("invalid port mapping gateway".into()))?,
                ),
                Some(serde_json::Value::Null) | None => None,
                Some(_) => return Err(XrayError::Config("invalid port mapping gateway".into())),
            };
            Some(PortMappingConfig {
                enabled,
                timeout,
                lifetime,
                gateway,
            })
        }
        Some(_) => {
            return Err(XrayError::Config("invalid port mapping config".into()));
        }
    };
    Ok(RealmConfig {
        scheme: scheme.to_string(),
        host,
        port,
        token,
        id,
        stun_servers,
        tls_config,
        family,
        port_mapping,
    })
}

// ---------------------------------------------------------------------------
// STUN framing.
// ---------------------------------------------------------------------------

fn is_stun_message(packet: &[u8]) -> bool {
    if packet.len() < 20 || packet[0] & 0xc0 != 0 {
        return false;
    }
    let cookie = u32::from_be_bytes(packet[4..8].try_into().unwrap());
    if cookie != STUN_MAGIC_COOKIE {
        return false;
    }
    let length = u16::from_be_bytes(packet[2..4].try_into().unwrap()) as usize;
    length.is_multiple_of(4) && 20 + length <= packet.len()
}

fn build_stun_binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    out[2..4].copy_from_slice(&0u16.to_be_bytes());
    out[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(txid);
    out
}

fn parse_stun_binding_response(packet: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if !is_stun_message(packet) {
        return None;
    }
    let typ = u16::from_be_bytes(packet[0..2].try_into().unwrap());
    if typ != STUN_BINDING_SUCCESS {
        return None;
    }
    let length = u16::from_be_bytes(packet[2..4].try_into().unwrap()) as usize;
    let txid: [u8; 12] = packet[8..20].try_into().ok()?;
    let end = 20 + length;
    let mut offset = 20;
    let mut xor_mapped = None;
    let mut mapped = None;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        if offset + attr_len > end {
            break;
        }
        let value = &packet[offset..offset + attr_len];
        match attr_type {
            STUN_ATTR_XOR_MAPPED_ADDRESS => {
                if attr_len >= 8 {
                    xor_mapped = parse_mapped_address(value, Some((&txid, true)));
                }
            }
            STUN_ATTR_MAPPED_ADDRESS if attr_len >= 8 => {
                mapped = parse_mapped_address(value, None);
            }
            _ => {}
        }
        offset += (attr_len + 3) & !3;
    }
    let addr = xor_mapped.or(mapped)?;
    Some((txid, addr))
}

fn parse_mapped_address(value: &[u8], xor: Option<(&[u8; 12], bool)>) -> Option<SocketAddr> {
    if value.len() < 4 {
        return None;
    }
    let family = value[1];
    let mut port = u16::from_be_bytes([value[2], value[3]]);
    if xor.is_some() {
        port ^= 0x2112;
    }
    if port == 0 {
        return None;
    }
    match family {
        1 => {
            if value.len() < 8 {
                return None;
            }
            let mut ip = u32::from_be_bytes(value[4..8].try_into().unwrap());
            if xor.is_some() {
                ip ^= STUN_MAGIC_COOKIE;
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        2 => {
            if value.len() < 20 {
                return None;
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&value[4..20]);
            if let Some((txid, _)) = xor {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(txid);
                for i in 0..16 {
                    ip[i] ^= mask[i];
                }
            }
            let addr = std::net::Ipv6Addr::from(ip);
            Some(SocketAddr::new(IpAddr::V6(addr), port))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Punch packet codec (exact port of realm/punch.go).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PunchMetadata {
    nonce: String,
    obfs: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PunchPacket {
    packet_type: u8,
    padding_length: usize,
}

fn new_punch_metadata() -> PunchMetadata {
    let mut nonce = [0u8; PUNCH_NONCE_SIZE];
    let mut obfs = [0u8; PUNCH_OBFS_KEY_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce);
    rand::thread_rng().fill_bytes(&mut obfs);
    PunchMetadata {
        nonce: hex::encode(nonce),
        obfs: hex::encode(obfs),
    }
}

fn decode_hex_size(value: &str, size: usize) -> Result<Vec<u8>> {
    let bytes = hex::decode(value)
        .map_err(|_| XrayError::Protocol("invalid punch packet: invalid hex".into()))?;
    if bytes.len() != size {
        return Err(XrayError::Protocol(
            "invalid punch packet: invalid hex length".into(),
        ));
    }
    Ok(bytes)
}

fn decode_punch_metadata(meta: &PunchMetadata) -> Result<(Vec<u8>, Vec<u8>)> {
    let nonce = decode_hex_size(&meta.nonce, PUNCH_NONCE_SIZE)?;
    let obfs = decode_hex_size(&meta.obfs, PUNCH_OBFS_KEY_SIZE)?;
    Ok((nonce, obfs))
}

fn valid_punch_type(packet_type: u8) -> bool {
    packet_type == PUNCH_PACKET_HELLO || packet_type == PUNCH_PACKET_ACK
}

fn xor_punch_packet(packet: &mut [u8], obfs_key: &[u8], salt: &[u8]) {
    let mut hasher = Sha256::new();
    hasher.update(obfs_key);
    hasher.update(salt);
    let mask = hasher.finalize();
    for (i, byte) in packet.iter_mut().enumerate() {
        *byte ^= mask[i % mask.len()];
    }
}

fn encode_punch_packet(packet_type: u8, meta: &PunchMetadata) -> Result<Vec<u8>> {
    if !valid_punch_type(packet_type) {
        return Err(XrayError::Protocol(
            "invalid punch packet: unknown packet type".into(),
        ));
    }
    let (nonce, obfs_key) = decode_punch_metadata(meta)?;
    let padding_length = rand::thread_rng().gen_range(0..=MAX_PUNCH_PADDING);
    let mut plain = vec![0u8; PUNCH_HEADER_LEN + padding_length];
    plain[..PUNCH_MAGIC.len()].copy_from_slice(&PUNCH_MAGIC);
    plain[PUNCH_MAGIC.len()] = packet_type;
    plain[PUNCH_MAGIC.len() + 1..PUNCH_HEADER_LEN].copy_from_slice(&nonce);
    if padding_length > 0 {
        rand::thread_rng().fill_bytes(&mut plain[PUNCH_HEADER_LEN..]);
    }
    let mut packet = vec![0u8; PUNCH_SALT_LEN + plain.len()];
    rand::thread_rng().fill_bytes(&mut packet[..PUNCH_SALT_LEN]);
    packet[PUNCH_SALT_LEN..].copy_from_slice(&plain);
    let salt = packet[..PUNCH_SALT_LEN].to_vec();
    xor_punch_packet(&mut packet[PUNCH_SALT_LEN..], &obfs_key, &salt);
    Ok(packet)
}

fn decode_punch_packet(packet: &[u8], meta: &PunchMetadata) -> Result<PunchPacket> {
    if packet.len() < PUNCH_MIN_WIRE_LEN {
        return Err(XrayError::Protocol(
            "invalid punch packet: packet too short".into(),
        ));
    }
    if packet.len() > PUNCH_MAX_WIRE_LEN {
        return Err(XrayError::Protocol(
            "invalid punch packet: packet too long".into(),
        ));
    }
    let (nonce, obfs_key) = decode_punch_metadata(meta)?;
    let salt = &packet[..PUNCH_SALT_LEN];
    let mut plain = packet[PUNCH_SALT_LEN..].to_vec();
    xor_punch_packet(&mut plain, &obfs_key, salt);
    if plain[..PUNCH_MAGIC.len()] != PUNCH_MAGIC {
        return Err(XrayError::Protocol(
            "invalid punch packet: bad magic".into(),
        ));
    }
    let packet_type = plain[PUNCH_MAGIC.len()];
    if !valid_punch_type(packet_type) {
        return Err(XrayError::Protocol(
            "invalid punch packet: unknown packet type".into(),
        ));
    }
    if plain[PUNCH_MAGIC.len() + 1..PUNCH_HEADER_LEN] != nonce[..] {
        return Err(XrayError::Protocol(
            "invalid punch packet: nonce mismatch".into(),
        ));
    }
    Ok(PunchPacket {
        packet_type,
        padding_length: plain.len() - PUNCH_HEADER_LEN,
    })
}

// ---------------------------------------------------------------------------
// HTTP signaling client (realm/http.go).
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct ApiError {
    status: Option<u16>,
    error: XrayError,
}

impl ApiError {
    fn other(message: impl Into<String>) -> Self {
        Self {
            status: None,
            error: XrayError::Protocol(message.into()),
        }
    }

    fn unauthorized_or_not_found(&self) -> bool {
        matches!(self.status, Some(401) | Some(404))
    }
}

impl From<ApiError> for XrayError {
    fn from(value: ApiError) -> Self {
        value.error
    }
}

#[derive(Debug, Deserialize)]
struct ErrorResponse {
    #[serde(default)]
    error: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RegisterResponse {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    ttl: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct HeartbeatResponse {
    #[serde(default)]
    ttl: i64,
}

#[derive(Debug, Clone, Serialize)]
struct HeartbeatRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    addresses: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
struct ConnectRequest {
    addresses: Vec<String>,
    nonce: String,
    obfs: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ConnectResponse {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    obfs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PunchEvent {
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    obfs: String,
}

#[derive(Debug, Clone, Serialize)]
struct AddressesRequest {
    addresses: Vec<String>,
}

#[derive(Clone)]
struct RealmClient {
    scheme: String,
    hostport: String,
    token: String,
    http: reqwest::Client,
}

impl RealmClient {
    fn new(config: &RealmConfig) -> Result<Self> {
        let mut builder = reqwest::Client::builder();
        if let Some(tls) = &config.tls_config
            && tls.AllowInsecure
        {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder
            .build()
            .map_err(|e| XrayError::Config(format!("realm HTTP client: {e}")))?;
        let hostport = if config.host.contains(':') && !config.host.starts_with('[') {
            format!("[{}]:{}", config.host, config.port)
        } else {
            format!("{}:{}", config.host, config.port)
        };
        Ok(Self {
            scheme: config.scheme.clone(),
            hostport,
            token: config.token.clone(),
            http,
        })
    }

    fn url(&self, realm_id: &str, sub_path: &str) -> String {
        let mut parts = Vec::new();
        parts.push("v1".to_string());
        parts.push(path_escape(realm_id));
        if !sub_path.is_empty() {
            for piece in sub_path.split('/') {
                let trimmed = piece.trim_matches('/');
                if !trimmed.is_empty() {
                    parts.push(trimmed.to_string());
                }
            }
        }
        format!("{}://{}/{}", self.scheme, self.hostport, parts.join("/"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn do_json(
        &self,
        method: reqwest::Method,
        realm_id: &str,
        sub_path: &str,
        token: &str,
        input: Option<Vec<u8>>,
        expected_status: u16,
        expect_body: bool,
    ) -> std::result::Result<Option<serde_json::Value>, ApiError> {
        let url = self.url(realm_id, sub_path);
        let mut request = self.http.request(method, url);
        if !token.is_empty() {
            request = request.header("Authorization", format!("Bearer {token}"));
        }
        if let Some(body) = input {
            request = request
                .header("Content-Type", "application/json")
                .body(body);
        }
        let response = request
            .send()
            .await
            .map_err(|e| ApiError::other(format!("realm request failed: {e}")))?;
        let status = response.status().as_u16();
        if status != expected_status {
            let body = response.bytes().await.unwrap_or_default();
            let trimmed: Vec<u8> = body.iter().copied().take(64 * 1024).collect();
            let decoded =
                serde_json::from_slice::<ErrorResponse>(&trimmed).unwrap_or(ErrorResponse {
                    error: String::new(),
                    message: String::new(),
                });
            let message = if !decoded.error.is_empty() || !decoded.message.is_empty() {
                format!(
                    "realm server returned {status}: {}: {}",
                    decoded.error, decoded.message
                )
            } else {
                format!("realm server returned {status}")
            };
            return Err(ApiError {
                status: Some(status),
                error: XrayError::Protocol(message),
            });
        }
        if !expect_body {
            return Ok(None);
        }
        let bytes = response
            .bytes()
            .await
            .map_err(|e| ApiError::other(format!("realm response body: {e}")))?;
        let value = serde_json::from_slice::<serde_json::Value>(&bytes)
            .map_err(|e| ApiError::other(format!("realm response json: {e}")))?;
        Ok(Some(value))
    }

    async fn register(
        &self,
        realm_id: &str,
        addresses: &[String],
    ) -> std::result::Result<RegisterResponse, ApiError> {
        let body = serde_json::to_vec(&AddressesRequest {
            addresses: addresses.to_vec(),
        })
        .map_err(|e| ApiError::other(format!("realm request json: {e}")))?;
        let value = self
            .do_json(
                reqwest::Method::POST,
                realm_id,
                "",
                &self.token,
                Some(body),
                200,
                true,
            )
            .await?;
        let response: RegisterResponse = serde_json::from_value(value.unwrap_or_default())
            .map_err(|e| ApiError::other(format!("realm register json: {e}")))?;
        Ok(response)
    }

    async fn deregister(
        &self,
        realm_id: &str,
        session_id: &str,
    ) -> std::result::Result<(), ApiError> {
        self.do_json(
            reqwest::Method::DELETE,
            realm_id,
            "",
            session_id,
            None,
            204,
            false,
        )
        .await
        .map(|_| ())
    }

    async fn heartbeat(
        &self,
        realm_id: &str,
        session_id: &str,
        request: &HeartbeatRequest,
    ) -> std::result::Result<HeartbeatResponse, ApiError> {
        let body = serde_json::to_vec(request)
            .map_err(|e| ApiError::other(format!("realm request json: {e}")))?;
        let value = self
            .do_json(
                reqwest::Method::POST,
                realm_id,
                "heartbeat",
                session_id,
                Some(body),
                200,
                true,
            )
            .await?;
        let response: HeartbeatResponse = serde_json::from_value(value.unwrap_or_default())
            .map_err(|e| ApiError::other(format!("realm heartbeat json: {e}")))?;
        Ok(response)
    }

    async fn connect(
        &self,
        realm_id: &str,
        request: &ConnectRequest,
    ) -> std::result::Result<ConnectResponse, ApiError> {
        let body = serde_json::to_vec(request)
            .map_err(|e| ApiError::other(format!("realm request json: {e}")))?;
        let value = self
            .do_json(
                reqwest::Method::POST,
                realm_id,
                "connect",
                &self.token,
                Some(body),
                200,
                true,
            )
            .await?;
        let response: ConnectResponse = serde_json::from_value(value.unwrap_or_default())
            .map_err(|e| ApiError::other(format!("realm connect json: {e}")))?;
        Ok(response)
    }

    async fn connect_response(
        &self,
        realm_id: &str,
        session_id: &str,
        nonce: &str,
        addresses: &[String],
    ) -> std::result::Result<(), ApiError> {
        let sub_path = format!("connects/{}", path_escape(nonce));
        let body = serde_json::to_vec(&AddressesRequest {
            addresses: addresses.to_vec(),
        })
        .map_err(|e| ApiError::other(format!("realm request json: {e}")))?;
        self.do_json(
            reqwest::Method::POST,
            realm_id,
            &sub_path,
            session_id,
            Some(body),
            204,
            false,
        )
        .await
        .map(|_| ())
    }

    async fn events(
        &self,
        realm_id: &str,
        session_id: &str,
    ) -> std::result::Result<EventStream, ApiError> {
        let url = self.url(realm_id, "events");
        let mut request = self.http.request(reqwest::Method::GET, url);
        if !session_id.is_empty() {
            request = request.header("Authorization", format!("Bearer {session_id}"));
        }
        let response = request
            .send()
            .await
            .map_err(|e| ApiError::other(format!("realm events request failed: {e}")))?;
        let status = response.status().as_u16();
        if status != 200 {
            let body = response.bytes().await.unwrap_or_default();
            let decoded = serde_json::from_slice::<ErrorResponse>(&body).unwrap_or(ErrorResponse {
                error: String::new(),
                message: String::new(),
            });
            let message = if !decoded.error.is_empty() || !decoded.message.is_empty() {
                format!(
                    "realm server returned {status}: {}: {}",
                    decoded.error, decoded.message
                )
            } else {
                format!("realm server returned {status}")
            };
            return Err(ApiError {
                status: Some(status),
                error: XrayError::Protocol(message),
            });
        }
        Ok(EventStream {
            stream: Box::pin(response.bytes_stream()),
            buffer: Vec::new(),
            event_name: String::new(),
            data: String::new(),
        })
    }
}

struct EventStream {
    stream: Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>,
    buffer: Vec<u8>,
    event_name: String,
    data: String,
}

impl EventStream {
    fn process_buffer(&mut self) -> Option<std::result::Result<Option<PunchEvent>, ApiError>> {
        loop {
            let position = self.buffer.iter().position(|b| *b == b'\n')?;
            let mut line: Vec<u8> = self.buffer.drain(..=position).collect();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let line = String::from_utf8_lossy(&line).into_owned();
            if line.is_empty() {
                if self.event_name.is_empty() && self.data.is_empty() {
                    continue;
                }
                let event_name = std::mem::take(&mut self.event_name);
                let data = std::mem::take(&mut self.data);
                if event_name != "punch" {
                    continue;
                }
                let event: PunchEvent = match serde_json::from_str(&data) {
                    Ok(event) => event,
                    Err(e) => {
                        return Some(Err(ApiError::other(format!("realm punch event json: {e}"))));
                    }
                };
                return Some(Ok(Some(event)));
            }
            if line.starts_with(':') {
                continue;
            }
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => self.event_name = value.to_string(),
                "data" => {
                    if !self.data.is_empty() {
                        self.data.push('\n');
                    }
                    self.data.push_str(value);
                }
                _ => {}
            }
        }
    }

    async fn next_event(&mut self) -> std::result::Result<Option<PunchEvent>, ApiError> {
        loop {
            if let Some(result) = self.process_buffer() {
                return result;
            }
            match self.stream.next().await {
                Some(Ok(chunk)) => {
                    self.buffer.extend_from_slice(&chunk);
                }
                Some(Err(e)) => {
                    return Err(ApiError::other(format!("realm event stream: {e}")));
                }
                None => return Ok(None),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Candidate helpers (realm/stun.go).
// ---------------------------------------------------------------------------

fn addr_port_strings(addrs: &[SocketAddr]) -> Vec<String> {
    addrs.iter().map(ToString::to_string).collect()
}

fn parse_addr_ports(addrs: &[String]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(addrs.len());
    for raw in addrs {
        match SocketAddr::from_str(raw) {
            Ok(addr) => out.push(addr),
            Err(_) => return Vec::new(),
        }
    }
    out
}

fn candidate_punch_addrs(
    locals: &[SocketAddr],
    peers: &[SocketAddr],
    family: Family,
) -> (Vec<SocketAddr>, HashSet<SocketAddr>) {
    let mut allow4 = false;
    let mut allow6 = false;
    for local in locals {
        if local.is_ipv4() {
            allow4 = true;
        } else {
            allow6 = true;
        }
        if allow4 && allow6 {
            break;
        }
    }
    if family == Family::V4 {
        allow6 = false;
    }
    if family == Family::V6 {
        allow4 = false;
    }
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for peer in peers {
        if seen.contains(peer) {
            continue;
        }
        if peer.is_ipv4() {
            if allow4 {
                seen.insert(*peer);
                candidates.push(*peer);
            }
        } else if allow6 {
            seen.insert(*peer);
            candidates.push(*peer);
        }
    }
    (candidates, seen)
}

fn predictable_port_group(ports: &[u16]) -> bool {
    if ports.len() < 2 {
        return false;
    }
    for pair in ports.windows(2) {
        if pair[1].saturating_sub(pair[0]) > SYMMETRIC_NAT_PORT_GAP {
            return false;
        }
    }
    true
}

fn expand_symmetric_nat_candidates(
    mut candidates: Vec<SocketAddr>,
    seen: &HashSet<SocketAddr>,
) -> Vec<SocketAddr> {
    let mut ports_by_ip: HashMap<IpAddr, Vec<u16>> = HashMap::new();
    for addr in &candidates {
        if addr.is_ipv4() {
            ports_by_ip.entry(addr.ip()).or_default().push(addr.port());
        }
    }
    let mut seen = seen.clone();
    let mut additions = Vec::new();
    for (ip, mut ports) in ports_by_ip {
        ports.sort_unstable();
        ports.dedup();
        if !predictable_port_group(&ports) {
            continue;
        }
        let start = ports[0];
        let end = ports[ports.len() - 1].saturating_add(SYMMETRIC_NAT_EXTRA_PORTS);
        let mut added = 0;
        let mut port = start;
        loop {
            let addr = SocketAddr::new(ip, port);
            if seen.insert(addr) {
                additions.push(addr);
                added += 1;
                if added >= SYMMETRIC_NAT_MAX_PORTS_PER_HOST {
                    break;
                }
            }
            if port >= end {
                break;
            }
            port += 1;
        }
    }
    candidates.extend(additions);
    candidates.sort_by_key(|addr| addr.to_string());
    candidates
}

async fn resolve_stun_servers(
    servers: &[String],
    family: Family,
    cancel: &CancellationToken,
) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for server in servers {
        let Some((host, port_text)) = split_host_port(server) else {
            continue;
        };
        let Ok(port) = port_text.parse::<u16>() else {
            continue;
        };
        let addrs: Vec<SocketAddr> = if let Ok(ip) = IpAddr::from_str(host) {
            vec![SocketAddr::new(ip, port)]
        } else {
            let lookup = tokio::net::lookup_host((host, port));
            let resolved = tokio::select! {
                _ = cancel.cancelled() => return out,
                result = tokio::time::timeout(Duration::from_secs(2), lookup) => {
                    match result {
                        Ok(Ok(iter)) => iter.collect(),
                        _ => continue,
                    }
                }
            };
            resolved
        };
        for addr in addrs {
            if family == Family::V4 && !addr.is_ipv4() {
                continue;
            }
            if family == Family::V6 && !addr.is_ipv6() {
                continue;
            }
            let key = (addr.ip().to_string(), addr.port());
            if seen.insert(key) {
                out.push(addr);
                break;
            }
        }
    }
    out
}

fn socket_destination(addr: SocketAddr) -> Destination {
    Destination {
        Network: Network::UDP,
        Address: addr.ip().into(),
        Port: addr.port(),
    }
}

fn destination_socket(addr: &Destination) -> Option<SocketAddr> {
    addr.socket_addr()
}

async fn write_to_addr(inner: &mut Box<dyn PacketConn>, payload: Vec<u8>, addr: SocketAddr) {
    let _ = inner
        .write_packet(UdpPacket {
            payload: Bytes::from(payload),
            source: None,
            destination: socket_destination(addr),
        })
        .await;
}

async fn discover(
    inner: &mut Box<dyn PacketConn>,
    servers: &[SocketAddr],
    cancel: &CancellationToken,
) -> Vec<SocketAddr> {
    let mut pending: HashMap<[u8; 12], SocketAddr> = HashMap::new();
    for server in servers {
        let mut txid = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut txid);
        pending.insert(txid, *server);
        let request = build_stun_binding_request(&txid);
        write_to_addr(inner, request.to_vec(), *server).await;
    }
    let deadline = Instant::now() + STUN_TIMEOUT;
    let mut results = Vec::new();
    while !pending.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let wait = deadline - now;
        let read = tokio::time::timeout(wait, inner.read_packet());
        let packet = tokio::select! {
            _ = cancel.cancelled() => break,
            result = read => match result {
                Ok(Ok(packet)) => packet,
                _ => break,
            },
        };
        if let Some((txid, addr)) = parse_stun_binding_response(&packet.payload)
            && pending.remove(&txid).is_some()
        {
            results.push(addr);
        }
    }
    results.sort_by_key(|addr| addr.to_string());
    results.dedup();
    results
}

async fn punch(
    inner: &mut Box<dyn PacketConn>,
    meta: &PunchMetadata,
    peers: &[SocketAddr],
    cancel: &CancellationToken,
) -> Result<SocketAddr> {
    let mut next_send = Instant::now();
    let deadline = Instant::now() + PUNCH_TIMEOUT;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(XrayError::Protocol("punch fail: timeout".into()));
        }
        if now >= next_send {
            let packet = encode_punch_packet(PUNCH_PACKET_HELLO, meta)?;
            for peer in peers {
                write_to_addr(inner, packet.clone(), *peer).await;
            }
            next_send = now + PUNCH_INTERVAL;
        }
        let wait_until = deadline.min(next_send);
        let wait = wait_until.saturating_duration_since(Instant::now());
        let read = tokio::time::timeout(wait, inner.read_packet());
        let packet = tokio::select! {
            _ = cancel.cancelled() => return Err(XrayError::Closed),
            result = read => match result {
                Err(_) => continue,
                Ok(Err(e)) => return Err(e),
                Ok(Ok(packet)) => packet,
            },
        };
        let Ok(decoded) = decode_punch_packet(&packet.payload, meta) else {
            continue;
        };
        let sender = packet
            .source
            .or_else(|| destination_socket(&packet.destination))
            .or_else(|| peers.first().copied());
        if let Some(addr) = sender {
            if decoded.packet_type == PUNCH_PACKET_HELLO
                && let Ok(ack) = encode_punch_packet(PUNCH_PACKET_ACK, meta)
            {
                write_to_addr(inner, ack, addr).await;
            }
            return Ok(addr);
        }
    }
}

// ---------------------------------------------------------------------------
// NAT-PMP port mapping helper (realm/portmap.go).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct PortMapConfig {
    timeout: Duration,
    lifetime: Duration,
}

impl PortMapConfig {
    fn with_defaults(mut self) -> Result<Self> {
        if self.timeout.is_zero() {
            self.timeout = DEFAULT_PORT_MAP_TIMEOUT;
        }
        if self.lifetime.is_zero() {
            self.lifetime = DEFAULT_PORT_MAP_LIFETIME;
        }
        Ok(self)
    }
}

struct PortMapper {
    gateway: SocketAddr,
    internal_port: u16,
    config: PortMapConfig,
    external: StdMutex<Option<SocketAddr>>,
}

fn discover_ipv4_gateway() -> Option<Ipv4Addr> {
    let content = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 8 {
            continue;
        }
        if fields[1] != "00000000" || fields[7] != "00000000" {
            continue;
        }
        let raw = u32::from_str_radix(fields[2], 16).ok()?;
        let ip = Ipv4Addr::from(raw.to_le_bytes());
        if !ip.is_unspecified() {
            return Some(ip);
        }
    }
    None
}

impl PortMapper {
    async fn new(internal_port: u16, config: PortMapConfig) -> Result<Self> {
        let gateway_ip = discover_ipv4_gateway()
            .ok_or_else(|| XrayError::Config("gateway discovery failed".into()))?;
        Self::new_with_gateway(
            SocketAddr::new(IpAddr::V4(gateway_ip), 5351),
            internal_port,
            config,
        )
        .await
    }

    async fn new_with_gateway(
        gateway: SocketAddr,
        internal_port: u16,
        config: PortMapConfig,
    ) -> Result<Self> {
        if internal_port == 0 {
            return Err(XrayError::Config(
                "invalid port mapping config: invalid internal port 0".into(),
            ));
        }
        let config = config.with_defaults()?;
        let mapper = Self {
            gateway,
            internal_port,
            config,
            external: StdMutex::new(None),
        };
        mapper.renew().await?;
        Ok(mapper)
    }

    async fn request(&self, payload: &[u8]) -> Result<Vec<u8>> {
        let socket = tokio::net::UdpSocket::bind("0.0.0.0:0")
            .await
            .map_err(|e| XrayError::Config(format!("port mapping socket: {e}")))?;
        socket
            .connect(self.gateway)
            .await
            .map_err(|e| XrayError::Config(format!("port mapping connect: {e}")))?;
        socket
            .send(payload)
            .await
            .map_err(|e| XrayError::Config(format!("port mapping send: {e}")))?;
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(self.config.timeout, socket.recv(&mut buf))
            .await
            .map_err(|_| XrayError::Config("port mapping timeout".into()))?
            .map_err(|e| XrayError::Config(format!("port mapping recv: {e}")))?;
        Ok(buf[..n].to_vec())
    }

    async fn renew(&self) -> Result<bool> {
        let lifetime_secs = self.config.lifetime.as_secs().max(1).min(u32::MAX as u64) as u32;
        let mut map_request = Vec::with_capacity(12);
        map_request.push(0u8);
        map_request.push(1u8);
        map_request.extend_from_slice(&0u16.to_be_bytes());
        map_request.extend_from_slice(&self.internal_port.to_be_bytes());
        map_request.extend_from_slice(&self.internal_port.to_be_bytes());
        map_request.extend_from_slice(&lifetime_secs.to_be_bytes());
        let map_response = self.request(&map_request).await?;
        if map_response.len() < 16 || map_response[0] != 0 || map_response[1] != 129 {
            return Err(XrayError::Config("invalid port mapping response".into()));
        }
        let result_code = u16::from_be_bytes([map_response[2], map_response[3]]);
        if result_code != 0 {
            return Err(XrayError::Config(format!(
                "add port mapping failed: result code {result_code}"
            )));
        }
        let external_port = u16::from_be_bytes([map_response[10], map_response[11]]);

        let address_response = self.request(&[0u8, 0u8]).await?;
        if address_response.len() < 12 || address_response[0] != 0 || address_response[1] != 128 {
            return Err(XrayError::Config(
                "invalid external address response".into(),
            ));
        }
        let result_code = u16::from_be_bytes([address_response[2], address_response[3]]);
        if result_code != 0 {
            return Err(XrayError::Config(format!(
                "get external address failed: result code {result_code}"
            )));
        }
        let external_ip = Ipv4Addr::new(
            address_response[8],
            address_response[9],
            address_response[10],
            address_response[11],
        );
        if external_ip.is_unspecified() || external_ip.is_loopback() {
            return Err(XrayError::Config(format!(
                "gateway returned unusable external address: {external_ip}"
            )));
        }
        let external = SocketAddr::new(IpAddr::V4(external_ip), external_port);
        let mut guard = self.external.lock().unwrap();
        let changed = guard.as_ref() != Some(&external);
        *guard = Some(external);
        Ok(changed)
    }

    fn external_addr(&self) -> Option<SocketAddr> {
        *self.external.lock().unwrap()
    }

    fn lifetime(&self) -> Duration {
        self.config.lifetime
    }

    fn internal_port(&self) -> u16 {
        self.internal_port
    }

    fn gateway_type(&self) -> &'static str {
        "NAT-PMP"
    }

    async fn close(&self) -> Result<()> {
        let mut delete = Vec::with_capacity(12);
        delete.push(0u8);
        delete.push(1u8);
        delete.extend_from_slice(&0u16.to_be_bytes());
        delete.extend_from_slice(&self.internal_port.to_be_bytes());
        delete.extend_from_slice(&0u16.to_be_bytes());
        delete.extend_from_slice(&0u32.to_be_bytes());
        let _ = self.request(&delete).await;
        Ok(())
    }
}

async fn port_map_loop(mapper: Arc<PortMapper>, cancel: CancellationToken) {
    let mut interval = mapper.lifetime() / 2;
    if interval.is_zero() {
        interval = Duration::from_secs(60);
    }
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ticker.tick().await;
    let mut failing = false;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = ticker.tick() => {
                match mapper.renew().await {
                    Ok(changed) => {
                        if failing {
                            tracing::info!(port = mapper.internal_port(), "realm: port mapping renewal recovered");
                            failing = false;
                        }
                        tracing::debug!(
                            port = mapper.internal_port(),
                            external = ?mapper.external_addr(),
                            changed,
                            "realm: port mapping renewed"
                        );
                    }
                    Err(error) => {
                        if !failing {
                            tracing::warn!(
                                port = mapper.internal_port(),
                                error = %error,
                                "realm: port mapping renewal failed"
                            );
                            failing = true;
                        }
                    }
                }
            }
        }
    }
    let close_result = mapper.close().await;
    tracing::debug!(
        port = mapper.internal_port(),
        result = ?close_result,
        "realm: port mapping removed"
    );
}

// ---------------------------------------------------------------------------
// PacketConn wrapper and drivers.
// ---------------------------------------------------------------------------

struct RealmConn {
    inner: Option<Box<dyn PacketConn>>,
    config: RealmConfig,
    is_server: bool,
    local_port: Option<u16>,
    cancel: CancellationToken,
    state: Option<ConnState>,
    task: Option<tokio::task::JoinHandle<()>>,
    mapper_task: Option<tokio::task::JoinHandle<()>>,
    initial_packet: Option<UdpPacket>,
}

struct ConnState {
    uplink: mpsc::Sender<UdpPacket>,
    downlink: mpsc::Receiver<UdpPacket>,
    ready: Option<oneshot::Receiver<Result<()>>>,
}

impl RealmConn {
    fn new(
        inner: Box<dyn PacketConn>,
        config: RealmConfig,
        is_server: bool,
        local_port: Option<u16>,
    ) -> Self {
        Self {
            inner: Some(inner),
            config,
            is_server,
            local_port,
            cancel: CancellationToken::new(),
            state: None,
            task: None,
            mapper_task: None,
            initial_packet: None,
        }
    }

    async fn ensure_started(&mut self) -> Result<()> {
        if self.state.is_none() {
            let inner = self.inner.take().ok_or(XrayError::Closed)?;
            let client = RealmClient::new(&self.config)?;
            if let Some(mapping) = self.config.port_mapping.filter(|m| m.enabled) {
                if let Some(port) = self.local_port {
                    let pm_config = PortMapConfig {
                        timeout: mapping.timeout,
                        lifetime: mapping.lifetime,
                    };
                    let mapper = match mapping.gateway {
                        Some(gateway) => {
                            PortMapper::new_with_gateway(gateway, port, pm_config).await
                        }
                        None => PortMapper::new(port, pm_config).await,
                    };
                    match mapper {
                        Ok(mapper) => {
                            tracing::debug!(
                                port = mapper.internal_port(),
                                gateway = mapper.gateway_type(),
                                external = ?mapper.external_addr(),
                                "realm: port mapping initialized"
                            );
                            let mapper = Arc::new(mapper);
                            let token = self.cancel.clone();
                            self.mapper_task = Some(tokio::spawn(port_map_loop(mapper, token)));
                        }
                        Err(error) => {
                            tracing::error!(
                                port,
                                error = %error,
                                "realm: port mapping init failed"
                            );
                        }
                    }
                } else {
                    tracing::debug!(
                        timeout = ?mapping.timeout,
                        lifetime = ?mapping.lifetime,
                        "realm: port mapping requested, but PacketConn exposes no local port; skipping"
                    );
                }
            }
            let (uplink_tx, uplink_rx) = mpsc::channel(256);
            let (downlink_tx, downlink_rx) = mpsc::channel(256);
            let (ready_tx, ready_rx) = oneshot::channel();
            let cancel = self.cancel.clone();
            let config = self.config.clone();
            let is_server = self.is_server;
            let initial_packet = self.initial_packet.take();
            let task = tokio::spawn(async move {
                if is_server {
                    let _ = ready_tx.send(Ok(()));
                    run_server_driver(
                        inner,
                        client,
                        config,
                        uplink_rx,
                        downlink_tx,
                        cancel,
                        initial_packet,
                    )
                    .await;
                } else {
                    run_client_driver(
                        inner,
                        client,
                        config,
                        uplink_rx,
                        downlink_tx,
                        ready_tx,
                        cancel,
                    )
                    .await;
                }
            });
            self.task = Some(task);
            self.state = Some(ConnState {
                uplink: uplink_tx,
                downlink: downlink_rx,
                ready: Some(ready_rx),
            });
        }
        if let Some(state) = self.state.as_mut()
            && let Some(ready) = state.ready.take()
        {
            let result = ready.await.map_err(|_| XrayError::Closed)?;
            if let Err(error) = result {
                self.cancel.cancel();
                if let Some(task) = self.mapper_task.take() {
                    let _ = task.await;
                }
                return Err(error);
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl PacketConn for RealmConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if self.state.is_none()
            && self.is_server
            && self.local_port.is_none()
            && self
                .config
                .port_mapping
                .is_some_and(|mapping| mapping.enabled)
            && let Some(inner) = self.inner.as_mut()
        {
            let packet = inner.read_packet().await?;
            if let Some(addr) = packet
                .destination
                .socket_addr()
                .filter(|addr| addr.port() != 0)
            {
                self.local_port = Some(addr.port());
            }
            self.initial_packet = Some(packet);
        }
        self.ensure_started().await?;
        self.state
            .as_mut()
            .ok_or(XrayError::Closed)?
            .downlink
            .recv()
            .await
            .ok_or(XrayError::Closed)
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        if self.local_port.is_none()
            && self
                .config
                .port_mapping
                .is_some_and(|mapping| mapping.enabled)
        {
            self.local_port = pkt.source.map(|addr| addr.port());
        }
        self.ensure_started().await?;
        self.state
            .as_ref()
            .ok_or(XrayError::Closed)?
            .uplink
            .send(pkt)
            .await
            .map_err(|_| XrayError::Closed)
    }

    async fn close(&mut self) -> Result<()> {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if let Some(task) = self.mapper_task.take() {
            let _ = task.await;
        }
        if let Some(mut inner) = self.inner.take() {
            let _ = inner.close().await;
        }
        Ok(())
    }
}

impl Drop for RealmConn {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn client_init(
    inner: &mut Box<dyn PacketConn>,
    client: &RealmClient,
    config: &RealmConfig,
    cancel: &CancellationToken,
) -> Result<SocketAddr> {
    let servers = resolve_stun_servers(&config.stun_servers, config.family, cancel).await;
    let locals = discover(inner, &servers, cancel).await;
    if locals.is_empty() {
        return Err(XrayError::Protocol("empty locals".into()));
    }
    let meta = new_punch_metadata();
    let response = client
        .connect(
            &config.id,
            &ConnectRequest {
                addresses: addr_port_strings(&locals),
                nonce: meta.nonce.clone(),
                obfs: meta.obfs.clone(),
            },
        )
        .await?;
    // Upstream carries response punch metadata for symmetry but configures
    // the punch with the client-generated nonce/obfs.
    let _ = (&response.nonce, &response.obfs);
    let peers = parse_addr_ports(&response.addresses);
    let (filtered, seen) = candidate_punch_addrs(&locals, &peers, config.family);
    let expanded = expand_symmetric_nat_candidates(filtered, &seen);
    if expanded.is_empty() {
        return Err(XrayError::Protocol("empty peers".into()));
    }
    let peer = punch(inner, &meta, &expanded, cancel).await?;
    Ok(peer)
}

async fn run_client_driver(
    mut inner: Box<dyn PacketConn>,
    client: RealmClient,
    config: RealmConfig,
    mut uplink_rx: mpsc::Receiver<UdpPacket>,
    downlink_tx: mpsc::Sender<UdpPacket>,
    ready_tx: oneshot::Sender<Result<()>>,
    cancel: CancellationToken,
) {
    let peer = match client_init(&mut inner, &client, &config, &cancel).await {
        Ok(peer) => {
            let _ = ready_tx.send(Ok(()));
            peer
        }
        Err(error) => {
            let _ = ready_tx.send(Err(error));
            let _ = inner.close().await;
            return;
        }
    };
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            packet = uplink_rx.recv() => {
                let Some(mut packet) = packet else { break };
                packet.destination = socket_destination(peer);
                if inner.write_packet(packet).await.is_err() {
                    break;
                }
            }
            result = inner.read_packet() => {
                match result {
                    Ok(mut packet) => {
                        if packet.source.is_none() {
                            packet.source = Some(peer);
                        }
                        if downlink_tx.try_send(packet).is_err() {
                            // Drop when the consumer is not keeping up, matching
                            // UDP best-effort behavior.
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    let _ = inner.close().await;
}

struct PunchState {
    meta: PunchMetadata,
    peers: Vec<SocketAddr>,
    next_send: Instant,
    deadline: Instant,
}

struct ServerPunch {
    sid: String,
    event: PunchEvent,
}

async fn handle_server_punch(
    inner: &mut Box<dyn PacketConn>,
    punches: &mut Vec<PunchState>,
    packet: &UdpPacket,
) -> bool {
    for index in 0..punches.len() {
        let decoded = decode_punch_packet(&packet.payload, &punches[index].meta);
        let Ok(decoded) = decoded else {
            continue;
        };
        let Some(addr) = packet
            .source
            .or_else(|| destination_socket(&packet.destination))
        else {
            return true;
        };
        if decoded.packet_type == PUNCH_PACKET_HELLO
            && let Ok(ack) = encode_punch_packet(PUNCH_PACKET_ACK, &punches[index].meta)
        {
            write_to_addr(inner, ack, addr).await;
        }
        punches.remove(index);
        return true;
    }
    false
}

async fn run_server_driver(
    mut inner: Box<dyn PacketConn>,
    client: RealmClient,
    config: RealmConfig,
    mut uplink_rx: mpsc::Receiver<UdpPacket>,
    downlink_tx: mpsc::Sender<UdpPacket>,
    cancel: CancellationToken,
    mut initial_packet: Option<UdpPacket>,
) {
    let servers = resolve_stun_servers(&config.stun_servers, config.family, &cancel).await;
    let mut pending: HashMap<[u8; 12], ()> = HashMap::new();
    for server in &servers {
        let mut txid = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut txid);
        pending.insert(txid, ());
        let request = build_stun_binding_request(&txid);
        write_to_addr(&mut inner, request.to_vec(), *server).await;
    }
    let mut locals: Vec<SocketAddr> = Vec::new();
    let discovery_deadline = tokio::time::sleep_until(Instant::now() + STUN_TIMEOUT);
    tokio::pin!(discovery_deadline);
    let (punch_tx, mut punch_rx) = mpsc::channel::<ServerPunch>(32);
    let mut session_started = false;
    let mut session_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut punches: Vec<PunchState> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_millis(25));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let start_session =
        |inner_locals: Vec<SocketAddr>,
         locals_ref: &mut Vec<SocketAddr>,
         started: &mut bool,
         task_slot: &mut Option<tokio::task::JoinHandle<()>>| {
            locals_ref.clear();
            locals_ref.extend(inner_locals);
            if !*started {
                *started = true;
                let client = client.clone();
                let config = config.clone();
                let locals = locals_ref.clone();
                let punch_tx = punch_tx.clone();
                let cancel = cancel.clone();
                *task_slot = Some(tokio::spawn(async move {
                    session_manager(client, config, locals, punch_tx, cancel).await;
                }));
            }
        };

    if pending.is_empty() {
        start_session(
            Vec::new(),
            &mut locals,
            &mut session_started,
            &mut session_task,
        );
    }

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = &mut discovery_deadline, if !pending.is_empty() => {
                pending.clear();
                locals.sort_by_key(|addr| addr.to_string());
                locals.dedup();
                let snapshot = locals.clone();
                start_session(snapshot, &mut locals, &mut session_started, &mut session_task);
            }
            packet = uplink_rx.recv() => {
                let Some(packet) = packet else { break };
                if inner.write_packet(packet).await.is_err() {
                    break;
                }
            }
            result = async {
                if let Some(packet) = initial_packet.take() {
                    Ok(packet)
                } else {
                    inner.read_packet().await
                }
            } => {
                match result {
                    Ok(packet) => {
                        if is_stun_message(&packet.payload) {
                            if let Some((txid, addr)) = parse_stun_binding_response(&packet.payload)
                                && pending.remove(&txid).is_some()
                            {
                                locals.push(addr);
                                if pending.is_empty() && !session_started {
                                    locals.sort_by_key(|addr| addr.to_string());
                                    locals.dedup();
                                    let snapshot = locals.clone();
                                    start_session(snapshot, &mut locals, &mut session_started, &mut session_task);
                                }
                            }
                            continue;
                        }
                        if handle_server_punch(&mut inner, &mut punches, &packet).await {
                            continue;
                        }
                        let _ = downlink_tx.try_send(packet);
                    }
                    Err(_) => break,
                }
            }
            Some(event) = punch_rx.recv() => {
                let peers = parse_addr_ports(&event.event.addresses);
                let (filtered, seen) = candidate_punch_addrs(&locals, &peers, config.family);
                let expanded = expand_symmetric_nat_candidates(filtered, &seen);
                if expanded.is_empty() {
                    continue;
                }
                let client = client.clone();
                let realm_id = config.id.clone();
                let sid = event.sid.clone();
                let nonce = event.event.nonce.clone();
                let addresses = addr_port_strings(&locals);
                tokio::spawn(async move {
                    let _ = client
                        .connect_response(&realm_id, &sid, &nonce, &addresses)
                        .await;
                });
                punches.push(PunchState {
                    meta: PunchMetadata {
                        nonce: event.event.nonce,
                        obfs: event.event.obfs,
                    },
                    peers: expanded,
                    next_send: Instant::now(),
                    deadline: Instant::now() + PUNCH_TIMEOUT,
                });
            }
            _ = tick.tick() => {
                let now = Instant::now();
                punches.retain(|punch| now <= punch.deadline);
                let mut sends: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
                for punch in &mut punches {
                    if now >= punch.next_send {
                        if let Ok(packet) = encode_punch_packet(PUNCH_PACKET_HELLO, &punch.meta) {
                            for peer in &punch.peers {
                                sends.push((packet.clone(), *peer));
                            }
                        }
                        punch.next_send = now + PUNCH_INTERVAL;
                    }
                }
                for (payload, peer) in sends {
                    write_to_addr(&mut inner, payload, peer).await;
                }
            }
        }
    }
    cancel.cancel();
    if let Some(task) = session_task {
        let _ = task.await;
    }
    let _ = inner.close().await;
}

#[derive(Debug, Clone, Copy)]
enum SessionEnd {
    Invalid,
    Lost,
}

fn heartbeat_interval(ttl: i64) -> Duration {
    if ttl > 0 {
        let millis = (ttl as u64).saturating_mul(1000) / 2;
        Duration::from_millis(millis.max(1))
    } else {
        DEFAULT_HEARTBEAT_INTERVAL
    }
}

async fn session_manager(
    client: RealmClient,
    config: RealmConfig,
    locals: Vec<SocketAddr>,
    punch_tx: mpsc::Sender<ServerPunch>,
    cancel: CancellationToken,
) {
    let addresses = addr_port_strings(&locals);
    let mut backoff = Duration::from_secs(1);
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let registered = tokio::select! {
            _ = cancel.cancelled() => return,
            result = client.register(&config.id, &addresses) => result,
        };
        let (session_id, ttl) = match registered {
            Ok(response) => {
                backoff = Duration::from_secs(1);
                (response.session_id, response.ttl)
            }
            Err(error) => {
                tracing::error!(error = %error.error, "realm register failed, retrying");
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        let session_cancel = CancellationToken::new();
        let (err_tx, mut err_rx) = mpsc::channel::<SessionEnd>(2);
        let heartbeat = tokio::spawn(heartbeat_loop(
            client.clone(),
            config.id.clone(),
            session_id.clone(),
            ttl,
            session_cancel.clone(),
            err_tx.clone(),
        ));
        let events = tokio::spawn(events_loop(
            client.clone(),
            config.id.clone(),
            session_id.clone(),
            ttl,
            session_cancel.clone(),
            err_tx.clone(),
            punch_tx.clone(),
        ));
        drop(err_tx);

        tokio::select! {
            _ = cancel.cancelled() => {
                session_cancel.cancel();
            }
            _ = err_rx.recv() => {
                session_cancel.cancel();
            }
        }
        let _ = heartbeat.await;
        let _ = events.await;
        if cancel.is_cancelled() {
            let dereg = tokio::time::timeout(
                Duration::from_secs(5),
                client.deregister(&config.id, &session_id),
            );
            let _ = dereg.await;
            return;
        }
        // Session ended due to error; retry registration immediately.
    }
}

async fn heartbeat_loop(
    client: RealmClient,
    realm_id: String,
    session_id: String,
    mut ttl: i64,
    cancel: CancellationToken,
    err_tx: mpsc::Sender<SessionEnd>,
) {
    let mut interval = tokio::time::interval(heartbeat_interval(ttl));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval.tick().await;
    let mut last_ok = Instant::now();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = interval.tick() => {
                let start = Instant::now();
                let request = HeartbeatRequest { addresses: None };
                match client.heartbeat(&realm_id, &session_id, &request).await {
                    Ok(response) => {
                        last_ok = start;
                        if response.ttl > 0 && response.ttl != ttl {
                            ttl = response.ttl;
                            interval = tokio::time::interval(heartbeat_interval(ttl));
                            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                            interval.tick().await;
                        }
                    }
                    Err(error) => {
                        if error.unauthorized_or_not_found() {
                            let _ = err_tx.send(SessionEnd::Invalid).await;
                            return;
                        }
                        if last_ok.elapsed() > Duration::from_secs(ttl.max(0) as u64) {
                            let _ = err_tx.send(SessionEnd::Lost).await;
                            return;
                        }
                    }
                }
            }
        }
    }
}

async fn events_loop(
    client: RealmClient,
    realm_id: String,
    session_id: String,
    ttl: i64,
    cancel: CancellationToken,
    err_tx: mpsc::Sender<SessionEnd>,
    punch_tx: mpsc::Sender<ServerPunch>,
) {
    let mut backoff = Duration::from_secs(1);
    let mut last = Instant::now();
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let started = Instant::now();
        let stream = tokio::select! {
            _ = cancel.cancelled() => return,
            result = client.events(&realm_id, &session_id) => result,
        };
        match stream {
            Ok(mut stream) => {
                backoff = Duration::from_secs(1);
                last = started;
                loop {
                    let next = tokio::select! {
                        _ = cancel.cancelled() => return,
                        result = stream.next_event() => result,
                    };
                    match next {
                        Ok(Some(event)) => {
                            last = Instant::now();
                            if punch_tx
                                .send(ServerPunch {
                                    sid: session_id.clone(),
                                    event,
                                })
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            }
            Err(error) => {
                if error.unauthorized_or_not_found() {
                    let _ = err_tx.send(SessionEnd::Invalid).await;
                    return;
                }
                if last.elapsed() > Duration::from_secs(ttl.max(0) as u64) {
                    let _ = err_tx.send(SessionEnd::Lost).await;
                    return;
                }
                tracing::debug!(error = %error.error, "realm event stream failed, retrying");
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn stun_binding_roundtrip_with_xor_mapped_address() {
        let txid = [0x2au8; 12];
        let mut response = vec![0u8; 32];
        response[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        response[2..4].copy_from_slice(&12u16.to_be_bytes());
        response[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        response[8..20].copy_from_slice(&txid);
        response[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        response[22..24].copy_from_slice(&8u16.to_be_bytes());
        response[24] = 0;
        response[25] = 1;
        let port: u16 = 54321;
        let xport = port ^ 0x2112;
        response[26..28].copy_from_slice(&xport.to_be_bytes());
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let xip = u32::from(ip) ^ STUN_MAGIC_COOKIE;
        response[28..32].copy_from_slice(&xip.to_be_bytes());
        let (parsed_txid, addr) = parse_stun_binding_response(&response).unwrap();
        assert_eq!(parsed_txid, txid);
        assert_eq!(addr, SocketAddr::from((ip, port)));
        assert!(!is_stun_message(b"not stun"));
        let request = build_stun_binding_request(&txid);
        assert_eq!(request[0..2], STUN_BINDING_REQUEST.to_be_bytes());
        assert_eq!(request[4..8], STUN_MAGIC_COOKIE.to_be_bytes());
    }

    #[test]
    fn punch_packet_roundtrips_and_rejects_wrong_metadata() {
        let meta = new_punch_metadata();
        let mut sizes = HashSet::new();
        for _ in 0..16 {
            let packet = encode_punch_packet(PUNCH_PACKET_HELLO, &meta).unwrap();
            assert!(packet.len() >= PUNCH_MIN_WIRE_LEN);
            assert!(packet.len() <= PUNCH_MAX_WIRE_LEN);
            let decoded = decode_punch_packet(&packet, &meta).unwrap();
            assert_eq!(decoded.packet_type, PUNCH_PACKET_HELLO);
            assert_eq!(decoded.padding_length, packet.len() - PUNCH_MIN_WIRE_LEN);
            sizes.insert(decoded.padding_length);
        }
        let ack = encode_punch_packet(PUNCH_PACKET_ACK, &meta).unwrap();
        assert_eq!(
            decode_punch_packet(&ack, &meta).unwrap().packet_type,
            PUNCH_PACKET_ACK
        );
        let other = new_punch_metadata();
        assert!(decode_punch_packet(&ack, &other).is_err());
        assert!(decode_punch_packet(&ack[..PUNCH_MIN_WIRE_LEN - 1], &meta).is_err());
        let oversized = vec![0u8; PUNCH_MAX_WIRE_LEN + 1];
        assert!(decode_punch_packet(&oversized, &meta).is_err());
        // Padding length is randomized across 0..=1024; 16 draws may collide,
        // but at least the first packet encodes a valid length.
        assert!(!sizes.is_empty());
    }

    #[test]
    fn candidate_filtering_and_symmetric_nat_expansion() {
        let locals: Vec<SocketAddr> = vec!["203.0.113.1:40000".parse().unwrap()];
        let peers: Vec<SocketAddr> = vec![
            "198.51.100.10:30000".parse().unwrap(),
            "198.51.100.10:30002".parse().unwrap(),
            "198.51.100.10:30000".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
        ];
        let (filtered, seen) = candidate_punch_addrs(&locals, &peers, Family::Dual);
        assert_eq!(filtered.len(), 2);
        let expanded = expand_symmetric_nat_candidates(filtered, &seen);
        let ports: Vec<u16> = expanded
            .iter()
            .filter(|addr| addr.is_ipv4())
            .map(SocketAddr::port)
            .collect();
        for port in 30000u16..=30006u16 {
            assert!(ports.contains(&port), "missing expanded port {port}");
        }
        // v6 filtered out when locals are v4 only
        assert!(expanded.iter().all(SocketAddr::is_ipv4));
        let (v6_filtered, _) = candidate_punch_addrs(&locals, &peers, Family::V6);
        assert!(v6_filtered.is_empty());
    }

    #[test]
    fn parses_realm_url_and_validates_settings() {
        let settings = serde_json::json!({
            "url": "realm://token@example.com/my-id",
            "stunServers": ["stun.example.com:3478"],
            "ipMode": "v4",
            "portMapping": {"enabled": true, "timeout": 5, "lifetime": 60}
        });
        let cfg = parse_config(&settings).unwrap();
        assert_eq!(cfg.scheme, "https");
        assert_eq!(cfg.host, "example.com");
        assert_eq!(cfg.port, "443");
        assert_eq!(cfg.token, "token");
        assert_eq!(cfg.id, "my-id");
        assert_eq!(cfg.family, Family::V4);
        assert_eq!(cfg.port_mapping.unwrap().lifetime, Duration::from_secs(60));
        assert!(Validate(&settings).is_ok());

        let http = serde_json::json!({
            "url": "realm+http://tok@127.0.0.1:8080/id",
            "stunServers": ["127.0.0.1:3478"]
        });
        let cfg = parse_config(&http).unwrap();
        assert_eq!(cfg.scheme, "http");
        assert_eq!(cfg.port, "8080");

        for bad in [
            serde_json::json!({"url": "http://example.com/id", "stunServers": ["a:1"]}),
            serde_json::json!({"url": "realm://example.com/id", "stunServers": ["a:1"]}),
            serde_json::json!({"url": "realm://token@example.com/", "stunServers": ["a:1"]}),
            serde_json::json!({"url": "realm://token@example.com/id", "stunServers": []}),
            serde_json::json!({
                "url": "realm://token@example.com/id",
                "stunServers": ["bad"],
            }),
            serde_json::json!({
                "url": "realm://token@example.com/id",
                "stunServers": ["a:1"],
                "portMapping": {"timeout": -1}
            }),
        ] {
            assert!(Validate(&bad).is_err(), "should reject {bad}");
        }
    }

    #[tokio::test]
    async fn event_stream_parses_punch_events() {
        let payload = serde_json::to_string(&serde_json::json!({
            "addresses": ["198.51.100.1:1000"],
            "nonce": "aa",
            "obfs": "bb"
        }))
        .unwrap();
        let body = format!(": keepalive\nevent: punch\ndata: {payload}\n\n");
        let chunks: Vec<std::result::Result<Bytes, reqwest::Error>> = vec![
            Ok(Bytes::from(body[..20].to_string())),
            Ok(Bytes::from(body[20..].to_string())),
        ];
        let stream = futures_util::stream::iter(chunks);
        let mut events = EventStream {
            stream: Box::pin(stream),
            buffer: Vec::new(),
            event_name: String::new(),
            data: String::new(),
        };
        let event = events.next_event().await.unwrap().unwrap();
        assert_eq!(event.addresses, vec!["198.51.100.1:1000"]);
        assert_eq!(event.nonce, "aa");
        assert_eq!(event.obfs, "bb");
    }

    #[test]
    fn path_escape_and_host_port_helpers() {
        assert_eq!(path_escape("a b/c"), "a%20b%2Fc");
        assert_eq!(split_host_port("1.2.3.4:53"), Some(("1.2.3.4", "53")));
        assert_eq!(split_host_port("[::1]:53"), Some(("::1", "53")));
        assert_eq!(split_host_port("bad"), None);
        assert_eq!(percent_decode("a%2Fb").unwrap(), "a/b");
    }

    struct ChannelConn {
        reads: mpsc::UnboundedReceiver<UdpPacket>,
        writes: mpsc::UnboundedSender<UdpPacket>,
    }

    #[async_trait::async_trait]
    impl PacketConn for ChannelConn {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            self.reads.recv().await.ok_or(XrayError::Closed)
        }

        async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
            self.writes.send(pkt).map_err(|_| XrayError::Closed)
        }
    }

    fn find_header_end(buf: &[u8]) -> Option<usize> {
        buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn client_stun_connect_punch_and_data_flow() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = listener.local_addr().unwrap();
        let meta_slot = Arc::new(StdMutex::new(None::<PunchMetadata>));
        let meta_for_http = meta_slot.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let meta_for_http = meta_for_http.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    let header_end = loop {
                        if let Some(pos) = find_header_end(&buf) {
                            break pos;
                        }
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                    let content_len = head
                        .lines()
                        .find_map(|line| {
                            let lower = line.to_ascii_lowercase();
                            lower
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    while buf.len() < header_end + content_len {
                        match stream.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                    }
                    let body = &buf[header_end..(header_end + content_len).min(buf.len())];
                    let request_line = head.lines().next().unwrap_or("");
                    let payload = if request_line.starts_with("POST /v1/my-id/connect ") {
                        let value: serde_json::Value =
                            serde_json::from_slice(body).unwrap_or_default();
                        let meta = PunchMetadata {
                            nonce: value["nonce"].as_str().unwrap_or("").into(),
                            obfs: value["obfs"].as_str().unwrap_or("").into(),
                        };
                        *meta_for_http.lock().unwrap() = Some(meta);
                        serde_json::json!({
                            "addresses": ["127.0.0.1:5555"],
                            "nonce": "",
                            "obfs": ""
                        })
                        .to_string()
                    } else {
                        "{}".into()
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        payload.len(),
                        payload
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });

        let (inject_tx, inject_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let inject_for_test = inject_tx.clone();
        let (write_tx, mut write_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let (captured_tx, mut captured_rx) = mpsc::unbounded_channel::<UdpPacket>();
        let meta_for_udp = meta_slot.clone();
        tokio::spawn(async move {
            let mut punch_answered = false;
            while let Some(pkt) = write_rx.recv().await {
                if is_stun_message(&pkt.payload) && pkt.payload.len() >= 20 {
                    let txid: [u8; 12] = pkt.payload[8..20].try_into().unwrap();
                    let mut response = vec![0u8; 32];
                    response[0..2].copy_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
                    response[2..4].copy_from_slice(&12u16.to_be_bytes());
                    response[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                    response[8..20].copy_from_slice(&txid);
                    response[20..22].copy_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
                    response[22..24].copy_from_slice(&8u16.to_be_bytes());
                    response[24] = 0;
                    response[25] = 1;
                    let port: u16 = 40000;
                    response[26..28].copy_from_slice(&(port ^ 0x2112).to_be_bytes());
                    let ip = u32::from(Ipv4Addr::new(203, 0, 113, 9)) ^ STUN_MAGIC_COOKIE;
                    response[28..32].copy_from_slice(&ip.to_be_bytes());
                    let _ = inject_tx.send(UdpPacket {
                        payload: Bytes::from(response),
                        source: Some("127.0.0.1:3478".parse().unwrap()),
                        destination: pkt.destination,
                    });
                } else if pkt.destination.Port == 5555 && !punch_answered {
                    if let Some(meta) = meta_for_udp.lock().unwrap().clone()
                        && let Ok(ack) = encode_punch_packet(PUNCH_PACKET_ACK, &meta)
                    {
                        punch_answered = true;
                        let _ = inject_tx.send(UdpPacket {
                            payload: Bytes::from(ack),
                            source: Some("127.0.0.1:5555".parse().unwrap()),
                            destination: pkt.destination,
                        });
                    }
                } else {
                    let _ = captured_tx.send(pkt);
                }
            }
        });

        let settings = serde_json::json!({
            "url": format!("realm+http://tok@{http_addr}/my-id"),
            "stunServers": ["127.0.0.1:3478"]
        });
        let inner = ChannelConn {
            reads: inject_rx,
            writes: write_tx,
        };
        let mut client = WrapClient(Box::new(inner), &settings).unwrap();
        client
            .write_packet(UdpPacket {
                payload: Bytes::from_static(b"hello"),
                source: None,
                destination: Destination {
                    Network: Network::UDP,
                    Address: "93.184.216.34".parse().unwrap(),
                    Port: 443,
                },
            })
            .await
            .unwrap();
        let captured = loop {
            let pkt = tokio::time::timeout(Duration::from_secs(2), captured_rx.recv())
                .await
                .unwrap()
                .unwrap();
            if let Some(meta) = meta_slot.lock().unwrap().clone()
                && decode_punch_packet(&pkt.payload, &meta).is_ok()
            {
                continue;
            }
            break pkt;
        };
        assert_eq!(&captured.payload[..], b"hello");
        assert_eq!(captured.destination.Port, 5555);

        inject_for_test
            .send(UdpPacket {
                payload: Bytes::from_static(b"world"),
                source: Some("127.0.0.1:5555".parse().unwrap()),
                destination: captured.destination,
            })
            .unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(2), client.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply.payload[..], b"world");
        client.close().await.unwrap();
    }

    #[derive(Default)]
    struct MockNatPmpState {
        maps: usize,
        deletes: usize,
    }

    async fn start_mock_natpmp() -> (
        SocketAddr,
        Arc<StdMutex<MockNatPmpState>>,
        tokio::task::JoinHandle<()>,
    ) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(StdMutex::new(MockNatPmpState::default()));
        let state_for_task = state.clone();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    break;
                };
                if n < 2 || buf[0] != 0 {
                    continue;
                }
                let response = match buf[1] {
                    0 => vec![0u8, 128, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4],
                    1 => {
                        let internal = if n >= 6 {
                            u16::from_be_bytes([buf[4], buf[5]])
                        } else {
                            0
                        };
                        let lifetime = if n >= 12 {
                            u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]])
                        } else {
                            0
                        };
                        let mut state = state_for_task.lock().unwrap();
                        if lifetime == 0 {
                            state.deletes += 1;
                        } else {
                            state.maps += 1;
                        }
                        let external = internal.wrapping_add(1);
                        let mut out = Vec::with_capacity(16);
                        out.push(0);
                        out.push(129);
                        out.extend_from_slice(&0u16.to_be_bytes());
                        out.extend_from_slice(&0u32.to_be_bytes());
                        out.extend_from_slice(&internal.to_be_bytes());
                        out.extend_from_slice(&external.to_be_bytes());
                        out.extend_from_slice(&lifetime.max(1).to_be_bytes());
                        out
                    }
                    _ => continue,
                };
                let _ = socket.send_to(&response, from).await;
            }
        });
        (addr, state, task)
    }

    #[tokio::test]
    async fn port_mapping_natpmp_allocates_renews_and_deletes() {
        let (gateway, state, task) = start_mock_natpmp().await;
        let mapper = PortMapper::new_with_gateway(
            gateway,
            4567,
            PortMapConfig {
                timeout: Duration::from_secs(1),
                lifetime: Duration::from_millis(120),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            mapper.external_addr(),
            Some("1.2.3.4:4568".parse().unwrap())
        );
        assert_eq!(mapper.internal_port(), 4567);
        assert_eq!(state.lock().unwrap().maps, 1);
        let cancel = CancellationToken::new();
        let loop_task = tokio::spawn(port_map_loop(Arc::new(mapper), cancel.clone()));
        let deadline = Instant::now() + Duration::from_secs(2);
        while state.lock().unwrap().maps < 3 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let renewals = state.lock().unwrap().maps;
        assert!(renewals >= 3, "expected NAT-PMP renewals, got {renewals}");
        cancel.cancel();
        loop_task.await.unwrap();
        let state = state.lock().unwrap();
        assert_eq!(state.deletes, 1);
        drop(state);
        task.abort();
    }

    #[tokio::test]
    async fn realm_conn_port_mapping_uses_local_port_and_deletes_on_close() {
        let (gateway, state, task) = start_mock_natpmp().await;
        let settings = serde_json::json!({
            "url": "realm+http://tok@127.0.0.1:1/my-id",
            "stunServers": ["127.0.0.1:9"],
            "portMapping": {
                "enabled": true,
                "timeout": 1,
                "lifetime": 60,
                "gateway": gateway.to_string()
            }
        });
        let (write_tx, _write_rx) = mpsc::unbounded_channel();
        let (inject_tx, inject_rx) = mpsc::unbounded_channel();
        let inner = ChannelConn {
            reads: inject_rx,
            writes: write_tx,
        };
        let mut conn = WrapServerWithLocalPort(Box::new(inner), &settings, 4567).unwrap();
        conn.write_packet(UdpPacket {
            payload: Bytes::from_static(b"start"),
            source: None,
            destination: Destination {
                Network: Network::UDP,
                Address: "127.0.0.1".parse().unwrap(),
                Port: 1,
            },
        })
        .await
        .unwrap();
        assert!(state.lock().unwrap().maps >= 1);
        conn.close().await.unwrap();
        assert_eq!(state.lock().unwrap().deletes, 1);
        drop(inject_tx);
        task.abort();
    }

    #[tokio::test]
    async fn realm_conn_infers_server_port_from_first_packet_and_maps() {
        let (gateway, state, task) = start_mock_natpmp().await;
        let settings = serde_json::json!({
            "url": "realm+http://tok@127.0.0.1:1/my-id",
            "stunServers": ["127.0.0.1:9"],
            "portMapping": {
                "enabled": true,
                "timeout": 1,
                "lifetime": 60,
                "gateway": gateway.to_string()
            }
        });
        let (write_tx, _write_rx) = mpsc::unbounded_channel();
        let (inject_tx, inject_rx) = mpsc::unbounded_channel();
        let inner = ChannelConn {
            reads: inject_rx,
            writes: write_tx,
        };
        let mut conn = WrapServer(Box::new(inner), &settings).unwrap();
        inject_tx
            .send(UdpPacket {
                payload: Bytes::from_static(b"first"),
                source: Some("127.0.0.1:5555".parse().unwrap()),
                destination: Destination {
                    Network: Network::UDP,
                    Address: "127.0.0.1".parse().unwrap(),
                    Port: 4567,
                },
            })
            .unwrap();
        let packet = tokio::time::timeout(Duration::from_secs(2), conn.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&packet.payload[..], b"first");
        assert!(state.lock().unwrap().maps >= 1);
        conn.close().await.unwrap();
        assert_eq!(state.lock().unwrap().deletes, 1);
        drop(inject_tx);
        task.abort();
    }
}
