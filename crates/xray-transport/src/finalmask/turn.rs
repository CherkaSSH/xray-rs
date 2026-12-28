#![allow(non_snake_case)]

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::RngCore;
use serde_json::Value;
use sha1::Sha1;
use xray_common::{Address, Destination, Network, PacketConn, Result, UdpPacket, XrayError};

const MAGIC_COOKIE: u32 = 0x2112_A442;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000C;
const ATTR_LIFETIME: u16 = 0x000D;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_FINGERPRINT: u16 = 0x8028;

const METHOD_ALLOCATE: u16 = 0x0003;
const METHOD_REFRESH: u16 = 0x0004;
const METHOD_SEND: u16 = 0x0006;
const METHOD_DATA: u16 = 0x0007;
const METHOD_CREATE_PERMISSION: u16 = 0x0008;
const METHOD_CHANNEL_BIND: u16 = 0x0009;

const CLASS_REQUEST: u16 = 0x0000;
const CLASS_INDICATION: u16 = 0x0010;
const CLASS_SUCCESS: u16 = 0x0100;
const CLASS_ERROR: u16 = 0x0110;

const TRANSPORT_UDP: u32 = 17;

const CHANNEL_MIN: u16 = 0x4000;
const CHANNEL_MAX: u16 = 0x7FFF;

const MAX_PACKET_SIZE: usize = 65507 - 64;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_LIFETIME: Duration = Duration::from_secs(600);
const MIN_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_TIMEOUT: Duration = Duration::from_secs(30);
const MIN_LIFETIME: Duration = Duration::from_secs(60);
const MAX_LIFETIME: Duration = Duration::from_secs(3600);
const PERM_LIFETIME: Duration = Duration::from_secs(300);
const PERM_RENEW: Duration = Duration::from_secs(60);
const CHAN_LIFETIME: Duration = Duration::from_secs(300);
const BIND_AFTER: u32 = 4;

fn msg_type(method: u16, class: u16) -> u16 {
    ((method & 0x0F80) << 2) | ((method & 0x0070) << 1) | (method & 0x000F) | (class & 0x0110)
}

fn msg_method(typ: u16) -> u16 {
    ((typ & 0x3E00) >> 2) | ((typ & 0x00E0) >> 1) | (typ & 0x000F)
}

fn new_txid() -> [u8; 12] {
    let mut txid = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut txid);
    txid
}

// ---------------------------------------------------------------------------
// STUN framing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct StunMessage {
    typ: u16,
    txid: [u8; 12],
    attrs: Vec<(u16, Vec<u8>)>,
    raw: Vec<u8>,
    mi: Option<(usize, Vec<u8>)>,
    fp: Option<(usize, Vec<u8>)>,
}

impl StunMessage {
    fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < 20 {
            return None;
        }
        let typ = u16::from_be_bytes([packet[0], packet[1]]);
        let len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
        if cookie != MAGIC_COOKIE || (typ & 0xC000) != 0 || len & 3 != 0 {
            return None;
        }
        let total = 20usize.checked_add(len)?;
        if total > packet.len() {
            return None;
        }
        let raw = packet[..total].to_vec();
        let mut txid = [0u8; 12];
        txid.copy_from_slice(&packet[8..20]);
        let mut attrs = Vec::new();
        let mut mi = None;
        let mut fp = None;
        let mut off = 20usize;
        while off + 4 <= total {
            let atype = u16::from_be_bytes([packet[off], packet[off + 1]]);
            let alen = u16::from_be_bytes([packet[off + 2], packet[off + 3]]) as usize;
            let start = off + 4;
            let end = start.checked_add(alen)?;
            if end > total {
                return None;
            }
            let value = packet[start..end].to_vec();
            if atype == ATTR_MESSAGE_INTEGRITY && mi.is_none() {
                mi = Some((off, value.clone()));
            }
            if atype == ATTR_FINGERPRINT && fp.is_none() {
                fp = Some((off, value.clone()));
            }
            attrs.push((atype, value));
            let padded = (alen + 3) & !3;
            off = start + padded;
        }
        if off != total {
            return None;
        }
        Some(Self {
            typ,
            txid,
            attrs,
            raw,
            mi,
            fp,
        })
    }

    fn attr(&self, atype: u16) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(t, _)| *t == atype)
            .map(|(_, v)| v.as_slice())
    }

    fn class(&self) -> u16 {
        self.typ & 0x0110
    }
}

fn append_attr(out: &mut Vec<u8>, atype: u16, value: &[u8]) {
    out.extend_from_slice(&atype.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    let pad = (4 - (value.len() & 3)) & 3;
    out.extend(std::iter::repeat_n(0u8, pad));
}

fn compute_mi(key: &[u8; 16], input: &[u8]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(input);
    let out = mac.finalize().into_bytes();
    let mut res = [0u8; 20];
    res.copy_from_slice(&out);
    res
}

fn build_stun(
    method: u16,
    class: u16,
    txid: &[u8; 12],
    attrs: &[(u16, Vec<u8>)],
    key: Option<&[u8; 16]>,
    fingerprint: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&msg_type(method, class).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txid);
    for (atype, value) in attrs {
        append_attr(&mut out, *atype, value);
    }
    if let Some(key) = key {
        let mi_len = (out.len() - 20 + 24) as u16;
        out[2..4].copy_from_slice(&mi_len.to_be_bytes());
        let mac = compute_mi(key, &out);
        append_attr(&mut out, ATTR_MESSAGE_INTEGRITY, &mac);
    }
    if fingerprint {
        let fp_len = (out.len() - 20 + 8) as u16;
        out[2..4].copy_from_slice(&fp_len.to_be_bytes());
        let crc = crc32fast::hash(&out) ^ 0x5354_554E;
        append_attr(&mut out, ATTR_FINGERPRINT, &crc.to_be_bytes());
    }
    let final_len = (out.len() - 20) as u16;
    out[2..4].copy_from_slice(&final_len.to_be_bytes());
    out
}

fn verify_integrity(msg: &StunMessage, key: &[u8; 16]) -> bool {
    let Some((offset, value)) = &msg.mi else {
        return false;
    };
    if value.len() != 20 || *offset < 20 {
        return false;
    }
    let mut input = msg.raw[..*offset].to_vec();
    let adjusted = ((*offset - 20) + 24) as u16;
    input[2..4].copy_from_slice(&adjusted.to_be_bytes());
    let mac = compute_mi(key, &input);
    value.as_slice() == mac
}

fn verify_fingerprint(msg: &StunMessage) -> bool {
    let Some((offset, value)) = &msg.fp else {
        return false;
    };
    if value.len() != 4 || *offset < 20 {
        return false;
    }
    let mut input = msg.raw[..*offset].to_vec();
    let adjusted = ((*offset - 20) + 8) as u16;
    input[2..4].copy_from_slice(&adjusted.to_be_bytes());
    let crc = crc32fast::hash(&input) ^ 0x5354_554E;
    value.as_slice() == crc.to_be_bytes()
}

/// Verifies whichever STUN integrity attributes are present. A message that
/// carries MESSAGE-INTEGRITY without a usable key, or that fails either
/// integrity or fingerprint validation, must be dropped.
fn verify_received(msg: &StunMessage, key: Option<&[u8; 16]>) -> bool {
    if msg.fp.is_some() && !verify_fingerprint(msg) {
        return false;
    }
    if msg.mi.is_some() {
        let Some(key) = key else {
            return false;
        };
        if !verify_integrity(msg, key) {
            return false;
        }
    }
    true
}

fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(username.as_bytes());
    hasher.update(b":");
    hasher.update(realm.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    let out = hasher.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&out);
    key
}

fn parse_error_code(msg: &StunMessage) -> Option<(u16, String)> {
    let v = msg.attr(ATTR_ERROR_CODE)?;
    if v.len() < 4 {
        return None;
    }
    let code = (v[2] as u16) * 100 + v[3] as u16;
    let reason = String::from_utf8_lossy(&v[4..]).into_owned();
    Some((code, reason))
}

fn response_error(op: &str, msg: &StunMessage) -> XrayError {
    let (code, reason) = parse_error_code(msg).unwrap_or((0, format!("type {}", msg.typ)));
    XrayError::Protocol(format!("turn: {op} rejected: {code} {reason}"))
}

fn encode_xor_address(ip: IpAddr, port: u16, txid: &[u8; 12]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.push(0);
    let xport = port ^ 0x2112;
    match ip {
        IpAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&xport.to_be_bytes());
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let o = v4.octets();
            for i in 0..4 {
                out.push(o[i] ^ cookie[i]);
            }
        }
        IpAddr::V6(v6) => {
            out.push(2);
            out.extend_from_slice(&xport.to_be_bytes());
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let o = v6.octets();
            for i in 0..4 {
                out.push(o[i] ^ cookie[i]);
            }
            for i in 0..12 {
                out.push(o[4 + i] ^ txid[i]);
            }
        }
    }
    out
}

fn decode_xor_address(value: &[u8], txid: &[u8; 12]) -> Option<(IpAddr, u16)> {
    if value.len() < 4 || value[0] != 0 {
        return None;
    }
    let family = value[1];
    let xport = u16::from_be_bytes([value[2], value[3]]);
    let port = xport ^ 0x2112;
    let cookie = MAGIC_COOKIE.to_be_bytes();
    match family {
        1 => {
            if value.len() < 8 {
                return None;
            }
            let mut o = [0u8; 4];
            for i in 0..4 {
                o[i] = value[4 + i] ^ cookie[i];
            }
            Some((IpAddr::V4(std::net::Ipv4Addr::from(o)), port))
        }
        2 => {
            if value.len() < 20 {
                return None;
            }
            let mut o = [0u8; 16];
            for i in 0..4 {
                o[i] = value[4 + i] ^ cookie[i];
            }
            for i in 0..12 {
                o[4 + i] = value[8 + i] ^ txid[i];
            }
            Some((IpAddr::V6(std::net::Ipv6Addr::from(o)), port))
        }
        _ => None,
    }
}

fn parse_u32_attr(msg: &StunMessage, atype: u16) -> Option<u32> {
    let v = msg.attr(atype)?;
    if v.len() != 4 {
        return None;
    }
    Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]))
}

fn parse_address_attr(msg: &StunMessage, atype: u16) -> Option<SocketAddr> {
    let v = msg.attr(atype)?;
    let (ip, port) = decode_xor_address(v, &msg.txid)?;
    Some(SocketAddr::new(ip, port))
}

fn is_channel_data(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] & 0xC0 == 0x40
}

fn parse_channel(b: &[u8]) -> Option<(u16, &[u8])> {
    if b.len() < 4 {
        return None;
    }
    let ch = u16::from_be_bytes([b[0], b[1]]);
    if !(CHANNEL_MIN..=CHANNEL_MAX).contains(&ch) {
        return None;
    }
    let n = u16::from_be_bytes([b[2], b[3]]) as usize;
    if 4 + n > b.len() {
        return None;
    }
    Some((ch, &b[4..4 + n]))
}

fn encode_channel(ch: u16, payload: &[u8]) -> Vec<u8> {
    let n = 4 + payload.len();
    let pad = (4 - (n & 3)) & 3;
    let mut b = vec![0u8; n + pad];
    b[0..2].copy_from_slice(&ch.to_be_bytes());
    b[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    b[4..4 + payload.len()].copy_from_slice(payload);
    b
}

fn channel_attr(ch: u16) -> Vec<u8> {
    ((ch as u32) << 16).to_be_bytes().to_vec()
}

// ---------------------------------------------------------------------------
// ParseServer
// ---------------------------------------------------------------------------

/// Normalizes a TURN server address, dropping the "turn:" URI scheme and
/// defaulting the port to 3478.
pub fn ParseServer(s: &str) -> Result<String> {
    let mut v = s.trim().to_string();
    if v.is_empty() {
        return Err(XrayError::Config("empty server".into()));
    }
    let low = v.to_ascii_lowercase();
    if low.starts_with("turns:") {
        return Err(XrayError::Config("TURN over TLS is not supported".into()));
    }
    if low.starts_with("stun:") || low.starts_with("stuns:") {
        return Err(XrayError::Config(
            "a STUN server cannot allocate a relay".into(),
        ));
    }
    if low.starts_with("turn://") {
        v = v["turn://".len()..].to_string();
    } else if low.starts_with("turn:") {
        v = v["turn:".len()..].to_string();
    } else if low.contains("://") {
        return Err(XrayError::Config("unsupported scheme".into()));
    }
    if let Some(i) = v.find('?') {
        let query = &v[i + 1..];
        for kv in query.split('&') {
            if let Some((k, val)) = kv.split_once('=')
                && k == "transport"
                && !val.eq_ignore_ascii_case("udp")
            {
                return Err(XrayError::Config(
                    r#"only "transport=udp" is supported"#.into(),
                ));
            }
        }
        v.truncate(i);
    }
    if v.contains('/') || v.contains('@') {
        return Err(XrayError::Config("unexpected server address".into()));
    }

    let (host, port_str): (String, String) = if let Some(stripped) = v.strip_prefix('[') {
        if let Some((h, rest)) = stripped.split_once(']') {
            if let Some(p) = rest.strip_prefix(':') {
                (h.to_string(), p.to_string())
            } else if rest.is_empty() {
                (h.to_string(), "3478".to_string())
            } else {
                return Err(XrayError::Config("invalid server address".into()));
            }
        } else {
            return Err(XrayError::Config("invalid server address".into()));
        }
    } else if v.matches(':').count() > 1 {
        (v.clone(), "3478".to_string())
    } else if let Some((h, p)) = v.split_once(':') {
        (h.to_string(), p.to_string())
    } else {
        (v.clone(), "3478".to_string())
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string();
    if host.is_empty() {
        return Err(XrayError::Config("empty server host".into()));
    }
    if host.parse::<IpAddr>().is_err() && host.contains(':') {
        return Err(XrayError::Config(format!("invalid server address: {host}")));
    }
    let port: u32 = port_str
        .parse()
        .map_err(|_| XrayError::Config(format!("invalid server port: {port_str}")))?;
    if port == 0 || port > 65535 {
        return Err(XrayError::Config(format!(
            "invalid server port: {port_str}"
        )));
    }
    if host.contains(':') {
        Ok(format!("[{host}]:{port}"))
    } else {
        Ok(format!("{host}:{port}"))
    }
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TurnServerConfig {
    server: String,
    username: String,
    password: String,
}

#[derive(Debug, Clone)]
struct TurnConfig {
    servers: Vec<TurnServerConfig>,
    timeout_ms: i64,
    lifetime_s: i64,
    disable_channel_bind: bool,
}

fn parse_turn_settings(settings: &Value) -> Result<TurnConfig> {
    if !settings.is_object() {
        return Err(XrayError::Config("turn: missing config".into()));
    }
    let servers_val = settings
        .get("servers")
        .and_then(Value::as_array)
        .ok_or_else(|| XrayError::Config(r#""servers" cannot be empty"#.into()))?;
    if servers_val.is_empty() {
        return Err(XrayError::Config(r#""servers" cannot be empty"#.into()));
    }
    let mut servers = Vec::with_capacity(servers_val.len());
    for s in servers_val {
        if !s.is_object() {
            return Err(XrayError::Config(r#"empty entry in "servers""#.into()));
        }
        let server = s.get("server").and_then(Value::as_str).unwrap_or("");
        let username = s.get("username").and_then(Value::as_str).unwrap_or("");
        let password = s.get("password").and_then(Value::as_str).unwrap_or("");
        ParseServer(server)
            .map_err(|e| XrayError::Config(format!(r#"invalid "servers" entry: {server}: {e}"#)))?;
        if username.is_empty() || password.is_empty() {
            return Err(XrayError::Config(format!(
                r#""username" and "password" are required for {server}"#
            )));
        }
        servers.push(TurnServerConfig {
            server: server.to_string(),
            username: username.to_string(),
            password: password.to_string(),
        });
    }
    let get_i64 = |key: &str| -> Result<i64> {
        match settings.get(key) {
            None | Some(Value::Null) => Ok(0),
            Some(v) => v
                .as_i64()
                .ok_or_else(|| XrayError::Config(format!("turn: {key} must be an integer"))),
        }
    };
    let disable_channel_bind = match settings.get("noChannelBind") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(XrayError::Config(
                "turn: noChannelBind must be a boolean".into(),
            ));
        }
    };
    let _ = get_i64("idle")?;
    Ok(TurnConfig {
        servers,
        timeout_ms: get_i64("timeout")?,
        lifetime_s: get_i64("lifetime")?,
        disable_channel_bind,
    })
}

impl TurnConfig {
    fn dial_timeout(&self) -> Duration {
        if self.timeout_ms <= 0 {
            DEFAULT_TIMEOUT
        } else {
            clamp(
                Duration::from_millis(self.timeout_ms as u64),
                MIN_TIMEOUT,
                MAX_TIMEOUT,
            )
        }
    }

    fn requested_lifetime(&self) -> Duration {
        if self.lifetime_s <= 0 {
            DEFAULT_LIFETIME
        } else {
            clamp(
                Duration::from_secs(self.lifetime_s as u64),
                MIN_LIFETIME,
                MAX_LIFETIME,
            )
        }
    }
}

fn clamp(d: Duration, low: Duration, high: Duration) -> Duration {
    d.clamp(low, high)
}

pub fn Validate(settings: &Value) -> Result<()> {
    parse_turn_settings(settings).map(|_| ())
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Creds {
    username: String,
    password: String,
    realm: Option<String>,
    nonce: Option<String>,
    key: Option<[u8; 16]>,
}

#[derive(Debug, Clone)]
struct PeerState {
    perm_until: Option<Instant>,
    channel: Option<u16>,
    ch_until: Option<Instant>,
    sent: u32,
    bind_next: Option<Instant>,
}

struct TurnClient {
    inner: Box<dyn PacketConn>,
    cfg: TurnConfig,
    closed: bool,
    allocated: bool,
    server: Option<SocketAddr>,
    creds: Option<Creds>,
    relayed: Option<SocketAddr>,
    lifetime: Duration,
    peers: HashMap<SocketAddr, PeerState>,
    channels: HashMap<u16, SocketAddr>,
    next_channel: u16,
    pending: VecDeque<UdpPacket>,
    last_peer: Option<SocketAddr>,
    last_used: Instant,
    next_refresh: Option<Instant>,
}

impl TurnClient {
    fn push_pending(&mut self, payload: Vec<u8>, peer: SocketAddr) {
        let dest = Destination::from_socket(Network::UDP, peer);
        self.pending.push_back(UdpPacket {
            payload: Bytes::from(payload),
            source: Some(peer),
            destination: dest,
        });
        self.last_used = Instant::now();
    }

    fn creds_ready(&self) -> bool {
        self.creds
            .as_ref()
            .map(|c| c.realm.is_some() && c.nonce.is_some() && c.key.is_some())
            .unwrap_or(false)
    }

    fn authorize_from(&mut self, msg: &StunMessage) -> Result<()> {
        let nonce = msg
            .attr(ATTR_NONCE)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .ok_or_else(|| XrayError::Protocol("turn: nonce missing".into()))?;
        let realm_opt = msg
            .attr(ATTR_REALM)
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .filter(|s| !s.is_empty());
        let creds = self
            .creds
            .as_mut()
            .ok_or_else(|| XrayError::Protocol("turn: missing credentials".into()))?;
        if let Some(realm) = realm_opt {
            creds.realm = Some(realm);
        }
        let realm = creds
            .realm
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| XrayError::Protocol("turn: realm missing".into()))?;
        creds.nonce = Some(nonce);
        creds.key = Some(long_term_key(&creds.username, &realm, &creds.password));
        Ok(())
    }

    fn auth_attrs(&self, attrs: &mut Vec<(u16, Vec<u8>)>, txid: &[u8; 12]) -> Result<[u8; 16]> {
        let creds = self
            .creds
            .as_ref()
            .ok_or_else(|| XrayError::Protocol("turn: missing credentials".into()))?;
        let realm = creds
            .realm
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| XrayError::Protocol("turn: realm missing".into()))?;
        let nonce = creds
            .nonce
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| XrayError::Protocol("turn: nonce missing".into()))?;
        let key = creds
            .key
            .ok_or_else(|| XrayError::Protocol("turn: missing integrity key".into()))?;
        // The txid is only needed to ensure callers that construct XOR
        // attributes have access to the same transaction id used for signing.
        let _ = txid;
        attrs.push((ATTR_USERNAME, creds.username.as_bytes().to_vec()));
        attrs.push((ATTR_REALM, realm.into_bytes()));
        attrs.push((ATTR_NONCE, nonce.into_bytes()));
        Ok(key)
    }

    async fn exchange_raw(
        &mut self,
        raw: Vec<u8>,
        txid: [u8; 12],
        timeout: Duration,
    ) -> Result<StunMessage> {
        let server = self
            .server
            .ok_or_else(|| XrayError::Protocol("turn: no server configured".into()))?;
        let end = Instant::now() + timeout;
        let mut rto = Duration::from_millis(400);
        loop {
            let now = Instant::now();
            if now >= end {
                return Err(XrayError::Timeout);
            }
            self.inner
                .write_packet(UdpPacket {
                    payload: Bytes::from(raw.clone()),
                    source: None,
                    destination: Destination::from_socket(Network::UDP, server),
                })
                .await?;
            let attempt_end = (now + rto).min(end);
            loop {
                let remaining = attempt_end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, self.inner.read_packet()).await {
                    Err(_) => break,
                    Ok(res) => {
                        let pkt = res?;
                        if is_channel_data(&pkt.payload) {
                            self.handle_channel_data(&pkt.payload);
                            continue;
                        }
                        let Some(msg) = StunMessage::parse(&pkt.payload) else {
                            continue;
                        };
                        let key = self.creds.as_ref().and_then(|c| c.key);
                        if !verify_received(&msg, key.as_ref()) {
                            continue;
                        }
                        let class = msg.class();
                        if (class == CLASS_SUCCESS || class == CLASS_ERROR) && msg.txid == txid {
                            return Ok(msg);
                        }
                        self.handle_indication(&msg);
                    }
                }
            }
            rto = (rto * 2).min(Duration::from_secs(2));
        }
    }

    fn handle_indication(&mut self, msg: &StunMessage) {
        if msg.class() != CLASS_INDICATION || msg_method(msg.typ) != METHOD_DATA {
            return;
        }
        let Some(peer) = parse_address_attr(msg, ATTR_XOR_PEER_ADDRESS) else {
            return;
        };
        let Some(data) = msg.attr(ATTR_DATA) else {
            return;
        };
        self.push_pending(data.to_vec(), peer);
    }

    fn handle_channel_data(&mut self, packet: &[u8]) {
        let Some((ch, payload)) = parse_channel(packet) else {
            return;
        };
        if let Some(peer) = self.channels.get(&ch).copied() {
            self.push_pending(payload.to_vec(), peer);
        }
    }

    async fn try_allocate_server(&mut self) -> Result<()> {
        let lifetime_secs = self.cfg.requested_lifetime().as_secs() as u32;
        let timeout = self.cfg.dial_timeout();
        for _ in 0..3 {
            let txid = new_txid();
            let mut attrs = vec![
                (
                    ATTR_REQUESTED_TRANSPORT,
                    (TRANSPORT_UDP << 24).to_be_bytes().to_vec(),
                ),
                (ATTR_LIFETIME, lifetime_secs.to_be_bytes().to_vec()),
            ];
            let (raw, key) = if self.creds_ready() {
                let key = self.auth_attrs(&mut attrs, &txid)?;
                (
                    build_stun(
                        METHOD_ALLOCATE,
                        CLASS_REQUEST,
                        &txid,
                        &attrs,
                        Some(&key),
                        true,
                    ),
                    Some(key),
                )
            } else {
                (
                    build_stun(METHOD_ALLOCATE, CLASS_REQUEST, &txid, &attrs, None, true),
                    None,
                )
            };
            let _ = key;
            let resp = self.exchange_raw(raw, txid, timeout).await?;
            if resp.class() == CLASS_ERROR {
                let code = parse_error_code(&resp).map(|(c, _)| c).unwrap_or(0);
                if code == 401 || code == 438 {
                    self.authorize_from(&resp)?;
                    continue;
                }
                return Err(response_error("allocate", &resp));
            }
            if resp.class() != CLASS_SUCCESS {
                return Err(XrayError::Protocol(
                    "turn: unexpected allocate response".into(),
                ));
            }
            if let Some(mapped) = parse_address_attr(&resp, ATTR_XOR_MAPPED_ADDRESS) {
                tracing::debug!(?mapped, "turn: server reflexive address");
            }
            let relayed = parse_address_attr(&resp, ATTR_XOR_RELAYED_ADDRESS)
                .ok_or_else(|| XrayError::Protocol("turn: relayed address missing".into()))?;
            self.relayed = Some(relayed);
            let life = parse_u32_attr(&resp, ATTR_LIFETIME)
                .filter(|v| *v > 0)
                .map(|v| Duration::from_secs(v as u64))
                .unwrap_or(DEFAULT_LIFETIME);
            self.lifetime = clamp(life, MIN_LIFETIME, MAX_LIFETIME);
            self.next_refresh = Some(Instant::now() + self.lifetime * 2 / 3);
            return Ok(());
        }
        Err(XrayError::Protocol("turn: authentication failed".into()))
    }

    async fn allocate(&mut self) -> Result<()> {
        let mut last_err: Option<XrayError> = None;
        for srv in self.cfg.servers.clone() {
            self.server = None;
            self.creds = None;
            self.relayed = None;
            let normalized = match ParseServer(&srv.server) {
                Ok(v) => v,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            let (host, port) = match split_host_port(&normalized) {
                Some(v) => v,
                None => {
                    last_err = Some(XrayError::Config("turn: invalid server address".into()));
                    continue;
                }
            };
            let addr = match resolve_host_port(&host, port).await {
                Ok(a) => a,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };
            self.server = Some(addr);
            self.creds = Some(Creds {
                username: srv.username.clone(),
                password: srv.password.clone(),
                realm: None,
                nonce: None,
                key: None,
            });
            match self.try_allocate_server().await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    last_err = Some(XrayError::Protocol(format!("turn: {normalized}: {e}")));
                    continue;
                }
            }
        }
        Err(last_err.unwrap_or_else(|| XrayError::Protocol("turn: no server configured".into())))
    }

    async fn ensure_allocated(&mut self) -> Result<()> {
        if self.allocated {
            if let Some(at) = self.next_refresh
                && Instant::now() >= at
            {
                self.refresh().await?;
            }
            return Ok(());
        }
        self.allocate().await?;
        self.allocated = true;
        Ok(())
    }

    async fn call_auth_encoded<F>(&mut self, method: u16, build_attrs: F) -> Result<StunMessage>
    where
        F: Fn(&[u8; 12]) -> Vec<(u16, Vec<u8>)>,
    {
        let timeout = self.cfg.dial_timeout();
        let mut retried_stale = false;
        loop {
            let txid = new_txid();
            let mut attrs = build_attrs(&txid);
            let key = self.auth_attrs(&mut attrs, &txid)?;
            let raw = build_stun(method, CLASS_REQUEST, &txid, &attrs, Some(&key), true);
            let resp = self.exchange_raw(raw, txid, timeout).await?;
            if resp.class() == CLASS_ERROR && !retried_stale {
                let code = parse_error_code(&resp).map(|(c, _)| c).unwrap_or(0);
                if code == 438 {
                    self.authorize_from(&resp)?;
                    retried_stale = true;
                    continue;
                }
            }
            return Ok(resp);
        }
    }

    async fn refresh(&mut self) -> Result<()> {
        let secs = (self.lifetime.as_secs() as u32).max(1);
        let resp = self
            .call_auth_encoded(METHOD_REFRESH, |_| {
                vec![(ATTR_LIFETIME, secs.to_be_bytes().to_vec())]
            })
            .await?;
        if resp.class() != CLASS_SUCCESS {
            return Err(response_error("refresh", &resp));
        }
        if let Some(secs) = parse_u32_attr(&resp, ATTR_LIFETIME).filter(|v| *v > 0) {
            self.lifetime = clamp(Duration::from_secs(secs as u64), MIN_LIFETIME, MAX_LIFETIME);
        }
        Ok(())
    }

    async fn permission(&mut self, addr: SocketAddr) -> Result<()> {
        let resp = self
            .call_auth_encoded(METHOD_CREATE_PERMISSION, |txid| {
                vec![(
                    ATTR_XOR_PEER_ADDRESS,
                    encode_xor_address(addr.ip(), addr.port(), txid),
                )]
            })
            .await?;
        if resp.class() != CLASS_SUCCESS {
            return Err(response_error("create permission", &resp));
        }
        Ok(())
    }

    async fn bind_channel(&mut self, addr: SocketAddr, ch: u16) -> Result<()> {
        let resp = self
            .call_auth_encoded(METHOD_CHANNEL_BIND, |txid| {
                vec![
                    (ATTR_CHANNEL_NUMBER, channel_attr(ch)),
                    (
                        ATTR_XOR_PEER_ADDRESS,
                        encode_xor_address(addr.ip(), addr.port(), txid),
                    ),
                ]
            })
            .await?;
        if resp.class() != CLASS_SUCCESS {
            return Err(response_error("channel bind", &resp));
        }
        Ok(())
    }

    async fn ensure_permission(&mut self, peer: SocketAddr) -> Result<()> {
        let now = Instant::now();
        let need = match self.peers.get(&peer) {
            Some(p) => match p.perm_until {
                Some(until) => now + PERM_RENEW >= until,
                None => true,
            },
            None => true,
        };
        if !need {
            return Ok(());
        }
        self.permission(peer).await?;
        let entry = self.peers.entry(peer).or_insert_with(|| PeerState {
            perm_until: None,
            channel: None,
            ch_until: None,
            sent: 0,
            bind_next: None,
        });
        entry.perm_until = Some(now + PERM_LIFETIME);
        Ok(())
    }

    fn take_channel(&mut self) -> Option<u16> {
        for ch in self.next_channel..=CHANNEL_MAX {
            if !self.channels.contains_key(&ch) {
                self.next_channel = ch.saturating_add(1);
                return Some(ch);
            }
        }
        None
    }

    async fn write_inner(&mut self, pkt: UdpPacket) -> Result<()> {
        self.ensure_allocated().await?;
        if pkt.payload.is_empty() {
            return Ok(());
        }
        if pkt.payload.len() > MAX_PACKET_SIZE {
            return Err(XrayError::Protocol("turn: packet too large".into()));
        }
        let peer = resolve_destination(&pkt.destination).await?;
        self.last_peer = Some(peer);
        self.ensure_permission(peer).await?;

        let now = Instant::now();
        let (mut ch_opt, sent) = {
            let entry = self.peers.entry(peer).or_insert_with(|| PeerState {
                perm_until: None,
                channel: None,
                ch_until: None,
                sent: 0,
                bind_next: None,
            });
            entry.sent += 1;
            let ch = entry
                .channel
                .filter(|_| entry.ch_until.map(|t| now < t).unwrap_or(false));
            (ch, entry.sent)
        };
        let can_try_bind = self
            .peers
            .get(&peer)
            .is_some_and(|p| p.channel.is_none() && p.bind_next.map(|t| now >= t).unwrap_or(true));
        if ch_opt.is_none()
            && !self.cfg.disable_channel_bind
            && sent >= BIND_AFTER
            && can_try_bind
            && let Some(ch) = self.take_channel()
        {
                match self.bind_channel(peer, ch).await {
                    Ok(()) => {
                        self.channels.insert(ch, peer);
                        if let Some(entry) = self.peers.get_mut(&peer) {
                            entry.channel = Some(ch);
                            entry.ch_until = Some(now + CHAN_LIFETIME);
                        }
                        ch_opt = Some(ch);
                    }
                    Err(_) => {
                        if let Some(entry) = self.peers.get_mut(&peer) {
                            entry.bind_next = Some(now + Duration::from_secs(30));
                        }
                    }
                }
        }

        let server = self
            .server
            .ok_or_else(|| XrayError::Protocol("turn: no server configured".into()))?;
        if let Some(ch) = ch_opt {
            let raw = encode_channel(ch, &pkt.payload);
            self.inner
                .write_packet(UdpPacket {
                    payload: Bytes::from(raw),
                    source: None,
                    destination: Destination::from_socket(Network::UDP, server),
                })
                .await?;
        } else {
            let txid = new_txid();
            let attrs = vec![
                (ATTR_DATA, pkt.payload.to_vec()),
                (
                    ATTR_XOR_PEER_ADDRESS,
                    encode_xor_address(peer.ip(), peer.port(), &txid),
                ),
            ];
            let raw = build_stun(METHOD_SEND, CLASS_INDICATION, &txid, &attrs, None, true);
            self.inner
                .write_packet(UdpPacket {
                    payload: Bytes::from(raw),
                    source: None,
                    destination: Destination::from_socket(Network::UDP, server),
                })
                .await?;
        }
        self.last_used = Instant::now();
        Ok(())
    }
}

#[async_trait]
impl PacketConn for TurnClient {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        if let Some(p) = self.pending.pop_front() {
            return Ok(p);
        }
        self.ensure_allocated().await?;
        loop {
            let pkt = self.inner.read_packet().await?;
            if is_channel_data(&pkt.payload) {
                self.handle_channel_data(&pkt.payload);
            } else if let Some(msg) = StunMessage::parse(&pkt.payload) {
                let key = self.creds.as_ref().and_then(|c| c.key);
                if verify_received(&msg, key.as_ref()) {
                    self.handle_indication(&msg);
                }
            }
            if let Some(p) = self.pending.pop_front() {
                return Ok(p);
            }
        }
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        if self.closed {
            return Err(XrayError::Closed);
        }
        self.write_inner(pkt).await
    }

    async fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        if self.allocated
            && let Some(server) = self.server
            && self.creds.is_some()
        {
            let txid = new_txid();
            let mut attrs = vec![(ATTR_LIFETIME, 0u32.to_be_bytes().to_vec())];
            if let Ok(key) = self.auth_attrs(&mut attrs, &txid) {
                let raw = build_stun(
                    METHOD_REFRESH,
                    CLASS_REQUEST,
                    &txid,
                    &attrs,
                    Some(&key),
                    true,
                );
                let _ = self
                    .inner
                    .write_packet(UdpPacket {
                        payload: Bytes::from(raw),
                        source: None,
                        destination: Destination::from_socket(Network::UDP, server),
                    })
                    .await;
            }
        }
        self.inner.close().await
    }
}

fn split_host_port(addr: &str) -> Option<(String, u16)> {
    if let Some(stripped) = addr.strip_prefix('[') {
        let (h, rest) = stripped.split_once(']')?;
        let port = rest.strip_prefix(':')?.parse::<u16>().ok()?;
        Some((h.to_string(), port))
    } else {
        let (h, p) = addr.rsplit_once(':')?;
        Some((h.to_string(), p.parse::<u16>().ok()?))
    }
}

async fn resolve_host_port(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| XrayError::Protocol(format!("turn: resolve {host}: {e}")))?;
    addrs
        .next()
        .ok_or_else(|| XrayError::Protocol(format!("turn: no address for {host}")))
}

async fn resolve_destination(dest: &Destination) -> Result<SocketAddr> {
    if dest.Port == 0 {
        return Err(XrayError::Protocol("turn: invalid destination".into()));
    }
    if let Some(addr) = dest.socket_addr()
        && !addr.ip().is_unspecified()
    {
        return Ok(addr);
    }
    match &dest.Address {
        Address::Domain(domain) => resolve_host_port(domain, dest.Port).await,
        _ => Err(XrayError::Protocol("turn: invalid destination".into())),
    }
}

pub fn WrapClient(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    let cfg = parse_turn_settings(settings)?;
    Ok(Box::new(TurnClient {
        inner: conn,
        cfg,
        closed: false,
        allocated: false,
        server: None,
        creds: None,
        relayed: None,
        lifetime: DEFAULT_LIFETIME,
        peers: HashMap::new(),
        channels: HashMap::new(),
        next_channel: CHANNEL_MIN,
        pending: VecDeque::new(),
        last_peer: None,
        last_used: Instant::now(),
        next_refresh: None,
    }))
}

pub fn WrapServer(_conn: Box<dyn PacketConn>, _settings: &Value) -> Result<Box<dyn PacketConn>> {
    Err(XrayError::Unsupported("turn: client only".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_error_code(code: u16, reason: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + reason.len());
        out.push(0);
        out.push(0);
        out.push((code / 100) as u8);
        out.push((code % 100) as u8);
        out.extend_from_slice(reason.as_bytes());
        out
    }
    use serde_json::json;
    use std::sync::{Arc, Mutex};
    use tokio::net::UdpSocket;

    struct UdpSockConn {
        socket: UdpSocket,
    }

    impl UdpSockConn {
        async fn bind() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            Self { socket }
        }
    }

    #[async_trait]
    impl PacketConn for UdpSockConn {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            let mut buf = vec![0u8; 65535];
            let (n, from) = self.socket.recv_from(&mut buf).await?;
            let local = self.socket.local_addr()?;
            Ok(UdpPacket {
                payload: Bytes::copy_from_slice(&buf[..n]),
                source: Some(from),
                destination: Destination::from_socket(Network::UDP, local),
            })
        }

        async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
            let dest = pkt
                .destination
                .socket_addr()
                .ok_or_else(|| XrayError::Protocol("test: no socket addr".into()))?;
            self.socket.send_to(&pkt.payload, dest).await?;
            Ok(())
        }
    }

    #[test]
    fn parse_server_matches_upstream() {
        let valid = [
            ("turn.example.com", "turn.example.com:3478"),
            ("turn.example.com:3479", "turn.example.com:3479"),
            ("turn:turn.example.com:3478", "turn.example.com:3478"),
            ("turn://turn.example.com", "turn.example.com:3478"),
            ("turn:1.2.3.4:3478?transport=udp", "1.2.3.4:3478"),
            ("[::1]:3478", "[::1]:3478"),
            ("2001:db8::1", "[2001:db8::1]:3478"),
            (" turn.example.com:3478 ", "turn.example.com:3478"),
        ];
        for (input, want) in valid {
            assert_eq!(ParseServer(input).unwrap(), want, "{input}");
        }
        let invalid = [
            "",
            "turn:",
            "turns:example.com:5349",
            "stun:example.com:3478",
            "turn:example.com:3478?transport=tcp",
            "http://example.com:3478",
            "turn:user:pass@example.com:3478",
            "example.com:0",
            "example.com:70000",
        ];
        for input in invalid {
            assert!(ParseServer(input).is_err(), "{input}");
        }
    }

    #[test]
    fn stun_codec_integrity_and_xor_addresses() {
        let txid = [7u8; 12];
        let key = long_term_key("user", "xray.test", "pass");
        let attrs = vec![
            (
                ATTR_REQUESTED_TRANSPORT,
                (TRANSPORT_UDP << 24).to_be_bytes().to_vec(),
            ),
            (ATTR_LIFETIME, 600u32.to_be_bytes().to_vec()),
        ];
        let raw = build_stun(
            METHOD_ALLOCATE,
            CLASS_REQUEST,
            &txid,
            &attrs,
            Some(&key),
            true,
        );
        let msg = StunMessage::parse(&raw).unwrap();
        assert_eq!(msg.typ, msg_type(METHOD_ALLOCATE, CLASS_REQUEST));
        assert_eq!(msg.txid, txid);
        assert_eq!(msg.class(), CLASS_REQUEST);
        assert!(verify_integrity(&msg, &key));
        assert!(verify_fingerprint(&msg));
        assert!(verify_received(&msg, Some(&key)));
        assert!(!verify_received(&msg, None));
        let wrong = long_term_key("user", "xray.test", "wrong");
        assert!(!verify_integrity(&msg, &wrong));
        let mut tampered = raw.clone();
        tampered[24] ^= 1;
        let bad = StunMessage::parse(&tampered).unwrap();
        assert!(!verify_integrity(&bad, &key));
        assert!(!verify_received(&bad, Some(&key)));
        let mut bad_fp = raw.clone();
        let last = bad_fp.len() - 1;
        bad_fp[last] ^= 1;
        let bad = StunMessage::parse(&bad_fp).unwrap();
        assert!(!verify_fingerprint(&bad));
        assert!(!verify_received(&bad, Some(&key)));

        // XOR address v4/v6 round trips with transaction-id dependent encoding.
        let v4 = encode_xor_address("192.0.2.10".parse().unwrap(), 3478, &txid);
        assert_eq!(
            decode_xor_address(&v4, &txid).unwrap(),
            ("192.0.2.10".parse().unwrap(), 3478)
        );
        let v6 = encode_xor_address("2001:db8::1".parse().unwrap(), 5555, &txid);
        assert_eq!(
            decode_xor_address(&v6, &txid).unwrap(),
            ("2001:db8::1".parse().unwrap(), 5555)
        );
        let other_txid = [9u8; 12];
        assert_ne!(
            decode_xor_address(&v6, &other_txid),
            decode_xor_address(&v6, &txid)
        );

        // Error code attribute.
        let err = build_stun(
            METHOD_ALLOCATE,
            CLASS_ERROR,
            &txid,
            &[
                (ATTR_ERROR_CODE, encode_error_code(401, "Unauthorized")),
                (ATTR_REALM, b"xray.test".to_vec()),
                (ATTR_NONCE, b"abc".to_vec()),
            ],
            None,
            true,
        );
        let parsed = StunMessage::parse(&err).unwrap();
        assert_eq!(parsed.class(), CLASS_ERROR);
        assert_eq!(
            parse_error_code(&parsed).unwrap(),
            (401, "Unauthorized".to_string())
        );

        // Channel data framing with 4-byte padding.
        let ch = encode_channel(0x4001, b"hello");
        assert_eq!(ch.len(), 12);
        let (c, payload) = parse_channel(&ch).unwrap();
        assert_eq!(c, 0x4001);
        assert_eq!(payload, b"hello");
        assert!(is_channel_data(&ch));
    }

    #[derive(Default)]
    struct ServerStatus {
        channels: HashMap<u16, SocketAddr>,
        peers: HashMap<SocketAddr, u16>,
        permissions: Vec<IpAddr>,
        deallocated: bool,
    }

    struct MockTurn {
        control: UdpSocket,
        relay: UdpSocket,
        user: String,
        password: String,
        realm: String,
        nonce: String,
        client: Option<SocketAddr>,
        status: Arc<Mutex<ServerStatus>>,
    }

    async fn start_mock_turn(
        user: &str,
        password: &str,
    ) -> (
        SocketAddr,
        Arc<Mutex<ServerStatus>>,
        tokio::task::JoinHandle<()>,
    ) {
        let control = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = control.local_addr().unwrap();
        let server = MockTurn {
            control,
            relay,
            user: user.to_string(),
            password: password.to_string(),
            realm: "xray.test".to_string(),
            nonce: "test-nonce".to_string(),
            client: None,
            status: Arc::new(Mutex::new(ServerStatus::default())),
        };
        let status = server.status.clone();
        let handle = tokio::spawn(async move {
            server.run().await;
        });
        (addr, status, handle)
    }

    impl MockTurn {
        fn auth_key(&self, username: &str) -> Option<[u8; 16]> {
            if username != self.user {
                return None;
            }
            Some(long_term_key(username, &self.realm, &self.password))
        }

        fn check_auth(&self, msg: &StunMessage) -> Option<[u8; 16]> {
            let username = std::str::from_utf8(msg.attr(ATTR_USERNAME)?).ok()?;
            let realm = std::str::from_utf8(msg.attr(ATTR_REALM)?).ok()?;
            if realm != self.realm {
                return None;
            }
            let key = self.auth_key(username)?;
            if !verify_integrity(msg, &key) {
                return None;
            }
            Some(key)
        }

        async fn unauthorized(&self, to: SocketAddr, txid: &[u8; 12]) {
            let attrs = vec![
                (ATTR_ERROR_CODE, encode_error_code(401, "Unauthorized")),
                (ATTR_REALM, self.realm.as_bytes().to_vec()),
                (ATTR_NONCE, self.nonce.as_bytes().to_vec()),
            ];
            let raw = build_stun(METHOD_ALLOCATE, CLASS_ERROR, txid, &attrs, None, true);
            let _ = self.control.send_to(&raw, to).await;
        }

        async fn handle_control(&mut self, packet: &[u8], from: SocketAddr) {
            if is_channel_data(packet) {
                let Some((ch, payload)) = parse_channel(packet) else {
                    return;
                };
                let peer = {
                    let st = self.status.lock().unwrap();
                    st.channels.get(&ch).copied()
                };
                if let Some(peer) = peer {
                    let allowed = {
                        let st = self.status.lock().unwrap();
                        st.permissions.contains(&peer.ip())
                    };
                    if allowed {
                        let _ = self.relay.send_to(payload, peer).await;
                    }
                }
                return;
            }
            let Some(msg) = StunMessage::parse(packet) else {
                return;
            };
            if msg.fp.is_some() && !verify_fingerprint(&msg) {
                return;
            }
            let method = msg_method(msg.typ);
            let class = msg.class();
            if class == CLASS_REQUEST && method == METHOD_ALLOCATE {
                self.client = Some(from);
                let Some(key) = self.check_auth(&msg) else {
                    self.unauthorized(from, &msg.txid).await;
                    return;
                };
                let relay_addr = self.relay.local_addr().unwrap();
                let attrs = vec![
                    (
                        ATTR_XOR_RELAYED_ADDRESS,
                        encode_xor_address(relay_addr.ip(), relay_addr.port(), &msg.txid),
                    ),
                    (ATTR_LIFETIME, 600u32.to_be_bytes().to_vec()),
                    (
                        ATTR_XOR_MAPPED_ADDRESS,
                        encode_xor_address(from.ip(), from.port(), &msg.txid),
                    ),
                ];
                let raw = build_stun(
                    METHOD_ALLOCATE,
                    CLASS_SUCCESS,
                    &msg.txid,
                    &attrs,
                    Some(&key),
                    true,
                );
                let _ = self.control.send_to(&raw, from).await;
            } else if class == CLASS_REQUEST && method == METHOD_REFRESH {
                self.client = Some(from);
                let Some(key) = self.check_auth(&msg) else {
                    self.unauthorized(from, &msg.txid).await;
                    return;
                };
                let lifetime = parse_u32_attr(&msg, ATTR_LIFETIME).unwrap_or(600);
                if lifetime == 0 {
                    self.status.lock().unwrap().deallocated = true;
                }
                let attrs = vec![(ATTR_LIFETIME, lifetime.max(1).to_be_bytes().to_vec())];
                let raw = build_stun(
                    METHOD_REFRESH,
                    CLASS_SUCCESS,
                    &msg.txid,
                    &attrs,
                    Some(&key),
                    true,
                );
                let _ = self.control.send_to(&raw, from).await;
            } else if class == CLASS_REQUEST && method == METHOD_CREATE_PERMISSION {
                self.client = Some(from);
                let Some(key) = self.check_auth(&msg) else {
                    self.unauthorized(from, &msg.txid).await;
                    return;
                };
                for (_, v) in msg
                    .attrs
                    .iter()
                    .filter(|(atype, _)| *atype == ATTR_XOR_PEER_ADDRESS)
                {
                    if let Some((ip, _port)) = decode_xor_address(v, &msg.txid) {
                        let mut st = self.status.lock().unwrap();
                        if !st.permissions.contains(&ip) {
                            st.permissions.push(ip);
                        }
                    }
                }
                let raw = build_stun(
                    METHOD_CREATE_PERMISSION,
                    CLASS_SUCCESS,
                    &msg.txid,
                    &[],
                    Some(&key),
                    true,
                );
                let _ = self.control.send_to(&raw, from).await;
            } else if class == CLASS_REQUEST && method == METHOD_CHANNEL_BIND {
                self.client = Some(from);
                let Some(key) = self.check_auth(&msg) else {
                    self.unauthorized(from, &msg.txid).await;
                    return;
                };
                let ch = msg.attr(ATTR_CHANNEL_NUMBER).and_then(|v| {
                    if v.len() >= 2 {
                        Some(u16::from_be_bytes([v[0], v[1]]))
                    } else {
                        None
                    }
                });
                let peer = parse_address_attr(&msg, ATTR_XOR_PEER_ADDRESS);
                if let (Some(ch), Some(peer)) = (ch, peer) {
                    let mut st = self.status.lock().unwrap();
                    st.channels.insert(ch, peer);
                    st.peers.insert(peer, ch);
                }
                let raw = build_stun(
                    METHOD_CHANNEL_BIND,
                    CLASS_SUCCESS,
                    &msg.txid,
                    &[],
                    Some(&key),
                    true,
                );
                let _ = self.control.send_to(&raw, from).await;
            } else if class == CLASS_INDICATION && method == METHOD_SEND {
                self.client = Some(from);
                let peer = parse_address_attr(&msg, ATTR_XOR_PEER_ADDRESS);
                let data = msg.attr(ATTR_DATA).map(|v| v.to_vec());
                if let (Some(peer), Some(data)) = (peer, data) {
                    let allowed = {
                        let st = self.status.lock().unwrap();
                        st.permissions.contains(&peer.ip())
                    };
                    if allowed {
                        let _ = self.relay.send_to(&data, peer).await;
                    }
                }
            }
        }

        async fn run(mut self) {
            let mut cbuf = vec![0u8; 65535];
            let mut rbuf = vec![0u8; 65535];
            loop {
                tokio::select! {
                    res = self.control.recv_from(&mut cbuf) => {
                        let Ok((n, from)) = res else { break };
                        let packet = cbuf[..n].to_vec();
                        self.handle_control(&packet, from).await;
                    }
                    res = self.relay.recv_from(&mut rbuf) => {
                        let Ok((n, from)) = res else { break };
                        let data = rbuf[..n].to_vec();
                        let client = self.client;
                        let ch = {
                            let st = self.status.lock().unwrap();
                            st.peers.get(&from).copied()
                        };
                        if let Some(client) = client {
                            if let Some(ch) = ch {
                                let raw = encode_channel(ch, &data);
                                let _ = self.control.send_to(&raw, client).await;
                            } else {
                                let txid = new_txid();
                                let attrs = vec![
                                    (
                                        ATTR_XOR_PEER_ADDRESS,
                                        encode_xor_address(from.ip(), from.port(), &txid),
                                    ),
                                    (ATTR_DATA, data),
                                ];
                                let raw = build_stun(
                                    METHOD_DATA,
                                    CLASS_INDICATION,
                                    &txid,
                                    &attrs,
                                    None,
                                    true,
                                );
                                let _ = self.control.send_to(&raw, client).await;
                            }
                        }
                    }
                }
            }
        }
    }

    async fn start_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let _ = sock.send_to(&buf[..n], from).await;
            }
        });
        (addr, handle)
    }

    fn make_settings(server: SocketAddr, user: &str, pass: &str, timeout_ms: i64) -> Value {
        json!({
            "servers": [{
                "server": server.to_string(),
                "username": user,
                "password": pass,
            }],
            "timeout": timeout_ms,
            "lifetime": 600,
            "idle": 1,
        })
    }

    #[tokio::test]
    async fn echo_roundtrip_and_channel_bind() {
        let (turn_addr, status, turn_handle) = start_mock_turn("user", "pass").await;
        let (echo_addr, echo_handle) = start_echo().await;

        let conn = UdpSockConn::bind().await;
        let mut client = WrapClient(
            Box::new(conn),
            &make_settings(turn_addr, "user", "pass", 2000),
        )
        .unwrap();
        let dest = Destination::from_socket(Network::UDP, echo_addr);
        for i in 0..6 {
            let msg = format!("hello turn {i}");
            client
                .write_packet(UdpPacket {
                    payload: Bytes::from(msg.clone()),
                    source: None,
                    destination: dest.clone(),
                })
                .await
                .unwrap();
            let got = tokio::time::timeout(Duration::from_secs(3), client.read_packet())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got.payload[..], msg.as_bytes());
        }
        {
            let st = status.lock().unwrap();
            assert!(
                !st.channels.is_empty(),
                "channel should be bound after repeated sends"
            );
        }
        client.close().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(status.lock().unwrap().deallocated);
        turn_handle.abort();
        echo_handle.abort();
    }

    #[tokio::test]
    async fn disable_channel_bind_uses_send_indications() {
        let (turn_addr, status, turn_handle) = start_mock_turn("user", "pass").await;
        let (echo_addr, echo_handle) = start_echo().await;

        let mut settings = make_settings(turn_addr, "user", "pass", 2000);
        settings["noChannelBind"] = json!(true);
        let conn = UdpSockConn::bind().await;
        let mut client = WrapClient(Box::new(conn), &settings).unwrap();
        let dest = Destination::from_socket(Network::UDP, echo_addr);
        for _ in 0..6 {
            client
                .write_packet(UdpPacket {
                    payload: Bytes::from_static(b"indication"),
                    source: None,
                    destination: dest.clone(),
                })
                .await
                .unwrap();
            let got = tokio::time::timeout(Duration::from_secs(3), client.read_packet())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&got.payload[..], b"indication");
        }
        assert!(status.lock().unwrap().channels.is_empty());
        turn_handle.abort();
        echo_handle.abort();
    }

    #[tokio::test]
    async fn bad_password_fails_and_dead_server_times_out() {
        let (turn_addr, _status, turn_handle) = start_mock_turn("user", "pass").await;
        let (echo_addr, echo_handle) = start_echo().await;
        let dest = Destination::from_socket(Network::UDP, echo_addr);

        let conn = UdpSockConn::bind().await;
        let mut bad = WrapClient(
            Box::new(conn),
            &make_settings(turn_addr, "user", "bad", 800),
        )
        .unwrap();
        let err = bad
            .write_packet(UdpPacket {
                payload: Bytes::from_static(b"nope"),
                source: None,
                destination: dest.clone(),
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("turn"), "{err}");

        let dead_conn = UdpSockConn::bind().await;
        let dead = WrapClient(
            Box::new(dead_conn),
            &make_settings("127.0.0.1:1".parse().unwrap(), "user", "pass", 600),
        )
        .unwrap();
        let start = Instant::now();
        let mut dead = dead;
        let err = dead
            .write_packet(UdpPacket {
                payload: Bytes::from_static(b"dead"),
                source: None,
                destination: dest,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, XrayError::Timeout) || err.to_string().contains("turn"));
        assert!(start.elapsed() < Duration::from_secs(5));

        turn_handle.abort();
        echo_handle.abort();
    }

    #[test]
    fn validate_settings() {
        assert!(Validate(&json!({})).is_err());
        assert!(Validate(&json!({"servers": []})).is_err());
        assert!(Validate(&json!({"servers": [{"server": "bad"}]})).is_err());
        assert!(
            Validate(&json!({"servers": [{
                "server": "turn.example.com:3478",
                "username": "u",
                "password": "p"
            }]}))
            .is_ok()
        );
        assert!(
            Validate(&json!({"servers": [{
            "server": "turn.example.com:3478",
            "username": "u",
            "password": "p"
        }], "noChannelBind": "yes"}))
            .is_err()
        );
    }

    #[test]
    fn wrap_server_is_client_only() {
        let conn = Box::new(PacketPipeStub);
        let err = WrapServer(
            conn,
            &json!({"servers": [{
                "server": "turn.example.com:3478",
                "username": "u",
                "password": "p"
            }]}),
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("client only"));
    }

    struct PacketPipeStub;

    #[async_trait]
    impl PacketConn for PacketPipeStub {
        async fn read_packet(&mut self) -> Result<UdpPacket> {
            Err(XrayError::Closed)
        }
        async fn write_packet(&mut self, _pkt: UdpPacket) -> Result<()> {
            Ok(())
        }
    }
}
