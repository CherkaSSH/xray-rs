//! AmneziaWG 1.0–3.1 obfuscation, header protection, padding, trailers, timings,
//! signature packets (`I1`–`I5`), junk packets, and peer relay framing.

use chacha20::{
    ChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use rand::{Rng, RngCore};
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use xray_common::{Result, XrayError};
use xray_config::{AwgUintRange, WireGuardConfig};
use zeroize::Zeroizing;

pub(super) const HEADER_CIPHER_NONCE_SIZE: usize = 12;
pub(super) const DEFAULT_UDP_WINDOW: u32 = 500;
pub(super) const RELAY_PATH_MAX: usize = 64;

pub(super) const MSG_INIT_TYPE: u32 = 1;
pub(super) const MSG_RESP_TYPE: u32 = 2;
pub(super) const MSG_COOKIE_TYPE: u32 = 3;
pub(super) const MSG_TRANSPORT_TYPE: u32 = 4;

pub(super) const MSG_INIT_SIZE: usize = 148;
pub(super) const MSG_RESP_SIZE: usize = 92;
pub(super) const MSG_COOKIE_SIZE: usize = 64;
pub(super) const MSG_TRANSPORT_HEADER_SIZE: usize = 16;
pub(super) const MSG_TRANSPORT_SIZE: usize = 32; // header (16) + Poly1305 tag (16)

pub(super) const DEFAULT_REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub(super) const DEFAULT_REKEY_TIMEOUT: Duration = Duration::from_secs(5);
pub(super) const DEFAULT_REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub(super) const DEFAULT_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
pub(super) const DEFAULT_MAX_HANDSHAKE_ATTEMPTS: u32 = 18; // 90 / 5
pub(super) const REKEY_TIMEOUT_JITTER_MAX_MS: u64 = 334;
const PADDING_MULTIPLE: usize = 16;

const CHARS52: &[u8; 52] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS10: &[u8; 10] = b"0123456789";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PacketKind {
    Initiation,
    Response,
    CookieReply,
    Transport,
}

#[inline]
pub(super) fn pick_range(range: AwgUintRange, rng: &mut impl Rng) -> u32 {
    if range.from == range.to {
        range.from
    } else {
        rng.gen_range(range.from..=range.to)
    }
}

/// WireGuard / AmneziaWG 3.0+ customizable timing ranges.
#[derive(Debug, Clone, Default)]
pub(super) struct AwgTimings {
    pub(super) rekey_after_time: Option<AwgUintRange>,
    pub(super) rekey_timeout: Option<AwgUintRange>,
    pub(super) reject_after_time: Option<AwgUintRange>,
    pub(super) keepalive_timeout: Option<AwgUintRange>,
    pub(super) max_handshake_attempts: Option<AwgUintRange>,
}

impl AwgTimings {
    fn jitter(rng: &mut impl Rng) -> Duration {
        Duration::from_millis(rng.gen_range(0..REKEY_TIMEOUT_JITTER_MAX_MS))
    }

    pub(super) fn retransmit_handshake_timeout(&self, rng: &mut impl Rng) -> Duration {
        let base = match self.rekey_timeout {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(pick_range(r, rng))),
            _ => DEFAULT_REKEY_TIMEOUT,
        };
        base + Self::jitter(rng)
    }

    pub(super) fn rekey_min_timeout(&self) -> Duration {
        match self.rekey_timeout {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(r.from)),
            _ => DEFAULT_REKEY_TIMEOUT,
        }
    }

    pub(super) fn send_keepalive_timeout(&self, rng: &mut impl Rng) -> Duration {
        match self.keepalive_timeout {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(pick_range(r, rng))),
            _ => DEFAULT_KEEPALIVE_TIMEOUT,
        }
    }

    pub(super) fn new_handshake_timeout(&self, rng: &mut impl Rng) -> Duration {
        let keepalive = match self.keepalive_timeout {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(r.to)),
            _ => DEFAULT_KEEPALIVE_TIMEOUT,
        };
        let rekey = match self.rekey_timeout {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(pick_range(r, rng))),
            _ => DEFAULT_REKEY_TIMEOUT,
        };
        keepalive + rekey + Self::jitter(rng)
    }

    pub(super) fn key_refresh_timeout_sending(&self, rng: &mut impl Rng) -> Duration {
        match self.rekey_after_time {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(pick_range(r, rng))),
            _ => DEFAULT_REKEY_AFTER_TIME,
        }
    }

    pub(super) fn key_refresh_timeout_receiving(&self, rng: &mut impl Rng) -> Duration {
        let reject = match self.reject_after_time {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(pick_range(r, rng))),
            _ => DEFAULT_REJECT_AFTER_TIME,
        };
        let keepalive = match self.keepalive_timeout {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(r.from)),
            _ => DEFAULT_KEEPALIVE_TIMEOUT,
        };
        let rekey = match self.rekey_timeout {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(r.from)),
            _ => DEFAULT_REKEY_TIMEOUT,
        };
        reject.saturating_sub(keepalive + rekey)
    }

    pub(super) fn keychain_expire_time(&self) -> Duration {
        match self.reject_after_time {
            Some(r) if !r.is_zero() => Duration::from_secs(u64::from(r.to)),
            _ => DEFAULT_REJECT_AFTER_TIME,
        }
    }

    pub(super) fn max_handshake_attempts(&self, rng: &mut impl Rng) -> u32 {
        match self.max_handshake_attempts {
            Some(r) if !r.is_zero() => pick_range(r, rng),
            _ => DEFAULT_MAX_HANDSHAKE_ATTEMPTS,
        }
    }
}

/// Compiled AmneziaWG 1.5 custom signature packet (`I1`–`I5`).
#[derive(Debug, Clone)]
enum ObfOp {
    Bytes(Vec<u8>),
    Rand(usize),
    RandChars(usize),
    RandDigits(usize),
    Timestamp,
    Counter,
    Data,
    DataString,
    DataSize(usize),
}

#[derive(Debug, Clone)]
pub(super) struct ObfChain {
    ops: Vec<ObfOp>,
}

impl ObfChain {
    pub(super) fn parse(spec: &str) -> Result<Option<Self>> {
        if spec.is_empty() {
            return Ok(None);
        }
        if spec.contains(['\r', '\n', '\0']) {
            return Err(XrayError::Config(
                "invalid AmneziaWG signature packet: contains control character".into(),
            ));
        }
        let mut ops = Vec::new();
        let mut rest = spec;
        while let Some(start) = rest.find('<') {
            let after = &rest[start + 1..];
            let end = after.find('>').ok_or_else(|| {
                XrayError::Config("invalid AmneziaWG signature packet: missing '>'".into())
            })?;
            let tag = &after[..end];
            let mut parts = tag.split_whitespace();
            let kind = parts.next().ok_or_else(|| {
                XrayError::Config("invalid AmneziaWG signature packet: empty tag".into())
            })?;
            let arg = parts.next().unwrap_or("");
            let op = match kind {
                "b" => {
                    let hex_str = arg.strip_prefix("0x").unwrap_or(arg);
                    if hex_str.is_empty() || !hex_str.len().is_multiple_of(2) {
                        return Err(XrayError::Config(
                            "invalid AmneziaWG <b> tag: expected non-empty even hex".into(),
                        ));
                    }
                    let data = hex::decode(hex_str).map_err(|e| {
                        XrayError::Config(format!("invalid AmneziaWG <b> hex: {e}"))
                    })?;
                    ObfOp::Bytes(data)
                }
                "r" => ObfOp::Rand(parse_obf_len(arg, "r")?),
                "rc" => ObfOp::RandChars(parse_obf_len(arg, "rc")?),
                "rd" => ObfOp::RandDigits(parse_obf_len(arg, "rd")?),
                "t" => ObfOp::Timestamp,
                "c" => ObfOp::Counter,
                "d" => ObfOp::Data,
                "ds" => ObfOp::DataString,
                "dz" => ObfOp::DataSize(parse_obf_len(arg, "dz")?),
                other => {
                    return Err(XrayError::Config(format!(
                        "unknown AmneziaWG signature tag <{other}>"
                    )));
                }
            };
            ops.push(op);
            rest = &after[end + 1..];
        }
        if ops.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Self { ops }))
        }
    }

    pub(super) fn obfuscated_len(&self) -> usize {
        self.ops
            .iter()
            .map(|op| match op {
                ObfOp::Bytes(b) => b.len(),
                ObfOp::Rand(n) | ObfOp::RandChars(n) | ObfOp::RandDigits(n) | ObfOp::DataSize(n) => {
                    *n
                }
                ObfOp::Timestamp | ObfOp::Counter => 4,
                ObfOp::Data | ObfOp::DataString => 0,
            })
            .sum()
    }

    pub(super) fn generate(&self, counter: &AtomicU32, rng: &mut impl RngCore) -> Vec<u8> {
        let mut out = vec![0u8; self.obfuscated_len()];
        let mut offset = 0;
        for op in &self.ops {
            match op {
                ObfOp::Bytes(data) => {
                    out[offset..offset + data.len()].copy_from_slice(data);
                    offset += data.len();
                }
                ObfOp::Rand(n) => {
                    rng.fill_bytes(&mut out[offset..offset + *n]);
                    offset += *n;
                }
                ObfOp::RandChars(n) => {
                    let slice = &mut out[offset..offset + *n];
                    rng.fill_bytes(slice);
                    for b in slice.iter_mut() {
                        *b = CHARS52[usize::from(*b) % CHARS52.len()];
                    }
                    offset += *n;
                }
                ObfOp::RandDigits(n) => {
                    let slice = &mut out[offset..offset + *n];
                    rng.fill_bytes(slice);
                    for b in slice.iter_mut() {
                        *b = DIGITS10[usize::from(*b) % DIGITS10.len()];
                    }
                    offset += *n;
                }
                ObfOp::Timestamp => {
                    let secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as u32)
                        .unwrap_or(0);
                    out[offset..offset + 4].copy_from_slice(&secs.to_be_bytes());
                    offset += 4;
                }
                ObfOp::Counter => {
                    let count = counter.fetch_add(1, Ordering::Relaxed);
                    out[offset..offset + 4].copy_from_slice(&count.to_be_bytes());
                    offset += 4;
                }
                ObfOp::DataSize(n) => {
                    // For I1-I5 packets src is empty (len == 0), so write N zero bytes.
                    offset += *n;
                }
                ObfOp::Data | ObfOp::DataString => {}
            }
        }
        out
    }
}

fn parse_obf_len(val: &str, tag: &str) -> Result<usize> {
    val.parse::<usize>()
        .map_err(|_| XrayError::Config(format!("invalid AmneziaWG <{tag}> length: {val}")))
}

/// AmneziaWG 3.1 per-peer relay trailer configuration (`relay_key`, `relay_path`).
#[derive(Clone)]
pub(super) struct PeerRelay {
    key: Zeroizing<[u8; 32]>,
    path: [u8; RELAY_PATH_MAX],
    path_len: u8,
}

impl PeerRelay {
    pub(super) fn parse(
        relay_key: &str,
        relay_path: &str,
        parse_key: impl Fn(&str) -> Result<[u8; 32]>,
    ) -> Result<Option<Self>> {
        if relay_key.is_empty() && relay_path.is_empty() {
            return Ok(None);
        }
        let path_bytes = if relay_path.is_empty() {
            Vec::new()
        } else {
            hex::decode(relay_path)
                .map_err(|e| XrayError::Config(format!("invalid AmneziaWG relay_path hex: {e}")))?
        };
        if path_bytes.len() > RELAY_PATH_MAX {
            return Err(XrayError::Config(format!(
                "AmneziaWG relay_path exceeds {RELAY_PATH_MAX} bytes"
            )));
        }
        if relay_key.is_empty() {
            // Matching amneziawg-go: relay without a key is a no-op.
            return Ok(None);
        }
        let key = parse_key(relay_key)?;
        if key == [0u8; 32] {
            return Ok(None);
        }
        let mut path = [0u8; RELAY_PATH_MAX];
        path[..path_bytes.len()].copy_from_slice(&path_bytes);
        Ok(Some(Self {
            key: Zeroizing::new(key),
            path,
            path_len: path_bytes.len() as u8,
        }))
    }

    pub(super) fn tail_size(&self) -> usize {
        usize::from(self.path_len)
    }

    /// Seal the encrypted path into the last `tail_size()` bytes of `packet`,
    /// using `ChaCha20(key, packet[..12]) ^ path`.
    pub(super) fn seal(&self, packet: &mut [u8]) {
        let n = self.tail_size();
        if n == 0 || packet.len() < HEADER_CIPHER_NONCE_SIZE.max(n) {
            return;
        }
        let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] = packet[..HEADER_CIPHER_NONCE_SIZE]
            .try_into()
            .expect("nonce length checked");
        let mut cipher = ChaCha20::new((&*self.key).into(), (&nonce).into());
        let start = packet.len() - n;
        packet[start..].copy_from_slice(&self.path[..n]);
        cipher.apply_keystream(&mut packet[start..]);
    }
}

/// Compiled device-level AmneziaWG 3.1 configuration.
pub(super) struct AwgConfig {
    pub(super) jc: u32,
    pub(super) jmin: u32,
    pub(super) jmax: u32,
    pub(super) s1: usize,
    pub(super) s2: usize,
    pub(super) s3: usize,
    pub(super) s4: usize,
    pub(super) h1: AwgUintRange,
    pub(super) h2: AwgUintRange,
    pub(super) h3: AwgUintRange,
    pub(super) h4: AwgUintRange,
    pub(super) ipackets: [Option<ObfChain>; 5],
    pub(super) header_protection_key: Option<Zeroizing<[u8; 32]>>,
    pub(super) content_padding_addition: Option<AwgUintRange>,
    pub(super) timings: AwgTimings,
    pub(super) random_trailers: bool,
    pub(super) disable_cookies: bool,
    counter: AtomicU32,
}

impl AwgConfig {
    pub(super) fn from_wireguard_config(
        cfg: &WireGuardConfig,
        parse_key: impl Fn(&str) -> Result<[u8; 32]>,
    ) -> Result<Self> {
        let jc = cfg.Jc.unwrap_or(0);
        let jmin = cfg.Jmin.unwrap_or(0);
        let jmax = cfg.Jmax.unwrap_or(0);
        if jmin > jmax {
            return Err(XrayError::Config(format!(
                "AmneziaWG jmin ({jmin}) must not exceed jmax ({jmax})"
            )));
        }

        let s1 = usize::from(cfg.S1.unwrap_or(0));
        let s2 = usize::from(cfg.S2.unwrap_or(0));
        let s3 = usize::from(cfg.S3.unwrap_or(0));
        let s4 = usize::from(cfg.S4.unwrap_or(0));

        let h1 = cfg.H1.unwrap_or(AwgUintRange::single(MSG_INIT_TYPE));
        let h2 = cfg.H2.unwrap_or(AwgUintRange::single(MSG_RESP_TYPE));
        let h3 = cfg.H3.unwrap_or(AwgUintRange::single(MSG_COOKIE_TYPE));
        let h4 = cfg.H4.unwrap_or(AwgUintRange::single(MSG_TRANSPORT_TYPE));
        let headers = [h1, h2, h3, h4];
        for i in 0..headers.len() {
            for j in (i + 1)..headers.len() {
                if headers[i].overlaps(headers[j]) {
                    return Err(XrayError::Config(
                        "AmneziaWG h1-h4 ranges must not overlap".into(),
                    ));
                }
            }
        }

        let header_protection_key = if cfg.HeaderProtectionKey.is_empty() {
            None
        } else {
            let key = parse_key(&cfg.HeaderProtectionKey)?;
            if key == [0u8; 32] {
                None
            } else {
                for (idx, padding) in [s1, s2, s3, s4].iter().enumerate() {
                    if *padding < HEADER_CIPHER_NONCE_SIZE {
                        return Err(XrayError::Config(format!(
                            "AmneziaWG header protection requires s{} >= {HEADER_CIPHER_NONCE_SIZE}, got {padding}",
                            idx + 1
                        )));
                    }
                }
                Some(Zeroizing::new(key))
            }
        };

        let ipackets = [
            ObfChain::parse(&cfg.I1)?,
            ObfChain::parse(&cfg.I2)?,
            ObfChain::parse(&cfg.I3)?,
            ObfChain::parse(&cfg.I4)?,
            ObfChain::parse(&cfg.I5)?,
        ];

        Ok(Self {
            jc,
            jmin,
            jmax,
            s1,
            s2,
            s3,
            s4,
            h1,
            h2,
            h3,
            h4,
            ipackets,
            header_protection_key,
            content_padding_addition: cfg.ContentPaddingAddition.filter(|r| !r.is_zero()),
            timings: AwgTimings {
                rekey_after_time: cfg.RekeyAfterTime.filter(|r| !r.is_zero()),
                rekey_timeout: cfg.RekeyTimeout.filter(|r| !r.is_zero()),
                reject_after_time: cfg.RejectAfterTime.filter(|r| !r.is_zero()),
                keepalive_timeout: cfg.KeepaliveTimeout.filter(|r| !r.is_zero()),
                max_handshake_attempts: cfg.MaxHandshakeAttempts.filter(|r| !r.is_zero()),
            },
            random_trailers: cfg.RandomTrailers.unwrap_or(false),
            disable_cookies: cfg.DisableCookies.unwrap_or(false),
            counter: AtomicU32::new(0),
        })
    }

    /// Whether the wire format is plain WireGuard headers with no S1-S4 padding
    /// or header protection (so legacy 3-byte Cloudflare WARP `reserved` applies).
    pub(super) fn uses_standard_headers(&self) -> bool {
        self.header_protection_key.is_none()
            && self.s1 == 0
            && self.s2 == 0
            && self.s3 == 0
            && self.s4 == 0
            && self.h1 == AwgUintRange::single(MSG_INIT_TYPE)
            && self.h2 == AwgUintRange::single(MSG_RESP_TYPE)
            && self.h3 == AwgUintRange::single(MSG_COOKIE_TYPE)
            && self.h4 == AwgUintRange::single(MSG_TRANSPORT_TYPE)
    }

    /// Generate `I1`–`I5` signature packets followed by `Jc` random junk packets
    /// to transmit immediately before each handshake initiation.
    pub(super) fn pre_handshake_packets(&self, rng: &mut impl Rng) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(5 + self.jc as usize);
        for chain in self.ipackets.iter().flatten() {
            out.push(chain.generate(&self.counter, rng));
        }
        let span = self.jmax - self.jmin;
        for _ in 0..self.jc {
            let len = if span == 0 {
                self.jmin as usize
            } else {
                (self.jmin + rng.gen_range(0..span)) as usize
            };
            let mut pkt = vec![0u8; len];
            rng.fill_bytes(&mut pkt);
            out.push(pkt);
        }
        out
    }

    /// Compute the random trailer length for a packet of `packet_size` bytes
    /// against `udp_window`. Returns `None` when `random_trailers` is disabled.
    pub(super) fn random_trailer_len(
        &self,
        udp_window: u32,
        packet_size: usize,
        rng: &mut impl Rng,
    ) -> Option<usize> {
        if !self.random_trailers {
            return None;
        }
        let window = udp_window as usize;
        if window <= packet_size {
            return Some(0);
        }
        Some(rng.gen_range(0..(window - packet_size)))
    }

    /// Compute zero-padding length to append to a transport plaintext of
    /// `plaintext_len` bytes before ChaCha20-Poly1305 encryption.
    pub(super) fn transport_padding_size(
        &self,
        udp_window: u32,
        plaintext_len: usize,
        mtu: usize,
        rng: &mut impl Rng,
    ) -> usize {
        let packet_size = plaintext_len + MSG_TRANSPORT_SIZE + self.s4;
        if let Some(addition) = self.content_padding_addition {
            let window = udp_window as usize;
            if window < packet_size {
                return 0;
            }
            let add = pick_range(addition, rng) as usize;
            return add.min(window - packet_size);
        }
        if let Some(trailer) = self.random_trailer_len(udp_window, packet_size, rng) {
            return trailer;
        }
        calculate_padding_size(plaintext_len, mtu)
    }

    /// Apply header protection cipher (if configured) to a transport header in-place.
    /// `buf` must start with `s4` random prefix bytes followed by the 16-byte WireGuard header.
    pub(super) fn protect_transport_header(&self, buf: &mut [u8]) {
        let Some(key) = self.header_protection_key.as_deref() else {
            return;
        };
        debug_assert!(self.s4 >= HEADER_CIPHER_NONCE_SIZE);
        let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] = buf[..HEADER_CIPHER_NONCE_SIZE]
            .try_into()
            .expect("s4 >= 12 enforced at config parse");
        let mut cipher = ChaCha20::new(key.into(), (&nonce).into());
        cipher.apply_keystream(&mut buf[self.s4..self.s4 + MSG_TRANSPORT_HEADER_SIZE]);
    }

    /// Wrap a fixed-size handshake/cookie message (`body`) into `out` with
    /// leading random `S1`/`S2`/`S3` padding, header protection (if enabled),
    /// random trailer (if enabled), and optional peer relay tail (for Initiation).
    pub(super) fn wrap_handshake_message(
        &self,
        kind: PacketKind,
        body: &[u8],
        udp_window: u32,
        relay: Option<&PeerRelay>,
        out: &mut Vec<u8>,
        rng: &mut impl Rng,
    ) {
        let padding = match kind {
            PacketKind::Initiation => self.s1,
            PacketKind::Response => self.s2,
            PacketKind::CookieReply => self.s3,
            PacketKind::Transport => unreachable!("transport uses protect_transport_header"),
        };
        let tail_size = if kind == PacketKind::Initiation {
            relay.map_or(0, PeerRelay::tail_size)
        } else {
            0
        };
        let rand_trailer = self
            .random_trailer_len(udp_window, padding + body.len() + tail_size, rng)
            .unwrap_or(0);
        let total = padding + body.len() + tail_size + rand_trailer;

        out.clear();
        out.resize(total, 0);

        if padding > 0 {
            rng.fill_bytes(&mut out[..padding]);
        }
        out[padding..padding + body.len()].copy_from_slice(body);

        if let Some(key) = self.header_protection_key.as_deref() {
            let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] = out[..HEADER_CIPHER_NONCE_SIZE]
                .try_into()
                .expect("s1..s3 >= 12 enforced at config parse");
            let mut cipher = ChaCha20::new(key.into(), (&nonce).into());
            cipher.apply_keystream(&mut out[padding..padding + body.len()]);
        }

        if padding + body.len() < total {
            rng.fill_bytes(&mut out[padding + body.len()..]);
        }

        if kind == PacketKind::Initiation
            && let Some(r) = relay
        {
            r.seal(out);
        }
    }

    /// Identify the incoming packet kind and decrypt any header protection in-place.
    /// On success, returns `(kind, padding, end)` such that `&packet[padding..end]` is
    /// the cleartext WireGuard/AWG message (with original `H1`–`H4` header intact and
    /// any handshake random trailer stripped).
    pub(super) fn unwrap_incoming(&self, packet: &mut [u8]) -> Option<(PacketKind, usize, usize)> {
        if packet.len() < MSG_TRANSPORT_SIZE {
            return None;
        }
        let mut cipher = self.header_protection_key.as_deref().map(|key| {
            let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] = packet[..HEADER_CIPHER_NONCE_SIZE]
                .try_into()
                .expect("packet len >= 32 >= 12");
            ChaCha20::new(key.into(), (&nonce).into())
        });
        let mut type_hash = [0u8; 4];
        if let Some(c) = cipher.as_mut() {
            c.apply_keystream(&mut type_hash);
        }

        let (kind, msg_size, padding) = self.determine_packet_type_and_padding(packet, type_hash)?;
        let end = match kind {
            PacketKind::Transport => packet.len(),
            PacketKind::Initiation | PacketKind::Response | PacketKind::CookieReply => {
                padding + msg_size
            }
        };

        let body = &mut packet[padding..end];
        if let Some(c) = cipher.as_mut() {
            for (b, h) in body[..4].iter_mut().zip(type_hash) {
                *b ^= h;
            }
            match kind {
                PacketKind::Transport => {
                    c.apply_keystream(&mut body[4..MSG_TRANSPORT_HEADER_SIZE]);
                }
                PacketKind::Initiation | PacketKind::Response | PacketKind::CookieReply => {
                    c.apply_keystream(&mut body[4..]);
                }
            }
        }
        Some((kind, padding, end))
    }

    fn determine_packet_type_and_padding(
        &self,
        packet: &[u8],
        type_hash: [u8; 4],
    ) -> Option<(PacketKind, usize, usize)> {
        let size = packet.len();
        let decode_type = |padding: usize| -> u32 {
            let mut h = [0u8; 4];
            for i in 0..4 {
                h[i] = packet[padding + i] ^ type_hash[i];
            }
            u32::from_le_bytes(h)
        };

        let expected = self.s1 + MSG_INIT_SIZE;
        if (size == expected || (self.random_trailers && size > expected))
            && self.h1.contains(decode_type(self.s1))
        {
            return Some((PacketKind::Initiation, MSG_INIT_SIZE, self.s1));
        }

        let expected = self.s2 + MSG_RESP_SIZE;
        if (size == expected || (self.random_trailers && size > expected))
            && self.h2.contains(decode_type(self.s2))
        {
            return Some((PacketKind::Response, MSG_RESP_SIZE, self.s2));
        }

        let expected = self.s3 + MSG_COOKIE_SIZE;
        if (size == expected || (self.random_trailers && size > expected))
            && self.h3.contains(decode_type(self.s3))
        {
            return Some((PacketKind::CookieReply, MSG_COOKIE_SIZE, self.s3));
        }

        let expected = self.s4 + MSG_TRANSPORT_SIZE;
        if size >= expected && self.h4.contains(decode_type(self.s4)) {
            return Some((PacketKind::Transport, MSG_TRANSPORT_SIZE, self.s4));
        }

        None
    }
}

/// Standard WireGuard 16-byte-multiple transport content padding.
pub(super) fn calculate_padding_size(packet_size: usize, mtu: usize) -> usize {
    let mut last_unit = packet_size;
    if mtu == 0 {
        return ((last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1)) - last_unit;
    }
    if last_unit > mtu {
        last_unit %= mtu;
    }
    let mut padded = (last_unit + PADDING_MULTIPLE - 1) & !(PADDING_MULTIPLE - 1);
    if padded > mtu {
        padded = mtu;
    }
    padded - last_unit
}
