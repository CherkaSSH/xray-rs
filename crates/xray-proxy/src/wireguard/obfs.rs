//! WireGuard UDP obfuscators wire-compatible with Rawline:
//! - `ClusterM/wg-obfuscator` & `Ground-Zerro/Phobos` (CRC8 keystream XOR,
//!   random dummy padding, partial header obfuscation, STUN & RTP/MEDIA framing)
//! - `infinet/xt_wgobfs` & `rs-wgobfs` (ChaCha6 header/padding obfuscation)

use rand::{Rng, RngCore, rngs::OsRng};
use std::net::SocketAddr;
use std::sync::Mutex;
use xray_common::{Result, XrayError};
use xray_config::WireGuardObfsConfig;

const WG_HANDSHAKE: u32 = 1;
const WG_HANDSHAKE_RESP: u32 = 2;
const WG_COOKIE: u32 = 3;
const WG_DATA: u32 = 4;

pub(crate) const MAX_KEY_LENGTH: usize = 256;
const MAX_DUMMY_TOTAL: usize = 1024;
const MAX_DUMMY_HANDSHAKE: usize = 512;
const DEFAULT_MAX_DUMMY: usize = 4;
const MEDIA_OBFUSCATE_BYTES: usize = 16;

pub(crate) const STUN_HEADER: usize = 20;
pub(crate) const STUN_DATA_HEADER: usize = 24;
pub(crate) const RTP_HEADER: usize = 12;

pub(crate) const STUN_DATA_INDICATION: u16 = 0x0115;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
pub(crate) const STUN_ATTR_DATA: u16 = 0x0013;
pub(crate) const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

const XT_MIN_WG: usize = 32;
const XT_MIN_PADDING: usize = 4;
const XT_MAX_PADDING: usize = 32;

/// Reflected CRC8 table (polynomial `0x8C`) matching `wg-obfuscator` and `Phobos`.
pub(crate) const CRC8_TABLE: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = 0u8;
        let mut input = i as u8;
        let mut bit = 0;
        while bit < 8 {
            let mix = (crc ^ input) & 1;
            crc >>= 1;
            if mix != 0 {
                crc ^= 0x8C;
            }
            input >>= 1;
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// H.264-over-RTP `(payload_type, 90 kHz timestamp step)` presets matching Phobos.
const MEDIA_PRESETS: [(u8, u32); 50] = [
    (96, 3000), (96, 3600), (96, 3750), (96, 1500), (96, 6000),
    (97, 3000), (97, 3600), (97, 4500), (97, 9000), (97, 18000),
    (98, 3000), (98, 3600), (98, 3750), (98, 1500), (98, 6000),
    (99, 3000), (99, 3600), (100, 3000), (100, 1500), (100, 3750),
    (102, 3000), (102, 1500), (102, 3600), (104, 3000), (104, 1500),
    (106, 3000), (106, 3750), (108, 3000), (108, 1500), (110, 3000),
    (112, 3000), (112, 3600), (114, 3000), (114, 1500), (116, 3000),
    (118, 3000), (119, 3000), (120, 3000), (122, 3000), (123, 3000),
    (124, 3000), (125, 3000), (125, 1500), (126, 3000), (127, 3000),
    (127, 1500), (127, 3750), (96, 1502), (96, 3003), (97, 3753),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Masking {
    None,
    Stun,
    Media,
    Tls,
}

impl Masking {
    pub(crate) fn parse(value: &str, allow_tls: bool) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "none" | "auto" => Ok(Self::None),
            "stun" => Ok(Self::Stun),
            "media" => Ok(Self::Media),
            "tls" if allow_tls => Ok(Self::Tls),
            "tls" => Err(XrayError::Config(
                "TLS masking is available in Phobos SOCKS5 mode only".into(),
            )),
            other => Err(XrayError::Config(format!("unknown masking: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct MediaConfig {
    pub(crate) pt: u8,
    pub(crate) ssrc: u32,
    pub(crate) ts_step: u16,
}

impl MediaConfig {
    pub(crate) fn new(pt: u8, ssrc: u32, clock: u16) -> Result<Self> {
        if pt > 127 || clock > 1000 {
            return Err(XrayError::Config("media options out of range".into()));
        }
        let ts_step = if clock > 0 {
            (90_000u32 / u32::from(clock)) as u16
        } else {
            0
        };
        Ok(Self { pt, ssrc, ts_step })
    }
}

#[derive(Default)]
struct RtpInner {
    init: bool,
    seq: u16,
    ts: u32,
    ssrc: u32,
    step: u32,
    pt: u8,
}

/// RTP sequence/timestamp/SSRC generator for MEDIA framing.
#[derive(Default)]
pub(crate) struct RtpState(Mutex<RtpInner>);

impl RtpState {
    pub(crate) fn write_header(&self, cfg: MediaConfig, out: &mut [u8]) {
        let mut s = self.0.lock().expect("rtp state lock");
        if !s.init {
            let mut rng = OsRng;
            s.seq = rng.r#gen();
            s.ts = rng.r#gen();
            s.ssrc = cfg.ssrc;
            while s.ssrc == 0 {
                s.ssrc = rng.r#gen();
            }
            let (pt, step) = MEDIA_PRESETS[rng.gen_range(0..MEDIA_PRESETS.len())];
            s.pt = if cfg.pt != 0 { cfg.pt } else { pt };
            s.step = if cfg.ts_step != 0 {
                u32::from(cfg.ts_step)
            } else {
                step
            };
            s.init = true;
        }
        let seq = s.seq;
        let ts = s.ts;
        let pt = s.pt;
        let ssrc = s.ssrc;
        s.seq = s.seq.wrapping_add(1);
        s.ts = s.ts.wrapping_add(s.step);
        drop(s);

        out[0] = 0x80;
        out[1] = 0x80 | (pt & 0x7F);
        out[2..4].copy_from_slice(&seq.to_be_bytes());
        out[4..8].copy_from_slice(&ts.to_be_bytes());
        out[8..12].copy_from_slice(&ssrc.to_be_bytes());
    }
}

fn xor_packet(buffer: &mut [u8], key: &[u8]) {
    let base = (buffer.len() + key.len()) as u8;
    let mut crc = 0u8;
    let mut ki = 0usize;
    for byte in buffer.iter_mut() {
        crc = CRC8_TABLE[usize::from(crc ^ key[ki].wrapping_add(base))];
        *byte ^= crc;
        ki += 1;
        if ki == key.len() {
            ki = 0;
        }
    }
}

fn is_obfuscated(data: &[u8]) -> bool {
    data[0] < 1 || data[0] > 4 || (data[1] | data[2] | data[3]) != 0
}

fn write_stun_header(buf: &mut [u8], msg_type: u16, length: u16) {
    buf[0..2].copy_from_slice(&msg_type.to_be_bytes());
    buf[2..4].copy_from_slice(&length.to_be_bytes());
    buf[4..8].copy_from_slice(&STUN_COOKIE);
    OsRng.fill_bytes(&mut buf[8..20]);
}

fn append_stun_fingerprint(buf: &mut Vec<u8>) {
    let crc = crc32fast::hash(buf) ^ 0x5354_554E;
    buf.extend_from_slice(&[0x80, 0x28, 0x00, 0x04]);
    buf.extend_from_slice(&crc.to_be_bytes());
}

pub(super) fn stun_binding_request_packet() -> Vec<u8> {
    let mut b = vec![0u8; STUN_HEADER];
    write_stun_header(&mut b, STUN_BINDING_REQUEST, 0);
    append_stun_fingerprint(&mut b);
    b[2..4].copy_from_slice(&8u16.to_be_bytes());
    b
}

fn stun_binding_success_packet(txid: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let ipv4 = match from.ip() {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped()?.octets(),
    };
    let port = from.port();
    let mut b = vec![0u8; STUN_HEADER];
    write_stun_header(&mut b, STUN_BINDING_SUCCESS, 0);
    b[8..20].copy_from_slice(txid);
    b.extend_from_slice(&[
        0x00,
        0x20,
        0x00,
        0x08,
        0x00,
        0x01,
        ((port >> 8) as u8) ^ STUN_COOKIE[0],
        (port as u8) ^ STUN_COOKIE[1],
        ipv4[0] ^ STUN_COOKIE[0],
        ipv4[1] ^ STUN_COOKIE[1],
        ipv4[2] ^ STUN_COOKIE[2],
        ipv4[3] ^ STUN_COOKIE[3],
    ]);
    append_stun_fingerprint(&mut b);
    b[2..4].copy_from_slice(&20u16.to_be_bytes());
    Some(b)
}

fn unwrap_stun(raw: &[u8], from: SocketAddr) -> (Option<&[u8]>, Option<Vec<u8>>) {
    if raw.len() < 8 || raw[4..8] != STUN_COOKIE {
        return (None, None);
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    match msg_type {
        STUN_BINDING_REQUEST if raw.len() >= STUN_HEADER => {
            (None, stun_binding_success_packet(&raw[8..20], from))
        }
        STUN_DATA_INDICATION => {
            if raw.len() < STUN_DATA_HEADER {
                return (None, None);
            }
            let msg_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
            let attr_type = u16::from_be_bytes([raw[20], raw[21]]);
            if msg_len + STUN_HEADER > raw.len() || attr_type != STUN_ATTR_DATA {
                return (None, None);
            }
            let size = usize::from(u16::from_be_bytes([raw[22], raw[23]]));
            if size + STUN_DATA_HEADER > raw.len() {
                return (None, None);
            }
            (Some(&raw[STUN_DATA_HEADER..STUN_DATA_HEADER + size]), None)
        }
        _ => (None, None),
    }
}

/// `ClusterM/wg-obfuscator` and `Phobos` WireGuard UDP obfuscator.
pub(super) struct ClusterM {
    key: Vec<u8>,
    masking: Masking,
    max_dummy: usize,
    obfuscate_bytes: usize,
    media: MediaConfig,
    rtp: RtpState,
}

impl ClusterM {
    fn new(o: &WireGuardObfsConfig) -> Result<Self> {
        if o.Key.is_empty() {
            return Err(XrayError::Config("wg-obfuscator: key required".into()));
        }
        let masking = Masking::parse(&o.Masking, false)?;
        let media = MediaConfig::new(
            o.MediaPT.unwrap_or(0),
            o.MediaSSRC.unwrap_or(0),
            o.MediaClock.unwrap_or(0),
        )?;
        let mut key = o.Key.as_bytes().to_vec();
        if key.len() > MAX_KEY_LENGTH {
            key.truncate(MAX_KEY_LENGTH);
        }
        let max_dummy = usize::from(o.MaxDummy.unwrap_or(DEFAULT_MAX_DUMMY as u16));
        if max_dummy > MAX_DUMMY_TOTAL {
            return Err(XrayError::Config(
                "wg-obfuscator: max_dummy out of range".into(),
            ));
        }
        let mut obfuscate_bytes = o.ObfuscateBytes.unwrap_or(0) as usize;
        if masking == Masking::Media && obfuscate_bytes == 0 {
            obfuscate_bytes = MEDIA_OBFUSCATE_BYTES;
        }
        Ok(Self {
            key,
            masking,
            max_dummy,
            obfuscate_bytes,
            media,
            rtp: RtpState::default(),
        })
    }

    fn timer_interval_secs(&self) -> u64 {
        match self.masking {
            Masking::Stun => 10,
            Masking::Media => 5,
            Masking::None | Masking::Tls => 0,
        }
    }

    fn starts_handshake(&self, packet: &[u8]) -> bool {
        self.masking != Masking::None
            && packet.len() >= 4
            && packet[0] == WG_HANDSHAKE as u8
            && (packet[1] | packet[2] | packet[3]) == 0
    }

    fn encode(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let length = packet.len();
        if length < 4 {
            return None;
        }
        let mut rng = OsRng;
        let partial = self.obfuscate_bytes > 0 && self.obfuscate_bytes < length;
        let mut dummy = 0usize;
        if !partial && length < MAX_DUMMY_TOTAL {
            let mut room = MAX_DUMMY_TOTAL - length;
            if self.obfuscate_bytes > 0 {
                room = room.min(self.obfuscate_bytes - length + 1);
            }
            let wg_type = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]);
            match wg_type {
                WG_HANDSHAKE | WG_HANDSHAKE_RESP => {
                    let bound = room.min(MAX_DUMMY_HANDSHAKE);
                    if bound > 0 {
                        dummy = rng.gen_range(0..bound);
                    }
                }
                WG_COOKIE | WG_DATA => {
                    let bound = room.min(self.max_dummy);
                    if bound > 0 {
                        dummy = rng.gen_range(0..bound);
                    }
                }
                _ => {}
            }
        }
        let frame = match self.masking {
            Masking::Stun => STUN_DATA_HEADER,
            Masking::Media => RTP_HEADER,
            Masking::None | Masking::Tls => 0,
        };
        let mut out = vec![0u8; frame + length + dummy];
        let body = &mut out[frame..];
        body[..length].copy_from_slice(packet);
        let rnd = rng.gen_range(1u8..=255u8);
        body[0] ^= rnd;
        body[1] = rnd;
        body[2..4].copy_from_slice(&(dummy as u16).to_le_bytes());
        if dummy > 0 {
            rng.fill_bytes(&mut body[length..]);
        }
        if partial {
            xor_packet(&mut body[..self.obfuscate_bytes], &self.key);
        } else {
            xor_packet(body, &self.key);
        }
        let body_len = out.len() - frame;
        match self.masking {
            Masking::Stun => {
                write_stun_header(&mut out, STUN_DATA_INDICATION, 0);
                out[20..22].copy_from_slice(&STUN_ATTR_DATA.to_be_bytes());
                out[22..24].copy_from_slice(&(body_len as u16).to_be_bytes());
            }
            Masking::Media => {
                self.rtp.write_header(self.media, &mut out[..RTP_HEADER]);
            }
            Masking::None | Masking::Tls => {}
        }
        Some(out)
    }

    fn decode(&self, raw: &[u8], from: SocketAddr) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        if raw.len() < 4 {
            return (None, None);
        }
        if !is_obfuscated(raw) {
            return (Some(raw.to_vec()), None);
        }
        let (payload_slice, reply) = match self.masking {
            Masking::None | Masking::Tls => (Some(raw), None),
            Masking::Stun => unwrap_stun(raw, from),
            Masking::Media => {
                if raw.len() >= 8 && raw[4..8] == STUN_COOKIE {
                    unwrap_stun(raw, from)
                } else if raw.len() < RTP_HEADER + 4
                    || (raw[0] & 0xC0) != 0x80
                    || (self.media.pt != 0 && (raw[1] & 0x7F) != self.media.pt)
                    || (self.media.ssrc != 0
                        && u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]])
                            != self.media.ssrc)
                {
                    return (None, None);
                } else {
                    (Some(&raw[RTP_HEADER..]), None)
                }
            }
        };
        let Some(slice) = payload_slice else {
            return (None, reply);
        };
        if slice.len() < 4 {
            return (None, reply);
        }
        let mut payload = slice.to_vec();
        if self.obfuscate_bytes > 0 && self.obfuscate_bytes < payload.len() {
            xor_packet(&mut payload[..self.obfuscate_bytes], &self.key);
        } else {
            xor_packet(&mut payload, &self.key);
        }
        if !is_obfuscated(&payload) {
            return (Some(payload), reply);
        }
        payload[0] ^= payload[1];
        let dummy = usize::from(u16::from_le_bytes([payload[2], payload[3]]));
        payload[1] = 0;
        payload[2] = 0;
        payload[3] = 0;
        if dummy > payload.len() - 4 {
            return (None, reply);
        }
        payload.truncate(payload.len() - dummy);
        (Some(payload), reply)
    }
}

/// `infinet/xt_wgobfs` / `rs-wgobfs` ChaCha6 WireGuard UDP obfuscator.
pub(super) struct XtWgObfs {
    key: [u8; 32],
}

impl XtWgObfs {
    fn new(o: &WireGuardObfsConfig) -> Result<Self> {
        if o.Key.is_empty() {
            return Err(XrayError::Config("wgobfs: key required".into()));
        }
        let src = o.Key.as_bytes();
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = src[i % src.len()];
        }
        Ok(Self { key })
    }

    fn chacha6(input: &[u8; 16], key: &[u8; 32], out: &mut [u8]) {
        let mut s = [0u32; 16];
        s[0] = 0x6170_7865;
        s[1] = 0x3320_646e;
        s[2] = 0x7962_2d32;
        s[3] = 0x6b20_6574;
        for i in 0..8 {
            s[4 + i] = u32::from_le_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 0..4 {
            s[12 + i] = u32::from_le_bytes(input[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut x = s;
        let qr = |x: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize| {
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(16);
            x[c] = x[c].wrapping_add(x[d]);
            x[b] = (x[b] ^ x[c]).rotate_left(12);
            x[a] = x[a].wrapping_add(x[b]);
            x[d] = (x[d] ^ x[a]).rotate_left(8);
            x[c] = x[c].wrapping_add(x[d]);
            x[b] = (x[b] ^ x[c]).rotate_left(7);
        };
        for _ in 0..3 {
            qr(&mut x, 0, 4, 8, 12);
            qr(&mut x, 1, 5, 9, 13);
            qr(&mut x, 2, 6, 10, 14);
            qr(&mut x, 3, 7, 11, 15);
            qr(&mut x, 0, 5, 10, 15);
            qr(&mut x, 1, 6, 11, 12);
            qr(&mut x, 2, 7, 8, 13);
            qr(&mut x, 3, 4, 9, 14);
        }
        for (i, chunk) in out.chunks_mut(4).enumerate() {
            let word = x[i].wrapping_add(s[i]).to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    fn encode(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let n = packet.len();
        if n < XT_MIN_WG {
            return None;
        }
        let mut buf = Vec::with_capacity(n + XT_MAX_PADDING);
        buf.extend_from_slice(packet);
        let mut input = [0u8; 16];
        input.copy_from_slice(&buf[16..32]);
        input[0] = input[0].wrapping_add(42);
        if buf[0] == WG_DATA as u8 && n == 32 {
            input[0] = input[0].wrapping_add(1);
            let mut word = [0u8; 4];
            Self::chacha6(&input, &self.key, &mut word);
            if word[0] > 50 {
                return None;
            }
        }
        let mac2_offset = if buf[0] == WG_HANDSHAKE as u8 && n == 148 {
            Some(132)
        } else if buf[0] == WG_HANDSHAKE_RESP as u8 && n == 92 {
            Some(76)
        } else {
            None
        };
        if let Some(offset) = mac2_offset
            && u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap()) == 0
        {
            input[0] = input[0].wrapping_add(1);
            let mut m = [0u8; 16];
            Self::chacha6(&input, &self.key, &mut m);
            buf[offset..offset + 16].copy_from_slice(&m);
            buf[0] |= 0x10;
        }
        let max_padding = if n > 200 { 8 } else { XT_MAX_PADDING };
        let mut rnd = [0u8; XT_MAX_PADDING];
        let mut padding = 0usize;
        while padding == 0 {
            input[0] = input[0].wrapping_add(1);
            Self::chacha6(&input, &self.key, &mut rnd);
            for &r in &rnd {
                let v = usize::from(r);
                if (XT_MIN_PADDING..=max_padding).contains(&v) {
                    padding = v;
                    break;
                }
            }
        }
        buf.extend_from_slice(&rnd[..padding]);
        let mut prn = [0u8; 20];
        let nonce_in: [u8; 16] = buf[16..32].try_into().unwrap();
        Self::chacha6(&nonce_in, &self.key, &mut prn);
        buf[n + padding - 1] = (padding as u8) ^ prn[16];
        for i in 0..16 {
            buf[i] ^= prn[i];
        }
        Some(buf)
    }

    fn decode(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let n = raw.len();
        if n < XT_MIN_WG + XT_MIN_PADDING {
            return None;
        }
        let mut buf = raw.to_vec();
        let mut prn = [0u8; 20];
        let nonce_in: [u8; 16] = buf[16..32].try_into().unwrap();
        Self::chacha6(&nonce_in, &self.key, &mut prn);
        let padding = usize::from(buf[n - 1] ^ prn[16]);
        if padding == 0 || padding + XT_MIN_WG > n {
            return None;
        }
        for i in 0..16 {
            buf[i] ^= prn[i];
        }
        buf.truncate(n - padding);
        if buf[0] == (0x10 | WG_HANDSHAKE as u8) && buf.len() == 148 {
            buf[132..148].fill(0);
        } else if buf[0] == (0x10 | WG_HANDSHAKE_RESP as u8) && buf.len() == 92 {
            buf[76..92].fill(0);
        }
        buf[0] &= 0x0F;
        Some(buf)
    }
}

/// Active WireGuard UDP obfuscator attached to a `Device`.
pub(super) enum WireGuardObfs {
    ClusterM(ClusterM),
    XtWgObfs(XtWgObfs),
}

impl WireGuardObfs {
    pub(super) fn from_config(cfg: &WireGuardObfsConfig) -> Result<Self> {
        match cfg.Type.trim().to_ascii_lowercase().as_str() {
            "wg-obfuscator" | "clusterm" | "phobos" => Ok(Self::ClusterM(ClusterM::new(cfg)?)),
            "wgobfs" | "xt_wgobfs" | "rs-wgobfs" => Ok(Self::XtWgObfs(XtWgObfs::new(cfg)?)),
            other => Err(XrayError::Config(format!(
                "unknown WireGuard obfuscator: {other}"
            ))),
        }
    }

    pub(super) fn timer_interval_secs(&self) -> u64 {
        match self {
            Self::ClusterM(c) => c.timer_interval_secs(),
            Self::XtWgObfs(_) => 0,
        }
    }

    pub(super) fn starts_handshake(&self, packet: &[u8]) -> bool {
        match self {
            Self::ClusterM(c) => c.starts_handshake(packet),
            Self::XtWgObfs(_) => false,
        }
    }

    pub(super) fn encode(&self, packet: &[u8]) -> Option<Vec<u8>> {
        match self {
            Self::ClusterM(c) => c.encode(packet),
            Self::XtWgObfs(x) => x.encode(packet),
        }
    }

    pub(super) fn decode(&self, raw: &[u8], from: SocketAddr) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        match self {
            Self::ClusterM(c) => c.decode(raw, from),
            Self::XtWgObfs(x) => (x.decode(raw), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    fn dummy_wg_init() -> Vec<u8> {
        let mut pkt = vec![0x33u8; 148];
        pkt[0..4].copy_from_slice(&WG_HANDSHAKE.to_le_bytes());
        pkt[132..148].fill(0); // empty MAC2
        pkt
    }

    fn dummy_wg_data() -> Vec<u8> {
        let mut pkt = vec![0x55u8; 64];
        pkt[0..4].copy_from_slice(&WG_DATA.to_le_bytes());
        pkt
    }

    #[test]
    fn clusterm_roundtrip_none_stun_media_and_stun_binding_reply() {
        let from = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 51820));
        for masking in ["none", "stun", "media"] {
            let cfg = WireGuardObfsConfig {
                Type: "wg-obfuscator".into(),
                Key: "super-secret-key".into(),
                Masking: masking.into(),
                MaxDummy: Some(32),
                MediaPT: if masking == "media" { Some(96) } else { None },
                MediaSSRC: if masking == "media" { Some(0x1234_5678) } else { None },
                ..Default::default()
            };
            let obfs = WireGuardObfs::from_config(&cfg).unwrap();
            for orig in [dummy_wg_init(), dummy_wg_data()] {
                let encoded = obfs.encode(&orig).unwrap();
                assert_ne!(encoded, orig);
                if masking == "stun" {
                    assert_eq!(&encoded[4..8], &STUN_COOKIE);
                    assert_eq!(u16::from_be_bytes([encoded[0], encoded[1]]), STUN_DATA_INDICATION);
                } else if masking == "media" {
                    assert_eq!(encoded[0] & 0xC0, 0x80);
                    assert_eq!(encoded[1] & 0x7F, 96);
                    assert_eq!(
                        u32::from_be_bytes(encoded[8..12].try_into().unwrap()),
                        0x1234_5678
                    );
                }
                let (decoded, reply) = obfs.decode(&encoded, from);
                assert!(reply.is_none());
                assert_eq!(decoded.as_deref(), Some(orig.as_slice()));
            }
            if masking != "none" {
                let req = stun_binding_request_packet();
                let (pkt, reply) = obfs.decode(&req, from);
                assert!(pkt.is_none());
                let rep = reply.expect("expected STUN binding success reply");
                assert_eq!(u16::from_be_bytes([rep[0], rep[1]]), STUN_BINDING_SUCCESS);
                assert_eq!(&rep[8..20], &req[8..20]);
            }
        }
    }

    #[test]
    fn xt_wgobfs_roundtrip_and_mac2_masking() {
        let from = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51820));
        let cfg = WireGuardObfsConfig {
            Type: "wgobfs".into(),
            Key: "my-wgobfs-secret".into(),
            ..Default::default()
        };
        let obfs = WireGuardObfs::from_config(&cfg).unwrap();
        for orig in [dummy_wg_init(), dummy_wg_data()] {
            let encoded = obfs.encode(&orig).unwrap();
            assert!(encoded.len() >= orig.len() + XT_MIN_PADDING);
            assert_ne!(&encoded[..16], &orig[..16]);
            let (decoded, reply) = obfs.decode(&encoded, from);
            assert!(reply.is_none());
            assert_eq!(decoded.as_deref(), Some(orig.as_slice()));
        }
    }
}
