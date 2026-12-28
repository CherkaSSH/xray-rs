//! `salamander` and `gecko` UDP finalmask.
//!
//! Port of `transport/internet/finalmask/salamander/{salamander,gecko,conn}.go`.
//! Wire format (salamander): `[8-byte random salt][payload XOR BLAKE2b-256(psk || salt)]`.
//! Gecko adds QUIC-long-header fragmentation with a 5-byte `[0x80,msgID,idx:4|total:4,padLen:u16]`
//! frame header and out-of-order reassembly.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use rand::RngCore;
use serde_json::Value;
use xray_common::{PacketConn, Result, UdpPacket, XrayError};

const SM_PSK_MIN_LEN: usize = 4;
const SM_SALT_LEN: usize = 8;
const SM_KEY_LEN: usize = 32;

const GECKO_FLAG_FRAGMENT: u8 = 0x80;
const GECKO_HEADER_SIZE: usize = 5;
const GECKO_MIN_FRAGMENT_CHUNKS: usize = 2;
const GECKO_MAX_FRAGMENT_CHUNKS: usize = 8;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;
const GECKO_BUFFER_SIZE: i32 = 2048;
const GECKO_DEFAULT_MIN_PACKET: i32 = 512;
const GECKO_DEFAULT_MAX_PACKET: i32 = 1200;

/// Validates the mask settings against the shared finalmask contract.
pub fn Validate(settings: &Value) -> Result<()> {
    let config = parse_config(settings)?;
    config.validate()
}

/// Wraps the client packet connection.
pub fn WrapClient(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    wrap(conn, settings)
}

/// Wraps the server packet connection.
pub fn WrapServer(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    wrap(conn, settings)
}

fn wrap(conn: Box<dyn PacketConn>, settings: &Value) -> Result<Box<dyn PacketConn>> {
    let config = parse_config(settings)?;
    config.validate()?;
    let obfs = SalamanderObfuscator::new(config.password.as_bytes())?;
    match config.gecko {
        Some((min_packet_size, max_packet_size)) => {
            let min_pkt = if min_packet_size == 0 {
                GECKO_DEFAULT_MIN_PACKET
            } else {
                min_packet_size
            };
            let max_pkt = if max_packet_size == 0 {
                GECKO_DEFAULT_MAX_PACKET
            } else {
                max_packet_size
            };
            if min_pkt <= 0 || min_pkt > max_pkt || max_pkt > GECKO_BUFFER_SIZE {
                return Err(XrayError::Config(
                    "gecko: invalid min/max packet size".into(),
                ));
            }
            Ok(Box::new(GeckoConn {
                inner: conn,
                obfs,
                min_pkt: min_pkt as usize,
                max_pkt: max_pkt as usize,
                msg_id: 0,
                reassembly: HashMap::new(),
                per_source: HashMap::new(),
            }))
        }
        None => Ok(Box::new(SalamanderConn { inner: conn, obfs })),
    }
}

#[derive(Debug, Clone)]
struct SalamanderConfig {
    password: String,
    gecko: Option<(i32, i32)>,
}

impl SalamanderConfig {
    fn validate(&self) -> Result<()> {
        if self.password.len() < SM_PSK_MIN_LEN {
            return Err(XrayError::Config(format!(
                "PSK must be at least {SM_PSK_MIN_LEN} bytes"
            )));
        }
        if let Some((min, max)) = self.gecko
            && max > 0
            && (min <= 0 || max > GECKO_BUFFER_SIZE)
        {
            return Err(XrayError::Config(
                "gecko: invalid min/max packet size".into(),
            ));
        }
        Ok(())
    }
}

fn field<'a>(object: &'a serde_json::Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(value) = object.get(name) {
        return Some(value);
    }
    object
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn parse_config(settings: &Value) -> Result<SalamanderConfig> {
    let empty = serde_json::Map::new();
    let object = match settings {
        Value::Null => &empty,
        Value::Object(object) => object,
        _ => {
            return Err(XrayError::Config(
                "salamander settings must be an object".into(),
            ));
        }
    };
    let password = match field(object, "password") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(_) => {
            return Err(XrayError::Config(
                "salamander password must be a string".into(),
            ));
        }
    };
    let packet_size = match field(object, "packetSize") {
        Some(Value::Null) | None => xray_config::Int32Range::default(),
        Some(value) => serde_json::from_value::<xray_config::Int32Range>(value.clone())
            .map_err(|e| XrayError::Config(format!("invalid gecko packetSize: {e}")))?,
    };
    let gecko = if packet_size.To > 0 {
        Some((packet_size.From, packet_size.To))
    } else {
        None
    };
    Ok(SalamanderConfig { password, gecko })
}

// ---------------------------------------------------------------------------
// BLAKE2b-256 (RFC 7693), unkeyed, used for compatibility with Go's
// golang.org/x/crypto/blake2b.Sum256.
// ---------------------------------------------------------------------------

const BLAKE2B_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const BLAKE2B_SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

fn rotr64(value: u64, shift: u32) -> u64 {
    value.rotate_right(shift)
}

fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = rotr64(v[d] ^ v[a], 32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr64(v[b] ^ v[c], 24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = rotr64(v[d] ^ v[a], 16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = rotr64(v[b] ^ v[c], 63);
}

fn blake2b_256(data: &[u8]) -> [u8; SM_KEY_LEN] {
    let mut h = BLAKE2B_IV;
    h[0] ^= 0x0101_0000 ^ (SM_KEY_LEN as u64);
    let mut t: u128 = 0;
    let mut offset = 0;
    let compress = |block: &[u8; 128], last: bool, t: u128, h: &mut [u64; 8]| {
        let mut m = [0u64; 16];
        for (i, &chunk) in block.as_chunks::<8>().0.iter().enumerate() {
            m[i] = u64::from_le_bytes(chunk);
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&BLAKE2B_IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for s in &BLAKE2B_SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    };

    while data.len() - offset > 128 {
        let block: [u8; 128] = data[offset..offset + 128].try_into().unwrap();
        t += 128;
        compress(&block, false, t, &mut h);
        offset += 128;
    }
    let remaining = data.len() - offset;
    let mut block = [0u8; 128];
    block[..remaining].copy_from_slice(&data[offset..]);
    t += remaining as u128;
    compress(&block, true, t, &mut h);

    let mut out = [0u8; SM_KEY_LEN];
    for (i, word) in h.iter().take(4).enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

struct SalamanderObfuscator {
    psk: Vec<u8>,
}

impl SalamanderObfuscator {
    fn new(psk: &[u8]) -> Result<Self> {
        if psk.len() < SM_PSK_MIN_LEN {
            return Err(XrayError::Config(format!(
                "PSK must be at least {SM_PSK_MIN_LEN} bytes"
            )));
        }
        Ok(Self { psk: psk.to_vec() })
    }

    fn key(&self, salt: &[u8]) -> [u8; SM_KEY_LEN] {
        let mut input = Vec::with_capacity(self.psk.len() + SM_SALT_LEN);
        input.extend_from_slice(&self.psk);
        input.extend_from_slice(&salt[..SM_SALT_LEN]);
        blake2b_256(&input)
    }

    fn obfuscate(&self, input: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; input.len() + SM_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut out[..SM_SALT_LEN]);
        let key = self.key(&out[..SM_SALT_LEN]);
        for (i, byte) in input.iter().enumerate() {
            out[SM_SALT_LEN + i] = byte ^ key[i % SM_KEY_LEN];
        }
        out
    }

    /// Returns the plaintext bytes after the salt, or `None` for a short frame.
    fn deobfuscate(&self, input: &[u8]) -> Option<Vec<u8>> {
        if input.len() < SM_SALT_LEN {
            return None;
        }
        let salt = &input[..SM_SALT_LEN];
        let key = self.key(salt);
        let mut out = Vec::with_capacity(input.len() - SM_SALT_LEN);
        for (i, byte) in input[SM_SALT_LEN..].iter().enumerate() {
            out.push(byte ^ key[i % SM_KEY_LEN]);
        }
        Some(out)
    }
}

struct SalamanderConn {
    inner: Box<dyn PacketConn>,
    obfs: SalamanderObfuscator,
}

#[async_trait::async_trait]
impl PacketConn for SalamanderConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let mut pkt = self.inner.read_packet().await?;
            let Some(plain) = self.obfs.deobfuscate(&pkt.payload) else {
                continue;
            };
            pkt.payload = bytes::Bytes::from(plain);
            return Ok(pkt);
        }
    }

    async fn write_packet(&mut self, mut pkt: UdpPacket) -> Result<()> {
        pkt.payload = bytes::Bytes::from(self.obfs.obfuscate(&pkt.payload));
        self.inner.write_packet(pkt).await
    }

    async fn close(&mut self) -> Result<()> {
        self.inner.close().await
    }
}

// ---------------------------------------------------------------------------
// Gecko.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct FrameHeader {
    pad_len: u16,
    msg_id: u8,
    chunk_idx: u8,
    total_chunks: u8,
}

fn encode_frame(header: FrameHeader, payload: &[u8]) -> Result<Vec<u8>> {
    if header.total_chunks < GECKO_MIN_FRAGMENT_CHUNKS as u8
        || header.total_chunks > GECKO_MAX_FRAGMENT_CHUNKS as u8
    {
        return Err(XrayError::Protocol("gecko frame invalid".into()));
    }
    if header.chunk_idx >= header.total_chunks {
        return Err(XrayError::Protocol("gecko frame invalid".into()));
    }
    let needed = GECKO_HEADER_SIZE + header.pad_len as usize + payload.len();
    let mut out = vec![0u8; needed];
    out[0] = GECKO_FLAG_FRAGMENT;
    out[1] = header.msg_id;
    out[2] = (header.chunk_idx << 4) | (header.total_chunks & 0x0f);
    out[3..5].copy_from_slice(&header.pad_len.to_be_bytes());
    let pad_start = GECKO_HEADER_SIZE;
    let pad_end = pad_start + header.pad_len as usize;
    rand::thread_rng().fill_bytes(&mut out[pad_start..pad_end]);
    out[pad_end..].copy_from_slice(payload);
    Ok(out)
}

fn decode_frame(input: &[u8]) -> Result<(FrameHeader, &[u8])> {
    if input.len() < GECKO_HEADER_SIZE {
        return Err(XrayError::Protocol("gecko frame truncated".into()));
    }
    if input[0] & GECKO_FLAG_FRAGMENT == 0 {
        return Err(XrayError::Protocol("gecko frame invalid".into()));
    }
    let header = FrameHeader {
        msg_id: input[1],
        chunk_idx: input[2] >> 4,
        total_chunks: input[2] & 0x0f,
        pad_len: u16::from_be_bytes([input[3], input[4]]),
    };
    if header.total_chunks < GECKO_MIN_FRAGMENT_CHUNKS as u8
        || header.total_chunks > GECKO_MAX_FRAGMENT_CHUNKS as u8
    {
        return Err(XrayError::Protocol("gecko frame invalid".into()));
    }
    if header.chunk_idx >= header.total_chunks {
        return Err(XrayError::Protocol("gecko frame invalid".into()));
    }
    if GECKO_HEADER_SIZE + header.pad_len as usize > input.len() {
        return Err(XrayError::Protocol("gecko frame truncated".into()));
    }
    Ok((
        header,
        &input[GECKO_HEADER_SIZE + header.pad_len as usize..],
    ))
}

struct ReassemblyEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    deadline: Instant,
}

struct GeckoConn {
    inner: Box<dyn PacketConn>,
    obfs: SalamanderObfuscator,
    min_pkt: usize,
    max_pkt: usize,
    msg_id: u32,
    reassembly: HashMap<(String, u8), ReassemblyEntry>,
    per_source: HashMap<String, usize>,
}

impl GeckoConn {
    async fn write_obfs(&mut self, data: &[u8], pkt: &UdpPacket) -> Result<()> {
        let wire = self.obfs.obfuscate(data);
        let out = UdpPacket {
            payload: bytes::Bytes::from(wire),
            source: pkt.source,
            destination: pkt.destination.clone(),
        };
        self.inner.write_packet(out).await
    }

    async fn write_fragmented(&mut self, pkt: &UdpPacket) -> Result<()> {
        let payload = &pkt.payload;
        let chunks = GECKO_MIN_FRAGMENT_CHUNKS
            + rand_intn(GECKO_MAX_FRAGMENT_CHUNKS - GECKO_MIN_FRAGMENT_CHUNKS + 1);
        let chunk_size = payload.len() / chunks;
        self.msg_id = self.msg_id.wrapping_add(1);
        let msg_id = self.msg_id as u8;
        for i in 0..chunks {
            let start = i * chunk_size;
            let end = if i < chunks - 1 {
                start + chunk_size
            } else {
                payload.len()
            };
            let chunk = &payload[start..end];
            let pad_len = self.random_pad_len(chunk.len());
            let frame = encode_frame(
                FrameHeader {
                    pad_len,
                    msg_id,
                    chunk_idx: i as u8,
                    total_chunks: chunks as u8,
                },
                chunk,
            )?;
            self.write_obfs(&frame, pkt).await?;
        }
        Ok(())
    }

    fn random_pad_len(&self, chunk_len: usize) -> u16 {
        let base = SM_SALT_LEN + GECKO_HEADER_SIZE + chunk_len;
        let lo = self.min_pkt.max(base);
        if lo > self.max_pkt {
            return 0;
        }
        (lo - base + rand_intn(self.max_pkt - lo + 1)) as u16
    }

    fn gc_expired(&mut self, now: Instant) {
        let expired: Vec<(String, u8)> = self
            .reassembly
            .iter()
            .filter(|(_, entry)| now > entry.deadline)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            self.drop_entry(&key);
        }
    }

    fn drop_entry(&mut self, key: &(String, u8)) {
        if self.reassembly.remove(key).is_some()
            && let Some(count) = self.per_source.get_mut(&key.0)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source.remove(&key.0);
            }
        }
    }

    fn evict_oldest(&mut self) {
        if let Some(key) = self
            .reassembly
            .iter()
            .min_by_key(|(_, entry)| entry.deadline)
            .map(|(key, _)| key.clone())
        {
            self.drop_entry(&key);
        }
    }

    fn accept_chunk(
        &mut self,
        addr: &str,
        header: FrameHeader,
        payload: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let key = (addr.to_string(), header.msg_id);
        if !self.reassembly.contains_key(&key) {
            if self.per_source.get(addr).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if self.reassembly.len() >= GECKO_MAX_REASSEMBLY {
                self.evict_oldest();
            }
            self.reassembly.insert(
                key.clone(),
                ReassemblyEntry {
                    chunks: vec![None; header.total_chunks as usize],
                    received: 0,
                    total: header.total_chunks,
                    deadline: now + GECKO_REASSEMBLY_TTL,
                },
            );
            *self.per_source.entry(addr.to_string()).or_insert(0) += 1;
        }
        let entry = self.reassembly.get_mut(&key)?;
        if entry.total != header.total_chunks {
            return None;
        }
        let index = header.chunk_idx as usize;
        if index >= entry.chunks.len() || entry.chunks[index].is_some() {
            return None;
        }
        entry.chunks[index] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < entry.total as usize {
            return None;
        }
        let mut out = Vec::new();
        for chunk in entry.chunks.iter().flatten() {
            out.extend_from_slice(chunk);
        }
        self.drop_entry(&key);
        Some(out)
    }
}

fn rand_intn(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut buf = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut buf);
    (u32::from_be_bytes(buf) as usize) % n
}

#[async_trait::async_trait]
impl PacketConn for GeckoConn {
    async fn read_packet(&mut self) -> Result<UdpPacket> {
        loop {
            let mut pkt = self.inner.read_packet().await?;
            let Some(plain) = self.obfs.deobfuscate(&pkt.payload) else {
                continue;
            };
            if plain.is_empty() {
                continue;
            }
            let addr = pkt
                .source
                .map(|s| s.to_string())
                .unwrap_or_else(|| pkt.destination.NetAddr());
            if plain[0] & 0x80 == 0 {
                pkt.payload = bytes::Bytes::from(plain);
                return Ok(pkt);
            }
            let (header, payload) = match decode_frame(&plain) {
                Ok(parts) => parts,
                Err(_) => continue,
            };
            let now = Instant::now();
            self.gc_expired(now);
            let payload = payload.to_vec();
            if let Some(out) = self.accept_chunk(&addr, header, &payload, now) {
                pkt.payload = bytes::Bytes::from(out);
                return Ok(pkt);
            }
        }
    }

    async fn write_packet(&mut self, pkt: UdpPacket) -> Result<()> {
        if pkt.payload.is_empty() {
            return Ok(());
        }
        if pkt.payload[0] & 0x80 != 0 {
            self.write_fragmented(&pkt).await
        } else {
            self.write_obfs(&pkt.payload, &pkt).await
        }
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
    fn blake2b_256_matches_rfc_vector() {
        let digest = blake2b_256(b"");
        assert_eq!(
            hex::encode(digest),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        let digest = blake2b_256(b"abc");
        assert_eq!(
            hex::encode(digest),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
    }

    #[test]
    fn salamander_wire_layout_and_roundtrip() {
        let obfs = SalamanderObfuscator::new(b"1234").unwrap();
        let wire = obfs.obfuscate(b"hello world");
        assert_eq!(wire.len(), SM_SALT_LEN + 11);
        // Obfuscated payload must be different from plaintext.
        assert_ne!(&wire[SM_SALT_LEN..], b"hello world");
        assert_eq!(obfs.deobfuscate(&wire).unwrap(), b"hello world");
        // Empty payload still roundtrips through the salt frame.
        let empty = obfs.obfuscate(b"");
        assert_eq!(empty.len(), SM_SALT_LEN);
        assert_eq!(obfs.deobfuscate(&empty).unwrap(), b"");
        assert!(obfs.deobfuscate(&[0u8; 4]).is_none());
    }

    #[tokio::test]
    async fn salamander_wrappers_roundtrip() {
        let (client_inner, client_inject, mut client_wire) = Mock::pair();
        let (server_inner, server_inject, mut server_wire) = Mock::pair();
        let settings = serde_json::json!({"password": "1234"});
        let mut client = WrapClient(client_inner, &settings).unwrap();
        let mut server = WrapServer(server_inner, &settings).unwrap();

        client
            .write_packet(UdpPacket {
                payload: bytes::Bytes::from_static(b"client -> server"),
                source: None,
                destination: dest(1),
            })
            .await
            .unwrap();
        let wire = client_wire.recv().await.unwrap();
        assert_eq!(wire.payload.len(), SM_SALT_LEN + 16);
        server_inject
            .send(UdpPacket {
                payload: wire.payload.clone(),
                source: Some("127.0.0.1:9".parse().unwrap()),
                destination: dest(2),
            })
            .unwrap();
        let plain = server.read_packet().await.unwrap();
        assert_eq!(&plain.payload[..], b"client -> server");

        server
            .write_packet(UdpPacket {
                payload: bytes::Bytes::from_static(b"reply"),
                source: None,
                destination: dest(1),
            })
            .await
            .unwrap();
        let wired = server_wire.recv().await.unwrap();
        assert_eq!(wired.payload.len(), SM_SALT_LEN + 5);
        client_inject
            .send(UdpPacket {
                payload: wired.payload,
                source: Some("127.0.0.1:10".parse().unwrap()),
                destination: dest(2),
            })
            .unwrap();
        let reply = client.read_packet().await.unwrap();
        assert_eq!(&reply.payload[..], b"reply");
    }

    #[tokio::test]
    async fn gecko_fragments_long_headers_and_reassembles() {
        let settings = serde_json::json!({
            "password": "1234",
            "packetSize": "512-1200"
        });
        let (client_inner, _client_inject, mut client_wire) = Mock::pair();
        let (server_inner, server_inject, _server_wire) = Mock::pair();
        let mut client = WrapClient(client_inner, &settings).unwrap();
        let mut server = WrapServer(server_inner, &settings).unwrap();

        let payload = vec![0x80u8; 3000];
        client
            .write_packet(UdpPacket {
                payload: bytes::Bytes::from(payload.clone()),
                source: None,
                destination: dest(1),
            })
            .await
            .unwrap();

        let mut frames = Vec::new();
        while let Ok(frame) = client_wire.try_recv() {
            frames.push(frame);
        }
        assert!(frames.len() >= GECKO_MIN_FRAGMENT_CHUNKS);
        assert!(frames.len() <= GECKO_MAX_FRAGMENT_CHUNKS);
        for frame in &frames {
            assert!(frame.payload.len() >= SM_SALT_LEN + GECKO_HEADER_SIZE);
        }
        for frame in frames {
            server_inject
                .send(UdpPacket {
                    payload: frame.payload,
                    source: Some("127.0.0.1:9".parse().unwrap()),
                    destination: dest(2),
                })
                .unwrap();
        }
        let pkt = tokio::time::timeout(Duration::from_secs(1), server.read_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pkt.payload[..], &payload[..]);

        // Short-header packets pass through with only obfuscation.
        client
            .write_packet(UdpPacket {
                payload: bytes::Bytes::from_static(b"short"),
                source: None,
                destination: dest(1),
            })
            .await
            .unwrap();
        let short = client_wire.try_recv().unwrap();
        server_inject
            .send(UdpPacket {
                payload: short.payload,
                source: Some("127.0.0.1:9".parse().unwrap()),
                destination: dest(2),
            })
            .unwrap();
        let pkt = server.read_packet().await.unwrap();
        assert_eq!(&pkt.payload[..], b"short");
    }

    #[test]
    fn validates_password_and_packet_size() {
        assert!(Validate(&serde_json::json!({"password": "123"})).is_err());
        assert!(Validate(&serde_json::json!({"password": "1234"})).is_ok());
        assert!(
            Validate(&serde_json::json!({"password": "1234", "packetSize": "0-1000"})).is_err()
        );
        assert!(
            Validate(&serde_json::json!({"password": "1234", "packetSize": "512-4096"})).is_err()
        );
        assert!(
            Validate(&serde_json::json!({"password": "1234", "packetSize": "512-1200"})).is_ok()
        );
    }
}
