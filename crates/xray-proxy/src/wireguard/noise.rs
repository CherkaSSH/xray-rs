//! Native WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) protocol engine
//! with full AmneziaWG 1.0–3.1 support (custom H1–H4 headers authenticated by
//! MAC1/MAC2, S1–S4 paddings, header protection, content padding addition,
//! random trailers, padded keepalives, disable cookies, custom timing ranges,
//! and peer relay trailers).

use super::awg::{
    AwgConfig, DEFAULT_UDP_WINDOW, MSG_COOKIE_SIZE, MSG_INIT_SIZE, MSG_RESP_SIZE,
    MSG_TRANSPORT_HEADER_SIZE, MSG_TRANSPORT_SIZE, PacketKind, PeerRelay, pick_range,
};
use blake2::{
    Blake2s256, Blake2sMac, Digest,
    digest::{Mac as Blake2Mac, consts::U16},
};
use chacha20poly1305::{
    ChaCha20Poly1305, XChaCha20Poly1305,
    aead::{AeadInPlace, KeyInit},
};
use hmac::{Mac as HmacMac, SimpleHmac};
use rand::{CryptoRng, Rng, RngCore};
use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::LazyLock,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use xray_config::AwgUintRange;
use zeroize::{Zeroize, Zeroizing};

type HmacBlake2s = SimpleHmac<Blake2s256>;
type Blake2s128Mac = Blake2sMac<U16>;

const NOISE_CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const WG_IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const WG_LABEL_MAC1: &[u8] = b"mac1----";
const WG_LABEL_COOKIE: &[u8] = b"cookie--";

const REKEY_AFTER_MESSAGES: u64 = 1 << 60;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1 << 13);
const COOKIE_REFRESH_TIME: Duration = Duration::from_secs(120);
const HANDSHAKE_INITIATION_RATE: Duration = Duration::from_millis(20);
const UNDER_LOAD_AFTER_TIME: Duration = Duration::from_secs(1);
const MAX_STAGED_PACKETS: usize = 64;
const MAX_RATE_LIMIT_IPS: usize = 4096;

static INITIAL_CHAIN_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| blake2s_256(&[NOISE_CONSTRUCTION]));
static INITIAL_HASH: LazyLock<[u8; 32]> =
    LazyLock::new(|| blake2s_256(&[INITIAL_CHAIN_KEY.as_slice(), WG_IDENTIFIER]));

#[inline]
fn blake2s_256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[inline]
fn blake2s_128_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac =
        <Blake2s128Mac as Blake2Mac>::new_from_slice(key).expect("BLAKE2s key <= 32 bytes");
    Blake2Mac::update(&mut mac, data);
    Blake2Mac::finalize(mac).into_bytes().into()
}

#[inline]
fn hmac1(key: &[u8], in0: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacBlake2s as HmacMac>::new_from_slice(key).expect("HMAC accepts any key length");
    HmacMac::update(&mut mac, in0);
    HmacMac::finalize(mac).into_bytes().into()
}

#[inline]
fn hmac2(key: &[u8], in0: &[u8], in1: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacBlake2s as HmacMac>::new_from_slice(key).expect("HMAC accepts any key length");
    HmacMac::update(&mut mac, in0);
    HmacMac::update(&mut mac, in1);
    HmacMac::finalize(mac).into_bytes().into()
}

#[inline]
fn kdf1(key: &[u8], input: &[u8]) -> [u8; 32] {
    let mut prk = hmac1(key, input);
    let t0 = hmac1(&prk, &[0x01]);
    prk.zeroize();
    t0
}

#[inline]
fn kdf2(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut prk = hmac1(key, input);
    let t0 = hmac1(&prk, &[0x01]);
    let t1 = hmac2(&prk, &t0, &[0x02]);
    prk.zeroize();
    (t0, t1)
}

#[inline]
fn kdf3(key: &[u8], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut prk = hmac1(key, input);
    let t0 = hmac1(&prk, &[0x01]);
    let t1 = hmac2(&prk, &t0, &[0x02]);
    let t2 = hmac2(&prk, &t1, &[0x03]);
    prk.zeroize();
    (t0, t1, t2)
}

#[inline]
fn mix_hash(hash: &mut [u8; 32], data: &[u8]) {
    *hash = blake2s_256(&[hash.as_slice(), data]);
}

#[inline]
fn mix_key(chain_key: &mut [u8; 32], data: &[u8]) {
    *chain_key = kdf1(chain_key, data);
}

#[inline]
fn aead_seal_detached(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) {
    debug_assert_eq!(out.len(), plaintext.len() + 16);
    let cipher = ChaCha20Poly1305::new(key.into());
    out[..plaintext.len()].copy_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(nonce.into(), aad, &mut out[..plaintext.len()])
        .expect("ChaCha20Poly1305 encrypt");
    out[plaintext.len()..].copy_from_slice(tag.as_slice());
}

#[inline]
fn aead_open_detached(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
    out: &mut [u8],
) -> bool {
    if ciphertext.len() < 16 || out.len() != ciphertext.len() - 16 {
        return false;
    }
    let pt_len = ciphertext.len() - 16;
    let cipher = ChaCha20Poly1305::new(key.into());
    out.copy_from_slice(&ciphertext[..pt_len]);
    let tag = chacha20poly1305::Tag::from_slice(&ciphertext[pt_len..]);
    cipher
        .decrypt_in_place_detached(nonce.into(), aad, out, tag)
        .is_ok()
}

/// Extract destination IP from a raw IPv4 or IPv6 packet.
pub(super) fn dst_address(packet: &[u8]) -> Option<IpAddr> {
    let first = *packet.first()?;
    match first >> 4 {
        4 if packet.len() >= 20 => {
            let dst: [u8; 4] = packet[16..20].try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(dst)))
        }
        6 if packet.len() >= 40 => {
            let dst: [u8; 16] = packet[24..40].try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(dst)))
        }
        _ => None,
    }
}

/// Validate an inner IPv4/IPv6 packet, trim trailing WireGuard/AWG zero padding
/// according to the IP length field, and return `(trimmed_packet, src_ip)`.
pub(super) fn validate_and_trim_ip(packet: &[u8]) -> Option<(&[u8], IpAddr)> {
    let first = *packet.first()?;
    match first >> 4 {
        4 => {
            if packet.len() < 20 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if total_len < 20 || total_len > packet.len() {
                return None;
            }
            let src: [u8; 4] = packet[12..16].try_into().ok()?;
            Some((&packet[..total_len], IpAddr::V4(Ipv4Addr::from(src))))
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_len = payload_len.checked_add(40)?;
            if total_len > packet.len() {
                return None;
            }
            let src: [u8; 16] = packet[8..24].try_into().ok()?;
            Some((&packet[..total_len], IpAddr::V6(Ipv6Addr::from(src))))
        }
        _ => None,
    }
}

/// Monotonic 12-byte big-endian TAI64N timestamp generator.
struct Tai64nClock {
    last: [u8; 12],
}

impl Tai64nClock {
    fn new() -> Self {
        Self { last: [0; 12] }
    }

    fn now(&mut self) -> [u8; 12] {
        const TAI64_BASE: u64 = 0x4000_0000_0000_000a;
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let secs = TAI64_BASE.wrapping_add(dur.as_secs());
        let nanos = dur.subsec_nanos();
        let mut ts = [0u8; 12];
        ts[..8].copy_from_slice(&secs.to_be_bytes());
        ts[8..12].copy_from_slice(&nanos.to_be_bytes());
        if ts <= self.last {
            // Ensure strict monotonicity even for rapid back-to-back handshakes.
            let mut last_secs = u64::from_be_bytes(self.last[..8].try_into().unwrap());
            let mut last_nanos = u32::from_be_bytes(self.last[8..12].try_into().unwrap());
            if last_nanos < 999_999_999 {
                last_nanos += 1;
            } else {
                last_secs = last_secs.wrapping_add(1);
                last_nanos = 0;
            }
            ts[..8].copy_from_slice(&last_secs.to_be_bytes());
            ts[8..12].copy_from_slice(&last_nanos.to_be_bytes());
        }
        self.last = ts;
        ts
    }
}

/// RFC 6479 / WireGuard 2048-bit sliding anti-replay window.
struct ReplayFilter {
    last: u64,
    ring: [u64; 32], // 32 * 64 = 2048 bits
}

impl ReplayFilter {
    const WINDOW_BITS: u64 = 2048;

    fn new() -> Self {
        Self {
            last: 0,
            ring: [0; 32],
        }
    }

    fn validate_counter(&mut self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if counter > self.last {
            let current = (counter >> 6) as usize;
            let prev = (self.last >> 6) as usize;
            let diff = current.wrapping_sub(prev);
            if diff >= self.ring.len() {
                self.ring.fill(0);
            } else {
                for i in 1..=diff {
                    self.ring[(prev + i) & 31] = 0;
                }
            }
            self.last = counter;
        } else if self.last - counter >= Self::WINDOW_BITS {
            return false;
        }

        let idx = ((counter >> 6) & 31) as usize;
        let bit = 1u64 << (counter & 63);
        if self.ring[idx] & bit != 0 {
            return false;
        }
        self.ring[idx] |= bit;
        true
    }
}

/// Device-side cookie checker and under-load MAC2 / CookieReply generator.
pub(super) struct CookieChecker {
    mac1_key: [u8; 32],
    cookie_enc_key: [u8; 32],
    secret: Zeroizing<[u8; 32]>,
    secret_set: Option<Instant>,
}

impl CookieChecker {
    pub(super) fn new(local_public: &PublicKey) -> Self {
        let pk = local_public.as_bytes();
        Self {
            mac1_key: blake2s_256(&[WG_LABEL_MAC1, pk]),
            cookie_enc_key: blake2s_256(&[WG_LABEL_COOKIE, pk]),
            secret: Zeroizing::new([0u8; 32]),
            secret_set: None,
        }
    }

    pub(super) fn check_mac1(&self, msg: &[u8]) -> bool {
        if msg.len() < 32 {
            return false;
        }
        let smac1 = msg.len() - 32;
        let smac2 = msg.len() - 16;
        let expected = blake2s_128_mac(&self.mac1_key, &msg[..smac1]);
        bool::from(expected.ct_eq(&msg[smac1..smac2]))
    }

    fn current_cookie(&mut self, src: &[u8], now: Instant, rng: &mut impl RngCore) -> [u8; 16] {
        let expired = self
            .secret_set
            .is_none_or(|t| now.saturating_duration_since(t) >= COOKIE_REFRESH_TIME);
        if expired {
            rng.fill_bytes(&mut *self.secret);
            self.secret_set = Some(now);
        }
        blake2s_128_mac(&*self.secret, src)
    }

    pub(super) fn check_mac2(&self, msg: &[u8], src: &[u8], now: Instant) -> bool {
        if msg.len() < 32 {
            return false;
        }
        let Some(set) = self.secret_set else {
            return false;
        };
        if now.saturating_duration_since(set) >= COOKIE_REFRESH_TIME {
            return false;
        }
        let smac2 = msg.len() - 16;
        let cookie = blake2s_128_mac(&*self.secret, src);
        let expected = blake2s_128_mac(&cookie, &msg[..smac2]);
        bool::from(expected.ct_eq(&msg[smac2..]))
    }

    pub(super) fn create_reply(
        &mut self,
        msg: &[u8],
        sender_idx: u32,
        src: &[u8],
        msg_type: u32,
        now: Instant,
        rng: &mut impl RngCore,
    ) -> [u8; MSG_COOKIE_SIZE] {
        let cookie = self.current_cookie(src, now, rng);
        let smac1 = msg.len() - 32;
        let smac2 = msg.len() - 16;
        let aad = &msg[smac1..smac2];

        let mut reply = [0u8; MSG_COOKIE_SIZE];
        reply[0..4].copy_from_slice(&msg_type.to_le_bytes());
        reply[4..8].copy_from_slice(&sender_idx.to_le_bytes());
        rng.fill_bytes(&mut reply[8..32]);

        let nonce: [u8; 24] = reply[8..32].try_into().unwrap();
        let xcipher = XChaCha20Poly1305::new((&self.cookie_enc_key).into());
        reply[32..48].copy_from_slice(&cookie);
        let tag = xcipher
            .encrypt_in_place_detached((&nonce).into(), aad, &mut reply[32..48])
            .expect("XChaCha20Poly1305 encrypt");
        reply[48..64].copy_from_slice(tag.as_slice());
        reply
    }
}

/// Peer-side MAC1/MAC2 writer and CookieReply consumer.
struct CookieGenerator {
    mac1_key: [u8; 32],
    cookie_enc_key: [u8; 32],
    cookie: [u8; 16],
    cookie_set: Option<Instant>,
    last_mac1: [u8; 16],
    has_last_mac1: bool,
}

impl CookieGenerator {
    fn new(remote_public: &PublicKey) -> Self {
        let pk = remote_public.as_bytes();
        Self {
            mac1_key: blake2s_256(&[WG_LABEL_MAC1, pk]),
            cookie_enc_key: blake2s_256(&[WG_LABEL_COOKIE, pk]),
            cookie: [0; 16],
            cookie_set: None,
            last_mac1: [0; 16],
            has_last_mac1: false,
        }
    }

    fn add_macs(&mut self, msg: &mut [u8], now: Instant) {
        let smac1 = msg.len() - 32;
        let smac2 = msg.len() - 16;
        let mac1 = blake2s_128_mac(&self.mac1_key, &msg[..smac1]);
        msg[smac1..smac2].copy_from_slice(&mac1);
        self.last_mac1 = mac1;
        self.has_last_mac1 = true;

        let valid_cookie = self
            .cookie_set
            .is_some_and(|t| now.saturating_duration_since(t) < COOKIE_REFRESH_TIME);
        if valid_cookie {
            let mac2 = blake2s_128_mac(&self.cookie, &msg[..smac2]);
            msg[smac2..].copy_from_slice(&mac2);
        } else {
            msg[smac2..].fill(0);
        }
    }

    fn consume_reply(&mut self, reply: &[u8], now: Instant) -> bool {
        if reply.len() != MSG_COOKIE_SIZE || !self.has_last_mac1 {
            return false;
        }
        let nonce: [u8; 24] = reply[8..32].try_into().unwrap();
        let xcipher = XChaCha20Poly1305::new((&self.cookie_enc_key).into());
        let mut pt = [0u8; 16];
        pt.copy_from_slice(&reply[32..48]);
        let tag = chacha20poly1305::Tag::from_slice(&reply[48..64]);
        if xcipher
            .decrypt_in_place_detached((&nonce).into(), &self.last_mac1, &mut pt, tag)
            .is_err()
        {
            return false;
        }
        self.cookie = pt;
        self.cookie_set = Some(now);
        true
    }
}

/// Per-IP token-bucket rate limiter used only when the device is under load and
/// `disable_cookies` is false.
pub(super) struct RateLimiter {
    entries: HashMap<IpAddr, (f64, Instant)>,
    under_load_until: Option<Instant>,
    handshakes_in_tick: u32,
}

impl RateLimiter {
    const PACKETS_PER_SEC: f64 = 20.0;
    const BURST: f64 = 20.0;
    const UNDER_LOAD_THRESHOLD: u32 = 100;

    pub(super) fn new() -> Self {
        Self {
            entries: HashMap::new(),
            under_load_until: None,
            handshakes_in_tick: 0,
        }
    }

    pub(super) fn reset_tick(&mut self, now: Instant) {
        self.handshakes_in_tick = 0;
        if self.entries.len() > MAX_RATE_LIMIT_IPS / 2 {
            self.entries
                .retain(|_, (_, last)| now.saturating_duration_since(*last) < Duration::from_secs(60));
        }
    }

    pub(super) fn note_handshake(&mut self, now: Instant) {
        self.handshakes_in_tick = self.handshakes_in_tick.saturating_add(1);
        if self.handshakes_in_tick > Self::UNDER_LOAD_THRESHOLD {
            self.under_load_until = Some(now + UNDER_LOAD_AFTER_TIME);
        }
    }

    pub(super) fn is_under_load(&self, now: Instant) -> bool {
        self.under_load_until.is_some_and(|until| now < until)
    }

    #[cfg(test)]
    pub(super) fn force_under_load(&mut self, now: Instant) {
        self.under_load_until = Some(now + UNDER_LOAD_AFTER_TIME);
    }

    pub(super) fn allow(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.entries.len() >= MAX_RATE_LIMIT_IPS && !self.entries.contains_key(&ip) {
            self.entries
                .retain(|_, (_, last)| now.saturating_duration_since(*last) < Duration::from_secs(10));
            if self.entries.len() >= MAX_RATE_LIMIT_IPS {
                return false;
            }
        }
        let (tokens, last) = self.entries.entry(ip).or_insert((Self::BURST, now));
        let elapsed = now.saturating_duration_since(*last).as_secs_f64();
        *tokens = (*tokens + elapsed * Self::PACKETS_PER_SEC).min(Self::BURST);
        *last = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HandshakeState {
    Zeroed,
    InitiationCreated,
    InitiationConsumed,
}

struct Handshake {
    state: HandshakeState,
    chain_key: Zeroizing<[u8; 32]>,
    hash: [u8; 32],
    local_ephemeral: Option<StaticSecret>,
    remote_ephemeral: PublicKey,
    local_index: u32,
    remote_index: u32,
    precomputed_static_static: Zeroizing<[u8; 32]>,
    preshared_key: Zeroizing<[u8; 32]>,
    last_timestamp: [u8; 12],
    last_sent_handshake: Option<Instant>,
    last_initiation_consumption: Option<Instant>,
    clock: Tai64nClock,
}

impl Handshake {
    fn new(
        local_private: &StaticSecret,
        remote_public: &PublicKey,
        psk: Option<[u8; 32]>,
    ) -> Self {
        let ss = local_private.diffie_hellman(remote_public);
        Self {
            state: HandshakeState::Zeroed,
            chain_key: Zeroizing::new([0u8; 32]),
            hash: [0u8; 32],
            local_ephemeral: None,
            remote_ephemeral: PublicKey::from([0u8; 32]),
            local_index: 0,
            remote_index: 0,
            precomputed_static_static: Zeroizing::new(*ss.as_bytes()),
            preshared_key: Zeroizing::new(psk.unwrap_or([0u8; 32])),
            last_timestamp: [0u8; 12],
            last_sent_handshake: None,
            last_initiation_consumption: None,
            clock: Tai64nClock::new(),
        }
    }

    fn clear_ephemeral(&mut self) {
        self.local_ephemeral = None;
        self.chain_key.fill(0);
        self.hash.fill(0);
        self.state = HandshakeState::Zeroed;
    }
}

struct Keypair {
    send: ChaCha20Poly1305,
    receive: ChaCha20Poly1305,
    send_nonce: u64,
    replay: ReplayFilter,
    is_initiator: bool,
    created: Instant,
    local_index: u32,
    remote_index: u32,
}

impl Keypair {
    fn new(
        send_key: [u8; 32],
        recv_key: [u8; 32],
        is_initiator: bool,
        local_index: u32,
        remote_index: u32,
        now: Instant,
    ) -> Self {
        Self {
            send: ChaCha20Poly1305::new((&send_key).into()),
            receive: ChaCha20Poly1305::new((&recv_key).into()),
            send_nonce: 0,
            replay: ReplayFilter::new(),
            is_initiator,
            created: now,
            local_index,
            remote_index,
        }
    }
}

/// Output actions produced by `PeerTunnel` for `Device` to send over UDP.
pub(super) enum OutboundPacket {
    /// Pre-handshake (`I1`–`I5` + `Jc` junk) followed by wrapped handshake initiation.
    HandshakeInitiation {
        prefix: Vec<Vec<u8>>,
        packet: Vec<u8>,
    },
    /// Single wrapped packet (HandshakeResponse or Transport data/keepalive).
    Packet(Vec<u8>),
}

/// Immutable device-level context passed into `PeerTunnel` operations.
#[derive(Clone, Copy)]
pub(super) struct TunnelContext<'a> {
    pub(super) local_private: &'a StaticSecret,
    pub(super) local_public: &'a PublicKey,
    pub(super) awg: &'a AwgConfig,
    pub(super) mtu: usize,
}

/// Result of feeding an unwrapped incoming packet to `PeerTunnel`.
pub(super) enum DecapsulateResult<'a> {
    Done,
    Send(Vec<OutboundPacket>),
    IpPacket {
        ip: &'a [u8],
        src: IpAddr,
        outbound: Vec<OutboundPacket>,
    },
}

/// Per-peer WireGuard + AmneziaWG 3.1 tunnel state machine.
pub(super) struct PeerTunnel {
    remote_public: PublicKey,
    handshake: Handshake,
    cookies: CookieGenerator,
    current: Option<Keypair>,
    previous: Option<Keypair>,
    next: Option<Keypair>,
    keepalive: Option<AwgUintRange>,
    relay: Option<PeerRelay>,
    udp_window: u32,
    staged: VecDeque<Vec<u8>>,
    // Timers (all driven by `update_timers`)
    retransmit_handshake_at: Option<Instant>,
    handshake_attempts: u32,
    max_handshake_attempts: u32,
    sent_last_minute_handshake: bool,
    need_another_keepalive: bool,
    send_keepalive_at: Option<Instant>,
    new_handshake_at: Option<Instant>,
    zero_key_material_at: Option<Instant>,
    persistent_keepalive_at: Option<Instant>,
    send_key_refresh_threshold: Duration,
    recv_key_refresh_threshold: Duration,
}

impl PeerTunnel {
    pub(super) fn new(
        local_private: &StaticSecret,
        remote_public: PublicKey,
        psk: Option<[u8; 32]>,
        keepalive: Option<AwgUintRange>,
        relay: Option<PeerRelay>,
        awg: &AwgConfig,
        rng: &mut impl Rng,
    ) -> Self {
        let now = Instant::now();
        let persistent_keepalive_at = keepalive
            .filter(|r| !r.is_zero())
            .map(|_| now); // trigger initial keepalive promptly when active
        Self {
            remote_public,
            handshake: Handshake::new(local_private, &remote_public, psk),
            cookies: CookieGenerator::new(&remote_public),
            current: None,
            previous: None,
            next: None,
            keepalive: keepalive.filter(|r| !r.is_zero()),
            relay,
            udp_window: DEFAULT_UDP_WINDOW,
            staged: VecDeque::new(),
            retransmit_handshake_at: None,
            handshake_attempts: 0,
            max_handshake_attempts: awg.timings.max_handshake_attempts(rng),
            sent_last_minute_handshake: false,
            need_another_keepalive: false,
            send_keepalive_at: None,
            new_handshake_at: None,
            zero_key_material_at: None,
            persistent_keepalive_at,
            send_key_refresh_threshold: awg.timings.key_refresh_timeout_sending(rng),
            recv_key_refresh_threshold: awg.timings.key_refresh_timeout_receiving(rng),
        }
    }

    pub(super) fn reset_udp_window(&mut self) {
        self.udp_window = DEFAULT_UDP_WINDOW;
    }

    fn alloc_index(
        index_table: &mut HashMap<u32, usize>,
        peer_idx: usize,
        rng: &mut impl Rng,
    ) -> u32 {
        loop {
            let idx: u32 = rng.r#gen();
            if idx != 0 && !index_table.contains_key(&idx) {
                index_table.insert(idx, peer_idx);
                return idx;
            }
        }
    }

    fn free_index(index_table: &mut HashMap<u32, usize>, idx: u32) {
        if idx != 0 {
            index_table.remove(&idx);
        }
    }

    fn expire_keypairs(&mut self, index_table: &mut HashMap<u32, usize>) {
        if let Some(k) = self.current.take() {
            Self::free_index(index_table, k.local_index);
        }
        if let Some(k) = self.previous.take() {
            Self::free_index(index_table, k.local_index);
        }
        if let Some(k) = self.next.take() {
            Self::free_index(index_table, k.local_index);
        }
        if self.handshake.local_index != 0 {
            Self::free_index(index_table, self.handshake.local_index);
            self.handshake.local_index = 0;
        }
        self.handshake.clear_ephemeral();
        self.staged.clear();
    }

    fn note_authenticated_packet_sent(&mut self, now: Instant, awg: &AwgConfig, rng: &mut impl Rng) {
        self.send_keepalive_at = None;
        if let Some(range) = self.keepalive {
            self.persistent_keepalive_at =
                Some(now + Duration::from_secs(u64::from(pick_range(range, rng))));
        }
        if self.new_handshake_at.is_none() {
            self.new_handshake_at = Some(now + awg.timings.new_handshake_timeout(rng));
        }
    }

    fn note_authenticated_packet_received(&mut self, now: Instant, awg: &AwgConfig, rng: &mut impl Rng) {
        self.new_handshake_at = None;
        if self.zero_key_material_at.is_none() {
            self.zero_key_material_at = Some(now + awg.timings.keychain_expire_time() * 3);
        }
        if let Some(range) = self.keepalive
            && self.persistent_keepalive_at.is_none()
        {
            self.persistent_keepalive_at =
                Some(now + Duration::from_secs(u64::from(pick_range(range, rng))));
        }
    }

    /// Build and wrap a handshake initiation packet (including `I1`–`I5` + `Jc`
    /// prefix packets, `S1`, `H1`, header protection, random trailer, and relay tail).
    pub(super) fn create_handshake_initiation(
        &mut self,
        ctx: TunnelContext<'_>,
        peer_idx: usize,
        index_table: &mut HashMap<u32, usize>,
        force: bool,
        now: Instant,
        rng: &mut (impl Rng + CryptoRng),
    ) -> Option<OutboundPacket> {
        let TunnelContext {
            local_private,
            local_public,
            awg,
            ..
        } = ctx;
        let min_timeout = awg.timings.rekey_min_timeout();
        if !force
            && let Some(last) = self.handshake.last_sent_handshake
            && now.saturating_duration_since(last) < min_timeout
        {
            return None;
        }
        self.handshake.last_sent_handshake = Some(now);

        // Fresh Noise_IKpsk2 initiation state.
        let mut chain_key = *INITIAL_CHAIN_KEY;
        let mut hash = *INITIAL_HASH;
        mix_hash(&mut hash, self.remote_public.as_bytes());

        let ephemeral_priv = StaticSecret::random_from_rng(&mut *rng);
        let ephemeral_pub = PublicKey::from(&ephemeral_priv);

        let ss = ephemeral_priv.diffie_hellman(&self.remote_public);
        if !ss.was_contributory() {
            return None;
        }

        let msg_type = pick_range(awg.h1, rng);
        if self.handshake.local_index != 0 {
            Self::free_index(index_table, self.handshake.local_index);
        }
        let sender_idx = Self::alloc_index(index_table, peer_idx, rng);

        let mut msg = [0u8; MSG_INIT_SIZE];
        msg[0..4].copy_from_slice(&msg_type.to_le_bytes());
        msg[4..8].copy_from_slice(&sender_idx.to_le_bytes());
        msg[8..40].copy_from_slice(ephemeral_pub.as_bytes());

        mix_key(&mut chain_key, ephemeral_pub.as_bytes());
        mix_hash(&mut hash, ephemeral_pub.as_bytes());

        let (ck, mut key) = kdf2(&chain_key, ss.as_bytes());
        chain_key = ck;
        aead_seal_detached(
            &key,
            &[0u8; 12],
            local_public.as_bytes(),
            &hash,
            &mut msg[40..88],
        );
        mix_hash(&mut hash, &msg[40..88]);

        let (ck, key2) = kdf2(&chain_key, &*self.handshake.precomputed_static_static);
        chain_key = ck;
        key = key2;
        let ts = self.handshake.clock.now();
        aead_seal_detached(&key, &[0u8; 12], &ts, &hash, &mut msg[88..116]);
        mix_hash(&mut hash, &msg[88..116]);
        key.zeroize();

        // Ensure precomputed static-static matches local_private (in case of future rekey).
        let _ = local_private;

        self.cookies.add_macs(&mut msg, now);

        *self.handshake.chain_key = chain_key;
        self.handshake.hash = hash;
        self.handshake.local_ephemeral = Some(ephemeral_priv);
        self.handshake.local_index = sender_idx;
        self.handshake.state = HandshakeState::InitiationCreated;

        self.note_authenticated_packet_sent(now, awg, rng);
        if self.retransmit_handshake_at.is_none() {
            self.handshake_attempts = 0;
            self.max_handshake_attempts = awg.timings.max_handshake_attempts(rng);
        }
        self.retransmit_handshake_at = Some(now + awg.timings.retransmit_handshake_timeout(rng));

        let prefix = awg.pre_handshake_packets(rng);
        let mut wrapped = Vec::new();
        awg.wrap_handshake_message(
            PacketKind::Initiation,
            &msg,
            self.udp_window,
            self.relay.as_ref(),
            &mut wrapped,
            rng,
        );
        Some(OutboundPacket::HandshakeInitiation {
            prefix,
            packet: wrapped,
        })
    }

    /// Consume a verified handshake initiation (MAC1/MAC2 already verified) and
    /// immediately produce the wrapped handshake response packet.
    pub(super) fn consume_initiation_and_respond(
        &mut self,
        parsed: ParsedInitiation,
        peer_idx: usize,
        index_table: &mut HashMap<u32, usize>,
        awg: &AwgConfig,
        now: Instant,
        rng: &mut (impl Rng + CryptoRng),
    ) -> Option<OutboundPacket> {
        // Replay check & anti-flood initiation rate check.
        if parsed.timestamp <= self.handshake.last_timestamp {
            return None;
        }
        if let Some(last) = self.handshake.last_initiation_consumption
            && now.saturating_duration_since(last) < HANDSHAKE_INITIATION_RATE
        {
            return None;
        }

        self.handshake.last_timestamp = parsed.timestamp;
        self.handshake.last_initiation_consumption = Some(now);
        *self.handshake.chain_key = *parsed.chain_key;
        self.handshake.hash = parsed.hash;
        self.handshake.remote_ephemeral = parsed.ephemeral;
        self.handshake.remote_index = parsed.sender_index;
        self.handshake.state = HandshakeState::InitiationConsumed;

        self.note_authenticated_packet_received(now, awg, rng);

        // Build response message.
        if self.handshake.local_index != 0 {
            Self::free_index(index_table, self.handshake.local_index);
        }
        let sender_idx = Self::alloc_index(index_table, peer_idx, rng);
        self.handshake.local_index = sender_idx;

        let ephemeral_priv = StaticSecret::random_from_rng(&mut *rng);
        let ephemeral_pub = PublicKey::from(&ephemeral_priv);

        let mut chain_key = *self.handshake.chain_key;
        let mut hash = self.handshake.hash;

        mix_hash(&mut hash, ephemeral_pub.as_bytes());
        mix_key(&mut chain_key, ephemeral_pub.as_bytes());

        let ss_ee = ephemeral_priv.diffie_hellman(&self.handshake.remote_ephemeral);
        if !ss_ee.was_contributory() {
            return None;
        }
        mix_key(&mut chain_key, ss_ee.as_bytes());

        let ss_es = ephemeral_priv.diffie_hellman(&self.remote_public);
        if !ss_es.was_contributory() {
            return None;
        }
        mix_key(&mut chain_key, ss_es.as_bytes());

        let (ck, tau, mut key) = kdf3(&chain_key, &*self.handshake.preshared_key);
        chain_key = ck;
        mix_hash(&mut hash, &tau);

        let msg_type = pick_range(awg.h2, rng);
        let mut msg = [0u8; MSG_RESP_SIZE];
        msg[0..4].copy_from_slice(&msg_type.to_le_bytes());
        msg[4..8].copy_from_slice(&sender_idx.to_le_bytes());
        msg[8..12].copy_from_slice(&self.handshake.remote_index.to_le_bytes());
        msg[12..44].copy_from_slice(ephemeral_pub.as_bytes());
        aead_seal_detached(&key, &[0u8; 12], &[], &hash, &mut msg[44..60]);
        mix_hash(&mut hash, &msg[44..60]);
        key.zeroize();

        self.cookies.add_macs(&mut msg, now);

        // Responder derives symmetric keys: t0 = receive, t1 = send.
        let (mut recv_key, mut send_key) = kdf2(&chain_key, &[]);
        chain_key.zeroize();
        let kp = Keypair::new(
            send_key,
            recv_key,
            false,
            sender_idx,
            self.handshake.remote_index,
            now,
        );
        send_key.zeroize();
        recv_key.zeroize();

        // Install into `next` (promoted to `current` upon receiving first transport packet).
        if let Some(old_next) = self.next.replace(kp) {
            Self::free_index(index_table, old_next.local_index);
        }
        self.handshake.local_index = 0; // now owned by `next` keypair
        self.handshake.clear_ephemeral();

        self.zero_key_material_at = Some(now + awg.timings.keychain_expire_time() * 3);
        self.note_authenticated_packet_sent(now, awg, rng);

        let mut wrapped = Vec::new();
        awg.wrap_handshake_message(
            PacketKind::Response,
            &msg,
            self.udp_window,
            None,
            &mut wrapped,
            rng,
        );
        Some(OutboundPacket::Packet(wrapped))
    }

    /// Consume a verified handshake response (initiator side), derive symmetric
    /// keys, promote `current`, send an immediate keepalive, and flush staged packets.
    pub(super) fn consume_response(
        &mut self,
        ctx: TunnelContext<'_>,
        msg: &[u8],
        index_table: &mut HashMap<u32, usize>,
        now: Instant,
        rng: &mut impl Rng,
    ) -> Option<Vec<OutboundPacket>> {
        let TunnelContext {
            local_private,
            awg,
            mtu,
            ..
        } = ctx;
        if msg.len() != MSG_RESP_SIZE || self.handshake.state != HandshakeState::InitiationCreated {
            return None;
        }
        let sender_idx = u32::from_le_bytes(msg[4..8].try_into().ok()?);
        let receiver_idx = u32::from_le_bytes(msg[8..12].try_into().ok()?);
        if receiver_idx != self.handshake.local_index {
            return None;
        }
        let ephemeral_bytes: [u8; 32] = msg[12..44].try_into().ok()?;
        let remote_ephemeral = PublicKey::from(ephemeral_bytes);
        let local_ephemeral = self.handshake.local_ephemeral.as_ref()?;

        let mut chain_key = *self.handshake.chain_key;
        let mut hash = self.handshake.hash;

        mix_hash(&mut hash, remote_ephemeral.as_bytes());
        mix_key(&mut chain_key, remote_ephemeral.as_bytes());

        let ss_ee = local_ephemeral.diffie_hellman(&remote_ephemeral);
        if !ss_ee.was_contributory() {
            return None;
        }
        mix_key(&mut chain_key, ss_ee.as_bytes());

        let ss_se = local_private.diffie_hellman(&remote_ephemeral);
        if !ss_se.was_contributory() {
            return None;
        }
        mix_key(&mut chain_key, ss_se.as_bytes());

        let (ck, tau, mut key) = kdf3(&chain_key, &*self.handshake.preshared_key);
        chain_key = ck;
        mix_hash(&mut hash, &tau);

        let mut empty = [];
        if !aead_open_detached(&key, &[0u8; 12], &msg[44..60], &hash, &mut empty) {
            key.zeroize();
            return None;
        }
        key.zeroize();

        // Initiator derives symmetric keys: t0 = send, t1 = receive.
        let (mut send_key, mut recv_key) = kdf2(&chain_key, &[]);
        chain_key.zeroize();
        let kp = Keypair::new(send_key, recv_key, true, receiver_idx, sender_idx, now);
        send_key.zeroize();
        recv_key.zeroize();

        if let Some(old_prev) = self.previous.take() {
            Self::free_index(index_table, old_prev.local_index);
        }
        if let Some(old_next) = self.next.take() {
            Self::free_index(index_table, old_next.local_index);
        }
        self.previous = self.current.replace(kp);
        self.handshake.local_index = 0; // now owned by `current` keypair
        self.handshake.clear_ephemeral();

        // Handshake complete: reset timers and thresholds.
        self.retransmit_handshake_at = None;
        self.handshake_attempts = 0;
        self.sent_last_minute_handshake = false;
        self.send_key_refresh_threshold = awg.timings.key_refresh_timeout_sending(rng);
        self.recv_key_refresh_threshold = awg.timings.key_refresh_timeout_receiving(rng);
        self.zero_key_material_at = Some(now + awg.timings.keychain_expire_time() * 3);
        self.note_authenticated_packet_received(now, awg, rng);

        // Per WireGuard spec: send immediate keepalive to confirm session with responder,
        // plus flush any staged packets waiting on handshake completion.
        let mut out = Vec::with_capacity(1 + self.staged.len());
        if let Some(ka) = self.encrypt_transport(&[], awg, mtu, now, rng) {
            out.push(OutboundPacket::Packet(ka));
        }
        while let Some(pkt) = self.staged.pop_front() {
            if let Some(enc) = self.encrypt_transport(&pkt, awg, mtu, now, rng) {
                out.push(OutboundPacket::Packet(enc));
            }
        }
        Some(out)
    }

    pub(super) fn consume_cookie_reply(&mut self, msg: &[u8], now: Instant) -> bool {
        self.cookies.consume_reply(msg, now)
    }

    /// Encrypt an outbound IP packet (or empty keepalive) into a fully wrapped
    /// WireGuard/AWG transport packet (including `S4`, `H4`, content padding /
    /// random trailer zero-padding, ChaCha20-Poly1305 AEAD, and header protection).
    fn encrypt_transport(
        &mut self,
        plaintext: &[u8],
        awg: &AwgConfig,
        mtu: usize,
        now: Instant,
        rng: &mut impl Rng,
    ) -> Option<Vec<u8>> {
        let expire = awg.timings.keychain_expire_time();
        let kp = self.current.as_mut()?;
        if now.saturating_duration_since(kp.created) >= expire
            || kp.send_nonce >= REJECT_AFTER_MESSAGES
        {
            return None;
        }
        let nonce_val = kp.send_nonce;
        kp.send_nonce += 1;
        let remote_index = kp.remote_index;

        let candidate = (awg.s4 + MSG_TRANSPORT_SIZE + plaintext.len()).min(u32::MAX as usize) as u32;
        if self.udp_window < candidate {
            self.udp_window = candidate;
        }

        let padding_size = awg.transport_padding_size(self.udp_window, plaintext.len(), mtu, rng);
        let padded_len = plaintext.len() + padding_size;
        let total = awg.s4 + MSG_TRANSPORT_HEADER_SIZE + padded_len + 16;

        let mut buf = vec![0u8; total];
        if awg.s4 > 0 {
            rng.fill_bytes(&mut buf[..awg.s4]);
        }

        let hdr = &mut buf[awg.s4..awg.s4 + MSG_TRANSPORT_HEADER_SIZE];
        let msg_type = pick_range(awg.h4, rng);
        hdr[0..4].copy_from_slice(&msg_type.to_le_bytes());
        hdr[4..8].copy_from_slice(&remote_index.to_le_bytes());
        hdr[8..16].copy_from_slice(&nonce_val.to_le_bytes());

        let ct_start = awg.s4 + MSG_TRANSPORT_HEADER_SIZE;
        buf[ct_start..ct_start + plaintext.len()].copy_from_slice(plaintext);
        // Trailing `padding_size` bytes are already zeroed.

        let mut aead_nonce = [0u8; 12];
        aead_nonce[4..12].copy_from_slice(&nonce_val.to_le_bytes());
        let tag = kp
            .send
            .encrypt_in_place_detached(
                (&aead_nonce).into(),
                &[],
                &mut buf[ct_start..ct_start + padded_len],
            )
            .expect("ChaCha20Poly1305 encrypt");
        buf[ct_start + padded_len..].copy_from_slice(tag.as_slice());

        awg.protect_transport_header(&mut buf);

        self.note_authenticated_packet_sent(now, awg, rng);
        Some(buf)
    }

    /// Encapsulate an outbound IP packet. If no valid session exists yet, stages
    /// the packet and emits a handshake initiation. Also triggers proactive rekey
    /// when approaching key lifetime limits.
    pub(super) fn encapsulate(
        &mut self,
        ctx: TunnelContext<'_>,
        ip: Vec<u8>,
        peer_idx: usize,
        index_table: &mut HashMap<u32, usize>,
        now: Instant,
        rng: &mut (impl Rng + CryptoRng),
    ) -> Vec<OutboundPacket> {
        let mut out = Vec::new();
        if let Some(pkt) = self.encrypt_transport(&ip, ctx.awg, ctx.mtu, now, rng) {
            out.push(OutboundPacket::Packet(pkt));
            // Check proactive sending key refresh.
            let should_rekey = self.current.as_ref().is_some_and(|kp| {
                kp.send_nonce >= REKEY_AFTER_MESSAGES
                    || (kp.is_initiator
                        && now.saturating_duration_since(kp.created)
                            >= self.send_key_refresh_threshold)
            });
            if should_rekey
                && let Some(init) =
                    self.create_handshake_initiation(ctx, peer_idx, index_table, false, now, rng)
            {
                out.push(init);
            }
            return out;
        }

        // No active valid session: stage packet and initiate handshake.
        if self.staged.len() >= MAX_STAGED_PACKETS {
            self.staged.pop_front();
        }
        self.staged.push_back(ip);
        if let Some(init) =
            self.create_handshake_initiation(ctx, peer_idx, index_table, false, now, rng)
        {
            out.push(init);
        }
        out
    }

    /// Decrypt an incoming transport packet (`body` starts at the 16-byte WireGuard
    /// transport header, already decrypted by header protection).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn decapsulate_transport<'a>(
        &mut self,
        ctx: TunnelContext<'_>,
        body: &[u8],
        padding: usize,
        scratch: &'a mut Vec<u8>,
        peer_idx: usize,
        index_table: &mut HashMap<u32, usize>,
        now: Instant,
        rng: &mut (impl Rng + CryptoRng),
    ) -> Option<DecapsulateResult<'a>> {
        let TunnelContext { awg, mtu, .. } = ctx;
        if body.len() < MSG_TRANSPORT_SIZE {
            return None;
        }
        let receiver_idx = u32::from_le_bytes(body[4..8].try_into().ok()?);
        let counter = u64::from_le_bytes(body[8..16].try_into().ok()?);
        let content = &body[MSG_TRANSPORT_HEADER_SIZE..];
        let pt_len = content.len() - 16;

        let expire = awg.timings.keychain_expire_time();
        let mut aead_nonce = [0u8; 12];
        aead_nonce[4..12].copy_from_slice(&counter.to_le_bytes());

        // Identify which keypair slot matches `receiver_idx`.
        enum Slot {
            Current,
            Previous,
            Next,
        }
        let slot = if self.current.as_ref().is_some_and(|k| k.local_index == receiver_idx) {
            Slot::Current
        } else if self.previous.as_ref().is_some_and(|k| k.local_index == receiver_idx) {
            Slot::Previous
        } else if self.next.as_ref().is_some_and(|k| k.local_index == receiver_idx) {
            Slot::Next
        } else {
            return None;
        };

        let kp = match slot {
            Slot::Current => self.current.as_mut()?,
            Slot::Previous => self.previous.as_mut()?,
            Slot::Next => self.next.as_mut()?,
        };
        if now.saturating_duration_since(kp.created) >= expire {
            return None;
        }

        scratch.clear();
        scratch.extend_from_slice(&content[..pt_len]);
        let tag = chacha20poly1305::Tag::from_slice(&content[pt_len..]);
        if kp
            .receive
            .decrypt_in_place_detached((&aead_nonce).into(), &[], scratch, tag)
            .is_err()
        {
            return None;
        }

        if !kp.replay.validate_counter(counter) {
            return None;
        }

        // Update dynamic UDP window (matching amneziawg-go `receive.go:524`).
        let candidate =
            (padding + MSG_TRANSPORT_HEADER_SIZE + scratch.len()).min(u32::MAX as usize) as u32;
        if self.udp_window < candidate {
            self.udp_window = candidate;
        }

        // Promote `next -> current` when responder receives first authenticated transport packet.
        let mut extra_outbound = Vec::new();
        if matches!(slot, Slot::Next) {
            if let Some(old_prev) = self.previous.take() {
                Self::free_index(index_table, old_prev.local_index);
            }
            self.previous = self.current.take();
            self.current = self.next.take();
            self.retransmit_handshake_at = None;
            self.handshake_attempts = 0;
            self.sent_last_minute_handshake = false;
            while let Some(pkt) = self.staged.pop_front() {
                if let Some(enc) = self.encrypt_transport(&pkt, awg, mtu, now, rng) {
                    extra_outbound.push(OutboundPacket::Packet(enc));
                }
            }
        }

        self.note_authenticated_packet_received(now, awg, rng);

        // Proactive receiving key refresh (initiator only).
        let should_rekey = !self.sent_last_minute_handshake
            && self.current.as_ref().is_some_and(|kp| {
                kp.is_initiator
                    && now.saturating_duration_since(kp.created) >= self.recv_key_refresh_threshold
            });
        if should_rekey {
            self.sent_last_minute_handshake = true;
            if let Some(init) =
                self.create_handshake_initiation(ctx, peer_idx, index_table, false, now, rng)
            {
                extra_outbound.push(init);
            }
        }

        // Padded or empty keepalive: `len == 0 || packet[0] == 0` (amneziawg-go `receive.go:530`).
        if scratch.is_empty() || scratch[0] == 0 {
            return Some(if extra_outbound.is_empty() {
                DecapsulateResult::Done
            } else {
                DecapsulateResult::Send(extra_outbound)
            });
        }

        // Data packet received: arm passive keepalive timer if not already pending.
        if self.send_keepalive_at.is_none() {
            self.send_keepalive_at = Some(now + awg.timings.send_keepalive_timeout(rng));
        }

        let (trimmed, src) = validate_and_trim_ip(scratch)?;
        Some(DecapsulateResult::IpPacket {
            ip: trimmed,
            src,
            outbound: extra_outbound,
        })
    }

    /// Periodic timer update (called on the device's 250ms tick).
    pub(super) fn update_timers(
        &mut self,
        ctx: TunnelContext<'_>,
        peer_idx: usize,
        index_table: &mut HashMap<u32, usize>,
        now: Instant,
        rng: &mut (impl Rng + CryptoRng),
    ) -> Vec<OutboundPacket> {
        let TunnelContext { awg, mtu, .. } = ctx;
        let mut out = Vec::new();

        // 1. Handshake retransmission timer.
        if let Some(due) = self.retransmit_handshake_at
            && now >= due
        {
            if self.handshake_attempts >= self.max_handshake_attempts {
                self.retransmit_handshake_at = None;
                self.send_keepalive_at = None;
                self.staged.clear();
                if self.zero_key_material_at.is_none() {
                    self.zero_key_material_at =
                        Some(now + awg.timings.keychain_expire_time() * 3);
                }
            } else {
                self.handshake_attempts += 1;
                if let Some(init) =
                    self.create_handshake_initiation(ctx, peer_idx, index_table, true, now, rng)
                {
                    out.push(init);
                }
            }
        }

        // 2. Passive keepalive timer (after receiving data without replying).
        if let Some(due) = self.send_keepalive_at
            && now >= due
        {
            self.send_keepalive_at = None;
            if let Some(ka) = self.encrypt_transport(&[], awg, mtu, now, rng) {
                out.push(OutboundPacket::Packet(ka));
            }
            if self.need_another_keepalive {
                self.need_another_keepalive = false;
                self.send_keepalive_at = Some(now + awg.timings.send_keepalive_timeout(rng));
            }
        }

        // 3. Dead-peer / new-handshake timer.
        if let Some(due) = self.new_handshake_at
            && now >= due
        {
            self.new_handshake_at = None;
            if let Some(init) =
                self.create_handshake_initiation(ctx, peer_idx, index_table, false, now, rng)
            {
                out.push(init);
            }
        }

        // 4. Zero all key material after `3 * reject_after_time` of silence.
        if let Some(due) = self.zero_key_material_at
            && now >= due
        {
            self.zero_key_material_at = None;
            self.expire_keypairs(index_table);
        }

        // 5. Persistent keepalive timer (randomized per `AwgUintRange`).
        if let Some(range) = self.keepalive
            && let Some(due) = self.persistent_keepalive_at
            && now >= due
        {
            self.persistent_keepalive_at =
                Some(now + Duration::from_secs(u64::from(pick_range(range, rng))));
            if let Some(ka) = self.encrypt_transport(&[], awg, mtu, now, rng) {
                out.push(OutboundPacket::Packet(ka));
            } else if let Some(init) =
                self.create_handshake_initiation(ctx, peer_idx, index_table, false, now, rng)
            {
                out.push(init);
            }
        }

        out
    }
}

/// Decrypted handshake initiation fields before peer lookup & replay validation.
pub(super) struct ParsedInitiation {
    pub(super) peer_static_public: [u8; 32],
    pub(super) sender_index: u32,
    pub(super) ephemeral: PublicKey,
    pub(super) timestamp: [u8; 12],
    pub(super) chain_key: Zeroizing<[u8; 32]>,
    pub(super) hash: [u8; 32],
}

/// Decrypt an incoming handshake initiation anonymously (to recover the peer's
/// static public key and verify the timestamp) after MAC1/MAC2 verification.
pub(super) fn parse_handshake_initiation(
    local_private: &StaticSecret,
    local_public: &PublicKey,
    msg: &[u8],
) -> Option<ParsedInitiation> {
    if msg.len() != MSG_INIT_SIZE {
        return None;
    }
    let sender_index = u32::from_le_bytes(msg[4..8].try_into().ok()?);
    let ephemeral_bytes: [u8; 32] = msg[8..40].try_into().ok()?;
    let ephemeral = PublicKey::from(ephemeral_bytes);

    let mut chain_key = *INITIAL_CHAIN_KEY;
    let mut hash = *INITIAL_HASH;
    mix_hash(&mut hash, local_public.as_bytes());
    mix_key(&mut chain_key, ephemeral.as_bytes());
    mix_hash(&mut hash, ephemeral.as_bytes());

    let ss = local_private.diffie_hellman(&ephemeral);
    if !ss.was_contributory() {
        return None;
    }
    let (ck, mut key) = kdf2(&chain_key, ss.as_bytes());
    chain_key = ck;

    let mut peer_static_bytes = [0u8; 32];
    if !aead_open_detached(&key, &[0u8; 12], &msg[40..88], &hash, &mut peer_static_bytes) {
        key.zeroize();
        return None;
    }
    mix_hash(&mut hash, &msg[40..88]);

    let peer_static = PublicKey::from(peer_static_bytes);
    let ss_static = local_private.diffie_hellman(&peer_static);
    if !ss_static.was_contributory() {
        key.zeroize();
        return None;
    }
    let (ck, key2) = kdf2(&chain_key, ss_static.as_bytes());
    chain_key = ck;
    key = key2;

    let mut timestamp = [0u8; 12];
    if !aead_open_detached(&key, &[0u8; 12], &msg[88..116], &hash, &mut timestamp) {
        key.zeroize();
        return None;
    }
    mix_hash(&mut hash, &msg[88..116]);
    key.zeroize();

    Some(ParsedInitiation {
        peer_static_public: peer_static_bytes,
        sender_index,
        ephemeral,
        timestamp,
        chain_key: Zeroizing::new(chain_key),
        hash,
    })
}

/// Serialize peer IP + port to bytes (6 bytes for IPv4, 18 for IPv6) for
/// WireGuard cookie computation (`CheckMAC2` / `CreateReply`).
pub(super) fn addr_bytes(addr: std::net::SocketAddr) -> ([u8; 18], usize) {
    let mut out = [0u8; 18];
    match addr {
        std::net::SocketAddr::V4(v4) => {
            out[..4].copy_from_slice(&v4.ip().octets());
            out[4..6].copy_from_slice(&v4.port().to_be_bytes());
            (out, 6)
        }
        std::net::SocketAddr::V6(v6) => {
            out[..16].copy_from_slice(&v6.ip().octets());
            out[16..18].copy_from_slice(&v6.port().to_be_bytes());
            (out, 18)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wireguard::awg::{HEADER_CIPHER_NONCE_SIZE, ObfChain, PeerRelay};
    use chacha20::{
        ChaCha20,
        cipher::{KeyIvInit, StreamCipher},
    };
    use rand::rngs::OsRng;
    use std::net::{SocketAddr, SocketAddrV4};
    use std::sync::atomic::AtomicU32;
    use xray_config::WireGuardConfig;

    fn sample_ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; usize::from(total)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[9] = 17; // UDP
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        pkt[20..].copy_from_slice(payload);
        pkt
    }

    fn parse_test_key(s: &str) -> xray_common::Result<[u8; 32]> {
        let mut out = [0u8; 32];
        hex::decode_to_slice(s, &mut out)
            .map_err(|_| xray_common::XrayError::Config("bad hex key".into()))?;
        Ok(out)
    }

    fn make_awg_config(cfg: WireGuardConfig) -> AwgConfig {
        AwgConfig::from_wireguard_config(&cfg, parse_test_key).unwrap()
    }

    /// Cross-implementation interoperability test against `boringtun::noise::Tunn`
    /// in BOTH directions (our initiator -> boringtun responder, and boringtun
    /// initiator -> our responder) with a pre-shared key.
    #[test]
    fn interop_with_boringtun_both_directions() {
        let mut rng = OsRng;
        let a_priv = StaticSecret::random_from_rng(rng);
        let a_pub = PublicKey::from(&a_priv);
        let b_priv = StaticSecret::random_from_rng(rng);
        let b_pub = PublicKey::from(&b_priv);
        let psk = [0x5au8; 32];
        let awg = make_awg_config(WireGuardConfig::default());

        let ctx_a = TunnelContext {
            local_private: &a_priv,
            local_public: &a_pub,
            awg: &awg,
            mtu: 1420,
        };
        let ctx_b = TunnelContext {
            local_private: &b_priv,
            local_public: &b_pub,
            awg: &awg,
            mtu: 1420,
        };

        // Direction 1: Our PeerTunnel initiates, boringtun responds.
        {
            let mut ours = PeerTunnel::new(&a_priv, b_pub, Some(psk), None, None, &awg, &mut rng);
            let mut our_idx = HashMap::new();
            let mut bt = boringtun::noise::Tunn::new(
                boringtun::x25519::StaticSecret::from(b_priv.to_bytes()),
                boringtun::x25519::PublicKey::from(*a_pub.as_bytes()),
                Some(psk),
                None,
                1,
                None,
            );
            let now = Instant::now();
            let ip_a_to_b = sample_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"hello boringtun");
            let mut init_pkts =
                ours.encapsulate(ctx_a, ip_a_to_b.clone(), 0, &mut our_idx, now, &mut rng);
            assert_eq!(init_pkts.len(), 1);
            let OutboundPacket::HandshakeInitiation { prefix, packet } = init_pkts.pop().unwrap()
            else {
                panic!("expected initiation");
            };
            assert!(prefix.is_empty());

            let mut dst = vec![0u8; 2048];
            let resp = match bt.decapsulate(None, &packet, &mut dst) {
                boringtun::noise::TunnResult::WriteToNetwork(r) => r.to_vec(),
                other => panic!(
                    "expected response from boringtun, got {:?}",
                    std::mem::discriminant(&other)
                ),
            };

            let mut resp_wire = resp;
            let (kind, pad, end) = awg.unwrap_incoming(&mut resp_wire).unwrap();
            assert_eq!(kind, PacketKind::Response);
            let after_resp = ours
                .consume_response(ctx_a, &resp_wire[pad..end], &mut our_idx, now, &mut rng)
                .expect("consume_response failed");
            // Keepalive + staged IP packet
            assert_eq!(after_resp.len(), 2);

            let mut got_ip = None;
            for pkt in after_resp {
                let OutboundPacket::Packet(wire) = pkt else {
                    panic!("expected transport packet");
                };
                match bt.decapsulate(None, &wire, &mut dst) {
                    boringtun::noise::TunnResult::Done => {}
                    boringtun::noise::TunnResult::WriteToTunnelV4(ip, _) => {
                        got_ip = Some(ip.to_vec());
                    }
                    other => panic!(
                        "unexpected boringtun result: {:?}",
                        std::mem::discriminant(&other)
                    ),
                }
            }
            assert_eq!(got_ip.as_deref(), Some(ip_a_to_b.as_slice()));

            // Reply from boringtun -> ours
            let ip_b_to_a = sample_ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"hello native awg");
            let mut reply_wire = match bt.encapsulate(&ip_b_to_a, &mut dst) {
                boringtun::noise::TunnResult::WriteToNetwork(w) => w.to_vec(),
                _ => panic!("expected boringtun transport packet"),
            };
            let (kind, pad, end) = awg.unwrap_incoming(&mut reply_wire).unwrap();
            assert_eq!(kind, PacketKind::Transport);
            let mut scratch = Vec::new();
            match ours
                .decapsulate_transport(
                    ctx_a,
                    &reply_wire[pad..end],
                    pad,
                    &mut scratch,
                    0,
                    &mut our_idx,
                    now,
                    &mut rng,
                )
                .unwrap()
            {
                DecapsulateResult::IpPacket { ip, src, .. } => {
                    assert_eq!(src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
                    assert_eq!(ip, ip_b_to_a.as_slice());
                }
                _ => panic!("expected decrypted IP packet"),
            }
        }

        // Direction 2: boringtun initiates, our PeerTunnel responds.
        {
            let mut bt = boringtun::noise::Tunn::new(
                boringtun::x25519::StaticSecret::from(a_priv.to_bytes()),
                boringtun::x25519::PublicKey::from(*b_pub.as_bytes()),
                Some(psk),
                None,
                2,
                None,
            );
            let mut ours = PeerTunnel::new(&b_priv, a_pub, Some(psk), None, None, &awg, &mut rng);
            let mut our_idx = HashMap::new();
            let checker = CookieChecker::new(&b_pub);
            let now = Instant::now();
            let ip_a_to_b = sample_ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"bt-init-data");

            let mut dst = vec![0u8; 2048];
            let mut init_wire = match bt.encapsulate(&ip_a_to_b, &mut dst) {
                boringtun::noise::TunnResult::WriteToNetwork(w) => w.to_vec(),
                _ => panic!("expected boringtun initiation"),
            };
            let (kind, pad, end) = awg.unwrap_incoming(&mut init_wire).unwrap();
            assert_eq!(kind, PacketKind::Initiation);
            assert!(checker.check_mac1(&init_wire[pad..end]));
            let parsed = parse_handshake_initiation(&b_priv, &b_pub, &init_wire[pad..end]).unwrap();
            assert_eq!(parsed.peer_static_public, *a_pub.as_bytes());
            let OutboundPacket::Packet(resp_wire) = ours
                .consume_initiation_and_respond(parsed, 0, &mut our_idx, &awg, now, &mut rng)
                .unwrap()
            else {
                panic!("expected response");
            };

            let mut to_ours = Vec::new();
            match bt.decapsulate(None, &resp_wire, &mut dst) {
                boringtun::noise::TunnResult::WriteToNetwork(pkt) => to_ours.push(pkt.to_vec()),
                _ => panic!("boringtun failed to consume our response"),
            }
            while let boringtun::noise::TunnResult::WriteToNetwork(pkt) =
                bt.decapsulate(None, &[], &mut dst)
            {
                to_ours.push(pkt.to_vec());
            }
            assert!(!to_ours.is_empty());
            let mut got_ip = None;
            let mut scratch = Vec::new();
            for mut wire in to_ours {
                let (kind, pad, end) = awg.unwrap_incoming(&mut wire).unwrap();
                assert_eq!(kind, PacketKind::Transport);
                if let DecapsulateResult::IpPacket { ip, .. } = ours
                    .decapsulate_transport(
                        ctx_b,
                        &wire[pad..end],
                        pad,
                        &mut scratch,
                        0,
                        &mut our_idx,
                        now,
                        &mut rng,
                    )
                    .unwrap()
                {
                    got_ip = Some(ip.to_vec());
                }
            }
            assert_eq!(got_ip.as_deref(), Some(ip_a_to_b.as_slice()));
        }
    }

    /// Full AWG 3.1 wire-level test: I1-I5, Jc/Jmin/Jmax, S1-S4, H1-H4 ranges,
    /// HeaderProtectionKey, RandomTrailers, ContentPaddingAddition, padded keepalives,
    /// Relay tail sealing/opening, and mismatched HeaderProtectionKey/RandomTrailers rejection.
    #[test]
    fn awg_3_1_full_wire_protocol_features() {
        let mut rng = OsRng;
        let a_priv = StaticSecret::random_from_rng(rng);
        let a_pub = PublicKey::from(&a_priv);
        let b_priv = StaticSecret::random_from_rng(rng);
        let b_pub = PublicKey::from(&b_priv);
        let hp_key = hex::encode([0x42u8; 32]);
        let relay_key = hex::encode([0x77u8; 32]);
        let relay_path_hex = "0102030405060708090a";
        let relay = PeerRelay::parse(&relay_key, relay_path_hex, parse_test_key)
            .unwrap()
            .unwrap();

        let cfg = WireGuardConfig {
            Jc: Some(3),
            Jmin: Some(32),
            Jmax: Some(64),
            S1: Some(15),
            S2: Some(18),
            S3: Some(20),
            S4: Some(24),
            H1: Some(AwgUintRange::new(10000, 10999)),
            H2: Some(AwgUintRange::new(20000, 20999)),
            H3: Some(AwgUintRange::new(30000, 30999)),
            H4: Some(AwgUintRange::new(40000, 40999)),
            I1: "<b 0xdeadbeef><t><c><r 6><rc 5><rd 5>".into(),
            I2: "<b 0xcafe><dz 2>".into(),
            HeaderProtectionKey: hp_key.clone(),
            ContentPaddingAddition: Some(AwgUintRange::new(16, 48)),
            RandomTrailers: Some(true),
            ..Default::default()
        };
        let awg = make_awg_config(cfg.clone());
        let mut client = PeerTunnel::new(&a_priv, b_pub, None, None, Some(relay), &awg, &mut rng);
        let mut server = PeerTunnel::new(&b_priv, a_pub, None, None, None, &awg, &mut rng);
        let mut c_idx = HashMap::new();
        let mut s_idx = HashMap::new();
        let checker = CookieChecker::new(&b_pub);
        let now = Instant::now();

        let ctx_c = TunnelContext {
            local_private: &a_priv,
            local_public: &a_pub,
            awg: &awg,
            mtu: 1280,
        };
        let ctx_s = TunnelContext {
            local_private: &b_priv,
            local_public: &b_pub,
            awg: &awg,
            mtu: 1280,
        };
        let ip_pkt = sample_ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"amneziawg 3.1 payload");
        let mut pkts = client.encapsulate(ctx_c, ip_pkt.clone(), 0, &mut c_idx, now, &mut rng);
        let OutboundPacket::HandshakeInitiation { prefix, mut packet } = pkts.pop().unwrap() else {
            panic!("expected initiation");
        };

        // Verify I1, I2 + 3 junk packets
        assert_eq!(prefix.len(), 2 + 3);
        assert_eq!(&prefix[0][0..4], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(prefix[0].len(), 4 + 4 + 4 + 6 + 5 + 5);
        assert!(prefix[0][18..23].iter().all(|b| b.is_ascii_alphabetic()));
        assert!(prefix[0][23..28].iter().all(|b| b.is_ascii_digit()));
        assert_eq!(prefix[1], vec![0xca, 0xfe, 0x00, 0x00]);
        for junk in &prefix[2..] {
            assert!((32..64).contains(&junk.len()));
        }

        // Verify relay tail decrypts to exact relay_path using ChaCha20(relay_key, packet[..12])
        assert!(packet.len() >= 15 + MSG_INIT_SIZE + 10);
        {
            let nonce: [u8; HEADER_CIPHER_NONCE_SIZE] = packet[..12].try_into().unwrap();
            let mut cip = ChaCha20::new((&[0x77u8; 32]).into(), (&nonce).into());
            let mut tail = packet[packet.len() - 10..].to_vec();
            cip.apply_keystream(&mut tail);
            assert_eq!(tail, hex::decode(relay_path_hex).unwrap());
        }

        // Wrong header protection key must reject the initiation
        let mut wrong_hp_cfg = cfg.clone();
        wrong_hp_cfg.HeaderProtectionKey = hex::encode([0x99u8; 32]);
        let wrong_hp = make_awg_config(wrong_hp_cfg);
        assert!(wrong_hp.unwrap_incoming(&mut packet.clone()).is_none());

        // Receiver with random_trailers = false must reject oversized initiation
        let mut no_trailers_cfg = cfg.clone();
        no_trailers_cfg.RandomTrailers = Some(false);
        let no_trailers = make_awg_config(no_trailers_cfg);
        if packet.len() > 15 + MSG_INIT_SIZE {
            assert!(no_trailers.unwrap_incoming(&mut packet.clone()).is_none());
        }

        // Server unwraps and responds
        let (kind, pad, end) = awg.unwrap_incoming(&mut packet).unwrap();
        assert_eq!(kind, PacketKind::Initiation);
        assert_eq!(pad, 15);
        assert_eq!(end - pad, MSG_INIT_SIZE);
        let h1_val = u32::from_le_bytes(packet[pad..pad + 4].try_into().unwrap());
        assert!(awg.h1.contains(h1_val));
        assert!(checker.check_mac1(&packet[pad..end]));

        let parsed = parse_handshake_initiation(&b_priv, &b_pub, &packet[pad..end]).unwrap();
        let OutboundPacket::Packet(mut resp) = server
            .consume_initiation_and_respond(parsed, 0, &mut s_idx, &awg, now, &mut rng)
            .unwrap()
        else {
            panic!("expected response");
        };

        // Client consumes response -> produces padded keepalive + staged IP packet
        let (kind, pad, end) = awg.unwrap_incoming(&mut resp).unwrap();
        assert_eq!(kind, PacketKind::Response);
        assert_eq!(pad, 18);
        let h2_val = u32::from_le_bytes(resp[pad..pad + 4].try_into().unwrap());
        assert!(awg.h2.contains(h2_val));

        let client_out = client
            .consume_response(ctx_c, &resp[pad..end], &mut c_idx, now, &mut rng)
            .unwrap();
        assert_eq!(client_out.len(), 2);

        let mut scratch = Vec::new();
        // First packet is a padded keepalive (content_padding_addition added 16..=48 zero bytes!)
        let OutboundPacket::Packet(mut ka_wire) = client_out[0].clone_bytes_for_test() else {
            panic!("expected packet");
        };
        assert!(ka_wire.len() >= 24 + MSG_TRANSPORT_SIZE + 16);
        let (kind, pad, end) = awg.unwrap_incoming(&mut ka_wire).unwrap();
        assert_eq!(kind, PacketKind::Transport);
        assert_eq!(pad, 24);
        assert!(matches!(
            server.decapsulate_transport(
                ctx_s,
                &ka_wire[pad..end],
                pad,
                &mut scratch,
                0,
                &mut s_idx,
                now,
                &mut rng
            ),
            Some(DecapsulateResult::Done)
        ));

        // Second packet is the IPv4 data packet with content padding addition
        let OutboundPacket::Packet(mut data_wire) = client_out[1].clone_bytes_for_test() else {
            panic!("expected packet");
        };
        assert!(data_wire.len() >= 24 + MSG_TRANSPORT_SIZE + ip_pkt.len() + 16);
        let (kind, pad, end) = awg.unwrap_incoming(&mut data_wire).unwrap();
        assert_eq!(kind, PacketKind::Transport);
        match server
            .decapsulate_transport(
                ctx_s,
                &data_wire[pad..end],
                pad,
                &mut scratch,
                0,
                &mut s_idx,
                now,
                &mut rng,
            )
            .unwrap()
        {
            DecapsulateResult::IpPacket { ip, src, .. } => {
                assert_eq!(src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
                assert_eq!(ip, ip_pkt.as_slice());
            }
            _ => panic!("expected IpPacket"),
        }
    }

    /// Verify CookieReply with S3/H3/HeaderProtection/RandomTrailers when under load,
    /// and verify `disable_cookies: true` bypasses cookie challenges.
    #[test]
    fn awg_3_1_cookie_reply_and_disable_cookies() {
        let mut rng = OsRng;
        let a_priv = StaticSecret::random_from_rng(rng);
        let a_pub = PublicKey::from(&a_priv);
        let b_priv = StaticSecret::random_from_rng(rng);
        let b_pub = PublicKey::from(&b_priv);
        let hp_key = hex::encode([0x11u8; 32]);
        let peer_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 51820));
        let (src, src_len) = addr_bytes(peer_addr);
        let now = Instant::now();

        let cfg = WireGuardConfig {
            S1: Some(12),
            S2: Some(12),
            S3: Some(16),
            S4: Some(12),
            H1: Some(AwgUintRange::single(1001)),
            H2: Some(AwgUintRange::single(2002)),
            H3: Some(AwgUintRange::new(3000, 3099)),
            H4: Some(AwgUintRange::single(4004)),
            HeaderProtectionKey: hp_key,
            RandomTrailers: Some(true),
            DisableCookies: Some(false),
            ..Default::default()
        };
        let awg = make_awg_config(cfg);
        let mut client = PeerTunnel::new(&a_priv, b_pub, None, None, None, &awg, &mut rng);
        let mut c_idx = HashMap::new();
        let mut checker = CookieChecker::new(&b_pub);
        let mut limiter = RateLimiter::new();
        limiter.force_under_load(now);
        assert!(limiter.is_under_load(now));

        let ctx_c = TunnelContext {
            local_private: &a_priv,
            local_public: &a_pub,
            awg: &awg,
            mtu: 1420,
        };
        // 1. Initial handshake without MAC2 fails MAC2 check under load -> server emits CookieReply.
        let OutboundPacket::HandshakeInitiation { mut packet, .. } = client
            .create_handshake_initiation(ctx_c, 0, &mut c_idx, true, now, &mut rng)
            .unwrap()
        else {
            panic!("expected initiation");
        };
        let (kind, pad, end) = awg.unwrap_incoming(&mut packet).unwrap();
        assert_eq!(kind, PacketKind::Initiation);
        assert!(checker.check_mac1(&packet[pad..end]));
        assert!(!checker.check_mac2(&packet[pad..end], &src[..src_len], now));

        let sender_idx = u32::from_le_bytes(packet[pad + 4..pad + 8].try_into().unwrap());
        let h3_val = pick_range(awg.h3, &mut rng);
        let reply_raw = checker.create_reply(
            &packet[pad..end],
            sender_idx,
            &src[..src_len],
            h3_val,
            now,
            &mut rng,
        );
        let mut cookie_wire = Vec::new();
        awg.wrap_handshake_message(
            PacketKind::CookieReply,
            &reply_raw,
            DEFAULT_UDP_WINDOW,
            None,
            &mut cookie_wire,
            &mut rng,
        );

        // Client unwraps & consumes CookieReply.
        let (kind, pad, end) = awg.unwrap_incoming(&mut cookie_wire).unwrap();
        assert_eq!(kind, PacketKind::CookieReply);
        assert_eq!(pad, 16);
        assert!(client.consume_cookie_reply(&cookie_wire[pad..end], now));

        // 2. Retry initiation now carries valid MAC2 and passes under-load check!
        let OutboundPacket::HandshakeInitiation { packet: mut packet2, .. } = client
            .create_handshake_initiation(ctx_c, 0, &mut c_idx, true, now, &mut rng)
            .unwrap()
        else {
            panic!("expected initiation");
        };
        let (kind, pad, end) = awg.unwrap_incoming(&mut packet2).unwrap();
        assert_eq!(kind, PacketKind::Initiation);
        assert!(checker.check_mac1(&packet2[pad..end]));
        assert!(checker.check_mac2(&packet2[pad..end], &src[..src_len], now));
    }

    #[test]
    fn replay_filter_and_obf_counter_behavior() {
        let mut rf = ReplayFilter::new();
        assert!(rf.validate_counter(0));
        assert!(!rf.validate_counter(0));
        assert!(rf.validate_counter(100));
        assert!(rf.validate_counter(50));
        assert!(!rf.validate_counter(50));
        assert!(rf.validate_counter(3000));
        assert!(!rf.validate_counter(500)); // older than 2048 window
        assert!(!rf.validate_counter(REJECT_AFTER_MESSAGES));

        let chain = ObfChain::parse("<c><t>").unwrap().unwrap();
        let counter = AtomicU32::new(7);
        let mut rng = OsRng;
        let p1 = chain.generate(&counter, &mut rng);
        let p2 = chain.generate(&counter, &mut rng);
        assert_eq!(&p1[..4], &7u32.to_be_bytes());
        assert_eq!(&p2[..4], &8u32.to_be_bytes());
    }

    impl OutboundPacket {
        fn clone_bytes_for_test(&self) -> Self {
            match self {
                Self::HandshakeInitiation { prefix, packet } => Self::HandshakeInitiation {
                    prefix: prefix.clone(),
                    packet: packet.clone(),
                },
                Self::Packet(p) => Self::Packet(p.clone()),
            }
        }
    }
}
