use std::{
    sync::LazyLock,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer as EdSigner, SigningKey as Ed25519SigningKey};
use ml_dsa::{MlDsa65, Signer as MlSigner, SigningKey as MlSigningKey};
use ml_kem::{EncapsulationKey, MlKem768, TryKeyInit, kem::Encapsulate};
use rand::{RngCore, rngs::OsRng};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_common::{BoxedStream, Result, XrayError};
use xray_config::{LimitFallback, REALITYConfig};
use zeroize::Zeroizing;

use super::{
    Auth, CIPHERTEXT_LEN, ENCAPSULATION_LEN, HYBRID, KeyLog, SESSION, X25519, exchange, key,
    short_id, show,
    tls13::{
        CCS, Handshake, Reader, Suite, extension, invalid, message, read_hello, vector, write_hello,
    },
};

const MLDSA65_SIGNATURE_LEN: usize = 3309;

#[derive(Clone, Copy, Default)]
struct FallbackLimit {
    after_bytes: u64,
    bytes_per_sec: u64,
    burst_bytes_per_sec: u64,
}

impl From<&LimitFallback> for FallbackLimit {
    fn from(limit: &LimitFallback) -> Self {
        Self {
            after_bytes: limit.AfterBytes,
            bytes_per_sec: limit.BytesPerSec,
            burst_bytes_per_sec: limit.BurstBytesPerSec,
        }
    }
}

/// Token bucket matching `juju/ratelimit.NewBucketWithRate` used by REALITY.
struct TokenBucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(bytes_per_sec: u64, burst_bytes_per_sec: u64) -> Self {
        let capacity = burst_bytes_per_sec.max(bytes_per_sec) as f64;
        Self {
            rate: bytes_per_sec as f64,
            capacity,
            tokens: capacity,
            last: Instant::now(),
        }
    }

    fn take_at(&mut self, bytes: u64, now: Instant) -> Duration {
        if bytes == 0 || self.rate <= 0.0 {
            return Duration::ZERO;
        }
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
        self.last = now;
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(-self.tokens / self.rate)
        }
    }

    fn take(&mut self, bytes: u64) -> Duration {
        self.take_at(bytes, Instant::now())
    }
}

struct ServerConfig<'a> {
    private: StaticSecret,
    server_names: &'a [String],
    short_ids: Vec<[u8; 8]>,
    min_ver: Option<u32>,
    max_ver: Option<u32>,
    max_time_diff: Option<Duration>,
    mldsa: Option<MlSigningKey<MlDsa65>>,
    dest: &'a str,
    kind: &'a str,
    xver: u64,
    show: bool,
    upload: FallbackLimit,
    download: FallbackLimit,
}

impl<'a> ServerConfig<'a> {
    fn new(cfg: &'a REALITYConfig) -> Result<Self> {
        let private = StaticSecret::from(key(&cfg.PrivateKey)?);
        let short_ids = cfg
            .ShortIds
            .iter()
            .map(|s| short_id(s))
            .collect::<Result<Vec<_>>>()?;
        let mldsa = if cfg.Mldsa65Seed.is_empty() {
            None
        } else {
            let mut seed = Zeroizing::new([0u8; 32]);
            if URL_SAFE_NO_PAD.decode_slice(&cfg.Mldsa65Seed, &mut seed[..]) != Ok(32) {
                return Err(XrayError::Config(
                    "invalid REALITY mldsa65Seed: expected 32 unpadded base64url bytes".into(),
                ));
            }
            let seed = ml_dsa::Seed::from(*seed);
            Some(MlSigningKey::<MlDsa65>::from_seed(&seed))
        };
        Ok(Self {
            private,
            server_names: &cfg.ServerNames,
            short_ids,
            min_ver: client_version(&cfg.MinClientVer)?,
            max_ver: client_version(&cfg.MaxClientVer)?,
            max_time_diff: (cfg.MaxTimeDiff > 0).then(|| Duration::from_millis(cfg.MaxTimeDiff)),
            mldsa,
            dest: &cfg.Dest,
            kind: &cfg.Type,
            xver: cfg.Xver,
            show: cfg.Show,
            upload: FallbackLimit::from(&cfg.LimitFallbackUpload),
            download: FallbackLimit::from(&cfg.LimitFallbackDownload),
        })
    }

    fn authorized(&self, plain: &[u8; 16]) -> Result<bool> {
        let version = u32::from(plain[0]) << 16 | u32::from(plain[1]) << 8 | u32::from(plain[2]);
        if self.min_ver.is_some_and(|min| version < min)
            || self.max_ver.is_some_and(|max| version > max)
        {
            return Ok(false);
        }
        if let Some(max) = self.max_time_diff {
            let client = Duration::from_secs(u64::from(u32::from_be_bytes([
                plain[4], plain[5], plain[6], plain[7],
            ])));
            let now = super::now()?;
            let delta = now.abs_diff(client);
            if delta > max {
                return Ok(false);
            }
        }
        Ok(self
            .short_ids
            .iter()
            .any(|id| bool::from(id.as_slice().ct_eq(&plain[8..16]))))
    }
}

fn client_version(text: &str) -> Result<Option<u32>> {
    if text.is_empty() {
        return Ok(None);
    }
    let mut parts = text.split('.');
    let mut bytes = [0u8; 3];
    for slot in bytes.iter_mut() {
        let Some(part) = parts.next() else { break };
        *slot = part
            .parse::<u8>()
            .map_err(|_| XrayError::Config(format!("invalid REALITY client version: {text}")))?;
    }
    if parts.next().is_some() {
        return Err(XrayError::Config(format!(
            "invalid REALITY client version: {text}"
        )));
    }
    Ok(Some(
        u32::from(bytes[0]) << 16 | u32::from(bytes[1]) << 8 | u32::from(bytes[2]),
    ))
}

struct HelloInfo {
    random: [u8; 32],
    suites: Vec<u16>,
    sni: Option<String>,
    tls13: bool,
    curves: Vec<u16>,
    shares: Vec<(u16, Vec<u8>)>,
}

fn parse_client_hello(hello: &[u8]) -> Option<HelloInfo> {
    if hello.first().copied()? != 1 {
        return None;
    }
    let mut r = Reader(&hello[4..]);
    if r.word().ok()? != 0x0303 {
        return None;
    }
    let mut random = [0u8; 32];
    random.copy_from_slice(r.take(32).ok()?);
    let session = r.vector(1).ok()?;
    if session.len() != SESSION.len() {
        return None;
    }
    let mut suites = Vec::new();
    let mut sr = Reader(r.vector(2).ok()?);
    while !sr.0.is_empty() {
        suites.push(sr.word().ok()?);
    }
    if r.vector(1).ok()? != [0] {
        return None;
    }
    let mut sni = None;
    let mut tls13 = false;
    let mut curves = Vec::new();
    let mut shares = Vec::new();
    if !r.0.is_empty() {
        let mut er = Reader(r.vector(2).ok()?);
        while !er.0.is_empty() {
            let id = er.word().ok()?;
            let data = er.vector(2).ok()?;
            match id {
                0 => {
                    let mut dr = Reader(data);
                    let mut lr = Reader(dr.vector(2).ok()?);
                    if !dr.0.is_empty() {
                        return None;
                    }
                    let mut seen = false;
                    while !lr.0.is_empty() {
                        let kind = lr.byte().ok()?;
                        let name = lr.vector(2).ok()?;
                        if name.is_empty() {
                            return None;
                        }
                        if kind != 0 {
                            continue;
                        }
                        if seen {
                            return None;
                        }
                        seen = true;
                        let name = std::str::from_utf8(name).ok()?;
                        if name.ends_with('.') {
                            return None;
                        }
                        sni = Some(name.to_owned());
                    }
                }
                10 => {
                    let mut dr = Reader(data);
                    let mut lr = Reader(dr.vector(2).ok()?);
                    if !dr.0.is_empty() {
                        return None;
                    }
                    while !lr.0.is_empty() {
                        curves.push(lr.word().ok()?);
                    }
                }
                43 => {
                    let mut dr = Reader(data);
                    let mut lr = Reader(dr.vector(1).ok()?);
                    if !dr.0.is_empty() {
                        return None;
                    }
                    while !lr.0.is_empty() {
                        tls13 |= lr.word().ok()? == 0x0304;
                    }
                }
                51 => {
                    let mut dr = Reader(data);
                    let mut lr = Reader(dr.vector(2).ok()?);
                    if !dr.0.is_empty() {
                        return None;
                    }
                    while !lr.0.is_empty() {
                        let group = lr.word().ok()?;
                        let data = lr.vector(2).ok()?;
                        shares.push((group, data.to_vec()));
                    }
                }
                _ => {}
            }
        }
    }
    r.finish().ok()?;
    Some(HelloInfo {
        random,
        suites,
        sni,
        tls13,
        curves,
        shares,
    })
}

/// Mirrors the upstream check requiring X25519MLKEM768 before the optional X25519 share.
fn auth_public(shares: &[(u16, Vec<u8>)]) -> Option<[u8; 32]> {
    let mut classical = None;
    let mut hybrid = None;
    for (group, data) in shares {
        if *group == HYBRID && data.len() == ENCAPSULATION_LEN + 32 {
            if hybrid.is_some() {
                return None;
            }
            hybrid = Some(data[ENCAPSULATION_LEN..].try_into().ok()?);
            continue;
        }
        if *group == X25519 && data.len() == 32 {
            if classical.is_some() {
                return None;
            }
            classical = Some(data.as_slice().try_into().ok()?);
            break;
        }
    }
    let hybrid: [u8; 32] = hybrid?;
    classical.or(Some(hybrid))
}

fn select_group(info: &HelloInfo) -> Option<(u16, &[u8])> {
    let has = |group: u16, len: usize| {
        info.curves.contains(&group)
            && info
                .shares
                .iter()
                .any(|(g, d)| *g == group && d.len() == len)
    };
    let group = if has(HYBRID, ENCAPSULATION_LEN + 32) {
        HYBRID
    } else if has(X25519, 32) {
        X25519
    } else {
        return None;
    };
    info.shares
        .iter()
        .find(|(g, _)| *g == group)
        .map(|(g, d)| (*g, d.as_slice()))
}

fn der_length(n: usize, out: &mut Vec<u8>) {
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.push(0x81);
        out.push(n as u8);
    } else if n < 0x10000 {
        out.push(0x82);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    } else {
        out.push(0x83);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
}

fn der_tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(contents.len() + 5);
    out.push(tag);
    der_length(contents.len(), &mut out);
    out.extend_from_slice(contents);
    out
}

fn ed25519_algorithm() -> Vec<u8> {
    der_tlv(0x30, &der_tlv(0x06, &[0x2b, 0x65, 0x70]))
}

/// Build the Ed25519 certificate template. Its signature field is filled with the
/// REALITY HMAC on every connection, and the ML-DSA extension carries a signature
/// when configured.
fn build_cert(public: &[u8; 32], mldsa_slots: Option<usize>) -> (Vec<u8>, Option<usize>) {
    let algorithm = ed25519_algorithm();
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[2])));
    tbs.extend_from_slice(&der_tlv(0x02, &[0]));
    tbs.extend_from_slice(&algorithm);
    tbs.extend_from_slice(&der_tlv(0x30, &[]));
    let mut validity = Vec::new();
    validity.extend_from_slice(&der_tlv(0x17, b"700101000000Z"));
    validity.extend_from_slice(&der_tlv(0x17, b"491231235959Z"));
    tbs.extend_from_slice(&der_tlv(0x30, &validity));
    tbs.extend_from_slice(&der_tlv(0x30, &[]));
    let mut spki = Vec::new();
    spki.extend_from_slice(&algorithm);
    let mut key_bitstring = vec![0];
    key_bitstring.extend_from_slice(public);
    spki.extend_from_slice(&der_tlv(0x03, &key_bitstring));
    tbs.extend_from_slice(&der_tlv(0x30, &spki));
    if let Some(slots) = mldsa_slots {
        let mut ext = Vec::new();
        ext.extend_from_slice(&der_tlv(0x06, &[0]));
        ext.extend_from_slice(&der_tlv(0x04, &vec![0x5a; slots]));
        let extension = der_tlv(0x30, &ext);
        tbs.extend_from_slice(&der_tlv(0xa3, &der_tlv(0x30, &extension)));
    }
    let tbs = der_tlv(0x30, &tbs);
    let mut total = Vec::new();
    total.extend_from_slice(&tbs);
    total.extend_from_slice(&algorithm);
    let mut signature = vec![0];
    signature.extend_from_slice(&[0u8; 64]);
    total.extend_from_slice(&der_tlv(0x03, &signature));
    let mut cert = der_tlv(0x30, &total);
    let offset = mldsa_slots.map(|slots| {
        let offset = cert
            .windows(slots.min(64))
            .position(|w| w.iter().all(|&b| b == 0x5a))
            .expect("placeholder ML-DSA extension");
        cert[offset..offset + slots].fill(0);
        offset
    });
    (cert, offset)
}

struct Identity {
    key: Ed25519SigningKey,
    cert: Vec<u8>,
    cert_mldsa: Vec<u8>,
    mldsa_offset: Option<usize>,
}

static IDENTITY: LazyLock<Identity> = LazyLock::new(|| {
    let key = Ed25519SigningKey::generate(&mut OsRng);
    let public = key.verifying_key().to_bytes();
    let (cert, _) = build_cert(&public, None);
    let (cert_mldsa, mldsa_offset) = build_cert(&public, Some(MLDSA65_SIGNATURE_LEN));
    Identity {
        key,
        cert,
        cert_mldsa,
        mldsa_offset,
    }
});

fn identity() -> &'static Identity {
    &IDENTITY
}

impl Identity {
    fn certificate(
        &self,
        auth: &Auth,
        hello: &[u8],
        server_hello: &[u8],
        mldsa: Option<&MlSigningKey<MlDsa65>>,
    ) -> Vec<u8> {
        let public = self.key.verifying_key().to_bytes();
        let (template, offset) = match mldsa {
            Some(_) => (&self.cert_mldsa, self.mldsa_offset),
            None => (&self.cert, None),
        };
        let mut cert = template.clone();
        let cert_mac = auth.certificate_mac(&public).sign();
        let len = cert.len();
        cert[len - 64..].copy_from_slice(cert_mac.as_ref());
        if let (Some(sk), Some(offset)) = (mldsa, offset) {
            let mut mac = auth.certificate_mac(&public);
            mac.update(hello);
            mac.update(server_hello);
            let signature = MlSigner::sign(sk, mac.sign().as_ref());
            let encoded = signature.encode();
            debug_assert_eq!(encoded.len(), MLDSA65_SIGNATURE_LEN);
            cert[offset..offset + encoded.len()].copy_from_slice(encoded.as_slice());
        }
        cert
    }
}

fn server_hello(
    session: &[u8],
    suite: Suite,
    group: u16,
    share: &[u8],
    random: &[u8; 32],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(random);
    vector(&mut body, 1, session);
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0);
    let mut exts = Vec::new();
    extension(&mut exts, 43, &0x0304u16.to_be_bytes());
    let mut key_share = Vec::new();
    key_share.extend_from_slice(&group.to_be_bytes());
    vector(&mut key_share, 2, share);
    extension(&mut exts, 51, &key_share);
    vector(&mut body, 2, &exts);
    message(2, &body)
}

fn encrypted_extensions() -> Vec<u8> {
    message(8, &[0, 0])
}

fn certificate_message(cert: &[u8]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(cert.len() + 8);
    vector(&mut entry, 3, cert);
    vector(&mut entry, 2, &[]);
    let mut body = Vec::with_capacity(entry.len() + 8);
    body.push(0);
    vector(&mut body, 3, &entry);
    message(11, &body)
}

fn certificate_verify(signature: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(signature.len() + 4);
    body.extend_from_slice(&0x0807u16.to_be_bytes());
    vector(&mut body, 2, signature);
    message(15, &body)
}

async fn dial_dest(cfg: &ServerConfig<'_>) -> Result<BoxedStream> {
    let kind = if !cfg.kind.is_empty() {
        cfg.kind
    } else if cfg.dest.starts_with('/') || cfg.dest.starts_with('@') {
        "unix"
    } else {
        "tcp"
    };
    match kind {
        "tcp" => {
            let stream = tokio::net::TcpStream::connect(cfg.dest).await?;
            let _ = stream.set_nodelay(true);
            Ok(Box::new(stream))
        }
        #[cfg(unix)]
        "unix" => dial_unix(cfg.dest).await,
        other => Err(XrayError::Config(format!(
            "unsupported REALITY fallback network: {other}"
        ))),
    }
}

#[cfg(unix)]
async fn dial_unix(dest: &str) -> Result<BoxedStream> {
    if let Some(name) = dest.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        let mut bytes = name.as_bytes().to_vec();
        if bytes.first() == Some(&b'@') {
            bytes.remove(0);
        }
        let addr = std::os::unix::net::SocketAddr::from_abstract_name(&bytes)?;
        let stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
        stream.set_nonblocking(true)?;
        Ok(Box::new(tokio::net::UnixStream::from_std(stream)?))
    } else {
        Ok(Box::new(tokio::net::UnixStream::connect(dest).await?))
    }
}

fn proxy_header(
    version: u8,
    source: Option<std::net::SocketAddr>,
    dest: Option<std::net::SocketAddr>,
) -> Vec<u8> {
    let (Some(source), Some(dest)) = (source, dest) else {
        return if version == 1 {
            b"PROXY UNKNOWN\r\n".to_vec()
        } else {
            proxy_v2_unspec()
        };
    };
    if version == 1 {
        let (family, source_ip, dest_ip) = if source.is_ipv4() && dest.is_ipv4() {
            ("TCP4", source.ip().to_string(), dest.ip().to_string())
        } else {
            (
                "TCP6",
                ipv6_mapped(source.ip()).to_string(),
                ipv6_mapped(dest.ip()).to_string(),
            )
        };
        format!(
            "PROXY {family} {source_ip} {dest_ip} {} {}\r\n",
            source.port(),
            dest.port()
        )
        .into_bytes()
    } else {
        let mut out = proxy_v2_signature();
        if source.is_ipv4() && dest.is_ipv4() {
            out.push(0x21);
            out.push(0x11);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&ipv4_octets(source.ip()));
            out.extend_from_slice(&ipv4_octets(dest.ip()));
            out.extend_from_slice(&source.port().to_be_bytes());
            out.extend_from_slice(&dest.port().to_be_bytes());
        } else {
            out.push(0x21);
            out.push(0x21);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&ipv6_mapped(source.ip()).octets());
            out.extend_from_slice(&ipv6_mapped(dest.ip()).octets());
            out.extend_from_slice(&source.port().to_be_bytes());
            out.extend_from_slice(&dest.port().to_be_bytes());
        }
        out
    }
}

fn proxy_v2_signature() -> Vec<u8> {
    b"\r\n\r\n\0\r\nQUIT\n".to_vec()
}

fn proxy_v2_unspec() -> Vec<u8> {
    let mut out = proxy_v2_signature();
    out.push(0x20);
    out.push(0x00);
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

fn ipv6_mapped(ip: std::net::IpAddr) -> std::net::Ipv6Addr {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        std::net::IpAddr::V6(v6) => v6,
    }
}

fn ipv4_octets(ip: std::net::IpAddr) -> [u8; 4] {
    match ip {
        std::net::IpAddr::V4(v4) => v4.octets(),
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or([0; 4], |v4| v4.octets()),
    }
}

async fn copy_limited(
    mut reader: ReadHalf<BoxedStream>,
    mut writer: WriteHalf<BoxedStream>,
    limit: FallbackLimit,
) -> Result<()> {
    let mut after = limit.after_bytes;
    let mut bucket = (limit.bytes_per_sec > 0)
        .then(|| TokenBucket::new(limit.bytes_per_sec, limit.burst_bytes_per_sec));
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let n = match reader.read(&mut buffer).await {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) => return Err(error.into()),
        };
        if after > 0 {
            after = after.saturating_sub(n as u64);
        } else if let Some(bucket) = &mut bucket {
            let wait = bucket.take(n as u64);
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }
        writer.write_all(&buffer[..n]).await?;
    }
    writer.shutdown().await?;
    Ok(())
}

async fn fallback(
    stream: BoxedStream,
    cfg: &ServerConfig<'_>,
    wire: Vec<u8>,
    reason: &'static str,
) -> Result<BoxedStream> {
    let peer = stream.peer_addr();
    let local = stream.local_addr();
    if cfg.show {
        show(true, || {
            format!(
                "remoteAddr: {}\tprocessed invalid connection: {reason}",
                peer.map(|a| a.to_string()).unwrap_or_default()
            )
        });
    }
    let mut target = dial_dest(cfg).await?;
    if cfg.xver == 1 || cfg.xver == 2 {
        let header = proxy_header(cfg.xver as u8, peer, local);
        target.write_all(&header).await?;
    }
    if !wire.is_empty() {
        target.write_all(&wire).await?;
    }
    target.flush().await?;
    let (stream_reader, stream_writer) = tokio::io::split(stream);
    let (target_reader, target_writer) = tokio::io::split(target);
    let _ = tokio::try_join!(
        copy_limited(stream_reader, target_writer, cfg.upload),
        copy_limited(target_reader, stream_writer, cfg.download),
    );
    Err(XrayError::Auth(
        "REALITY connection forwarded to destination".into(),
    ))
}

pub(super) async fn accept(mut stream: BoxedStream, cfg: &REALITYConfig) -> Result<BoxedStream> {
    let config = ServerConfig::new(cfg)?;
    let remote = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_default();
    show(config.show, || format!("remoteAddr: {remote}"));
    let mut wire = Vec::new();
    let mut hello = match read_hello(&mut stream, &mut wire, 1).await {
        Ok(hello) => hello,
        Err(_) => {
            return fallback(stream, &config, wire, "failed to read client hello").await;
        }
    };
    let Some(info) = parse_client_hello(&hello) else {
        return fallback(stream, &config, wire, "failed to read client hello").await;
    };
    let sni = info.sni.as_deref().unwrap_or_default();
    if !info.tls13 {
        return fallback(stream, &config, wire, "unsupported TLS version").await;
    }
    if !config.server_names.iter().any(|name| name == sni) {
        return fallback(stream, &config, wire, "server name mismatch").await;
    }
    let Some(auth_public) = auth_public(&info.shares) else {
        return fallback(
            stream,
            &config,
            wire,
            "authentication failed or validation criteria not met",
        )
        .await;
    };
    let auth = match Auth::new(&config.private, &auth_public, &info.random) {
        Ok(auth) => auth,
        Err(_) => {
            return fallback(
                stream,
                &config,
                wire,
                "authentication failed or validation criteria not met",
            )
            .await;
        }
    };
    show(config.show, || {
        format!(
            "remoteAddr: {remote}\ths.c.AuthKey[:16]: {}\tAEAD: AES-256-GCM",
            hex::encode(auth.prefix())
        )
    });
    let plain = match auth.open(&mut hello) {
        Ok(plain) => plain,
        Err(_) => {
            return fallback(
                stream,
                &config,
                wire,
                "authentication failed or validation criteria not met",
            )
            .await;
        }
    };
    show(config.show, || {
        format!(
            "remoteAddr: {remote}\ths.c.ClientVer: [{}, {}, {}]\ths.c.ClientTime: {}",
            plain[0],
            plain[1],
            plain[2],
            u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]])
        )
    });
    match config.authorized(&plain) {
        Ok(true) => {}
        Ok(false) => {
            return fallback(
                stream,
                &config,
                wire,
                "authentication failed or validation criteria not met",
            )
            .await;
        }
        Err(_) => {
            return fallback(
                stream,
                &config,
                wire,
                "authentication failed or validation criteria not met",
            )
            .await;
        }
    }

    let suite_id = [0x1301u16, 0x1302, 0x1303]
        .into_iter()
        .find(|id| info.suites.contains(id))
        .ok_or_else(|| invalid("no mutual TLS 1.3 cipher suite"))?;
    let suite = Suite::from_id(suite_id).expect("selected TLS 1.3 suite");
    let (group, client_share) =
        select_group(&info).ok_or_else(|| invalid("no mutual key exchange group"))?;

    let mut server_share = Vec::new();
    let shared = Zeroizing::new(match group {
        HYBRID => {
            let ek =
                EncapsulationKey::<MlKem768>::new_from_slice(&client_share[..ENCAPSULATION_LEN])
                    .map_err(|_| invalid("invalid ML-KEM encapsulation key"))?;
            let (ciphertext, mlkem_shared) = ek.encapsulate();
            let ephemeral = StaticSecret::random_from_rng(OsRng);
            let classical = exchange(&ephemeral, &client_share[ENCAPSULATION_LEN..])?;
            server_share.reserve(CIPHERTEXT_LEN + 32);
            server_share.extend_from_slice(ciphertext.as_slice());
            server_share.extend_from_slice(PublicKey::from(&ephemeral).as_bytes());
            let mut shared = Vec::with_capacity(64);
            shared.extend_from_slice(mlkem_shared.as_slice());
            shared.extend_from_slice(classical.as_bytes());
            shared
        }
        X25519 => {
            let ephemeral = StaticSecret::random_from_rng(OsRng);
            let classical = exchange(&ephemeral, client_share)?;
            server_share.extend_from_slice(PublicKey::from(&ephemeral).as_bytes());
            classical.as_bytes().to_vec()
        }
        _ => return Err(invalid("unsupported REALITY key share")),
    });

    let mut server_random = [0u8; 32];
    OsRng.fill_bytes(&mut server_random);
    let session = &hello[SESSION];
    let sh = server_hello(session, suite, group, &server_share, &server_random);
    let keylog = KeyLog::open(&cfg.MasterKeyLog);
    let mut hs = Handshake::new(suite, &shared, &hello, &sh, keylog);
    write_hello(&mut stream, &sh, false).await?;
    stream.write_all(CCS).await?;

    let mut flight = Vec::new();
    let ee = encrypted_extensions();
    hs.send(true, &ee, &mut flight)?;
    let cert = identity().certificate(&auth, &hello, &sh, config.mldsa.as_ref());
    let cert_msg = certificate_message(&cert);
    hs.send(true, &cert_msg, &mut flight)?;
    let verify_input = hs.verify_input();
    let signature = EdSigner::sign(&identity().key, &verify_input);
    let verify_msg = certificate_verify(&signature.to_bytes());
    hs.send(true, &verify_msg, &mut flight)?;
    let server_finished = hs.finished(true);
    hs.send(true, &server_finished, &mut flight)?;
    stream.write_all(&flight).await?;
    stream.flush().await?;

    let application = hs.application();
    let client_finished = hs.receive(&mut stream, 20, false).await?;
    let expected = hs.finished(false);
    if client_finished.len() != expected.len()
        || !bool::from(client_finished.as_ref().ct_eq(expected.as_slice()))
    {
        return Err(XrayError::Auth("invalid REALITY client Finished".into()));
    }
    hs.commit(&client_finished);
    show(config.show, || {
        format!("remoteAddr: {remote}\ths.c.isHandshakeComplete.Load(): true")
    });
    Ok(application.stream(stream, true, sni.to_owned(), None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_matches_juju_rate_limit() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(1000, 1000);
        assert!(bucket.take_at(500, start).is_zero());
        assert!(bucket.take_at(500, start).is_zero());
        let wait = bucket.take_at(1, start);
        assert!(
            wait >= Duration::from_millis(1) && wait <= Duration::from_millis(2),
            "{wait:?}"
        );
        let later = start + Duration::from_millis(1);
        let wait = bucket.take_at(100, later);
        assert!(
            wait >= Duration::from_millis(99) && wait <= Duration::from_millis(101),
            "{wait:?}"
        );
    }

    #[test]
    fn token_bucket_burst_at_least_rate() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new(500, 100);
        assert_eq!(bucket.capacity, 500.0);
        assert!(bucket.take_at(500, start).is_zero());
        assert!(bucket.take_at(1, start) > Duration::ZERO);
    }

    async fn limited_copy(data: Vec<u8>, limit: FallbackLimit) -> (Vec<u8>, std::time::Duration) {
        let (client_io, mut server_io) = tokio::io::duplex(1 << 16);
        let client: BoxedStream = Box::new(client_io);
        let (reader, _client_writer) = tokio::io::split(client);
        let (mut sink_reader, sink_writer) = tokio::io::duplex(1 << 16);
        let sink: BoxedStream = Box::new(sink_writer);
        let (_sink_unused, writer) = tokio::io::split(sink);
        let expected = data.clone();
        let writer_task = tokio::spawn(async move {
            server_io.write_all(&data).await.unwrap();
            server_io.shutdown().await.unwrap();
        });
        let started = Instant::now();
        copy_limited(reader, writer, limit).await.unwrap();
        let elapsed = started.elapsed();
        writer_task.await.unwrap();
        let mut output = vec![0u8; expected.len()];
        sink_reader.read_exact(&mut output).await.unwrap();
        assert_eq!(output, expected);
        (output, elapsed)
    }

    #[tokio::test]
    async fn fallback_upload_and_download_limits() {
        let data = vec![7u8; 2100];
        let (_, limited) = limited_copy(
            data.clone(),
            FallbackLimit {
                after_bytes: 0,
                bytes_per_sec: 2000,
                burst_bytes_per_sec: 2000,
            },
        )
        .await;
        assert!(
            limited >= Duration::from_millis(40),
            "expected rate limiting delay, got {limited:?}"
        );
        let (_, unlimited) = limited_copy(
            data,
            FallbackLimit {
                after_bytes: 2100,
                bytes_per_sec: 2000,
                burst_bytes_per_sec: 2000,
            },
        )
        .await;
        assert!(
            unlimited < Duration::from_millis(40),
            "afterBytes must skip throttling, got {unlimited:?}"
        );
    }
}
