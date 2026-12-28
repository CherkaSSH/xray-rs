//! Encrypted Client Hello (ECH, RFC 9849 / draft-ietf-tls-esni-18) support.
//!
//! This module mirrors Xray-core's `transport/internet/tls/ech.go`:
//! - parsing/encoding of ECHConfigList and ECHServerKeys (base64 and PEM),
//! - HTTPS (type 65) DNS record lookup over DoH (`https://`, `h2c://`) and UDP,
//! - the global ECH config cache (`ECHCacheKey` / `GlobalECHConfigCache`),
//! - an RFC 9180 HPKE provider for rustls' `EchMode` client integration, plus
//! - a TLS 1.3 ECH server handshake layer for rustls servers.

#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]

use std::{
    fmt,
    net::SocketAddr,
    sync::{Arc, LazyLock, Mutex as StdMutex},
    time::{Duration, Instant},
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use dashmap::DashMap;
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query},
    rr::{
        Name, RData, RecordType,
        rdata::{opt::EdnsOption, svcb::SvcParamValue},
    },
};
use rand::{Rng, RngCore, rngs::OsRng};
use xray_common::{BoxedStream, Result, XrayError};
use xray_config::{SocketConfig, TLSConfig};

// ===========================================================================
// ECHConfig / ECHServerKeys wire codecs
// ===========================================================================

/// Version identifier for ECHConfig (draft-ietf-tls-esni-18 / RFC 9849).
pub const ECH_VERSION: u16 = 0xfe0d;
/// ECHConfigList bytes Xray uses when ECH config resolution fails, which makes
/// the connection fail rather than silently falling back to plaintext SNI.
pub const INVALID_ECH_CONFIG_LIST: &[u8] = &[1, 1, 4, 5, 1, 4];
/// `goech: invalid length` (kept for parity with upstream's error text).
pub const ErrInvalidLen: &str = "goech: invalid length";

/// An HPKE symmetric cipher suite as carried by `ECHConfig`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HpkeSymmetricCipherSuite {
    pub kdf_id: u16,
    pub aead_id: u16,
}

/// The `HpkeKeyConfig` portion of an `ECHConfig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HpkeKeyConfig {
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: Vec<u8>,
    pub symmetric_cipher_suites: Vec<HpkeSymmetricCipherSuite>,
}

/// A parsed ECHConfig (version + contents).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ECHConfig {
    pub version: u16,
    pub key_config: HpkeKeyConfig,
    pub maximum_name_length: u8,
    pub public_name: String,
    /// Raw ECHConfig extension bytes (already length-delimited by the codec).
    pub extensions: Vec<u8>,
}

fn read_u8(data: &[u8], at: &mut usize) -> Result<u8> {
    let b = *data
        .get(*at)
        .ok_or_else(|| XrayError::Config("truncated ECH config".into()))?;
    *at += 1;
    Ok(b)
}

fn read_u16(data: &[u8], at: &mut usize) -> Result<u16> {
    let bytes = data
        .get(*at..*at + 2)
        .ok_or_else(|| XrayError::Config("truncated ECH config".into()))?;
    *at += 2;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_vec8<'a>(data: &'a [u8], at: &mut usize) -> Result<&'a [u8]> {
    let len = usize::from(read_u8(data, at)?);
    let bytes = data
        .get(*at..*at + len)
        .ok_or_else(|| XrayError::Config("truncated ECH config".into()))?;
    *at += len;
    Ok(bytes)
}

fn read_vec16<'a>(data: &'a [u8], at: &mut usize) -> Result<&'a [u8]> {
    let len = usize::from(read_u16(data, at)?);
    let bytes = data
        .get(*at..*at + len)
        .ok_or_else(|| XrayError::Config("truncated ECH config".into()))?;
    *at += len;
    Ok(bytes)
}

fn write_vec16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| XrayError::Config("ECH config field exceeds 65535 bytes".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

impl ECHConfig {
    /// Parse a single `ECHConfig` from `data`, returning it and the number of
    /// bytes consumed.
    pub fn parse_one(data: &[u8]) -> Result<(Self, usize)> {
        let mut at = 0;
        let version = read_u16(data, &mut at)?;
        let contents_len = usize::from(read_u16(data, &mut at)?);
        let contents = data
            .get(at..at + contents_len)
            .ok_or_else(|| XrayError::Config("truncated ECH config contents".into()))?;
        let consumed = at + contents_len;
        let mut c = 0;
        let config_id = read_u8(contents, &mut c)?;
        let kem_id = read_u16(contents, &mut c)?;
        let public_key = read_vec16(contents, &mut c)?.to_vec();
        let suites_raw = read_vec16(contents, &mut c)?;
        if !suites_raw.len().is_multiple_of(4) {
            return Err(XrayError::Config(
                "invalid ECH symmetric cipher suite list".into(),
            ));
        }
        let mut symmetric_cipher_suites = Vec::with_capacity(suites_raw.len() / 4);
        for chunk in suites_raw.as_chunks::<4>().0 {
            symmetric_cipher_suites.push(HpkeSymmetricCipherSuite {
                kdf_id: u16::from_be_bytes([chunk[0], chunk[1]]),
                aead_id: u16::from_be_bytes([chunk[2], chunk[3]]),
            });
        }
        let maximum_name_length = read_u8(contents, &mut c)?;
        let public_name_bytes = read_vec8(contents, &mut c)?;
        let public_name = String::from_utf8(public_name_bytes.to_vec())
            .map_err(|_| XrayError::Config("invalid ECH public_name".into()))?;
        let extensions = read_vec16(contents, &mut c)?.to_vec();
        if c != contents.len() {
            return Err(XrayError::Config(
                "trailing bytes in ECH config contents".into(),
            ));
        }
        Ok((
            Self {
                version,
                key_config: HpkeKeyConfig {
                    config_id,
                    kem_id,
                    public_key,
                    symmetric_cipher_suites,
                },
                maximum_name_length,
                public_name,
                extensions,
            },
            consumed,
        ))
    }

    /// Parse an exact single `ECHConfig`.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let (config, used) = Self::parse_one(data)?;
        if used != data.len() {
            return Err(XrayError::Config("trailing bytes after ECHConfig".into()));
        }
        Ok(config)
    }

    /// Encode this `ECHConfig` (including the version and contents length).
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.version != ECH_VERSION {
            return Err(XrayError::Config(format!(
                "unsupported ECHConfig version {:#06x}",
                self.version
            )));
        }
        let mut contents = Vec::new();
        contents.push(self.key_config.config_id);
        contents.extend_from_slice(&self.key_config.kem_id.to_be_bytes());
        write_vec16(&mut contents, &self.key_config.public_key)?;
        let mut suites = Vec::with_capacity(self.key_config.symmetric_cipher_suites.len() * 4);
        for suite in &self.key_config.symmetric_cipher_suites {
            suites.extend_from_slice(&suite.kdf_id.to_be_bytes());
            suites.extend_from_slice(&suite.aead_id.to_be_bytes());
        }
        write_vec16(&mut contents, &suites)?;
        contents.push(self.maximum_name_length);
        let name_len = u8::try_from(self.public_name.len())
            .map_err(|_| XrayError::Config("ECH public_name exceeds 255 bytes".into()))?;
        contents.push(name_len);
        contents.extend_from_slice(self.public_name.as_bytes());
        write_vec16(&mut contents, &self.extensions)?;
        let mut out = Vec::with_capacity(contents.len() + 4);
        out.extend_from_slice(&self.version.to_be_bytes());
        write_vec16(&mut out, &contents)?;
        Ok(out)
    }

    /// Whether this config advertises the given HPKE (KEM, KDF, AEAD) triple.
    pub fn supports_suite(&self, kem_id: u16, kdf_id: u16, aead_id: u16) -> bool {
        self.key_config.kem_id == kem_id
            && self
                .key_config
                .symmetric_cipher_suites
                .iter()
                .any(|s| s.kdf_id == kdf_id && s.aead_id == aead_id)
    }
}

/// Split an ECHConfigList body (no leading total-length prefix) into configs.
pub fn parse_ech_configs(body: &[u8]) -> Result<Vec<ECHConfig>> {
    let mut configs = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let (config, used) = ECHConfig::parse_one(&body[at..])?;
        if used == 0 {
            return Err(XrayError::Config("invalid ECHConfig length".into()));
        }
        at += used;
        configs.push(config);
    }
    if configs.is_empty() {
        return Err(XrayError::Config("empty ECHConfigList".into()));
    }
    Ok(configs)
}

/// Encode a list of already-encoded `ECHConfig`s as an `ECHConfigList`.
pub fn encode_ech_config_list(configs: &[Vec<u8>]) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    for config in configs {
        // Validate each entry is a well-formed ECHConfig.
        ECHConfig::parse(config)?;
        body.extend_from_slice(config);
    }
    let mut out = Vec::with_capacity(body.len() + 2);
    write_vec16(&mut out, &body)?;
    Ok(out)
}

/// Parse an `ECHConfigList` wire value (2-byte total length + configs).
pub fn parse_ech_config_list(bytes: &[u8]) -> Result<Vec<ECHConfig>> {
    if bytes.len() < 2 {
        return Err(XrayError::Config("truncated ECHConfigList".into()));
    }
    let len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if bytes.len() != len + 2 {
        return Err(XrayError::Config("invalid ECHConfigList length".into()));
    }
    parse_ech_configs(&bytes[2..])
}

/// Decode either a base64 string or a PEM block (ECHCONFIG/ECH CONFIGS/…).
pub fn decode_pem_or_base64(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    if let Some(rest) = trimmed.strip_prefix("-----BEGIN ") {
        let (label, rest) = rest
            .split_once("-----")
            .ok_or_else(|| XrayError::Config("invalid PEM header".into()))?;
        let end_marker = format!("-----END {label}-----");
        let body = rest
            .split_once(&end_marker)
            .map(|(body, _)| body)
            .ok_or_else(|| XrayError::Config("missing PEM footer".into()))?;
        let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        return STANDARD
            .decode(cleaned.as_bytes())
            .map_err(|e| XrayError::Config(format!("invalid PEM base64: {e}")));
    }
    let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| STANDARD_NO_PAD.decode(cleaned.as_bytes()))
        .or_else(|_| URL_SAFE.decode(cleaned.as_bytes()))
        .or_else(|_| URL_SAFE_NO_PAD.decode(cleaned.as_bytes()))
        .map_err(|e| XrayError::Config(format!("invalid base64: {e}")))
}

/// Parse an `echConfigList` setting: base64 of an ECHConfigList or a PEM
/// `ECHCONFIG` block containing either an ECHConfigList or one ECHConfig.
pub fn parse_ech_config_list_setting(input: &str) -> Result<Vec<u8>> {
    let trimmed = input.trim();
    let is_pem = trimmed.starts_with("-----BEGIN ");
    let bytes = decode_pem_or_base64(trimmed)?;
    if bytes.len() >= 2 {
        let len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        if bytes.len() == len + 2 {
            parse_ech_configs(&bytes[2..])?;
            return Ok(bytes);
        }
    }
    if is_pem {
        // PEM ECHCONFIG commonly carries the single ECHConfig without the
        // ECHConfigList length prefix.
        if ECHConfig::parse(&bytes).is_ok() {
            return encode_ech_config_list(&[bytes]);
        }
    }
    Err(XrayError::Config("invalid ECHConfigList".into()))
}

/// A single entry of `ECHServerKeys` (`crypto/tls.EncryptedClientHelloKey`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedClientHelloKey {
    pub Config: Vec<u8>,
    pub PrivateKey: Vec<u8>,
    pub SendAsRetry: bool,
}

/// Convert raw `ECHServerKeys` bytes into keys (`ConvertToGoECHKeys`).
pub fn ConvertToGoECHKeys(data: &[u8]) -> Result<Vec<EncryptedClientHelloKey>> {
    let mut keys = Vec::new();
    let mut s = data;
    while !s.is_empty() {
        if s.len() < 2 {
            return Err(XrayError::Config(ErrInvalidLen.into()));
        }
        let key_length = usize::from(u16::from_be_bytes([s[0], s[1]]));
        if s.len() < key_length + 4 {
            return Err(XrayError::Config(ErrInvalidLen.into()));
        }
        let config_length = usize::from(u16::from_be_bytes([s[key_length + 2], s[key_length + 3]]));
        if s.len() < 2 + key_length + 2 + config_length {
            return Err(XrayError::Config(ErrInvalidLen.into()));
        }
        let child_len = 2 + key_length + 2 + config_length;
        let child = &s[..child_len];
        if child.len() != child_len {
            return Err(XrayError::Config(ErrInvalidLen.into()));
        }
        let sk_len = usize::from(u16::from_be_bytes([child[0], child[1]]));
        if sk_len != key_length {
            return Err(XrayError::Config(ErrInvalidLen.into()));
        }
        let sk = &child[2..2 + sk_len];
        let cfg_len = usize::from(u16::from_be_bytes([
            child[2 + sk_len],
            child[2 + sk_len + 1],
        ]));
        if cfg_len != config_length || 2 + sk_len + 2 + cfg_len != child_len {
            return Err(XrayError::Config(ErrInvalidLen.into()));
        }
        let config = &child[2 + sk_len + 2..];
        keys.push(EncryptedClientHelloKey {
            Config: config.to_vec(),
            PrivateKey: sk.to_vec(),
            SendAsRetry: false,
        });
        s = &s[child_len..];
    }
    Ok(keys)
}

/// Encode keys into `ECHServerKeys` wire bytes.
pub fn encode_ech_server_keys(keys: &[EncryptedClientHelloKey]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for key in keys {
        write_vec16(&mut out, &key.PrivateKey)?;
        write_vec16(&mut out, &key.Config)?;
    }
    Ok(out)
}

/// Decode an `echServerKeys` setting (base64 or PEM) into keys.
pub fn parse_ech_server_keys_setting(input: &str) -> Result<Vec<EncryptedClientHelloKey>> {
    let bytes = decode_pem_or_base64(input)?;
    ConvertToGoECHKeys(&bytes)
}

// ===========================================================================
// RFC 9180 HPKE (DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-GCM/ChaCha20)
// ===========================================================================

pub(crate) const HPKE_KEM_X25519_SHA256: u16 = 0x0020;
pub(crate) const HPKE_KDF_SHA256: u16 = 0x0001;
pub(crate) const HPKE_AEAD_AES128_GCM: u16 = 0x0001;
pub(crate) const HPKE_AEAD_AES256_GCM: u16 = 0x0002;
pub(crate) const HPKE_AEAD_CHACHA20: u16 = 0x0003;

use aes_gcm::{
    Aes128Gcm, Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkePrivateKey, HpkePublicKey, HpkeSealer, HpkeSuite,
};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadKind {
    fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => HPKE_AEAD_AES128_GCM,
            Self::Aes256Gcm => HPKE_AEAD_AES256_GCM,
            Self::ChaCha20Poly1305 => HPKE_AEAD_CHACHA20,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    fn seal(self, key: &[u8], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: plaintext,
            aad,
        };
        let result = match self {
            Self::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map_err(|_| XrayError::Tls("invalid HPKE AES-128 key".into()))?
                .encrypt(aes_gcm::Nonce::from_slice(nonce), payload),
            Self::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(|_| XrayError::Tls("invalid HPKE AES-256 key".into()))?
                .encrypt(aes_gcm::Nonce::from_slice(nonce), payload),
            Self::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| XrayError::Tls("invalid HPKE ChaCha20 key".into()))?
                .encrypt(chacha20poly1305::Nonce::from_slice(nonce), payload),
        };
        result.map_err(|_| XrayError::Tls("HPKE encryption failed".into()))
    }

    fn open(self, key: &[u8], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        let payload = Payload {
            msg: ciphertext,
            aad,
        };
        let result = match self {
            Self::Aes128Gcm => Aes128Gcm::new_from_slice(key)
                .map_err(|_| XrayError::Tls("invalid HPKE AES-128 key".into()))?
                .decrypt(aes_gcm::Nonce::from_slice(nonce), payload),
            Self::Aes256Gcm => Aes256Gcm::new_from_slice(key)
                .map_err(|_| XrayError::Tls("invalid HPKE AES-256 key".into()))?
                .decrypt(aes_gcm::Nonce::from_slice(nonce), payload),
            Self::ChaCha20Poly1305 => ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| XrayError::Tls("invalid HPKE ChaCha20 key".into()))?
                .decrypt(chacha20poly1305::Nonce::from_slice(nonce), payload),
        };
        result.map_err(|_| XrayError::Tls("HPKE decryption failed".into()))
    }
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(if salt.is_empty() { None } else { Some(salt) }, ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(prk.as_slice());
    out
}

fn hkdf_expand_all(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    let hk =
        Hkdf::<Sha256>::from_prk(prk).map_err(|_| XrayError::Tls("invalid HPKE PRK".into()))?;
    hk.expand(info, out)
        .map_err(|_| XrayError::Tls("HPKE HKDF expand failed".into()))
}

fn kem_suite_id() -> [u8; 5] {
    let mut out = [0u8; 5];
    out[..3].copy_from_slice(b"KEM");
    out[3..].copy_from_slice(&HPKE_KEM_X25519_SHA256.to_be_bytes());
    out
}

fn hpke_suite_id(kdf_id: u16, aead_id: u16) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[..4].copy_from_slice(b"HPKE");
    out[4..6].copy_from_slice(&HPKE_KEM_X25519_SHA256.to_be_bytes());
    out[6..8].copy_from_slice(&kdf_id.to_be_bytes());
    out[8..].copy_from_slice(&aead_id.to_be_bytes());
    out
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled_ikm = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled_ikm.extend_from_slice(b"HPKE-v1");
    labeled_ikm.extend_from_slice(suite_id);
    labeled_ikm.extend_from_slice(label);
    labeled_ikm.extend_from_slice(ikm);
    hkdf_extract(salt, &labeled_ikm)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let mut full = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    full.extend_from_slice(&(out.len() as u16).to_be_bytes());
    full.extend_from_slice(b"HPKE-v1");
    full.extend_from_slice(suite_id);
    full.extend_from_slice(label);
    full.extend_from_slice(info);
    hkdf_expand_all(prk, &full, out)
}

fn x25519_dh(sk: &[u8; 32], pk: &[u8; 32]) -> Result<[u8; 32]> {
    let secret = X25519StaticSecret::from(*sk);
    let public = X25519PublicKey::from(*pk);
    let shared = secret.diffie_hellman(&public);
    if !shared.was_contributory() {
        return Err(XrayError::Tls("HPKE X25519 low-order public key".into()));
    }
    Ok(shared.to_bytes())
}

fn dhkem_extract_and_expand(dh: &[u8], kem_context: &[u8]) -> Result<[u8; 32]> {
    let suite_id = kem_suite_id();
    let eae_prk = labeled_extract(&suite_id, b"", b"eae_prk", dh);
    let mut out = [0u8; 32];
    labeled_expand(&suite_id, &eae_prk, b"shared_secret", kem_context, &mut out)?;
    Ok(out)
}

struct HpkeSchedule {
    key: Vec<u8>,
    base_nonce: [u8; 12],
}

fn hpke_key_schedule(
    kdf_id: u16,
    aead: AeadKind,
    shared: &[u8],
    info: &[u8],
) -> Result<HpkeSchedule> {
    let suite_id = hpke_suite_id(kdf_id, aead.id());
    let psk_id_hash = labeled_extract(&suite_id, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(&suite_id, b"", b"info_hash", info);
    let mut context = Vec::with_capacity(1 + 32 + 32);
    context.push(0u8); // mode_base
    context.extend_from_slice(&psk_id_hash);
    context.extend_from_slice(&info_hash);
    let secret = labeled_extract(&suite_id, shared, b"secret", b"");
    let mut key = vec![0u8; aead.key_len()];
    labeled_expand(&suite_id, &secret, b"key", &context, &mut key)?;
    let mut base_nonce = [0u8; 12];
    labeled_expand(&suite_id, &secret, b"base_nonce", &context, &mut base_nonce)?;
    Ok(HpkeSchedule { key, base_nonce })
}

#[derive(Debug)]
struct HpkeSealerImpl {
    aead: AeadKind,
    key: Vec<u8>,
    base_nonce: [u8; 12],
    seq: u64,
}

impl HpkeSealer for HpkeSealerImpl {
    fn seal(
        &mut self,
        aad: &[u8],
        plaintext: &[u8],
    ) -> std::result::Result<Vec<u8>, rustls::Error> {
        let mut nonce = self.base_nonce;
        for (b, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| rustls::Error::General("HPKE sequence exhausted".into()))?;
        self.aead
            .seal(&self.key, &nonce, aad, plaintext)
            .map_err(|e| rustls::Error::General(e.to_string()))
    }
}

#[derive(Debug)]
struct HpkeOpenerImpl {
    aead: AeadKind,
    key: Vec<u8>,
    base_nonce: [u8; 12],
    seq: u64,
}

impl rustls::crypto::hpke::HpkeOpener for HpkeOpenerImpl {
    fn open(
        &mut self,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> std::result::Result<Vec<u8>, rustls::Error> {
        let mut nonce = self.base_nonce;
        for (b, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| rustls::Error::General("HPKE sequence exhausted".into()))?;
        self.aead
            .open(&self.key, &nonce, aad, ciphertext)
            .map_err(|e| rustls::Error::General(e.to_string()))
    }
}

pub(crate) struct HpkeSuiteImpl {
    kdf_id: u16,
    aead: AeadKind,
}

impl fmt::Debug for HpkeSuiteImpl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkeSuiteImpl")
            .field("kem_id", &HPKE_KEM_X25519_SHA256)
            .field("kdf_id", &self.kdf_id)
            .field("aead_id", &self.aead.id())
            .finish()
    }
}

impl HpkeSuiteImpl {
    fn rustls_suite(&self) -> HpkeSuite {
        use rustls::internal::msgs::{
            enums::{HpkeAead, HpkeKdf, HpkeKem},
            handshake::HpkeSymmetricCipherSuite,
        };
        HpkeSuite {
            kem: HpkeKem::DHKEM_X25519_HKDF_SHA256,
            sym: HpkeSymmetricCipherSuite {
                kdf_id: HpkeKdf::HKDF_SHA256,
                aead_id: match self.aead {
                    AeadKind::Aes128Gcm => HpkeAead::AES_128_GCM,
                    AeadKind::Aes256Gcm => HpkeAead::AES_256_GCM,
                    AeadKind::ChaCha20Poly1305 => HpkeAead::CHACHA20_POLY_1305,
                },
            },
        }
    }

    fn schedule_from_recipient(
        &self,
        info: &[u8],
        public_key: &[u8],
    ) -> std::result::Result<([u8; 32], HpkeSchedule), rustls::Error> {
        let pk: [u8; 32] = public_key
            .try_into()
            .map_err(|_| rustls::Error::General("invalid HPKE public key length".into()))?;
        let eph = X25519StaticSecret::random_from_rng(OsRng);
        let eph_public = X25519PublicKey::from(&eph).to_bytes();
        let dh =
            x25519_dh(&eph.to_bytes(), &pk).map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut kem_context = [0u8; 64];
        kem_context[..32].copy_from_slice(&eph_public);
        kem_context[32..].copy_from_slice(&pk);
        let shared = dhkem_extract_and_expand(&dh, &kem_context)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let schedule = hpke_key_schedule(self.kdf_id, self.aead, &shared, info)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        Ok((eph_public, schedule))
    }

    fn schedule_from_sender(
        &self,
        info: &[u8],
        enc: &[u8],
        secret_key: &[u8],
    ) -> std::result::Result<HpkeSchedule, rustls::Error> {
        let enc: [u8; 32] = enc
            .try_into()
            .map_err(|_| rustls::Error::General("invalid HPKE enc length".into()))?;
        let sk: [u8; 32] = secret_key
            .try_into()
            .map_err(|_| rustls::Error::General("invalid HPKE private key length".into()))?;
        let pk = X25519PublicKey::from(&X25519StaticSecret::from(sk)).to_bytes();
        let dh = x25519_dh(&sk, &enc).map_err(|e| rustls::Error::General(e.to_string()))?;
        let mut kem_context = [0u8; 64];
        kem_context[..32].copy_from_slice(&enc);
        kem_context[32..].copy_from_slice(&pk);
        let shared = dhkem_extract_and_expand(&dh, &kem_context)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        hpke_key_schedule(self.kdf_id, self.aead, &shared, info)
            .map_err(|e| rustls::Error::General(e.to_string()))
    }
}

impl Hpke for HpkeSuiteImpl {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &HpkePublicKey,
    ) -> std::result::Result<(EncapsulatedSecret, Vec<u8>), rustls::Error> {
        let (enc, schedule) = self.schedule_from_recipient(info, &pub_key.0)?;
        let ciphertext = self
            .aead
            .seal(&schedule.key, &schedule.base_nonce, aad, plaintext)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        Ok((EncapsulatedSecret(enc.to_vec()), ciphertext))
    }

    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &HpkePublicKey,
    ) -> std::result::Result<(EncapsulatedSecret, Box<dyn HpkeSealer + 'static>), rustls::Error>
    {
        let (enc, schedule) = self.schedule_from_recipient(info, &pub_key.0)?;
        Ok((
            EncapsulatedSecret(enc.to_vec()),
            Box::new(HpkeSealerImpl {
                aead: self.aead,
                key: schedule.key,
                base_nonce: schedule.base_nonce,
                seq: 0,
            }),
        ))
    }

    fn open(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> std::result::Result<Vec<u8>, rustls::Error> {
        let schedule = self.schedule_from_sender(info, &enc.0, secret_key.secret_bytes())?;
        self.aead
            .open(&schedule.key, &schedule.base_nonce, aad, ciphertext)
            .map_err(|e| rustls::Error::General(e.to_string()))
    }

    fn setup_opener(
        &self,
        enc: &EncapsulatedSecret,
        info: &[u8],
        secret_key: &HpkePrivateKey,
    ) -> std::result::Result<Box<dyn rustls::crypto::hpke::HpkeOpener + 'static>, rustls::Error>
    {
        let schedule = self.schedule_from_sender(info, &enc.0, secret_key.secret_bytes())?;
        Ok(Box::new(HpkeOpenerImpl {
            aead: self.aead,
            key: schedule.key,
            base_nonce: schedule.base_nonce,
            seq: 0,
        }))
    }

    fn generate_key_pair(
        &self,
    ) -> std::result::Result<(HpkePublicKey, HpkePrivateKey), rustls::Error> {
        let mut sk = [0u8; 32];
        OsRng.fill_bytes(&mut sk);
        let pk = X25519PublicKey::from(&X25519StaticSecret::from(sk)).to_bytes();
        Ok((
            HpkePublicKey(pk.to_vec()),
            HpkePrivateKey::from(sk.to_vec()),
        ))
    }

    fn suite(&self) -> HpkeSuite {
        self.rustls_suite()
    }
}

pub(crate) static HPKE_AES_128_GCM_SHA256: HpkeSuiteImpl = HpkeSuiteImpl {
    kdf_id: HPKE_KDF_SHA256,
    aead: AeadKind::Aes128Gcm,
};
pub(crate) static HPKE_AES_256_GCM_SHA256: HpkeSuiteImpl = HpkeSuiteImpl {
    kdf_id: HPKE_KDF_SHA256,
    aead: AeadKind::Aes256Gcm,
};
pub(crate) static HPKE_CHACHA20_SHA256: HpkeSuiteImpl = HpkeSuiteImpl {
    kdf_id: HPKE_KDF_SHA256,
    aead: AeadKind::ChaCha20Poly1305,
};

pub(crate) static HPKE_SUITES: &[&dyn Hpke] = &[
    &HPKE_AES_128_GCM_SHA256,
    &HPKE_AES_256_GCM_SHA256,
    &HPKE_CHACHA20_SHA256,
];

pub(crate) fn hpke_suite_for(kdf_id: u16, aead_id: u16) -> Option<&'static HpkeSuiteImpl> {
    if kdf_id != HPKE_KDF_SHA256 {
        return None;
    }
    match aead_id {
        HPKE_AEAD_AES128_GCM => Some(&HPKE_AES_128_GCM_SHA256),
        HPKE_AEAD_AES256_GCM => Some(&HPKE_AES_256_GCM_SHA256),
        HPKE_AEAD_CHACHA20 => Some(&HPKE_CHACHA20_SHA256),
        _ => None,
    }
}

// ===========================================================================
// HTTPS (type 65) lookup, DoH/UDP transport, and the global ECH cache
// ===========================================================================

fn invalid_config_error(message: impl fmt::Display) -> XrayError {
    XrayError::Tls(format!("ECH: {message}"))
}

fn fqdn(domain: &str) -> String {
    if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    }
}

fn random_padding(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect()
}

fn build_query(domain: &str, id: u16, edns: bool) -> Result<Vec<u8>> {
    let name = Name::from_ascii(fqdn(domain))
        .map_err(|e| invalid_config_error(format!("invalid ECH domain: {e}")))?;
    let mut msg = Message::new();
    msg.set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true);
    msg.add_query(Query::query(name, RecordType::HTTPS));
    if edns {
        let padding_len = rand::thread_rng().gen_range(100..300);
        let edns = msg.extensions_mut().get_or_insert_with(Edns::new);
        edns.set_max_payload(4096);
        edns.set_dnssec_ok(false);
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, vec![0u8; padding_len]));
    }
    msg.to_vec()
        .map_err(|e| invalid_config_error(format!("cannot pack DNS query: {e}")))
}

async fn resolve_host(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| invalid_config_error(format!("cannot resolve {host}: {e}")))?
        .next()
        .ok_or_else(|| invalid_config_error(format!("no address for {host}")))
}

async fn connect_tcp(
    addr: SocketAddr,
    sockopt: Option<&SocketConfig>,
) -> Result<tokio::net::TcpStream> {
    if sockopt.is_none() {
        return tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| invalid_config_error(format!("cannot connect to ECH DNS server: {e}")));
    }
    let cfg = sockopt.cloned();
    let stream = tokio::task::spawn_blocking(move || {
        let domain = if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        if let Some(cfg) = cfg.as_ref() {
            crate::sockopt::apply_sockopt(&socket, cfg)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
        }
        socket.connect(&addr.into())?;
        socket.set_nonblocking(true)?;
        let std_stream: std::net::TcpStream = socket.into();
        Ok::<_, std::io::Error>(std_stream)
    })
    .await
    .map_err(|e| invalid_config_error(format!("cannot connect to ECH DNS server: {e}")))?
    .map_err(|e| invalid_config_error(format!("cannot connect to ECH DNS server: {e}")))?;
    tokio::net::TcpStream::from_std(stream)
        .map_err(|e| invalid_config_error(format!("cannot use ECH DNS socket: {e}")))
}

async fn doh_post(server: &str, body: Vec<u8>, sockopt: Option<&SocketConfig>) -> Result<Vec<u8>> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .no_proxy();
    if let Some(cfg) = sockopt
        && !cfg.Interface.is_empty()
    {
        builder = builder.interface(&cfg.Interface);
    }
    let client = builder
        .build()
        .map_err(|e| invalid_config_error(format!("cannot create DoH client: {e}")))?;
    let request = client
        .post(server)
        .header("Accept", "application/dns-message")
        .header("Content-Type", "application/dns-message")
        .header(
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        )
        .header("X-Padding", random_padding(rand::thread_rng().gen_range(100..1000)))
        .body(body);
    let response = request
        .send()
        .await
        .map_err(|e| invalid_config_error(format!("DoH query failed: {e}")))?;
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|e| invalid_config_error(format!("DoH response failed: {e}")))?;
    if status != reqwest::StatusCode::OK {
        return Err(invalid_config_error(format!(
            "query failed with response code: {}",
            status.as_u16()
        )));
    }
    Ok(bytes.to_vec())
}

async fn h2c_post(server: &str, body: Vec<u8>, sockopt: Option<&SocketConfig>) -> Result<Vec<u8>> {
    let url = url::Url::parse(server)
        .map_err(|e| invalid_config_error(format!("invalid h2c ECH DNS server: {e}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| invalid_config_error("h2c ECH DNS server has no host"))?;
    let port = url.port().unwrap_or(80);
    let addr = resolve_host(host, port).await?;
    let tcp = connect_tcp(addr, sockopt).await?;
    let (mut send_request, conn) = h2::client::Builder::new()
        .initial_window_size(6 * 1024 * 1024)
        .handshake::<_, Bytes>(tcp)
        .await
        .map_err(|e| invalid_config_error(format!("h2c handshake failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let uri = http::Uri::builder()
        .scheme("http")
        .authority(format!("{host}:{port}"))
        .path_and_query(path)
        .build()
        .map_err(|e| invalid_config_error(format!("invalid h2c URI: {e}")))?;
    let request = http::Request::builder()
        .method("POST")
        .uri(uri)
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .header(
            "x-padding",
            random_padding(rand::thread_rng().gen_range(100..1000)),
        )
        .body(())
        .map_err(|e| invalid_config_error(format!("invalid h2c request: {e}")))?;
    let (response, mut send_stream) = send_request
        .send_request(request, false)
        .map_err(|e| invalid_config_error(format!("h2c request failed: {e}")))?;
    send_stream
        .send_data(Bytes::from(body), true)
        .map_err(|e| invalid_config_error(format!("h2c request body failed: {e}")))?;
    let response = response
        .await
        .map_err(|e| invalid_config_error(format!("h2c response failed: {e}")))?;
    let status = response.status();
    if status != http::StatusCode::OK {
        return Err(invalid_config_error(format!(
            "query failed with response code: {}",
            status.as_u16()
        )));
    }
    let mut response_body = response.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = response_body.data().await {
        let chunk = chunk.map_err(|e| invalid_config_error(format!("h2c body failed: {e}")))?;
        let _ = response_body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

async fn udp_exchange(
    addr: SocketAddr,
    query: Vec<u8>,
    sockopt: Option<&SocketConfig>,
) -> Result<Vec<u8>> {
    let fut = async move {
        let domain = if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
                .map_err(|e| invalid_config_error(format!("cannot create UDP socket: {e}")))?;
        if let Some(cfg) = sockopt {
            crate::sockopt::apply_sockopt(&socket, cfg)?;
        }
        let local: SocketAddr = if addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("valid IPv4 wildcard")
        } else {
            "[::]:0".parse().expect("valid IPv6 wildcard")
        };
        socket
            .bind(&local.into())
            .map_err(|e| invalid_config_error(format!("cannot bind UDP socket: {e}")))?;
        socket
            .set_nonblocking(true)
            .map_err(|e| invalid_config_error(format!("cannot configure UDP socket: {e}")))?;
        let std_socket: std::net::UdpSocket = socket.into();
        let udp = tokio::net::UdpSocket::from_std(std_socket)
            .map_err(|e| invalid_config_error(format!("cannot use UDP socket: {e}")))?;
        udp.connect(addr)
            .await
            .map_err(|e| invalid_config_error(format!("cannot connect UDP socket: {e}")))?;
        udp.send(&query)
            .await
            .map_err(|e| invalid_config_error(format!("cannot send ECH DNS query: {e}")))?;
        let mut buf = vec![0u8; 4096];
        let n = udp
            .recv(&mut buf)
            .await
            .map_err(|e| invalid_config_error(format!("cannot read ECH DNS response: {e}")))?;
        buf.truncate(n);
        Ok(buf)
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .map_err(|_| XrayError::Timeout)?
}

fn extract_ech_answer(response: &[u8], domain: &str) -> Result<(Vec<u8>, u32)> {
    let msg = Message::from_vec(response)
        .map_err(|e| invalid_config_error(format!("failed to unpack dns response for ECH: {e}")))?;
    let wanted = domain.trim_end_matches('.');
    for record in msg.answers() {
        let Some(RData::HTTPS(https)) = record.data() else {
            continue;
        };
        if !record
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(wanted)
        {
            continue;
        }
        for (_, value) in https.svc_params() {
            if let SvcParamValue::EchConfig(ech) = value {
                // hickory-proto strips the redundant u16 length prefix from the
                // SVCB value; restore it for rustls ECHConfigListBytes.
                let len = u16::try_from(ech.0.len())
                    .map_err(|_| invalid_config_error("ECH config from DNS exceeds 65535 bytes"))?;
                let mut out = Vec::with_capacity(ech.0.len() + 2);
                out.extend_from_slice(&len.to_be_bytes());
                out.extend_from_slice(&ech.0);
                return Ok((out, record.ttl()));
            }
        }
    }
    Err(invalid_config_error(
        "no valid ECH config found in DNS response",
    ))
}

/// Query an HTTPS resource record for `domain` from `server`.
///
/// `server` is `https://…`, `h2c://…`, or `udp://host[:port]`.
pub async fn dnsQuery(
    server: &str,
    domain: &str,
    sockopt: Option<&SocketConfig>,
) -> Result<(Vec<u8>, u32)> {
    let response = if server.starts_with("https://") {
        let query = build_query(domain, 0, true)?;
        doh_post(server, query, sockopt).await?
    } else if server.starts_with("h2c://") {
        let query = build_query(domain, 0, true)?;
        h2c_post(server, query, sockopt).await?
    } else if server.starts_with("udp://") {
        let url = url::Url::parse(server).map_err(|e| {
            invalid_config_error(format!("failed to parse udp dns server {server}: {e}"))
        })?;
        let host = url.host_str().ok_or_else(|| {
            invalid_config_error(format!("udp dns server missing host: {server}"))
        })?;
        let port = url.port().unwrap_or(53);
        let addr = resolve_host(host, port).await?;
        let id = rand::thread_rng().gen_range(0..=u16::MAX);
        let query = build_query(domain, id, false)?;
        udp_exchange(addr, query, sockopt).await?
    } else {
        return Err(invalid_config_error(format!(
            "unsupported ECH DNS server: {server}"
        )));
    };
    extract_ech_answer(&response, domain)
}

/// Cache key for the global ECH config cache (`ECHCacheKey` in Go).
pub fn ECHCacheKey(server: &str, domain: &str, sockopt: Option<&SocketConfig>) -> String {
    let ptr = sockopt
        .map(|s| s as *const SocketConfig)
        .unwrap_or(std::ptr::null());
    format!("{server}|{domain}|{ptr:p}")
}

/// Per-server/domain cached ECH configuration.
pub struct ECHConfigCache {
    config_record: StdMutex<Option<(Vec<u8>, Instant)>>,
    pub UpdateLock: Arc<tokio::sync::Mutex<()>>,
}

impl Default for ECHConfigCache {
    fn default() -> Self {
        Self {
            config_record: StdMutex::new(None),
            UpdateLock: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

impl fmt::Debug for ECHConfigCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ECHConfigCache").finish_non_exhaustive()
    }
}

impl ECHConfigCache {
    fn cached(&self) -> Option<(Vec<u8>, Instant)> {
        self.config_record
            .lock()
            .ok()
            .and_then(|record| record.clone())
    }

    /// Update the cached ECH config for `domain` from `server`.
    pub async fn Update(
        &self,
        domain: &str,
        server: &str,
        isLockedUpdate: bool,
        sockopt: Option<&SocketConfig>,
    ) -> Result<Vec<u8>> {
        let _guard = if isLockedUpdate {
            None
        } else {
            Some(self.UpdateLock.lock().await)
        };
        if let Some((config, expire)) = self.cached()
            && expire > Instant::now()
        {
            return Ok(config);
        }
        let (config, ttl) = dnsQuery(server, domain, sockopt).await?;
        let expire = Instant::now() + Duration::from_secs(u64::from(ttl));
        if let Ok(mut record) = self.config_record.lock() {
            *record = Some((config.clone(), expire));
        }
        Ok(config)
    }
}

/// Global ECH cache keyed by [`ECHCacheKey`].
pub static GlobalECHConfigCache: LazyLock<DashMap<String, Arc<ECHConfigCache>>> =
    LazyLock::new(DashMap::new);

/// Return the ECH config for `domain` from `server`, using the global cache.
pub async fn QueryRecord(
    domain: &str,
    server: &str,
    sockopt: Option<&SocketConfig>,
) -> Result<Vec<u8>> {
    let key = ECHCacheKey(server, domain, sockopt);
    let cache = GlobalECHConfigCache
        .entry(key)
        .or_insert_with(|| Arc::new(ECHConfigCache::default()))
        .clone();
    if let Some((config, expire)) = cache.cached()
        && expire > Instant::now()
    {
        return Ok(config);
    }
    let now = Instant::now();
    let initial_or_too_old = match cache.cached() {
        None => true,
        Some((_, expire)) => expire + Duration::from_secs(4 * 3600) < now,
    };
    if initial_or_too_old {
        return cache.Update(domain, server, false, sockopt).await;
    }
    let old = cache.cached().map(|(config, _)| config).unwrap_or_default();
    if let Ok(guard) = cache.UpdateLock.clone().try_lock_owned()
        && let Ok(handle) = tokio::runtime::Handle::try_current()
    {
        let cache_clone = cache.clone();
        let domain_owned = domain.to_owned();
        let server_owned = server.to_owned();
        let sockopt_owned = sockopt.cloned();
        handle.spawn(async move {
            let _guard = guard;
            let _ = cache_clone
                .Update(&domain_owned, &server_owned, true, sockopt_owned.as_ref())
                .await;
        });
    }
    Ok(old)
}

/// Result of [`ApplyECH`] for a TLS config.
#[derive(Clone, Debug, Default)]
pub struct ECHSettings {
    pub server_keys: Vec<EncryptedClientHelloKey>,
    pub config_list: Option<Vec<u8>>,
}

fn is_domain_name(name: &str) -> bool {
    !name.is_empty() && name.parse::<std::net::IpAddr>().is_err()
}

pub(crate) async fn resolve_config_list(
    ech_config_list: &str,
    server_name: &str,
    sockopt: Option<&SocketConfig>,
) -> Result<Vec<u8>> {
    if ech_config_list.contains("://") {
        let (name_to_query, dns_server) = match ech_config_list.split_once('+') {
            Some((domain, server)) => (domain.to_owned(), server.to_owned()),
            None => (String::new(), ech_config_list.to_owned()),
        };
        let name_to_query = if name_to_query.is_empty() {
            if is_domain_name(server_name) {
                server_name.to_owned()
            } else {
                String::new()
            }
        } else {
            name_to_query
        };
        if name_to_query.is_empty() {
            return Err(XrayError::Config(
                "Using DNS for ECH Config needs serverName or use Server format example.com+https://1.1.1.1/dns-query".into(),
            ));
        }
        QueryRecord(&name_to_query, &dns_server, sockopt)
            .await
            .map_err(|e| {
                XrayError::Tls(format!(
                    "Failed to query ECH DNS record for domain: {name_to_query} at server: {dns_server}: {e}"
                ))
            })
    } else {
        parse_ech_config_list_setting(ech_config_list)
            .map_err(|e| XrayError::Tls(format!("Failed to unmarshal ECHConfigList: {e}")))
    }
}

/// Apply ECH settings (`ApplyECH` in Xray-core).
pub async fn ApplyECH(c: &TLSConfig, server_name: &str) -> Result<ECHSettings> {
    let mut settings = ECHSettings::default();
    if !c.ECHServerKeys.is_empty() {
        settings.server_keys = parse_ech_server_keys_setting(&c.ECHServerKeys)
            .map_err(|e| XrayError::Tls(format!("Failed to unmarshal ECHKeySetList: {e}")))?;
    }
    if !c.ECHConfigList.is_empty() {
        settings.config_list = Some(
            resolve_config_list(
                &c.ECHConfigList,
                server_name,
                c.ECHSocketSettings.as_deref(),
            )
            .await?,
        );
    }
    Ok(settings)
}

// ===========================================================================
// TLS 1.3 ECH server engine (RFC 9849 server-side decryption)
// ===========================================================================

use std::{
    io,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll, ready},
};

use ml_kem::{TryKeyInit, kem::Encapsulate};
use ring::{aead, digest, hkdf as ring_hkdf, hmac};
use rustls::{SignatureScheme, sign::CertifiedKey};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_common::{AsyncStream, RawBypassHandle};

const MAX_PLAIN: usize = 16 * 1024;
const MAX_HANDSHAKE: usize = 1 << 18;
const TLS_HANDSHAKE: u8 = 22;
const TLS_APPLICATION_DATA: u8 = 23;
const TLS_ALERT: u8 = 21;
const TLS_CCS: u8 = 20;

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_ECH: u16 = 0xfe0d;
const EXT_ECH_OUTER_EXTENSIONS: u16 = 0xfd00;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519MLKEM768: u16 = 0x11ec;
const MLKEM768_ENCAP_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

#[derive(Clone, Debug)]
pub(crate) struct ServerECHKey {
    config_bytes: Vec<u8>,
    config: ECHConfig,
    private_key: [u8; 32],
}

/// ECH server-side key set parsed from `echServerKeys`.
#[derive(Clone, Debug)]
pub(crate) struct ServerECH {
    keys: Vec<ServerECHKey>,
}

pub(crate) enum ServerEchOutcome {
    Accepted(BoxedStream),
    PassThrough(BoxedStream),
}

struct BytesReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BytesReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| XrayError::Tls("TLS length overflow".into()))?;
        let out = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| XrayError::Tls("truncated TLS message".into()))?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn vec8(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    fn vec16(&mut self) -> Result<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

fn push_vec8(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u8::try_from(data.len())
        .map_err(|_| XrayError::Tls("TLS field exceeds 255 bytes".into()))?;
    out.push(len);
    out.extend_from_slice(data);
    Ok(())
}

fn push_vec16(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u16::try_from(data.len())
        .map_err(|_| XrayError::Tls("TLS field exceeds 65535 bytes".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(data);
    Ok(())
}

fn push_vec24(out: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len =
        u32::try_from(data.len()).map_err(|_| XrayError::Tls("TLS field exceeds 16 MiB".into()))?;
    if len > 0xff_ffff {
        return Err(XrayError::Tls("TLS field exceeds 24-bit length".into()));
    }
    out.push((len >> 16) as u8);
    out.push((len >> 8) as u8);
    out.push(len as u8);
    out.extend_from_slice(data);
    Ok(())
}

fn push_extension(out: &mut Vec<u8>, typ: u16, data: &[u8]) -> Result<()> {
    out.extend_from_slice(&typ.to_be_bytes());
    push_vec16(out, data)
}

fn handshake_message(kind: u8, body: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(kind);
    push_vec24(&mut out, body)?;
    Ok(out)
}

fn u24(bytes: &[u8]) -> usize {
    (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2])
}

#[derive(Clone)]
struct RawExtension {
    typ: u16,
    data: Vec<u8>,
    raw: Vec<u8>,
}

struct ParsedClientHello {
    version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    cipher_suites_raw: Vec<u8>,
    cipher_suites: Vec<u16>,
    compression_raw: Vec<u8>,
    extensions: Vec<RawExtension>,
}

fn parse_client_hello(body: &[u8], allow_padding: bool) -> Result<ParsedClientHello> {
    let mut r = BytesReader::new(body);
    let version = r.u16()?;
    let random: [u8; 32] = r
        .take(32)?
        .try_into()
        .map_err(|_| XrayError::Tls("invalid ClientHello random".into()))?;
    let session_id = r.vec8()?.to_vec();
    let ciphers = r.vec16()?;
    let mut cipher_suites_raw = Vec::with_capacity(ciphers.len() + 2);
    push_vec16(&mut cipher_suites_raw, ciphers)?;
    if !ciphers.len().is_multiple_of(2) {
        return Err(XrayError::Tls("odd ClientHello cipher suite list".into()));
    }
    let cipher_suites = ciphers
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect();
    let comp = r.vec8()?;
    let mut compression_raw = Vec::with_capacity(comp.len() + 1);
    compression_raw.push(comp.len() as u8);
    compression_raw.extend_from_slice(comp);
    let mut extensions = Vec::new();
    if r.remaining() > 0 {
        let exts_raw = r.vec16()?;
        let mut er = BytesReader::new(exts_raw);
        while er.remaining() > 0 {
            let start = er.pos;
            let typ = er.u16()?;
            let data = er.vec16()?.to_vec();
            let raw = exts_raw[start..er.pos].to_vec();
            extensions.push(RawExtension { typ, data, raw });
        }
    }
    if !allow_padding && r.remaining() != 0 {
        return Err(XrayError::Tls("trailing bytes in ClientHello".into()));
    }
    Ok(ParsedClientHello {
        version,
        random,
        session_id,
        cipher_suites_raw,
        cipher_suites,
        compression_raw,
        extensions,
    })
}

fn parse_extension_type_list(data: &[u8]) -> Result<Vec<u16>> {
    // rustls encodes Vec<ExtensionType> with a one-byte list length; the TLS
    // spec's `<2..>` vector form uses a two-byte list length. Accept both as
    // well as a bare list so servers interoperate with BoringSSL/Go clients.
    let entries = if data.len() >= 2
        && usize::from(u16::from_be_bytes([data[0], data[1]])) == data.len() - 2
    {
        &data[2..]
    } else if !data.is_empty() && usize::from(data[0]) == data.len() - 1 {
        &data[1..]
    } else if data.len().is_multiple_of(2) {
        data
    } else {
        return Err(XrayError::Tls("invalid ECH outer_extensions list".into()));
    };
    Ok(entries
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect())
}

fn find_extension(exts: &[RawExtension], typ: u16) -> Option<&RawExtension> {
    exts.iter().find(|e| e.typ == typ)
}

fn inner_extensions_after_decompress(
    inner: &ParsedClientHello,
    outer: &ParsedClientHello,
) -> Result<Vec<RawExtension>> {
    let mut raw = Vec::new();
    for ext in &inner.extensions {
        if ext.typ == EXT_ECH_OUTER_EXTENSIONS {
            for typ in parse_extension_type_list(&ext.data)? {
                let outer_ext = find_extension(&outer.extensions, typ).ok_or_else(|| {
                    XrayError::Tls(format!(
                        "ECH outer_extensions references missing extension {typ:#06x}"
                    ))
                })?;
                raw.extend_from_slice(&outer_ext.raw);
            }
        } else {
            raw.extend_from_slice(&ext.raw);
        }
    }
    let mut out = Vec::new();
    let mut r = BytesReader::new(&raw);
    while r.remaining() > 0 {
        let start = r.pos;
        let typ = r.u16()?;
        let data = r.vec16()?.to_vec();
        let raw_ext = raw[start..r.pos].to_vec();
        out.push(RawExtension {
            typ,
            data,
            raw: raw_ext,
        });
    }
    Ok(out)
}

fn parse_u16_list(data: &[u8]) -> Result<Vec<u16>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    if !list.len().is_multiple_of(2) {
        return Err(XrayError::Tls("invalid TLS u16 list".into()));
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect())
}

fn parse_sni(data: &[u8]) -> Result<Option<String>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    let mut lr = BytesReader::new(list);
    while lr.remaining() > 0 {
        let name_type = lr.u8()?;
        let name = lr.vec16()?;
        if name_type == 0 {
            let name = std::str::from_utf8(name)
                .map_err(|_| XrayError::Tls("invalid ECH SNI".into()))?
                .trim_end_matches('.')
                .to_owned();
            return Ok(Some(name));
        }
    }
    Ok(None)
}

fn parse_alpn_list(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    let mut lr = BytesReader::new(list);
    let mut out = Vec::new();
    while lr.remaining() > 0 {
        out.push(lr.vec8()?.to_vec());
    }
    Ok(out)
}

fn parse_key_shares(data: &[u8]) -> Result<Vec<(u16, Vec<u8>)>> {
    let mut r = BytesReader::new(data);
    let list = r.vec16()?;
    let mut lr = BytesReader::new(list);
    let mut out = Vec::new();
    while lr.remaining() > 0 {
        let group = lr.u16()?;
        let key = lr.vec16()?.to_vec();
        out.push((group, key));
    }
    Ok(out)
}

// ---- TLS 1.3 key schedule and record layer (ring) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TlsSuite {
    Aes128Sha256,
    Aes256Sha384,
    ChaCha20Sha256,
}

impl TlsSuite {
    fn from_id(id: u16) -> Option<Self> {
        match id {
            0x1301 => Some(Self::Aes128Sha256),
            0x1302 => Some(Self::Aes256Sha384),
            0x1303 => Some(Self::ChaCha20Sha256),
            _ => None,
        }
    }

    fn id(self) -> u16 {
        match self {
            Self::Aes128Sha256 => 0x1301,
            Self::Aes256Sha384 => 0x1302,
            Self::ChaCha20Sha256 => 0x1303,
        }
    }

    fn hash_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256Sha384 => &digest::SHA384,
            _ => &digest::SHA256,
        }
    }

    fn hash_len(self) -> usize {
        self.hash_alg().output_len()
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256Sha384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        }
    }

    fn hkdf_alg(self) -> ring_hkdf::Algorithm {
        match self {
            Self::Aes256Sha384 => ring_hkdf::HKDF_SHA384,
            _ => ring_hkdf::HKDF_SHA256,
        }
    }

    fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128Sha256 => &aead::AES_128_GCM,
            Self::Aes256Sha384 => &aead::AES_256_GCM,
            Self::ChaCha20Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        let mut ctx = digest::Context::new(self.hash_alg());
        ctx.update(data);
        ctx.finish().as_ref().to_vec()
    }

    fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        hmac::sign(&hmac::Key::new(self.hmac_alg(), salt), ikm)
            .as_ref()
            .to_vec()
    }

    fn expand_label(
        self,
        secret: &[u8],
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Vec<u8>> {
        struct OkmLen(usize);
        impl ring_hkdf::KeyType for OkmLen {
            fn len(&self) -> usize {
                self.0
            }
        }
        let info: &[&[u8]] = &[
            &(len as u16).to_be_bytes(),
            &[(6 + label.len()) as u8],
            b"tls13 ",
            label,
            &[context.len() as u8],
            context,
        ];
        let mut out = vec![0u8; len];
        ring_hkdf::Prk::new_less_safe(self.hkdf_alg(), secret)
            .expand(info, OkmLen(len))
            .and_then(|okm| okm.fill(&mut out))
            .map_err(|_| XrayError::Tls("TLS HKDF expand failed".into()))?;
        Ok(out)
    }
}

fn tls_finished(suite: TlsSuite, traffic_secret: &[u8], transcript_hash: &[u8]) -> Result<Vec<u8>> {
    let key = suite.expand_label(traffic_secret, b"finished", &[], suite.hash_len())?;
    Ok(suite.extract(&key, transcript_hash))
}

struct TlsTraffic {
    suite: TlsSuite,
    secret: Vec<u8>,
    key: aead::LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TlsTraffic {
    fn new(suite: TlsSuite, secret: Vec<u8>) -> Result<Self> {
        let alg = suite.aead_alg();
        let key_bytes = suite.expand_label(&secret, b"key", &[], alg.key_len())?;
        let key = aead::UnboundKey::new(alg, &key_bytes)
            .map_err(|_| XrayError::Tls("invalid TLS traffic key".into()))?;
        let iv_bytes = suite.expand_label(&secret, b"iv", &[], 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            suite,
            secret,
            key: aead::LessSafeKey::new(key),
            iv,
            seq: 0,
        })
    }

    fn update(&mut self) -> Result<()> {
        let next =
            self.suite
                .expand_label(&self.secret, b"traffic upd", &[], self.suite.hash_len())?;
        *self = Self::new(self.suite, next)?;
        Ok(())
    }

    fn next_nonce(&mut self) -> Result<[u8; 12]> {
        let mut nonce = self.iv;
        for (b, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| XrayError::Tls("TLS sequence exhausted".into()))?;
        Ok(nonce)
    }

    fn seal(&mut self, kind: u8, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        let alg = self.suite.aead_alg();
        for chunk in data.chunks(MAX_PLAIN - 1 - alg.tag_len()) {
            let size = chunk.len() + 1 + alg.tag_len();
            let header = [TLS_APPLICATION_DATA, 3, 3, (size >> 8) as u8, size as u8];
            out.extend_from_slice(&header);
            let start = out.len();
            out.extend_from_slice(chunk);
            out.push(kind);
            let nonce = self.next_nonce()?;
            let tag = self
                .key
                .seal_in_place_separate_tag(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::from(&header[..]),
                    &mut out[start..],
                )
                .map_err(|_| XrayError::Tls("TLS encryption failed".into()))?;
            out.extend_from_slice(tag.as_ref());
        }
        Ok(())
    }

    fn open(&mut self, record: &mut [u8]) -> Result<(u8, Vec<u8>)> {
        if record.len() < 5 {
            return Err(XrayError::Tls("truncated TLS record".into()));
        }
        let (head, body) = record.split_at_mut(5);
        let mut header = [0u8; 5];
        header.copy_from_slice(head);
        if header[0] != TLS_APPLICATION_DATA || header[1] != 3 || header[2] != 3 {
            return Err(XrayError::Tls("unexpected TLS record type".into()));
        }
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(&header[..]),
                body,
            )
            .map_err(|_| XrayError::Tls("invalid TLS record tag".into()))?;
        let idx = plain
            .iter()
            .rposition(|b| *b != 0)
            .ok_or_else(|| XrayError::Tls("empty TLS inner plaintext".into()))?;
        let kind = plain[idx];
        Ok((kind, plain[..idx].to_vec()))
    }
}

struct ServerKeySchedule {
    suite: TlsSuite,
    transcript: digest::Context,
    master: Vec<u8>,
    client_hs_secret: Vec<u8>,
    server_hs_secret: Vec<u8>,
}

impl ServerKeySchedule {
    fn new(suite: TlsSuite, shared: &[u8], ch_inner_msg: &[u8], sh_msg: &[u8]) -> Result<Self> {
        let hash_len = suite.hash_len();
        let zeros = vec![0u8; hash_len];
        let empty_hash = suite.hash(&[]);
        let early = suite.extract(&zeros, &zeros);
        let derived = suite.expand_label(&early, b"derived", &empty_hash, hash_len)?;
        let hs = suite.extract(&derived, shared);
        let mut transcript = digest::Context::new(suite.hash_alg());
        transcript.update(ch_inner_msg);
        transcript.update(sh_msg);
        let th = transcript.clone().finish();
        let client_hs_secret = suite.expand_label(&hs, b"c hs traffic", th.as_ref(), hash_len)?;
        let server_hs_secret = suite.expand_label(&hs, b"s hs traffic", th.as_ref(), hash_len)?;
        let derived2 = suite.expand_label(&hs, b"derived", &empty_hash, hash_len)?;
        let master = suite.extract(&derived2, &zeros);
        Ok(Self {
            suite,
            transcript,
            master,
            client_hs_secret,
            server_hs_secret,
        })
    }

    fn commit(&mut self, msg: &[u8]) {
        self.transcript.update(msg);
    }

    fn transcript_hash(&self) -> Vec<u8> {
        self.transcript.clone().finish().as_ref().to_vec()
    }

    fn server_verify_input(&self) -> Vec<u8> {
        let mut input = vec![0x20; 64];
        input.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        input.extend_from_slice(&self.transcript_hash());
        input
    }

    fn server_finished(&self) -> Result<Vec<u8>> {
        let data = tls_finished(self.suite, &self.server_hs_secret, &self.transcript_hash())?;
        handshake_message(20, &data)
    }

    fn client_finished_expected(&self, transcript_hash: &[u8]) -> Result<Vec<u8>> {
        tls_finished(self.suite, &self.client_hs_secret, transcript_hash)
    }

    fn application_traffic(&self, transcript_hash: &[u8]) -> Result<(TlsTraffic, TlsTraffic)> {
        let c_secret = self.suite.expand_label(
            &self.master,
            b"c ap traffic",
            transcript_hash,
            self.suite.hash_len(),
        )?;
        let s_secret = self.suite.expand_label(
            &self.master,
            b"s ap traffic",
            transcript_hash,
            self.suite.hash_len(),
        )?;
        Ok((
            TlsTraffic::new(self.suite, c_secret)?,
            TlsTraffic::new(self.suite, s_secret)?,
        ))
    }
}

async fn read_client_hello(stream: &mut BoxedStream, wire: &mut Vec<u8>) -> Result<Vec<u8>> {
    let mut hello = Vec::new();
    for _ in 0..64 {
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        wire.extend_from_slice(&header);
        if header[0] != TLS_HANDSHAKE || header[1] != 3 {
            return Err(XrayError::Tls("expected TLS ClientHello".into()));
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len == 0 || len > MAX_PLAIN {
            return Err(XrayError::Tls("invalid ClientHello record length".into()));
        }
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await?;
        wire.extend_from_slice(&body);
        hello.extend_from_slice(&body);
        if hello.len() >= 4 {
            if hello[0] != 1 {
                return Err(XrayError::Tls("expected TLS ClientHello message".into()));
            }
            let needed = 4 + u24(&hello[1..4]);
            if needed > MAX_HANDSHAKE || hello.len() > needed {
                return Err(XrayError::Tls("invalid ClientHello message length".into()));
            }
            if hello.len() == needed {
                return Ok(hello);
            }
        }
    }
    Err(XrayError::Tls(
        "too many fragmented ClientHello records".into(),
    ))
}

async fn read_encrypted_handshake(
    stream: &mut BoxedStream,
    traffic: &mut TlsTraffic,
    expected_kind: u8,
) -> Result<Vec<u8>> {
    let mut pending = Vec::new();
    for _ in 0..16 {
        if pending.len() >= 4 {
            let total = 4 + u24(&pending[1..4]);
            if total > MAX_HANDSHAKE {
                return Err(XrayError::Tls("TLS handshake message too large".into()));
            }
            if pending.len() >= total {
                let msg = pending[..total].to_vec();
                if msg[0] != expected_kind {
                    return Err(XrayError::Tls("unexpected TLS handshake message".into()));
                }
                return Ok(msg);
            }
        }
        let mut header = [0u8; 5];
        stream.read_exact(&mut header).await?;
        let typ = header[0];
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if len > MAX_PLAIN + 64 {
            return Err(XrayError::Tls("invalid TLS record length".into()));
        }
        let mut record = vec![0u8; 5 + len];
        record[..5].copy_from_slice(&header);
        stream.read_exact(&mut record[5..]).await?;
        if typ == TLS_CCS {
            continue;
        }
        if typ != TLS_APPLICATION_DATA {
            return Err(XrayError::Tls("expected encrypted TLS record".into()));
        }
        let (inner_kind, data) = traffic.open(&mut record)?;
        match inner_kind {
            TLS_HANDSHAKE => pending.extend_from_slice(&data),
            TLS_ALERT => {
                return Err(XrayError::Tls("TLS alert during handshake".into()));
            }
            _ => {}
        }
    }
    Err(XrayError::Tls("too many TLS handshake records".into()))
}

impl ServerECH {
    pub(crate) fn from_setting(setting: &str) -> Result<Self> {
        let keys = parse_ech_server_keys_setting(setting)?;
        Self::from_keys(keys)
    }

    pub(crate) fn from_keys(keys: Vec<EncryptedClientHelloKey>) -> Result<Self> {
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let config = ECHConfig::parse(&key.Config)?;
            if config.key_config.kem_id != HPKE_KEM_X25519_SHA256 {
                return Err(XrayError::Config(format!(
                    "unsupported ECH KEM {:#06x}",
                    config.key_config.kem_id
                )));
            }
            let private_key: [u8; 32] = key.PrivateKey.as_slice().try_into().map_err(|_| {
                XrayError::Config("invalid ECH private key: expected 32 bytes".into())
            })?;
            let public = X25519PublicKey::from(&X25519StaticSecret::from(private_key)).to_bytes();
            if public.as_slice() != config.key_config.public_key.as_slice() {
                return Err(XrayError::Config(
                    "ECH private key does not match config public key".into(),
                ));
            }
            out.push(ServerECHKey {
                config_bytes: key.Config,
                config,
                private_key,
            });
        }
        if out.is_empty() {
            return Err(XrayError::Config("empty ECH server key set".into()));
        }
        Ok(Self { keys: out })
    }

    pub(crate) async fn accept_or_pass(
        &self,
        mut stream: BoxedStream,
        resolver: &crate::tls::Resolver,
        alpn: &[Vec<u8>],
        vision: bool,
    ) -> Result<ServerEchOutcome> {
        let mut wire = Vec::new();
        let hello = match read_client_hello(&mut stream, &mut wire).await {
            Ok(hello) => hello,
            Err(_) => {
                return Ok(ServerEchOutcome::PassThrough(xray_common::prefixed(
                    stream,
                    Bytes::from(wire),
                )));
            }
        };
        let outer_body = &hello[4..];
        let outer = parse_client_hello(outer_body, false)?;
        let Some(ech_ext) = find_extension(&outer.extensions, EXT_ECH) else {
            return Ok(ServerEchOutcome::PassThrough(xray_common::prefixed(
                stream,
                Bytes::from(wire),
            )));
        };
        if ech_ext.data.first() != Some(&0) {
            return Ok(ServerEchOutcome::PassThrough(xray_common::prefixed(
                stream,
                Bytes::from(wire),
            )));
        }
        let mut er = BytesReader::new(&ech_ext.data);
        let _outer_type = er.u8()?;
        let kdf_id = er.u16()?;
        let aead_id = er.u16()?;
        let config_id = er.u8()?;
        let enc = er.vec16()?.to_vec();
        let payload = er.vec16()?.to_vec();
        if er.remaining() != 0 || enc.is_empty() || payload.is_empty() {
            return Ok(ServerEchOutcome::PassThrough(xray_common::prefixed(
                stream,
                Bytes::from(wire),
            )));
        }
        let Some(hpke_suite) = hpke_suite_for(kdf_id, aead_id) else {
            return Ok(ServerEchOutcome::PassThrough(xray_common::prefixed(
                stream,
                Bytes::from(wire),
            )));
        };
        // Locate the ECH extension payload span inside the ClientHello body.
        let mut payload_offset = None;
        let mut cursor = 2
            + 32
            + 1
            + outer.session_id.len()
            + outer.cipher_suites_raw.len()
            + outer.compression_raw.len()
            + 2; // extensions vector length
        while cursor < outer_body.len() {
            if cursor + 4 > outer_body.len() {
                break;
            }
            let typ = u16::from_be_bytes([outer_body[cursor], outer_body[cursor + 1]]);
            let len = usize::from(u16::from_be_bytes([
                outer_body[cursor + 2],
                outer_body[cursor + 3],
            ]));
            let data_start = cursor + 4;
            if data_start + len > outer_body.len() {
                break;
            }
            if typ == EXT_ECH {
                // data: type(1) + suite(4) + config_id(1) + enc(2+len) + payload(2+len)
                let off = data_start + 1 + 4 + 1 + 2 + enc.len() + 2;
                if off + payload.len() <= outer_body.len() {
                    payload_offset = Some(off);
                }
                break;
            }
            cursor = data_start + len;
        }
        let Some(payload_offset) = payload_offset else {
            return Ok(ServerEchOutcome::PassThrough(xray_common::prefixed(
                stream,
                Bytes::from(wire),
            )));
        };
        let mut aad = outer_body.to_vec();
        aad[payload_offset..payload_offset + payload.len()].fill(0);

        let mut decrypted = None;
        for key in &self.keys {
            if key.config.key_config.config_id != config_id {
                continue;
            }
            if !key
                .config
                .supports_suite(HPKE_KEM_X25519_SHA256, kdf_id, aead_id)
            {
                continue;
            }
            let mut info = b"tls ech\0".to_vec();
            info.extend_from_slice(&key.config_bytes);
            let sk = HpkePrivateKey::from(key.private_key.to_vec());
            if let Ok(inner) =
                hpke_suite.open(&EncapsulatedSecret(enc.clone()), &info, &aad, &payload, &sk)
            {
                decrypted = Some(inner);
                break;
            }
        }
        let Some(inner_plain) = decrypted else {
            return Ok(ServerEchOutcome::PassThrough(xray_common::prefixed(
                stream,
                Bytes::from(wire),
            )));
        };
        let inner = parse_client_hello(&inner_plain, true)?;
        if !inner.session_id.is_empty() {
            return Err(XrayError::Tls(
                "ECH ClientHelloInner has non-empty session_id".into(),
            ));
        }
        let inner_exts = inner_extensions_after_decompress(&inner, &outer)?;

        // Build the transcript ClientHelloInner handshake message.
        let mut inner_payload = Vec::new();
        inner_payload.extend_from_slice(&inner.version.to_be_bytes());
        inner_payload.extend_from_slice(&inner.random);
        push_vec8(&mut inner_payload, &outer.session_id)?;
        inner_payload.extend_from_slice(&inner.cipher_suites_raw);
        inner_payload.extend_from_slice(&inner.compression_raw);
        let mut inner_ext_raw = Vec::new();
        for ext in &inner_exts {
            inner_ext_raw.extend_from_slice(&ext.raw);
        }
        push_vec16(&mut inner_payload, &inner_ext_raw)?;
        let ch_inner_msg = handshake_message(1, &inner_payload)?;

        // Negotiate TLS 1.3 and cipher suite.
        let Some(versions) = find_extension(&inner_exts, EXT_SUPPORTED_VERSIONS) else {
            return Err(XrayError::Tls(
                "ECH inner hello missing supported_versions".into(),
            ));
        };
        if !parse_supported_versions(&versions.data)?.contains(&0x0304) {
            return Err(XrayError::Tls("ECH requires TLS 1.3".into()));
        }
        let suite_id = [0x1301u16, 0x1302, 0x1303]
            .into_iter()
            .find(|id| inner.cipher_suites.contains(id))
            .ok_or_else(|| XrayError::Tls("no mutually supported TLS 1.3 cipher suite".into()))?;
        let suite = TlsSuite::from_id(suite_id).expect("supported suite");
        let group_and_share = {
            let Some(ks) = find_extension(&inner_exts, EXT_KEY_SHARE) else {
                return Err(XrayError::Tls("ECH inner hello missing key_share".into()));
            };
            let shares = parse_key_shares(&ks.data)?;
            shares
                .iter()
                .find(|(g, data)| {
                    *g == GROUP_X25519MLKEM768 && data.len() == MLKEM768_ENCAP_LEN + 32
                })
                .or_else(|| {
                    shares
                        .iter()
                        .find(|(g, data)| *g == GROUP_X25519 && data.len() == 32)
                })
                .map(|(g, d)| (*g, d.clone()))
        };
        let Some((group, client_share)) = group_and_share else {
            return Err(XrayError::Tls(
                "no mutually supported TLS 1.3 key share".into(),
            ));
        };
        let (server_share, shared): (Vec<u8>, Vec<u8>) = match group {
            GROUP_X25519MLKEM768 => {
                let ek = ml_kem::EncapsulationKey::<ml_kem::MlKem768>::new_from_slice(
                    &client_share[..MLKEM768_ENCAP_LEN],
                )
                .map_err(|_| XrayError::Tls("invalid ML-KEM encapsulation key".into()))?;
                let (ciphertext, mlkem_shared) = ek.encapsulate();
                let eph = X25519StaticSecret::random_from_rng(OsRng);
                let peer = X25519PublicKey::from(
                    <[u8; 32]>::try_from(&client_share[MLKEM768_ENCAP_LEN..])
                        .map_err(|_| XrayError::Tls("invalid X25519 share".into()))?,
                );
                let classical = eph.diffie_hellman(&peer);
                if !classical.was_contributory() {
                    return Err(XrayError::Tls("invalid X25519 share".into()));
                }
                let mut server_share = Vec::with_capacity(MLKEM768_CIPHERTEXT_LEN + 32);
                server_share.extend_from_slice(ciphertext.as_slice());
                server_share.extend_from_slice(X25519PublicKey::from(&eph).as_bytes());
                let mut shared = Vec::with_capacity(64);
                shared.extend_from_slice(mlkem_shared.as_slice());
                shared.extend_from_slice(classical.as_bytes());
                (server_share, shared)
            }
            GROUP_X25519 => {
                let eph = X25519StaticSecret::random_from_rng(OsRng);
                let peer = X25519PublicKey::from(
                    <[u8; 32]>::try_from(client_share.as_slice())
                        .map_err(|_| XrayError::Tls("invalid X25519 share".into()))?,
                );
                let classical = eph.diffie_hellman(&peer);
                if !classical.was_contributory() {
                    return Err(XrayError::Tls("invalid X25519 share".into()));
                }
                (
                    X25519PublicKey::from(&eph).as_bytes().to_vec(),
                    classical.as_bytes().to_vec(),
                )
            }
            _ => return Err(XrayError::Tls("unsupported ECH key share".into())),
        };

        // Build ServerHello and its ECH accept confirmation.
        let mut server_random = [0u8; 32];
        OsRng.fill_bytes(&mut server_random[..24]);
        // The ECH acceptance confirmation is computed over a ServerHello whose
        // random trailing 8 bytes are zeroed (draft-ietf-tls-esni section 7.2).
        let sh_prefix = build_server_hello_body(
            &outer.session_id,
            suite,
            group,
            &server_share,
            &server_random,
        )?;
        let sh_zero_msg = handshake_message(2, &sh_prefix)?;
        let confirmation = {
            let mut transcript = digest::Context::new(suite.hash_alg());
            transcript.update(&ch_inner_msg);
            transcript.update(&sh_zero_msg);
            let th = transcript.finish();
            let zeros = vec![0u8; suite.hash_len()];
            let prk = suite.extract(&zeros, &inner.random);
            suite.expand_label(&prk, b"ech accept confirmation", th.as_ref(), 8)?
        };
        server_random[24..].copy_from_slice(&confirmation);
        let sh_body = build_server_hello_body(
            &outer.session_id,
            suite,
            group,
            &server_share,
            &server_random,
        )?;
        let sh_msg = handshake_message(2, &sh_body)?;

        let mut schedule = ServerKeySchedule::new(suite, &shared, &ch_inner_msg, &sh_msg)?;
        let mut server_hs = TlsTraffic::new(suite, schedule.server_hs_secret.clone())?;

        // Write ServerHello in the clear.
        let mut plain_hello = Vec::with_capacity(sh_msg.len() + 5);
        plain_hello.extend_from_slice(&[TLS_HANDSHAKE, 3, 3]);
        push_vec16(&mut plain_hello, &sh_msg)?;
        // push_vec16 wrote the 2-byte record length after 3-byte header: correct
        // header is [22,3,3,len_hi,len_lo] and fails if sh_msg > 65535.
        stream.write_all(&plain_hello).await?;

        // Select certificate for the inner SNI.
        let sni = find_extension(&inner_exts, EXT_SERVER_NAME)
            .map(|e| parse_sni(&e.data))
            .transpose()?
            .flatten()
            .unwrap_or_default();
        let cert: Arc<CertifiedKey> = resolver
            .resolve_sni(&sni)
            .ok_or_else(|| XrayError::Tls(format!("no TLS certificate for ECH SNI {sni:?}")))?;

        let negotiated_alpn = if let Some(ext) = find_extension(&inner_exts, EXT_ALPN) {
            let client_alpn = parse_alpn_list(&ext.data)?;
            alpn.iter()
                .find(|p| client_alpn.iter().any(|c| c == *p))
                .cloned()
        } else {
            None
        };
        let status_request = find_extension(&inner_exts, EXT_STATUS_REQUEST).is_some();

        // EncryptedExtensions
        let mut ee_exts = Vec::new();
        if let Some(protocol) = &negotiated_alpn {
            let mut single = Vec::new();
            push_vec8(&mut single, protocol)?;
            let mut list = Vec::new();
            push_vec16(&mut list, &single)?;
            push_extension(&mut ee_exts, EXT_ALPN, &list)?;
        }
        let mut ee_body = Vec::new();
        push_vec16(&mut ee_body, &ee_exts)?;
        let ee_msg = handshake_message(8, &ee_body)?;
        schedule.commit(&ee_msg);

        // Certificate message (TLS 1.3)
        let mut cert_entries = Vec::new();
        for (i, der) in cert.cert.iter().enumerate() {
            let mut entry = Vec::new();
            push_vec24(&mut entry, der.as_ref())?;
            let mut entry_exts = Vec::new();
            if i == 0
                && status_request
                && let Some(ocsp) = &cert.ocsp
            {
                let mut ocsp_data = Vec::new();
                ocsp_data.push(1u8); // status_type = ocsp
                push_vec24(&mut ocsp_data, ocsp)?;
                push_extension(&mut entry_exts, EXT_STATUS_REQUEST, &ocsp_data)?;
            }
            push_vec16(&mut entry, &entry_exts)?;
            cert_entries.extend_from_slice(&entry);
        }
        let mut cert_body = Vec::new();
        cert_body.push(0u8); // certificate_request_context
        push_vec24(&mut cert_body, &cert_entries)?;
        let cert_msg = handshake_message(11, &cert_body)?;
        schedule.commit(&cert_msg);

        // CertificateVerify
        let sig_schemes = find_extension(&inner_exts, EXT_SIGNATURE_ALGORITHMS)
            .map(|e| parse_u16_list(&e.data))
            .transpose()?
            .unwrap_or_default();
        let offered: Vec<SignatureScheme> = sig_schemes
            .into_iter()
            .map(SignatureScheme::from)
            .filter(|s| !matches!(s, SignatureScheme::Unknown(_)))
            .collect();
        let signer = cert
            .key
            .choose_scheme(&offered)
            .ok_or_else(|| XrayError::Tls("no supported signature scheme for ECH server".into()))?;
        let verify_input = schedule.server_verify_input();
        let signature = signer
            .sign(&verify_input)
            .map_err(|e| XrayError::Tls(format!("CertificateVerify signing failed: {e}")))?;
        let mut cv_body = Vec::new();
        cv_body.extend_from_slice(&u16::from(signer.scheme()).to_be_bytes());
        push_vec16(&mut cv_body, &signature)?;
        let cv_msg = handshake_message(15, &cv_body)?;
        schedule.commit(&cv_msg);

        // Server Finished
        let server_finished_msg = schedule.server_finished()?;
        schedule.commit(&server_finished_msg);
        let transcript_after_server_finished = schedule.transcript_hash();
        let (client_app, server_app) =
            schedule.application_traffic(&transcript_after_server_finished)?;

        // Send the encrypted handshake flight.
        let mut flight = Vec::new();
        server_hs.seal(TLS_HANDSHAKE, &ee_msg, &mut flight)?;
        server_hs.seal(TLS_HANDSHAKE, &cert_msg, &mut flight)?;
        server_hs.seal(TLS_HANDSHAKE, &cv_msg, &mut flight)?;
        server_hs.seal(TLS_HANDSHAKE, &server_finished_msg, &mut flight)?;
        stream.write_all(&flight).await?;
        stream.flush().await?;

        // Verify the client Finished.
        let mut client_hs = TlsTraffic::new(suite, schedule.client_hs_secret.clone())?;
        let client_finished_msg = read_encrypted_handshake(&mut stream, &mut client_hs, 20).await?;
        let expected = schedule.client_finished_expected(&transcript_after_server_finished)?;
        let actual = &client_finished_msg[4..];
        if actual.len() != expected.len() || !bool::from(actual.ct_eq(expected.as_slice())) {
            return Err(XrayError::Auth("invalid ECH client Finished".into()));
        }

        let stream = Box::new(EchTlsStream {
            io: stream,
            rx: client_app,
            tx: server_app,
            server_name: sni,
            alpn: negotiated_alpn,
            vision,
            handle: RawBypassHandle {
                is_tls13: true,
                ..Default::default()
            },
            clean_plain: Vec::new(),
            clean_pos: 0,
            out: Vec::new(),
            out_pos: 0,
            raw_in: Vec::new(),
            eof: false,
            shutdown_written: false,
        });
        Ok(ServerEchOutcome::Accepted(stream))
    }
}

// helper because `?` above was applied to a non-Result in one spot
fn parse_supported_versions(data: &[u8]) -> Result<Vec<u16>> {
    let mut r = BytesReader::new(data);
    let list = r.vec8()?;
    if !list.len().is_multiple_of(2) {
        return Err(XrayError::Tls("invalid supported_versions list".into()));
    }
    Ok(list
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_be_bytes(c))
        .collect())
}

fn build_server_hello_body(
    session_id: &[u8],
    suite: TlsSuite,
    group: u16,
    share: &[u8],
    random: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(random);
    push_vec8(&mut body, session_id)?;
    body.extend_from_slice(&suite.id().to_be_bytes());
    body.push(0u8); // compression_method = null
    let mut exts = Vec::new();
    push_extension(&mut exts, EXT_SUPPORTED_VERSIONS, &0x0304u16.to_be_bytes())?;
    let mut key_share = Vec::new();
    key_share.extend_from_slice(&group.to_be_bytes());
    push_vec16(&mut key_share, share)?;
    push_extension(&mut exts, EXT_KEY_SHARE, &key_share)?;
    push_vec16(&mut body, &exts)?;
    Ok(body)
}

struct EchTlsStream {
    io: BoxedStream,
    rx: TlsTraffic,
    tx: TlsTraffic,
    server_name: String,
    alpn: Option<Vec<u8>>,
    vision: bool,
    handle: RawBypassHandle,
    clean_plain: Vec<u8>,
    clean_pos: usize,
    out: Vec<u8>,
    out_pos: usize,
    raw_in: Vec<u8>,
    eof: bool,
    shutdown_written: bool,
}

impl AsyncStream for EchTlsStream {
    fn original_dst(&self) -> Option<SocketAddr> {
        self.io.original_dst()
    }

    fn raw_bypass_handle(&self) -> Option<RawBypassHandle> {
        self.vision.then(|| self.handle.clone())
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.io.local_addr()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.io.peer_addr()
    }

    fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    fn server_name(&self) -> Option<&str> {
        Some(self.server_name.as_str())
    }
}

fn tls_io_error(error: impl fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

impl AsyncRead for EchTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.vision && this.handle.read_bypass.load(Ordering::Acquire) {
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }
        loop {
            if this.clean_pos < this.clean_plain.len() {
                let n = buf.remaining().min(this.clean_plain.len() - this.clean_pos);
                buf.put_slice(&this.clean_plain[this.clean_pos..this.clean_pos + n]);
                this.clean_pos += n;
                if this.clean_pos == this.clean_plain.len() {
                    this.clean_plain.clear();
                    this.clean_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.raw_in.len() >= 5 {
                let typ = this.raw_in[0];
                let len = usize::from(u16::from_be_bytes([this.raw_in[3], this.raw_in[4]]));
                if len > MAX_PLAIN + 256 {
                    return Poll::Ready(Err(tls_io_error("invalid TLS record length")));
                }
                if this.raw_in.len() >= 5 + len {
                    let mut record: Vec<u8> = this.raw_in.drain(..5 + len).collect();
                    if typ == TLS_CCS {
                        continue;
                    }
                    if typ == TLS_ALERT {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    if typ != TLS_APPLICATION_DATA {
                        continue;
                    }
                    let (kind, data) = this.rx.open(&mut record).map_err(tls_io_error)?;
                    match kind {
                        TLS_APPLICATION_DATA => {
                            if data.is_empty() {
                                continue;
                            }
                            this.clean_plain = data;
                            this.clean_pos = 0;
                            continue;
                        }
                        TLS_ALERT => {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        TLS_HANDSHAKE => {
                            // Post-handshake messages (NewSessionTicket/KeyUpdate).
                            if data.len() >= 5 && data[0] == 24 {
                                this.rx.update().map_err(tls_io_error)?;
                            }
                            continue;
                        }
                        _ => continue,
                    }
                }
            }
            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.io).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if this.raw_in.is_empty() {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated TLS record",
                        )));
                    }
                    this.raw_in.extend_from_slice(rbuf.filled());
                }
            }
        }
    }
}

impl AsyncWrite for EchTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.vision && this.handle.write_bypass.load(Ordering::Acquire) {
            return Pin::new(&mut this.io).poll_write(cx, data);
        }
        while this.out_pos < this.out.len() {
            let n = ready!(Pin::new(&mut this.io).poll_write(cx, &this.out[this.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.out_pos += n;
        }
        this.out.clear();
        this.out_pos = 0;
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = data.len().min(MAX_PLAIN - 32);
        this.tx
            .seal(TLS_APPLICATION_DATA, &data[..take], &mut this.out)
            .map_err(tls_io_error)?;
        while this.out_pos < this.out.len() {
            match Pin::new(&mut this.io).poll_write(cx, &this.out[this.out_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Poll::Ready(Ok(n)) => this.out_pos += n,
            }
        }
        if this.out_pos == this.out.len() {
            this.out.clear();
            this.out_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.out_pos < this.out.len() {
            let n = ready!(Pin::new(&mut this.io).poll_write(cx, &this.out[this.out_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            this.out_pos += n;
        }
        this.out.clear();
        this.out_pos = 0;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_written {
            this.shutdown_written = true;
            let mut alert = Vec::new();
            if this.tx.seal(TLS_ALERT, &[1, 0], &mut alert).is_ok() {
                this.out.extend_from_slice(&alert);
            }
        }
        while this.out_pos < this.out.len() {
            let n = ready!(Pin::new(&mut this.io).poll_write(cx, &this.out[this.out_pos..]))?;
            if n == 0 {
                break;
            }
            this.out_pos += n;
        }
        this.out.clear();
        this.out_pos = 0;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use hickory_proto::rr::{
        Record,
        rdata::{
            HTTPS,
            svcb::{EchConfig as HickoryEchConfig, SVCB, SvcParamKey, SvcParamValue},
        },
    };
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use xray_config::{TLSCertConfig, TLSConfig};

    fn test_key_pair() -> (X25519StaticSecret, Vec<u8>) {
        let sk = X25519StaticSecret::random_from_rng(OsRng);
        let pk = X25519PublicKey::from(&sk).to_bytes().to_vec();
        (sk, pk)
    }

    fn test_ech_config(sk: &X25519StaticSecret, config_id: u8, public_name: &str) -> Vec<u8> {
        let public_key = X25519PublicKey::from(sk).to_bytes().to_vec();
        ECHConfig {
            version: ECH_VERSION,
            key_config: HpkeKeyConfig {
                config_id,
                kem_id: HPKE_KEM_X25519_SHA256,
                public_key,
                symmetric_cipher_suites: vec![
                    HpkeSymmetricCipherSuite {
                        kdf_id: HPKE_KDF_SHA256,
                        aead_id: HPKE_AEAD_AES128_GCM,
                    },
                    HpkeSymmetricCipherSuite {
                        kdf_id: HPKE_KDF_SHA256,
                        aead_id: HPKE_AEAD_AES256_GCM,
                    },
                    HpkeSymmetricCipherSuite {
                        kdf_id: HPKE_KDF_SHA256,
                        aead_id: HPKE_AEAD_CHACHA20,
                    },
                ],
            },
            maximum_name_length: 0,
            public_name: public_name.into(),
            extensions: Vec::new(),
        }
        .encode()
        .unwrap()
    }

    fn cert_for(name: &str) -> (TLSCertConfig, [u8; 32]) {
        let generated = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let hash: [u8; 32] = Sha256::digest(generated.cert.der()).into();
        let entry = TLSCertConfig {
            CertStr: generated.cert.pem().lines().map(str::to_owned).collect(),
            KeyStr: vec![generated.key_pair.serialize_pem()],
            ..Default::default()
        };
        (entry, hash)
    }

    #[test]
    fn ech_config_list_and_server_keys_codecs() {
        let (sk, _pk) = test_key_pair();
        let config_bytes = test_ech_config(&sk, 7, "public.example");
        let config = ECHConfig::parse(&config_bytes).unwrap();
        assert_eq!(config.encode().unwrap(), config_bytes);
        assert!(config.supports_suite(
            HPKE_KEM_X25519_SHA256,
            HPKE_KDF_SHA256,
            HPKE_AEAD_AES128_GCM
        ));
        assert!(!config.supports_suite(HPKE_KEM_X25519_SHA256, HPKE_KDF_SHA256, 0xffff));

        let list = encode_ech_config_list(std::slice::from_ref(&config_bytes)).unwrap();
        assert_eq!(parse_ech_config_list(&list).unwrap(), vec![config.clone()]);
        let b64_list = STANDARD.encode(&list);
        assert_eq!(parse_ech_config_list_setting(&b64_list).unwrap(), list);
        let pem_config = format!(
            "-----BEGIN ECHCONFIG-----\n{}\n-----END ECHCONFIG-----",
            STANDARD.encode(&config_bytes)
        );
        assert_eq!(parse_ech_config_list_setting(&pem_config).unwrap(), list);

        let keys = vec![EncryptedClientHelloKey {
            Config: config_bytes.clone(),
            PrivateKey: sk.to_bytes().to_vec(),
            SendAsRetry: false,
        }];
        let raw = encode_ech_server_keys(&keys).unwrap();
        assert_eq!(ConvertToGoECHKeys(&raw).unwrap(), keys);
        let b64_keys = STANDARD.encode(&raw);
        assert_eq!(parse_ech_server_keys_setting(&b64_keys).unwrap(), keys);
        let pem_keys = format!(
            "-----BEGIN ECH KEYS-----\n{}\n-----END ECH KEYS-----",
            STANDARD.encode(&raw)
        );
        assert_eq!(parse_ech_server_keys_setting(&pem_keys).unwrap(), keys);
        assert!(matches!(
            ConvertToGoECHKeys(&[0, 5, 1]),
            Err(XrayError::Config(e)) if e == ErrInvalidLen
        ));
        assert!(matches!(
            parse_ech_config_list_setting("not base64 !!!"),
            Err(XrayError::Config(_))
        ));
        let server = ServerECH::from_keys(keys.clone()).unwrap();
        assert_eq!(server.keys.len(), 1);
    }

    #[test]
    fn hpke_roundtrip_and_cross_check_with_hpke_crate() {
        let info = b"tls ech\0config";
        let aad = b"associated data";
        let plaintext = b"secret client hello";
        let (pk, sk) = HPKE_CHACHA20_SHA256.generate_key_pair().unwrap();
        let (enc, ciphertext) = HPKE_CHACHA20_SHA256
            .seal(info, aad, plaintext, &pk)
            .unwrap();
        let opened = HPKE_CHACHA20_SHA256
            .open(&enc, info, aad, &ciphertext, &sk)
            .unwrap();
        assert_eq!(opened, plaintext);

        // Cross-check our implementation against the hpke crate (RFC 9180).
        use hpke::{
            Deserializable, Kem as HpkeKemTrait, OpModeR, aead::ChaCha20Poly1305, kdf::HkdfSha256,
            kem::X25519HkdfSha256,
        };
        let sk_bytes: [u8; 32] = sk.secret_bytes().try_into().unwrap();
        let hpke_sk =
            <X25519HkdfSha256 as HpkeKemTrait>::PrivateKey::from_bytes(&sk_bytes).unwrap();
        let enc_bytes: [u8; 32] = enc.0.as_slice().try_into().unwrap();
        let hpke_enc =
            <X25519HkdfSha256 as HpkeKemTrait>::EncappedKey::from_bytes(&enc_bytes).unwrap();
        let mut receiver = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256>(
            &OpModeR::Base,
            &hpke_sk,
            &hpke_enc,
            info,
        )
        .unwrap();
        let hpke_plain = receiver.open(&ciphertext, aad).unwrap();
        assert_eq!(hpke_plain, plaintext);

        // AES-GCM suites roundtrip too.
        for suite in [&HPKE_AES_128_GCM_SHA256, &HPKE_AES_256_GCM_SHA256] {
            let (pk, sk) = suite.generate_key_pair().unwrap();
            let (enc, ct) = suite.seal(info, aad, plaintext, &pk).unwrap();
            assert_eq!(suite.open(&enc, info, aad, &ct, &sk).unwrap(), plaintext);
            let mut wrong = ct.clone();
            wrong[0] ^= 1;
            assert!(suite.open(&enc, info, aad, &wrong, &sk).is_err());
        }
    }

    fn dns_response_for(query: &[u8], domain: &str, ech_body: &[u8], ttl: u32) -> Vec<u8> {
        let request = Message::from_vec(query).unwrap();
        let mut response = Message::new();
        response
            .set_id(request.id())
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        for q in request.queries() {
            response.add_query(q.clone());
        }
        let name = Name::from_ascii(fqdn(domain)).unwrap();
        let svcb = SVCB::new(
            1,
            Name::root(),
            vec![(
                SvcParamKey::EchConfig,
                SvcParamValue::EchConfig(HickoryEchConfig(ech_body.to_vec())),
            )],
        );
        let record = Record::from_rdata(name, ttl, RData::HTTPS(HTTPS(svcb)));
        response.add_answer(record);
        response.to_vec().unwrap()
    }

    #[tokio::test]
    async fn udp_https_query_and_global_cache() {
        let (sk, _) = test_key_pair();
        let config_bytes = test_ech_config(&sk, 1, "cache.example");
        let expected_list = encode_ech_config_list(&[config_bytes]).unwrap();
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected_list_clone = expected_list.clone();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_clone = count.clone();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                let Ok((n, peer)) = listener.recv_from(&mut buf).await else {
                    break;
                };
                count_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let response =
                    dns_response_for(&buf[..n], "cache.example", &expected_list_clone[2..], 120);
                let _ = listener.send_to(&response, peer).await;
            }
        });
        let server = format!("udp://{addr}");
        let (config, ttl) = dnsQuery(&server, "cache.example", None).await.unwrap();
        assert_eq!(config, expected_list);
        assert_eq!(ttl, 120);

        GlobalECHConfigCache.clear();
        let first = QueryRecord("cache.example", &server, None).await.unwrap();
        let second = QueryRecord("cache.example", &server, None).await.unwrap();
        assert_eq!(first, expected_list);
        assert_eq!(second, expected_list);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(GlobalECHConfigCache.contains_key(&ECHCacheKey(&server, "cache.example", None)));
        let sock = SocketConfig::default();
        assert_ne!(
            ECHCacheKey(&server, "cache.example", None),
            ECHCacheKey(&server, "cache.example", Some(&sock))
        );
        responder.abort();
    }

    #[tokio::test]
    async fn h2c_doh_https_query() {
        let (sk, _) = test_key_pair();
        let config_bytes = test_ech_config(&sk, 2, "doh.example");
        let expected_list = encode_ech_config_list(&[config_bytes]).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = expected_list.clone();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::handshake(socket).await.unwrap();
            while let Some(Ok((request, mut respond))) = conn.accept().await {
                let mut body = request.into_body();
                let mut query = Vec::new();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    query.extend_from_slice(&chunk);
                }
                let response_bytes = dns_response_for(&query, "doh.example", &expected[2..], 300);
                let response = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/dns-message")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                send.send_data(Bytes::from(response_bytes), true).unwrap();
            }
        });
        let (config, ttl) = dnsQuery(&format!("h2c://{addr}/dns-query"), "doh.example", None)
            .await
            .unwrap();
        assert_eq!(config, expected_list);
        assert_eq!(ttl, 300);
        server.abort();
    }

    #[tokio::test]
    async fn ech_client_server_handshake_and_fallbacks() {
        let (sk, _) = test_key_pair();
        let config_bytes = test_ech_config(&sk, 0, "public.example");
        let config_list = encode_ech_config_list(std::slice::from_ref(&config_bytes)).unwrap();
        let keys = vec![EncryptedClientHelloKey {
            Config: config_bytes,
            PrivateKey: sk.to_bytes().to_vec(),
            SendAsRetry: false,
        }];
        let keyset = encode_ech_server_keys(&keys).unwrap();
        let (cert, hash) = cert_for("ech.example");
        let server_cfg = TLSConfig {
            Certs: vec![cert.clone()],
            ALPN: vec!["http/1.1".into()],
            ECHServerKeys: STANDARD.encode(&keyset),
            ..Default::default()
        };
        let client_cfg = TLSConfig {
            ServerName: "ech.example".into(),
            PinnedPeerCertSha256: vec![hex::encode(hash)],
            ECHConfigList: STANDARD.encode(&config_list),
            ..Default::default()
        };
        let server = crate::tls::TlsServer::new(&server_cfg).unwrap();
        let (a, b) = duplex(65536);
        let (client, server_stream) = tokio::join!(
            crate::tls::UClient(Box::new(a), "ech.example", &client_cfg, false),
            server.accept(Box::new(b), false),
        );
        let (mut client, mut server_stream) = match (client, server_stream) {
            (Ok(client), Ok(server)) => (client, server),
            (client, server) => panic!(
                "ECH handshake failed: client={:?} server={:?}",
                client.err().map(|e| e.to_string()),
                server.err().map(|e| e.to_string())
            ),
        };
        assert_eq!(client.alpn(), Some(&b"http/1.1"[..]));
        assert_eq!(server_stream.server_name(), Some("ech.example"));
        client.write_all(b"ping").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 4];
        server_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server_stream.write_all(b"pong").await.unwrap();
        server_stream.flush().await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");

        // The ECH server stream exposes Vision's raw bypass handle when enabled.
        let (a, b) = duplex(65536);
        let (client, server_stream) = tokio::join!(
            crate::tls::UClient(Box::new(a), "ech.example", &client_cfg, true),
            server.accept(Box::new(b), true),
        );
        let (mut client, mut server_stream) = (client.unwrap(), server_stream.unwrap());
        let client_handle = client.raw_bypass_handle().unwrap();
        let server_handle = server_stream.raw_bypass_handle().unwrap();
        assert!(client_handle.is_tls13 && server_handle.is_tls13);
        client.write_all(b"visi").await.unwrap();
        client.flush().await.unwrap();
        let mut vbuf = [0u8; 4];
        server_stream.read_exact(&mut vbuf).await.unwrap();
        assert_eq!(&vbuf, b"visi");
        server_stream.write_all(b"on!!").await.unwrap();
        server_stream.flush().await.unwrap();
        client.read_exact(&mut vbuf).await.unwrap();
        assert_eq!(&vbuf, b"on!!");

        // Non-ECH client passes through the ECH server layer to rustls.
        let (public_cert, public_hash) = cert_for("public.example");
        let passthrough_server_cfg = TLSConfig {
            Certs: vec![public_cert],
            ECHServerKeys: STANDARD.encode(&keyset),
            ..Default::default()
        };
        let passthrough_server = crate::tls::TlsServer::new(&passthrough_server_cfg).unwrap();
        let plain_client_cfg = TLSConfig {
            ServerName: "public.example".into(),
            PinnedPeerCertSha256: vec![hex::encode(public_hash)],
            ..Default::default()
        };
        let (a, b) = duplex(65536);
        let (client, server_stream) = tokio::join!(
            crate::tls::UClient(Box::new(a), "public.example", &plain_client_cfg, false),
            passthrough_server.accept(Box::new(b), false),
        );
        assert!(client.is_ok());
        assert!(server_stream.is_ok());

        // Wrong ECH key (same config_id) fails: server cannot decrypt and the
        // client cannot authenticate the inner certificate against public_name.
        let (wrong_sk, _) = test_key_pair();
        let wrong_config = test_ech_config(&wrong_sk, 0, "public.example");
        let wrong_client_cfg = TLSConfig {
            ServerName: "ech.example".into(),
            PinnedPeerCertSha256: vec![hex::encode(hash)],
            ECHConfigList: STANDARD.encode(encode_ech_config_list(&[wrong_config]).unwrap()),
            ..Default::default()
        };
        let (a, b) = duplex(65536);
        let (client, _server_stream) = tokio::join!(
            crate::tls::UClient(Box::new(a), "ech.example", &wrong_client_cfg, false),
            server.accept(Box::new(b), false),
        );
        assert!(client.is_err());
    }
    #[tokio::test]
    async fn apply_ech_settings_and_resolve_dns_form() {
        let (sk, _) = test_key_pair();
        let config_bytes = test_ech_config(&sk, 3, "apply.example");
        let list = encode_ech_config_list(std::slice::from_ref(&config_bytes)).unwrap();
        let keyset = encode_ech_server_keys(&[EncryptedClientHelloKey {
            Config: config_bytes.clone(),
            PrivateKey: sk.to_bytes().to_vec(),
            SendAsRetry: false,
        }])
        .unwrap();
        let cfg = TLSConfig {
            ECHConfigList: STANDARD.encode(&list),
            ECHServerKeys: STANDARD.encode(&keyset),
            ..Default::default()
        };
        let settings = ApplyECH(&cfg, "apply.example").await.unwrap();
        assert_eq!(settings.config_list.as_deref(), Some(list.as_slice()));
        assert_eq!(settings.server_keys.len(), 1);
        assert_eq!(settings.server_keys[0].Config, config_bytes);

        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = list.clone();
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, peer)) = listener.recv_from(&mut buf).await {
                let response = dns_response_for(&buf[..n], "apply.example", &expected[2..], 60);
                let _ = listener.send_to(&response, peer).await;
            }
        });
        let spec = format!("apply.example+udp://{addr}");
        let resolved = resolve_config_list(&spec, "", None).await.unwrap();
        assert_eq!(resolved, list);
        assert!(
            resolve_config_list(&format!("udp://{addr}"), "127.0.0.1", None)
                .await
                .is_err()
        );
        responder.abort();
    }
}
