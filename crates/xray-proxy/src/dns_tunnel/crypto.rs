//! Protocol flavor selection, key derivation, and ciphers (modes 0..=5) for DNS tunnels.

use aes_gcm::{
    Aes128Gcm, Aes256Gcm,
    aead::{AeadInPlace, KeyInit},
};
use blake2::{Blake2s256, Digest as Blake2Digest};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hickory_proto::rr::RecordType;
use sha2::Sha256;
use xray_common::{Result, XrayError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsTunnelFlavor {
    Dnstt,
    VayDns,
    SlipStream,
    MasterDns,
    CottenDns,
    Soar,
}

impl DnsTunnelFlavor {
    pub(super) fn from_protocol(proto: &str) -> Self {
        match proto.trim().to_ascii_lowercase().as_str() {
            "vaydns" => Self::VayDns,
            "slipstream" => Self::SlipStream,
            "masterdns" | "stormdns" | "masterdnsvpn" => Self::MasterDns,
            "cottendns" => Self::CottenDns,
            "soar" => Self::Soar,
            _ => Self::Dnstt,
        }
    }

    pub(super) fn label(self) -> &'static [u8] {
        match self {
            Self::Dnstt => b"dnstt-v1",
            Self::VayDns => b"vaydns-v1",
            Self::SlipStream => b"slipstream-v1",
            Self::MasterDns => b"masterdns-v1",
            Self::CottenDns => b"cottendns-v1",
            Self::Soar => b"soar-v1",
        }
    }
}

pub(super) fn parse_record_type(s: &str) -> RecordType {
    match s.trim().to_ascii_uppercase().as_str() {
        "NULL" => RecordType::NULL,
        "CNAME" => RecordType::CNAME,
        "AAAA" => RecordType::AAAA,
        "MX" => RecordType::MX,
        "A" => RecordType::A,
        _ => RecordType::TXT,
    }
}

pub(super) fn collect_domains(single: &str, list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for part in single.split([',', ' ']) {
        let trimmed = part.trim().trim_end_matches('.');
        if !trimmed.is_empty() {
            out.push(trimmed.to_ascii_lowercase());
        }
    }
    for d in list {
        let trimmed = d.trim().trim_end_matches('.');
        if !trimmed.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(trimmed)) {
            out.push(trimmed.to_ascii_lowercase());
        }
    }
    if out.is_empty() {
        out.push("t.example.com".to_owned());
    }
    out
}

pub(super) fn parse_32_bytes(s: &str) -> Option<[u8; 32]> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(raw) = hex::decode(t)
        && raw.len() == 32
    {
        return raw.try_into().ok();
    }
    if let Ok(raw) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, t)
        && raw.len() == 32
    {
        return raw.try_into().ok();
    }
    None
}

pub(super) fn derive_key_32(secret: &[u8], salt: &[u8], label: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(secret);
    h.update(salt);
    h.update(label);
    h.finalize().into()
}

/// Cipher abstraction covering all 6 flavors including MasterDNS/CottenDNS `encryption` 0..=5.
pub(super) enum TunnelCipher {
    Plain,
    Xor([u8; 32]),
    ChaCha(ChaCha20Poly1305),
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    XChaCha(XChaCha20Poly1305),
}

impl TunnelCipher {
    pub(super) fn from_mode(mode: u8, key: &[u8; 32]) -> Self {
        match mode {
            0 => Self::Plain,
            1 => Self::Xor(*key),
            3 => Self::Aes128(Box::new(
                Aes128Gcm::new_from_slice(&key[..16]).expect("16B key"),
            )),
            4 => Self::Aes256(Box::new(Aes256Gcm::new_from_slice(key).expect("32B key"))),
            5 => Self::XChaCha(XChaCha20Poly1305::new_from_slice(key).expect("32B key")),
            _ => Self::ChaCha(ChaCha20Poly1305::new_from_slice(key).expect("32B key")),
        }
    }

    pub(super) fn encrypt(&self, dir: u8, seq: u64, plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce12 = [0u8; 12];
        nonce12[0] = dir;
        nonce12[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut buf = plain.to_vec();
        match self {
            Self::Plain => Ok(buf),
            Self::Xor(k) => {
                let mut h = Sha256::new();
                h.update(k);
                h.update(nonce12);
                let mask: [u8; 32] = h.finalize().into();
                for (i, b) in buf.iter_mut().enumerate() {
                    *b ^= mask[i % 32];
                }
                Ok(buf)
            }
            Self::ChaCha(c) => {
                c.encrypt_in_place((&nonce12).into(), b"", &mut buf)
                    .map_err(|_| XrayError::Protocol("dns tunnel encrypt failed".into()))?;
                Ok(buf)
            }
            Self::Aes128(c) => {
                c.encrypt_in_place((&nonce12).into(), b"", &mut buf)
                    .map_err(|_| XrayError::Protocol("dns tunnel aes128 encrypt failed".into()))?;
                Ok(buf)
            }
            Self::Aes256(c) => {
                c.encrypt_in_place((&nonce12).into(), b"", &mut buf)
                    .map_err(|_| XrayError::Protocol("dns tunnel aes256 encrypt failed".into()))?;
                Ok(buf)
            }
            Self::XChaCha(c) => {
                let mut n24 = [0u8; 24];
                n24[..12].copy_from_slice(&nonce12);
                c.encrypt_in_place(XNonce::from_slice(&n24), b"", &mut buf)
                    .map_err(|_| XrayError::Protocol("dns tunnel xchacha encrypt failed".into()))?;
                Ok(buf)
            }
        }
    }

    pub(super) fn decrypt(&self, dir: u8, seq: u64, ct: &[u8]) -> Result<Vec<u8>> {
        let mut nonce12 = [0u8; 12];
        nonce12[0] = dir;
        nonce12[4..12].copy_from_slice(&seq.to_be_bytes());
        let mut buf = ct.to_vec();
        match self {
            Self::Plain => Ok(buf),
            Self::Xor(k) => {
                let mut h = Sha256::new();
                h.update(k);
                h.update(nonce12);
                let mask: [u8; 32] = h.finalize().into();
                for (i, b) in buf.iter_mut().enumerate() {
                    *b ^= mask[i % 32];
                }
                Ok(buf)
            }
            Self::ChaCha(c) => {
                c.decrypt_in_place((&nonce12).into(), b"", &mut buf)
                    .map_err(|_| XrayError::Auth("dns tunnel decrypt failed".into()))?;
                Ok(buf)
            }
            Self::Aes128(c) => {
                c.decrypt_in_place((&nonce12).into(), b"", &mut buf)
                    .map_err(|_| XrayError::Auth("dns tunnel aes128 decrypt failed".into()))?;
                Ok(buf)
            }
            Self::Aes256(c) => {
                c.decrypt_in_place((&nonce12).into(), b"", &mut buf)
                    .map_err(|_| XrayError::Auth("dns tunnel aes256 decrypt failed".into()))?;
                Ok(buf)
            }
            Self::XChaCha(c) => {
                let mut n24 = [0u8; 24];
                n24[..12].copy_from_slice(&nonce12);
                c.decrypt_in_place(XNonce::from_slice(&n24), b"", &mut buf)
                    .map_err(|_| XrayError::Auth("dns tunnel xchacha decrypt failed".into()))?;
                Ok(buf)
            }
        }
    }
}

