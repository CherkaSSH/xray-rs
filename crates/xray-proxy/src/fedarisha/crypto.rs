//! X25519 + HKDF-SHA256 + AES-256-GCM + raw-deflate payload framing for Fedarisha.

use aes_gcm::{Aes256Gcm, aead::KeyInit};
use flate2::{Compression, read::DeflateDecoder, write::DeflateEncoder};
use hkdf::Hkdf;
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use std::io::{Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};
use xray_common::{Result, XrayError};

pub(super) const HEADER_RAW: u8 = 0x00;
pub(super) const HEADER_COMPRESSED: u8 = 0x01;

pub(super) fn derive_aead(private_key: &StaticSecret, peer_pub: &[u8; 32], session_id: &str) -> Result<Aes256Gcm> {
    let shared = private_key.diffie_hellman(&PublicKey::from(*peer_pub));
    if !shared.was_contributory() {
        return Err(XrayError::Protocol("Fedarisha: non-contributory X25519 key".into()));
    }
    let hk = Hkdf::<Sha256>::new(Some(session_id.as_bytes()), shared.as_bytes());
    let mut key = [0u8; 32];
    hk.expand(b"fedarisha-e2e-v1", &mut key)
        .map_err(|_| XrayError::Protocol("Fedarisha: HKDF expand failed".into()))?;
    Ok(Aes256Gcm::new((&key).into()))
}

pub(super) fn make_nonce(prefix: &str, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    let pb = prefix.as_bytes();
    let n = pb.len().min(4);
    nonce[..n].copy_from_slice(&pb[..n]);
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

pub(super) fn encode_payload(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    let compressed = enc.write_all(data).and_then(|()| enc.finish()).ok();
    if let Some(comp) = compressed
        && comp.len() < data.len()
    {
        let mut out = Vec::with_capacity(1 + comp.len());
        out.push(HEADER_COMPRESSED);
        out.extend_from_slice(&comp);
        return out;
    }
    let mut out = Vec::with_capacity(1 + data.len());
    out.push(HEADER_RAW);
    out.extend_from_slice(data);
    out
}

pub(super) fn decode_payload(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    match data[0] {
        HEADER_COMPRESSED => {
            let mut dec = DeflateDecoder::new(&data[1..]);
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .map_err(|e| XrayError::Protocol(format!("Fedarisha deflate error: {e}")))?;
            Ok(out)
        }
        _ => Ok(data[1..].to_vec()),
    }
}

pub(super) fn seq_file_name(prefix: &str, seq: u64) -> String {
    format!("{prefix}{seq:08x}")
}

pub(super) fn generate_session_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

// ---------------------------------------------------------------------------
// Storage-backed full-duplex byte connection (`StorageConn`)
