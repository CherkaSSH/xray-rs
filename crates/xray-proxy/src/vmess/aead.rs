//! VMess AEAD AuthID and header envelopes. The request nonce follows the
//! encrypted length on the wire, but participates in both key derivations.

use aes::{
    Aes128,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
};
use aes_gcm::{Aes128Gcm, Nonce, Tag, aead::AeadInPlace};
use rand::{RngCore, rngs::OsRng};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt};
use xray_common::{
    Result, XrayError,
    crypto::{KDF, KDF16},
};

pub(super) type Key = [u8; 16];
pub(super) const TAG: usize = 16;
pub(super) const LEN: usize = 2 + TAG;

pub(super) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| XrayError::Auth("VMess requires a valid system clock".into()))
}

pub(super) struct AuthIdCipher(Aes128);

impl AuthIdCipher {
    pub fn new(key: &Key) -> Self {
        Self(Aes128::new(
            (&KDF16(key, &[b"AES Auth ID Encryption"])).into(),
        ))
    }

    pub fn create(&self, timestamp: u64) -> Key {
        let mut block = [0; 16];
        block[..8].copy_from_slice(&timestamp.to_be_bytes());
        OsRng.fill_bytes(&mut block[8..12]);
        let checksum = crc32fast::hash(&block[..12]);
        block[12..].copy_from_slice(&checksum.to_be_bytes());
        self.0.encrypt_block((&mut block).into());
        block
    }

    pub fn matches(&self, mut id: Key, now: u64) -> bool {
        self.0.decrypt_block((&mut id).into());
        let time = u64::from_be_bytes(id[..8].try_into().expect("timestamp"));
        time.abs_diff(now) <= 120 && id[12..] == crc32fast::hash(&id[..12]).to_be_bytes()
    }
}

struct HeaderCipher {
    cipher: Aes128Gcm,
    nonce: Nonce<aes::cipher::consts::U12>,
}

impl HeaderCipher {
    fn new(key: [u8; 32], nonce: [u8; 32]) -> Self {
        Self {
            cipher: Aes128Gcm::new((&key[..16]).into()),
            nonce: *Nonce::from_slice(&nonce[..12]),
        }
    }

    fn request(key: &Key, id: &Key, nonce: &[u8; 8], length: bool) -> Self {
        let (key_label, iv_label): (&[u8], &[u8]) = if length {
            (
                b"VMess Header AEAD Key_Length",
                b"VMess Header AEAD Nonce_Length",
            )
        } else {
            (b"VMess Header AEAD Key", b"VMess Header AEAD Nonce")
        };
        Self::new(
            KDF(key, &[key_label, id, nonce]),
            KDF(key, &[iv_label, id, nonce]),
        )
    }

    fn response(key: &Key, iv: &Key, length: bool) -> Self {
        let (key_label, iv_label): (&[u8], &[u8]) = if length {
            (b"AEAD Resp Header Len Key", b"AEAD Resp Header Len IV")
        } else {
            (b"AEAD Resp Header Key", b"AEAD Resp Header IV")
        };
        Self::new(KDF(key, &[key_label]), KDF(iv, &[iv_label]))
    }

    fn seal(self, buf: &mut [u8], aad: &[u8]) -> Result<()> {
        let (data, tag) = buf.split_at_mut(buf.len() - TAG);
        let mac = self
            .cipher
            .encrypt_in_place_detached(&self.nonce, aad, data)
            .map_err(|_| XrayError::Protocol("cannot seal VMess header".into()))?;
        tag.copy_from_slice(&mac);
        Ok(())
    }

    fn open(self, buf: &mut [u8], aad: &[u8]) -> Result<()> {
        let (data, tag) = buf.split_at_mut(buf.len() - TAG);
        self.cipher
            .decrypt_in_place_detached(&self.nonce, aad, data, Tag::from_slice(tag))
            .map_err(|_| XrayError::Auth("invalid VMess header tag".into()))
    }
}

pub(super) const PREFIX: usize = 16 + LEN + 8;

/// The plaintext starts at PREFIX; encrypt it in place and fill the prefix.
pub(super) fn seal_request(key: &Key, buf: &mut Vec<u8>) -> Result<()> {
    let id = AuthIdCipher::new(key).create(now()?);
    let mut nonce = [0; 8];
    OsRng.fill_bytes(&mut nonce);
    let len = u16::try_from(buf.len() - PREFIX)
        .map_err(|_| XrayError::Protocol("oversized VMess header".into()))?;
    buf[..16].copy_from_slice(&id);
    buf[16..18].copy_from_slice(&len.to_be_bytes());
    HeaderCipher::request(key, &id, &nonce, true).seal(&mut buf[16..16 + LEN], &id)?;
    buf[16 + LEN..PREFIX].copy_from_slice(&nonce);
    buf.extend_from_slice(&[0; TAG]);
    HeaderCipher::request(key, &id, &nonce, false).seal(&mut buf[PREFIX..], &id)
}

pub(super) async fn open_request(
    key: &Key,
    id: &Key,
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
) -> Result<Vec<u8>> {
    let mut len = [0; LEN];
    let mut nonce = [0; 8];
    reader.read_exact(&mut len).await?;
    reader.read_exact(&mut nonce).await?;
    HeaderCipher::request(key, id, &nonce, true).open(&mut len, id)?;
    let size = usize::from(u16::from_be_bytes([len[0], len[1]]));
    let mut payload = vec![0; size + TAG];
    reader.read_exact(&mut payload).await?;
    HeaderCipher::request(key, id, &nonce, false).open(&mut payload, id)?;
    payload.truncate(size);
    Ok(payload)
}

pub(super) fn response(key: &Key, iv: &Key, check: u8) -> Result<[u8; LEN + 4 + TAG]> {
    let mut buf = [0; LEN + 4 + TAG];
    buf[1] = 4;
    buf[LEN] = check;
    HeaderCipher::response(key, iv, true).seal(&mut buf[..LEN], &[])?;
    HeaderCipher::response(key, iv, false).seal(&mut buf[LEN..], &[])?;
    Ok(buf)
}

pub(super) fn response_length(key: &Key, iv: &Key, buf: &mut [u8]) -> Result<usize> {
    HeaderCipher::response(key, iv, true).open(buf, &[])?;
    let size = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    if !(4..=259).contains(&size) {
        return Err(XrayError::Protocol("invalid VMess response length".into()));
    }
    Ok(size + TAG)
}

pub(super) fn check_response(key: &Key, iv: &Key, check: u8, buf: &mut [u8]) -> Result<()> {
    HeaderCipher::response(key, iv, false).open(buf, &[])?;
    if buf[0] != check || (buf[2] != 0 && usize::from(buf[3]) + 4 + TAG > buf.len()) {
        return Err(XrayError::Auth("unexpected VMess response header".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demo_key(seed: &[u8]) -> Key {
        KDF16(seed, &[b"Demo Path for Auth ID Test"])
    }

    #[test]
    fn create_and_decode_auth_id() {
        let cipher = AuthIdCipher::new(&demo_key(b"Demo Key for Auth ID Test"));
        let other = AuthIdCipher::new(&demo_key(b"Demo Key for Auth ID Test2"));
        let now = 1_700_000_000;
        for skew in [0, 120, 121] {
            for time in [now - skew, now + skew] {
                let id = cipher.create(time);
                assert_eq!(cipher.matches(id, now), skew <= 120);
                assert!(!other.matches(id, now));
            }
        }
        assert!(!cipher.matches(cipher.create(u64::MAX), now));
    }

    #[tokio::test]
    async fn open_header_and_detect_corruption() -> Result<()> {
        let key = demo_key(b"Demo Key for Auth ID Test");
        let mut sealed = vec![0; PREFIX];
        sealed.extend_from_slice(b"Test Header");
        seal_request(&key, &mut sealed)?;
        let id = sealed[..16].try_into().unwrap();
        let mut reader = &sealed[16..];
        assert_eq!(open_request(&key, &id, &mut reader).await?, b"Test Header");
        assert!(reader.is_empty());
        for i in 0..sealed.len() {
            sealed[i] ^= 0xff;
            let id = sealed[..16].try_into().unwrap();
            let mut reader = &sealed[16..];
            assert!(matches!(
                open_request(&key, &id, &mut reader).await,
                Err(XrayError::Auth(_))
            ));
            assert_eq!(
                reader.len(),
                if i < PREFIX { sealed.len() - PREFIX } else { 0 }
            );
            sealed[i] ^= 0xff;
        }
        Ok(())
    }
}
