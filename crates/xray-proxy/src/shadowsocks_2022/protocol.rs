use aes::{
    Aes128, Aes256,
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
};
use aes_gcm::aead::{AeadInPlace, Nonce};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD},
};
use chacha20poly1305::XChaCha20Poly1305;
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce as RingNonce, UnboundKey,
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use xray_common::{Result, XrayError, crypto::blake3_derive_key};
use zeroize::Zeroizing;

pub(super) const TAG: usize = 16;
pub(super) const CLIENT: u8 = 0;
pub(super) const SERVER: u8 = 1;
pub(super) const MAX_PADDING: usize = 900;
const SESSION: &str = "shadowsocks 2022 session subkey";
const IDENTITY: &str = "shadowsocks 2022 identity subkey";
pub(super) type Block = [u8; 16];

pub(super) trait SessionCipher: Send + Sync {
    fn seal_detached(&self, nonce: &[u8], data: &mut [u8]) -> Result<[u8; TAG]>;

    fn seal(&self, nonce: &[u8], data: &mut Vec<u8>, start: usize) -> Result<()> {
        let tag = self.seal_detached(nonce, &mut data[start..])?;
        data.extend_from_slice(&tag);
        Ok(())
    }

    fn open<'a>(&self, nonce: &[u8], data: &'a mut [u8]) -> Result<&'a mut [u8]>;
}

pub(super) type Cipher = Box<dyn SessionCipher>;

struct Aead<C>(C);

impl<C: AeadInPlace + Send + Sync> SessionCipher for Aead<C> {
    fn seal_detached(&self, nonce: &[u8], data: &mut [u8]) -> Result<[u8; TAG]> {
        let tag = self
            .0
            .encrypt_in_place_detached(Nonce::<C>::from_slice(nonce), &[], data)
            .map_err(|_| invalid())?;
        let mut out = [0u8; TAG];
        out.copy_from_slice(&tag);
        Ok(out)
    }

    fn open<'a>(&self, nonce: &[u8], data: &'a mut [u8]) -> Result<&'a mut [u8]> {
        let len = data.len().checked_sub(TAG).ok_or_else(invalid)?;
        let (body, tag) = data.split_at_mut(len);
        self.0
            .decrypt_in_place_detached(Nonce::<C>::from_slice(nonce), &[], body, (&*tag).into())
            .map_err(|_| XrayError::Auth("invalid Shadowsocks 2022 tag".into()))?;
        Ok(body)
    }
}

struct RingAead(LessSafeKey);

impl SessionCipher for RingAead {
    fn seal_detached(&self, nonce: &[u8], data: &mut [u8]) -> Result<[u8; TAG]> {
        let n = RingNonce::try_assume_unique_for_key(nonce).map_err(|_| invalid())?;
        let tag = self
            .0
            .seal_in_place_separate_tag(n, Aad::empty(), data)
            .map_err(|_| invalid())?;
        let mut out = [0u8; TAG];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    fn open<'a>(&self, nonce: &[u8], data: &'a mut [u8]) -> Result<&'a mut [u8]> {
        let n = RingNonce::try_assume_unique_for_key(nonce).map_err(|_| invalid())?;
        let pt = self
            .0
            .open_in_place(n, Aad::empty(), data)
            .map_err(|_| XrayError::Auth("invalid Shadowsocks 2022 tag".into()))?;
        Ok(pt)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Method {
    Aes128,
    Aes256,
    ChaCha,
}

impl Method {
    pub fn parse(name: &str) -> Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256),
            "2022-blake3-chacha20-poly1305" => Ok(Self::ChaCha),
            _ => Err(XrayError::Config(
                "unsupported Shadowsocks 2022 method".into(),
            )),
        }
    }

    pub fn size(self) -> usize {
        if self == Self::Aes128 { 16 } else { 32 }
    }
}

pub(super) enum HeaderCipher {
    Aes128(Box<Aes128>),
    Aes256(Box<Aes256>),
    ChaCha,
}

impl HeaderCipher {
    pub fn encrypt(&self, mut block: Block) -> Result<Block> {
        match self {
            Self::Aes128(aes) => aes.encrypt_block((&mut block).into()),
            Self::Aes256(aes) => aes.encrypt_block((&mut block).into()),
            Self::ChaCha => return Err(invalid()),
        }
        Ok(block)
    }

    pub fn decrypt(&self, mut block: Block) -> Result<Block> {
        match self {
            Self::Aes128(aes) => aes.decrypt_block((&mut block).into()),
            Self::Aes256(aes) => aes.decrypt_block((&mut block).into()),
            Self::ChaCha => return Err(invalid()),
        }
        Ok(block)
    }
}

pub(super) struct Key {
    pub method: Method,
    raw: Zeroizing<Vec<u8>>,
    pub hash: Block,
    pub header: HeaderCipher,
}

impl Key {
    pub fn parse(method: Method, password: &str) -> Result<Self> {
        // Upstream accepts literal bytes only if standard Base64 decoding fails.
        let raw = Zeroizing::new(STANDARD.decode(password).unwrap_or_else(|_| {
            if password.len() == method.size() {
                password.as_bytes().to_vec()
            } else {
                let s = password.trim_end_matches('=');
                STANDARD_NO_PAD
                    .decode(s)
                    .or_else(|_| URL_SAFE_NO_PAD.decode(s))
                    .unwrap_or_default()
            }
        }));
        if raw.len() != method.size() {
            return Err(XrayError::Config(
                "bad Shadowsocks 2022 key length or encoding".into(),
            ));
        }
        let header = match method {
            Method::Aes128 => HeaderCipher::Aes128(Box::new(
                Aes128::new_from_slice(&raw).expect("validated AES-128 key"),
            )),
            Method::Aes256 => HeaderCipher::Aes256(Box::new(
                Aes256::new_from_slice(&raw).expect("validated AES-256 key"),
            )),
            Method::ChaCha => HeaderCipher::ChaCha,
        };
        let mut hash = [0; 16];
        hash.copy_from_slice(&blake3::hash(&raw).as_bytes()[..16]);
        Ok(Self {
            method,
            raw,
            hash,
            header,
        })
    }

    fn derive(&self, context: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut material = Zeroizing::new([0; 64]);
        let n = self.raw.len();
        material[..n].copy_from_slice(&self.raw);
        material[n..n + salt.len()].copy_from_slice(salt);
        Zeroizing::new(blake3_derive_key(context, &material[..n + salt.len()]))
    }

    pub fn session(&self, salt: &[u8]) -> Cipher {
        let key = self.derive(SESSION, salt);
        let (alg, slice) = match self.method {
            Method::Aes128 => (&AES_128_GCM, &key[..16]),
            Method::Aes256 => (&AES_256_GCM, &key[..32]),
            Method::ChaCha => (&CHACHA20_POLY1305, &key[..32]),
        };
        let unbound = UnboundKey::new(alg, slice).expect("validated subkey length");
        Box::new(RingAead(LessSafeKey::new(unbound)))
    }

    pub fn udp_chacha(&self) -> Result<Cipher> {
        match self.method {
            Method::ChaCha => Ok(Box::new(Aead(
                XChaCha20Poly1305::new_from_slice(&self.raw).expect("validated ChaCha key"),
            ))),
            _ => Err(invalid()),
        }
    }

    // TCP EIH uses a per-salt identity subkey. UDP instead uses the PSK directly.
    pub fn identity(&self, salt: &[u8]) -> Result<HeaderCipher> {
        let key = self.derive(IDENTITY, salt);
        match self.method {
            Method::Aes128 => Ok(HeaderCipher::Aes128(Box::new(
                Aes128::new_from_slice(&key[..16]).expect("128-bit subkey"),
            ))),
            Method::Aes256 => Ok(HeaderCipher::Aes256(Box::new(Aes256::new((&*key).into())))),
            Method::ChaCha => Err(invalid()),
        }
    }
}

pub(super) struct Keys {
    pub identities: Vec<Key>,
    pub user: Arc<Key>,
}

impl Keys {
    pub fn parse(method: Method, password: &str) -> Result<Self> {
        let (prefix, user) = match password.rsplit_once(':') {
            Some(_) if method == Method::ChaCha => {
                return Err(XrayError::Config(
                    "Shadowsocks 2022 identity headers require AES".into(),
                ));
            }
            Some((prefix, user)) => (Some(prefix), user),
            None => (None, password),
        };
        Ok(Self {
            identities: prefix
                .into_iter()
                .flat_map(|p| p.split(':'))
                .map(|p| Key::parse(method, p))
                .collect::<Result<_>>()?,
            user: Arc::new(Key::parse(method, user)?),
        })
    }

    pub fn hops(&self) -> impl Iterator<Item = (&Key, Block)> {
        self.identities.iter().zip(
            self.identities
                .iter()
                .skip(1)
                .chain(std::iter::once(self.user.as_ref()))
                .map(|next| next.hash),
        )
    }
}

pub(super) fn seal(
    cipher: &dyn SessionCipher,
    nonce: &[u8],
    data: &mut Vec<u8>,
    start: usize,
) -> Result<()> {
    cipher.seal(nonce, data, start)
}

pub(super) fn open<'a>(
    cipher: &dyn SessionCipher,
    nonce: &[u8],
    data: &'a mut [u8],
) -> Result<&'a mut [u8]> {
    cipher.open(nonce, data)
}

pub(super) fn invalid() -> XrayError {
    XrayError::Protocol("invalid Shadowsocks 2022 frame".into())
}

pub(super) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(super) fn take<const N: usize>(data: &mut &[u8]) -> Result<[u8; N]> {
    let (head, rest) = data.split_first_chunk().ok_or_else(invalid)?;
    *data = rest;
    Ok(*head)
}

pub(super) fn verify(data: &mut &[u8], kind: u8, time: u64) -> Result<()> {
    if take::<1>(data)?[0] != kind || u64::from_be_bytes(take(data)?).abs_diff(time) > 30 {
        return Err(XrayError::Auth(
            "incorrect Shadowsocks 2022 direction or timestamp".into(),
        ));
    }
    Ok(())
}

pub(super) fn skip_padding(data: &mut &[u8]) -> Result<usize> {
    let len = usize::from(u16::from_be_bytes(take(data)?));
    *data = data.get(len..).ok_or_else(invalid)?;
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf() {
        for raw in [
            b"".as_slice(),
            b"short",
            b"0123456789abcdef_longer_key_for_testing",
        ] {
            assert!(Key::parse(Method::Aes128, &STANDARD.encode(raw)).is_err());
        }
        let key = Key::parse(Method::Aes128, "MDEyMzQ1Njc4OWFiY2RlZg==").unwrap();
        assert_eq!(key.raw.as_slice(), b"0123456789abcdef");
        assert_eq!(hex::encode(key.hash), "b8f6b168214bf501f5a4b84bff9e105c");
        let salt = b"random_salt_1234";
        let mut reference = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
        reference.update(b"0123456789abcdef").update(salt);
        assert_eq!(&*key.derive(SESSION, salt), reference.finalize().as_bytes());
        assert_ne!(*key.derive(IDENTITY, salt), *key.derive(SESSION, salt));
        assert!(
            Keys::parse(
                Method::ChaCha,
                &format!("{0}:{0}", STANDARD.encode([1; 32]))
            )
            .is_err()
        );
    }

    #[test]
    fn header_block_vectors() {
        let input = hex::decode("00112233445566778899aabbccddeeff")
            .unwrap()
            .try_into()
            .unwrap();
        for (method, expected) in [
            (Method::Aes128, "69c4e0d86a7b0430d8cdb78070b4c55a"),
            (Method::Aes256, "8ea2b7ca516745bfeafc49904b496089"),
        ] {
            let key = Key::parse(
                method,
                &STANDARD.encode((0..method.size() as u8).collect::<Vec<_>>()),
            )
            .unwrap();
            let sealed = key.header.encrypt(input).unwrap();
            assert_eq!(hex::encode(sealed), expected);
            assert_eq!(key.header.decrypt(sealed).unwrap(), input);
        }
    }

    #[test]
    fn timestamp_window() {
        for t in [0_u64, 69, 70, 130, 131, u64::MAX] {
            let mut plain = vec![CLIENT];
            plain.extend_from_slice(&t.to_be_bytes());
            assert_eq!(
                verify(&mut plain.as_slice(), CLIENT, 100).is_ok(),
                (70..=130).contains(&t)
            );
            assert!(verify(&mut plain.as_slice(), SERVER, 100).is_err());
        }
    }
}
