//! Key derivation and wire identifiers shared by Xray protocols.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use sha3::{
    Shake128, Shake128Reader,
    digest::{ExtendableOutput, XofReader},
};
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{Result, XrayError};

/// One directional SHAKE stream. Padding and length masks consume consecutive words.
pub struct ShakeSizeParser(Shake128Reader);

impl ShakeSizeParser {
    pub fn NewShakeSizeParser(iv: &[u8]) -> Self {
        let mut shake = Shake128::default();
        sha3::digest::Update::update(&mut shake, iv);
        Self(shake.finalize_xof())
    }

    #[inline]
    pub fn NextSize(&mut self) -> u16 {
        let mut bytes = [0; 2];
        self.0.read(&mut bytes);
        u16::from_be_bytes(bytes)
    }

    #[inline]
    pub fn NextPaddingLen(&mut self) -> u16 {
        self.NextSize() % 64
    }

    #[inline]
    pub fn NextPaddingAndSize(&mut self) -> (usize, u16) {
        let mut bytes = [0; 4];
        self.0.read(&mut bytes);
        let pad = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]) % 64);
        let mask = u16::from_be_bytes([bytes[2], bytes[3]]);
        (pad, mask)
    }
}

/// VMess nests HMAC *hash functions*, rather than feeding each output to a new key.
/// Path components are binary (they can include the AuthID and connection nonce).
pub fn KDF(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    type Root = Hmac<Sha256>;

    // Stream each prefix to the underlying HMAC without concatenating the message.
    fn digest(root: &Root, path: &[&[u8]], feed: &dyn Fn(&mut Root)) -> [u8; 32] {
        let Some((&label, parent)) = path.split_last() else {
            let mut mac = root.clone();
            feed(&mut mac);
            return mac.finalize().into_bytes().into();
        };
        let reduced;
        let label = if label.len() > 64 {
            reduced = digest(root, parent, &|mac| mac.update(label));
            &reduced[..]
        } else {
            label
        };
        let mut pad = [0x36; 64];
        for (byte, key) in pad.iter_mut().zip(label) {
            *byte ^= key;
        }
        let inner = digest(root, parent, &|mac| {
            mac.update(&pad);
            feed(mac);
        });
        for byte in &mut pad {
            *byte ^= 0x36 ^ 0x5c;
        }
        digest(root, parent, &|mac| {
            mac.update(&pad);
            mac.update(&inner);
        })
    }

    let root = Root::new_from_slice(b"VMess AEAD KDF").expect("HMAC accepts any key length");
    digest(&root, path, &|mac| mac.update(key))
}

pub fn KDF16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    KDF(key, path)[..16].try_into().expect("KDF16 prefix")
}

pub fn vmess_cmd_key(id: &Uuid) -> [u8; 16] {
    Md5::new()
        .chain_update(id.as_bytes())
        .chain_update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21")
        .finalize()
        .into()
}

pub fn blake3_derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, material)
}

// Xray permits omitted separators between any of the five hex groups.
fn parse_hex_id(input: &str) -> Option<Uuid> {
    let mut text = input.as_bytes();
    let mut id = [0; 16];
    let mut rest = &mut id[..];
    for len in [4, 2, 2, 2, 6] {
        text = text.strip_prefix(b"-").unwrap_or(text);
        let (group, tail) = text.split_at_checked(len * 2)?;
        let (bytes, remaining) = rest.split_at_mut(len);
        hex::decode_to_slice(group, bytes).ok()?;
        rest = remaining;
        text = tail;
    }
    Some(Uuid::from_bytes(id))
}

/// Parse a configuration ID, rejecting malformed UUIDs and aliases outside 1..=30 bytes.
pub fn ParseString(input: &str) -> Result<Uuid> {
    match input.len() {
        1..=30 => Some(Uuid::new_v5(&Uuid::nil(), input.as_bytes())),
        32..=36 => parse_hex_id(input),
        _ => None,
    }
    .ok_or_else(|| XrayError::Config("invalid UUID or short ID string".into()))
}

/// Map arbitrary names to the nil UUID namespace, matching Go's `uuid` command.
///
/// Mirrors `main/commands/all/uuid.go`: inputs of 1..=30 bytes become a UUIDv5,
/// valid 32..=36-byte UUID strings parse directly, and any other input (empty,
/// 31 bytes, or malformed 32..=36-byte strings) yields the nil UUID. The CLI
/// itself rejects inputs longer than 30 bytes before calling this helper.
pub fn uuid_from_str_or_v5(input: &str) -> Uuid {
    ParseString(input).unwrap_or(Uuid::nil())
}

/// Return the clamped private scalar and its X25519 public key, in that order.
pub fn generate_x25519_keypair(seed: Option<[u8; 32]>) -> ([u8; 32], [u8; 32]) {
    let mut private = seed.unwrap_or_else(|| {
        let mut key = [0; 32];
        OsRng.fill_bytes(&mut key);
        key
    });
    private[0] &= 248;
    private[31] = (private[31] & 127) | 64;
    let public = PublicKey::from(&StaticSecret::from(private));
    (private, public.to_bytes())
}

/// Encode the key pair as unpadded base64url for REALITY configuration.
pub fn x25519_keypair_base64url(seed: Option<[u8; 32]>) -> (String, String) {
    let (private, public) = generate_x25519_keypair(seed);
    (
        URL_SAFE_NO_PAD.encode(private),
        URL_SAFE_NO_PAD.encode(public),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmess_nested_kdf() {
        let path: [&[u8]; 3] = [
            b"Demo Path for Auth ID Test",
            b"Demo Path for Auth ID Test2",
            b"Demo Path for Auth ID Test3",
        ];
        for (n, expected) in [
            (
                1,
                "66e41ad47fa745fbfd1e97325e93dbf4a04daac03e50fdf3052da7136662dfe1",
            ),
            (
                2,
                "f1af62fa7a1419a48fc42cc17de11b102adbd0d2d174e0cf6ec32f918002ad71",
            ),
            (
                3,
                "5fa50b50f166981c961416d9f6b82d407b8b1beb64dd45bad9549d3f5015a01b",
            ),
        ] {
            assert_eq!(
                hex::encode(KDF(b"Demo Key for Auth ID Test", &path[..n])),
                expected
            );
        }
    }

    #[test]
    fn shake_mask_and_padding_share_words() {
        let mut masks = ShakeSizeParser::NewShakeSizeParser(&[0; 16]);
        assert_eq!(masks.NextSize(), 0x8f8e);
        assert_eq!(masks.NextPaddingLen(), 0x4f61 % 64);
        assert_eq!(masks.NextSize(), 0x2e61);
        assert_eq!(masks.NextSize(), 0xffb9);
    }

    #[test]
    fn parse_bytes_rejects_wrong_length() {
        let bytes = [
            0x24, 0x18, 0xd0, 0x87, 0x64, 0x8d, 0x49, 0x90, 0x86, 0xe8, 0x19, 0xdc, 0xa1, 0xd0,
            0x06, 0xd3,
        ];
        let id = Uuid::from_slice(&bytes).unwrap();
        assert_eq!(id.to_string(), "2418d087-648d-4990-86e8-19dca1d006d3");
        assert!(Uuid::from_slice(&[1, 3, 2, 4]).is_err());
    }

    #[test]
    fn parse_string_matches_upstream() {
        let id = ParseString("2418d087-648d-4990-86e8-19dca1d006d3").unwrap();
        assert_eq!(
            id.as_bytes(),
            &[
                0x24, 0x18, 0xd0, 0x87, 0x64, 0x8d, 0x49, 0x90, 0x86, 0xe8, 0x19, 0xdc, 0xa1, 0xd0,
                0x06, 0xd3
            ]
        );
        let u0 = ParseString("example").unwrap();
        let u5 = ParseString("feb54431-301b-52bb-a6dd-e1e93e81bb9e").unwrap();
        assert_eq!(u0, u5);
        assert!(ParseString("2418d087-648k-4990-86e8-19dca1d006d3").is_err());
        assert!(ParseString("2418d087-648d-4990-86e8-19dca1d0").is_err());
    }

    #[test]
    fn new_uuid_roundtrips_and_is_random() {
        let id = Uuid::new_v4();
        let restored = ParseString(&id.to_string()).unwrap();
        assert_eq!(id.to_string(), restored.to_string());
        assert_eq!(id.as_bytes(), restored.as_bytes());
        assert_ne!(Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    }

    #[test]
    fn uuid_from_str_or_v5_cli_semantics() {
        let alias = uuid_from_str_or_v5("example");
        assert_eq!(alias.to_string(), "feb54431-301b-52bb-a6dd-e1e93e81bb9e");
        assert_eq!(uuid_from_str_or_v5(&alias.to_string()), alias);
        assert_eq!(uuid_from_str_or_v5(""), Uuid::nil());
        assert_eq!(
            uuid_from_str_or_v5("1234567890123456789012345678901"),
            Uuid::nil()
        );
        assert_eq!(
            uuid_from_str_or_v5("2418d087-648k-4990-86e8-19dca1d006d3"),
            Uuid::nil()
        );
    }

    #[test]
    fn parse_uuid_strings_and_command_key() -> Result<()> {
        let id = ParseString("2418d087-648d-4990-86e8-19dca1d006d3")?;
        assert_eq!(id.as_u128(), 0x2418d087648d499086e819dca1d006d3);
        assert_eq!(ParseString("2418d087648d-499086e819dca1d006d3")?, id);
        assert_eq!(
            hex::encode(vmess_cmd_key(&id)),
            "d8f632fc1a3569b3390d6799f4093265"
        );
        for invalid in [
            "",
            "2418d087-648k-4990-86e8-19dca1d006d3",
            "2418d087-648d-4990-86e8-19dca1d0",
            "1234567890123456789012345678901",
        ] {
            assert!(ParseString(invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn x25519_rfc7748_and_url_encoding() {
        let seed = hex::decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
            .unwrap()
            .try_into()
            .unwrap();
        let (private, public) = generate_x25519_keypair(Some(seed));
        assert_eq!(private[0], 0x70);
        assert_eq!(private[31], 0x6a);
        assert_eq!(
            hex::encode(public),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
        let (sk, pk) = x25519_keypair_base64url(Some(seed));
        assert_eq!(URL_SAFE_NO_PAD.decode(sk).unwrap(), private);
        assert_eq!(URL_SAFE_NO_PAD.decode(pk).unwrap(), public);
    }
}
