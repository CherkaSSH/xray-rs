use super::{header::Header, segment::Segment};
use aes_gcm::{Aes128Gcm, KeyInit, Nonce, Tag, aead::AeadInPlace};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::io;
use xray_common::{Result, XrayError};
use xray_config::{KCPConfig, Mask};

const NONCE: usize = 12;
const TAG: usize = 16;

enum CipherMask {
    Header(Header),
    Original,
    Aes(Box<Aes128Gcm>),
}

impl CipherMask {
    fn auth(value: &str) -> Self {
        if value.is_empty() {
            Self::Original
        } else {
            let hash = Sha256::digest(value.as_bytes());
            Self::Aes(Box::new(Aes128Gcm::new((&hash[..16]).into())))
        }
    }

    fn parse(cfg: &Mask) -> Result<Self> {
        if !cfg.Type.eq_ignore_ascii_case("mkcp-legacy") {
            return Err(XrayError::Unsupported(format!(
                "mKCP UDP mask {}",
                cfg.Type
            )));
        }
        if !cfg.Settings.is_null() && !cfg.Settings.is_object() {
            return Err(XrayError::Config("invalid mkcp-legacy settings".into()));
        }
        let field = |key| match cfg.Settings.get(key) {
            None | Some(serde_json::Value::Null) => Ok(""),
            Some(value) => value
                .as_str()
                .ok_or_else(|| XrayError::Config(format!("mkcp-legacy {key} must be a string"))),
        };
        let kind = field("header")?;
        let value = field("value")?;
        if kind.is_empty() {
            Ok(Self::auth(value))
        } else {
            Header::new(kind, value).map(Self::Header)
        }
    }

    fn prefix_len(&self) -> usize {
        match self {
            Self::Header(header) => header.size(),
            Self::Original => 6,
            Self::Aes(_) => NONCE,
        }
    }
}

// HeaderManager applies masks in config order on input and reverse order
// on output. Reserve all prefixes once so stacked masks need no memmoves.
pub(super) struct Masks {
    layers: Vec<CipherMask>,
    prefix: usize,
    pub overhead: usize,
}

impl Masks {
    pub fn new(cfg: &KCPConfig) -> Result<Self> {
        let mut layers = Vec::new();
        if cfg.udp_masks.is_empty() {
            // Legacy kcpSettings syntax, before finalmask. A missing seed and
            // header means an unmasked v26 connection.
            if let Some(header) = &cfg.HeaderConfig
                && !header.Type.is_empty()
                && !header.Type.eq_ignore_ascii_case("none")
            {
                layers.push(CipherMask::Header(Header::new(
                    &header.Type,
                    &header.Domain,
                )?));
            }
            if let Some(seed) = &cfg.Seed {
                layers.push(CipherMask::auth(seed));
            }
        } else {
            for layer in &cfg.udp_masks {
                if layer.Type.eq_ignore_ascii_case("mkcp-legacy") {
                    layers.push(CipherMask::parse(layer)?);
                }
            }
        }
        let prefix: usize = layers.iter().map(CipherMask::prefix_len).sum();
        let overhead = prefix
            + layers
                .iter()
                .filter(|l| matches!(l, CipherMask::Aes(_)))
                .count()
                * TAG;
        if !layers.is_empty() && overhead + cfg.Mtu as usize > 4096 {
            return Err(XrayError::Config(
                "masked mKCP packet exceeds finalmask UDP size".into(),
            ));
        }
        Ok(Self {
            layers,
            prefix,
            overhead,
        })
    }

    pub fn encode(&self, seg: &Segment<'_>, out: &mut Vec<u8>) -> io::Result<()> {
        out.clear();
        out.resize(self.prefix, 0);
        seg.write(out);
        let mut offset = self.prefix;
        for layer in self.layers.iter().rev() {
            let size = layer.prefix_len();
            offset -= size;
            let b = &mut out[offset..];
            match layer {
                CipherMask::Header(header) => header.write(&mut b[..size]),
                CipherMask::Original => {
                    let len = (b.len() - 6) as u16;
                    b[4..6].copy_from_slice(&len.to_be_bytes());
                    let sum = checksum(&b[4..]);
                    b[..4].copy_from_slice(&sum.to_be_bytes());
                    for i in 4..b.len() {
                        b[i] ^= b[i - 4];
                    }
                }
                CipherMask::Aes(aead) => {
                    let (iv, body) = b.split_at_mut(NONCE);
                    OsRng.try_fill_bytes(iv).map_err(io::Error::other)?;
                    let tag = aead
                        .encrypt_in_place_detached(Nonce::from_slice(iv), &[], body)
                        .map_err(|_| io::Error::other("mKCP encryption failed"))?;
                    out.extend_from_slice(&tag);
                }
            }
        }
        Ok(())
    }

    pub fn decode<'a>(&self, mut b: &'a mut [u8]) -> Option<&'a [u8]> {
        for layer in &self.layers {
            let size = layer.prefix_len();
            if b.len() < size {
                return None;
            }
            match layer {
                CipherMask::Header(_) => b = &mut b[size..],
                CipherMask::Original => {
                    for i in (4..b.len()).rev() {
                        b[i] ^= b[i - 4];
                    }
                    if b[..4] != checksum(&b[4..]).to_be_bytes()
                        || b[4..6] != ((b.len() - 6) as u16).to_be_bytes()
                    {
                        return None;
                    }
                    b = &mut b[6..];
                }
                CipherMask::Aes(aead) => {
                    let (iv, rest) = b.split_at_mut(NONCE);
                    let (body, tag) = rest.split_at_mut(rest.len().checked_sub(TAG)?);
                    aead.decrypt_in_place_detached(
                        Nonce::from_slice(iv),
                        &[],
                        body,
                        Tag::from_slice(tag),
                    )
                    .ok()?;
                    b = body;
                }
            }
        }
        Some(b)
    }
}

fn checksum(data: &[u8]) -> u32 {
    data.iter().fold(0x811c9dc5, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x01000193)
    })
}

#[cfg(test)]
mod tests {
    use super::super::{apply_masks, segment::Body};
    use super::*;
    use serde_json::json;

    #[test]
    fn legacy_wire_vectors() {
        let plain = hex::decode("00010100000000030000000400000005000161").unwrap();
        for (value, encoded) in [
            ("", "ceab39d6ceb839d7cfb839d7cfbb39d7cfbf39d7cfba39d6ae"),
            (
                "seed",
                "000102030405060708090a0b6e877784b7f579d6d82ec88f023b06e0b7f641d5ecf7fd558ababe48e35a371448498e",
            ),
        ] {
            let mut cfg = KCPConfig::default();
            apply_masks(
                &mut cfg,
                &json!({"udp":[{"type":"mkcp-legacy","settings":{"value":value}}]}),
            )
            .unwrap();
            let masks = Masks::new(&cfg).unwrap();
            let mut wire = hex::decode(encoded).unwrap();
            for n in 0..wire.len() {
                assert!(masks.decode(&mut wire[..n].to_vec()).is_none());
            }
            let mut damaged = wire.clone();
            damaged[12] ^= 0x80;
            assert!(masks.decode(&mut damaged).is_none());
            assert_eq!(masks.decode(&mut wire).unwrap(), plain);
        }
    }

    #[test]
    fn ordered_stack_and_plain_default() {
        let mut cfg = KCPConfig::default();
        let segment = Segment {
            conv: 8,
            close: false,
            body: Body::Data {
                timestamp: 0,
                number: 0,
                sending_next: 0,
                data: b"payload",
            },
        };
        let mut plain = Vec::new();
        Masks::new(&cfg)
            .unwrap()
            .encode(&segment, &mut plain)
            .unwrap();
        assert_eq!(Segment::parse(&mut plain.as_slice()).unwrap(), segment);
        apply_masks(
            &mut cfg,
            &json!({"udp":[
                {"type":"mkcp-legacy","settings":{"header":"wireguard"}},
                {"type":"mkcp-legacy"},
                {"type":"mkcp-legacy","settings":{"value":"password"}},
                {"type":"mkcp-legacy","settings":{"header":"dns"}}
            ]}),
        )
        .unwrap();
        let masks = Masks::new(&cfg).unwrap();
        let mut wire = Vec::new();
        masks.encode(&segment, &mut wire).unwrap();
        assert_eq!(&wire[..4], &[4, 0, 0, 0]);
        assert_eq!(wire.len(), plain.len() + 4 + 6 + 28 + 31);
        assert_eq!(masks.decode(&mut wire).unwrap(), plain);
    }
}
