//! Go `common/base64` parity codec: prefixed standard Base64 with optional gzip.

use std::io::{Read, Write};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};

use crate::{Result, XrayError};

pub const Prefix: &str = "base64:";
pub const GzipPrefix: &str = "base64+gzip:";

/// Encode returns prefixed Base64 text, optionally compressed with gzip at the highest level.
pub fn Encode(data: &[u8], zip: bool) -> Result<String> {
    if !zip {
        return Ok(format!("{Prefix}{}", STANDARD.encode(data)));
    }

    let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
    encoder
        .write_all(data)
        .map_err(|e| XrayError::Config(format!("failed to compress gzip: {e}")))?;
    let compressed = encoder
        .finish()
        .map_err(|e| XrayError::Config(format!("failed to compress gzip: {e}")))?;
    Ok(format!("{GzipPrefix}{}", STANDARD.encode(compressed)))
}

/// Decode decodes Base64 text with an optional [`Prefix`] or [`GzipPrefix`].
pub fn Decode(value: &str) -> Result<Vec<u8>> {
    let (payload, zip) = match value.strip_prefix(GzipPrefix) {
        Some(payload) => (payload, true),
        None => (value.strip_prefix(Prefix).unwrap_or(value), false),
    };

    let data = STANDARD
        .decode(payload)
        .map_err(|e| XrayError::Config(format!("failed to decode base64: {e}")))?;
    if !zip {
        return Ok(data);
    }

    let mut reader = GzDecoder::new(data.as_slice());
    let mut decoded = Vec::new();
    reader
        .read_to_end(&mut decoded)
        .map_err(|e| XrayError::Config(format!("failed to decompress gzip: {e}")))?;
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_formats() {
        let bytes: &[u8] = b"\xe4\xbd\xa0\xe5\xa5\xbd\r\n\x00\xff";
        for (name, data) in [("empty", &b""[..]), ("bytes", bytes)] {
            for zip in [false, true] {
                let prefix = if zip { GzipPrefix } else { Prefix };
                let value = Encode(data, zip).unwrap();
                let payload = value
                    .strip_prefix(prefix)
                    .unwrap_or_else(|| panic!("{name}/{prefix}: missing prefix: {value}"));
                // Read the output independently of Decode so matching bugs cannot hide.
                let mut decoded = STANDARD.decode(payload).unwrap();
                if zip {
                    // gzip's XFL byte identifies the compression level we selected.
                    assert!(
                        decoded.len() >= 10 && decoded[8] == 2,
                        "{name}: gzip output does not use the highest compression level: {decoded:?}"
                    );
                    let mut reader = GzDecoder::new(decoded.as_slice());
                    let mut inflated = Vec::new();
                    reader.read_to_end(&mut inflated).unwrap();
                    decoded = inflated;
                }
                assert_eq!(decoded, data, "{name}/{prefix}");
            }
        }
    }

    #[test]
    fn decode_formats() {
        let compressed = Encode(b"x", true).unwrap();
        for (name, value, want) in [
            ("unprefixed", "eA==".to_string(), "x"),
            ("base64", format!("{Prefix}eA=="), "x"),
            ("gzip", compressed, "x"),
            ("empty", Prefix.to_string(), ""),
            ("empty unprefixed", String::new(), ""),
        ] {
            let data = Decode(&value).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(data, want.as_bytes(), "{name}");
        }
    }

    #[test]
    fn decode_rejects_malformed_input() {
        assert!(Decode("!!!!").is_err());
        assert!(Decode(&format!("{GzipPrefix}eA==")).is_err());
    }
}
