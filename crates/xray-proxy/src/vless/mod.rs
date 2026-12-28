//! VLESS v0, XTLS Vision, native multiplex and `mlkem768x25519plus` encryption.
mod encoding;
pub mod encryption;
pub mod inbound;
mod multiplex;
pub mod outbound;
mod reverse;
mod vision;

pub use encoding::udp_stream;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use xray_common::{MemoryUser, Result, UserAccount, XrayError, crypto::ParseString};
use xray_config::VLessUser;

const VISION: &str = "xtls-rprx-vision";
const VISION_UDP443: &str = "xtls-rprx-vision-udp443";

fn account(user: &VLessUser) -> Result<MemoryUser> {
    if user.Reverse.as_ref().is_some_and(|r| r.Tag.is_empty()) {
        return Err(XrayError::Config("VLESS reverse requires a tag".into()));
    }
    Ok(MemoryUser {
        Email: user.Email.clone(),
        Level: user.Level,
        Account: UserAccount::Vless {
            id: ParseString(&user.Id)?,
            flow: user.Flow.clone(),
            encryption: user.Encryption.clone(),
            reverse_tag: user.Reverse.as_ref().map(|r| r.Tag.clone()),
        },
    })
}

#[derive(Debug, Clone, Default)]
pub(super) struct ParsedVLESSEncryption {
    pub key: String,
    pub padding: String,
    pub xor_mode: u32,
    pub seconds: u32,
    pub seconds_from: i64,
    pub seconds_to: i64,
}

/// Exact port of `parseVLESSEncryption` in `infra/conf/vless.go`.
pub(super) fn parse_encryption(raw: &str, is_outbound: bool) -> Result<ParsedVLESSEncryption> {
    let (field, scope) = if is_outbound {
        ("encryption", "users")
    } else {
        ("decryption", "settings")
    };
    if raw.is_empty() {
        return Err(XrayError::Config(format!(
            "VLESS {scope}: please add/set \"{field}\":\"none\""
        )));
    }
    if raw == "none" {
        return Ok(ParsedVLESSEncryption {
            key: "none".into(),
            ..Default::default()
        });
    }
    let s: Vec<&str> = raw.split('.').collect();
    if s.len() < 4 || s[0] != "mlkem768x25519plus" {
        return Err(XrayError::Config(format!(
            "VLESS {scope}: unsupported \"{field}\": {raw}"
        )));
    }
    let mut out = ParsedVLESSEncryption::default();
    match s[1] {
        "native" => {}
        "xorpub" => out.xor_mode = 1,
        "random" => out.xor_mode = 2,
        other => {
            return Err(XrayError::Config(format!(
                "VLESS {scope}: unsupported \"{field}\" mode: {other}"
            )));
        }
    }
    if is_outbound {
        match s[2] {
            "1rtt" => {}
            "0rtt" => out.seconds = 1,
            other => {
                return Err(XrayError::Config(format!(
                    "VLESS {scope}: unsupported \"{field}\" rtt: {other}"
                )));
            }
        }
    } else {
        let trimmed = s[2].trim_end_matches('s');
        let mut parts = trimmed.splitn(2, '-');
        let first = parts.next().unwrap_or_default();
        let seconds_from = first.parse::<i64>().map_err(|e| {
            XrayError::Config(format!(
                "VLESS {scope}: invalid \"{field}\" seconds: {} > {e}",
                s[2]
            ))
        })?;
        out.seconds_from = seconds_from;
        if let Some(second) = parts.next() {
            let seconds_to = second.parse::<i64>().map_err(|e| {
                XrayError::Config(format!(
                    "VLESS {scope}: invalid \"{field}\" seconds: {} > {e}",
                    s[2]
                ))
            })?;
            out.seconds_to = seconds_to;
        }
    }
    let alt_key_len = if is_outbound { 1184 } else { 64 };
    let mut padding = 0usize;
    let mut found = false;
    for (i, r) in s[3..].iter().enumerate() {
        if r.len() < 20 {
            padding += r.len() + 1;
            continue;
        }
        for r in &s[3 + i..] {
            let b = URL_SAFE_NO_PAD.decode(r).map_err(|_| {
                XrayError::Config(format!("VLESS {scope}: invalid \"{field}\" key segment"))
            })?;
            if b.len() != 32 && b.len() != alt_key_len {
                return Err(XrayError::Config(format!(
                    "VLESS {scope}: invalid \"{field}\" key segment"
                )));
            }
        }
        found = true;
        break;
    }
    if !found {
        return Err(XrayError::Config(format!(
            "VLESS {scope}: missing \"{field}\" key segment"
        )));
    }
    let start = 27 + s[2].len();
    if start > raw.len() || !raw.is_char_boundary(start) {
        return Err(XrayError::Config(format!(
            "VLESS {scope}: unsupported \"{field}\": {raw}"
        )));
    }
    let mut rest = &raw[start..];
    if padding > 0 {
        if padding - 1 > rest.len() || !rest.is_char_boundary(padding) {
            return Err(XrayError::Config(format!(
                "VLESS {scope}: invalid \"{field}\" key segment"
            )));
        }
        out.padding = rest[..padding - 1].to_string();
        rest = &rest[padding..];
    }
    out.key = rest.to_string();
    Ok(out)
}

pub(super) fn decode_key_segments(key: &str) -> Result<Vec<Vec<u8>>> {
    key.split('.')
        .map(|segment| {
            URL_SAFE_NO_PAD
                .decode(segment)
                .map_err(|_| XrayError::Config("invalid VLESS key segment".into()))
        })
        .collect()
}
