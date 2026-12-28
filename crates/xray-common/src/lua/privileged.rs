//! Privileged Lua script signing and verification (port of `common/lua/privileged.go`).

use std::sync::Mutex;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::{Result, XrayError};

const SIGNATURE_HEADER: &[u8] = b"@xray:privileged-signature=";

#[derive(Default)]
struct KeyState {
    initialized: bool,
    key: Option<[u8; 32]>,
}

static PRIVILEGED_KEY: Mutex<KeyState> = Mutex::new(KeyState {
    initialized: false,
    key: None,
});

/// Configures the trusted Ed25519 public key once at startup, before compiling
/// scripts. An empty value disables authorization. Nonempty values must be
/// unpadded Base64URL encodings of exactly 32 bytes.
#[allow(non_snake_case)]
pub fn SetPrivilegedPublicKey(value: &str) -> Result<()> {
    let key = if value.is_empty() {
        None
    } else {
        let decoded = decode_priviled_value(value, ed25519_dalek::PUBLIC_KEY_LENGTH)
            .map_err(|e| XrayError::Config(format!("invalid Lua privileged public key: {e}")))?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&decoded);
        Some(arr)
    };
    let mut state = PRIVILEGED_KEY.lock().unwrap_or_else(|e| e.into_inner());
    if !state.initialized {
        state.initialized = true;
        state.key = key;
    }
    Ok(())
}

/// Signs the script body, then prepends or replaces the signature line.
#[allow(non_snake_case)]
pub fn SignPrivilegedScript(code: &str, seed_b64: &str) -> Result<String> {
    let seed = decode_priviled_value(seed_b64, ed25519_dalek::SECRET_KEY_LENGTH)
        .map_err(|e| XrayError::Config(format!("invalid Ed25519 private key seed: {e}")))?;
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&seed);
    let signing_key = SigningKey::from_bytes(&seed_arr);

    let bytes = code.as_bytes();
    let (start, end, _, found) = privileged_signature_line(bytes);
    let body = if found { &bytes[end..] } else { bytes };
    let digest: [u8; 32] = Sha256::digest(trim_space_bytes(body)).into();
    let signature = signing_key.sign(&digest);
    let mut header = Vec::with_capacity(SIGNATURE_HEADER.len() + 96);
    header.extend_from_slice(b"-- ");
    header.extend_from_slice(SIGNATURE_HEADER);
    header.extend_from_slice(URL_SAFE_NO_PAD.encode(signature.to_bytes()).as_bytes());

    if !found {
        if let Some(newline) = bytes.iter().position(|&b| b == b'\n')
            && newline > 0
            && bytes[newline - 1] == b'\r'
        {
            header.push(b'\r');
        }
        header.push(b'\n');
        let mut out = header;
        out.extend_from_slice(bytes);
        return String::from_utf8(out)
            .map_err(|e| XrayError::Config(format!("invalid Lua source: {e}")));
    }

    let mut signed = Vec::with_capacity(start + header.len() + bytes.len() - end);
    signed.extend_from_slice(&bytes[..start]);
    signed.extend_from_slice(&header);
    signed.extend_from_slice(&bytes[end..]);
    String::from_utf8(signed).map_err(|e| XrayError::Config(format!("invalid Lua source: {e}")))
}

/// Verifies the signature line of a script against the configured public key.
///
/// Returns `Ok(false)` when the source has no signature line.
#[allow(non_snake_case)]
pub fn VerifyPrivilegedScript(code: &str) -> Result<bool> {
    let bytes = code.as_bytes();
    let (_, end, value, found) = privileged_signature_line(bytes);
    if !found {
        return Ok(false);
    }
    let value = value.unwrap_or(&[]);

    let public_key = {
        let state = PRIVILEGED_KEY.lock().unwrap_or_else(|e| e.into_inner());
        state.key
    };
    let Some(public_key) = public_key else {
        return Err(XrayError::Config(
            "Lua privileged signature requires --lua-privileged-pubkey".into(),
        ));
    };

    let signature =
        decode_priviled_value(trim_space_string(value), ed25519_dalek::SIGNATURE_LENGTH)
            .map_err(|e| XrayError::Config(format!("invalid Lua privileged signature: {e}")))?;
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&signature);
    let signature = Signature::from_bytes(&sig_arr);
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|e| XrayError::Config(format!("invalid Lua privileged public key: {e}")))?;
    let digest: [u8; 32] = Sha256::digest(trim_space_bytes(&bytes[end..])).into();
    verifying_key
        .verify_strict(&digest, &signature)
        .map_err(|_| XrayError::Config("Lua privileged signature verification failed".into()))?;
    Ok(true)
}

/// Returns whether a privileged public key has been configured.
pub(crate) fn is_privileged_key_configured() -> bool {
    let state = PRIVILEGED_KEY.lock().unwrap_or_else(|e| e.into_inner());
    state.initialized && state.key.is_some()
}

/// Returns whether the script starts with a privileged signature line.
pub(crate) fn has_privileged_signature(code: &str) -> bool {
    privileged_signature_line(code.as_bytes()).3
}

fn decode_priviled_value(value: &str, size: usize) -> std::result::Result<Vec<u8>, String> {
    let encoded_len = (size * 8).div_ceil(6);
    if value.len() != encoded_len || value.bytes().any(|b| b == b'=') {
        return Err(format!(
            "expected an unpadded Base64URL encoding of {size} bytes"
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| format!("expected an unpadded Base64URL encoding of {size} bytes"))?;
    if decoded.len() != size || URL_SAFE_NO_PAD.encode(&decoded) != value {
        return Err(format!(
            "expected an unpadded Base64URL encoding of {size} bytes"
        ));
    }
    Ok(decoded)
}

fn trim_left_spaces_tabs(mut line: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = line.split_first()
        && (first == b' ' || first == b'\t')
    {
        line = rest;
    }
    line
}

fn is_blank(line: &[u8]) -> bool {
    line.iter().all(|b| b.is_ascii_whitespace())
}

/// Returns `(start, end, value, found)` of the leading signature line.
fn privileged_signature_line(code: &[u8]) -> (usize, usize, Option<&[u8]>, bool) {
    let mut rest = code;
    while !rest.is_empty() {
        let start = code.len() - rest.len();
        let (line_with_nl, next) = match rest.iter().position(|&b| b == b'\n') {
            Some(i) => (&rest[..i], &rest[i + 1..]),
            None => (rest, &rest[rest.len()..]),
        };
        rest = next;
        let line = line_with_nl.strip_suffix(b"\r").unwrap_or(line_with_nl);
        if is_blank(line) {
            continue;
        }
        let end = start + line.len();
        let Some(after_dashes) = trim_left_spaces_tabs(line).strip_prefix(b"--") else {
            return (0, 0, None, false);
        };
        let after = trim_left_spaces_tabs(after_dashes);
        return match after.strip_prefix(SIGNATURE_HEADER) {
            Some(value) => (start, end, Some(value), true),
            None => (start, end, None, false),
        };
    }
    (0, 0, None, false)
}

fn trim_space_bytes(bytes: &[u8]) -> &[u8] {
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            let trimmed = text.trim();
            let start = trimmed.as_ptr() as usize - bytes.as_ptr() as usize;
            &bytes[start..start + trimmed.len()]
        }
        Err(_) => {
            let mut start = 0;
            let mut end = bytes.len();
            while start < end && bytes[start].is_ascii_whitespace() {
                start += 1;
            }
            while end > start && bytes[end - 1].is_ascii_whitespace() {
                end -= 1;
            }
            &bytes[start..end]
        }
    }
}

fn trim_space_string(bytes: &[u8]) -> &str {
    std::str::from_utf8(trim_space_bytes(bytes)).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::sync::Mutex as StdMutex;

    static KEY_TEST_LOCK: StdMutex<()> = StdMutex::new(());

    fn reset_key() {
        let mut state = PRIVILEGED_KEY.lock().unwrap_or_else(|e| e.into_inner());
        state.initialized = false;
        state.key = None;
    }

    // RFC 8032 test-vector key and fixture from common/lua/program_test.go.
    const TEST_SEED_HEX: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const TEST_PUBLIC_KEY: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const FIXTURE_SIGNATURE: &str =
        "rFbZtaaphe_69UEgSvfYwZcLZYHTXLFxdcukfEuLq6pzvmj8qtw6r60fD-7L5dwqSvnE7F1oAV0G_vHP3rLVBA";
    const FIXTURE_BODY: &str = "-- Ordinary comments participate in the signed digest.
value = 1

function HasPrivilegedLibraries()
    return io ~= nil and os ~= nil and debug ~= nil and channel ~= nil
end";

    fn test_seed() -> String {
        let seed = hex::decode(TEST_SEED_HEX).unwrap();
        URL_SAFE_NO_PAD.encode(seed)
    }

    fn test_signature(body: &str) -> String {
        let seed = hex::decode(TEST_SEED_HEX).unwrap();
        let mut seed_arr = [0u8; 32];
        seed_arr.copy_from_slice(&seed);
        let signing_key = SigningKey::from_bytes(&seed_arr);
        let digest: [u8; 32] = Sha256::digest(body.trim().as_bytes()).into();
        URL_SAFE_NO_PAD.encode(signing_key.sign(&digest).to_bytes())
    }

    #[test]
    fn fixture_signature_verifies_and_tampering_fails() {
        let _guard = KEY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_key();
        SetPrivilegedPublicKey(TEST_PUBLIC_KEY).unwrap();
        let code = format!("-- @xray:privileged-signature={FIXTURE_SIGNATURE}\n{FIXTURE_BODY}");
        assert!(VerifyPrivilegedScript(&code).unwrap());
        let tampered = format!(
            "-- @xray:privileged-signature={FIXTURE_SIGNATURE}\n{}",
            FIXTURE_BODY.replace("value = 1", "value = 2")
        );
        assert!(VerifyPrivilegedScript(&tampered).is_err());
        assert!(!VerifyPrivilegedScript("value = 1").unwrap());
        reset_key();
    }

    #[test]
    fn sign_roundtrip_preserves_source_and_is_idempotent() {
        let _guard = KEY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_key();
        SetPrivilegedPublicKey(TEST_PUBLIC_KEY).unwrap();
        let seed = test_seed();
        for (prefix, header, body, newline) in [
            ("", "", FIXTURE_BODY.to_string(), "\n"),
            ("", "", " \t\n\n".to_string() + FIXTURE_BODY + " \t\n", "\n"),
            ("", "", FIXTURE_BODY.replace('\n', "\r\n"), "\r\n"),
            (
                "",
                "-- @xray:privileged-signature=%",
                "\n".to_string() + FIXTURE_BODY,
                "\n",
            ),
            (
                " \t\r\n\n",
                " \t--\t @xray:privileged-signature=% \t",
                "\r\n \t\r\n".to_string() + FIXTURE_BODY + "\r\n",
                "\r\n",
            ),
            (
                "",
                &format!("-- @xray:privileged-signature={FIXTURE_SIGNATURE}"),
                "\n".to_string() + FIXTURE_BODY,
                "\n",
            ),
            ("", "", String::new(), "\n"),
            ("", "-- @xray:privileged-signature=%", String::new(), "\n"),
            (
                "",
                "",
                "-- ordinary comment\n-- @xray:privileged-signature=%\nvalue = 1".to_string(),
                "\n",
            ),
        ] {
            let code = format!("{prefix}{header}{body}");
            let signed = SignPrivilegedScript(&code, &seed).unwrap();
            let signed_body = if header.is_empty() {
                body.clone()
            } else {
                body.strip_prefix(newline).unwrap_or(&body).to_string()
            };
            let expected_header = format!(
                "-- @xray:privileged-signature={}",
                test_signature(&signed_body)
            );
            let want = if header.is_empty() {
                format!("{expected_header}{newline}{body}")
            } else {
                format!("{prefix}{expected_header}{body}")
            };
            assert_eq!(signed, want, "prefix={prefix:?} header={header:?}");
            assert_eq!(SignPrivilegedScript(&signed, &seed).unwrap(), signed);
            assert!(VerifyPrivilegedScript(&signed).unwrap());
        }
        reset_key();
    }

    #[test]
    fn compile_authorizes_signed_sources_only() {
        let _guard = KEY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_key();
        let unsigned = crate::lua::Program::Compile("unsigned.lua", "value = 1").unwrap();
        assert!(!unsigned.Privileged);

        let signed = format!("-- @xray:privileged-signature={FIXTURE_SIGNATURE}\n{FIXTURE_BODY}");
        assert!(crate::lua::Program::Compile("signed.lua", &signed).is_err());

        SetPrivilegedPublicKey(TEST_PUBLIC_KEY).unwrap();
        let program = crate::lua::Program::Compile("signed.lua", &signed).unwrap();
        assert!(program.Privileged);
        let tampered = format!(
            "-- @xray:privileged-signature={FIXTURE_SIGNATURE}\n{}",
            FIXTURE_BODY.replace("value = 1", "value = 2")
        );
        assert!(crate::lua::Program::Compile("tampered.lua", &tampered).is_err());
        reset_key();
    }

    #[test]
    fn rejects_invalid_keys_and_seeds() {
        let _guard = KEY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        reset_key();
        for invalid in [
            "%",
            &format!("{TEST_PUBLIC_KEY}="),
            &TEST_PUBLIC_KEY.replace('_', "/"),
            &URL_SAFE_NO_PAD.encode([0u8; 31]),
            &URL_SAFE_NO_PAD.encode([0u8; 33]),
        ] {
            let mut state = PRIVILEGED_KEY.lock().unwrap_or_else(|e| e.into_inner());
            state.initialized = false;
            drop(state);
            assert!(SetPrivilegedPublicKey(invalid).is_err(), "{invalid}");
        }
        reset_key();
        let seed = test_seed();
        for value in [
            String::new(),
            "%".into(),
            format!("{seed}="),
            URL_SAFE_NO_PAD.encode([0u8; 31]),
            URL_SAFE_NO_PAD.encode([0u8; 64]),
        ] {
            assert!(
                SignPrivilegedScript(FIXTURE_BODY, &value).is_err(),
                "{value}"
            );
        }
        reset_key();
    }
}
