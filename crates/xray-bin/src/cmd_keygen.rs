//! Key-generation and ECH helper commands: `mlkem768`, `vlessenc` and `tls ech`.

use anyhow::Result;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use ml_dsa::{
    KeyExport as _, Keypair as _, MlDsa65, Seed as MlDsaSeed, SigningKey as MlDsaSigningKey,
};
use rand::{RngCore, rngs::OsRng};
use xray_common::crypto::generate_x25519_keypair;

use crate::cmd_utils::{EXEC_NAME, FlagToken, GoFlagParser, usage_error};

const MLKEM768_SEED_LEN: usize = 64;

/// Generate a deterministic or random ML-KEM-768 key pair exactly like `genMLKEM768`.
pub fn mlkem768_generate(
    input_seed: Option<[u8; MLKEM768_SEED_LEN]>,
) -> ([u8; 64], Vec<u8>, [u8; 32]) {
    let seed = match input_seed {
        Some(seed) => seed,
        None => {
            let mut seed = [0u8; MLKEM768_SEED_LEN];
            OsRng.fill_bytes(&mut seed);
            seed
        }
    };
    let key = ml_kem::ml_kem_768::DecapsulationKey::from_seed(ml_kem::Seed::from(seed));
    let client = key.encapsulation_key().to_bytes().as_slice().to_vec();
    let hash32: [u8; 32] = *blake3::hash(&client).as_bytes();
    (seed, client, hash32)
}

fn encode_mlkem(seed: [u8; 64], client: &[u8], hash32: [u8; 32]) -> String {
    format!(
        "Seed: {}\nClient: {}\nHash32: {}\n",
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(client),
        URL_SAFE_NO_PAD.encode(hash32)
    )
}

/// Produce the stdout text of `mlkem768`; argument errors are usage failures.
pub fn run_mlkem768(args: &[String]) -> Result<String> {
    let usage = format!("{EXEC_NAME} mlkem768 [-i \"seed (base64.RawURLEncoding)\"]");
    let mut parser = GoFlagParser::new(args);
    let mut input = String::new();
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if name == "i" => {
                input = match parser.value(inline, name) {
                    Ok(value) => value,
                    Err(message) => {
                        return Err(usage_error(&usage, "mlkem768", Some(&message)));
                    }
                };
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(&usage, "mlkem768", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "mlkem768", Some(&message)));
            }
            Some(FlagToken::Positional(_)) | None => break,
        }
    }
    if input.is_empty() {
        let (seed, client, hash32) = mlkem768_generate(None);
        return Ok(encode_mlkem(seed, &client, hash32));
    }
    let decoded = URL_SAFE_NO_PAD.decode(&input).unwrap_or_default();
    if decoded.len() != MLKEM768_SEED_LEN {
        return Ok("Invalid length of ML-KEM-768 seed.\n".to_owned());
    }
    let mut seed = [0u8; MLKEM768_SEED_LEN];
    seed.copy_from_slice(&decoded);
    let (seed, client, hash32) = mlkem768_generate(Some(seed));
    Ok(encode_mlkem(seed, &client, hash32))
}

pub fn cmd_mlkem768(args: &[String]) -> Result<()> {
    let output = run_mlkem768(args)?;
    print!("{output}");
    Ok(())
}

fn generate_dot_config(fields: &[&str]) -> String {
    fields.join(".")
}

/// Produce the stdout text of `vlessenc`.
pub fn run_vlessenc(args: &[String]) -> Result<String> {
    let usage = format!("{EXEC_NAME} vlessenc");
    let mut parser = GoFlagParser::new(args);
    match parser.next() {
        Some(FlagToken::Flag {
            name: "h" | "help", ..
        }) => {
            return Err(usage_error(&usage, "vlessenc", None));
        }
        Some(FlagToken::Flag { name, .. }) => {
            let message = format!("flag provided but not defined: -{name}");
            return Err(usage_error(&usage, "vlessenc", Some(&message)));
        }
        Some(FlagToken::Positional(_)) | None => {}
    }
    let (private_key, password) = generate_x25519_keypair(None);
    let server_key = URL_SAFE_NO_PAD.encode(private_key);
    let client_key = URL_SAFE_NO_PAD.encode(password);
    let decryption =
        generate_dot_config(&["mlkem768x25519plus", "native", "600s", server_key.as_str()]);
    let encryption =
        generate_dot_config(&["mlkem768x25519plus", "native", "0rtt", client_key.as_str()]);
    let (seed, client, _) = mlkem768_generate(None);
    let server_key_pq = URL_SAFE_NO_PAD.encode(seed);
    let client_key_pq = URL_SAFE_NO_PAD.encode(client);
    let decryption_pq = generate_dot_config(&[
        "mlkem768x25519plus",
        "native",
        "600s",
        server_key_pq.as_str(),
    ]);
    let encryption_pq = generate_dot_config(&[
        "mlkem768x25519plus",
        "native",
        "0rtt",
        client_key_pq.as_str(),
    ]);
    Ok(format!(
        "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.\n\nAuthentication: X25519, not Post-Quantum\n\"decryption\": \"{decryption}\"\n\"encryption\": \"{encryption}\"\n\nAuthentication: ML-KEM-768, Post-Quantum\n\"decryption\": \"{decryption_pq}\"\n\"encryption\": \"{encryption_pq}\"\n"
    ))
}

pub fn cmd_vlessenc(args: &[String]) -> Result<()> {
    let output = run_vlessenc(args)?;
    print!("{output}");
    Ok(())
}

const MLDSA65_SEED_LEN: usize = 32;

/// Generate a deterministic or random ML-DSA-65 key pair matching upstream
/// `mldsa65` (`crypto/mldsa.NewPrivateKey(MLDSA65(), seed)`).
pub fn mldsa65_generate(input_seed: Option<[u8; MLDSA65_SEED_LEN]>) -> ([u8; 32], Vec<u8>) {
    let seed = match input_seed {
        Some(seed) => seed,
        None => {
            let mut seed = [0u8; MLDSA65_SEED_LEN];
            OsRng.fill_bytes(&mut seed);
            seed
        }
    };
    let key = MlDsaSigningKey::<MlDsa65>::from_seed(&MlDsaSeed::from(seed));
    let verifying_key = key.verifying_key();
    let public = verifying_key.to_bytes();
    (seed, public.as_slice().to_vec())
}

fn encode_mldsa65(seed: [u8; 32], public: &[u8]) -> String {
    format!(
        "Seed: {}\nVerify: {}\n",
        URL_SAFE_NO_PAD.encode(seed),
        URL_SAFE_NO_PAD.encode(public)
    )
}

/// Produce the stdout text of `mldsa65`; argument errors are usage failures.
pub fn run_mldsa65(args: &[String]) -> Result<String> {
    let usage = format!("{EXEC_NAME} mldsa65 [-i \"seed (base64.RawURLEncoding)\"]");
    let mut parser = GoFlagParser::new(args);
    let mut input = String::new();
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if name == "i" => {
                input = parser
                    .value(inline, name)
                    .map_err(|message| usage_error(&usage, "mldsa65", Some(&message)))?;
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(&usage, "mldsa65", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "mldsa65", Some(&message)));
            }
            Some(FlagToken::Positional(_)) | None => break,
        }
    }
    if input.is_empty() {
        let (seed, public) = mldsa65_generate(None);
        return Ok(encode_mldsa65(seed, &public));
    }
    let decoded = URL_SAFE_NO_PAD.decode(&input).unwrap_or_default();
    if decoded.len() != MLDSA65_SEED_LEN {
        return Ok("Invalid length of ML-DSA-65 seed.\n".to_owned());
    }
    let mut seed = [0u8; MLDSA65_SEED_LEN];
    seed.copy_from_slice(&decoded);
    let (seed, public) = mldsa65_generate(Some(seed));
    Ok(encode_mldsa65(seed, &public))
}

pub fn cmd_mldsa65(args: &[String]) -> Result<()> {
    let output = run_mldsa65(args)?;
    print!("{output}");
    Ok(())
}

// --- TLS ECH -------------------------------------------------------------

const EXTENSION_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const HPKE_KEM_X25519_HKDF_SHA256: u16 = 0x0020;

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn hpke_cipher_suites() -> Vec<(u16, u16)> {
    // KDFSHA256/384/512 x AES128GCM/AES256GCM/ChaCha20Poly1305
    let kdfs = [0x0001u16, 0x0002, 0x0003];
    let aeads = [0x0001u16, 0x0002, 0x0003];
    let mut suites = Vec::with_capacity(9);
    for kdf in kdfs {
        for aead in aeads {
            suites.push((kdf, aead));
        }
    }
    suites
}

fn marshal_ech_config(
    config_id: u8,
    kem_id: u16,
    public_key: &[u8],
    public_name: &[u8],
) -> Vec<u8> {
    let mut content = Vec::new();
    content.push(config_id);
    push_u16(&mut content, kem_id);
    push_u16(&mut content, public_key.len() as u16);
    content.extend_from_slice(public_key);
    let suites = hpke_cipher_suites();
    push_u16(&mut content, (suites.len() * 4) as u16);
    for (kdf, aead) in suites {
        push_u16(&mut content, kdf);
        push_u16(&mut content, aead);
    }
    content.push(0); // MaxNameLength
    content.push(public_name.len() as u8);
    content.extend_from_slice(public_name);
    push_u16(&mut content, 0); // Extensions
    let mut out = Vec::new();
    push_u16(&mut out, EXTENSION_ENCRYPTED_CLIENT_HELLO);
    push_u16(&mut out, content.len() as u16);
    out.extend_from_slice(&content);
    out
}

fn generate_ech_keyset(domain: &str) -> (Vec<u8>, Vec<u8>) {
    let mut private = [0u8; 32];
    OsRng.fill_bytes(&mut private);
    let public =
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private)).to_bytes();
    let config = marshal_ech_config(0, HPKE_KEM_X25519_HKDF_SHA256, &public, domain.as_bytes());
    (config, private.to_vec())
}

fn config_buffer_from_configs(configs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for config in configs {
        push_u16(&mut out, config.len() as u16);
        out.extend_from_slice(config);
    }
    out
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn key_set_header_size(data: &[u8]) -> Option<(usize, usize)> {
    let key_length = usize::from(read_u16(data, 0)?);
    if data.len() < key_length + 4 {
        return None;
    }
    let config_length = usize::from(read_u16(data, key_length + 2)?);
    if data.len() < 2 + key_length + 2 + config_length {
        return None;
    }
    Some((key_length, config_length))
}

/// Parse ECH server keys and rebuild the ECH config list, mirroring
/// `transport/internet/tls.ConvertToGoECHKeys`.
pub fn parse_ech_key_sets(data: &[u8]) -> std::result::Result<Vec<Vec<u8>>, &'static str> {
    let mut remaining = data;
    let mut configs = Vec::new();
    while !remaining.is_empty() {
        if remaining.len() < 2 {
            return Err("goech: invalid length");
        }
        let (key_length, config_length) =
            key_set_header_size(remaining).ok_or("goech: invalid length")?;
        let total = 2 + key_length + 2 + config_length;
        let child = &remaining[..total];
        let mut offset = 0usize;
        let first_len = usize::from(read_u16(child, offset).ok_or("goech: invalid length")?);
        offset += 2;
        if child.len() < offset + first_len {
            return Err("goech: invalid length");
        }
        offset += first_len;
        let second_len = usize::from(read_u16(child, offset).ok_or("goech: invalid length")?);
        offset += 2;
        if child.len() != offset + second_len
            || first_len != key_length
            || second_len != config_length
        {
            return Err("goech: invalid length");
        }
        configs.push(child[offset..offset + second_len].to_vec());
        remaining = &remaining[total..];
    }
    Ok(configs)
}

fn pem_encode(block_type: &str, data: &[u8]) -> String {
    let encoded = STANDARD.encode(data);
    let mut out = format!("-----BEGIN {block_type}-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {block_type}-----\n"));
    out
}

/// Produce the output of `tls ech`; decode failures are printed to stdout and exit 0.
pub fn run_ech(args: &[String]) -> Result<Result<String, String>> {
    let usage = format!(
        "{EXEC_NAME} tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]"
    );
    let mut parser = GoFlagParser::new(args);
    let mut input_keys = String::new();
    let mut server_name = "cloudflare-ech.com".to_owned();
    let mut pem = false;
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if name == "i" => {
                input_keys = match parser.value(inline, name) {
                    Ok(value) => value,
                    Err(message) => {
                        return Err(usage_error(&usage, "tls ech", Some(&message)));
                    }
                };
            }
            Some(FlagToken::Flag { name, inline }) if name == "serverName" => {
                server_name = match parser.value(inline, name) {
                    Ok(value) => value,
                    Err(message) => {
                        return Err(usage_error(&usage, "tls ech", Some(&message)));
                    }
                };
            }
            Some(FlagToken::Flag { name, inline }) if name == "pem" => {
                pem = match crate::cmd_utils::bool_flag(inline, name) {
                    Ok(value) => value,
                    Err(message) => {
                        return Err(usage_error(&usage, "tls ech", Some(&message)));
                    }
                };
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(&usage, "tls ech", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "tls ech", Some(&message)));
            }
            Some(FlagToken::Positional(_)) | None => break,
        }
    }

    let (config_buffer, key_buffer) = if input_keys.is_empty() {
        let (config, private) = generate_ech_keyset(&server_name);
        let config_buffer = config_buffer_from_configs(std::slice::from_ref(&config));
        let mut key_buffer = Vec::new();
        push_u16(&mut key_buffer, private.len() as u16);
        key_buffer.extend_from_slice(&private);
        push_u16(&mut key_buffer, config.len() as u16);
        key_buffer.extend_from_slice(&config);
        (config_buffer, key_buffer)
    } else {
        let key_sets = match STANDARD.decode(&input_keys) {
            Ok(bytes) => bytes,
            Err(error) => {
                return Ok(Err(format!("Failed to decode ECHServerKeys: {error}\n")));
            }
        };
        match parse_ech_key_sets(&key_sets) {
            Ok(configs) => (config_buffer_from_configs(&configs), key_sets),
            Err(error) => {
                return Ok(Err(format!("Failed to decode ECHServerKeys: {error}\n")));
            }
        }
    };

    if pem {
        Ok(Ok(format!(
            "{}{}",
            pem_encode("ECH CONFIGS", &config_buffer),
            pem_encode("ECH KEYS", &key_buffer)
        )))
    } else {
        Ok(Ok(format!(
            "ECH config list: \n{}\nECH server keys: \n{}\n",
            STANDARD.encode(&config_buffer),
            STANDARD.encode(&key_buffer)
        )))
    }
}

pub fn cmd_ech(args: &[String]) -> Result<()> {
    match run_ech(args)? {
        Ok(output) | Err(output) => {
            print!("{output}");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_utils::{OutputStream, classify_exit};

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn mldsa65_seed_validation_and_output_shape() {
        let seed_input = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let output = run_mldsa65(&strings(&["-i", &seed_input])).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0], format!("Seed: {seed_input}"));
        let verify = lines[1].strip_prefix("Verify: ").unwrap();
        // ML-DSA-65 public keys are 1952 bytes -> 2603 unpadded Base64URL chars.
        assert_eq!(verify.len(), 2603);
        let decoded = URL_SAFE_NO_PAD.decode(verify).unwrap();
        assert_eq!(decoded.len(), 1952);
        let (seed, public) = mldsa65_generate(Some([7u8; 32]));
        assert_eq!(seed, [7u8; 32]);
        assert_eq!(public, decoded);

        let invalid = run_mldsa65(&strings(&["-i", "AAAA"])).unwrap();
        assert_eq!(invalid, "Invalid length of ML-DSA-65 seed.\n");
        let invalid = run_mldsa65(&strings(&["-i", "!!!!"])).unwrap();
        assert_eq!(invalid, "Invalid length of ML-DSA-65 seed.\n");

        let first = run_mldsa65(&strings(&[])).unwrap();
        let second = run_mldsa65(&strings(&[])).unwrap();
        assert_ne!(first, second);
        assert_eq!(first.lines().count(), 2);

        let err = run_mldsa65(&strings(&["--bogus"])).unwrap_err();
        let (code, stream, _) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        let err = run_mldsa65(&strings(&["-h"])).unwrap_err();
        assert_eq!(classify_exit(&err).0, 2);
    }

    #[test]
    fn mlkem768_deterministic_seed_matches_upstream_binary() {
        let seed = [0u8; 64];
        let (out_seed, client, hash32) = mlkem768_generate(Some(seed));
        assert_eq!(out_seed, seed);
        assert_eq!(client.len(), 1184);
        let output = encode_mlkem(out_seed, &client, hash32);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "Seed: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        );
        // Reference output of `xray v26.12.22 mlkem768 -i <64 zero bytes>`.
        assert_eq!(
            lines[2],
            "Hash32: 7TZurzrhSyVWKV0uGc6_8I_4gofCOMBkdzsM88w4opw"
        );
        assert!(lines[1].starts_with("Client: JUp5eIXGOxRAqjicZTQO8zUgzAOaqNdJrnCVuoSFokRP"));
    }

    #[test]
    fn mlkem768_rejects_invalid_seed_length() {
        let output = run_mlkem768(&strings(&["-i", "AAAA"])).unwrap();
        assert_eq!(output, "Invalid length of ML-KEM-768 seed.\n");
        // Invalid base64 decodes to zero bytes upstream and takes the same path.
        let output = run_mlkem768(&strings(&["-i", "!!!!"])).unwrap();
        assert_eq!(output, "Invalid length of ML-KEM-768 seed.\n");
    }

    #[test]
    fn mlkem768_unknown_flag_is_usage_error() {
        let err = run_mlkem768(&strings(&["--input", "x"])).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert!(
            message
                .unwrap()
                .starts_with("flag provided but not defined: -input")
        );
    }

    #[test]
    fn vlessenc_output_has_both_authentication_blocks() {
        let output = run_vlessenc(&[]).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(
            lines[0],
            "Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway."
        );
        assert_eq!(lines[1], "");
        assert_eq!(lines[2], "Authentication: X25519, not Post-Quantum");
        let dec = lines[3]
            .strip_prefix("\"decryption\": \"")
            .unwrap()
            .strip_suffix('"')
            .unwrap();
        let enc = lines[4]
            .strip_prefix("\"encryption\": \"")
            .unwrap()
            .strip_suffix('"')
            .unwrap();
        let dec_parts: Vec<&str> = dec.split('.').collect();
        let enc_parts: Vec<&str> = enc.split('.').collect();
        assert_eq!(dec_parts.len(), 4);
        assert_eq!(enc_parts.len(), 4);
        assert_eq!(dec_parts[0], "mlkem768x25519plus");
        assert_eq!(dec_parts[1], "native");
        assert_eq!(dec_parts[2], "600s");
        assert_eq!(enc_parts[2], "0rtt");
        let private: [u8; 32] = URL_SAFE_NO_PAD
            .decode(dec_parts[3])
            .unwrap()
            .try_into()
            .unwrap();
        let public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(private)).to_bytes();
        assert_eq!(URL_SAFE_NO_PAD.encode(public), enc_parts[3]);

        assert_eq!(lines[5], "");
        assert_eq!(lines[6], "Authentication: ML-KEM-768, Post-Quantum");
        let dec_pq = lines[7]
            .strip_prefix("\"decryption\": \"")
            .unwrap()
            .strip_suffix('"')
            .unwrap();
        let enc_pq = lines[8]
            .strip_prefix("\"encryption\": \"")
            .unwrap()
            .strip_suffix('"')
            .unwrap();
        let dec_parts: Vec<&str> = dec_pq.split('.').collect();
        let enc_parts: Vec<&str> = enc_pq.split('.').collect();
        let seed: [u8; 64] = URL_SAFE_NO_PAD
            .decode(dec_parts[3])
            .unwrap()
            .try_into()
            .unwrap();
        let expected_client = mlkem768_generate(Some(seed)).1;
        assert_eq!(enc_parts[3], URL_SAFE_NO_PAD.encode(expected_client));
    }

    #[test]
    fn ech_generation_structure_and_pem_roundtrip() {
        let output = run_ech(&strings(&["--serverName", "example.com"]))
            .unwrap()
            .unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines[0], "ECH config list: ");
        let config_list = STANDARD.decode(lines[1]).unwrap();
        assert_eq!(lines[2], "ECH server keys: ");
        let key_buffer = STANDARD.decode(lines[3]).unwrap();

        // Config list: u16 length prefix + config starting with version 0xfe0d.
        let config_len = usize::from(read_u16(&config_list, 0).unwrap());
        assert_eq!(config_list.len(), 2 + config_len);
        let config = &config_list[2..];
        assert_eq!(read_u16(config, 0), Some(0xfe0d));
        let content_len = usize::from(read_u16(config, 2).unwrap());
        assert_eq!(config.len(), 4 + content_len);
        assert_eq!(config[4], 0); // ConfigID
        assert_eq!(read_u16(config, 5), Some(0x0020)); // X25519 HKDF-SHA256
        assert_eq!(read_u16(config, 7), Some(32));
        let suites_offset = 9 + 32;
        let suites_len = usize::from(read_u16(config, suites_offset).unwrap());
        assert_eq!(suites_len, 36);
        let suites = &config[suites_offset + 2..suites_offset + 2 + suites_len];
        let mut expected_suites = Vec::new();
        for (kdf, aead) in hpke_cipher_suites() {
            expected_suites.extend_from_slice(&kdf.to_be_bytes());
            expected_suites.extend_from_slice(&aead.to_be_bytes());
        }
        assert_eq!(suites, expected_suites.as_slice());
        let after_suites = &config[suites_offset + 2 + suites_len..];
        assert_eq!(after_suites[0], 0); // MaxNameLength
        assert_eq!(after_suites[1], 11);
        assert_eq!(&after_suites[2..13], b"example.com");
        assert_eq!(&after_suites[13..], &[0, 0]);

        // Server keys: u16(32) || private key || u16(len) || config.
        assert_eq!(read_u16(&key_buffer, 0), Some(32));
        let embedded = &key_buffer[2 + 32..];
        assert_eq!(read_u16(embedded, 0), Some(config.len() as u16));
        assert_eq!(&embedded[2..], config);

        // Restoring from ECHServerKeys reproduces the exact config list.
        let restore = STANDARD.encode(&key_buffer);
        let restored = run_ech(&strings(&["-i", restore.as_str()]))
            .unwrap()
            .unwrap();
        assert_eq!(restored.lines().nth(1).unwrap(), lines[1]);

        let pem = run_ech(&strings(&["--serverName", "example.com", "--pem"]))
            .unwrap()
            .unwrap();
        assert!(pem.starts_with("-----BEGIN ECH CONFIGS-----\n"));
        assert!(pem.contains("\n-----END ECH CONFIGS-----\n-----BEGIN ECH KEYS-----\n"));
        assert!(pem.ends_with("-----END ECH KEYS-----\n"));
        for line in pem.lines() {
            if !line.starts_with("-----") {
                assert!(line.len() <= 64);
            }
        }
    }

    #[test]
    fn ech_invalid_keys_print_error_to_stdout() {
        let output = run_ech(&strings(&["-i", "AAAA"])).unwrap().unwrap_err();
        assert_eq!(
            output,
            "Failed to decode ECHServerKeys: goech: invalid length\n"
        );
        let output = run_ech(&strings(&["-i", "!!!!"])).unwrap().unwrap_err();
        assert!(output.starts_with("Failed to decode ECHServerKeys: "));
        let err = run_ech(&strings(&["--bogus"])).unwrap_err();
        assert_eq!(classify_exit(&err).0, 2);
    }
}
