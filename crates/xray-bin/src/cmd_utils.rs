//! Standalone CLI helpers: version, UUID, X25519/WireGuard keys and TLS tools.

use anyhow::Result;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
#[cfg(feature = "extra-cli")]
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
#[cfg(feature = "extra-cli")]
use sha2::{Digest, Sha256};
use std::{
    fmt,
    io::{Read, Write},
    path::PathBuf,
    sync::atomic::AtomicU64,
};
#[cfg(feature = "extra-cli")]
use std::{
    io::Cursor,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::Arc,
};
#[cfg(feature = "extra-cli")]
use time::OffsetDateTime;
#[cfg(feature = "extra-cli")]
use tokio_rustls::TlsConnector;
use xray_common::base64 as xbase64;
use xray_common::crypto::{generate_x25519_keypair, uuid_from_str_or_v5};

pub const XRAY_VERSION: &str = "26.12.22";
pub const EXEC_NAME: &str = "xray-rs";

/// Which stream an exit message is written to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// Structured CLI termination mirroring Go's `base.Exit`/`base.Fatalf`/`fmt.Println`.
#[derive(Debug)]
pub struct CliExit {
    pub code: i32,
    pub stream: OutputStream,
    pub message: Option<String>,
}

impl fmt::Display for CliExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.message {
            Some(message) => f.write_str(message),
            None => Ok(()),
        }
    }
}

impl std::error::Error for CliExit {}

impl CliExit {
    fn build(code: i32, stream: OutputStream, message: impl Into<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            code,
            stream,
            message: Some(message.into()),
        })
    }

    /// `base.Fatalf`: stderr + exit 1.
    pub fn fatal(message: impl Into<String>) -> anyhow::Error {
        Self::build(1, OutputStream::Stderr, message)
    }

    /// Print a line to stdout and exit with the given code.
    pub fn stdout(code: i32, message: impl Into<String>) -> anyhow::Error {
        Self::build(code, OutputStream::Stdout, message)
    }

    pub fn usage(message: impl Into<String>) -> anyhow::Error {
        Self::build(2, OutputStream::Stderr, message)
    }
}

/// Extract the exit code, destination stream and text from any dispatch error.
pub fn classify_exit(error: &anyhow::Error) -> (i32, OutputStream, Option<String>) {
    if let Some(exit) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<CliExit>())
    {
        return (exit.code, exit.stream, exit.message.clone());
    }
    (1, OutputStream::Stderr, Some(format!("{error:#}")))
}

/// Go `base.Execute` flag/usage failure: stderr and exit status 2.
pub fn usage_error(usage_line: &str, long_name: &str, message: Option<&str>) -> anyhow::Error {
    let mut text = String::new();
    if let Some(message) = message {
        text.push_str(message);
        text.push('\n');
    }
    text.push_str(&format!(
        "usage: {usage_line}\nRun '{EXEC_NAME} help {long_name}' for details."
    ));
    CliExit::usage(text)
}

/// Go `execute.go` unknown command error.
pub fn unknown_command(command: &str, help_arg: &str) -> anyhow::Error {
    CliExit::usage(format!(
        "{EXEC_NAME} {command}: unknown command\nRun '{EXEC_NAME} help{help_arg}' for usage."
    ))
}

/// One token produced by Go-compatible flag parsing.
pub enum FlagToken<'a> {
    Flag {
        name: &'a str,
        inline: Option<&'a str>,
    },
    Positional(&'a str),
}

/// Go `flag.FlagSet`-style tokenizer: flags stop at the first positional argument or `--`.
pub struct GoFlagParser<'a> {
    args: &'a [String],
    index: usize,
    stopped: bool,
}

impl<'a> GoFlagParser<'a> {
    pub fn new(args: &'a [String]) -> Self {
        Self {
            args,
            index: 0,
            stopped: false,
        }
    }

    pub fn next(&mut self) -> Option<FlagToken<'a>> {
        if self.index >= self.args.len() {
            return None;
        }
        if !self.stopped {
            let arg = &self.args[self.index];
            if arg == "--" {
                self.stopped = true;
                self.index += 1;
                if self.index >= self.args.len() {
                    return None;
                }
                let value = &self.args[self.index];
                self.index += 1;
                return Some(FlagToken::Positional(value));
            }
            if arg.len() > 1 && arg.starts_with('-') {
                let body = if let Some(rest) = arg.strip_prefix("--") {
                    if rest.starts_with('-') || rest.starts_with('=') || rest.is_empty() {
                        return Some(FlagToken::Flag {
                            name: "",
                            inline: None,
                        });
                    }
                    rest
                } else {
                    &arg[1..]
                };
                if body.starts_with('=') || body.is_empty() {
                    return Some(FlagToken::Flag {
                        name: "",
                        inline: None,
                    });
                }
                self.index += 1;
                return Some(match body.split_once('=') {
                    Some((name, value)) => FlagToken::Flag {
                        name,
                        inline: Some(value),
                    },
                    None => FlagToken::Flag {
                        name: body,
                        inline: None,
                    },
                });
            }
            self.stopped = true;
        }
        let value = &self.args[self.index];
        self.index += 1;
        Some(FlagToken::Positional(value))
    }

    /// Consume the value of a string/int flag. Go takes the next raw argument even if it
    /// begins with a dash.
    pub fn value(
        &mut self,
        inline: Option<&str>,
        flag: &str,
    ) -> std::result::Result<String, String> {
        if let Some(value) = inline {
            return Ok(value.to_owned());
        }
        if self.index >= self.args.len() {
            return Err(format!("flag needs an argument: -{flag}"));
        }
        let value = self.args[self.index].clone();
        self.index += 1;
        Ok(value)
    }

    /// Collect every remaining argument as a positional (flags no longer parsed).
    #[cfg(any(feature = "extra-cli", feature = "commander"))]
    pub fn rest(mut self) -> Vec<String> {
        let mut out = Vec::new();
        while let Some(token) = self.next() {
            match token {
                FlagToken::Flag { .. } => {}
                FlagToken::Positional(value) => out.push(value.to_owned()),
            }
        }
        out
    }
}

/// Interpret a Go bool flag value (`-flag` / `-flag=true|false`).
pub fn bool_flag(inline: Option<&str>, flag: &str) -> std::result::Result<bool, String> {
    let Some(value) = inline else {
        return Ok(true);
    };
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(format!(
            "invalid boolean value {value:?} for -{flag}: parse error"
        )),
    }
}

type ParseResult<T> = std::result::Result<T, String>;

pub fn print_version() {
    println!(
        "Xray {XRAY_VERSION} (Xray, Penetrates Everything.) xray-rs (rust {}/{})",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("A unified platform for anti-censorship.");
}

pub fn cmd_version(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} version");
    let mut parser = GoFlagParser::new(args);
    if let Some(token) = parser.next() {
        match token {
            FlagToken::Flag {
                name: "h" | "help", ..
            } => {
                return Err(usage_error(&usage, "version", None));
            }
            FlagToken::Flag { name, .. } => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "version", Some(&message)));
            }
            FlagToken::Positional(_) => {}
        }
    }
    print_version();
    Ok(())
}

pub fn cmd_uuid(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} uuid [-i \"example\"]");
    let run = || -> ParseResult<String> {
        let mut parser = GoFlagParser::new(args);
        let mut input = String::new();
        while let Some(token) = parser.next() {
            match token {
                FlagToken::Flag { name, inline } if name == "i" => {
                    input = parser.value(inline, name)?;
                }
                FlagToken::Flag {
                    name: "h" | "help", ..
                } => return Err(String::new()),
                FlagToken::Flag { name, .. } => {
                    return Err(format!("flag provided but not defined: -{name}"));
                }
                FlagToken::Positional(_) => break,
            }
        }
        Ok(if input.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else if input.len() <= 30 {
            uuid_from_str_or_v5(&input).to_string()
        } else {
            "Input must be within 30 bytes.".to_owned()
        })
    };
    match run() {
        Ok(output) => {
            println!("{output}");
            Ok(())
        }
        Err(message) => Err(usage_error(
            &usage,
            "uuid",
            (!message.is_empty()).then_some(message.as_str()),
        )),
    }
}

fn decode_key(encoding: &base64::engine::GeneralPurpose, input: &str) -> Option<[u8; 32]> {
    let bytes = encoding.decode(input).ok()?;
    bytes.try_into().ok()
}

/// Render `x25519`/`wg` output, or an error line for an invalid private key length.
pub fn curve25519_output(
    encoding: &base64::engine::GeneralPurpose,
    input: &str,
) -> std::result::Result<String, String> {
    let seed = if input.is_empty() {
        None
    } else {
        match decode_key(encoding, input) {
            Some(seed) => Some(seed),
            None => return Err("Invalid length of X25519 private key.".to_owned()),
        }
    };
    let (private, public) = generate_x25519_keypair(seed);
    let hash = blake3::hash(&public);
    Ok(format!(
        "PrivateKey: {}\nPassword (PublicKey): {}\nHash32: {}\n",
        encoding.encode(private),
        encoding.encode(public),
        encoding.encode(hash.as_bytes())
    ))
}

pub fn cmd_x25519(args: &[String]) -> Result<()> {
    let usage =
        format!("{EXEC_NAME} x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]");
    let run = || -> ParseResult<String> {
        let mut parser = GoFlagParser::new(args);
        let mut input = String::new();
        let mut std_encoding = false;
        while let Some(token) = parser.next() {
            match token {
                FlagToken::Flag { name, inline } if name == "i" => {
                    input = parser.value(inline, name)?;
                }
                FlagToken::Flag { name, inline } if name == "std-encoding" => {
                    std_encoding = bool_flag(inline, name)?;
                }
                FlagToken::Flag {
                    name: "h" | "help", ..
                } => return Err(String::new()),
                FlagToken::Flag { name, .. } => {
                    return Err(format!("flag provided but not defined: -{name}"));
                }
                FlagToken::Positional(_) => break,
            }
        }
        let encoding = if std_encoding {
            &STANDARD
        } else {
            &URL_SAFE_NO_PAD
        };
        curve25519_output(encoding, &input)
    };
    match run() {
        Ok(output) => {
            print!("{output}");
            Ok(())
        }
        Err(message) if message.starts_with("Invalid length") => {
            println!("{message}");
            Ok(())
        }
        Err(message) => Err(usage_error(
            &usage,
            "x25519",
            (!message.is_empty()).then_some(message.as_str()),
        )),
    }
}

pub fn cmd_wg(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} wg [-i \"private key (base64.StdEncoding)\"]");
    let run = || -> ParseResult<String> {
        let mut parser = GoFlagParser::new(args);
        let mut input = String::new();
        while let Some(token) = parser.next() {
            match token {
                FlagToken::Flag { name, inline } if name == "i" => {
                    input = parser.value(inline, name)?;
                }
                FlagToken::Flag {
                    name: "h" | "help", ..
                } => return Err(String::new()),
                FlagToken::Flag { name, .. } => {
                    return Err(format!("flag provided but not defined: -{name}"));
                }
                FlagToken::Positional(_) => break,
            }
        }
        curve25519_output(&STANDARD, &input)
    };
    match run() {
        Ok(output) => {
            print!("{output}");
            Ok(())
        }
        Err(message) if message.starts_with("Invalid length") => {
            println!("{message}");
            Ok(())
        }
        Err(message) => Err(usage_error(
            &usage,
            "wg",
            (!message.is_empty()).then_some(message.as_str()),
        )),
    }
}

#[cfg(feature = "extra-cli")]
pub async fn cmd_tls(args: &[String]) -> Result<()> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliExit::usage(crate::group_usage_text("tls")));
    };
    match sub.as_str() {
        "cert" => tls_cert(rest),
        "hash" => tls_hash(rest),
        "ping" => tls_ping(rest).await,
        "ech" => crate::cmd_keygen::cmd_ech(rest),
        "help" => crate::group_help("tls", rest),
        other => Err(unknown_command(&format!("tls {other}"), " tls")),
    }
}

/// `xray-rs base64` (also handles the `encode`/`decode` subcommands).
pub fn cmd_base64(args: &[String]) -> Result<()> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliExit::usage(crate::group_usage_text("base64")));
    };
    match sub.as_str() {
        "encode" => {
            println!("{}", base64_encode_args(rest)?);
            Ok(())
        }
        "decode" => {
            if let Some(data) = base64_decode_args(rest)? {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(&data)
                    .and_then(|()| stdout.flush())
                    .map_err(|error| {
                        CliExit::fatal(format!("failed to write decoded output: {error}"))
                    })?;
            }
            Ok(())
        }
        "help" => crate::group_help("base64", rest),
        other => Err(unknown_command(&format!("base64 {other}"), " base64")),
    }
}

fn read_base64_input(input: &str) -> Result<Vec<u8>> {
    if input == "-" || input == "stdin:" {
        let mut bytes = Vec::new();
        std::io::stdin()
            .read_to_end(&mut bytes)
            .map_err(|error| CliExit::fatal(format!("failed to read input: {error}")))?;
        return Ok(bytes);
    }
    std::fs::read(input).map_err(|error| {
        CliExit::fatal(format!(
            "failed to read input: open {input}: {}",
            io_error_text(&error)
        ))
    })
}

/// Run `base64 encode` flags/input handling and return the encoded value.
pub(crate) fn base64_encode_args(args: &[String]) -> Result<String> {
    let usage = format!("{EXEC_NAME} base64 encode [-gzip] <input-file | - | stdin:>");
    let mut gzip = false;
    let mut positionals = Vec::new();
    let mut parser = GoFlagParser::new(args);
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if name == "gzip" => {
                gzip = bool_flag(inline, name)
                    .map_err(|message| usage_error(&usage, "base64 encode", Some(&message)))?;
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(&usage, "base64 encode", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "base64 encode", Some(&message)));
            }
            Some(FlagToken::Positional(value)) => positionals.push(value.to_owned()),
            None => break,
        }
    }
    if positionals.len() != 1 {
        return Err(usage_error(&usage, "base64 encode", None));
    }
    let data = read_base64_input(&positionals[0])?;
    xbase64::Encode(&data, gzip)
        .map_err(|error| CliExit::fatal(format!("failed to encode input: {error}")))
}

/// Run `base64 decode` flags/input handling. Returns `None` when the decoded
/// bytes were written to the optional output file.
pub(crate) fn base64_decode_args(args: &[String]) -> Result<Option<Vec<u8>>> {
    let usage = format!("{EXEC_NAME} base64 decode [-gzip] <value | - | stdin:> [output-file]");
    let mut gzip = false;
    let mut positionals = Vec::new();
    let mut parser = GoFlagParser::new(args);
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if name == "gzip" => {
                gzip = bool_flag(inline, name)
                    .map_err(|message| usage_error(&usage, "base64 decode", Some(&message)))?;
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(&usage, "base64 decode", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "base64 decode", Some(&message)));
            }
            Some(FlagToken::Positional(value)) => positionals.push(value.to_owned()),
            None => break,
        }
    }
    if positionals.is_empty() || positionals.len() > 2 {
        return Err(usage_error(&usage, "base64 decode", None));
    }
    let mut value = if positionals[0] == "-" || positionals[0] == "stdin:" {
        let bytes = read_base64_input("stdin:")?;
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        positionals[0].clone()
    };
    value = value.trim().to_owned();
    if gzip && !value.starts_with(xbase64::GzipPrefix) {
        let payload = value.strip_prefix(xbase64::Prefix).unwrap_or(&value);
        value = format!("{}{payload}", xbase64::GzipPrefix);
    }
    let data = xbase64::Decode(&value)
        .map_err(|error| CliExit::fatal(format!("failed to decode input: {error}")))?;
    if positionals.len() == 2 && positionals[1] != "-" {
        let path = &positionals[1];
        std::fs::write(path, &data).map_err(|error| {
            CliExit::fatal(format!(
                "failed to write decoded output: open {path}: {}",
                io_error_text(&error)
            ))
        })?;
        Ok(None)
    } else {
        Ok(Some(data))
    }
}

/// Parse a Go-style duration string such as `240h`, `90m` or `1h30m`.
#[cfg(any(feature = "extra-cli", test))]
fn parse_duration(text: &str) -> std::result::Result<time::Duration, String> {
    let prefixless = text.strip_prefix(['+', '-']).unwrap_or(text);
    if prefixless == "0" {
        return Ok(time::Duration::ZERO);
    }
    let mut text = text;
    let negative = text.starts_with('-');
    if negative || text.starts_with('+') {
        text = &text[1..];
    }
    if text.is_empty() {
        return Err(format!("time: invalid duration {text:?}"));
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut total_ns = 0.0f64;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if start == i {
            return Err(format!("time: invalid duration {text:?}"));
        }
        let number: f64 = text[start..i]
            .parse()
            .map_err(|_| format!("time: invalid duration {text:?}"))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &text[unit_start..i];
        let multiplier = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60_000_000_000.0,
            "h" => 3_600_000_000_000.0,
            "" => return Err(format!("time: missing unit in duration {text:?}")),
            _ => return Err(format!("time: unknown unit {unit:?} in duration {text:?}")),
        };
        total_ns += number * multiplier;
    }
    if negative {
        total_ns = -total_ns;
    }
    if !total_ns.is_finite() || total_ns.abs() > i64::MAX as f64 {
        return Err(format!("time: invalid duration {text:?}"));
    }
    Ok(time::Duration::nanoseconds(total_ns as i64))
}

#[cfg(feature = "extra-cli")]
mod tls_cli {
    use super::*;

#[derive(Debug)]
pub(super) struct CertOptions {
    pub(super) domains: Vec<String>,
    pub(super) common_name: String,
    pub(super) organization: String,
    pub(super) is_ca: bool,
    pub(super) json_output: bool,
    pub(super) file_prefix: Option<String>,
    pub(super) expire: time::Duration,
}

pub(super) fn generate_cert_pem(
    options: &CertOptions,
) -> std::result::Result<(String, String), rcgen::Error> {
    let mut params = CertificateParams::new(options.domains.clone())?;
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + options.expire;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, options.common_name.clone());
    dn.push(DnType::OrganizationName, options.organization.clone());
    params.distinguished_name = dn;
    if options.is_ca {
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DigitalSignature,
        ];
    } else {
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![
            KeyUsagePurpose::KeyEncipherment,
            KeyUsagePurpose::DigitalSignature,
        ];
    }
    let key_pair = KeyPair::generate()?;
    let cert = params.self_signed(&key_pair)?;
    Ok((cert.pem(), key_pair.serialize_pem()))
}

pub(super) fn tls_cert(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} tls cert [--ca] [--domain=example.com] [--expire=240h]");
    let run = || -> ParseResult<CertOptions> {
        let mut options = CertOptions {
            domains: Vec::new(),
            common_name: "Xray Inc".to_owned(),
            organization: "Xray Inc".to_owned(),
            is_ca: false,
            json_output: true,
            file_prefix: None,
            expire: time::Duration::hours(24 * 90),
        };
        let mut parser = GoFlagParser::new(args);
        while let Some(token) = parser.next() {
            match token {
                FlagToken::Flag { name, inline } if name == "domain" => {
                    let value = parser.value(inline, name)?;
                    if value.is_empty() {
                        return Err("invalid value \"\" for flag -domain: empty value".into());
                    }
                    options.domains.push(value);
                }
                FlagToken::Flag { name, inline } if name == "name" => {
                    options.common_name = parser.value(inline, name)?;
                }
                FlagToken::Flag { name, inline } if name == "org" => {
                    options.organization = parser.value(inline, name)?;
                }
                FlagToken::Flag { name, inline } if name == "ca" => {
                    options.is_ca = bool_flag(inline, name)?;
                }
                FlagToken::Flag { name, inline } if name == "json" => {
                    options.json_output = bool_flag(inline, name)?;
                }
                FlagToken::Flag { name, inline } if name == "file" => {
                    options.file_prefix = Some(parser.value(inline, name)?);
                }
                FlagToken::Flag { name, inline } if name == "expire" => {
                    let raw = parser.value(inline, name)?;
                    options.expire = parse_duration(&raw)
                        .map_err(|err| format!("invalid value {raw:?} for flag -expire: {err}"))?;
                }
                FlagToken::Flag {
                    name: "h" | "help", ..
                } => return Err(String::new()),
                FlagToken::Flag { name, .. } => {
                    return Err(format!("flag provided but not defined: -{name}"));
                }
                FlagToken::Positional(_) => break,
            }
        }
        Ok(options)
    };
    let options = match run() {
        Ok(options) => options,
        Err(message) => {
            return Err(usage_error(
                &usage,
                "tls cert",
                (!message.is_empty()).then_some(message.as_str()),
            ));
        }
    };

    let (cert_pem, key_pem) = generate_cert_pem(&options)
        .map_err(|e| CliExit::fatal(format!("failed to generate TLS certificate: {e}")))?;

    if options.json_output {
        let value = serde_json::json!({
            "certificate": cert_pem.trim().lines().collect::<Vec<_>>(),
            "key": key_pem.trim().lines().collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&value)?);
    }

    if let Some(prefix) = options.file_prefix {
        std::fs::write(format!("{prefix}.crt"), cert_pem)
            .map_err(|e| CliExit::fatal(format!("failed to save file: {e}")))?;
        std::fs::write(format!("{prefix}.key"), key_pem)
            .map_err(|e| CliExit::fatal(format!("failed to save file: {e}")))?;
    }
    Ok(())
}

pub(super) fn tls_hash(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} tls hash");
    let mut parser = GoFlagParser::new(args);
    let mut cert_path = "fullchain.pem".to_owned();
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if name == "cert" => {
                cert_path = match parser.value(inline, name) {
                    Ok(value) => value,
                    Err(message) => return Err(usage_error(&usage, "tls hash", Some(&message))),
                };
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(&usage, "tls hash", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "tls hash", Some(&message)));
            }
            Some(FlagToken::Positional(value)) => {
                // hash.go creates a fresh empty FlagSet and parses the leftover args.
                // Only tokens revealed after an outer `--` can still look like flags.
                let mut remaining = vec![value.to_owned()];
                remaining.extend(parser.rest());
                if let Some(first) = remaining.first()
                    && first.len() > 1
                    && first.starts_with('-')
                    && first != "--"
                {
                    let name = first.trim_start_matches('-');
                    eprintln!("flag provided but not defined: -{name}");
                    eprintln!("Usage of hash:");
                    println!("flag provided but not defined: -{name}");
                    return Ok(());
                }
                break;
            }
            None => break,
        }
    }
    // All other failures go to stdout with exit status 0, matching hash.go.
    match compute_cert_hash(&cert_path) {
        Ok(text) | Err(text) => {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
        }
    }
    Ok(())
}

/// Compute `tls hash` output. Errors are returned as text to print to stdout.
pub fn compute_cert_hash(cert_path: &str) -> std::result::Result<String, String> {
    let content = match std::fs::read(cert_path) {
        Ok(content) => content,
        Err(error) => {
            let reason = match error.kind() {
                std::io::ErrorKind::NotFound => "no such file or directory".to_owned(),
                std::io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
                _ => error.to_string(),
            };
            return Err(format!("open {cert_path}: {reason}"));
        }
    };
    let ders = if content.windows(5).any(|window| window == b"BEGIN") {
        let mut cursor = Cursor::new(content.as_slice());
        let mut certs = Vec::new();
        for item in rustls_pemfile::certs(&mut cursor) {
            match item {
                Ok(cert) => certs.push(cert.as_ref().to_vec()),
                Err(error) => {
                    return Err(format!("Unable to decode certificate: {error}"));
                }
            }
        }
        certs
    } else {
        match split_der_certificates(&content) {
            Ok(certs) => certs,
            Err(_) => {
                return Err("Unable to parse certificates: x509: malformed certificate".to_owned());
            }
        }
    };
    if ders.is_empty() {
        return Err("No certificates found".to_owned());
    }
    let mut lines: Vec<(String, String)> = Vec::with_capacity(ders.len());
    for (index, der) in ders.iter().enumerate() {
        let hash = hex::encode(Sha256::digest(der));
        if index == 0 {
            lines.push(("Leaf SHA256:".to_owned(), hash));
        } else {
            let cn = certificate_common_name(der).unwrap_or_default();
            lines.push((format!("CA <{cn}> SHA256:"), hash));
        }
    }
    let width = lines
        .iter()
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (label, hash) in lines {
        let padding = width - label.chars().count() + 2;
        out.push_str(&label);
        out.extend(std::iter::repeat_n(' ', padding));
        out.push_str(&hash);
        out.push('\n');
    }
    Ok(out)
}

fn split_der_certificates(mut data: &[u8]) -> std::result::Result<Vec<Vec<u8>>, ()> {
    let mut certs = Vec::new();
    while !data.is_empty() {
        let Some((tag, _, rest)) = tlv(data) else {
            return Err(());
        };
        if tag != 0x30 {
            return Err(());
        }
        let consumed = data.len() - rest.len();
        certs.push(data[..consumed].to_vec());
        data = rest;
    }
    Ok(certs)
}

pub(super) fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut value = 0usize;
        for &byte in &rest[..count] {
            value = (value << 8) | usize::from(byte);
        }
        rest = &rest[count..];
        value
    };
    if rest.len() < len {
        return None;
    }
    let (content, tail) = rest.split_at(len);
    Some((tag, content, tail))
}

pub(super) fn tbs_children(der: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let (tag, outer, _) = tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tag, tbs, _) = tlv(outer)?;
    if tag != 0x30 {
        return None;
    }
    let mut parts = Vec::new();
    let mut rest = tbs;
    while let Some((tag, content, next)) = tlv(rest) {
        parts.push((tag, content));
        rest = next;
    }
    Some(parts)
}

pub(super) fn certificate_common_name(der: &[u8]) -> Option<String> {
    let parts = tbs_children(der)?;
    let offset = usize::from(parts.first().is_some_and(|(tag, _)| *tag == 0xa0));
    let subject = parts.get(offset + 4)?.1;
    find_common_name(subject)
}

fn find_common_name(data: &[u8]) -> Option<String> {
    let mut rest = data;
    while let Some((tag, content, next)) = tlv(rest) {
        if tag == 0x06 && content == [0x55, 0x04, 0x03] {
            let (value_tag, value, _) = tlv(next)?;
            return Some(decode_asn1_string(value_tag, value));
        }
        if tag & 0x20 != 0
            && let Some(name) = find_common_name(content)
        {
            return Some(name);
        }
        rest = next;
    }
    None
}

fn decode_asn1_string(tag: u8, bytes: &[u8]) -> String {
    match tag {
        0x1e => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|chunk| u16::from_be_bytes(*chunk))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn oid_to_string(bytes: &[u8]) -> String {
    let Some((&first, rest)) = bytes.split_first() else {
        return String::new();
    };
    let mut parts = vec![(first / 40).to_string(), (first % 40).to_string()];
    let mut value = 0u64;
    for &byte in rest {
        value = (value << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            parts.push(value.to_string());
            value = 0;
        }
    }
    parts.join(".")
}

pub(super) fn signature_algorithm_name(der: &[u8]) -> Option<String> {
    let parts = tbs_children(der)?;
    let offset = usize::from(parts.first().is_some_and(|(tag, _)| *tag == 0xa0));
    let (_, algorithm_content) = parts.get(offset + 1)?;
    let (oid_tag, oid_bytes, _) = tlv(algorithm_content)?;
    if oid_tag != 0x06 {
        return None;
    }
    let oid = oid_to_string(oid_bytes);
    Some(
        match oid.as_str() {
            "1.2.840.113549.1.1.5" => "SHA1-RSA",
            "1.2.840.113549.1.1.11" => "SHA256-RSA",
            "1.2.840.113549.1.1.12" => "SHA384-RSA",
            "1.2.840.113549.1.1.13" => "SHA512-RSA",
            "1.2.840.113549.1.1.14" => "SHA224-RSA",
            "1.2.840.113549.1.1.10" => "SHA256-RSA",
            "1.2.840.10045.4.1" => "ECDSA-SHA1",
            "1.2.840.10045.4.3.1" => "ECDSA-SHA224",
            "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
            "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
            "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
            "1.3.101.112" => "Ed25519",
            "1.3.101.113" => "Ed448",
            _ => oid.as_str(),
        }
        .to_owned(),
    )
}

pub(super) fn public_key_algorithm_name(der: &[u8]) -> Option<String> {
    let parts = tbs_children(der)?;
    let offset = usize::from(parts.first().is_some_and(|(tag, _)| *tag == 0xa0));
    let (_, spki_content) = parts.get(offset + 5)?;
    let (alg_tag, algorithm_content, _) = tlv(spki_content)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (oid_tag, oid_bytes, _) = tlv(algorithm_content)?;
    if oid_tag != 0x06 {
        return None;
    }
    let oid = oid_to_string(oid_bytes);
    Some(
        match oid.as_str() {
            "1.2.840.113549.1.1.1" => "RSA",
            "1.2.840.10045.2.1" => "ECDSA",
            "1.3.101.112" => "Ed25519",
            "1.3.101.113" => "Ed448",
            "1.2.840.113549.1.1.10" => "RSA",
            _ => "unknown",
        }
        .to_owned(),
    )
}

pub(super) fn certificate_dns_names(der: &[u8]) -> Vec<String> {
    let Some(parts) = tbs_children(der) else {
        return Vec::new();
    };
    let Some((_, extensions)) = parts.iter().find(|(tag, _)| *tag == 0xa3) else {
        return Vec::new();
    };
    let Some((seq_tag, seq, _)) = tlv(extensions) else {
        return Vec::new();
    };
    if seq_tag != 0x30 {
        return Vec::new();
    }
    let mut names = Vec::new();
    let mut rest = seq;
    while let Some((ext_tag, ext, next)) = tlv(rest) {
        rest = next;
        if ext_tag != 0x30 {
            continue;
        }
        let Some((oid_tag, oid, after_oid)) = tlv(ext) else {
            continue;
        };
        if oid_tag != 0x06 || oid != [0x55, 0x1d, 0x11] {
            continue;
        }
        let mut value = after_oid;
        let mut octets = None;
        while let Some((tag, content, tail)) = tlv(value) {
            value = tail;
            if tag == 0x04 {
                octets = Some(content);
                break;
            }
        }
        let Some(octets) = octets else { continue };
        let Some((san_tag, san, _)) = tlv(octets) else {
            continue;
        };
        if san_tag != 0x30 {
            continue;
        }
        let mut names_rest = san;
        while let Some((name_tag, name, tail)) = tlv(names_rest) {
            names_rest = tail;
            if name_tag == 0x82 {
                names.push(String::from_utf8_lossy(name).into_owned());
            }
        }
    }
    names
}

/// Split a host and port following Go's `net.SplitHostPort`.
pub(super) fn split_host_port(input: &str) -> std::result::Result<(String, String), ()> {
    if let Some(rest) = input.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or(())?;
        let port = tail.strip_prefix(':').ok_or(())?;
        return Ok((host.to_owned(), port.to_owned()));
    }
    let (host, port) = input.rsplit_once(':').ok_or(())?;
    if host.is_empty() || host.contains(':') {
        return Err(());
    }
    Ok((host.to_owned(), port.to_owned()))
}

fn format_ping_rows(rows: &[(String, String)]) -> String {
    let width = rows
        .iter()
        .map(|(label, _)| label.chars().count())
        .max()
        .unwrap_or(0);
    let mut out = String::new();
    for (label, value) in rows {
        out.push_str(label);
        let padding = width - label.chars().count() + 2;
        out.extend(std::iter::repeat_n(' ', padding));
        out.push_str(value);
        out.push('\n');
    }
    out
}

pub(super) fn tls_ping_rows(
    version: rustls::ProtocolVersion,
    group: Option<String>,
    certs: &[Vec<u8>],
) -> String {
    let mut rows: Vec<(String, String)> = Vec::new();
    let version_name = match version {
        rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2",
        _ => "",
    };
    rows.push(("TLS Version:".into(), version_name.into()));
    match group {
        Some(group) => {
            let post_quantum = group.to_ascii_uppercase().contains("KEM");
            rows.push((
                "TLS Post-Quantum key exchange:".into(),
                format!("{post_quantum} ({group})"),
            ));
        }
        None => rows.push((
            "TLS Post-Quantum key exchange:".into(),
            "false (RSA Exchange)".into(),
        )),
    }

    let total: usize = certs.iter().map(Vec::len).sum();
    rows.push((
        "Certificate chain's total length:".into(),
        format!("{} (certs count: {})", total, certs.len()),
    ));
    let mut leaf: Option<&Vec<u8>> = None;
    let mut cas: Vec<&Vec<u8>> = Vec::new();
    for cert in certs {
        if certificate_dns_names(cert).is_empty() {
            cas.push(cert);
        } else {
            leaf = Some(cert);
        }
    }
    if let Some(leaf) = leaf {
        if let Some(sig) = signature_algorithm_name(leaf) {
            rows.push(("Cert's signature algorithm:".into(), sig));
        }
        if let Some(pk) = public_key_algorithm_name(leaf) {
            rows.push(("Cert's publicKey algorithm:".into(), pk));
        }
        rows.push((
            "Cert's leaf SHA256:".into(),
            hex::encode(Sha256::digest(leaf)),
        ));
        for ca in cas {
            let cn = certificate_common_name(ca).unwrap_or_default();
            rows.push((
                format!("Cert's CA <{cn}> SHA256:"),
                hex::encode(Sha256::digest(ca)),
            ));
        }
        let domains = certificate_dns_names(leaf);
        rows.push((
            "Cert's allowed domains:".into(),
            format!("[{}]", domains.join(" ")),
        ));
    }
    format_ping_rows(&rows)
}

/// Ring provider extended with the workspace's post-quantum `X25519MLKEM768`
/// key exchange group. rustls only exposes its ring defaults through a helper
/// deprecated for lacking post-quantum groups, so the group list is replaced
/// explicitly here.
pub(super) fn tls_ping_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![
        xray_transport::tls::X25519MLKEM768,
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
        rustls::crypto::ring::kx_group::SECP384R1,
    ];
    Arc::new(provider)
}
}

/// Go-style `os` error text without the Rust `(os error N)` suffix.
pub(crate) fn io_error_text(error: &std::io::Error) -> String {
    match error.kind() {
        std::io::ErrorKind::NotFound => "no such file or directory".to_owned(),
        std::io::ErrorKind::PermissionDenied => "permission denied".to_owned(),
        _ => error.to_string(),
    }
}

#[derive(Default)]
pub(crate) struct TempConfigFiles(Vec<PathBuf>);

impl Drop for TempConfigFiles {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Whether a config source is fetched over HTTP or a Unix socket, matching
/// upstream `confloader.isRemoteSource`.
pub(crate) fn is_remote_config_source(source: &str) -> bool {
    if source.starts_with("http://")
        || source.starts_with("https://")
        || source.starts_with("http+unix://")
    {
        return true;
    }
    if source.starts_with('@') {
        return true;
    }
    if !source.starts_with('/') {
        return false;
    }
    if source.contains(":/") {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(metadata) = std::fs::metadata(source)
            && metadata.file_type().is_socket()
        {
            return true;
        }
    }
    false
}

/// Map a config filename/URL extension to its loader format, mirroring Go's
/// `core.GetFormat` (last `.` in the whole string, case-insensitive).
pub(crate) fn config_format_from_name(name: &str) -> Option<&'static str> {
    let (_, extension) = name.rsplit_once('.')?;
    match extension.to_ascii_lowercase().as_str() {
        "json" | "jsonc" => Some("json"),
        "yaml" | "yml" => Some("yaml"),
        "toml" => Some("toml"),
        "pb" | "protobuf" => Some("protobuf"),
        _ => None,
    }
}

fn temp_config_extension(source: &str, format: &str) -> &'static str {
    match format {
        "json" => "json",
        "yaml" => "yaml",
        "toml" => "toml",
        "protobuf" => "pb",
        _ => match config_format_from_name(source) {
            Some("protobuf") => "pb",
            Some("yaml") => "yaml",
            Some("toml") => "toml",
            _ => "json",
        },
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Fetch remote/socket config sources via `loader::read_config_async` into
/// temporary files so the synchronous loader can parse and merge them
/// uniformly with local inputs. The returned guard removes the temp files.
pub(crate) async fn materialize_config_sources(
    sources: &[PathBuf],
    format: &str,
) -> std::result::Result<(Vec<PathBuf>, TempConfigFiles), String> {
    let mut temp = TempConfigFiles::default();
    let mut out = Vec::with_capacity(sources.len());
    for source in sources {
        let text = source.to_string_lossy();
        if !is_remote_config_source(&text) {
            out.push(source.clone());
            continue;
        }
        let bytes = xray_config::loader::read_config_async(&text)
            .await
            .map_err(|error| error.to_string())?;
        let extension = temp_config_extension(&text, format);
        let path = std::env::temp_dir().join(format!(
            "xray-rs-config-{}-{}.{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            extension
        ));
        std::fs::write(&path, &bytes)
            .map_err(|error| format!("failed to cache remote config {text}: {error}"))?;
        temp.0.push(path.clone());
        out.push(path);
    }
    Ok((out, temp))
}

#[cfg(feature = "extra-cli")]
mod tls_ping_cli {
    use super::tls_cli::{split_host_port, tls_ping_provider, tls_ping_rows};
    use super::*;

#[derive(Debug)]
struct NoVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_client_config(with_sni: bool) -> std::result::Result<rustls::ClientConfig, String> {
    let provider = tls_ping_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| e.to_string())?;
    let mut config = if with_sni {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        let verifier = Arc::new(NoVerifier { provider });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if !with_sni {
        config.enable_sni = false;
    }
    Ok(config)
}

async fn ping_once(ip: IpAddr, port: u16, domain: &str, with_sni: bool) -> String {
    let stream = match tokio::net::TcpStream::connect(SocketAddr::new(ip, port)).await {
        Ok(stream) => stream,
        Err(error) => {
            let reason = match error.kind() {
                std::io::ErrorKind::ConnectionRefused => "connect: connection refused".to_owned(),
                _ => error.to_string(),
            };
            return format!("Failed to dial tcp: dial tcp {ip}:{port}: {reason}");
        }
    };
    let config = match tls_client_config(with_sni) {
        Ok(config) => config,
        Err(error) => return format!("Handshake failure:  {error}\n"),
    };
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = if with_sni { domain } else { "localhost" };
    let server_name = match rustls::pki_types::ServerName::try_from(server_name.to_owned()) {
        Ok(name) => name,
        Err(_) => {
            return format!("Handshake failure:  invalid DNS name: {server_name}\n");
        }
    };
    let tls_stream = match connector.connect(server_name, stream).await {
        Ok(stream) => stream,
        Err(error) => return format!("Handshake failure:  {error}\n"),
    };
    let (_, connection) = tls_stream.get_ref();
    let version = connection
        .protocol_version()
        .unwrap_or(rustls::ProtocolVersion::TLSv1_2);
    let group = connection
        .negotiated_key_exchange_group()
        .map(|group| format!("{:?}", group.name()));
    let certs: Vec<Vec<u8>> = connection
        .peer_certificates()
        .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
        .unwrap_or_default();
    let mut output = String::from("Handshake succeeded\n");
    output.push_str(&tls_ping_rows(version, group, &certs));
    output
}

pub(super) async fn tls_ping(args: &[String]) -> Result<()> {
    let usage = format!("{EXEC_NAME} tls ping [-ip <ip>] <domain>");
    let run = || -> ParseResult<(String, Vec<String>)> {
        let mut parser = GoFlagParser::new(args);
        let mut ip = String::new();
        while let Some(token) = parser.next() {
            match token {
                FlagToken::Flag { name, inline } if name == "ip" => {
                    ip = parser.value(inline, name)?;
                }
                FlagToken::Flag {
                    name: "h" | "help", ..
                } => return Err(String::new()),
                FlagToken::Flag { name, .. } => {
                    return Err(format!("flag provided but not defined: -{name}"));
                }
                FlagToken::Positional(value) => {
                    let mut positionals = vec![value.to_owned()];
                    positionals.extend(parser.rest());
                    return Ok((ip, positionals));
                }
            }
        }
        Ok((ip, Vec::new()))
    };
    let (ping_ip_str, positionals) = match run() {
        Ok(value) => value,
        Err(message) => {
            return Err(usage_error(
                &usage,
                "tls ping",
                (!message.is_empty()).then_some(message.as_str()),
            ));
        }
    };
    if positionals.is_empty() {
        return Err(CliExit::fatal("domain not specified"));
    }
    let domain_with_port = &positionals[0];
    println!("TLS ping:  {domain_with_port}");
    let (domain, target_port) = match split_host_port(domain_with_port) {
        Ok((domain, port)) => (domain, port.parse::<i32>().unwrap_or(0) as u16),
        Err(()) => (domain_with_port.clone(), 443),
    };
    let ip = if !ping_ip_str.is_empty() {
        match IpAddr::from_str(&ping_ip_str) {
            Ok(ip) => ip,
            Err(_) => {
                return Err(CliExit::fatal(format!("invalid IP: {ping_ip_str}")));
            }
        }
    } else {
        match tokio::net::lookup_host((domain.as_str(), target_port)).await {
            Ok(mut addrs) => match addrs.next() {
                Some(addr) => addr.ip(),
                None => {
                    return Err(CliExit::fatal(format!(
                        "Failed to resolve IP: lookup {domain}: no such host"
                    )));
                }
            },
            Err(error) => {
                return Err(CliExit::fatal(format!("Failed to resolve IP: {error}")));
            }
        }
    };
    println!("Using IP:  {ip}:{target_port}");

    println!("-------------------");
    println!("Pinging without SNI");
    {
        let outcome = ping_once(ip, target_port, &domain, false).await;
        if outcome.starts_with("Failed to dial tcp:") {
            return Err(CliExit::fatal(outcome));
        }
        print!("{outcome}");
    }

    println!("-------------------");
    println!("Pinging with SNI");
    {
        let outcome = ping_once(ip, target_port, &domain, true).await;
        if outcome.starts_with("Failed to dial tcp:") {
            return Err(CliExit::fatal(outcome));
        }
        print!("{outcome}");
    }

    println!("-------------------");
    println!("TLS ping finished");
    Ok(())
}
}
#[cfg(feature = "extra-cli")]
use tls_cli::{tls_cert, tls_hash};
#[cfg(feature = "extra-cli")]
use tls_ping_cli::tls_ping;
#[cfg(all(test, feature = "extra-cli"))]
use tls_cli::*;

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn go_flag_parser_stops_at_positionals_and_handles_double_dash() {
        let args = strings(&["-i", "first", "pos", "-x", "--", "-y"]);
        let mut parser = GoFlagParser::new(&args);
        match parser.next() {
            Some(FlagToken::Flag {
                name: "i",
                inline: None,
            }) => {
                assert_eq!(parser.value(None, "i").unwrap(), "first");
            }
            _other => panic!("unexpected token"),
        }
        assert!(matches!(parser.next(), Some(FlagToken::Positional("pos"))));
        assert!(matches!(parser.next(), Some(FlagToken::Positional("-x"))));
        assert!(matches!(parser.next(), Some(FlagToken::Positional("--"))));
        assert!(matches!(parser.next(), Some(FlagToken::Positional("-y"))));
        assert!(parser.next().is_none());

        let args = strings(&["-i=inline", "--std-encoding=true", "-h"]);
        let mut parser = GoFlagParser::new(&args);
        match parser.next() {
            Some(FlagToken::Flag { name: "i", inline }) => {
                assert_eq!(inline, Some("inline"));
            }
            _ => panic!("expected -i"),
        }
        match parser.next() {
            Some(FlagToken::Flag {
                name: "std-encoding",
                inline,
            }) => assert_eq!(inline, Some("true")),
            _ => panic!("expected --std-encoding"),
        }
        assert!(matches!(
            parser.next(),
            Some(FlagToken::Flag { name: "h", .. })
        ));
    }

    #[test]
    fn bool_flags_match_go_parse_bool() {
        assert!(bool_flag(None, "flag").unwrap());
        for value in ["1", "t", "T", "TRUE", "true", "True"] {
            assert!(bool_flag(Some(value), "flag").unwrap());
        }
        for value in ["0", "f", "F", "FALSE", "false", "False"] {
            assert!(!bool_flag(Some(value), "flag").unwrap());
        }
        assert!(bool_flag(Some("yes"), "flag").is_err());
    }

    #[test]
    fn exit_codes_match_upstream_contract() {
        let err = CliExit::fatal("boom");
        assert_eq!(
            classify_exit(&err),
            (1, OutputStream::Stderr, Some("boom".into()))
        );
        let err = usage_error("xray-rs run [-c config.json]", "run", None);
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert_eq!(
            message.unwrap(),
            "usage: xray-rs run [-c config.json]\nRun 'xray-rs help run' for details."
        );
        let err = CliExit::stdout(23, "Failed to start: bad config");
        assert_eq!(
            classify_exit(&err),
            (
                23,
                OutputStream::Stdout,
                Some("Failed to start: bad config".into())
            )
        );
        let wrapped = err.context("outer");
        assert_eq!(classify_exit(&wrapped).0, 23);
    }

    #[test]
    fn flag_errors_are_usage_errors() {
        let err = cmd_uuid(&strings(&["--input", "foo"])).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert!(
            message
                .unwrap()
                .starts_with("flag provided but not defined: -input")
        );

        let err = cmd_x25519(&strings(&["-h"])).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert!(message.unwrap().starts_with("usage: xray-rs x25519"));
    }

    #[test]
    fn curve25519_invalid_key_prints_upstream_message() {
        assert_eq!(
            curve25519_output(&URL_SAFE_NO_PAD, "AAAA").unwrap_err(),
            "Invalid length of X25519 private key."
        );
        // Clamping matches upstream genCurve25519 even for a provided key.
        let input = URL_SAFE_NO_PAD.encode([0xffu8; 32]);
        let output = curve25519_output(&URL_SAFE_NO_PAD, &input).unwrap();
        let private = output
            .lines()
            .next()
            .unwrap()
            .strip_prefix("PrivateKey: ")
            .unwrap();
        let decoded = URL_SAFE_NO_PAD.decode(private).unwrap();
        assert_eq!(decoded[0] & 7, 0);
        assert_eq!(decoded[31] & 128, 0);
        assert_eq!(decoded[31] & 64, 64);
    }

    #[test]
    fn cert_hash_missing_file_returns_stdout_text() {
        let err = compute_cert_hash("/definitely/missing/cert.pem").unwrap_err();
        assert_eq!(
            err,
            "open /definitely/missing/cert.pem: no such file or directory"
        );
        let err = compute_cert_hash("/tmp").unwrap_err();
        assert!(err.starts_with("open /tmp:"));
    }

    #[test]
    fn x509_parsers_extract_rcgen_cert_fields() {
        let mut params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Xray Inc");
        params.distinguished_name = dn;
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().as_ref();
        assert_eq!(certificate_common_name(der).as_deref(), Some("Xray Inc"));
        assert_eq!(certificate_dns_names(der), vec!["example.com".to_owned()]);
        assert_eq!(
            signature_algorithm_name(der).as_deref(),
            Some("ECDSA-SHA256")
        );
        assert_eq!(public_key_algorithm_name(der).as_deref(), Some("ECDSA"));
    }

    #[test]
    fn cert_hash_prints_upstream_layout() {
        let params = CertificateParams::new(vec!["example.com".to_owned()]).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let pem = cert.pem();
        let der = cert.der().as_ref();
        let path =
            std::env::temp_dir().join(format!("xray-rs-test-cert-{}.pem", std::process::id()));
        std::fs::write(&path, pem).unwrap();
        let hash = hex::encode(Sha256::digest(der));
        let output = compute_cert_hash(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(output, format!("Leaf SHA256:  {hash}\n"));

        let bad_path =
            std::env::temp_dir().join(format!("xray-rs-test-bad-{}.pem", std::process::id()));
        std::fs::write(&bad_path, b"notacert\n").unwrap();
        let output = compute_cert_hash(bad_path.to_str().unwrap()).unwrap_err();
        let _ = std::fs::remove_file(&bad_path);
        assert_eq!(
            output,
            "Unable to parse certificates: x509: malformed certificate"
        );
    }

    #[test]
    fn duration_parser_accepts_go_forms() {
        assert_eq!(parse_duration("0").unwrap(), time::Duration::ZERO);
        assert_eq!(
            parse_duration("1h30m").unwrap(),
            time::Duration::minutes(90)
        );
        assert_eq!(
            parse_duration("500ms").unwrap(),
            time::Duration::milliseconds(500)
        );
        assert!(parse_duration("5").is_err());
        assert!(parse_duration("5x").is_err());
    }

    #[test]
    fn base64_command_roundtrip_gzip_and_errors() {
        let dir = std::env::temp_dir();
        let input_path = dir.join(format!("xray-rs-b64-in-{}", std::process::id()));
        let out_path = dir.join(format!("xray-rs-b64-out-{}", std::process::id()));
        let raw: &[u8] = b"\x00hello\xffworld";
        std::fs::write(&input_path, raw).unwrap();

        let plain = base64_encode_args(&strings(&[input_path.to_str().unwrap()])).unwrap();
        assert_eq!(plain, xbase64::Encode(raw, false).unwrap());
        assert!(plain.starts_with(xbase64::Prefix));
        let payload = plain.strip_prefix(xbase64::Prefix).unwrap();
        let decoded = base64_decode_args(&strings(&[payload])).unwrap().unwrap();
        assert_eq!(decoded, raw);

        assert!(
            base64_decode_args(&strings(&[&plain, out_path.to_str().unwrap()]))
                .unwrap()
                .is_none()
        );
        assert_eq!(std::fs::read(&out_path).unwrap(), raw);

        let gz = base64_encode_args(&strings(&["-gzip", input_path.to_str().unwrap()])).unwrap();
        assert!(gz.starts_with(xbase64::GzipPrefix));
        let gz_payload = gz.strip_prefix(xbase64::GzipPrefix).unwrap();
        let decoded = base64_decode_args(&strings(&["-gzip", gz_payload]))
            .unwrap()
            .unwrap();
        assert_eq!(decoded, raw);
        // Decoding the gzip-prefixed value works without the flag too.
        let decoded = base64_decode_args(&strings(&[&gz])).unwrap().unwrap();
        assert_eq!(decoded, raw);

        let err = base64_decode_args(&strings(&["!!!!"])).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 1);
        assert_eq!(stream, OutputStream::Stderr);
        assert!(message.unwrap().starts_with("failed to decode input: "));

        let err = base64_decode_args(&strings(&[])).unwrap_err();
        let (code, stream, _) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);

        let err = base64_encode_args(&strings(&["/definitely/missing.bin"])).unwrap_err();
        let (code, _, message) = classify_exit(&err);
        assert_eq!(code, 1);
        assert_eq!(
            message.unwrap(),
            "failed to read input: open /definitely/missing.bin: no such file or directory"
        );

        let _ = std::fs::remove_file(&input_path);
        let _ = std::fs::remove_file(&out_path);
    }

    fn pem_to_der(pem: &str) -> Vec<u8> {
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        STANDARD.decode(body).unwrap()
    }

    fn cert_extensions(der: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        let parts = tbs_children(der).unwrap();
        let (_, extensions) = parts.iter().find(|(tag, _)| *tag == 0xa3).unwrap();
        let (seq_tag, seq, _) = tlv(extensions).unwrap();
        assert_eq!(seq_tag, 0x30);
        let mut out = Vec::new();
        let mut rest = seq;
        while let Some((tag, ext, next)) = tlv(rest) {
            rest = next;
            assert_eq!(tag, 0x30);
            let (oid_tag, oid, after) = tlv(ext).unwrap();
            assert_eq!(oid_tag, 0x06);
            let mut cursor = after;
            if let Some((0x01, _, tail)) = tlv(cursor) {
                cursor = tail;
            }
            let (oct_tag, value, _) = tlv(cursor).unwrap();
            assert_eq!(oct_tag, 0x04);
            out.push((oid.to_vec(), value.to_vec()));
        }
        out
    }

    fn extension<'a>(exts: &'a [(Vec<u8>, Vec<u8>)], oid: &[u8]) -> Option<&'a [u8]> {
        exts.iter()
            .find(|(found, _)| found == oid)
            .map(|(_, value)| value.as_slice())
    }

    fn key_usage_bits(value: &[u8]) -> u8 {
        let (tag, content, _) = tlv(value).unwrap();
        assert_eq!(tag, 0x03);
        assert!(content.len() >= 2);
        assert!(content[0] <= 7);
        content[1]
    }

    fn basic_constraints_ca(value: &[u8]) -> bool {
        let (tag, content, _) = tlv(value).unwrap();
        assert_eq!(tag, 0x30);
        if content.is_empty() {
            return false;
        }
        let (bool_tag, bool_value, _) = tlv(content).unwrap();
        assert_eq!(bool_tag, 0x01);
        assert_eq!(bool_value.len(), 1);
        bool_value[0] != 0
    }

    fn cert_validity(der: &[u8]) -> (OffsetDateTime, OffsetDateTime) {
        let parts = tbs_children(der).unwrap();
        let offset = usize::from(parts.first().is_some_and(|(tag, _)| *tag == 0xa0));
        let (_, validity) = parts.get(offset + 3).unwrap();
        let (_, not_before, rest) = tlv(validity).unwrap();
        let (_, not_after, _) = tlv(rest).unwrap();
        let parse = |content: &[u8]| {
            let text = std::str::from_utf8(content).unwrap();
            assert!(text.ends_with('Z'));
            let yy: i32 = text[0..2].parse().unwrap();
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = time::Month::try_from(text[2..4].parse::<u8>().unwrap()).unwrap();
            let day: u8 = text[4..6].parse().unwrap();
            let hour: u8 = text[6..8].parse().unwrap();
            let minute: u8 = text[8..10].parse().unwrap();
            let second: u8 = text[10..12].parse().unwrap();
            time::Date::from_calendar_date(year, month, day)
                .unwrap()
                .with_hms(hour, minute, second)
                .unwrap()
                .assume_utc()
        };
        (parse(not_before), parse(not_after))
    }

    #[test]
    fn tls_cert_matches_upstream_defaults() {
        let now = OffsetDateTime::now_utc();
        let options = CertOptions {
            domains: vec!["example.com".to_owned()],
            common_name: "Xray Inc".to_owned(),
            organization: "Xray Inc".to_owned(),
            is_ca: false,
            json_output: true,
            file_prefix: None,
            expire: time::Duration::hours(24 * 90),
        };
        let (pem, key_pem) = generate_cert_pem(&options).unwrap();
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        let der = pem_to_der(&pem);
        assert_eq!(certificate_common_name(&der).as_deref(), Some("Xray Inc"));
        assert_eq!(certificate_dns_names(&der), vec!["example.com".to_owned()]);
        let exts = cert_extensions(&der);
        let constraints = extension(&exts, &[0x55, 0x1d, 0x13]).unwrap();
        assert!(!basic_constraints_ca(constraints));
        let ku = extension(&exts, &[0x55, 0x1d, 0x0f]).unwrap();
        assert_eq!(key_usage_bits(ku), 0xa0);
        let eku = extension(&exts, &[0x55, 0x1d, 0x25]).unwrap();
        assert!(
            eku.windows(8)
                .any(|window| window == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])
        );
        let (not_before, not_after) = cert_validity(&der);
        let before_delta = (not_before - now).whole_seconds();
        assert!(
            (-3610..=-3590).contains(&before_delta),
            "not_before delta: {before_delta}"
        );
        let after_delta = (not_after - now).whole_seconds();
        let ninety_days = 90 * 24 * 3600;
        assert!(
            (ninety_days - 60..=ninety_days + 60).contains(&after_delta),
            "not_after delta: {after_delta}"
        );
    }

    #[test]
    fn tls_cert_ca_options_match_cert_test_go() {
        // Port of common/protocol/tls/cert/cert_test.go TestGenerate.
        let now = OffsetDateTime::now_utc();
        let options = CertOptions {
            domains: Vec::new(),
            common_name: "Xray Root CA".to_owned(),
            organization: "Xray Inc".to_owned(),
            is_ca: true,
            json_output: true,
            file_prefix: None,
            expire: time::Duration::hours(3),
        };
        let (pem, key_pem) = generate_cert_pem(&options).unwrap();
        assert!(pem.contains("BEGIN CERTIFICATE"));
        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        let der = pem_to_der(&pem);
        assert_eq!(
            certificate_common_name(&der).as_deref(),
            Some("Xray Root CA")
        );
        let exts = cert_extensions(&der);
        let constraints = extension(&exts, &[0x55, 0x1d, 0x13]).unwrap();
        assert!(basic_constraints_ca(constraints));
        let ku = extension(&exts, &[0x55, 0x1d, 0x0f]).unwrap();
        assert_eq!(key_usage_bits(ku), 0xa4);
        let eku = extension(&exts, &[0x55, 0x1d, 0x25]).unwrap();
        assert!(
            eku.windows(8)
                .any(|window| window == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])
        );
        let (not_before, not_after) = cert_validity(&der);
        let before_delta = (not_before - now).whole_seconds();
        assert!((-3610..=-3590).contains(&before_delta));
        let after_delta = (not_after - now).whole_seconds();
        let three_hours = 3 * 3600;
        assert!((three_hours - 60..=three_hours + 60).contains(&after_delta));
    }

    #[test]
    fn tls_cert_cli_writes_ca_files_like_cert_test_go() {
        let prefix = std::env::temp_dir().join(format!("xray-rs-cert-cli-{}", std::process::id()));
        let prefix_str = prefix.to_str().unwrap().to_owned();
        tls_cert(&strings(&[
            "--ca",
            "--expire=3h",
            "--name",
            "Xray Root CA",
            "--org",
            "Xray Inc",
            "--file",
            &prefix_str,
        ]))
        .unwrap();
        let crt_path = format!("{prefix_str}.crt");
        let key_path = format!("{prefix_str}.key");
        let crt = std::fs::read_to_string(&crt_path).unwrap();
        let key = std::fs::read_to_string(&key_path).unwrap();
        assert!(crt.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(key.starts_with("-----BEGIN PRIVATE KEY-----\n"));
        let der = pem_to_der(&crt);
        assert_eq!(
            certificate_common_name(&der).as_deref(),
            Some("Xray Root CA")
        );
        let exts = cert_extensions(&der);
        assert!(basic_constraints_ca(
            extension(&exts, &[0x55, 0x1d, 0x13]).unwrap()
        ));
        assert_eq!(
            key_usage_bits(extension(&exts, &[0x55, 0x1d, 0x0f]).unwrap()),
            0xa4
        );
        let _ = std::fs::remove_file(crt_path);
        let _ = std::fs::remove_file(key_path);
    }
}
