//! `xray-rs convert` config conversion commands.

use std::io::Write;
use std::path::PathBuf;

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::Value;
use xray_app::commander::proto::TypedMessage;
use xray_config::loader::{
    decode_document, decode_protobuf_config, encode_document, encode_protobuf_config,
    load_config_with_format, read_config_async,
};

use crate::cmd_api::{format_json_response, typed_json_with_type};
use crate::cmd_utils::{
    CliExit, EXEC_NAME, FlagToken, GoFlagParser, bool_flag, config_format_from_name, io_error_text,
    materialize_config_sources, unknown_command, usage_error,
};

pub async fn cmd_convert(args: &[String]) -> Result<()> {
    let args = if matches!(args.first().map(String::as_str), Some("-f" | "--format")) {
        &args[1..]
    } else {
        args
    };
    let Some((sub, rest)) = args.split_first() else {
        return Err(CliExit::usage(crate::group_usage_text("convert")));
    };
    match sub.as_str() {
        "pb" | "protobuf" => convert_pb(rest).await,
        "json" | "xray-rs" | "xray" | "singbox" | "sing-box" | "yaml" | "yml" | "toml" => {
            convert_text(sub, rest).await
        }
        "help" => crate::group_help("convert", rest),
        other => Err(unknown_command(&format!("convert {other}"), " convert")),
    }
}

#[derive(Deserialize)]
struct TypedMessageJson {
    #[serde(rename = "type", default)]
    r#type: String,
    #[serde(rename = "value", default)]
    value: String,
}

async fn convert_text(target: &str, args: &[String]) -> Result<()> {
    let command = format!("convert {target}");
    let usage = format!("{EXEC_NAME} {command} [-format input-format] [-o output] <file | stdin:>");
    let mut inject_type = false;
    let mut input = None;
    let mut output = None;
    let mut format = "auto".to_owned();
    let mut parser = GoFlagParser::new(args);
    while let Some(token) = parser.next() {
        let bad_flag = |message: String| usage_error(&usage, &command, Some(&message));
        match token {
            FlagToken::Flag {
                name: name @ ("t" | "type"),
                inline,
            } if target == "json" => {
                inject_type = bool_flag(inline, name).map_err(bad_flag)?;
            }
            FlagToken::Flag {
                name: name @ ("o" | "out"),
                inline,
            } => {
                output = Some(parser.value(inline, name).map_err(bad_flag)?);
            }
            FlagToken::Flag {
                name: name @ ("f" | "format"),
                inline,
            } => {
                format = parser.value(inline, name).map_err(bad_flag)?;
            }
            FlagToken::Flag {
                name: "h" | "help", ..
            } => return Err(usage_error(&usage, &command, None)),
            FlagToken::Flag { name, .. } => {
                return Err(bad_flag(format!("flag provided but not defined: -{name}")));
            }
            FlagToken::Positional(value) => {
                if input.replace(value).is_some() {
                    return Err(CliExit::fatal("expected one input document"));
                }
            }
        }
    }
    let source = input.ok_or_else(|| CliExit::fatal("empty input list"))?;
    let bytes = read_config_async(source)
        .await
        .map_err(|e| CliExit::fatal(format!("failed to load config: {e}")))?;
    let value = decode_document(bytes, source, &format)
        .map_err(|e| CliExit::fatal(format!("failed to unmarshal config: {e}")))?;
    let text = if target == "json" && (value.get("value").is_some() || value.get("type").is_some())
    {
        typed_message_json(value, inject_type)?
    } else {
        if inject_type {
            return Err(CliExit::fatal(
                "-type requires a typedMessage, not a config",
            ));
        }
        use xray_config::singbox::{to_native, to_singbox, to_xray};
        let (document, encoding) = match target {
            "singbox" | "sing-box" => (to_singbox(value)?, "json"),
            "xray" => (to_xray(value)?, "json"),
            "toml" | "yaml" | "yml" => (to_native(value)?, target),
            _ => (to_native(value)?, "json"),
        };
        let mut text = encode_document(&document, encoding)?;
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text
    };
    match output.as_deref() {
        None | Some("-") => std::io::stdout().lock().write_all(text.as_bytes())?,
        Some(path) => {
            if path == source {
                return Err(CliExit::fatal("output must not overwrite the input config"));
            }
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            options.open(path)?.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

fn typed_message_json(document: Value, inject_type: bool) -> Result<String> {
    let parsed: TypedMessageJson = serde_json::from_value(document)
        .map_err(|error| CliExit::fatal(format!("failed to unmarshal config: {error}")))?;
    let value = STANDARD
        .decode(parsed.value.as_bytes())
        .map_err(|error| CliExit::fatal(format!("failed to unmarshal config: {error}")))?;
    let message = TypedMessage {
        r#type: parsed.r#type,
        value,
    };
    let json = typed_json_with_type(&message, inject_type);
    format_json_response(&json)
}

async fn convert_pb(args: &[String]) -> Result<()> {
    let usage = format!(
        "{EXEC_NAME} convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ..."
    );
    let mut opt_file = String::new();
    let mut opt_dump = false;
    let mut opt_type = false;
    let mut unnamed = Vec::new();
    let mut parser = GoFlagParser::new(args);
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if matches!(name, "o" | "outpbfile") => {
                opt_file = parser
                    .value(inline, name)
                    .map_err(|message| usage_error(&usage, "convert pb", Some(&message)))?;
            }
            Some(FlagToken::Flag { name, inline }) if matches!(name, "d" | "debug") => {
                opt_dump = bool_flag(inline, name)
                    .map_err(|message| usage_error(&usage, "convert pb", Some(&message)))?;
            }
            Some(FlagToken::Flag { name, inline }) if matches!(name, "t" | "type") => {
                opt_type = bool_flag(inline, name)
                    .map_err(|message| usage_error(&usage, "convert pb", Some(&message)))?;
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(&usage, "convert pb", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(&usage, "convert pb", Some(&message)));
            }
            Some(FlagToken::Positional(value)) => unnamed.push(value.to_owned()),
            None => break,
        }
    }
    let _ = opt_type;

    if !opt_file.is_empty() {
        match config_format_from_name(&opt_file) {
            Some("protobuf") | None => println!("Output ProtoBuf file is  {opt_file}"),
            Some(_) => {
                return Err(CliExit::fatal(
                    "-outpbfile followed by a possible original config.",
                ));
            }
        }
    } else if !opt_dump {
        return Err(CliExit::fatal("-outpbfile not specified"));
    }
    if unnamed.is_empty() {
        return Err(CliExit::fatal("invalid config list length: 0"));
    }

    let mut formats = Vec::with_capacity(unnamed.len());
    for arg in &unnamed {
        let format = if arg == "stdin:" || arg == "-" {
            "json"
        } else {
            match config_format_from_name(arg) {
                Some(format) => format,
                None => {
                    return Err(CliExit::fatal(format!(
                        "failed to load config: Failed to get format of {arg}"
                    )));
                }
            }
        };
        formats.push(format);
    }

    let config = if formats.contains(&"protobuf") {
        if unnamed.len() != 1 {
            return Err(CliExit::fatal(
                "failed to load config: Only one protobuf config file is allowed",
            ));
        }
        let bytes = read_config_async(&unnamed[0])
            .await
            .map_err(|error| CliExit::fatal(format!("failed to load config: {error}")))?;
        decode_protobuf_config(&bytes)
            .map_err(|error| CliExit::fatal(format!("failed to load config: {error}")))?
    } else if unnamed.len() == 1 {
        let source = &unnamed[0];
        let value = decode_document(read_config_async(source).await?, source, formats[0])?;
        xray_config::singbox::parse_conversion_input(value)?
    } else {
        let sources: Vec<PathBuf> = unnamed.iter().map(PathBuf::from).collect();
        let (effective, _temps) = materialize_config_sources(&sources, "auto")
            .await
            .map_err(|error| CliExit::fatal(format!("failed to load config: {error}")))?;
        load_config_with_format(&effective, None, "auto")
            .map_err(|error| CliExit::fatal(format!("failed to load config: {error}")))?
    };

    if opt_dump {
        let mut value = serde_json::to_value(&config)?;
        prune_empty(&mut value);
        print!("{}", format_json_response(&value)?);
        return Ok(());
    }

    if !opt_file.is_empty() {
        if config.Experimental.is_some() || !config.Env.is_empty() {
            return Err(CliExit::fatal(
                "protobuf cannot represent experimental or env settings",
            ));
        }
        let bytes = encode_protobuf_config(&config)
            .map_err(|error| CliExit::fatal(format!("failed to marshal proto config: {error}")))?;
        let mut file = std::fs::File::create(&opt_file).map_err(|error| {
            CliExit::fatal(format!(
                "failed to create proto file: open {opt_file}: {}",
                io_error_text(&error)
            ))
        })?;
        file.write_all(&bytes)
            .map_err(|error| CliExit::fatal(format!("failed to write proto file: {error}")))?;
    }
    Ok(())
}

/// Drop null and empty container members, mirroring `creflect.MarshalToJson`'s
/// `ignoreNullValue` behavior for `convert pb -debug`.
fn prune_empty(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for member in map.values_mut() {
                prune_empty(member);
            }
            map.retain(|_, member| match member {
                Value::Null => false,
                Value::Array(items) => !items.is_empty(),
                Value::Object(inner) => !inner.is_empty(),
                _ => true,
            });
        }
        Value::Array(items) => {
            for item in items {
                prune_empty(item);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_utils::{OutputStream, classify_exit};
    use serde_json::json;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn prune_empty_matches_reflect_marshal_policy() {
        let mut value = json!({
            "inbounds": [],
            "outbounds": [{"tag": "direct", "settings": {}}],
            "dns": null,
            "env": {},
            "domainStrategy": "AsIs",
            "stats": {},
            "flag": false,
            "port": 0,
        });
        prune_empty(&mut value);
        assert_eq!(
            value,
            json!({
                "outbounds": [{"tag": "direct"}],
                "domainStrategy": "AsIs",
                "flag": false,
                "port": 0,
            })
        );
    }

    #[tokio::test]
    async fn convert_pb_requires_output_or_debug() {
        let err = cmd_convert(&strings(&["pb", "x.json"])).await.unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 1);
        assert_eq!(stream, OutputStream::Stderr);
        assert_eq!(message.unwrap(), "-outpbfile not specified");
    }

    #[tokio::test]
    async fn convert_pb_rejects_unknown_extension_and_multiple_protobuf() {
        let err = cmd_convert(&strings(&["pb", "-o", "out.json", "x.json"]))
            .await
            .unwrap_err();
        let (code, _, message) = classify_exit(&err);
        assert_eq!(code, 1);
        assert_eq!(
            message.unwrap(),
            "-outpbfile followed by a possible original config."
        );

        let err = cmd_convert(&strings(&["pb", "--debug", "a.pb", "b.pb"]))
            .await
            .unwrap_err();
        let (_, _, message) = classify_exit(&err);
        assert_eq!(
            message.unwrap(),
            "failed to load config: Only one protobuf config file is allowed"
        );

        let err = cmd_convert(&strings(&["pb", "--debug", "noextension"]))
            .await
            .unwrap_err();
        let (_, _, message) = classify_exit(&err);
        assert_eq!(
            message.unwrap(),
            "failed to load config: Failed to get format of noextension"
        );
    }

    #[tokio::test]
    async fn convert_json_requires_input_and_rejects_bad_typed_message() {
        let err = cmd_convert(&strings(&["json"])).await.unwrap_err();
        let (code, _, message) = classify_exit(&err);
        assert_eq!(code, 1);
        assert_eq!(message.unwrap(), "empty input list");

        let dir = std::env::temp_dir();
        let path = dir.join(format!("xray-rs-tmsg-bad-{}.json", std::process::id()));
        std::fs::write(&path, b"{\"value\":\"!!!\"}").unwrap();
        let err = cmd_convert(&strings(&["json", path.to_str().unwrap()]))
            .await
            .unwrap_err();
        let (_, _, message) = classify_exit(&err);
        assert!(message.unwrap().starts_with("failed to unmarshal config: "));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn convert_pb_roundtrip_to_file_and_back_to_debug() {
        let dir = std::env::temp_dir();
        let config_path = dir.join(format!("xray-rs-conv-cfg-{}.json", std::process::id()));
        let pb_path = dir.join(format!("xray-rs-conv-pb-{}.pb", std::process::id()));
        let mut file = std::fs::File::create(&config_path).unwrap();
        file.write_all(b"{}").unwrap();
        drop(file);

        cmd_convert(&strings(&[
            "pb",
            "-o",
            pb_path.to_str().unwrap(),
            config_path.to_str().unwrap(),
        ]))
        .await
        .unwrap();
        assert!(!std::fs::read(&pb_path).unwrap().is_empty());

        cmd_convert(&strings(&["pb", "-debug", pb_path.to_str().unwrap()]))
            .await
            .unwrap();

        let _ = std::fs::remove_file(&config_path);
        let _ = std::fs::remove_file(&pb_path);
    }
}
