//! `xray-rs run` (also the default command and Go v4-compatible invocation).

use anyhow::Result;
use serde::Serialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use xray_app::Instance;
use xray_common::log::{FormatTimestamp, Handler, Message, RegisterHandler, Severity};
use xray_config::{Config, loader::load_config_with_format};

use crate::cmd_utils::{
    CliExit, FlagToken, GoFlagParser, bool_flag, is_remote_config_source,
    materialize_config_sources, print_version, usage_error,
};

#[derive(Debug, Default)]
struct RunOptions {
    configs: Vec<PathBuf>,
    confdir: Option<PathBuf>,
    test: bool,
    dump: bool,
    format: String,
}

const RUN_USAGE: &str = "xray-rs run [-c config.json] [-confdir dir]";

fn parse_run(args: &[String]) -> Result<RunOptions, anyhow::Error> {
    let mut options = RunOptions {
        format: "auto".to_owned(),
        ..Default::default()
    };
    let mut parser = GoFlagParser::new(args);
    loop {
        match parser.next() {
            Some(FlagToken::Flag { name, inline }) if matches!(name, "c" | "config") => {
                let value = match parser.value(inline, name) {
                    Ok(value) => value,
                    Err(message) => return Err(usage_error(RUN_USAGE, "run", Some(&message))),
                };
                options.configs.push(PathBuf::from(value));
            }
            Some(FlagToken::Flag { name, inline }) if name == "confdir" => {
                let value = match parser.value(inline, name) {
                    Ok(value) => value,
                    Err(message) => return Err(usage_error(RUN_USAGE, "run", Some(&message))),
                };
                options.confdir = Some(PathBuf::from(value));
            }
            Some(FlagToken::Flag { name, inline }) if name == "test" => {
                options.test = match bool_flag(inline, name) {
                    Ok(value) => value,
                    Err(message) => return Err(usage_error(RUN_USAGE, "run", Some(&message))),
                };
            }
            Some(FlagToken::Flag { name, inline }) if name == "dump" => {
                options.dump = match bool_flag(inline, name) {
                    Ok(value) => value,
                    Err(message) => return Err(usage_error(RUN_USAGE, "run", Some(&message))),
                };
            }
            Some(FlagToken::Flag { name, inline }) if name == "format" => {
                options.format = match parser.value(inline, name) {
                    Ok(value) => value,
                    Err(message) => return Err(usage_error(RUN_USAGE, "run", Some(&message))),
                };
            }
            Some(FlagToken::Flag {
                name: "h" | "help", ..
            }) => {
                return Err(usage_error(RUN_USAGE, "run", None));
            }
            Some(FlagToken::Flag { name, .. }) => {
                let message = format!("flag provided but not defined: -{name}");
                return Err(usage_error(RUN_USAGE, "run", Some(&message)));
            }
            Some(FlagToken::Positional(_)) | None => break,
        }
    }
    Ok(options)
}

fn env_dir(alt_name: &str, dotted_name: &str) -> Option<PathBuf> {
    std::env::var_os(dotted_name)
        .or_else(|| std::env::var_os(alt_name))
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn file_exists(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

fn dir_exists(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.is_dir()
}

/// Extension filter matching Go's `getRegepxByFormat` regex.
fn format_matches(name: &str, format: &str) -> bool {
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    match format.to_ascii_lowercase().as_str() {
        "json" => matches!(extension, "json" | "jsonc"),
        "toml" => extension == "toml",
        "yaml" | "yml" => matches!(extension, "yaml" | "yml"),
        _ => matches!(extension, "json" | "jsonc" | "toml" | "yaml" | "yml"),
    }
}

fn normalize_format(format: &str) -> &'static str {
    match format.to_ascii_lowercase().as_str() {
        "json" | "jsonc" => "json",
        "yaml" | "yml" => "yaml",
        "toml" => "toml",
        "protobuf" | "pb" => "protobuf",
        _ => "auto",
    }
}

/// Go's `confloader.readConfigFile` rejects regular local config files with
/// unsupported extensions when the command is `run`.
fn validate_run_config_extensions(files: &[PathBuf]) -> Result<(), String> {
    for path in files {
        let text = path.to_string_lossy();
        if text == "stdin:" || text == "-" || is_remote_config_source(&text) {
            continue;
        }
        let Ok(metadata) = std::fs::metadata(path) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        let extension = text
            .rsplit_once('.')
            .map(|(_, extension)| extension.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(
            extension.as_str(),
            "jsonc" | "json" | "yml" | "yaml" | "toml" | "pb" | "protobuf"
        ) {
            return Err(format!(
                "unsupported config file extension: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn log_stderr(message: &str) {
    eprintln!("{} {}", FormatTimestamp(), message);
}

fn read_conf_dir(dir: &Path, format: &str, files: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|error| format!("{dir:?}: {error}"))?;
    let mut matched = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("{dir:?}: {error}"))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if format_matches(&name, format) {
            matched.push(entry.path());
        }
    }
    matched.sort();
    files.extend(matched);
    Ok(())
}

/// Resolve config paths exactly like `getConfigFilePath(verbose)`.
fn discover_config_files(
    options: &RunOptions,
    verbose: bool,
) -> Result<(Vec<PathBuf>, &'static str), String> {
    let format = normalize_format(&options.format);
    let mut files = options.configs.clone();

    let mut confdir_used = false;
    if let Some(dir) = &options.confdir
        && dir_exists(dir)
    {
        if verbose {
            log_stderr(&format!("Using confdir from arg: {}", dir.display()));
        }
        read_conf_dir(dir, &options.format, &mut files)?;
        confdir_used = true;
    }
    if !confdir_used
        && let Some(dir) = env_dir("XRAY_LOCATION_CONFDIR", "xray.location.confdir")
        && dir_exists(&dir)
    {
        if verbose {
            log_stderr(&format!("Using confdir from env: {}", dir.display()));
        }
        read_conf_dir(&dir, &options.format, &mut files)?;
    }

    if files.is_empty() {
        if let Ok(working_dir) = std::env::current_dir() {
            for suffix in [".json", ".jsonc", ".toml", ".yaml", ".yml"] {
                let config_file = working_dir.join(format!("config{suffix}"));
                if file_exists(&config_file) {
                    if verbose {
                        log_stderr(&format!("Using default config:  {}", config_file.display()));
                    }
                    files.push(config_file);
                    return Ok((files, format));
                }
            }
        }
        let config_path = env_dir("XRAY_LOCATION_CONFIG", "xray.location.config")
            .map(|dir| dir.join("config.json"))
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|dir| dir.join("config.json")))
            });
        if let Some(config_file) = config_path
            && file_exists(&config_file)
        {
            if verbose {
                log_stderr(&format!(
                    "Using config from env:  {}",
                    config_file.display()
                ));
            }
            files.push(config_file);
            return Ok((files, format));
        }
        if verbose {
            log_stderr("Using config from STDIN");
        }
        files.push(PathBuf::from("stdin:"));
    }
    Ok((files, format))
}

async fn load_run_config(options: &RunOptions, verbose: bool) -> Result<Config, String> {
    let (files, format) = discover_config_files(options, verbose)?;
    let label = files
        .iter()
        .map(|path| path.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let loaded = async {
        validate_run_config_extensions(&files)?;
        let (paths, _temps) = materialize_config_sources(&files, format).await?;
        load_config_with_format(&paths, None, format).map_err(|error| error.to_string())
    }
    .await;
    loaded.map_err(|error| format!("failed to load config files: [{label}]: {error}"))
}

async fn dump_config(options: &RunOptions) -> Result<String> {
    let config = load_run_config(options, false)
        .await
        .map_err(|error| CliExit::stdout(23, error))?;
    let value =
        serde_json::to_value(&config).map_err(|error| CliExit::stdout(23, error.to_string()))?;
    let mut buffer = Vec::new();
    let formatter = serde_json::ser::PrettyFormatter::with_indent(b"    ");
    let mut serializer = serde_json::Serializer::with_formatter(&mut buffer, formatter);
    value
        .serialize(&mut serializer)
        .map_err(|error| CliExit::stdout(23, error.to_string()))?;
    buffer.push(b'\n');
    String::from_utf8(buffer).map_err(|error| CliExit::stdout(23, error.to_string()))
}

/// Minimal port of `clog.ReplaceWithSeverityLogger(clog.Severity_Warning)`.
struct WarningSeverityLogger;

impl Handler for WarningSeverityLogger {
    fn Handle(&self, msg: &dyn Message) {
        let text = msg.String();
        if text.starts_with("[Info] ") || text.starts_with("[Debug] ") {
            return;
        }
        println!("{} {text}", FormatTimestamp());
    }

    fn Severity(&self) -> Severity {
        Severity::Warning
    }
}

fn install_warning_logger() {
    RegisterHandler(Arc::new(WarningSeverityLogger));
}

pub async fn cmd_run(args: &[String]) -> Result<()> {
    let options = parse_run(args)?;
    xray_app::log::InitTracingBridge();

    if options.dump {
        install_warning_logger();
        let output = dump_config(&options).await?;
        print!("{output}");
        return Ok(());
    }

    print_version();
    let config = load_run_config(&options, true)
        .await
        .map_err(|error| CliExit::stdout(23, format!("Failed to start: {error}")))?;

    if options.test {
        Instance::validate(&config)
            .map_err(|error| CliExit::stdout(23, format!("Failed to start: {error}")))?;
        println!("Configuration OK.");
        return Ok(());
    }

    let instance = Instance::New(config)
        .await
        .map_err(|error| CliExit::stdout(255, format!("Failed to start: {error}")))?;
    wait_for_shutdown_signal_after_reclaim()
        .await
        .map_err(|error| CliExit::fatal(format!("failed to install signal handler: {error}")))?;
    instance.Close().await;
    Ok(())
}

/// Return one-time startup heap fragmentation and clean startup-only code pages
/// (config/protobuf/geodata parsers and optional unused shared libs) to the OS
/// after `Instance::New` and signal handlers are initialized.
fn reclaim_startup_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(exe) = std::fs::read_link("/proc/self/exe") else {
            return;
        };
        let Some(exe) = exe.to_str() else {
            return;
        };
        let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
            return;
        };
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else {
                continue;
            };
            let Some(perms) = parts.next() else {
                continue;
            };
            let Some(offset_hex) = parts.next() else {
                continue;
            };
            let _dev = parts.next();
            let _inode = parts.next();
            let Some(path) = parts.next() else {
                continue;
            };
            let target_file = path == exe
                || path.ends_with("/libm.so.6")
                || path.ends_with("/libgcc_s.so.1");
            if !target_file {
                continue;
            }
            // Only detach clean file-backed executable (.text) and initial read-only
            // (offset == 0: ELF headers/.rodata) mappings. Never touch GNU_RELRO
            // (offset > 0, Private_Dirty) or writable data segments.
            let is_clean_code = perms == "r-xp";
            let is_initial_ro = perms == "r--p" && offset_hex.bytes().all(|b| b == b'0');
            if !is_clean_code && !is_initial_ro {
                continue;
            }
            let Some((start_hex, end_hex)) = range.split_once('-') else {
                continue;
            };
            let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start_hex, 16),
                usize::from_str_radix(end_hex, 16),
            ) else {
                continue;
            };
            if end > start {
                unsafe {
                    libc::madvise(start as *mut libc::c_void, end - start, libc::MADV_DONTNEED);
                }
            }
        }
    }
}

async fn wait_for_shutdown_signal_after_reclaim() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        reclaim_startup_memory();
        tokio::select! {
            _ = interrupt.recv() => Ok(()),
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        reclaim_startup_memory();
        tokio::signal::ctrl_c().await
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
    fn run_flag_parsing_matches_go() {
        let options = parse_run(&strings(&[
            "-c",
            "a.json",
            "--config=b.json",
            "-confdir",
            "conf",
            "-test",
            "-dump=false",
            "-format",
            "yaml",
        ]))
        .unwrap();
        assert_eq!(
            options.configs,
            vec![PathBuf::from("a.json"), PathBuf::from("b.json")]
        );
        assert_eq!(options.confdir, Some(PathBuf::from("conf")));
        assert!(options.test);
        assert!(!options.dump);
        assert_eq!(options.format, "yaml");
    }

    #[test]
    fn run_bad_flags_are_exit_two_stderr() {
        let err = parse_run(&strings(&["-bogus"])).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert_eq!(
            message.unwrap(),
            "flag provided but not defined: -bogus\nusage: xray-rs run [-c config.json] [-confdir dir]\nRun 'xray-rs help run' for details."
        );
        let err = parse_run(&strings(&["-h"])).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert!(!message.unwrap().contains("flag provided"));
    }

    #[test]
    fn format_matching_follows_upstream_regexes() {
        assert!(format_matches("a.json", "json"));
        assert!(format_matches("a.jsonc", "json"));
        assert!(!format_matches(".json", "json"));
        assert!(!format_matches("a.yaml", "json"));
        assert!(format_matches("a.toml", "toml"));
        assert!(format_matches("a.yaml", "yaml"));
        assert!(format_matches("a.yml", "yml"));
        assert!(!format_matches("a.JSON", "auto"));
        assert!(format_matches("a.toml", "auto"));
        assert!(!format_matches("noext", "auto"));
    }

    #[test]
    fn format_normalization_matches_get_format_by_extension() {
        assert_eq!(normalize_format("json"), "json");
        assert_eq!(normalize_format("jsonc"), "json");
        assert_eq!(normalize_format("yaml"), "yaml");
        assert_eq!(normalize_format("yml"), "yaml");
        assert_eq!(normalize_format("toml"), "toml");
        assert_eq!(normalize_format("protobuf"), "protobuf");
        assert_eq!(normalize_format("pb"), "protobuf");
        assert_eq!(normalize_format("PB"), "protobuf");
        assert_eq!(normalize_format("auto"), "auto");
        assert_eq!(normalize_format("something-else"), "auto");
    }

    #[tokio::test]
    async fn dump_missing_config_exits_23_on_stdout() {
        let options = RunOptions {
            configs: vec![PathBuf::from("/definitely/missing/config.json")],
            format: "auto".into(),
            ..Default::default()
        };
        let err = dump_config(&options).await.unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 23);
        assert_eq!(stream, OutputStream::Stdout);
        assert!(message.unwrap().contains("missing/config.json"));
    }

    #[tokio::test]
    async fn load_failure_is_mapped_by_caller_to_exit_23() {
        let options = RunOptions {
            configs: vec![PathBuf::from("/definitely/missing/config.json")],
            format: "auto".into(),
            ..Default::default()
        };
        let error = load_run_config(&options, false).await.unwrap_err();
        assert!(error.starts_with("failed to load config files: ["));
        let err = CliExit::stdout(23, format!("Failed to start: {error}"));
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 23);
        assert_eq!(stream, OutputStream::Stdout);
        assert!(message.unwrap().starts_with("Failed to start: "));
    }

    #[test]
    fn run_config_extension_validation_matches_confloader() {
        let dir = std::env::temp_dir();
        let ok = dir.join(format!("xray-rs-ext-{}.json", std::process::id()));
        let bad = dir.join(format!("xray-rs-ext-{}.lua", std::process::id()));
        std::fs::write(&ok, b"{}").unwrap();
        std::fs::write(&bad, b"{}").unwrap();
        assert!(validate_run_config_extensions(std::slice::from_ref(&ok)).is_ok());
        assert!(validate_run_config_extensions(&[PathBuf::from("stdin:")]).is_ok());
        assert!(validate_run_config_extensions(&[PathBuf::from("http://x/config.txt")]).is_ok());
        let error = validate_run_config_extensions(std::slice::from_ref(&bad)).unwrap_err();
        assert_eq!(
            error,
            format!("unsupported config file extension: {}", bad.display())
        );
        let _ = std::fs::remove_file(&ok);
        let _ = std::fs::remove_file(&bad);
    }

    #[test]
    fn run_config_commands_probe() {
        if std::env::var("XRAY_TEST_CONFIG_COMMAND").as_deref() != Ok("1") {
            return;
        }
        let mut args: Vec<String> = std::env::args().skip(1).collect();
        if let Some(position) = args.iter().position(|arg| arg == "--") {
            args = args[position + 1..].to_vec();
        } else {
            args.clear();
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = runtime.block_on(crate::dispatch(crate::normalize_args(args)));
        match result {
            Ok(()) => std::process::exit(0),
            Err(error) => {
                let (code, stream, message) = classify_exit(&error);
                if let Some(message) = message {
                    match stream {
                        OutputStream::Stdout => println!("{message}"),
                        OutputStream::Stderr => eprintln!("{message}"),
                    }
                }
                std::process::exit(code);
            }
        }
    }

    #[test]
    fn run_config_commands_match_upstream() {
        let dir = std::env::temp_dir().join(format!("xray-rs-run-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.yaml");
        let script = dir.join("config.lua");
        let binary = dir.join("config.pb");
        let message = dir.join("user.tmsg");
        std::fs::write(&config, b"{}").unwrap();
        std::fs::write(&script, b"{}").unwrap();
        std::fs::write(&binary, b"").unwrap();
        std::fs::write(
            &message,
            b"{\"type\":\"xray.app.dispatcher.Config\",\"value\":\"\"}",
        )
        .unwrap();

        let config_s = config.to_str().unwrap().to_owned();
        let script_s = script.to_str().unwrap().to_owned();
        let binary_s = binary.to_str().unwrap().to_owned();
        let message_s = message.to_str().unwrap().to_owned();

        let cases: Vec<(&str, Vec<String>, i32, bool)> = vec![
            (
                "format override",
                vec!["run", "-test", "-format", "json", "-c", &config_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                false,
            ),
            (
                "invalid extension",
                vec!["run", "-test", "-format", "json", "-c", &script_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                23,
                false,
            ),
            (
                "default command",
                vec!["-test", "-format", "json", "-c", &script_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                23,
                false,
            ),
            (
                "protobuf config",
                vec!["run", "-test", "-c", &binary_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                false,
            ),
            (
                "protobuf error",
                vec!["run", "-test", "-format", "protobuf", "-c", &script_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                23,
                false,
            ),
            (
                "merged source",
                vec![
                    "run", "-test", "-format", "json", "-c", &config_s, "-c", &script_s,
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
                23,
                false,
            ),
            (
                "dump",
                vec!["run", "-dump", "-c", &config_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                false,
            ),
            (
                "stdin pipe",
                vec!["run", "-test", "-c", "stdin:"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                false,
            ),
            (
                "stdin file",
                vec!["run", "-test", "-c", "stdin:"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                true,
            ),
            (
                "convert json",
                vec!["convert", "json", &message_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                false,
            ),
            (
                "convert pb",
                vec!["convert", "pb", "-debug", &config_s]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                false,
            ),
            (
                "convert pb stdin",
                vec!["convert", "pb", "-debug", "stdin:"]
                    .into_iter()
                    .map(str::to_owned)
                    .collect(),
                0,
                true,
            ),
        ];

        let exe = std::env::current_exe().unwrap();
        for (name, args, want_code, stdin_file) in cases {
            let mut command = std::process::Command::new(&exe);
            command
                .arg("run_config_commands_probe")
                .arg("--nocapture")
                .arg("--")
                .args(&args)
                .env("XRAY_TEST_CONFIG_COMMAND", "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let output = if stdin_file {
                command.stdin(std::process::Stdio::from(
                    std::fs::File::open(&script).unwrap(),
                ));
                command.output().unwrap()
            } else {
                command.stdin(std::process::Stdio::piped());
                let mut child = command.spawn().unwrap();
                use std::io::Write as _;
                child.stdin.take().unwrap().write_all(b"{}").unwrap();
                child.wait_with_output().unwrap()
            };
            let code = output.status.code().unwrap_or(-1);
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                code, want_code,
                "case {name} exited with {code}, want {want_code}:\n{combined}"
            );
            if want_code == 23 {
                assert!(
                    combined.contains("failed to load config files"),
                    "case {name} missing config error:\n{combined}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn warning_logger_filters_info_and_debug() {
        use xray_common::log::GeneralMessage;
        // The logger's filter checks the rendered prefix; verify the messages used by
        // the loader obey the expected format.
        let info = GeneralMessage {
            Severity: Severity::Info,
            Content: "hello".into(),
        };
        assert!(info.String().starts_with("[Info] "));
        let warning = GeneralMessage {
            Severity: Severity::Warning,
            Content: "hello".into(),
        };
        assert!(warning.String().starts_with("[Warning] "));
    }
}
