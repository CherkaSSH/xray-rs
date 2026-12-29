#[cfg(feature = "commander")]
mod cmd_api;
#[cfg(feature = "extra-formats")]
mod cmd_convert;
#[cfg(feature = "extra-cli")]
mod cmd_keygen;
mod cmd_run;
mod cmd_utils;

use anyhow::Result;
use cmd_utils::{CliExit, EXEC_NAME, OutputStream, classify_exit, unknown_command};

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn tune_allocator() {
    // Limit glibc malloc arenas and trim thresholds so multi-threaded async
    // workloads do not retain fragmented buffers across 16+ per-thread arenas.
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 2);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 64 * 1024);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 * 1024);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn tune_allocator() {}

fn main() {
    tune_allocator();
    let args = normalize_args(std::env::args().skip(1).collect());
    if let Err(error) = dispatch_sync_or_async(args) {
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

fn dispatch_sync_or_async(args: Vec<String>) -> Result<()> {
    let first = args.first().map(String::as_str).unwrap_or("run");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    match first {
        // Purely synchronous commands: run directly without spawning a Tokio runtime.
        "version" => cmd_utils::cmd_version(rest),
        "uuid" => cmd_utils::cmd_uuid(rest),
        "x25519" => cmd_utils::cmd_x25519(rest),
        "wg" => cmd_utils::cmd_wg(rest),
        #[cfg(feature = "extra-cli")]
        "mlkem768" => cmd_keygen::cmd_mlkem768(rest),
        #[cfg(feature = "extra-cli")]
        "vlessenc" => cmd_keygen::cmd_vlessenc(rest),
        #[cfg(feature = "extra-cli")]
        "mldsa65" => cmd_keygen::cmd_mldsa65(rest),
        "base64" => cmd_utils::cmd_base64(rest),
        "help" => help(rest),
        // One-shot async CLI commands only need a single-threaded runtime.
        #[cfg(any(feature = "extra-formats", feature = "extra-cli", feature = "commander"))]
        "convert" | "tls" | "api" => {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(dispatch(args))
        }
        // Long-running server uses current_thread in low-mem/router mode (or 1-core CPUs)
        // and multi-threaded with 1 MiB stacks otherwise.
        "run" => {
            let use_single_thread = cfg!(feature = "low-mem")
                || std::thread::available_parallelism().is_ok_and(|n| n.get() <= 1);
            let rt = if use_single_thread {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
            } else {
                tokio::runtime::Builder::new_multi_thread()
                    .thread_stack_size(1024 * 1024)
                    .enable_all()
                    .build()?
            };
            rt.block_on(dispatch(args))
        }
        other => Err(unknown_command(other, "")),
    }
}

/// Mirror Go's `getArgsV4Compatible`: no args runs `run`; leading flags are
/// inspected only for `-version`/`-help` before falling back to `run`.
fn normalize_args(args: Vec<String>) -> Vec<String> {
    let Some(first) = args.first() else {
        return vec!["run".into()];
    };
    if !first.starts_with('-') {
        return args;
    }
    let mut version = false;
    for arg in &args {
        if arg == "-h" || arg == "--help" || arg == "-help" {
            return vec!["help".into()];
        }
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') {
            break;
        }
        let body = arg.trim_start_matches('-');
        let (name, inline) = match body.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (body, None),
        };
        if name == "version" {
            match inline {
                None => version = true,
                Some(value) => match value.to_ascii_lowercase().as_str() {
                    "true" | "1" | "t" => version = true,
                    "false" | "0" | "f" => version = false,
                    _ => break,
                },
            }
            continue;
        }
        break;
    }
    if version {
        return vec!["version".into()];
    }
    let mut normalized = Vec::with_capacity(args.len() + 1);
    normalized.push("run".into());
    normalized.extend(args);
    normalized
}

async fn dispatch(args: Vec<String>) -> Result<()> {
    let Some(first) = args.first() else {
        return cmd_run::cmd_run(&[]).await;
    };
    let rest = &args[1..];
    match first.as_str() {
        "run" => cmd_run::cmd_run(rest).await,
        "version" => cmd_utils::cmd_version(rest),
        "uuid" => cmd_utils::cmd_uuid(rest),
        "x25519" => cmd_utils::cmd_x25519(rest),
        "wg" => cmd_utils::cmd_wg(rest),
        #[cfg(feature = "extra-cli")]
        "mlkem768" => cmd_keygen::cmd_mlkem768(rest),
        #[cfg(feature = "extra-cli")]
        "vlessenc" => cmd_keygen::cmd_vlessenc(rest),
        #[cfg(feature = "extra-cli")]
        "mldsa65" => cmd_keygen::cmd_mldsa65(rest),
        "base64" => cmd_utils::cmd_base64(rest),
        #[cfg(feature = "extra-formats")]
        "convert" => cmd_convert::cmd_convert(rest).await,
        #[cfg(feature = "extra-cli")]
        "tls" => cmd_utils::cmd_tls(rest).await,
        #[cfg(feature = "commander")]
        "api" => cmd_api::cmd_api(rest).await,
        "help" => help(rest),
        other => Err(unknown_command(other, "")),
    }
}

#[derive(Debug)]
struct CmdHelp {
    name: &'static str,
    usage: &'static str,
    short: &'static str,
    long: &'static str,
    children: &'static [CmdHelp],
}

const ROOT_USAGE: &str = "{{.Exec}}";
const ROOT_LONG: &str = "Xray is a platform for building proxies.";

const TOP_COMMANDS: &[CmdHelp] = &[
    CmdHelp {
        name: "run",
        usage: "{{.Exec}} run [-c config.json] [-confdir dir]",
        short: "Run Xray with config, the default command",
        long: "\nRun Xray with config, the default command.\n\nThe -config=file, -c=file flags set the config files for\nXray. Multiple assign is accepted.\n\nThe -confdir=dir flag sets a dir with multiple json config\n\nThe -format=json flag sets the format of config files.\nDefault \"auto\".\n\nThe -test flag tells Xray to test config files only,\nwithout launching the server.\n\nThe -dump flag tells Xray to print the merged config.\n\t",
        children: &[],
    },
    CmdHelp {
        name: "version",
        usage: "{{.Exec}} version",
        short: "Show current version of Xray",
        long: "Version prints the build information for Xray executables.\n\t",
        children: &[],
    },
    CmdHelp {
        name: "api",
        usage: "{{.Exec}} api",
        short: "Call an API in an Xray process",
        long: "{{.Exec}} {{.LongName}} provides tools to manipulate Xray via its API.\n",
        children: &[
            CmdHelp {
                name: "restartlogger",
                usage: "{{.Exec}} api restartlogger [--server=127.0.0.1:8080]",
                short: "Restart the logger",
                long: "\nRestart the logger of Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080\n",
                children: &[],
            },
            CmdHelp {
                name: "stats",
                usage: "{{.Exec}} api stats [--server=127.0.0.1:8080] [-name '']",
                short: "Retrieve statistics",
                long: "\nRetrieve the statistics from Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-name\n\t\tName of the counter.\n\n\t-reset\n\t\tReset the counter after fetching their values. Default false\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -name \"inbound>>>statin>>>traffic>>>downlink\"\n",
                children: &[],
            },
            CmdHelp {
                name: "statsquery",
                usage: "{{.Exec}} api statsquery [--server=127.0.0.1:8080] [-pattern '']",
                short: "Query statistics",
                long: "\nQuery statistics from Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-pattern\n\t\tFilter pattern for the statistics query.\n\n\t-reset\n\t\tReset the counter after fetching their values. Default false\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -pattern \"counter_\"\n",
                children: &[],
            },
            CmdHelp {
                name: "statssys",
                usage: "{{.Exec}} api statssys [--server=127.0.0.1:8080]",
                short: "Retrieve system statistics",
                long: "\nRetrieve system statistics from Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080\n",
                children: &[],
            },
            CmdHelp {
                name: "bi",
                usage: "{{.Exec}} api bi [--server=127.0.0.1:8080] [balancer]...",
                short: "Retrieve balancer information",
                long: "\nRetrieve information of specified balancers, including health, strategy and selecting.\nIf no balancer tag specified, information for all balancers is returned.\n\n> Ensure that \"RoutingService\" is enabled under \"config.api.services\" in the server configuration.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n    {{.Exec}} {{.LongName}} --server=127.0.0.1:8080 balancer1 balancer2\n",
                children: &[],
            },
            CmdHelp {
                name: "bo",
                usage: "{{.Exec}} api bo [--server=127.0.0.1:8080] <-b balancer> outboundTag <-r>",
                short: "Override balancer",
                long: "\nOverride the selection target of a balancer.\n\n> Ensure that the \"RoutingService\" is properly configured under \"config.api.services\" in the server configuration.\n\nOnce the balancer's selection is overridden:\n\n- The balancer's selection result will always be outboundTag\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-r, -remove\n\t\tRemove the existing override.\n\nExample:\n\n    {{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -b balancer tag\n    {{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -b balancer -r\n",
                children: &[],
            },
            CmdHelp {
                name: "adi",
                usage: "{{.Exec}} api adi [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
                short: "Add inbounds",
                long: "\nAdd inbounds to Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 c1.json c2.json\n",
                children: &[],
            },
            CmdHelp {
                name: "ado",
                usage: "{{.Exec}} api ado [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
                short: "Add outbounds",
                long: "\nAdd outbounds to Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 c1.json c2.json\n",
                children: &[],
            },
            CmdHelp {
                name: "rmi",
                usage: "{{.Exec}} api rmi [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]...",
                short: "Remove inbounds",
                long: "\nRemove inbounds from Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 c1.json \"tag name\"\n",
                children: &[],
            },
            CmdHelp {
                name: "rmo",
                usage: "{{.Exec}} api rmo [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]...",
                short: "Remove outbounds",
                long: "\nRemove outbounds from Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 c1.json \"tag name\"\n",
                children: &[],
            },
            CmdHelp {
                name: "lsi",
                usage: "{{.Exec}} api lsi [--server=127.0.0.1:8080] [--isOnlyTags=true]",
                short: "List inbounds",
                long: "\nList inbounds in Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080\n",
                children: &[],
            },
            CmdHelp {
                name: "lso",
                usage: "{{.Exec}} api lso [--server=127.0.0.1:8080]",
                short: "List outbounds",
                long: "\nList outbounds in Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080\n",
                children: &[],
            },
            CmdHelp {
                name: "adu",
                usage: "{{.Exec}} api adu [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
                short: "Add users to inbounds",
                long: "\nAdd users to inbounds.\nArguments:\n\t-s, -server\n\t\tThe API server address. Default 127.0.0.1:8080\n\t-t, -timeout\n\t\tTimeout seconds to call API. Default 3\nExample:\n    {{.Exec}} {{.LongName}} --server=127.0.0.1:8080  c1.json c2.json\n",
                children: &[],
            },
            CmdHelp {
                name: "rmu",
                usage: "{{.Exec}} api rmu [--server=127.0.0.1:8080] -tag=tag <email1> [email2]...",
                short: "Remove users from inbounds",
                long: "\nRemove users from inbounds.\nArguments:\n\t-s, -server\n\t\tThe API server address. Default 127.0.0.1:8080\n\t-t, -timeout\n\t\tTimeout seconds to call API. Default 3\n\t-tag\n\t\tInbound tag\nExample:\n    {{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -tag=\"vless-in\" \"xray@love.com\" ...\n",
                children: &[],
            },
            CmdHelp {
                name: "inbounduser",
                usage: "{{.Exec}} api inbounduser [--server=127.0.0.1:8080] -tag=tag [-email=email]",
                short: "Retrieve inbound user(s)",
                long: "\nGet User info from an inbound.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-tag\n\t    Inbound tag\n\n\t-email\n\t\tThe user's email address. If not provided, all users will be retrieved.\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -tag=\"tag name\"\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -tag=\"tag name\" -email=\"xray@love.com\"\n",
                children: &[],
            },
            CmdHelp {
                name: "inboundusercount",
                usage: "{{.Exec}} api inboundusercount [--server=127.0.0.1:8080] -tag=tag",
                short: "Retrieve inbound user count",
                long: "\nRetrieve the user count for a specified inbound tag.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-tag\n\t\tInbound tag\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -tag=\"tag name\"\n",
                children: &[],
            },
            CmdHelp {
                name: "adrules",
                usage: "{{.Exec}} api adrules [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
                short: "Add routing rules",
                long: "\nAdd routing rules to Xray.\n\nArguments:\n\t<c1.json> [c2.json]...\n\t\tThe configs with the rules to be added. Must be in the xray config format and must have the \"routing\" field\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout seconds to call API. Default 3\n\n\t-append\n\t\tAppend to the existing configuration instead of replacing it. Default false\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 c1.json c2.json\n",
                children: &[],
            },
            CmdHelp {
                name: "rmrules",
                usage: "{{.Exec}} api rmrules [--server=127.0.0.1:8080] [ruleTag]...",
                short: "Remove routing rules by ruleTag",
                long: "\nRemove routing rules by ruleTag from Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 ruleTag1 ruleTag2\n",
                children: &[],
            },
            CmdHelp {
                name: "lsrules",
                usage: "{{.Exec}} api lsrules [--server=127.0.0.1:8080]",
                short: "List routing rules",
                long: "\nList routing rules in Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080\n",
                children: &[],
            },
            CmdHelp {
                name: "sib",
                usage: "{{.Exec}} api sib [--server=127.0.0.1:8080] -outbound=blocked -inbound=socks 1.2.3.4",
                short: "Block connections by source IP",
                long: "\nBlock connections by source IP address.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-outbound\n\t\tSpecifies the outbound tag.\n\n\t-inbound\n\t\tSpecifies the inbound tag.\n\n\t-ruletag\n\t\tThe ruleTag. Default sourceIpBlock\n\n\t-reset\n\t\tremove ruletag and apply new source IPs. Default false\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -outbound=blocked -inbound=socks 1.2.3.4\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -outbound=blocked -inbound=socks 1.2.3.4 -reset\n",
                children: &[],
            },
            CmdHelp {
                name: "statsonline",
                usage: "{{.Exec}} api statsonline [--server=127.0.0.1:8080] [-email '']",
                short: "Retrieve the online session count for a user",
                long: "\nRetrieve the current number of active sessions for a user from Xray.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-email\n\t\tThe user's email address.\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -email \"xray@love.com\"\n",
                children: &[],
            },
            CmdHelp {
                name: "statsonlineiplist",
                usage: "{{.Exec}} api statsonlineiplist [--server=127.0.0.1:8080] [-email '' | -all [-include-traffic] [-reset]]",
                short: "Retrieve a user's online IP addresses and access times",
                long: "\nRetrieve the online IP addresses and corresponding access timestamps for a user from Xray.\nUse -all to retrieve all online users with their IPs and timestamps.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\n\t-email\n\t\tThe user's email address.\n\n\t-all\n\t\tRetrieve all online users with their IPs and timestamps.\n\n\t-include-traffic\n\t\tInclude traffic statistics when using -all.\n\n\t-reset\n\t\tReset traffic counters after fetching. Only with -all and -include-traffic.\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -email \"xray@love.com\"\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -all\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080 -all -include-traffic\n",
                children: &[],
            },
            CmdHelp {
                name: "statsgetallonlineusers",
                usage: "{{.Exec}} api statsgetallonlineusers [--server=127.0.0.1:8080]",
                short: "Retrieve array of all online users",
                long: "\nRetrieve array of all online users.\n\nArguments:\n\n\t-s, -server <server:port>\n\t\tThe API server address. Default 127.0.0.1:8080\n\n\t-t, -timeout <seconds>\n\t\tTimeout in seconds for calling API. Default 3\n\nExample:\n\n\t{{.Exec}} {{.LongName}} --server=127.0.0.1:8080\"\n",
                children: &[],
            },
        ],
    },
    CmdHelp {
        name: "base64",
        usage: "{{.Exec}} base64",
        short: "Encode and decode Base64",
        long: "{{.Exec}} {{.LongName}} provides tools to encode and decode arbitrary bytes.",
        children: &[
            CmdHelp {
                name: "encode",
                usage: "{{.Exec}} base64 encode [-gzip] <input-file | - | stdin:>",
                short: "Encode as Base64",
                long: "\nEncode input-file as Base64 with the base64: prefix.\nPass \"-\" or \"stdin:\" to read stdin.\nUse -gzip to compress and output base64+gzip:.\n\nExamples:\n\n\t{{.Exec}} base64 encode input.bin\n\t{{.Exec}} base64 encode -gzip input.bin\n",
                children: &[],
            },
            CmdHelp {
                name: "decode",
                usage: "{{.Exec}} base64 decode [-gzip] <value | - | stdin:> [output-file]",
                short: "Decode Base64",
                long: "\nDecode a Base64 value, or pass \"-\" or \"stdin:\" to read stdin.\nWrite to output-file, or stdout if omitted.\nAccepts base64:, base64+gzip:, or no prefix; gzip is enabled by base64+gzip: or -gzip.\n\nExamples:\n\n\t{{.Exec}} base64 decode eA== out.bin\n\t{{.Exec}} base64 decode -gzip H4sIAAAAAAAC/6sAAIMW3IwBAAAA out.bin\n",
                children: &[],
            },
        ],
    },
    CmdHelp {
        name: "convert",
        usage: "{{.Exec}} convert",
        short: "Convert configs",
        long: "{{.Exec}} {{.LongName}} provides tools to convert config.\n",
        children: &[
            CmdHelp {
                name: "xray-rs",
                usage: "{{.Exec}} convert xray-rs [-format input-format] [-o output] <file | stdin:>",
                short: "Combine Xray and sing-box entries into native JSON",
                long: "Read a JSON, JSONC, YAML, TOML or protobuf config. Keep native extensions. Write JSON to stdout or -o.",
                children: &[],
            },
            CmdHelp {
                name: "xray",
                usage: "{{.Exec}} convert xray [-format input-format] [-o output] <file | stdin:>",
                short: "Export stock Xray JSON",
                long: "Convert shared settings to Xray JSON. Reject xray-rs-only protocols and AmneziaWG options.",
                children: &[],
            },
            CmdHelp {
                name: "sing-box",
                usage: "{{.Exec}} convert sing-box [-format input-format] [-o output] <file | stdin:>",
                short: "Export sing-box JSON",
                long: "Convert shared settings to sing-box JSON. The alias singbox also works.",
                children: &[],
            },
            CmdHelp {
                name: "yaml",
                usage: "{{.Exec}} convert yaml [-format input-format] [-o output] <file | stdin:>",
                short: "Export native YAML",
                long: "Write a native xray-rs config in YAML to stdout or -o.",
                children: &[],
            },
            CmdHelp {
                name: "toml",
                usage: "{{.Exec}} convert toml [-format input-format] [-o output] <file | stdin:>",
                short: "Export native TOML",
                long: "Write a native xray-rs config in TOML to stdout or -o.",
                children: &[],
            },
            CmdHelp {
                name: "pb",
                usage: "{{.Exec}} convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ...",
                short: "Convert multiple json configs to protobuf",
                long: "\nConvert multiple configs to ProtoBuf. JSON, YAML and TOML can be used.\n\nArguments:\n\n\t-o file, -outpbfile file\n\t\tWrite the ProtoBuf output (eg. mix.pb) to specified file location.\n\n\t-d, -debug\n\t\tShow mix.pb as JSON format.\n\t\tFOR DEBUGGING ONLY!\n\t\tDO NOT PASS THIS OUTPUT TO XRAY-CORE!\n\n\t-t, -type\n\t\tInject type information into debug output.\n\nExamples:\n\n    {{.Exec}} convert pb -outpbfile output.pb config.json c1.json c2.json c3.json\n    {{.Exec}} convert pb -debug mix.pb\n\t",
                children: &[],
            },
            CmdHelp {
                name: "json",
                usage: "{{.Exec}} convert json [-format input-format] [-o output] [-type] <file | stdin:>",
                short: "Convert a config or typedMessage to JSON",
                long: "\nWrite one config as native JSON, or decode a typedMessage such as:\n\n{\n  \"type\": \"xray.proxy.shadowsocks.Account\",\n  \"value\": \"CgMxMTEQBg==\"\n}\n\nUse -type to inject type information for a typedMessage.\n\nExamples:\n\n    {{.Exec}} convert json user.tmsg\n    {{.Exec}} convert json config.pb\n\t",
                children: &[],
            },
        ],
    },
    CmdHelp {
        name: "tls",
        usage: "{{.Exec}} tls",
        short: "TLS tools",
        long: "{{.Exec}} {{.LongName}} provides tools for TLS.\n",
        children: &[
            CmdHelp {
                name: "cert",
                usage: "{{.Exec}} tls cert [--ca] [--domain=example.com] [--expire=240h]",
                short: "Generate TLS certificates",
                long: "\nGenerate TLS certificates.\n\nArguments:\n\n\t-domain=domain_name \n\t\tThe domain name for the certificate.\n\n\t-name=common_name \n\t\tThe common name for the certificate.\n\n\t-org=organization \n\t\tThe organization name for the certificate.\n\n\t-ca \n\t\tWhether this certificate is a CA\n\n\t-json \n\t\tThe output of certificate to JSON\n\n\t-file \n\t\tThe certificate path to save.\n\n\t-expire \n\t\tExpire time of the certificate. Default value 3 months.\n",
                children: &[],
            },
            CmdHelp {
                name: "ping",
                usage: "{{.Exec}} tls ping [-ip <ip>] <domain>",
                short: "Ping the domain with TLS handshake",
                long: "\nPing the domain with TLS handshake.\n\nArguments:\n\n\t-ip\n\t\tThe IP address of the domain.\n",
                children: &[],
            },
            CmdHelp {
                name: "hash",
                usage: "{{.Exec}} tls hash",
                short: "Calculate TLS certificate hash.",
                long: "\n\txray tls hash --cert <cert.pem>\n\tCalculate TLS certificate hash.\n\t",
                children: &[],
            },
            CmdHelp {
                name: "ech",
                usage: "{{.Exec}} tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]",
                short: "Generate TLS-ECH certificates",
                long: "\nGenerate TLS-ECH certificates.\n\nSet serverName to your custom string: {{.Exec}} tls ech --serverName (string)\nGenerate into pem format: {{.Exec}} tls ech --pem\nRestore ECHConfigs from ECHServerKeys: {{.Exec}} tls ech -i \"ECHServerKeys (base64.StdEncoding)\"\n",
                children: &[],
            },
        ],
    },
    CmdHelp {
        name: "uuid",
        usage: "{{.Exec}} uuid [-i \"example\"]",
        short: "Generate UUIDv4 or UUIDv5 (VLESS)",
        long: "\nGenerate UUIDv4 or UUIDv5 (VLESS).\n\nUUIDv4 (random): {{.Exec}} uuid\n\nUUIDv5 (from input): {{.Exec}} uuid -i \"example\"\n",
        children: &[],
    },
    CmdHelp {
        name: "x25519",
        usage: "{{.Exec}} x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]",
        short: "Generate key pair for X25519 key exchange (REALITY, VLESS Encryption)",
        long: "\nGenerate key pair for X25519 key exchange (REALITY, VLESS Encryption).\n\nRandom: {{.Exec}} x25519\n\nFrom private key: {{.Exec}} x25519 -i \"private key (base64.RawURLEncoding)\"\nFor Std Encoding: {{.Exec}} x25519 --std-encoding\n",
        children: &[],
    },
    CmdHelp {
        name: "wg",
        usage: "{{.Exec}} wg [-i \"private key (base64.StdEncoding)\"]",
        short: "Generate key pair for X25519 key exchange (WireGuard)",
        long: "\nGenerate key pair for X25519 key exchange (WireGuard).\n\nRandom: {{.Exec}} wg\n\nFrom private key: {{.Exec}} wg -i \"private key (base64.StdEncoding)\"\n",
        children: &[],
    },
    CmdHelp {
        name: "mldsa65",
        usage: "{{.Exec}} mldsa65 [-i \"seed (base64.RawURLEncoding)\"]",
        short: "Generate key pair for ML-DSA-65 post-quantum signature (REALITY)",
        long: "\nGenerate key pair for ML-DSA-65 post-quantum signature (REALITY).\n\nRandom: {{.Exec}} mldsa65\n\nFrom seed: {{.Exec}} mldsa65 -i \"seed (base64.RawURLEncoding)\"\n",
        children: &[],
    },
    CmdHelp {
        name: "mlkem768",
        usage: "{{.Exec}} mlkem768 [-i \"seed (base64.RawURLEncoding)\"]",
        short: "Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)",
        long: "\nGenerate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption).\n\nRandom: {{.Exec}} mlkem768\n\nFrom seed: {{.Exec}} mlkem768 -i \"seed (base64.RawURLEncoding)\"\n",
        children: &[],
    },
    CmdHelp {
        name: "vlessenc",
        usage: "{{.Exec}} vlessenc",
        short: "Generate decryption/encryption json pair (VLESS Encryption)",
        long: "\nGenerate decryption/encryption json pair (VLESS Encryption).\n",
        children: &[],
    },
];

fn render_template(text: &str, long_name: &str) -> String {
    text.replace("{{.Exec}}", EXEC_NAME)
        .replace("{{.LongName}}", long_name)
}

fn render_usage(node: &CmdHelp, long_name: &str) -> String {
    let long = render_template(node.long, long_name);
    let usage = render_template(node.usage, long_name);
    let width = node
        .children
        .iter()
        .map(|child| child.name.chars().count())
        .max()
        .unwrap_or(0)
        .max(12);
    let mut out = format!(
        "{}\n\nUsage:\n\n\t{usage} <command> [arguments]\n\nThe commands are:\n",
        long.trim()
    );
    for child in node.children {
        out.push_str(&format!(
            "\n\t{:<width$} {}",
            child.name,
            child.short,
            width = width
        ));
    }
    let help_name = if long_name.is_empty() {
        String::new()
    } else {
        format!(" {long_name}")
    };
    out.push_str(&format!(
        "\n\nUse \"{EXEC_NAME} help{help_name} <command>\" for more information about a command."
    ));
    out
}

fn render_leaf(node: &CmdHelp, long_name: &str) -> String {
    let long = render_template(node.long, long_name);
    let usage = render_template(node.usage, long_name);
    format!("usage: {usage}\n\n{}", long.trim())
}

fn root_help() -> String {
    let root = CmdHelp {
        name: "",
        usage: ROOT_USAGE,
        short: "",
        long: ROOT_LONG,
        children: TOP_COMMANDS,
    };
    render_usage(&root, "")
}

/// Find a help node by command path, returning the node and its LongName.
fn find_help_node(path: &[String]) -> Option<(&'static CmdHelp, String)> {
    let mut children = TOP_COMMANDS;
    let mut node = None;
    for segment in path {
        let child = children.iter().find(|child| child.name == segment)?;
        node = Some(child);
        children = child.children;
    }
    Some((node?, path.join(" ")))
}

fn help_text(args: &[String]) -> Result<String> {
    let mut children = TOP_COMMANDS;
    let mut found: Option<&'static CmdHelp> = None;
    for (index, arg) in args.iter().enumerate() {
        match children.iter().find(|child| child.name == arg.as_str()) {
            Some(child) => {
                found = Some(child);
                children = child.children;
            }
            None => {
                let prefix = args[..index].join(" ");
                let help_success = if prefix.is_empty() {
                    format!("{EXEC_NAME} help")
                } else {
                    format!("{EXEC_NAME} help {prefix}")
                };
                return Err(CliExit::usage(format!(
                    "{EXEC_NAME} help {}: unknown help topic. Run '{help_success}'.",
                    args.join(" ")
                )));
            }
        }
    }
    let long_name = args.join(" ");
    let text = match found {
        None => root_help(),
        Some(node) if node.children.is_empty() => render_leaf(node, &long_name),
        Some(node) => render_usage(node, &long_name),
    };
    Ok(text)
}

fn help(args: &[String]) -> Result<()> {
    println!("{}", help_text(args)?);
    Ok(())
}

/// Usage/help text for a command group (`api`, `tls`, `base64`, `convert`).
pub(crate) fn group_usage_text(path: &str) -> String {
    let segments: Vec<String> = path.split_whitespace().map(str::to_owned).collect();
    match find_help_node(&segments) {
        Some((node, long_name)) => render_usage(node, &long_name),
        None => String::new(),
    }
}

/// Handle `<group> help [subcommand]` like Go's `base.Execute`.
pub(crate) fn group_help(parent: &str, rest: &[String]) -> Result<()> {
    let mut args = Vec::with_capacity(rest.len() + 1);
    args.push(parent.to_owned());
    args.extend(rest.iter().cloned());
    help(&args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn default_invocation_normalizes_to_run() {
        assert_eq!(normalize_args(strings(&[])), strings(&["run"]));
        assert_eq!(
            normalize_args(strings(&["-c", "config.json"])),
            strings(&["run", "-c", "config.json"])
        );
        assert_eq!(
            normalize_args(strings(&["-version"])),
            strings(&["version"])
        );
        assert_eq!(
            normalize_args(strings(&["--version=true"])),
            strings(&["version"])
        );
        assert_eq!(normalize_args(strings(&["-h"])), strings(&["help"]));
        assert_eq!(
            normalize_args(strings(&["-version=false", "-c", "a.json"])),
            strings(&["run", "-version=false", "-c", "a.json"])
        );
        assert_eq!(
            normalize_args(strings(&["uuid", "-i", "x"])),
            strings(&["uuid", "-i", "x"])
        );
    }

    #[test]
    fn unknown_command_is_exit_two_on_stderr() {
        let err = unknown_command("bogus", "");
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert_eq!(
            message.unwrap(),
            "xray-rs bogus: unknown command\nRun 'xray-rs help' for usage."
        );
    }

    #[test]
    fn nested_help_renders_long_descriptions() {
        let adi = help_text(&strings(&["api", "adi"])).unwrap();
        assert!(adi.starts_with(
            "usage: xray-rs api adi [--server=127.0.0.1:8080] <c1.json> [c2.json]...\n\n"
        ));
        assert!(adi.contains("Add inbounds to Xray."));
        assert!(adi.contains("xray-rs api adi --server=127.0.0.1:8080 c1.json c2.json"));
        assert!(!adi.contains("{{."));

        let cert = help_text(&strings(&["tls", "cert"])).unwrap();
        assert!(cert.starts_with(
            "usage: xray-rs tls cert [--ca] [--domain=example.com] [--expire=240h]\n\n"
        ));
        assert!(cert.contains("Generate TLS certificates."));
        assert!(cert.contains("-domain=domain_name"));

        let encode = help_text(&strings(&["base64", "encode"])).unwrap();
        assert!(encode.contains("Encode input-file as Base64 with the base64: prefix."));
        assert!(encode.contains("-gzip"));
        let decode = help_text(&strings(&["base64", "decode"])).unwrap();
        assert!(decode.contains("Accepts base64:, base64+gzip:, or no prefix"));

        let pb = help_text(&strings(&["convert", "pb"])).unwrap();
        assert!(pb.contains("Convert multiple configs to ProtoBuf."));
        assert!(pb.contains("xray-rs convert pb -debug mix.pb"));
    }

    #[test]
    fn group_help_matches_help_command_and_groups_render_usage() {
        assert!(group_help("tls", &strings(&["cert"])).is_ok());
        assert!(group_help("api", &strings(&["adi"])).is_ok());
        assert!(group_help("base64", &strings(&["encode"])).is_ok());
        assert!(group_help("convert", &strings(&["pb"])).is_ok());
        let err = group_help("api", &strings(&["bogus"])).unwrap_err();
        let (code, _, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(
            message.unwrap(),
            "xray-rs help api bogus: unknown help topic. Run 'xray-rs help api'."
        );

        let api_usage = help_text(&strings(&["api"])).unwrap();
        assert!(
            api_usage.starts_with(
                "xray-rs api provides tools to manipulate Xray via its API.\n\nUsage:"
            )
        );
        assert!(api_usage.contains(&format!("\n\t{:<22} {}", "adi", "Add inbounds")));
        assert!(api_usage.contains("Use \"xray-rs help api <command>\""));
        assert_eq!(group_usage_text("api"), api_usage);

        let root = help_text(&strings(&[])).unwrap();
        assert!(root.starts_with("Xray is a platform for building proxies.\n\nUsage:"));
        for command in [
            "run", "version", "api", "base64", "convert", "tls", "uuid", "x25519", "wg", "mldsa65",
            "mlkem768", "vlessenc",
        ] {
            assert!(root.contains(&format!("\t{command}")), "missing {command}");
        }
        assert!(root.contains("Use \"xray-rs help <command>\""));
    }

    #[test]
    fn unknown_help_topic_reports_successful_prefix() {
        let err = help_text(&strings(&["bogus"])).unwrap_err();
        let (code, stream, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(stream, OutputStream::Stderr);
        assert_eq!(
            message.unwrap(),
            "xray-rs help bogus: unknown help topic. Run 'xray-rs help'."
        );

        let err = help_text(&strings(&["api", "bogus"])).unwrap_err();
        let (code, _, message) = classify_exit(&err);
        assert_eq!(code, 2);
        assert_eq!(
            message.unwrap(),
            "xray-rs help api bogus: unknown help topic. Run 'xray-rs help api'."
        );

        let err = help_text(&strings(&["tls", "cert", "extra"])).unwrap_err();
        let (_, _, message) = classify_exit(&err);
        assert_eq!(
            message.unwrap(),
            "xray-rs help tls cert extra: unknown help topic. Run 'xray-rs help tls cert'."
        );
    }
}
