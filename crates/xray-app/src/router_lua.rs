//! Lua bindings and Linux process lookup for the routing module.

#[cfg(feature = "lua")]
use std::sync::Arc;
use std::{
    fmt, fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::fs::MetadataExt,
    path::Path,
};

#[cfg(feature = "lua")]
use mlua::{AnyUserData, Error as LuaError, Lua, MetaMethod, UserData, UserDataMethods, Value};
#[cfg(feature = "lua")]
use xray_common::XrayError;
use xray_common::log::{RecordGeneral, Severity};
use xray_proxy::SessionContext;

#[cfg(feature = "lua")]
use crate::router::{session_domain, session_protocol, session_skip_dns_resolve};
use crate::router::source_ips;

/// Extra routing context attributes used by internal clients (such as DNS)
/// to expose protocol metadata unavailable on `SessionContext` directly.
pub(crate) const PROTOCOL_ATTR: &str = "__xray_protocol";
pub(crate) const SKIP_DNS_RESOLVE_ATTR: &str = "__xray_skip_dns_resolve";
pub(crate) const ORIGINAL_TARGET_ATTR: &str = "__xray_original_target";
pub(crate) const ROUTE_TARGET_ATTR: &str = "__xray_route_target";
pub(crate) const SNIFF_COMPOSITE_ATTR: &str = "__xray_sniff_composite";

#[cfg(feature = "lua")]
pub(crate) type PickOutbound =
    Arc<dyn Fn(&str) -> std::result::Result<String, (bool, String)> + Send + Sync>;

#[cfg(feature = "lua")]
pub(crate) fn local_os() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProcessError {
    NotLocal,
    Failed(String),
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLocal => f.write_str("the source address is not from local machine."),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

#[cfg(feature = "lua")]
mod lua_impl {
use super::*;
pub(super) struct LuaRouteContext {
    ctx: SessionContext,
    source_ips: Option<Vec<IpAddr>>,
    target_ips: Option<Vec<IpAddr>>,
    local_ips: Option<Vec<IpAddr>>,
}

impl LuaRouteContext {
    pub(super) fn new(ctx: &SessionContext) -> Self {
        let target_ips = ctx
            .destination
            .Address
            .IP()
            .map(|ip| vec![ip.to_canonical()]);
        let local_ips = ctx.local.and_then(|local| {
            (!local.ip().is_unspecified()).then(|| vec![local.ip().to_canonical()])
        });
        Self {
            ctx: ctx.clone(),
            source_ips: source_ips(ctx),
            target_ips,
            local_ips,
        }
    }
}

impl UserData for LuaRouteContext {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("GetSourceIPs", |lua, this, _: mlua::MultiValue| {
            push_ips(lua, &this.source_ips)
        });
        methods.add_method("GetTargetIPs", |lua, this, _: mlua::MultiValue| {
            push_ips(lua, &this.target_ips)
        });
        methods.add_method("GetLocalIPs", |lua, this, _: mlua::MultiValue| {
            push_ips(lua, &this.local_ips)
        });
        methods.add_method("GetAttributes", |lua, this, _: mlua::MultiValue| {
            let values = LuaAttributes(this.ctx.attrs.clone());
            Ok(Value::UserData(lua.create_userdata(values)?))
        });
    }
}

struct LuaAttributes(std::collections::HashMap<String, String>);

impl UserData for LuaAttributes {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: Value| {
            let Value::String(key) = key else {
                return Ok(Value::Nil);
            };
            match this.0.get(key.to_str()?.as_ref()) {
                Some(value) => Ok(Value::String(lua.create_string(value)?)),
                None => Ok(Value::Nil),
            }
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, _this: &Self, (_key, _value): (Value, Value)| -> mlua::Result<()> {
                Err(LuaError::runtime("attributes are read-only"))
            },
        );
    }
}

fn push_ips(lua: &Lua, ips: &Option<Vec<IpAddr>>) -> mlua::Result<Value> {
    match ips {
        Some(ips) => Ok(Value::UserData(xray_common::lua::NewIPSliceUserData(
            lua,
            ips.clone(),
        )?)),
        None => Ok(Value::Nil),
    }
}

fn from_lua_error(error: mlua::Error) -> XrayError {
    XrayError::Routing(error.to_string())
}

/// Load a Lua script configured either as a `.lua` file path (matching Go)
/// or as inline source (used by in-process tests/configurations).
pub(crate) fn load_script(script: &str) -> xray_common::Result<String> {
    let path = Path::new(script);
    let has_lua_ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("lua"));
    let is_file = has_lua_ext || path.is_absolute() || path.is_file();
    if !is_file {
        return Ok(script.to_owned());
    }
    if !has_lua_ext {
        return Err(XrayError::Config("Lua file extension must be .lua".into()));
    }
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        resolve_lua_path(script)
    };
    fs::read_to_string(&resolved).map_err(|error| {
        XrayError::Config(format!(
            "failed to read Lua script {}: {error}",
            resolved.display()
        ))
    })
}

fn env_dir(primary: &str, fallback: &str) -> Option<std::path::PathBuf> {
    match std::env::var_os(primary) {
        Some(value) if value.is_empty() => None,
        Some(value) => Some(std::path::PathBuf::from(value)),
        None => std::env::var_os(fallback)
            .filter(|value| !value.is_empty())
            .map(std::path::PathBuf::from),
    }
}

/// Resolve relative scripts with the same precedence as `filesystem.ResolveLuaFile`:
/// `XRAY_LOCATION_CONFDIR`, `XRAY_LOCATION_CONFIG`, working directory, executable directory.
fn resolve_lua_path(script: &str) -> std::path::PathBuf {
    let mut dirs = Vec::new();
    if let Some(dir) = env_dir("xray.location.confdir", "XRAY_LOCATION_CONFDIR") {
        dirs.push(dir);
    }
    if let Some(dir) = env_dir("xray.location.config", "XRAY_LOCATION_CONFIG") {
        dirs.push(dir);
    }
    dirs.push(std::path::PathBuf::from("."));
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        dirs.push(dir.to_path_buf());
    }
    dirs.into_iter()
        .map(|dir| dir.join(script))
        .find(|candidate| candidate.is_file())
        .map(|candidate| std::path::absolute(&candidate).unwrap_or(candidate))
        .unwrap_or_else(|| std::path::PathBuf::from(script))
}

/// Run a synchronous Lua script body without blocking Tokio's executor.
pub(crate) async fn run_script<F, R>(body: F) -> xray_common::Result<R>
where
    F: FnOnce() -> xray_common::Result<R> + Send + 'static,
    R: Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(body)
        }
        Ok(_) => tokio::task::spawn_blocking(body)
            .await
            .map_err(|error| XrayError::Config(format!("script task failed: {error}")))?,
        Err(_) => body(),
    }
}

pub(crate) fn register_module(lua: &Lua, pick_outbound: PickOutbound) -> mlua::Result<()> {
    let loader = lua.create_function(move |lua, _module_name: Value| {
        let module = lua.create_table()?;
        module.set("NetworkUnknown", 0i64)?;
        module.set("NetworkTCP", 2i64)?;
        module.set("NetworkUDP", 3i64)?;
        module.set("NetworkUNIX", 4i64)?;
        module.set("LocalOS", local_os())?;

        let pick = Arc::clone(&pick_outbound);
        module.set(
            "PickOutbound",
            lua.create_function(move |lua, tag: Value| {
                let tag = match tag {
                    Value::String(tag) => tag.to_str()?.to_owned(),
                    _ => {
                        return Err(LuaError::runtime(
                            "bad argument #1 (balancer tag must be a string)",
                        ));
                    }
                };
                match pick(&tag) {
                    Ok(outbound) => Ok((Value::String(lua.create_string(&outbound)?), Value::Nil)),
                    Err((missing, error)) => {
                        let outbound = if missing {
                            Value::Nil
                        } else {
                            Value::String(lua.create_string("")?)
                        };
                        let message = xray_common::lua::PushError(lua, Some(&error))?;
                        Ok((outbound, message))
                    }
                }
            })?,
        )?;

        module.set(
            "FindProcess",
            lua.create_function(move |lua, ctx: AnyUserData| {
                let result = {
                    let ctx = ctx.borrow::<LuaRouteContext>()?;
                    find_process_for_context(&ctx.ctx)
                };
                let (pid, name, path, error) = match result {
                    Ok((pid, name, path)) => (pid, name, path, None),
                    Err(error) => (0, String::new(), String::new(), Some(error)),
                };
                Ok((
                    Value::Number(f64::from(pid)),
                    Value::String(lua.create_string(&name)?),
                    Value::String(lua.create_string(&path)?),
                    xray_common::lua::PushError(lua, error.as_deref())?,
                ))
            })?,
        )?;

        Ok(Value::Table(module))
    })?;
    lua.preload_module("xray.router", loader)
}

pub(crate) fn validate_handle_route(lua: &Lua) -> xray_common::Result<()> {
    let value: Value = lua
        .globals()
        .get("HandleRoute")
        .map_err(|e| XrayError::Config(format!("routing script lookup failed: {e}")))?;
    match value {
        Value::Function(_) => Ok(()),
        _ => Err(XrayError::Config(
            "routing script must define HandleRoute(...)".into(),
        )),
    }
}

fn read_optional_string(value: Value, msg: &str) -> xray_common::Result<Option<String>> {
    match value {
        Value::Nil => Ok(None),
        Value::String(string) => string
            .to_str()
            .map(|s| Some(s.to_owned()))
            .map_err(|_| XrayError::Routing(msg.into())),
        _ => Err(XrayError::Routing(msg.into())),
    }
}

/// Raw conversion used by `call_handle_route`; kept separate for the return
/// validation rules inherited from upstream.
pub(crate) fn read_route_result(
    outbound: Value,
    rule: Value,
    error: Value,
) -> xray_common::Result<Option<(String, String)>> {
    xray_common::lua::ReadError(error, "routing script error must be an error or string")?;

    let outbound = match read_optional_string(
        outbound,
        "routing script outboundTag must be a string or nil",
    )? {
        Some(tag) if !tag.is_empty() => tag,
        _ => return Ok(None),
    };
    let rule =
        read_optional_string(rule, "routing script ruleTag must be a string")?.unwrap_or_default();
    Ok(Some((outbound, rule)))
}

pub(crate) fn call_handle_route(
    lua: &Lua,
    ctx: &SessionContext,
) -> xray_common::Result<Option<(String, String)>> {
    let value: Value = lua
        .globals()
        .get("HandleRoute")
        .map_err(|e| XrayError::Routing(format!("routing script lookup failed: {e}")))?;
    let Value::Function(function) = value else {
        return Err(XrayError::Routing(
            "routing script must define HandleRoute(...)".into(),
        ));
    };

    let userdata = lua
        .create_userdata(LuaRouteContext::new(ctx))
        .map_err(from_lua_error)?;
    let domain = session_domain(ctx).unwrap_or("").to_lowercase();
    let protocol = session_protocol(ctx).into_owned();
    let network = match ctx.destination.Network {
        xray_common::Network::TCP => 2i64,
        xray_common::Network::UDP => 3i64,
    };
    let source_port = i64::from(ctx.source.port());
    let target_port = i64::from(ctx.destination.Port);
    let local_port = i64::from(ctx.local.map_or(0, |addr| addr.port()));
    let user = ctx.user_email.clone().unwrap_or_default();
    let vless_route = i64::from(ctx.vless_route);
    let skip_dns = session_skip_dns_resolve(ctx);

    let inbound_tag = Value::String(
        lua.create_string(&ctx.inbound_tag)
            .map_err(from_lua_error)?,
    );
    let target_domain = Value::String(lua.create_string(&domain).map_err(from_lua_error)?);
    let protocol = Value::String(lua.create_string(&protocol).map_err(from_lua_error)?);
    let user = Value::String(lua.create_string(&user).map_err(from_lua_error)?);
    let (outbound, rule, error): (Value, Value, Value) = function
        .call((
            Value::UserData(userdata),
            inbound_tag,
            Value::Number(source_port as f64),
            Value::Number(target_port as f64),
            Value::Number(local_port as f64),
            target_domain,
            Value::Number(network as f64),
            protocol,
            user,
            Value::Number(vless_route as f64),
            Value::Boolean(skip_dns),
        ))
        .map_err(|e| XrayError::Routing(format!("routing script: {e}")))?;

    read_route_result(outbound, rule, error)
}
}
#[cfg(feature = "lua")]
pub(crate) use lua_impl::*;

#[derive(Debug, Clone)]
pub(crate) struct ProcessMatcher {
    process_names: Vec<String>,
    abs_paths: Vec<String>,
    folders: Vec<String>,
    match_xray_self: bool,
}

impl ProcessMatcher {
    pub(crate) fn new(names: &[String]) -> Self {
        let mut process_names = Vec::new();
        let mut abs_paths = Vec::new();
        let mut folders = Vec::new();
        let mut match_xray_self = false;
        for name in names {
            if name == "self/" {
                match_xray_self = true;
                continue;
            }
            if name == "xray/" {
                match std::env::current_exe() {
                    Ok(path) => {
                        let path = path.to_string_lossy().replace('\\', "/");
                        abs_paths.push(path);
                    }
                    Err(error) => {
                        RecordGeneral(
                            Severity::Error,
                            None,
                            "app/router",
                            &format!("Failed to get xray executable path: {error}"),
                        );
                    }
                }
                continue;
            }
            let name = name.replace('\\', "/");
            if name.ends_with('/') {
                folders.push(name);
            } else if name.contains('/') {
                abs_paths.push(name);
            } else {
                let name = name.strip_suffix(".exe").unwrap_or(&name);
                process_names.push(name.to_owned());
            }
        }
        Self {
            process_names,
            abs_paths,
            folders,
            match_xray_self,
        }
    }

    pub(crate) fn matches(&self, ctx: &SessionContext) -> bool {
        let Some(sources) = source_ips(ctx) else {
            return false;
        };
        let Some(source) = sources.first() else {
            return false;
        };
        let network = match ctx.destination.Network {
            xray_common::Network::TCP => "tcp",
            xray_common::Network::UDP => "udp",
        };
        let (target_ip, target_port) = match ctx.destination.Address.IP() {
            Some(ip) => (ip.to_canonical().to_string(), ctx.destination.Port),
            None => (String::new(), 0),
        };
        match find_process(
            network,
            &source.to_string(),
            ctx.source.port(),
            &target_ip,
            target_port,
        ) {
            Ok((pid, name, abs_path)) => {
                if self.match_xray_self && pid == std::process::id() as i32 {
                    return true;
                }
                if self.process_names.iter().any(|n| n == &name) {
                    return true;
                }
                if self.abs_paths.iter().any(|p| p == &abs_path) {
                    return true;
                }
                self.folders.iter().any(|f| abs_path.starts_with(f))
            }
            Err(ProcessError::NotLocal) => false,
            Err(error) => {
                RecordGeneral(
                    Severity::Error,
                    None,
                    "app/router",
                    &format!("Unables to find local process name: {error}"),
                );
                false
            }
        }
    }
}

#[cfg(feature = "lua")]
fn find_process_for_context(
    ctx: &SessionContext,
) -> std::result::Result<(i32, String, String), String> {
    let sources =
        source_ips(ctx).ok_or_else(|| "process lookup requires a source IP".to_owned())?;
    let source = sources
        .first()
        .ok_or_else(|| "process lookup requires a source IP".to_owned())?;
    let network = match ctx.destination.Network {
        xray_common::Network::TCP => "tcp",
        xray_common::Network::UDP => "udp",
    };
    let (target_ip, target_port) = match ctx.destination.Address.IP() {
        Some(ip) => (ip.to_canonical().to_string(), ctx.destination.Port),
        None => (String::new(), 0),
    };
    find_process(
        network,
        &source.to_string(),
        ctx.source.port(),
        &target_ip,
        target_port,
    )
    .map_err(|error| error.to_string())
}

fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(ip), 0)).is_ok(),
        IpAddr::V6(ip) => std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(ip), 0)).is_ok(),
    }
}

fn parse_proc_address(value: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if addr.len() == 8 {
        let word = u32::from_str_radix(addr, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(word.to_le_bytes()))
    } else if addr.len() == 32 {
        let mut octets = [0u8; 16];
        for index in 0..4 {
            let word = u32::from_str_radix(&addr[index * 8..(index + 1) * 8], 16).ok()?;
            octets[index * 4..(index + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        return None;
    };
    Some((ip.to_canonical(), port))
}

struct ProcessSocket {
    inode: String,
    uid: u32,
}

fn find_socket_inode(
    network: &str,
    source: IpAddr,
    source_port: u16,
) -> std::result::Result<Option<ProcessSocket>, ProcessError> {
    let source = source.to_canonical();
    let mut wildcard = None;
    for suffix in ["", "6"] {
        let path = format!("/proc/net/{network}{suffix}");
        let Ok(file) = fs::read_to_string(&path) else {
            continue;
        };
        for line in file.lines().skip(1) {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let Some((local_ip, local_port)) = parse_proc_address(fields[1]) else {
                continue;
            };
            if local_port != source_port {
                continue;
            }
            let uid = fields[7].parse::<u32>().unwrap_or(0);
            let inode = fields[9];
            if local_ip == source {
                return Ok(Some(ProcessSocket {
                    inode: inode.to_owned(),
                    uid,
                }));
            }
            if network == "udp" && local_ip.is_unspecified() && wildcard.is_none() {
                wildcard = Some(ProcessSocket {
                    inode: inode.to_owned(),
                    uid,
                });
            }
        }
    }
    Ok(wildcard)
}

fn process_has_socket(pid: &str, inode: &str) -> bool {
    let fd_path = Path::new("/proc").join(pid).join("fd");
    let Ok(entries) = fs::read_dir(fd_path) else {
        return false;
    };
    let target = format!("socket:[{inode}]");
    for entry in entries.flatten() {
        if let Ok(link) = fs::read_link(entry.path())
            && link.to_string_lossy() == target
        {
            return true;
        }
    }
    false
}

fn find_pid_by_inode(inode: &str, uid: u32) -> std::result::Result<String, ProcessError> {
    let entries = fs::read_dir("/proc").map_err(|error| {
        ProcessError::Failed(format!("could not find PID for inode {inode}: {error}"))
    })?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str() else {
            continue;
        };
        if pid.parse::<i32>().is_err() {
            continue;
        }
        if let Ok(metadata) = entry.metadata()
            && metadata.uid() != uid
        {
            continue;
        }
        if process_has_socket(pid, inode) {
            return Ok(pid.to_owned());
        }
    }
    Err(ProcessError::Failed(format!(
        "no process found for inode {inode}"
    )))
}

pub(crate) fn find_process(
    network: &str,
    source_ip: &str,
    source_port: u16,
    _dest_ip: &str,
    _dest_port: u16,
) -> std::result::Result<(i32, String, String), ProcessError> {
    if network != "tcp" && network != "udp" {
        return Err(ProcessError::Failed(
            "process lookup requires TCP or UDP".into(),
        ));
    }
    let ip = source_ip.parse::<IpAddr>().map_err(|_| {
        ProcessError::Failed(format!(
            "failed to determine if address is local: {source_ip}"
        ))
    })?;
    if !is_local_ip(ip) {
        return Err(ProcessError::NotLocal);
    }
    let socket = find_socket_inode(network, ip, source_port)?.ok_or_else(|| {
        ProcessError::Failed(format!(
            "connection for {source_ip}:{source_port} not found"
        ))
    })?;
    let pid = find_pid_by_inode(&socket.inode, socket.uid)?;
    let abs_path = fs::read_link(Path::new("/proc").join(&pid).join("exe"))
        .map_err(|error| {
            ProcessError::Failed(format!("could not get process name for PID {pid}: {error}"))
        })?
        .to_string_lossy()
        .into_owned();
    let name = abs_path.rsplit('/').next().unwrap_or_default().to_owned();
    let pid = pid
        .parse::<i32>()
        .map_err(|error| ProcessError::Failed(format!("failed to parse PID: {error}")))?;
    Ok((pid, name, abs_path))
}

#[cfg(all(test, feature = "lua"))]
mod tests {
    use super::lua_impl::LuaRouteContext;
    use super::*;
    use std::net::{TcpListener, UdpSocket};
    use xray_common::{Address, Destination, Network};

    fn context(source: SocketAddr, network: Network, dest: Address, port: u16) -> SessionContext {
        SessionContext::new(
            "in",
            source,
            Destination {
                Network: network,
                Address: dest,
                Port: port,
            },
        )
    }

    #[test]
    fn proc_net_addresses_decode_host_byte_order() {
        assert_eq!(
            parse_proc_address("0100007F:0035"),
            Some((IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 53))
        );
        assert_eq!(
            parse_proc_address("00000000000000000000000001000000:01BB"),
            Some((IpAddr::V6("::1".parse().unwrap()), 443))
        );
    }

    #[test]
    fn process_lookup_finds_current_process_sockets() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (pid, name, path) = find_process("tcp", "127.0.0.1", port, "", 0).unwrap();
        assert_eq!(pid, std::process::id() as i32);
        let exe = std::env::current_exe().unwrap();
        assert_eq!(path, exe.to_string_lossy());
        assert_eq!(name, exe.file_name().unwrap().to_string_lossy());
        drop(listener);

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        let (pid, _, _) = find_process("udp", "127.0.0.1", port, "", 0).unwrap();
        assert_eq!(pid, std::process::id() as i32);
        drop(udp);

        assert_eq!(
            find_process("tcp", "203.0.113.5", 1234, "", 0),
            Err(ProcessError::NotLocal)
        );
    }

    #[test]
    fn process_matcher_supports_self_name_path_and_folder() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let source = listener.local_addr().unwrap();
        let ctx = context(
            source,
            Network::TCP,
            Address::Domain("example.com".into()),
            443,
        );
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_string_lossy().replace('\\', "/");
        let name = exe.rsplit('/').next().unwrap().to_owned();
        let folder = format!("{}/", exe.rsplit_once('/').unwrap().0);

        assert!(ProcessMatcher::new(&["self/".into()]).matches(&ctx));
        assert!(ProcessMatcher::new(&[name]).matches(&ctx));
        assert!(ProcessMatcher::new(std::slice::from_ref(&exe)).matches(&ctx));
        assert!(ProcessMatcher::new(&[folder]).matches(&ctx));
        assert!(!ProcessMatcher::new(&["other-process".into()]).matches(&ctx));
        assert!(!ProcessMatcher::new(&["self/".into()]).matches(&context(
            "203.0.113.5:1234".parse().unwrap(),
            Network::TCP,
            Address::Domain("example.com".into()),
            443,
        )));
    }

    #[test]
    fn lua_context_ip_and_attribute_bindings() {
        let lua = Lua::new();
        register_module(
            &lua,
            Arc::new(|_| Err((true, "balancer balance not found".into()))),
        )
        .unwrap();
        let ctx = {
            let mut ctx = context(
                "127.0.0.2:1234".parse().unwrap(),
                Network::TCP,
                Address::Domain("example.com".into()),
                443,
            );
            ctx.local = Some("127.0.0.1:5678".parse().unwrap());
            ctx.attrs.insert("key".into(), "value".into());
            ctx
        };
        let userdata = lua.create_userdata(LuaRouteContext::new(&ctx)).unwrap();
        lua.globals().set("ctx", userdata).unwrap();
        lua.globals().set("expected_os", local_os()).unwrap();
        lua.load(
            r#"
local router = require("xray.router")
assert(router.NetworkUnknown == 0 and router.NetworkTCP == 2)
assert(router.NetworkUDP == 3 and router.NetworkUNIX == 4)
assert(router.LocalOS == expected_os)
assert(router.BuildIPMatcher == nil)
assert(ctx.GetNetwork == nil and ctx.Context == nil)
local source = ctx:GetSourceIPs()
local localIPs = ctx:GetLocalIPs()
assert(#source == 1 and #localIPs == 1)
assert(source[1]:String() == "127.0.0.2")
local attrs = ctx:GetAttributes()
assert(attrs.key == "value" and attrs.missing == nil)
            assert(not pcall(function() attrs.key = "changed" end))
            local tag, err = router.PickOutbound("balance")
            assert(tag == nil and err ~= nil and tostring(err):match("not found"))
            "#,
        )
        .exec()
        .unwrap();
    }

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvGuard {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvGuard {
        fn clear(keys: &[&'static str]) -> Self {
            let saved = keys
                .iter()
                .map(|key| (*key, std::env::var_os(key)))
                .collect();
            for key in keys {
                // SAFETY: tests serialize environment mutation with ENV_LOCK.
                unsafe { std::env::remove_var(key) };
            }
            Self { saved }
        }

        fn set(&self, key: &str, value: &std::path::Path) {
            // SAFETY: tests serialize environment mutation with ENV_LOCK.
            unsafe { std::env::set_var(key, value) };
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for (key, value) in &self.saved {
                // SAFETY: tests serialize environment mutation with ENV_LOCK.
                match value {
                    Some(value) => unsafe { std::env::set_var(key, value) },
                    None => unsafe { std::env::remove_var(key) },
                }
            }
        }
    }

    #[test]
    fn lua_script_search_priority_matches_go_filesystem() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let guard = EnvGuard::clear(&[
            "xray.location.confdir",
            "XRAY_LOCATION_CONFDIR",
            "xray.location.config",
            "XRAY_LOCATION_CONFIG",
        ]);
        let confdir = tempfile::tempdir().unwrap();
        let configdir = tempfile::tempdir().unwrap();
        let name = "router_priority_test.lua";
        fs::write(confdir.path().join(name), "return 'confdir'").unwrap();
        fs::write(configdir.path().join(name), "return 'config'").unwrap();
        guard.set("XRAY_LOCATION_CONFDIR", confdir.path());
        guard.set("XRAY_LOCATION_CONFIG", configdir.path());

        assert_eq!(load_script(name).unwrap(), "return 'confdir'");
        fs::remove_file(confdir.path().join(name)).unwrap();
        assert_eq!(load_script(name).unwrap(), "return 'config'");
        fs::remove_file(configdir.path().join(name)).unwrap();
        assert!(load_script(name).is_err());

        let bad = configdir.path().join("router_priority_test.txt");
        fs::write(&bad, "return 1").unwrap();
        let error = load_script(bad.to_str().unwrap()).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("Lua file extension must be .lua"),
            "{error}"
        );
    }
}
