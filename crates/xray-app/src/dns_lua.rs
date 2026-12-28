//! Lua bindings for DNS name servers and DNS scripts.

use std::{future::Future, net::IpAddr, sync::Arc};

use mlua::{Error as LuaError, Lua, MultiValue, Value};
use xray_common::XrayError;

pub(crate) type LuaQuery = Arc<
    dyn Fn(&str, bool, bool, bool) -> std::result::Result<(Vec<IpAddr>, u32), String> + Send + Sync,
>;

pub(crate) struct LuaServerEntry {
    pub id: String,
    pub query: LuaQuery,
}

/// Execute an async DNS operation from a synchronous Lua callback on a
/// dedicated runtime thread so nested scripts cannot deadlock the caller.
pub(crate) fn run_async<F>(future: F) -> F::Output
where
    F: Future + Send,
    F::Output: Send,
{
    std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("DNS script runtime");
                runtime.block_on(future)
            })
            .join()
            .expect("DNS script thread panicked")
    })
}

fn require_domain(values: &[Value], index: usize, message: &str) -> mlua::Result<String> {
    match values.get(index) {
        Some(Value::String(domain)) => Ok(domain.to_str()?.to_owned()),
        _ => Err(LuaError::runtime(message)),
    }
}

fn require_bool(values: &[Value], index: usize, arg_pos: usize) -> mlua::Result<bool> {
    match values.get(index) {
        Some(Value::Boolean(value)) => Ok(*value),
        _ => Err(LuaError::runtime(format!(
            "bad argument #{arg_pos} (boolean expected)"
        ))),
    }
}

fn push_query_result(
    lua: &Lua,
    result: std::result::Result<(Vec<IpAddr>, u32), String>,
) -> mlua::Result<(Value, Value, Value)> {
    match result {
        Ok((ips, ttl)) => Ok((
            Value::UserData(xray_common::lua::NewIPSliceUserData(lua, ips)?),
            Value::Number(f64::from(ttl)),
            Value::Nil,
        )),
        Err(error) => Ok((
            Value::Nil,
            Value::Number(0.0),
            xray_common::lua::PushError(lua, Some(&error))?,
        )),
    }
}

pub(crate) fn register_module(
    lua: &Lua,
    servers: Option<Vec<LuaServerEntry>>,
    query: Option<LuaQuery>,
) -> mlua::Result<()> {
    let servers = servers.map(Arc::new);
    let loader = lua.create_function(move |lua, _module_name: Value| {
        let module = lua.create_table()?;
        if let Some(servers) = &servers {
            let server_list = lua.create_table_with_capacity(servers.len(), 0)?;
            for (index, entry) in servers.iter().enumerate() {
                let server = lua.create_table()?;
                server.set("ID", entry.id.as_str())?;
                let runner = Arc::clone(&entry.query);
                server.set(
                    "Query",
                    lua.create_function(move |lua, args: MultiValue| {
                        let values: Vec<Value> = args.into_iter().collect();
                        let domain = require_domain(&values, 1, "server:Query requires a domain")?;
                        let ipv4 = require_bool(&values, 2, 3)?;
                        let ipv6 = require_bool(&values, 3, 4)?;
                        let fake = require_bool(&values, 4, 5)?;
                        push_query_result(lua, runner(&domain, ipv4, ipv6, fake))
                    })?,
                )?;
                server_list.set(index as i64 + 1, server)?;
            }
            module.set("Servers", server_list)?;
        }
        if let Some(query) = &query {
            let runner = Arc::clone(query);
            module.set(
                "Query",
                lua.create_function(move |lua, args: MultiValue| {
                    let values: Vec<Value> = args.into_iter().collect();
                    let domain = require_domain(&values, 0, "dns.Query requires a domain")?;
                    let ipv4 = require_bool(&values, 1, 2)?;
                    let ipv6 = require_bool(&values, 2, 3)?;
                    let fake = require_bool(&values, 3, 4)?;
                    push_query_result(lua, runner(&domain, ipv4, ipv6, fake))
                })?,
            )?;
        }
        Ok(Value::Table(module))
    })?;
    lua.preload_module("xray.dns", loader)
}

pub(crate) fn validate_handle_dns_query(lua: &Lua) -> xray_common::Result<()> {
    let value: Value = lua
        .globals()
        .get("HandleDNSQuery")
        .map_err(|e| XrayError::Dns(format!("DNS script lookup failed: {e}")))?;
    match value {
        Value::Function(_) => Ok(()),
        _ => Err(XrayError::Dns(
            "DNS script must define HandleDNSQuery(...)".into(),
        )),
    }
}

pub(crate) fn read_query_result(
    ips: Value,
    ttl: Value,
    error: Value,
) -> xray_common::Result<(Vec<IpAddr>, u32)> {
    xray_common::lua::ReadError(error, "DNS script error must be an error or string")?;
    let ttl = xray_common::lua::ReadUint32(ttl, "DNS script returned invalid TTL")?;
    if matches!(ips, Value::Nil) {
        return Err(XrayError::Dns("empty response".into()));
    }
    let ips = xray_common::lua::ReadIPSliceUserData(
        ips,
        "DNS script IPs must be native IP slice userdata",
    )?;
    if ips.is_empty() {
        return Err(XrayError::Dns("empty response".into()));
    }
    Ok((ips, ttl))
}

pub(crate) fn call_handle_dns_query(
    lua: &Lua,
    domain: &str,
    ipv4: bool,
    ipv6: bool,
    fake: bool,
) -> xray_common::Result<(Vec<IpAddr>, u32)> {
    let value: Value = lua
        .globals()
        .get("HandleDNSQuery")
        .map_err(|e| XrayError::Dns(format!("DNS script lookup failed: {e}")))?;
    let Value::Function(function) = value else {
        return Err(XrayError::Dns(
            "DNS script must define HandleDNSQuery(...)".into(),
        ));
    };
    let domain = domain.to_lowercase();
    let (ips, ttl, error): (Value, Value, Value) = function
        .call((
            Value::String(lua.create_string(&domain).map_err(lua_err)?),
            Value::Boolean(ipv4),
            Value::Boolean(ipv6),
            Value::Boolean(fake),
        ))
        .map_err(|e| XrayError::Dns(format!("DNS script: {e}")))?;
    read_query_result(ips, ttl, error)
}

fn lua_err(error: mlua::Error) -> XrayError {
    XrayError::Dns(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ip(addr: &str) -> Vec<IpAddr> {
        vec![addr.parse().unwrap()]
    }

    #[test]
    fn module_servers_and_query_bind_arguments() {
        let lua = Lua::new();
        let query: LuaQuery = Arc::new(|domain, ipv4, ipv6, fake| {
            if domain == "example.com" && ipv4 && !ipv6 && fake {
                Ok((ip("1.2.3.4"), 42))
            } else {
                Err("blocked".into())
            }
        });
        let server: LuaQuery = Arc::new(|domain, ipv4, ipv6, fake| {
            if domain == "server.example" && !ipv4 && ipv6 && !fake {
                Ok((ip("8.8.8.8"), 60))
            } else {
                Err("empty response".into())
            }
        });
        register_module(
            &lua,
            Some(vec![LuaServerEntry {
                id: "s1".into(),
                query: server,
            }]),
            Some(query),
        )
        .unwrap();
        lua.load(
            r#"
local dns = require("xray.dns")
assert(dns.Servers[1].ID == "s1")
local ips, ttl, err = dns.Query("example.com", true, false, true)
assert(not err and ttl == 42 and #ips == 1 and ips[1]:String() == "1.2.3.4")
local sips, sttl, serr = dns.Servers[1]:Query("server.example", false, true, false)
assert(not serr and sttl == 60 and #sips == 1 and sips[1]:String() == "8.8.8.8")
local eips, ettl, eerr = dns.Query("other.example", true, false, false)
assert(eips == nil and ettl == 0 and eerr ~= nil and tostring(eerr):match("blocked"))
local eips2, ettl2, eerr2 = dns.Servers[1]:Query("example.com", true, false, true)
assert(eips2 == nil and ettl2 == 0 and eerr2 ~= nil and tostring(eerr2):match("empty response"))
assert(not pcall(function() return dns.Query(123, true, false, false) end))
assert(not pcall(function() return dns.Servers[1]:Query("x", "yes", false, false) end))
"#,
        )
        .exec()
        .unwrap();
    }

    #[test]
    fn module_without_servers_or_client_matches_upstream_shape() {
        let lua = Lua::new();
        register_module(&lua, None, None).unwrap();
        lua.load(
            r#"
local dns = require("xray.dns")
assert(dns.Servers == nil and dns.Query == nil)
"#,
        )
        .exec()
        .unwrap();
    }

    #[test]
    fn call_handle_dns_query_reads_results_and_validates() {
        let lua = Lua::new();
        lua.load(
            r#"
function HandleDNSQuery(domain, ipv4, ipv6, fake)
    assert(domain == "example.com")
    assert(ipv4 and not ipv6 and not fake)
    return ips, 45, nil
end
"#,
        )
        .exec()
        .unwrap();
        let userdata = xray_common::lua::NewIPSliceUserData(&lua, ip("1.2.3.4")).unwrap();
        lua.globals().set("ips", userdata).unwrap();
        let (ips, ttl) = call_handle_dns_query(&lua, "ExAmPle.CoM", true, false, false).unwrap();
        assert_eq!(ips, ip("1.2.3.4"));
        assert_eq!(ttl, 45);

        lua.load("function HandleDNSQuery() return nil, 0, nil end")
            .exec()
            .unwrap();
        assert!(call_handle_dns_query(&lua, "x", true, false, false).is_err());
        lua.load("function HandleDNSQuery() return false, 60, nil end")
            .exec()
            .unwrap();
        let error = call_handle_dns_query(&lua, "x", true, false, false).unwrap_err();
        assert!(error.to_string().contains("native IP slice"), "{error}");
        lua.load("function HandleDNSQuery() return ips, 1.5, nil end")
            .exec()
            .unwrap();
        let error = call_handle_dns_query(&lua, "x", true, false, false).unwrap_err();
        assert!(error.to_string().contains("invalid TTL"), "{error}");
        lua.load("function HandleDNSQuery() return nil, nil, 'blocked' end")
            .exec()
            .unwrap();
        let error = call_handle_dns_query(&lua, "x", true, false, false).unwrap_err();
        assert!(error.to_string().contains("blocked"), "{error}");
        let _ = Ipv4Addr::LOCALHOST;
    }
}
