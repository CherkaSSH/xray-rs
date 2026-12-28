#![allow(non_snake_case)]
//! Lua bindings for Xray geodata matchers, matching
//! `common/geodata/lua.go` (`xray.geodata` module).

use crate::geodata::{Domain_Type, DomainMatcher, GeoDataLoader, IPMatcher};
use mlua::{AnyUserData, Lua, MetaMethod, MultiValue, Table, UserData, UserDataMethods, Value};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex},
};

const IP_METHODS_KEY: &str = "xray.geodata.ip_methods";
const DOMAIN_METHODS_KEY: &str = "xray.geodata.domain_methods";

fn runtime_error(message: impl Into<String>) -> mlua::Error {
    mlua::Error::RuntimeError(message.into())
}

fn lua_rules(args: MultiValue) -> mlua::Result<Vec<String>> {
    let mut rules = Vec::with_capacity(args.len());
    for value in args {
        match value {
            Value::String(string) => rules.push(string.to_string_lossy()),
            _ => return Err(runtime_error("geodata rules must be strings")),
        }
    }
    Ok(rules)
}

fn single_argument(args: MultiValue) -> mlua::Result<Value> {
    let mut iter = args.into_iter();
    let Some(value) = iter.next() else {
        return Err(runtime_error("missing argument"));
    };
    if iter.next().is_some() {
        return Err(runtime_error("too many arguments"));
    }
    Ok(value)
}

fn no_arguments(args: MultiValue) -> mlua::Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(runtime_error("too many arguments"))
    }
}

fn read_ips(value: Value, message: &str) -> mlua::Result<Vec<IpAddr>> {
    match value {
        Value::Nil => Ok(Vec::new()),
        other => xray_common::lua::ReadIPSliceUserData(other, message)
            .map_err(|error| runtime_error(error.to_string())),
    }
}

struct LuaIpMatcher(Mutex<IPMatcher>);

struct LuaDomainMatcher(DomainMatcher);

fn push_ip_slice(lua: &Lua, ips: Vec<IpAddr>) -> mlua::Result<Value> {
    Ok(Value::UserData(
        xray_common::lua::NewIPSliceUserData(lua, ips)
            .map_err(|error| runtime_error(error.to_string()))?,
    ))
}

fn ip_methods_table(lua: &Lua) -> mlua::Result<Table> {
    if let Some(table) = lua.named_registry_value::<Option<Table>>(IP_METHODS_KEY)? {
        return Ok(table);
    }
    let table = lua.create_table()?;

    let match_fn = lua.create_function(
        |_lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<Value> {
            let argument = single_argument(args)?;
            let ips = read_ips(argument, "invalid IP userdata")?;
            let matcher = userdata.borrow::<LuaIpMatcher>()?;
            let guard = matcher
                .0
                .lock()
                .map_err(|_| runtime_error("IP matcher lock poisoned"))?;
            match ips.as_slice() {
                [] => Ok(Value::Boolean(false)),
                [ip] => Ok(Value::Boolean(guard.Match(*ip))),
                _ => Err(runtime_error("invalid IP userdata")),
            }
        },
    )?;
    table.set("Match", match_fn.clone())?;
    table.set("match", match_fn)?;

    let any_match_fn = lua.create_function(
        |_lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<Value> {
            let argument = single_argument(args)?;
            let ips = read_ips(argument, "invalid IP userdata")?;
            let matcher = userdata.borrow::<LuaIpMatcher>()?;
            let guard = matcher
                .0
                .lock()
                .map_err(|_| runtime_error("IP matcher lock poisoned"))?;
            Ok(Value::Boolean(guard.AnyMatch(&ips)))
        },
    )?;
    table.set("AnyMatch", any_match_fn.clone())?;
    table.set("anyMatch", any_match_fn)?;

    let matches_fn = lua.create_function(
        |_lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<Value> {
            let argument = single_argument(args)?;
            let ips = read_ips(argument, "invalid IP userdata")?;
            let matcher = userdata.borrow::<LuaIpMatcher>()?;
            let guard = matcher
                .0
                .lock()
                .map_err(|_| runtime_error("IP matcher lock poisoned"))?;
            Ok(Value::Boolean(guard.Matches(&ips)))
        },
    )?;
    table.set("Matches", matches_fn.clone())?;
    table.set("matches", matches_fn)?;

    let filter_fn = lua.create_function(
        |lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<(Value, Value)> {
            let argument = single_argument(args)?;
            let ips = read_ips(argument, "invalid IP userdata")?;
            let matcher = userdata.borrow::<LuaIpMatcher>()?;
            let guard = matcher
                .0
                .lock()
                .map_err(|_| runtime_error("IP matcher lock poisoned"))?;
            let (matched, unmatched) = guard.FilterIPs(&ips);
            Ok((push_ip_slice(lua, matched)?, push_ip_slice(lua, unmatched)?))
        },
    )?;
    table.set("FilterIPs", filter_fn.clone())?;
    table.set("filterIPs", filter_fn)?;

    let set_reverse_fn = lua.create_function(
        |_lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<()> {
            let argument = single_argument(args)?;
            let Value::Boolean(reverse) = argument else {
                return Err(runtime_error("invalid reverse flag"));
            };
            let matcher = userdata.borrow::<LuaIpMatcher>()?;
            let mut guard = matcher
                .0
                .lock()
                .map_err(|_| runtime_error("IP matcher lock poisoned"))?;
            guard.SetReverse(reverse);
            Ok(())
        },
    )?;
    table.set("SetReverse", set_reverse_fn.clone())?;
    table.set("setReverse", set_reverse_fn)?;

    let toggle_reverse_fn = lua.create_function(
        |_lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<()> {
            no_arguments(args)?;
            let matcher = userdata.borrow::<LuaIpMatcher>()?;
            let mut guard = matcher
                .0
                .lock()
                .map_err(|_| runtime_error("IP matcher lock poisoned"))?;
            guard.ToggleReverse();
            Ok(())
        },
    )?;
    table.set("ToggleReverse", toggle_reverse_fn.clone())?;
    table.set("toggleReverse", toggle_reverse_fn)?;

    lua.set_named_registry_value(IP_METHODS_KEY, &table)?;
    Ok(table)
}

fn domain_methods_table(lua: &Lua) -> mlua::Result<Table> {
    if let Some(table) = lua.named_registry_value::<Option<Table>>(DOMAIN_METHODS_KEY)? {
        return Ok(table);
    }
    let table = lua.create_table()?;

    let match_fn = lua.create_function(
        |lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<Value> {
            let argument = single_argument(args)?;
            let Value::String(domain) = argument else {
                return Err(runtime_error("invalid domain"));
            };
            let matcher = userdata.borrow::<LuaDomainMatcher>()?;
            let hits = matcher.0.Match(&domain.to_string_lossy());
            let result = lua.create_table()?;
            for (position, index) in hits.into_iter().enumerate() {
                result.set(position + 1, index as u32)?;
            }
            Ok(Value::Table(result))
        },
    )?;
    table.set("Match", match_fn.clone())?;
    table.set("match", match_fn)?;

    let match_any_fn = lua.create_function(
        |_lua, (userdata, args): (AnyUserData, MultiValue)| -> mlua::Result<Value> {
            let argument = single_argument(args)?;
            let Value::String(domain) = argument else {
                return Err(runtime_error("invalid domain"));
            };
            let matcher = userdata.borrow::<LuaDomainMatcher>()?;
            Ok(Value::Boolean(
                matcher.0.MatchAny(&domain.to_string_lossy()),
            ))
        },
    )?;
    table.set("MatchAny", match_any_fn.clone())?;
    table.set("matchAny", match_any_fn)?;

    lua.set_named_registry_value(DOMAIN_METHODS_KEY, &table)?;
    Ok(table)
}

impl UserData for LuaIpMatcher {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, _this, key: Value| {
            let Value::String(key) = key else {
                return Ok(Value::Nil);
            };
            let methods = ip_methods_table(lua)?;
            methods.get::<Value>(key.to_string_lossy().as_str())
        });
    }
}

impl UserData for LuaDomainMatcher {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Index, |lua, _this, key: Value| {
            let Value::String(key) = key else {
                return Ok(Value::Nil);
            };
            let methods = domain_methods_table(lua)?;
            methods.get::<Value>(key.to_string_lossy().as_str())
        });
    }
}

/// Makes `xray.geodata` available to `require` in a Lua state.
pub fn RegisterLua(lua: &Lua, loader: Arc<GeoDataLoader>) -> mlua::Result<()> {
    lua.preload_module("xray.geodata", {
        lua.create_function(move |lua, _args: MultiValue| {
            let module = lua.create_table()?;

            let ip_loader = loader.clone();
            module.set(
                "BuildIPMatcher",
                lua.create_function(move |lua, args: MultiValue| {
                    let rules = lua_rules(args)?;
                    let matcher = ip_loader
                        .compile_ips(&rules)
                        .map_err(|error| runtime_error(error.to_string()))?;
                    let userdata = lua.create_userdata(LuaIpMatcher(Mutex::new(matcher)))?;
                    Ok(Value::UserData(userdata))
                })?,
            )?;

            let domain_loader = loader.clone();
            module.set(
                "BuildDomainMatcher",
                lua.create_function(move |lua, args: MultiValue| {
                    let rules = lua_rules(args)?;
                    let matcher = domain_loader
                        .compile_domains(&rules, Domain_Type::Domain_Domain)
                        .map_err(|error| runtime_error(error.to_string()))?;
                    let userdata = lua.create_userdata(LuaDomainMatcher(matcher))?;
                    Ok(Value::UserData(userdata))
                })?,
            )?;

            Ok(module)
        })?
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lua_state() -> Lua {
        let lua = Lua::new();
        RegisterLua(&lua, Arc::new(GeoDataLoader::default())).unwrap();
        lua
    }

    #[test]
    fn ip_matcher_and_aliases() {
        let lua = lua_state();
        lua.load(
            r#"
            local geodata = require("xray.geodata")
            local matcher = geodata.BuildIPMatcher("127.0.0.0/8", "::1")
            assert(matcher.Match == matcher.match)
            assert(matcher.AnyMatch == matcher.anyMatch)
            assert(matcher.Matches == matcher.matches)
            assert(matcher.FilterIPs == matcher.filterIPs)
            assert(matcher.Reload == nil and matcher.reload == nil)
            assert(matcher.missing == nil)
            assert(not pcall(function() return -matcher end))
            assert(not pcall(function() return matcher ^ {} end))
            assert(not pcall(function() matcher:AnyMatch() end))
            assert(not pcall(function() matcher:AnyMatch(nil, true) end))
            assert(not pcall(function() matcher:Match(true) end))
            "#,
        )
        .exec()
        .unwrap();
    }

    #[test]
    fn domain_matcher_and_aliases() {
        let lua = lua_state();
        lua.load(
            r#"
            local geodata = require("xray.geodata")
            local matcher = geodata.BuildDomainMatcher("example.com", "full:other.com")
            assert(matcher:MatchAny("example.com"))
            assert(matcher:MatchAny("www.example.com"))
            assert(matcher:MatchAny("other.com"))
            assert(not matcher:MatchAny("www.other.com"))
            assert(#(matcher:Match("www.example.com")) == 1)
            assert(#(matcher:match("www.example.com")) == 1)
            assert(matcher:match("www.example.com")[1] == 0)
            assert(matcher.Match == matcher.match)
            assert(matcher.MatchAny == matcher.matchAny)
            assert(matcher.Reload == nil and matcher.reload == nil)
            assert(not pcall(function() matcher:MatchAny(123) end))
            assert(not pcall(function() matcher:MatchAny("example.com", true) end))
            assert(not pcall(function() matcher:Match(123) end))
            "#,
        )
        .exec()
        .unwrap();
    }

    #[test]
    fn invalid_rules_and_ip_slices() {
        let lua = lua_state();
        let ip =
            xray_common::lua::NewIPSliceUserData(&lua, vec!["127.0.0.1".parse().unwrap()]).unwrap();
        let ips = xray_common::lua::NewIPSliceUserData(
            &lua,
            vec!["127.0.0.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
        )
        .unwrap();
        lua.globals().set("ip", &ip).unwrap();
        lua.globals().set("ips", &ips).unwrap();
        lua.load(
            r#"
            local geodata = require("xray.geodata")
            local matcher = geodata.BuildIPMatcher("127.0.0.0/8")
            assert(matcher:Match(ip))
            assert(matcher:AnyMatch(ips))
            assert(not matcher:Matches(ips))
            local matched, unmatched = matcher:FilterIPs(ips)
            assert(type(matched) == "userdata" and type(unmatched) == "userdata")
            assert(#matched == 1 and #unmatched == 1)
            local matched2, unmatched2 = matcher:FilterIPs(nil)
            assert(#matched2 == 0 and #unmatched2 == 0)
            matcher:SetReverse(true)
            assert(not matcher:Match(ip))
            matcher:ToggleReverse()
            assert(matcher:Match(ip))
            assert(not pcall(function() geodata.BuildIPMatcher("not-an-ip") end))
            assert(not pcall(function() geodata.BuildDomainMatcher("example.com", true) end))
            "#,
        )
        .exec()
        .unwrap();
    }
}
