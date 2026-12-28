//! Lua value conversion helpers (port of `common/lua/utils.go`).

use std::net::IpAddr;

use mlua::{AnyUserData, Lua, MetaMethod, UserData, UserDataMethods, Value};

use crate::{Result, XrayError};

/// Native error pushed into Lua as userdata, preserving the original message.
#[derive(Debug, Clone)]
pub(crate) struct LuaNativeError(pub String);

impl UserData for LuaNativeError {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("Error", |_, this, ()| Ok(this.0.clone()));
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.0.clone()));
    }
}

/// Single immutable IP address userdata.
struct LuaIP(IpAddr);

impl UserData for LuaIP {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("String", |_, this, ()| Ok(this.0.to_string()));
        methods.add_method("Equal", |_, this, other: Value| {
            Ok(match other {
                Value::UserData(ud) => ud
                    .borrow::<LuaIP>()
                    .map(|other| other.0 == this.0)
                    .unwrap_or(false),
                _ => false,
            })
        });
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.0.to_string()));
        methods.add_meta_function(MetaMethod::Eq, |_, (a, b): (Value, Value)| {
            let a = match a {
                Value::UserData(ud) => ud.borrow::<LuaIP>().ok().map(|ip| ip.0),
                _ => None,
            };
            let b = match b {
                Value::UserData(ud) => ud.borrow::<LuaIP>().ok().map(|ip| ip.0),
                _ => None,
            };
            Ok(matches!((a, b), (Some(a), Some(b)) if a == b))
        });
    }
}

/// Read-only IP slice userdata.
struct LuaIPSlice(Vec<IpAddr>);

impl LuaIPSlice {
    fn joined(&self) -> String {
        self.0
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn get(&self, key: &Value) -> Option<IpAddr> {
        let index = match key {
            Value::Integer(i) => *i,
            Value::Number(n) if n.is_finite() && n.trunc() == *n => *n as i64,
            _ => return None,
        };
        if index < 1 {
            return None;
        }
        self.0.get((index - 1) as usize).copied()
    }
}

impl UserData for LuaIPSlice {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("String", |_, this, ()| Ok(this.joined()));
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| Ok(this.0.len()));
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| Ok(this.joined()));
        methods.add_meta_method(MetaMethod::Index, |lua, this, key: Value| {
            match this.get(&key) {
                Some(ip) => Ok(Value::UserData(lua.create_userdata(LuaIP(ip))?)),
                None => Ok(Value::Nil),
            }
        });
        methods.add_meta_method(
            MetaMethod::NewIndex,
            |_, _, (_key, _value): (Value, Value)| -> mlua::Result<()> {
                Err(mlua::Error::RuntimeError("slice is read-only".into()))
            },
        );
    }
}

/// Pushes a Lua string value.
pub fn PushString(lua: &Lua, value: &str) -> mlua::Result<Value> {
    Ok(Value::String(lua.create_string(value)?))
}

/// Pushes `nil` for `None`, or a native error userdata carrying the message.
pub fn PushError(lua: &Lua, err: Option<&str>) -> mlua::Result<Value> {
    match err {
        None => Ok(Value::Nil),
        Some(message) => {
            let userdata = lua.create_userdata(LuaNativeError(message.to_string()))?;
            Ok(Value::UserData(userdata))
        }
    }
}

fn invalid(msg: &str) -> XrayError {
    XrayError::Protocol(msg.to_string())
}

/// Accepts `nil`, a native error userdata, or a Lua string.
pub fn ReadError(value: Value, msg: &str) -> Result<()> {
    match value {
        Value::Nil => Ok(()),
        Value::String(string) => {
            let text = string.to_str().map_err(|_| invalid(msg))?.to_string();
            Err(XrayError::Protocol(text))
        }
        Value::UserData(userdata) => {
            if let Ok(error) = userdata.borrow::<LuaNativeError>() {
                return Err(XrayError::Protocol(error.0.clone()));
            }
            Err(invalid(msg))
        }
        Value::Error(error) => Err(XrayError::Protocol(error.to_string())),
        _ => Err(invalid(msg)),
    }
}

/// Accepts only integral Lua numbers in the `uint32` range.
pub fn ReadUint32(value: Value, msg: &str) -> Result<u32> {
    match value {
        Value::Integer(number) if (0..=u32::MAX as i64).contains(&number) => Ok(number as u32),
        Value::Number(number)
            if number.is_finite()
                && number >= 0.0
                && number <= u32::MAX as f64
                && number.trunc() == number =>
        {
            Ok(number as u32)
        }
        _ => Err(invalid(msg)),
    }
}

/// Creates a read-only IP slice userdata supporting `#t`, `t[i]`, `:String()` and `tostring`.
pub fn NewIPSliceUserData(lua: &Lua, ips: Vec<IpAddr>) -> mlua::Result<AnyUserData> {
    lua.create_userdata(LuaIPSlice(ips))
}

fn read_ip_ud(ud: &AnyUserData) -> Option<IpAddr> {
    if let Ok(ip) = ud.borrow::<LuaIP>() {
        return Some(ip.0);
    }
    None
}

/// Reads an IP slice userdata, a single IP userdata, or a Lua array of IPs.
pub fn ReadIPSliceUserData(value: Value, msg: &str) -> Result<Vec<IpAddr>> {
    match value {
        Value::UserData(userdata) => {
            if let Ok(slice) = userdata.borrow::<LuaIPSlice>() {
                Ok(slice.0.clone())
            } else if let Some(ip) = read_ip_ud(&userdata) {
                Ok(vec![ip])
            } else {
                Err(invalid(msg))
            }
        }
        Value::Table(table) => {
            let mut ips = Vec::new();
            let len = table.raw_len();
            for index in 1..=len {
                let value: Value = table.raw_get(index).map_err(|_| invalid(msg))?;
                match value {
                    Value::String(string) => {
                        let text = string.to_str().map_err(|_| invalid(msg))?;
                        ips.push(text.parse::<IpAddr>().map_err(|_| invalid(msg))?);
                    }
                    Value::UserData(userdata) => {
                        let Some(ip) = read_ip_ud(&userdata) else {
                            return Err(invalid(msg));
                        };
                        ips.push(ip);
                    }
                    _ => return Err(invalid(msg)),
                }
            }
            Ok(ips)
        }
        Value::String(string) => {
            let text = string.to_str().map_err(|_| invalid(msg))?;
            text.parse::<IpAddr>()
                .map(|ip| vec![ip])
                .map_err(|_| invalid(msg))
        }
        _ => Err(invalid(msg)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lua::Pool;

    #[test]
    fn push_string_and_error_roundtrip() {
        let lua = Lua::new();
        let s = PushString(&lua, "hello").unwrap();
        assert_eq!(s.to_string().unwrap(), "hello");

        assert!(ReadError(PushError(&lua, None).unwrap(), "bad").is_ok());
        let err = PushError(&lua, Some("upstream failed")).unwrap();
        let e = ReadError(err.clone(), "bad").unwrap_err();
        assert!(e.to_string().contains("upstream failed"));
        assert_eq!(err.to_string().unwrap(), "upstream failed");

        let e = ReadError(
            Value::String(lua.create_string("script failed").unwrap()),
            "bad",
        )
        .unwrap_err();
        assert!(e.to_string().contains("script failed"));

        for value in [
            Value::Boolean(true),
            Value::Integer(1),
            Value::Table(lua.create_table().unwrap()),
        ] {
            let e = ReadError(value, "invalid error").unwrap_err();
            assert!(e.to_string().contains("invalid error"));
        }
    }

    #[test]
    fn read_uint32_rules() {
        let lua = Lua::new();
        assert_eq!(ReadUint32(Value::Integer(0), "invalid number").unwrap(), 0);
        assert_eq!(
            ReadUint32(Value::Number(45.0), "invalid number").unwrap(),
            45
        );
        assert_eq!(
            ReadUint32(Value::Number(u32::MAX as f64), "invalid number").unwrap(),
            u32::MAX
        );
        for value in [
            Value::Number(1.5),
            Value::Number(-1.0),
            Value::Number(u32::MAX as f64 + 1.0),
            Value::Number(f64::NAN),
            Value::Number(f64::INFINITY),
            Value::Number(f64::NEG_INFINITY),
            Value::Nil,
            Value::String(lua.create_string("45").unwrap()),
            Value::Boolean(true),
        ] {
            let err = ReadUint32(value, "invalid number").unwrap_err();
            assert!(err.to_string().contains("invalid number"));
        }
    }

    #[test]
    fn ip_slice_userdata_behaviour() {
        let lua = Lua::new();
        let ips: Vec<IpAddr> = vec!["192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let ud = NewIPSliceUserData(&lua, ips.clone()).unwrap();
        lua.globals().set("ips", ud.clone()).unwrap();
        lua.load(
            r#"
            assert(#ips == 2)
            assert(ips[1]:String() == "192.0.2.1")
            assert(tostring(ips[1]) == "192.0.2.1")
            assert(tostring(ips[2]) == "2001:db8::1")
            assert(tostring(ips) == "192.0.2.1, 2001:db8::1")
            assert(ips[3] == nil)
            local ok, err = pcall(function() ips[1] = "1.2.3.4" end)
            assert(not ok and string.find(tostring(err), "read-only", 1, true))
            assert(ips[1]:Equal(ips[1]))
            assert(not ips[1]:Equal(ips[2]))
        "#,
        )
        .exec()
        .unwrap();

        let value = lua.globals().get::<Value>("ips").unwrap();
        assert_eq!(ReadIPSliceUserData(value.clone(), "bad").unwrap(), ips);
        let first: Value = lua.load("return ips[1]").eval().unwrap();
        assert_eq!(ReadIPSliceUserData(first, "bad").unwrap(), vec![ips[0]]);
        let from_table: Value = lua
            .load(r#"return {"10.0.0.1", "2001:db8::2"}"#)
            .eval()
            .unwrap();
        assert_eq!(
            ReadIPSliceUserData(from_table, "bad").unwrap(),
            vec![
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "2001:db8::2".parse::<IpAddr>().unwrap()
            ]
        );
    }

    #[test]
    fn lua_pool_registers_and_supports_helpers() {
        let program = crate::lua::Program::Compile(
            "test.lua",
            "function read_ips() return ips end function read_n() return ReadUint32Input(42) end",
        )
        .unwrap();
        let pool = Pool::New(program, |lua| {
            lua.globals().set(
                "ips",
                NewIPSliceUserData(lua, vec!["127.0.0.1".parse().unwrap()])?,
            )?;
            let read_uint32 = lua.create_function(|_, value: Value| {
                ReadUint32(value, "invalid number").map_err(mlua::Error::external)
            })?;
            lua.globals().set("ReadUint32Input", read_uint32)
        })
        .unwrap();
        pool.WithState(|lua| {
            let value: Value = lua.load("return read_ips()").eval().map_err(map_mlua)?;
            let ips = ReadIPSliceUserData(value, "bad")?;
            assert_eq!(ips, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
            let n: u32 = lua
                .load("return ReadUint32Input(42)")
                .eval::<Value>()
                .map_err(map_mlua)
                .and_then(|v| ReadUint32(v, "bad"))?;
            assert_eq!(n, 42);
            Ok(())
        })
        .unwrap();
    }

    fn map_mlua(error: mlua::Error) -> XrayError {
        XrayError::Protocol(error.to_string())
    }
}
