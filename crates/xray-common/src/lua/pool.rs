//! Thread-safe pool of reusable Lua states (port of `common/lua/pool.go`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mlua::Lua;

use crate::{Result, XrayError};

use super::program::{LuaState, Program, RegisterCallback, create_state};

const MAX_IDLE_STATES: usize = 16;

/// Lends one initialized Lua state at a time to each caller.
pub struct Pool {
    program: Program,
    register: Arc<RegisterCallback>,
    idle: Mutex<Vec<LuaState>>,
    closed: AtomicBool,
}

impl Pool {
    /// Creates a pool after testing program initialization by creating one state.
    pub fn New<F>(program: Program, register: F) -> Result<Self>
    where
        F: Fn(&Lua) -> mlua::Result<()> + Send + Sync + 'static,
    {
        let register: Arc<RegisterCallback> = Arc::new(register);
        let first = create_state(&program, register.as_ref())?;
        Ok(Self {
            program,
            register,
            idle: Mutex::new(vec![first]),
            closed: AtomicBool::new(false),
        })
    }

    /// Runs work on an exclusive state and returns it to the pool on success.
    /// A state whose work fails or hits the instruction watchdog is discarded.
    pub fn WithState<R, F>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&Lua) -> Result<R>,
    {
        if self.closed.load(Ordering::Acquire) {
            return Err(XrayError::Closed);
        }

        let state = {
            let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
            if self.closed.load(Ordering::Acquire) {
                return Err(XrayError::Closed);
            }
            idle.pop()
        };
        let state = match state {
            Some(state) => state,
            None => create_state(&self.program, self.register.as_ref())?,
        };
        state.reset_budget();

        match f(&state.lua) {
            Ok(result) => {
                let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
                if !self.closed.load(Ordering::Acquire) && idle.len() < MAX_IDLE_STATES {
                    idle.push(state);
                }
                Ok(result)
            }
            Err(error) => Err(error),
        }
    }

    /// Stops future acquisitions and closes all idle states.
    pub fn Close(&self) {
        self.closed.store(true, Ordering::Release);
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.clear();
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.Close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lua::utils::PushError;
    use crate::lua::{NewIPSliceUserData, ReadError, ReadIPSliceUserData};
    use mlua::Value;
    use std::time::{Duration, Instant};

    fn lua_err(error: mlua::Error) -> XrayError {
        XrayError::Protocol(error.to_string())
    }

    #[test]
    fn states_reuse_and_discard_after_failure() {
        let program = Program::Compile(
            "state.lua",
            "function next() n = (n or 0) + 1; return n end function fail() error('boom', 0) end",
        )
        .unwrap();
        let pool = Pool::New(program, |_| Ok(())).unwrap();
        let first: i64 = pool
            .WithState(|lua| lua.load("return next()").eval().map_err(lua_err))
            .unwrap();
        let second: i64 = pool
            .WithState(|lua| lua.load("return next()").eval().map_err(lua_err))
            .unwrap();
        assert_eq!((first, second), (1, 2));

        let failed = pool.WithState(|lua| lua.load("fail()").exec().map_err(lua_err));
        assert!(failed.is_err());
        let fresh: i64 = pool
            .WithState(|lua| lua.load("return next()").eval().map_err(lua_err))
            .unwrap();
        assert_eq!(fresh, 1);

        pool.Close();
        assert!(matches!(pool.WithState(|_| Ok(())), Err(XrayError::Closed)));
    }

    #[test]
    fn sandbox_blocks_unsafe_globals_and_hosts_only_preloaded_modules() {
        let program = Program::Compile(
            "sandbox.lua",
            r#"
            assert(package == nil)
            for _, name in ipairs({"io", "debug", "coroutine", "dofile", "loadfile", "load",
                "loadstring", "getfenv", "setfenv", "collectgarbage", "module",
                "getmetatable", "setmetatable", "rawget", "rawset", "newproxy", "print"}) do
                assert(_G[name] == nil, name)
            end
            for _, name in ipairs({"execute", "exit", "getenv", "remove", "rename", "tmpname"}) do
                assert(os[name] == nil, "os." .. name)
            end
            assert(type(os.time) == "function" and type(os.clock) == "function")
            assert(string.dump == nil and math.randomseed == nil)
            local helper = require("xray.test")
            assert(helper.value == "ok" and helper == require("xray.test"))
            assert(not pcall(require, "escape"))
            assert(require("_G") == _G)
            assert(not pcall(require, "io"))
            "#,
        )
        .unwrap();
        let loads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let loads_for_register = loads.clone();
        let pool = Pool::New(program, move |lua| {
            let module = lua.create_table()?;
            module.set("value", "ok")?;
            let loads = loads_for_register.clone();
            let loads = Arc::new(loads);
            let module_for_loader = module.clone();
            let loader = lua.create_function(move |_, ()| {
                loads.fetch_add(1, Ordering::SeqCst);
                Ok(module_for_loader.clone())
            })?;
            lua.preload_module("xray.test", loader)?;
            Ok(())
        })
        .unwrap();
        pool.WithState(|lua| {
            lua.load("local helper = require('xray.test'); assert(helper.value == 'ok')")
                .set_name("<string>")
                .exec()
                .map_err(lua_err)
        })
        .unwrap();
        assert_eq!(loads.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn sandbox_redacts_addresses_and_preserves_native_errors() {
        let program = Program::Compile(
            "redact.lua",
            r#"
            assert(tostring(nativeError) == "lookup failed at <address>")
            assert(string.format("%s", nativeError) == "lookup failed at <address>")
            local ok, err = pcall(error, "failure at 0xDEADbeef and 2001:db8::1", 0)
            assert(not ok and err == "failure at <address> and 2001:db8::1")
            ok, err = pcall(error, "plain", 0)
            assert(not ok and err == "plain")
            ok, err = xpcall(function() error("inside 0x12", 0) end, function(caught)
                assert(caught == "inside <address>")
                return "handled: " .. caught
            end)
            assert(not ok and err == "handled: inside <address>")
        "#,
        )
        .unwrap();
        let pool = Pool::New(program, |lua| {
            let native = PushError(lua, Some("lookup failed at 0x12Ab"))?;
            lua.globals().set("nativeError", native)
        })
        .unwrap();
        pool.WithState(|_| Ok(())).unwrap();
    }

    #[test]
    fn watchdog_aborts_infinite_loops_and_recovers() {
        let start = Instant::now();
        let program =
            Program::Compile("loop.lua", "function spin() while true do end end").unwrap();
        let pool = Pool::New(program, |_| Ok(())).unwrap();
        let result = pool.WithState(|lua| lua.load("spin()").exec().map_err(lua_err));
        assert!(result.is_err(), "infinite loop must abort");
        let message = result.unwrap_err().to_string();
        assert!(
            message.contains("instruction limit"),
            "unexpected watchdog error: {message}"
        );
        assert!(start.elapsed() < Duration::from_secs(10));

        let recovered: i64 = pool
            .WithState(|lua| lua.load("return 40 + 2").eval().map_err(lua_err))
            .unwrap();
        assert_eq!(recovered, 42);
    }

    #[test]
    fn watchdog_aborts_infinite_loop_during_program_init() {
        let start = Instant::now();
        let program = Program::Compile("init-loop.lua", "while true do end").unwrap();
        let result = Pool::New(program, |_| Ok(()));
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn pool_is_thread_safe() {
        let program =
            Program::Compile("concurrent.lua", "function answer() return 42 end").unwrap();
        let pool = Arc::new(Pool::New(program, |_| Ok(())).unwrap());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let pool = pool.clone();
                std::thread::spawn(move || {
                    for _ in 0..5 {
                        let value: i64 = pool
                            .WithState(|lua| lua.load("return answer()").eval().map_err(lua_err))
                            .unwrap();
                        assert_eq!(value, 42);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    }

    #[test]
    fn ip_slice_helpers_are_available_to_programs() {
        let program = Program::Compile(
            "ips.lua",
            r#"
            function get_ips() return ips end
            function first_ip_string() return ips[1]:String() end
            "#,
        )
        .unwrap();
        let pool = Pool::New(program, |lua| {
            lua.globals().set(
                "ips",
                NewIPSliceUserData(lua, vec!["192.0.2.1".parse().unwrap()])?,
            )?;
            let read_error = lua.create_function(|_, value: Value| {
                ReadError(value, "invalid error").map_err(mlua::Error::external)
            })?;
            lua.globals().set("read_error", read_error)
        })
        .unwrap();
        pool.WithState(|lua| {
            assert_eq!(
                lua.load("return first_ip_string()")
                    .eval::<String>()
                    .map_err(lua_err)
                    .unwrap(),
                "192.0.2.1"
            );
            let value: Value = lua.load("return get_ips()").eval().map_err(lua_err)?;
            assert_eq!(
                ReadIPSliceUserData(value, "invalid ips").unwrap(),
                vec!["192.0.2.1".parse::<std::net::IpAddr>().unwrap()]
            );
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn compile_rejects_syntax_errors() {
        let error = Program::Compile("broken.lua", "function broken(").unwrap_err();
        let message = error.to_string();
        assert!(message.contains("broken.lua"), "{message}");
    }
}
