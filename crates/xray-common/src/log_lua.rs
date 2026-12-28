//! Lua `xray.log` module preload (port of `common/log/lua.go`).

use mlua::{Lua, Table, Value, Variadic};

use crate::log::{GeneralMessage, GetSeverity, Record, Severity};

/// Makes `require("xray.log")` available in a Lua state.
pub fn RegisterLua(lua: &Lua) -> mlua::Result<()> {
    let loader = lua.create_function(|lua, ()| {
        let module = lua.create_table()?;
        for (name, severity) in [
            ("Debug", Severity::Debug),
            ("Info", Severity::Info),
            ("Warning", Severity::Warning),
            ("Error", Severity::Error),
        ] {
            let write =
                lua.create_function(move |lua, args: Variadic<Value>| -> mlua::Result<()> {
                    if GetSeverity() < severity {
                        return Ok(());
                    }
                    let mut content = String::new();
                    // Prefix with the calling script's filename.
                    if let Some(source) = lua
                        .inspect_stack(1, |debug| debug.source().source.map(|s| s.into_owned()))
                        .flatten()
                        && !source.is_empty()
                    {
                        content.push_str(&source_prefix(&source));
                    }
                    for value in args.into_iter() {
                        content.push_str(&value.to_string()?);
                    }
                    Record(&GeneralMessage {
                        Severity: severity,
                        Content: content,
                    });
                    Ok(())
                })?;
            module.set(name, write)?;
        }
        Ok(module)
    })?;
    package_preload(lua)?.set("xray.log", loader)?;
    Ok(())
}

fn package_preload(lua: &Lua) -> mlua::Result<Table> {
    let package = match lua.globals().get::<Table>("package") {
        Ok(package) => package,
        Err(_) => {
            let loaded: Table = lua.named_registry_value("_LOADED")?;
            loaded.get::<Table>("package")?
        }
    };
    match package.get::<Table>("preload") {
        Ok(preload) => Ok(preload),
        Err(_) => {
            let preload = lua.create_table()?;
            package.set("preload", preload.clone())?;
            Ok(preload)
        }
    }
}

fn source_prefix(source: &str) -> String {
    let stripped = source
        .strip_prefix('@')
        .or_else(|| source.strip_prefix('='))
        .unwrap_or(source);
    let base = stripped.rsplit('/').next().unwrap_or(stripped);
    format!("{base}: ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::{ClearHandler, Handler, Message, RegisterHandler};
    use crate::lua::PushError;
    use std::sync::{Arc, Mutex};

    struct CaptureHandler {
        messages: Mutex<Vec<(Severity, String)>>,
        level: Severity,
    }

    impl Handler for CaptureHandler {
        fn Handle(&self, msg: &dyn Message) {
            let severity = msg
                .as_any()
                .and_then(|any| any.downcast_ref::<GeneralMessage>())
                .map(|msg| msg.Severity)
                .unwrap_or(Severity::Unknown);
            self.messages.lock().unwrap().push((severity, msg.String()));
        }

        fn Severity(&self) -> Severity {
            self.level
        }
    }

    fn logging_script() -> &'static str {
        r##"
        local log = require("xray.log")
        assert(log == require("xray.log"))
        log.Debug("query: ", "example.com")
        log.Info("count=", 42, ", enabled=", true, ", value=", nil)
        log.Warning(setmetatable({}, {
            __tostring = function() return "fallback" end
        }))
        assert(select("#", log.Error("failed")) == 0)
        log.Error("DNS failed: ", nativeError)
        log.Warning(nativeError)
        local ok, err = pcall(function() error("Lua failure", 0) end)
        assert(not ok)
        log.Error(err)
        local calls = 0
        local custom = setmetatable({}, {
            __tostring = function() calls = calls + 1; return "custom" end
        })
        log.Info(custom, custom)
        assert(calls == 2)
        log.Info("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l")
        log.Info()
        function logHook()
            log.Info("hook")
        end
        "##
    }

    #[test]
    fn lua_log_matches_upstream_messages() {
        let _guard = crate::log::TEST_LOCK.lock().unwrap();
        ClearHandler();
        let handler = Arc::new(CaptureHandler {
            messages: Mutex::new(Vec::new()),
            level: Severity::Debug,
        });
        RegisterHandler(handler.clone());

        let lua = Lua::new();
        RegisterLua(&lua).unwrap();
        lua.globals()
            .set(
                "nativeError",
                PushError(&lua, Some("lookup failed: upstream timeout")).unwrap(),
            )
            .unwrap();
        lua.load(logging_script())
            .set_name("@/tmp/x/logging.lua")
            .exec()
            .unwrap();
        lua.load("logHook()\nrequire('xray.log').Info('anonymous')")
            .set_name("<string>")
            .exec()
            .unwrap();
        lua.load(
            r#"
            local log = require("xray.log")
            log.Info("other")
            logHook()
            log.Info("other again")
            "#,
        )
        .set_name("@/tmp/y/other.lua")
        .exec()
        .unwrap();

        let want = [
            (Severity::Debug, "[Debug] logging.lua: query: example.com"),
            (
                Severity::Info,
                "[Info] logging.lua: count=42, enabled=true, value=nil",
            ),
            (Severity::Warning, "[Warning] logging.lua: fallback"),
            (Severity::Error, "[Error] logging.lua: failed"),
            (
                Severity::Error,
                "[Error] logging.lua: DNS failed: lookup failed: upstream timeout",
            ),
            (
                Severity::Warning,
                "[Warning] logging.lua: lookup failed: upstream timeout",
            ),
            (Severity::Error, "[Error] logging.lua: Lua failure"),
            (Severity::Info, "[Info] logging.lua: customcustom"),
            (Severity::Info, "[Info] logging.lua: abcdefghijkl"),
            (Severity::Info, "[Info] logging.lua: "),
            (Severity::Info, "[Info] logging.lua: hook"),
            (Severity::Info, "[Info] <string>: anonymous"),
            (Severity::Info, "[Info] other.lua: other"),
            (Severity::Info, "[Info] logging.lua: hook"),
            (Severity::Info, "[Info] other.lua: other again"),
        ];
        let got = handler.messages.lock().unwrap();
        assert_eq!(got.len(), want.len(), "messages: {got:?}");
        for (index, (severity, message)) in want.iter().enumerate() {
            assert_eq!(
                (&got[index].0, got[index].1.as_str()),
                (severity, *message),
                "message {index}"
            );
        }
        drop(got);
        ClearHandler();
    }

    #[test]
    fn lua_log_respects_handler_severity() {
        let _guard = crate::log::TEST_LOCK.lock().unwrap();
        let lua = Lua::new();
        RegisterLua(&lua).unwrap();
        for level in [
            Severity::Unknown,
            Severity::Error,
            Severity::Warning,
            Severity::Info,
            Severity::Debug,
            Severity::Warning,
        ] {
            ClearHandler();
            let handler = Arc::new(CaptureHandler {
                messages: Mutex::new(Vec::new()),
                level,
            });
            RegisterHandler(handler.clone());
            let want: Vec<Severity> = [
                Severity::Error,
                Severity::Warning,
                Severity::Info,
                Severity::Debug,
            ]
            .into_iter()
            .filter(|severity| *severity <= level)
            .collect();
            let script = format!(
                r##"
                local log = require("xray.log")
                local calls = 0
                local value = setmetatable({{}}, {{
                    __tostring = function() calls = calls + 1; return "message" end
                }})
                for _, write in ipairs({{log.Error, log.Warning, log.Info, log.Debug}}) do
                    assert(select("#", write(value)) == 0)
                end
                assert(calls == {})
                "##,
                want.len()
            );
            lua.load(script).set_name("<string>").exec().unwrap();
            let got = handler.messages.lock().unwrap();
            assert_eq!(got.len(), want.len(), "level {level}");
            for (index, severity) in want.iter().enumerate() {
                assert_eq!(got[index].0, *severity);
                assert_eq!(got[index].1, format!("[{}] <string>: message", severity));
            }
        }
        ClearHandler();
    }

    #[test]
    fn lua_log_is_available_in_sandboxed_pool_state() {
        let _guard = crate::log::TEST_LOCK.lock().unwrap();
        ClearHandler();
        let handler = Arc::new(CaptureHandler {
            messages: Mutex::new(Vec::new()),
            level: Severity::Debug,
        });
        RegisterHandler(handler.clone());
        let program = crate::lua::Program::Compile(
            "script.lua",
            "local log = require('xray.log'); log.Warning('sandboxed')",
        )
        .unwrap();
        let pool = crate::lua::Pool::New(program, RegisterLua).unwrap();
        pool.Close();
        let got = handler.messages.lock().unwrap();
        assert_eq!(
            got.as_slice(),
            &[(
                Severity::Warning,
                "[Warning] script.lua: sandboxed".to_string()
            )]
        );
        drop(got);
        ClearHandler();
    }
}
