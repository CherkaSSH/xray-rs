//! Shared Lua programs and sandboxed state initialization (port of `common/lua/program.go`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mlua::{
    Function, HookTriggers, Lua, LuaOptions, MultiValue, StdLib, Table, Value, Variadic, VmState,
};
use regex::Regex;

use crate::{Result, XrayError};

use super::privileged::{
    VerifyPrivilegedScript, has_privileged_signature, is_privileged_key_configured,
};
use super::utils::LuaNativeError;

pub(crate) type RegisterCallback = dyn Fn(&Lua) -> mlua::Result<()> + Send + Sync + 'static;

/// Maximum number of Lua instructions one state may execute per call.
pub(crate) const MAX_INSTRUCTIONS: u64 = 20_000_000;
pub(crate) const INSTRUCTION_STEP: u32 = 10_000;

/// Immutable Lua program executed by independent states.
#[derive(Debug, Clone)]
pub struct Program {
    pub Name: String,
    pub Source: String,
    pub Privileged: bool,
}

impl Program {
    /// Compiles an inline script source under `name`, honoring privileged signatures.
    pub fn Compile(name: impl Into<String>, source: impl Into<String>) -> Result<Self> {
        Self::CompileWithOptions(name, source, true)
    }

    /// Compiles an inline script source. When `privileged_allowed` is false,
    /// signature authorization is skipped and the program always runs sandboxed.
    pub fn CompileWithOptions(
        name: impl Into<String>,
        source: impl Into<String>,
        privileged_allowed: bool,
    ) -> Result<Self> {
        let name = name.into();
        let source = source.into();
        let privileged = if privileged_allowed
            && (is_privileged_key_configured() || has_privileged_signature(&source))
        {
            VerifyPrivilegedScript(&source)?
        } else {
            false
        };

        let lua = Lua::new_with(StdLib::NONE, LuaOptions::default())
            .map_err(|e| XrayError::Config(e.to_string()))?;
        lua.load(source.as_str())
            .set_name(chunk_name(&name))
            .into_function()
            .map_err(|e| XrayError::Config(e.to_string()))?;

        Ok(Self {
            Name: name,
            Source: source,
            Privileged: privileged,
        })
    }
}

pub(crate) struct LuaState {
    pub lua: Lua,
    pub budget: Arc<AtomicU64>,
}

impl LuaState {
    pub(crate) fn reset_budget(&self) {
        self.budget.store(MAX_INSTRUCTIONS, Ordering::Relaxed);
    }
}

pub(crate) fn chunk_name(name: &str) -> String {
    if name.starts_with('@') || name.starts_with('=') {
        name.to_string()
    } else if name.starts_with('[') {
        format!("={name}")
    } else {
        format!("@{name}")
    }
}

pub(crate) fn create_state(program: &Program, register: &RegisterCallback) -> Result<LuaState> {
    let lua = if program.Privileged {
        // Privileged scripts are signature-authorized and get the full library set.
        unsafe { Lua::unsafe_new() }
    } else {
        let lua = Lua::new_with(StdLib::NONE, LuaOptions::default())
            .map_err(|e| XrayError::Config(e.to_string()))?;
        lua.load_std_libs(
            StdLib::PACKAGE | StdLib::TABLE | StdLib::STRING | StdLib::MATH | StdLib::OS,
        )
        .map_err(|e| XrayError::Config(e.to_string()))?;
        sandbox(&lua).map_err(|e| XrayError::Config(e.to_string()))?;
        lua
    };

    let budget = install_watchdog(&lua).map_err(|e| XrayError::Config(e.to_string()))?;
    budget.store(MAX_INSTRUCTIONS, Ordering::Relaxed);

    register(&lua).map_err(|e| XrayError::Config(e.to_string()))?;

    if !program.Privileged {
        // Hide package internals to prevent data snooping and sandbox escape.
        lua.globals()
            .set("package", Value::Nil)
            .map_err(|e| XrayError::Config(e.to_string()))?;
    }

    lua.load(program.Source.as_str())
        .set_name(chunk_name(&program.Name))
        .exec()
        .map_err(|e| XrayError::Protocol(e.to_string()))?;

    Ok(LuaState { lua, budget })
}

fn install_watchdog(lua: &Lua) -> mlua::Result<Arc<AtomicU64>> {
    let budget = Arc::new(AtomicU64::new(MAX_INSTRUCTIONS));
    let remaining = budget.clone();
    lua.set_global_hook(
        HookTriggers::new().every_nth_instruction(INSTRUCTION_STEP),
        move |_lua, _debug| {
            let current = remaining.load(Ordering::Relaxed);
            if current <= INSTRUCTION_STEP as u64 {
                remaining.store(0, Ordering::Relaxed);
                Err(mlua::Error::RuntimeError(
                    "Lua execution instruction limit exceeded".to_string(),
                ))
            } else {
                remaining.store(current - INSTRUCTION_STEP as u64, Ordering::Relaxed);
                Ok(VmState::Continue)
            }
        },
    )?;
    Ok(budget)
}

fn redact_memory_addresses(message: &str) -> String {
    static PATTERN: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new("0[xX][0-9a-fA-F]+").expect("valid regex"));
    if !message.contains("0x") && !message.contains("0X") {
        return message.to_string();
    }
    PATTERN.replace_all(message, "<address>").into_owned()
}

fn sandbox_to_string(lua: &Lua, value: &Value) -> mlua::Result<String> {
    match value {
        Value::Nil
        | Value::Boolean(_)
        | Value::Integer(_)
        | Value::Number(_)
        | Value::String(_) => value.to_string(),
        Value::UserData(userdata) => {
            if let Ok(error) = userdata.borrow::<LuaNativeError>() {
                return Ok(redact_memory_addresses(&error.0));
            }
            let has_tostring = userdata
                .metatable()
                .ok()
                .and_then(|metatable| metatable.get::<Value>("__tostring").ok())
                .is_some_and(|value| matches!(value, Value::Function(_)));
            if has_tostring {
                let text = value.to_string()?;
                Ok(redact_memory_addresses(&text))
            } else {
                Ok("<opaque>".to_string())
            }
        }
        Value::Error(error) => Ok(redact_memory_addresses(&error.to_string())),
        _ => {
            let _ = lua;
            Ok("<opaque>".to_string())
        }
    }
}

fn redact_results(lua: &Lua, mut values: Vec<Value>) -> mlua::Result<Vec<Value>> {
    if matches!(values.first(), Some(Value::Boolean(false)))
        && let Some(Value::String(string)) = values.get(1)
    {
        let text = string.to_str()?.to_string();
        let redacted = redact_memory_addresses(&text);
        if redacted != text {
            values[1] = Value::String(lua.create_string(redacted)?);
        }
    }
    Ok(values)
}

fn sandbox(lua: &Lua) -> mlua::Result<()> {
    let globals = lua.globals();

    for name in [
        "io",
        "debug",
        "channel",
        "ch",
        "coroutine",
        "dofile",
        "loadfile",
        "load",
        "loadstring",
        "getfenv",
        "setfenv",
        "getmetatable",
        "setmetatable",
        "rawget",
        "rawset",
        "collectgarbage",
        "module",
        "newproxy",
        "print",
        "_printregs",
    ] {
        globals.set(name, Value::Nil)?;
    }

    if let Ok(os) = globals.get::<Table>("os") {
        let mut remove = Vec::new();
        for pair in os.pairs::<Value, Value>() {
            let (key, _) = pair?;
            if let Value::String(key) = key {
                let key = key.to_str()?.to_string();
                if !matches!(key.as_str(), "clock" | "date" | "difftime" | "time") {
                    remove.push(key);
                }
            }
        }
        for key in remove {
            os.set(key, Value::Nil)?;
        }
    }

    if let Ok(math) = globals.get::<Table>("math") {
        math.set("randomseed", Value::Nil)?;
    }

    if let Ok(string) = globals.get::<Table>("string") {
        string.set("dump", Value::Nil)?;
        let original_format: Function = string.get("format")?;
        let format =
            lua.create_function(move |lua, args: Variadic<Value>| -> mlua::Result<Value> {
                let mut converted = Vec::with_capacity(args.len());
                for (index, value) in args.into_iter().enumerate() {
                    if index == 0 {
                        converted.push(value);
                        continue;
                    }
                    match &value {
                        Value::Boolean(_)
                        | Value::Integer(_)
                        | Value::Number(_)
                        | Value::String(_) => converted.push(value),
                        _ => {
                            let text = sandbox_to_string(lua, &value)?;
                            converted.push(Value::String(lua.create_string(text)?));
                        }
                    }
                }
                original_format.call::<Value>(MultiValue::from_vec(converted))
            })?;
        string.set("format", format)?;
    }

    let tostring = lua.create_function(move |lua, value: Value| sandbox_to_string(lua, &value))?;
    globals.set("tostring", tostring)?;

    if let Ok(original_pcall) = globals.get::<Function>("pcall") {
        let pcall = lua.create_function(
            move |lua, args: Variadic<Value>| -> mlua::Result<MultiValue> {
                let results: MultiValue =
                    original_pcall.call(MultiValue::from_vec(args.into_iter().collect()))?;
                let values: Vec<Value> = results.into_iter().collect();
                Ok(MultiValue::from_vec(redact_results(lua, values)?))
            },
        )?;
        globals.set("pcall", pcall)?;
    }

    if let Ok(original_xpcall) = globals.get::<Function>("xpcall") {
        let xpcall = lua.create_function(
            move |lua, args: Variadic<Value>| -> mlua::Result<MultiValue> {
                let mut values: Vec<Value> = args.into_iter().collect();
                if let Some(Value::Function(handler)) = values.get(1).cloned() {
                    let wrapped_handler = lua.create_function(
                        move |lua, args: Variadic<Value>| -> mlua::Result<MultiValue> {
                            let mut input: Vec<Value> = args.into_iter().collect();
                            if let Some(Value::String(string)) = input.first() {
                                let text = string.to_str()?.to_string();
                                let redacted = redact_memory_addresses(&text);
                                if redacted != text {
                                    input[0] = Value::String(lua.create_string(redacted)?);
                                }
                            }
                            let results: MultiValue = handler.call(MultiValue::from_vec(input))?;
                            let mut output: Vec<Value> = results.into_iter().collect();
                            if let Some(Value::String(string)) = output.first() {
                                let text = string.to_str()?.to_string();
                                let redacted = redact_memory_addresses(&text);
                                if redacted != text {
                                    output[0] = Value::String(lua.create_string(redacted)?);
                                }
                            }
                            Ok(MultiValue::from_vec(output))
                        },
                    )?;
                    values[1] = Value::Function(wrapped_handler);
                }
                let results: MultiValue = original_xpcall.call(MultiValue::from_vec(values))?;
                let output: Vec<Value> = results.into_iter().collect();
                Ok(MultiValue::from_vec(redact_results(lua, output)?))
            },
        )?;
        globals.set("xpcall", xpcall)?;
    }

    if let Ok(package) = globals.get::<Table>("package") {
        let preload: Table = match package.get::<Table>("preload") {
            Ok(preload) => preload,
            Err(_) => lua.create_table()?,
        };
        package.set("preload", preload.clone())?;
        let loaders = lua.create_table()?;
        let searcher = lua.create_function({
            let preload = preload.clone();
            move |lua, name: String| -> mlua::Result<Value> {
                match preload.get::<Value>(name.as_str())? {
                    Value::Nil => Ok(Value::String(
                        lua.create_string(format!("no preloaded module: {name}"))?,
                    )),
                    value => Ok(value),
                }
            }
        })?;
        loaders.raw_set(1, searcher)?;
        package.set("loaders", loaders.clone())?;
        lua.set_named_registry_value("_LOADERS", loaders)?;
        for name in ["loadlib", "seeall", "path", "cpath", "config"] {
            package.set(name, Value::Nil)?;
        }
    }

    Ok(())
}
