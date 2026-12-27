use base64::{engine::general_purpose::{STANDARD, STANDARD_NO_PAD}, Engine};
use mlua::{Lua, Result, Table};

pub(super) struct Hassh;

pub(super) fn require(lua: &Lua, name: String) -> Result<Table> {
    let exports = lua.create_table()?;
    match name.as_str() {
        "suricata.bytevar" => super::bytevar::install(lua, &exports)?,
        "suricata.base64" => base64_functions(lua, &exports)?,
        "suricata.hashlib" => super::hashlib::install(lua, &exports)?,
        "suricata.config" => {
            exports.set("log_path", lua.create_function(|lua, ()| {
                let settings = lua.app_data_ref::<std::sync::Arc<super::Log>>();
                Ok(settings.and_then(|log| log.0.get("default-log-dir").cloned()).unwrap_or_else(|| ".".into()))
            })?)?;
        }
        "suricata.util" => {
            exports.set("thread_info", lua.create_function(|lua, ()| {
                let worker = std::thread::current();
                let name = worker.name().filter(|n| n.starts_with("W#")).unwrap_or("W#01");
                let result = lua.create_table()?;
                result.set("id", name[2..].parse::<usize>().unwrap_or(1))?;
                result.set("name", name)?;
                Ok(result)
            })?)?;
        }
        "suricata.ja3" => {
            super::context::expose(lua, &exports, "suricata.ja3")?;
            // The TLS parser already computes both fingerprints unless
            // the operator disabled hashing or JA3 in the configuration.
            exports.set("enable_ja3", lua.create_function(|_, ()| Ok(()))?)?;
        }
        "suricata.ssh" => {
            super::context::expose(lua, &exports, &name)?;
            exports.set("enable_hassh", lua.create_function(|lua, ()| {
                lua.set_app_data(Hassh);
                Ok(())
            })?)?;
        }
        "suricata.file" | "suricata.flow" | "suricata.packet" | "suricata.rule" | "suricata.http" |
        "suricata.dnp3" | "suricata.dns" | "suricata.ntp" | "suricata.tls" | "suricata.smtp" => super::context::expose(lua, &exports, &name)?,
        "suricata.flowint" | "suricata.flowvar" =>
            super::context::flow_variables(lua, &exports, name == "suricata.flowint")?,
        "suricata.dataset" => {
            exports.set("new", lua.create_function(|_, ()| Ok(Dataset::default()))?)?;
            exports.set("get", lua.create_function(Dataset::get)?)?;
            exports.set("add", lua.create_function(Dataset::add)?)?;
        }
        "suricata.log" => {
            for level in ["debug", "info", "notice", "warning", "error"] {
                exports.set(level, lua.create_function(move |lua, message: String| {
                    let mut label = level.to_owned();
                    label[..1].make_ascii_uppercase();
                    // SC_LOG_MAX_LOG_MSG_LEN includes the terminating NUL.
                    let mut line = format!("{label}: lua-log: {message}");
                    let mut end = 12_799.min(line.len());
                    while !line.is_char_boundary(end) { end -= 1; }
                    line.truncate(end);
                    if let Some(log) = lua.app_data_ref::<std::sync::Arc<super::Log>>() {
                        let location = lua.inspect_stack(1, |frame| {
                            let source = frame.source();
                            let name = source.source.as_deref().unwrap_or("?");
                            (name.trim_start_matches('@').to_owned(), frame.current_line().unwrap_or(0))
                        });
                        let caller = location.as_ref().map(|(name, n)| (name.as_str(), *n));
                        if let Err(error) = crate::logging::write_at(&log.0, &line, caller) {
                            eprintln!("Warning: lua: cannot write log: {error:#}");
                        }
                    }
                    Ok(())
                })?)?;
            }
        }
        _ => return Err(mlua::Error::runtime(format!("unknown Lua module {name}"))),
    }
    Ok(exports)
}

#[derive(Default)]
struct Dataset(String);

impl Dataset {
    fn get(lua: &Lua, (object, name): (mlua::AnyUserData, mlua::Value)) -> Result<mlua::MultiValue> {
        super::context::check_receiver::<Self>(&object, "get", "dataset::metatable")?;
        let Some(input) = lua.coerce_string(name)? else {
            return lua.pack_multi((mlua::Value::Nil, "null string"))
        };
        let bytes = input.as_bytes();
        let raw = bytes.split(|&v| v == 0).next().unwrap_or_default();
        let Some(name) = std::str::from_utf8(raw).ok().filter(|name|
                lua.app_data_ref::<crate::rules::dataset::ScriptSets>().is_some_and(|sets| sets.has(name))) else {
            return lua.pack_multi((mlua::Value::Nil, "dataset not found"))
        };
        object.borrow_mut::<Self>()?.0 = name.to_owned();
        lua.pack_multi(())
    }

    fn add(lua: &Lua, (object, value, length): (mlua::AnyUserData, mlua::Value, mlua::Value))
            -> Result<mlua::MultiValue> {
        super::context::check_receiver::<Self>(&object, "add", "dataset::metatable")?;
        let this = object.borrow::<Self>()?;
        let error = |msg: &str| lua.pack_multi((mlua::Value::Nil, msg));
        if this.0.is_empty() { return error("dataset is not initialized (call :get first)") }
        let Some(set) = lua.app_data_ref::<crate::rules::dataset::ScriptSets>()
                .and_then(|sets| sets.string(&this.0)) else {
            return error("dataset not found")
        };
        let Some(input) = lua.coerce_string(value)? else { return error("1st arg is not a string") };
        let mlua::Value::Integer(n) = length else { return error("2nd arg is not a string") };
        let bytes = input.as_bytes();
        let Some(data) = usize::try_from(n).ok().and_then(|len| bytes.get(..len)) else {
            return error("length out of range for supplied string")
        };
        lua.pack_multi(f64::from(set.add(data)))
    }
}

impl mlua::UserData for Dataset {
    fn add_methods<M: mlua::UserDataMethods<Self>>(methods: &mut M) {
        methods.add_function("get", Self::get);
        methods.add_function("add", Self::add);
    }
}

fn base64_functions(lua: &Lua, exports: &Table) -> Result<()> {
    use crate::base64_codec::{decode_rfc2045, decode_rfc4648, Decoder};
    for (name, codec) in [("encode", STANDARD), ("encode_nopad", STANDARD_NO_PAD)] {
        exports.set(name, lua.create_function(move |_, input: mlua::String|
            Ok(codec.encode(input.as_bytes())))?)?;
    }
    for name in ["decode", "decode_nopad", "decode_padopt", "decode_rfc2045", "decode_rfc4648"] {
        exports.set(name, lua.create_function(move |lua, input: mlua::String| {
            let input = input.as_bytes();
            if input.is_empty() { return lua.create_string([]) }
            let decoded = match name {
                "decode" => STANDARD.decode(&input).ok(),
                "decode_nopad" => STANDARD_NO_PAD.decode(&input).ok(),
                "decode_padopt" => STANDARD.decode(&input).or_else(|_| STANDARD_NO_PAD.decode(&input)).ok(),
                _ => {
                    let decode = if name == "decode_rfc2045" { decode_rfc2045 } else { decode_rfc4648 };
                    let mut out = vec![0; input.len()];
                    let mut length = 0;
                    decode(&mut Decoder::new(), &input, &mut out, &mut length).ok().map(|_| {
                        out.truncate(length as usize);
                        out
                    })
                }
            };
            let bytes = decoded.filter(|v| !v.is_empty())
                .ok_or_else(|| mlua::Error::runtime("base64 decoding failed"))?;
            lua.create_string(bytes)
        })?)?;
    }
    Ok(())
}
