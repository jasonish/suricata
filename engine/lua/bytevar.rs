//! Map names once during signature setup. A handle keeps only a slot index.
//! Reading it outside the current match, or before the extractor ran, yields nil.
use crate::rules::ByteValues;
use mlua::{Error, Function, Lua, Result, Table, UserData, UserDataMethods, Value};
use std::collections::BTreeMap;

pub(super) type Mapped = BTreeMap<String, usize>;

struct Setup {
    signature: Table,
    names: Vec<String>,
    mapped: Mapped,
}

pub(super) fn initialize(lua: &Lua, init: Function, names: &[String]) -> Result<(Table, Mapped)> {
    let signature = lua.create_table()?;
    lua.set_app_data(Setup { signature: signature.clone(), names: names.to_vec(), mapped: Mapped::new() });
    let options = init.call::<Table>(signature);
    let setup = lua.remove_app_data::<Setup>().expect("signature setup");
    Ok((options?, setup.mapped))
}

pub(super) fn with_values<T>(lua: &Lua, bytes: Option<&ByteValues>, run: impl FnOnce() -> Result<T>) -> Result<T> {
    if let Some(bytes) = bytes { lua.set_app_data(bytes.clone()); }
    let result = run();
    lua.remove_app_data::<ByteValues>();
    result
}

struct Handle(usize);

impl UserData for Handle {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("value", |lua, handle, ()| {
            Ok(lua.app_data_ref::<ByteValues>().and_then(|v| v.read(handle.0)).map(|v| v as i64))
        });
    }
}

pub(super) fn install(lua: &Lua, exports: &Table) -> Result<()> {
    exports.set("map", lua.create_function(|lua, (sig, name): (Value, String)| {
        let mut setup = lua.app_data_mut::<Setup>()
            .ok_or_else(|| Error::runtime("bytevar.map() must be called from init()"))?;
        if !matches!(sig, Value::Table(t) if setup.signature == t) {
            return Err(Error::runtime("bytevar.map: first argument must be the signature passed to init"))
        }
        if let Some(&slot) = setup.mapped.get(&name) { return Ok(slot) }
        if setup.mapped.len() >= 15 { return Err(Error::runtime("too many bytevars mapped")) }
        let slot = setup.names.iter().position(|n| n == &name)
            .ok_or_else(|| Error::runtime(format!("unknown byte_extract or byte_math variable: {name}")))?;
        setup.mapped.insert(name, slot);
        Ok(slot)
    })?)?;
    exports.set("get", lua.create_function(|lua, name: String| {
        lua.app_data_ref::<Mapped>().and_then(|m| m.get(&name).copied()).map(Handle)
            .ok_or_else(|| Error::runtime(format!("unknown bytevar: {name}")))
    })?)
}
