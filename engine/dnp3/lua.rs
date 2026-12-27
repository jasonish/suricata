//! DNP3 values are snapshots, except for large point arrays. Those keep a
//! scoped transaction handle, never a pointer into parser-owned memory.
use super::object::{Point, until_nul};
use super::objects::{Kind, Value};
use super::Transaction;
use mlua::{AnyUserData, Lua, MetaMethod, Result, Table, UserData, UserDataMethods};

fn point(lua: &Lua, p: &Point) -> Result<Table> {
    let t = lua.create_table_with_capacity(0, 1 + p.values.len())?;
    t.raw_set("index", p.index)?;
    for (field, value) in p.def.fields.iter().zip(&p.values) {
        match value {
            Value::U8(v) => t.raw_set(field.name, *v)?,
            Value::U16(v) => t.raw_set(field.name, *v)?,
            Value::U32(v) => t.raw_set(field.name, *v)?,
            Value::U64(v) => t.raw_set(field.name, *v as i64)?,
            Value::I16(v) => t.raw_set(field.name, *v)?,
            Value::I32(v) => t.raw_set(field.name, *v)?,
            Value::F32(v) => t.raw_set(field.name, *v)?,
            Value::F64(v) => t.raw_set(field.name, *v)?,
            Value::Bits(bits) => {
                if let Kind::Bits(parts) = field.kind {
                    let mut shift = 0;
                    for &(name, width) in parts {
                        t.raw_set(name, (u16::from(*bits) >> shift) & ((1u16 << width) - 1))?;
                        shift += width;
                    }
                }
            }
            Value::Bytes(v) => t.raw_set(field.name, lua.create_string(v)?)?,
            Value::Chars(v) => t.raw_set(field.name, lua.create_string(until_nul(v))?)?,
            Value::Vstr4(v) => t.raw_set(field.name, lua.create_string(until_nul(v))?)?,
        }
    }
    Ok(t)
}

#[derive(Clone)]
struct Points {
    handle: AnyUserData,
    object: usize,
    count: usize,
}

impl Points {
    fn get(&self, lua: &Lua, index: usize) -> Result<Option<Table>> {
        if index == 0 || index > self.count { return Ok(None) }
        // A handle retained by a script can outlive the callback. A fresh
        // transaction on the same flow cannot revive such a handle.
        match self.handle.borrow_scoped(|tx: &Transaction| {
            point(lua, &tx.objects[self.object].points[index - 1])
        }) {
            Ok(result) => result.map(Some),
            Err(_) => Ok(None),
        }
    }
}

impl UserData for Points {
    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::Len, |_, this, ()| Ok(this.count));
        methods.add_meta_method(MetaMethod::Index, |lua, this, key| {
            let index = lua.coerce_integer(key)?.and_then(|n| usize::try_from(n).ok()).unwrap_or(0);
            this.get(lua, index)
        });
        methods.add_meta_method(MetaMethod::Pairs, |lua, this, ()| {
            let points = this.clone();
            let next = lua.create_function(move |lua, (_, last): (mlua::Value, usize)| {
                let index = last.saturating_add(1);
                let value = points.get(lua, index)?;
                Ok((value.as_ref().map(|_| index), value))
            })?;
            Ok((next, mlua::Value::Nil, 0))
        });
    }
}

pub(crate) fn transaction(lua: &Lua, tx: &Transaction, handle: &AnyUserData) -> Result<Table> {
    let t = lua.create_table()?;
    t.set("tx_num", tx.tx_num)?;
    t.set("is_request", tx.is_request)?;
    let body = lua.create_table()?;
    body.set("done", tx.done)?;
    body.set("complete", tx.complete)?;
    let link = lua.create_table()?;
    link.set("len", tx.lh.len)?;
    link.set("control", tx.lh.control)?;
    link.set("dst", tx.lh.dst)?;
    link.set("src", tx.lh.src)?;
    link.set("crc", tx.lh.crc)?;
    body.set("link_header", link)?;
    body.set("transport_header", tx.th)?;
    let app = lua.create_table()?;
    app.set("control", tx.ah.control)?;
    app.set("function_code", tx.ah.function_code)?;
    body.set("application_header", app)?;
    if !tx.is_request { body.set("indicators", u16::from_be_bytes([tx.iin.iin1, tx.iin.iin2]))?; }
    let objects = lua.create_table_with_capacity(tx.objects.len(), 0)?;
    for (index, object) in tx.objects.iter().enumerate() {
        let entry = lua.create_table()?;
        entry.set("group", object.group)?;
        entry.set("variation", object.variation)?;
        let count = object.points.len();
        if count <= 32 {
            let points = lua.create_table_with_capacity(count, 0)?;
            for (i, p) in object.points.iter().enumerate() {
                points.raw_set(i + 1, point(lua, p)?)?;
            }
            entry.set("points", points)?;
        } else {
            entry.set("points", Points { handle: handle.clone(), object: index, count })?;
        }
        objects.raw_set(index + 1, entry)?;
    }
    body.set("objects", objects)?;
    t.set(if tx.is_request { "request" } else { "response" }, body)?;
    Ok(t)
}
