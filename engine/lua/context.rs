//! Borrow engine objects only while the callback runs. mlua invalidates
//! every scoped handle on return, including handles saved by the script.
use crate::decode::{Packet, Protocol};
use crate::decoder_events::Wire;
use crate::flow::Flow;
use crate::rules::Rule;
use crate::variables::Variables;
use mlua::{AnyUserData, Lua, Result, Table, UserData, UserDataMethods, Value};
use std::net::IpAddr;

pub enum Event<'a> {
    Stream,
    Chunk(crate::driver::Chunk<'a>),
    File(&'a super::file::Info),
    Packet(&'a Packet<'a>, Wire<'a>),
    Link(Wire<'a>),
    Dns(&'a crate::dns::Message),
    DnsPacket(&'a crate::dns::Message, &'a Packet<'a>, Wire<'a>),
    Dnp3(&'a crate::dnp3::Transaction),
    Http(suricata_htp::native::View<'a>),
    Http2(&'a crate::http2::Transaction),
    Ssh(&'a crate::ssh::State),
    Tls(&'a crate::tls::State),
    Quic(&'a crate::quic::Transaction),
    Smtp(&'a crate::smtp::State),
    Datagram(&'a crate::datagram::Message),
}

#[derive(Default)]
struct Current {
    packet: Option<AnyUserData>,
    read_packet: Option<mlua::Function>,
    flow: Option<AnyUserData>,
    rule: Option<AnyUserData>,
    tx: Option<(&'static str, AnyUserData)>,
    vars: Option<AnyUserData>,
}

pub(super) fn expose(lua: &Lua, module: &Table, name: &str) -> Result<()> {
    if name == "suricata.dnp3" {
        return module.set("get_tx", lua.create_function(|lua, ()| {
            let handle = lua.app_data_ref::<Current>().and_then(|c| c.tx.as_ref()
                .filter(|(key, _)| *key == "suricata.dnp3").map(|(_, tx)| tx.clone()));
            let Some(handle) = handle else { return Ok((None, Some("error: no tx"))) };
            let result = handle.borrow_scoped(|tx| crate::dnp3::lua::transaction(lua, tx, &handle))??;
            Ok((Some(result), None))
        })?)
    }
    let method = match name {
        "suricata.flow" | "suricata.packet" => "get",
        "suricata.rule" => "get_rule",
        "suricata.file" => "get_file",
        _ => "get_tx",
    };
    let name = name.to_owned();
    module.set(method, lua.create_function(move |lua, ()| {
        let mut active = lua.app_data_mut::<Current>();
        if name == "suricata.packet" {
            if let Some(c) = active.as_mut().filter(|c| c.read_packet.is_some() && c.packet.is_none()) {
                c.packet = Some(lua.create_userdata(PacketHandle)?);
            }
        }
        let object = active.as_ref().and_then(|c| match name.as_str() {
            "suricata.flow" => c.flow.clone(),
            "suricata.packet" => c.packet.clone(),
            "suricata.rule" => c.rule.clone(),
            "suricata.ja3" => c.tx.as_ref().filter(|(key, _)| matches!(*key, "suricata.ja3" | "suricata.tls")).map(|(_, tx)| tx.clone()),
            _ => c.tx.as_ref().filter(|(key, _)| *key == name).map(|(_, tx)| tx.clone()),
        });
        let error = object.is_none().then_some(match name.as_str() {
            "suricata.flow" => "no flow",
            "suricata.packet" => "failed to get packet",
            "suricata.rule" => "internal error: no packet alert or signature",
            "suricata.ja3" => "error: protocol nor tls neither quic",
            "suricata.file" => "no file",
            _ => "no transaction",
        });
        Ok((object, error))
    })?)
}

pub(super) fn invoke<T>(lua: &Lua, rule: Option<&Rule>, flow: Option<&mut Flow>,
                         event: Event, run: impl FnOnce() -> Result<T>) -> Result<T> {
    callback(lua, rule, flow.map(Access::Write), Some(event), None, run)
}

pub(super) fn log<T>(lua: &Lua, rule: Option<&Rule>, flow: Option<&Flow>, event: Option<Event>,
                     packet: Option<(&Packet, Wire)>, run: impl FnOnce() -> Result<T>) -> Result<T> {
    callback(lua, rule, flow.map(Access::Read), event, packet, run)
}

enum Access<'a> {
    Read(&'a Flow),
    Write(&'a mut Flow),
}

fn callback<T>(lua: &Lua, rule: Option<&Rule>, flow: Option<Access>,
               event: Option<Event>, packet: Option<(&Packet, Wire)>, run: impl FnOnce() -> Result<T>) -> Result<T> {
    let mut info = flow.as_ref().map(|f| FlowInfo::from(match f {
        Access::Read(f) => *f, Access::Write(f) => &**f,
    }));
    if let (Some(info), Some(event)) = (&mut info, &event) {
        match event {
            Event::File(file) => info.protocols[0] = file.protocol.into(),
            Event::Dnp3(_) => info.protocols[0] = "dnp3".into(),
            Event::Dns(msg) | Event::DnsPacket(msg, ..) => info.protocols[0] = msg.kind.name().into(),
            Event::Chunk(chunk) if chunk.http.is_some() => info.protocols[0] = "http".into(),
            Event::Http(_) => info.protocols[0] = "http".into(),
            Event::Http2(_) => info.protocols[0] = "http2".into(),
            Event::Ssh(_) => info.protocols[0] = "ssh".into(),
            Event::Tls(_) => info.protocols[0] = "tls".into(),
            Event::Quic(_) => info.protocols[0] = "quic".into(),
            Event::Smtp(_) => info.protocols[0] = "smtp".into(),
            Event::Datagram(tx) => info.protocols[0] = tx.protocol.name().into(),
            _ => {}
        }
    }
    lua.scope(|scope| {
        let mut ctx = Current::default();
        if let Some(info) = &info { ctx.flow = Some(scope.create_userdata_ref(info)?); }
        let (tls, smtp) = match flow {
            Some(Access::Read(f)) => {
                ctx.vars = Some(scope.create_any_userdata_ref(&f.vars)?);
                (f.tls.as_deref(), f.smtp.as_deref())
            }
            Some(Access::Write(f)) => {
                ctx.vars = Some(scope.create_any_userdata_ref_mut(&mut f.vars)?);
                (f.tls.as_deref(), f.smtp.as_deref())
            }
            None => (None, None),
        };
        if let Some(rule) = rule { ctx.rule = Some(scope.create_userdata_ref(rule)?); }
        let view = match &event {
            Some(Event::Packet(p, wire) | Event::DnsPacket(_, p, wire)) => Some((Some(*p), *wire)),
            Some(Event::Link(wire)) => Some((None, *wire)),
            _ => packet.map(|(p, wire)| (Some(p), wire)),
        };
        if let Some((p, wire)) = view {
            let read = scope.create_function(move |lua, name: String| packet_value(lua, p, wire, &name))?;
            ctx.read_packet = Some(read);
        }
        match event {
            Some(Event::Packet(..)) => {
                if let Some(tx) = tls { ctx.tx = Some(("suricata.tls", scope.create_userdata_ref(tx)?)); }
                else if let Some(tx) = smtp { ctx.tx = Some(("suricata.smtp", scope.create_userdata_ref(tx)?)); }
            }
            Some(Event::Smtp(tx)) => ctx.tx = Some(("suricata.smtp", scope.create_userdata_ref(tx)?)),
            Some(Event::Quic(tx)) => ctx.tx = Some(("suricata.ja3", scope.create_userdata_ref(tx)?)),
            Some(Event::Tls(tx)) => ctx.tx = Some(("suricata.tls", scope.create_userdata_ref(tx)?)),
            Some(Event::File(file)) => ctx.tx = Some(("suricata.file", scope.create_userdata_ref(file)?)),
            Some(Event::Dnp3(tx)) => ctx.tx = Some(("suricata.dnp3", scope.create_any_userdata_ref(tx)?)),
            Some(Event::Dns(msg) | Event::DnsPacket(msg, ..)) => ctx.tx = Some(("suricata.dns", scope.create_userdata_ref(msg)?)),
            Some(Event::Http(tx)) => ctx.tx = Some(("suricata.http", scope.create_userdata(Http(tx))?)),
            Some(Event::Http2(tx)) => ctx.tx = Some(("suricata.http", scope.create_userdata_ref(tx)?)),
            Some(Event::Ssh(tx)) => ctx.tx = Some(("suricata.ssh", scope.create_userdata_ref(tx)?)),
            Some(Event::Datagram(tx)) => ctx.tx = Some(("suricata.ntp", scope.create_userdata_ref(tx)?)),
            Some(Event::Chunk(chunk)) => {
                if let Some((_, tx)) = chunk.http {
                    ctx.tx = Some(("suricata.http", scope.create_userdata(Http(tx))?));
                }
            }
            Some(Event::Stream | Event::Link(_)) | None => {}
        }
        lua.set_app_data(ctx);
        let result = run();
        lua.remove_app_data::<Current>();
        result
    })
}

fn tuple(src: IpAddr, dst: IpAddr, proto: Protocol, ports: [u16; 2]) -> (u8, String, String, u8, u16, u16) {
    (if src.is_ipv4() { 4 } else { 6 }, src.to_string(), dst.to_string(), proto.number(), ports[0], ports[1])
}

struct FlowInfo {
    id: u64,
    src: IpAddr,
    dst: IpAddr,
    proto: Protocol,
    ports: [u16; 2],
    protocols: [std::borrow::Cow<'static, str>; 5],
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
    packets: [u64; 2],
    bytes: [u64; 2],
    alerted: bool,
}

impl From<&Flow> for FlowInfo {
    fn from(flow: &Flow) -> Self {
        Self { id: flow.public_id, src: flow.src, dst: flow.dst, proto: flow.proto,
            ports: flow.ports, protocols: flow.detection.protocols(),
            start: flow.start, end: flow.end, packets: flow.packets, bytes: flow.bytes, alerted: flow.alerted }
    }
}

pub(super) fn check_receiver<T: 'static>(object: &AnyUserData, method: &str, name: &str) -> Result<()> {
    if object.is::<T>() { return Ok(()) }
    let kind = if object.is::<Variable>() {
        if object.borrow::<Variable>()?.integer { "suricata:flowint:mt" } else { "suricata:flowvar:mt" }
    } else if object.is::<FlowInfo>() { "suricata:flow" }
    else if object.is::<PacketHandle>() { "suricata:packet" }
    else { "userdata" };
    Err(mlua::Error::runtime(format!("bad argument #1 to '{method}' ({name} expected, got {kind})")))
}

fn flow_method<R: mlua::IntoLuaMulti>(m: &mut impl UserDataMethods<FlowInfo>, method: &'static str,
                                      read: impl Fn(&FlowInfo) -> R + Send + 'static) {
    m.add_function(method, move |_, object: AnyUserData| {
        check_receiver::<FlowInfo>(&object, method, "suricata:flow")?;
        object.borrow_scoped(&read)
    });
}

impl UserData for FlowInfo {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        flow_method(m, "tuple", |f| tuple(f.src, f.dst, f.proto, f.ports));
        flow_method(m, "id", |f| f.id);
        flow_method(m, "has_alerts", |f| f.alerted);
        flow_method(m, "stats", |f| (f.packets[0], f.bytes[0], f.packets[1], f.bytes[1]));
        flow_method(m, "timestring_iso8601", |f| crate::eve::timestamp(f.start));
        flow_method(m, "timestring_legacy", |f|
            f.start.with_timezone(&chrono::Local).format("%m/%d/%Y-%H:%M:%S%.6f").to_string());
        flow_method(m, "timestamps", |f| (f.start.timestamp() as f64, f.end.timestamp() as f64,
            f64::from(f.start.timestamp_subsec_micros()), f64::from(f.end.timestamp_subsec_micros())));
        flow_method(m, "app_layer_proto", |f| {
            let [a, b, c, d, e] = f.protocols.clone().map(std::borrow::Cow::into_owned);
            (a, b, c, d, e)
        });
    }
}

// A stored handle can outlive the callback. Its borrowed packet data
// belongs only to the scoped accessor, which expires on return.
struct PacketHandle;

impl UserData for PacketHandle {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for name in ["tuple", "payload", "packet", "pcap_cnt", "timestring_iso8601",
                     "timestring_legacy", "timestamp", "sp", "dp"] {
            m.add_function(name, move |lua, object: AnyUserData| {
                check_receiver::<Self>(&object, name, "suricata:packet")?;
                let read = lua.app_data_ref::<Current>().and_then(|ctx|
                    ctx.read_packet.clone().filter(|_| ctx.packet.as_ref() == Some(&object)));
                let Some(read) = read else { return lua.pack_multi((Value::Nil, "failed to get packet")) };
                read.call::<mlua::MultiValue>(name)
            });
        }
    }
}

fn packet_value(lua: &Lua, packet: Option<&Packet>, wire: Wire, name: &str) -> Result<mlua::MultiValue> {
    match name {
        "tuple" => {
            let Some(p) = packet else { return lua.pack_multi(0) };
            let ports = if p.proto.is_icmp() && p.header.len() >= 2 {
                [u16::from(p.header[0]), u16::from(p.header[1])]
            } else { p.ports };
            lua.pack_multi(tuple(p.src, p.dst, p.proto, ports))
        }
        "payload" => lua.pack_multi(lua.create_string(packet.map_or(&[][..], |p| p.payload))?),
        "packet" => lua.pack_multi(lua.create_string(wire.frame)?),
        "pcap_cnt" => lua.pack_multi(wire.number),
        "timestring_iso8601" => lua.pack_multi(crate::eve::capture_time(wire.time, wire.ingress.timestamp_carry)),
        "timestring_legacy" => lua.pack_multi(wire.time.with_timezone(&chrono::Local)
            .format("%m/%d/%Y-%H:%M:%S%.6f").to_string()),
        "timestamp" => lua.pack_multi((wire.time.timestamp() - i64::from(wire.ingress.timestamp_carry),
            wire.time.timestamp_subsec_micros() + u32::from(wire.ingress.timestamp_carry) * 1_000_000)),
        "sp" | "dp" => {
            if let Some(p) = packet.filter(|p| matches!(p.proto, Protocol::Tcp | Protocol::Udp | Protocol::Sctp)) {
                lua.pack_multi(p.ports[usize::from(name == "dp")])
            } else {
                lua.pack_multi((Value::Nil, format!("{name} only available for tcp, udp and sctp")))
            }
        }
        _ => Err(mlua::Error::runtime("unknown packet method")),
    }
}

impl UserData for Rule {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("msg", |_, rule, ()| Ok(rule.message.clone()));
        m.add_method("action", |_, rule, ()| Ok(rule.action.name()));
        m.add_method("sid", |_, rule, ()| Ok(rule.sid));
        m.add_method("gid", |_, rule, ()| Ok(rule.gid));
        m.add_method("rev", |_, rule, ()| Ok(rule.rev));
        m.add_method("class_description", |_, rule, ()| Ok((!rule.category.is_empty()).then(|| rule.category.clone())));
        m.add_method("priority", |_, rule, ()| Ok(rule.priority));
    }
}

impl UserData for crate::dns::Message {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("rrname", |lua, tx, ()| tx.queries.first()
            .map(|q| lua.create_string(&q.name.value)).transpose());
        m.add_method("txid", |_, tx, ()| Ok(tx.header.tx_id));
        m.add_method("recursion_desired", |_, tx, ()| Ok(tx.header.flags & 0x8100 == 0x100));
        m.add_method("rcode", |_, tx, ()| Ok(tx.header.flags & 0xf));
        m.add_method("rcode_string", |_, tx, ()| {
            let code = tx.header.flags & 0xf;
            Ok(crate::dns::DNSRcode::label(code))
        });
        for section in ["answers", "authorities", "additionals"] {
            m.add_method(section, move |lua, tx, ()| {
                let records = match section {
                    "answers" => &tx.answers,
                    "authorities" => &tx.authorities,
                    _ => &tx.additionals,
                };
                let items = lua.create_table()?;
                for (i, record) in records.iter().enumerate() {
                    let item = lua.create_table()?;
                    item.set("rrname", lua.create_string(&record.name.value)?)?;
                    item.set("type", crate::dns::DNSRecordType::label(record.rrtype))?;
                    item.set("ttl", record.ttl)?;
                    if let crate::dns::DNSRData::OPT(options) = &record.data {
                        if !options.is_empty() {
                            item.set("addr", options.iter().map(|o| format!("{}:{}", o.code, String::from_utf8_lossy(&o.data)))
                                .collect::<Vec<_>>().join(" "))?;
                        }
                    } else {
                        let (_, values) = crate::dns_eve::fields(&record.data);
                        item.set("addr", values.first().and_then(serde_json::Value::as_str))?;
                    }
                    items.set(i, item)?;
                }
                Ok(items)
            });
        }
        m.add_method("queries", |lua, tx, ()| {
            let items = lua.create_table()?;
            for (i, q) in tx.queries.iter().enumerate() {
                let item = lua.create_table()?;
                item.set("rrname", lua.create_string(&q.name.value)?)?;
                item.set("type", crate::dns::DNSRecordType::label(q.rrtype))?;
                item.set("class", q.rrclass)?;
                items.set(i, item)?;
            }
            Ok(items)
        });
    }
}

impl UserData for crate::ssh::State {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for (dir, prefix) in ["client", "server"].into_iter().enumerate() {
            for field in ["proto", "software", "hassh", "hassh_string"] {
                m.add_method(format!("{prefix}_{field}"), move |lua, tx, ()| {
                    let side = &tx.sides[dir];
                    let value = match field {
                        "proto" => &side.protocol,
                        "software" => &side.software,
                        "hassh" => &side.hash,
                        _ => &side.algorithms,
                    };
                    (!value.is_empty()).then(|| lua.create_string(value)).transpose()
                });
            }
        }
    }
}

impl UserData for crate::datagram::Message {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for field in ["version", "mode", "stratum"] {
            m.add_method(field, move |_, tx, ()| Ok(tx.log[field].as_u64()));
        }
        m.add_method("reference_id", |lua, tx, ()| tx.buffer("reference_id")
            .map(|v| lua.create_string(v)).transpose());
    }
}

struct Http<'a>(suricata_htp::native::View<'a>);

impl UserData for Http<'_> {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for method in ["request_uri", "request_uri_raw"] {
            m.add_method(method, |lua, tx, ()| tx.0.raw_uri().map(|v| lua.create_string(v)).transpose());
        }
        m.add_method("request_uri_normalized", |lua, tx, ()| tx.0.uri().map(|v| lua.create_string(v)).transpose());
        m.add_method("request_host", |lua, tx, ()| tx.0.host().map(|v| lua.create_string(v)).transpose());
        m.add_method("request_line", |lua, tx, ()| tx.0.line().map(|v| lua.create_string(v)).transpose());
        m.add_method("response_line", |lua, tx, ()| tx.0.response_line().map(|v| lua.create_string(v)).transpose());
        for reverse in [false, true] {
            let side = if reverse { "response" } else { "request" };
            m.add_method(format!("{side}_headers_raw"), move |lua, tx, ()| {
                let mut data = tx.0.headers(reverse);
                if data.is_empty() { return Ok(None) }
                data.extend_from_slice(b"\r\n");
                lua.create_string(data).map(Some)
            });
            m.add_method(format!("{side}_body"), move |lua, tx, ()| {
                let data = tx.0.inspection_body(reverse, usize::MAX);
                if data.is_empty() { return Ok(None) }
                let chunks = lua.create_table()?;
                chunks.set(1, lua.create_string(data)?)?;
                Ok(Some(chunks))
            });
        }
        m.add_method("request_method", |lua, tx, ()| tx.0.method().map(|v| lua.create_string(v)).transpose());
        m.add_method("request_header", |lua, tx, key: mlua::String|
            tx.0.request_header(&key.as_bytes()).map(|v| lua.create_string(v)).transpose());
        m.add_method("response_header", |lua, tx, key: mlua::String|
            tx.0.response_header(&key.as_bytes()).map(|v| lua.create_string(v)).transpose());
    }
}

impl UserData for crate::http2::Transaction {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for (method, field) in [("request_uri", ":path"), ("request_method", ":method")] {
            m.add_method(method, move |lua, tx, ()| tx.sides[0].field(field.as_bytes())
                .map(|v| lua.create_string(v)).transpose());
        }
        for (index, method) in ["request_header", "response_header"].into_iter().enumerate() {
            m.add_method(method, move |lua, tx, key: mlua::String| tx.sides[index].field(&key.as_bytes())
                .map(|v| lua.create_string(v)).transpose());
        }
    }
}

struct Variable {
    name: String,
    integer: bool,
}

fn read_variables<R>(lua: &Lua, f: impl FnOnce(&Variables) -> R) -> Result<R> {
    let call = lua.app_data_ref::<Current>();
    let vars = call.as_ref().and_then(|c| c.vars.as_ref()).ok_or_else(|| mlua::Error::runtime("no flow"))?;
    vars.borrow_scoped(f)
}

fn variables<R>(lua: &Lua, f: impl FnOnce(&mut Variables) -> R) -> Result<R> {
    let call = lua.app_data_ref::<Current>();
    let vars = call.as_ref().and_then(|c| c.vars.as_ref()).ok_or_else(|| mlua::Error::runtime("no flow"))?;
    vars.borrow_mut_scoped(f)
}

#[derive(Default)]
pub(super) struct Registration {
    names: crate::rules::analysis::Names,
    counts: [usize; 2],
}

impl Registration {
    pub(super) fn register(&mut self, integer: bool, name: &str) -> Result<()> {
        use crate::rules::analysis::Kind;
        let count = &mut self.counts[usize::from(integer)];
        if *count >= 15 {
            let kind = if integer { "flowint" } else { "flowvar" };
            return Err(mlua::Error::runtime(format!("too many {kind}s registered")))
        }
        *count += 1;
        self.names.register(if integer { Kind::FlowInt } else { Kind::FlowVar }, name);
        Ok(())
    }

    pub(super) fn new(names: &crate::rules::analysis::Names) -> Self {
        Self { names: names.clone(), ..Default::default() }
    }
}

pub(super) fn flow_variables(lua: &Lua, module: &Table, integer: bool) -> Result<()> {
    for field in ["register", "get"] {
        module.set(field, lua.create_function(move |lua, name: String| {
            if field == "register" {
                let kind = if integer { "flowint" } else { "flowvar" };
                let mut registration = lua.app_data_mut::<Registration>()
                    .ok_or_else(|| mlua::Error::runtime(format!("{kind}.register() must be called from init()")))?;
                registration.register(integer, &name)?;
            }
            if name.is_empty() || name.len() > 255 { return Err(mlua::Error::runtime("invalid flow variable name")) }
            Ok(Variable { name, integer })
        })?)?;
    }
    Ok(())
}

impl UserData for Variable {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("value", |lua, var, ()| {
            if var.integer {
                let value = read_variables(lua, |v| v.named().integers.get(var.name.as_str()).copied())?;
                Ok(value.map_or(Value::Nil, |n| Value::Integer(i64::from(n))))
            } else {
                let bytes = read_variables(lua, |v| v.named().strings.get(&var.name).cloned())?;
                Ok(match bytes { Some(b) => Value::String(lua.create_string(b)?), None => Value::Nil })
            }
        });
        m.add_method("set", |lua, var, (value, length): (Value, Option<i64>)| {
            if var.integer {
                let Some(n) = lua.coerce_integer(value)?.and_then(|n| u32::try_from(n).ok()) else {
                    return Err(mlua::Error::runtime("flowint value out of range"))
                };
                variables(lua, |v| {
                    if v.named().integers.len() >= 64 && !v.named().integers.contains_key(var.name.as_str()) { return false }
                    v.named_mut().integers.insert(var.name.as_str().into(), n);
                    true
                })?;
            } else {
                let s = lua.coerce_string(value)?.ok_or_else(|| mlua::Error::runtime("expected string"))?;
                let data = s.as_bytes();
                let n = length.unwrap_or(data.len() as i64);
                let bytes = u16::try_from(n).ok().and_then(|n| data.get(..usize::from(n)))
                    .ok_or_else(|| mlua::Error::runtime("length out of range"))?;
                variables(lua, |v| {
                    if v.named().strings.len() < 64 || v.named().strings.contains_key(&var.name) {
                        v.named_mut().strings.insert(var.name.clone(), bytes.to_vec());
                    }
                })?;
            }
            Ok(())
        });
        for (method, increment) in [("incr", true), ("decr", false)] {
            m.add_method(method, move |lua, var, ()| {
                if !var.integer { return Err(mlua::Error::runtime("expected flowint")) }
                variables(lua, |v| {
                    if v.named().integers.len() >= 64 && !v.named().integers.contains_key(var.name.as_str()) { return None }
                    let n = v.named_mut().integers.entry(var.name.as_str().into()).or_default();
                    *n = if increment { n.saturating_add(1) } else { n.saturating_sub(1) };
                    Some(*n)
                })
            });
        }
    }
}

impl UserData for crate::smtp::State {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("get_mail_from", |lua, tx, ()| tx.field("smtp.mail_from")
            .map(|v| lua.create_string(v)).transpose());
        m.add_method("get_rcpt_list", |lua, tx, ()| {
            let entries = lua.create_table()?;
            for address in tx.values("smtp.rcpt_to") { entries.push(lua.create_string(address)?)?; }
            Ok(entries)
        });
        m.add_method("get_mime_list", |lua, tx, ()| {
            let entries = lua.create_table()?;
            for (name, _) in &tx.mime_fields { entries.push(lua.create_string(name)?)?; }
            Ok(entries)
        });
        m.add_method("get_mime_field", |lua, tx, key: mlua::String| tx.mime_fields.iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(&key.as_bytes()))
            .map(|(_, bytes)| lua.create_string(bytes)).transpose());
    }
}

impl UserData for crate::quic::Transaction {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        for (dir, name) in [(false, "ja3"), (true, "ja3s")] {
            for field in ["string", "hash"] {
                m.add_method(format!("{name}_get_{field}"), move |lua, tx, ()| {
                    tx.ja3.as_ref().filter(|_| tx.reverse == dir).map(|fp|
                        lua.create_string(if field == "hash" { &fp.hash } else { &fp.string })).transpose()
                });
            }
        }
    }
}

impl UserData for crate::tls::State {
    fn add_methods<M: UserDataMethods<Self>>(m: &mut M) {
        m.add_method("get_client_sni", |lua, tx, ()|
            tx.sni.as_ref().map(|s| lua.create_string(s)).transpose());
        for (dir, prefix) in ["client", "server"].into_iter().enumerate() {
            let version = move |tx: &Self| {
                let v = tx.sides[dir].version;
                if v == 0 { "Unknown".to_owned() } else { Self::version_name(v) }
            };
            m.add_method(format!("get_{prefix}_version"), move |_, tx, ()| Ok(version(tx)));
            m.add_method(format!("get_{prefix}_cert_info"), move |lua, tx, ()| {
                let Some(cert) = (if dir == 0 { &tx.client } else { &tx.cert }) else {
                    return lua.pack_multi((Value::Nil, "error: no cert"))
                };
                lua.pack_multi((version(tx), cert.subject.as_str(), cert.issuerdn.as_str(), cert.fingerprint.as_str()))
            });
            for field in ["serial", "cert_not_before", "cert_not_after"] {
                m.add_method(format!("get_{prefix}_{field}"), move |lua, tx, ()| {
                    let cert = if dir == 0 { &tx.client } else { &tx.cert };
                    cert.as_ref().map(|c| lua.create_string(match field {
                        "serial" => &c.serial, "cert_not_before" => &c.notbefore, _ => &c.notafter,
                    })).transpose()
                });
            }
            m.add_method(format!("get_{prefix}_cert_chain"), move |lua, tx, ()| {
                let chain = if dir == 0 { &tx.client_chain } else { &tx.chain };
                let entries = lua.create_table()?;
                for (index, bytes) in chain.iter().enumerate() {
                    let entry = lua.create_table()?;
                    entry.set("length", bytes.len())?;
                    entry.set("data", lua.create_string(bytes)?)?;
                    entries.set(index, entry)?;
                }
                Ok(entries)
            });
            let ja3 = if dir == 0 { "ja3" } else { "ja3s" };
            for field in ["string", "hash"] {
                m.add_method(format!("{ja3}_get_{field}"), move |lua, tx, ()| {
                    tx.sides[dir].ja3.as_ref().map(|fp|
                        lua.create_string(if field == "hash" { &fp.hash } else { &fp.string })).transpose()
                });
            }
        }
    }
}
