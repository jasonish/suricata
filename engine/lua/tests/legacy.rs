//! Rule and transaction callbacks from detect-lua.c and util-lua-common.c.
use super::*;
use std::io::Write;

fn counter(name: &str, source: &str, signature: &str, integer: Option<u32>) {
    let path = std::env::temp_dir().join(format!("sc-lua-{}-{name}.lua", std::process::id()));
    std::fs::File::create_new(&path).unwrap().write_all(source.as_bytes()).unwrap();
    let config = BTreeMap::from([("security.lua.allow-rules".into(), "true".into())]);
    let rule = crate::rules::Rule::compile(&signature.replace("unittest", path.to_str().unwrap()), &config);
    std::fs::remove_file(path).unwrap();
    let rule = rule.unwrap();
    let script = rule.script.as_ref().unwrap();
    let mut flow = crate::legacy::established_tcp(80);
    let mut parser = suricata_htp::native::Session::new("192.0.2.1:12345".parse().unwrap(),
        "198.51.100.1:80".parse().unwrap());
    let requests: [&[u8]; 2] = [
        b"POST / HTTP/1.1\r\nHost: www.emergingthreats.net\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: www.openinfosecfoundation.org\r\n\r\n",
    ];
    let mut seq = 101;
    take_counters();
    for (i, request) in requests.into_iter().enumerate() {
        parser.feed(false, request);
        let tx = parser.get(i).unwrap();
        let frame = crate::legacy::tcp_frame(80, 0, seq, 401, 0x18, request);
        seq += request.len() as u32;
        let packet = crate::decode::Packet::decode(101, &frame, false).unwrap();
        let wire = crate::decoder_events::Wire { interface: None, ingress: Default::default(), time: chrono::DateTime::UNIX_EPOCH,
            number: i as u64 + 1, frame: &frame, link: 101 };
        let event = if rule.header.http { Event::Http(tx) } else { Event::Packet(&packet, wire) };
        assert_eq!(script.matches(&rule, Some(&mut flow), event), i == 1);
    }
    if let Some(value) = integer {
        assert_eq!(flow.vars.named().integers.get("cnt"), Some(&value));
    } else {
        assert_eq!(flow.vars.named().strings.get("cnt").unwrap(), b"2");
    }
}

fn handles() -> Runtime {
    Runtime::new(&program(r#"
        local dns = require("suricata.dns")
        function remember() saved = dns.get_tx() return saved:txid() end
        function read() return saved:txid() end
        function active() return dns.get_tx() ~= nil end
    "#)).unwrap()
}

fn query() -> crate::dns::Message {
    crate::dns::parse(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04test\x00\x00\x01\x00\x01", false).unwrap()
}

const SCRIPT_01: &str = r#"local flowvarlib = require("suricata.flowvar")
function init (args)
   flowvarlib.register("cnt")
   return {}
end
function thread_init (args)
   cnt = flowvarlib.get("cnt")
end

function match(args)
   a = cnt:value()
   if a then
       a = tostring(tonumber(a)+1)
       print (a)
       cnt:set(a, #a)
   else
       a = tostring(1)
       print (a)
       cnt:set(a, #a)
   end

   print ("pre check: " .. (a))
   if tonumber(a) == 2 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

const SCRIPT_01A: &str = r#"local flowvarlib = require("suricata.flowvar")
function init (args)
   flowvarlib.register("cnt")
   return {}
end
function thread_init (args)
   cnt = flowvarlib.get("cnt")
end

function match(args)
   a = cnt:value(0)
   if a then
       a = tostring(tonumber(a)+1)
       print (a)
       cnt:set(a, #a)
   else
       a = tostring(1)
       print (a)
       cnt:set(a, #a)
   end

   print ("pre check: " .. (a))
   if tonumber(a) == 2 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

const SCRIPT_02: &str = r#"local flowvarlib = require("suricata.flowvar")
function init (args)
   flowvarlib.register("cnt")
   local needs = {}
   needs["payload"] = tostring(true)
   return needs
end
function thread_init (args)
   cnt = flowvarlib.get("cnt")
end

function match(args)
   a = cnt:value()
   if a then
       a = tostring(tonumber(a)+1)
       print (a)
       cnt:set(a, #a)
   else
       a = tostring(1)
       print (a)
       cnt:set(a, #a)
   end

   print ("pre check: " .. (a))
   if tonumber(a) == 2 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

const SCRIPT_02A: &str = r#"local flowvarlib = require("suricata.flowvar")
function init (args)
   flowvarlib.register("cnt")   local needs = {}
   needs["payload"] = tostring(true)
   return needs
end
function thread_init (args)
   cnt = flowvarlib.get("cnt")end

function match(args)
   a = cnt:value()
   if a then
       a = tostring(tonumber(a)+1)
       print (a)
       cnt:set(a, #a)
   else
       a = tostring(1)
       print (a)
       cnt:set(a, #a)
   end

   print ("pre check: " .. (a))
   if tonumber(a) == 2 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

const SCRIPT_03: &str = r#"local flowvarlib = require("suricata.flowvar")
function init (args)
   flowvarlib.register("cnt")
   local needs = {}
   needs["packet"] = tostring(true)
   return needs
end

function thread_init (args)
   cnt = flowvarlib.get("cnt")
end

function match(args)
   a = cnt:value()
   if a then
       a = tostring(tonumber(a)+1)
       print (a)
       cnt:set(a, #a)
   else
       a = tostring(1)
       print (a)
       cnt:set(a, #a)
   end

   print ("pre check: " .. (a))
   if tonumber(a) == 2 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

const SCRIPT_04: &str = r#"local flowintlib = require("suricata.flowint")
function init (args)
   flowintlib.register("cnt")
   return {}
end

function thread_init (args)
   cnt = flowintlib.get("cnt")
end

function match(args)
   print "inspecting"   a = cnt:value()
   if a then
       cnt:set(a + 1)
   else
       cnt:set(1)
   end

   a = cnt:value()
   if a == 2 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

const SCRIPT_05: &str = r#"local flowintlib = require("suricata.flowint")
function init (args)
   flowintlib.register("cnt")
   return {}
end

function thread_init (args)
   cnt = flowintlib.get("cnt")
end

function match(args)
   print "inspecting"   a = cnt:incr()
   if a == 2 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

const SCRIPT_06: &str = r#"local flowintlib = require("suricata.flowint")
function init (args)
   flowintlib.register("cnt")
   return {}
end

function thread_init (args)
   cnt = flowintlib.get("cnt")
end

function match(args)
   print "inspecting"   a = cnt:value()
   if a == nil then
       print "new var set to 2"       cnt:set(2)
   end
   a = cnt:decr()
   if a == 0 then
       print "match"
       return 1
   end
   return 0
end
return 0
"#;

#[test]
fn flow_counter_01() {
    counter("01", SCRIPT_01, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", None);
}

#[test]
fn flow_counter_01a() {
    counter("01a", SCRIPT_01A, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", None);
}

#[test]
fn flow_counter_02() {
    counter("02", SCRIPT_02, "alert tcp any any -> any any (flow:to_server; lua:unittest; sid:1;)", None);
}

#[test]
fn flow_counter_02a() {
    counter("02a", SCRIPT_02A, "alert tcp any any -> any any (flow:to_server; lua:unittest; sid:1;)", None);
}

#[test]
fn flow_counter_03() {
    counter("03", SCRIPT_03, "alert tcp any any -> any any (flow:to_server; lua:unittest; sid:1;)", None);
}

#[test]
fn flow_counter_03a() {
    counter("03a", SCRIPT_03, "alert tcp any any -> any any (flow:to_server; lua:unittest; sid:1;)", None);
}

#[test]
fn flow_counter_04() {
    counter("04", SCRIPT_04, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", Some(2));
}

#[test]
fn flow_counter_04a() {
    counter("04a", SCRIPT_04, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", Some(2));
}

#[test]
fn flow_counter_05() {
    counter("05", SCRIPT_05, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", Some(2));
}

#[test]
fn flow_counter_05a() {
    counter("05a", SCRIPT_05, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", Some(2));
}

#[test]
fn flow_counter_06() {
    counter("06", SCRIPT_06, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", Some(0));
}

#[test]
fn flow_counter_06a() {
    counter("06a", SCRIPT_06, "alert http1:request_complete any any -> any any (flow:to_server; lua:unittest; sid:1;)", Some(0));
}

#[test]
fn live_handle() {
    let mut flow = crate::legacy::tcp_flow(53);
    let state = handles();
    let remembered = state.environment.get::<Function>("remember").unwrap();
    let read = state.environment.get::<Function>("read").unwrap();
    context::invoke(&state.lua, None, Some(&mut flow), Event::Dns(&query()), || {
        assert_eq!(remembered.call::<u16>(())?, 0x1234);
        assert_eq!(read.call::<u16>(())?, 0x1234);
        Ok(())
    }).unwrap();
}

#[test]
fn stale_handle() {
    let state = handles();
    let remembered = state.environment.get::<Function>("remember").unwrap();
    let read = state.environment.get::<Function>("read").unwrap();
    let mut flow = crate::legacy::tcp_flow(53);
    context::invoke(&state.lua, None, Some(&mut flow), Event::Dns(&query()), ||
        remembered.call::<()>(())).unwrap();
    drop(flow);
    assert!(read.call::<u16>(()).is_err());
    assert!(!state.environment.get::<Function>("active").unwrap().call::<bool>(()).unwrap());
}

#[test]
fn transaction_scope() {
    let state = handles();
    let remember = state.environment.get::<Function>("remember").unwrap();
    let read = state.environment.get::<Function>("read").unwrap();
    let active = state.environment.get::<Function>("active").unwrap();
    let mut first = crate::legacy::tcp_flow(53);
    let mut second = crate::legacy::tcp_flow(53);
    second.id += 1;
    let tx = query();
    context::invoke(&state.lua, None, Some(&mut first), Event::Dns(&tx), ||
        remember.call::<()>(())).unwrap();
    assert!(read.call::<u16>(()).is_err());
    for flow in [None, Some(&mut first), Some(&mut second)] {
        context::invoke(&state.lua, None, flow, Event::Stream, || {
            assert!(!active.call::<bool>(())?);
            assert!(read.call::<u16>(()).is_err());
            Ok(())
        }).unwrap();
    }
    // Even reusing the identical flow and transaction storage cannot
    // revive a handle from a previous callback.
    for flow in [&mut second, &mut first] {
        context::invoke(&state.lua, None, Some(flow), Event::Dns(&tx), || {
            assert!(active.call::<bool>(())?);
            assert!(read.call::<u16>(()).is_err());
            Ok(())
        }).unwrap();
    }
}
