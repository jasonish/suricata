use super::*;

fn program(source: &str) -> Program {
    Program {
        path: "test.lua".into(), source: source.as_bytes().to_vec(), args: Vec::new(),
        limits: Limits::parse(&BTreeMap::new()).unwrap(), datasets: Default::default(),
        log: Arc::new(Log(BTreeMap::new())), hashing: true, needs: None,
    }
}

#[test]
fn worker_state_is_local_and_does_not_survive_reload() {
    let source = r#"
        function thread_init() counter = 0 end
        function transform(input)
            counter = counter + 1
            return string.char(counter), 1
        end
    "#;
    let script = Script(Arc::new(program(source)));
    assert_eq!(script.apply(b""), Some(vec![1]));
    let other = script.clone();
    assert_eq!(std::thread::spawn(move || other.apply(b"")).join().unwrap(), Some(vec![1]));
    assert_eq!(script.apply(b""), Some(vec![2]));
    drop(script);
    let fresh = Script(Arc::new(program(source)));
    assert_eq!(fresh.apply(b""), Some(vec![1]));
    STATES.with_borrow(|states| assert_eq!(states.len(), 1));
}

#[test]
fn binary_transform_and_invalid_lengths() {
    let mut p = program(r#"
        function transform(input, args)
            return args[1] .. input, 4
        end
    "#);
    p.args.push("a".into());
    let script = Script(Arc::new(p));
    assert_eq!(script.apply(b"b\0cd"), Some(b"ab\0c".to_vec()));
    take_counters();
    for length in ["-1", "4", "nil", "'invalid'"] {
        let script = Script(Arc::new(program(&format!(
            "function transform(input) return input, {length} end"))));
        assert!(script.apply(b"abc").is_none());
    }
    let errors = take_counters().transform;
    assert_eq!(errors, Errors { errors: 4, ..Default::default() });
}

#[test]
fn budgets_reset_and_error_categories_are_not_script_controlled() {
    let mut p = program(r#"
        function transform(s)
            if s == "slow" then
                local n = 0
                for i = 1, 10000 do n = n + i end
            elseif s == "big" then
                return string.rep("a", 200000), 1
            elseif s == "ordinary" then
                error("instruction limit exceeded")
            elseif s == "blocked" then
                pcall(function() end)
            end
            return s, #s
        end
    "#);
    p.limits = Limits { bytes: 32768, instructions: 1000 };
    let script = Script(Arc::new(p));
    take_counters();
    for input in ["slow", "big", "ordinary", "blocked"] {
        assert!(script.apply(input.as_bytes()).is_none());
        assert_eq!(script.apply(b"ok"), Some(b"ok".to_vec()));
    }
    assert_eq!(take_counters().transform, Errors { errors: 4, blocked_function_errors: 1,
        instruction_limit_errors: 1, memory_limit_errors: 1 });
}

#[test]
fn rule_environment_and_callback_objects_expire() {
    let program = program(r#"
        assert(io == nil and os == nil and package == nil and debug == nil)
        local packet = require("suricata.packet")
        function keep() old = packet.get() return old:pcap_cnt() end
        function reuse() return old:pcap_cnt() end
        function timestamp() return old:timestamp() end
        function non_ip() return packet.get():tuple() end
        function active() return packet.get() ~= nil end
    "#);
    let state = Runtime::new(&program).unwrap();
    let packet = crate::decode::Packet {
        context: Default::default(), src: "192.0.2.1".parse().unwrap(), dst: "192.0.2.2".parse().unwrap(),
        proto: crate::decode::Protocol::Udp, ports: [1234, 123], ttl: 32,
        sctp: None, ignore_checksum: false, ip_header: &[], options: &[], header: &[], payload: b"abc",
    };
    let wire = crate::decoder_events::Wire { interface: None, ingress: Default::default(), time: chrono::DateTime::UNIX_EPOCH,
        number: 11, frame: b"frame", link: 1 };
    let kept = context::invoke(&state.lua, None, None, Event::Packet(&packet, wire), || {
        state.environment.get::<Function>("keep")?.call::<u64>(())
    }).unwrap();
    assert_eq!(kept, 11);
    assert!(!state.environment.get::<Function>("active").unwrap().call::<bool>(()).unwrap());
    assert!(state.environment.get::<Function>("reuse").unwrap().call::<u64>(()).is_err());
    let stale: (Option<u64>, String) = state.environment.get::<Function>("timestamp").unwrap().call(()).unwrap();
    assert_eq!(stale, (None, "failed to get packet".into()));
    let non_ip = context::invoke(&state.lua, None, None, Event::Link(wire), || {
        state.environment.get::<Function>("non_ip")?.call::<mlua::MultiValue>(())
    }).unwrap();
    assert_eq!(non_ip.len(), 1);
    assert_eq!(non_ip[0], Value::Integer(0));
}

#[test]
fn warning_categories_are_independent() {
    let mut errors = Errors::default();
    let (memory, _) = errors.record(&mlua::Error::MemoryError("allocation".into()));
    let (normal, detail) = errors.record(&mlua::Error::runtime("generic failure"));
    let (instructions, _) = errors.record(&mlua::Error::external(LimitError::Instructions));
    let (blocked, _) = errors.record(&mlua::Error::external(LimitError::Blocked("load")));
    assert_eq!((memory | normal | instructions | blocked).count_ones(), 4);
    assert_eq!(detail, "generic failure");
    assert_eq!(errors, Errors { errors: 4, memory_limit_errors: 1, blocked_function_errors: 1,
        instruction_limit_errors: 1 });
}

#[test]
fn rule_configuration_precedes_script_loading() {
    let mut registry = Default::default();
    let config = BTreeMap::from([("security.lua.allow-rules".into(), "False".into())]);
    let Err(e) = Script::detection("unused.lua", &config, Path::new("."), &mut registry,
                                   &[], &Default::default()) else { panic!() };
    assert!(e.to_string().contains("security.lua.allow-rules"));
    let mut config = BTreeMap::from([("security.lua.max-bytes".into(), "-1".into())]);
    assert!(Limits::parse(&config).is_err());
    config.insert("security.lua.max-bytes".into(), "0x200".into());
    config.insert("security.lua.max-instructions".into(), "01000".into());
    let parsed = Limits::parse(&config).unwrap();
    assert_eq!((parsed.bytes, parsed.instructions), (512, 512));
    config.insert("security.lua.max-instructions".into(), "-1".into());
    assert_eq!(Limits::parse(&config).unwrap().instructions, u64::MAX);
    config.insert("security.lua.max-instructions".into(), "2kb".into());
    assert_eq!(Limits::parse(&config).unwrap().instructions, 500_000);
}

#[test]
fn bytevar_handles_only_read_the_current_match() {
    let p = program(r#"
        local vars = require("suricata.bytevar")
        function init(sig)
            assert(vars.map(sig, "size") == vars.map(sig, "size"))
            return {}
        end
        function wrong(sig) vars.map({}, "size") end
        function unknown(sig) vars.map(sig, "other") end
        function read() return vars.get("size"):value() end
    "#);
    let state = Runtime::new(&p).unwrap();
    let names = ["size".to_owned()];
    for name in ["wrong", "unknown"] {
        let f = state.environment.get::<Function>(name).unwrap();
        assert!(bytevar::initialize(&state.lua, f, &names).is_err());
    }
    let f = state.environment.get::<Function>("init").unwrap();
    let (_, mapped) = bytevar::initialize(&state.lua, f, &names).unwrap();
    state.lua.set_app_data(mapped);
    let f = state.environment.get::<Function>("read").unwrap();
    let read = || f.call::<Option<i64>>(());
    assert_eq!(read().unwrap(), None);
    let mut slots = crate::rules::ByteValues::default();
    assert_eq!(bytevar::with_values(&state.lua, Some(&slots), read).unwrap(), None);
    slots.write(0, 0);
    assert_eq!(bytevar::with_values(&state.lua, Some(&slots), read).unwrap(), Some(0));
    let result: mlua::Result<()> = bytevar::with_values(&state.lua, Some(&slots), || {
        Err(mlua::Error::runtime("stop"))
    });
    assert!(result.is_err());
    assert_eq!(read().unwrap(), None);
}

#[cfg(test)]
mod legacy;
