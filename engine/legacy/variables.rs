//! Flow variables in src/detect-flowint.c, src/detect-flowbits.c and src/flow-bit.c.
use super::{replay, tcp_exchange, Rule};
use crate::variables::{Operations, Variables};
use serde_json::{json, Value};

fn check_integer(text: &str, cmd: &str, target: Value) {
    let mut ops = Operations::default();
    ops.integer(text).unwrap();
    let (mut checks, mut writes) = (Vec::new(), Vec::new());
    ops.describe(&mut checks, &mut writes);
    let mut expected = json!({"name":"flowint", "flowint":{"cmd":cmd, "var":"myvar"}});
    if target.is_string() { expected["flowint"]["target"] = target; }
    else if target.is_number() { expected["flowint"]["value"] = target; }
    if matches!(cmd, "set" | "add" | "sub") {
        assert!(checks.is_empty());
        assert_eq!(writes, [expected]);
    } else {
        assert!(writes.is_empty());
        assert_eq!(checks, [expected]);
    }
}

macro_rules! operands {
    ($val:ident, $var:ident, $op:literal, $cmd:literal) => {
        #[test]
        fn $val() { check_integer(concat!("myvar,", $op, ",35"), $cmd, json!(35)); }
        #[test]
        fn $var() { check_integer(concat!("myvar,", $op, ",targetvar"), $cmd, json!("targetvar")); }
    }
}

operands!(value01, variable01, "=", "set");
operands!(value02, variable02, "+", "add");
operands!(value03, variable03, "-", "sub");
operands!(value04, variable04, "==", "eq");
operands!(value05, variable05, "!=", "ne");
operands!(value06, variable06, " >", "gt");
operands!(value07, variable07, " >= ", "gte");
operands!(value08, variable08, " <= ", "lte");
operands!(value09, variable09, " < ", "lt");

#[test]
fn isset10() {
    check_integer("myvar, isset", "isset", Value::Null);
    check_integer("myvar, notset", "isnotset", Value::Null);
}

#[test]
fn invalid_syntax01() {
    for input in ["myvar,=,9999999999", "myvar,=,45targetvar", "657myvar,=,targetvar",
                  "myvar,=<,targetvar", "myvar,===,targetvar", "myvar,==", "myvar,", "myvar"] {
        assert!(Operations::default().integer(input).is_err(), "{input}");
    }
}

fn count_packets(rules: &[&str]) {
    // DetectFlowintTestPacket01Real calls detection on each payload with
    // an assigned flow and no established TCP session. Supplying a SYN
    // exchange would defer these literals until stream delivery at EOF.
    let frames = tcp_exchange(80, &[(false, b"GET"), (false, b"Unauthorized"),
        (false, b"1"), (false, b"1"), (false, b"1"), (false, b"1"), (false, b"X")]);
    let frames = frames.into_iter().filter(|p| p.len() > 40).collect::<Vec<_>>();
    let mut alerts = replay(101, &frames[..frames.len()-1], rules);
    assert_eq!(alerts, [101, 102, 103]);
    alerts = replay(101, &frames, rules);
    assert_eq!(alerts, [101, 102, 103, 105]);
}

#[test]
fn packet01() {
    count_packets(&[
        r#"alert tcp any any -> any any (content:"GET"; flowint:myvar,=,1; flowint:maxvar,=,6; sid:101;)"#,
        r#"alert tcp any any -> any any (content:"Unauthorized"; flowint: myvar,+,2; sid:102;)"#,
        r#"alert tcp any any -> any any (content:"Unauthorized"; flowint: myvar,==,3; flowint: cntpackets, =, 0; sid:103;)"#,
        r#"alert tcp any any -> any any (flowint: myvar,==,3; flowint: cntpackets, +, 1; noalert;sid:104;)"#,
        r#"alert tcp any any -> any any (flowint: cntpackets, ==, maxvar; sid:105;)"#,
    ]);
}

#[test]
fn packet02() {
    count_packets(&[
        r#"alert tcp any any -> any any (content:"GET"; flowint:myvar,notset; flowint:maxvar,isnotset; flowint: myvar,=,1; flowint: maxvar,=,6; sid:101;)"#,
        r#"alert tcp any any -> any any (content:"Unauthorized"; flowint:myvar,isset; flowint: myvar,+,2; sid:102;)"#,
        r#"alert tcp any any -> any any (content:"Unauthorized"; flowint: myvar, isset; flowint: myvar,==,3; flowint:cntpackets,notset; flowint: cntpackets, =, 0; sid:103;)"#,
        r#"alert tcp any any -> any any (flowint: cntpackets,isset; flowint: cntpackets, +, 1; noalert;sid:104;)"#,
        r#"alert tcp any any -> any any (flowint: cntpackets, isset; flowint: maxvar,isset; flowint: cntpackets, ==, maxvar; sid:105;)"#,
    ]);
}

#[test]
fn packet03() {
    let frames = tcp_exchange(80, &[(false, b"GET"), (false, b"Unauthorized"), (false, b"1")]);
    assert_eq!(replay(101, &frames, &[
        r#"alert tcp any any -> any any (content:"GET"; flowint: myvar, notset; flowint: myvar,=,0; flowint: other,=,10; sid:101;)"#,
        r#"alert tcp any any -> any any (content:"Unauthorized"; flowint:myvar,isset; flowint: other,isset; sid:102;)"#,
        r#"alert tcp any any -> any any (content:"Unauthorized"; flowint:lala,isset; sid:103;)"#,
    ]), [101, 102]);
}

fn bits(command: &str, key: &str) -> Operations {
    let mut ops = Operations::default();
    ops.bits(&format!("{command},{key}")).unwrap();
    ops
}

fn check_bit(count: usize, key: &str, remove: bool) {
    let mut state = Variables::default();
    for index in 0..count { bits("set", &index.to_string()).apply(&mut state); }
    assert!(bits("isset", key).matches(&state));
    assert_eq!(state.named().bits.len(), count);
    if remove {
        bits("unset", key).apply(&mut state);
        assert!(bits("isnotset", key).matches(&state));
        assert_eq!(state.named().bits.len(), count - 1);
    }
    for index in 0..count {
        let name = index.to_string();
        assert_eq!(bits("isset", &name).matches(&state), !remove || name != key);
    }
}

#[test]
fn bit01() { check_bit(1, "0", false); }
#[test]
fn bit02() { assert!(!bits("isset", "0").matches(&Variables::default())); }
#[test]
fn bit03() { check_bit(1, "0", true); }
#[test]
fn bit04() { check_bit(4, "0", false); }
#[test]
fn bit05() { check_bit(4, "1", false); }
#[test]
fn bit06() { check_bit(4, "2", false); }
#[test]
fn bit07() { check_bit(4, "3", false); }
#[test]
fn bit08() { check_bit(4, "0", true); }
#[test]
fn bit09() { check_bit(4, "1", true); }
#[test]
fn bit10() { check_bit(4, "2", true); }
#[test]
fn bit11() { check_bit(4, "3", true); }

#[test]
fn parse01() {
    assert!(crate::variables::noalert("noalert"));
    for text in ["set,flowbit", "set, flowbit", "set,flowbit ", "set, flowbit "] {
        let mut ops = Operations::default();
        ops.bits(text).unwrap();
        assert_eq!(ops.set_bits().collect::<Vec<_>>(), ["flowbit"]);
    }
    assert!(Operations::default().bits("set,namewith space").is_err());
}

fn signature(option: &str) -> anyhow::Result<Rule> {
    Rule::parse(&format!(r#"alert ip any any -> any any (flowbits:{option}; content:"GET "; sid:1;)"#))
}

#[test]
fn sig01() { assert!(signature("noalert,wrongusage").is_err()); }

#[test]
fn sig02() {
    for value in ["isset", "isnotset", "set", "unset", "!set,myerr"] {
        assert!(signature(value).is_err(), "{value}");
    }
}

#[test]
fn sig03() { assert!(signature("wrongcmd").is_err()); }

#[test]
fn sig04() {
    let rule = signature("isset,fbt").unwrap();
    assert_eq!(rule.vars.required_bits().collect::<Vec<_>>(), ["fbt"]);
}

#[test]
fn sig05() { assert!(signature("noalert").unwrap().noalert); }

const GET: &[u8] = b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n\r\n";

#[test]
fn sig06() {
    let frames = tcp_exchange(80, &[(false, GET)]);
    assert!(replay(101, &frames, &[
        "alert ip any any -> any any (flowbits:set,myflow; sid:10;)",
        r#"alert ip any any -> any any (flowbits:isset,myflow; content:"GET "; sid:12;)"#,
    ]).contains(&12));
}

#[test]
fn sig07() {
    let frames = tcp_exchange(80, &[(false, GET)]);
    let alerts = replay(101, &frames, &[
        "alert ip any any -> any any (flowbits:set,myflow2; sid:10;)",
        "alert ip any any -> any any (flowbits:unset,myflow2; sid:11;)",
        r#"alert ip any any -> any any (flowbits:isnotset,myflow2; content:"GET "; sid:12;)"#,
        "alert ip any any -> any any (flowbits:isset,myflow2; sid:13;)",
    ]);
    assert!(alerts.contains(&10) && alerts.contains(&11) && alerts.contains(&12));
    assert!(!alerts.contains(&13));
}

#[test]
fn post_rule_match_queue01() {
    let mut first = super::bytes::datagram(17, b"AAAA");
    first[22..24].copy_from_slice(&81u16.to_be_bytes());
    let mut second = first.clone();
    second[20..22].copy_from_slice(&41425u16.to_be_bytes());
    second[22..24].copy_from_slice(&80u16.to_be_bytes());
    let rules = [
        r#"alert udp any any -> any any (content:"AAAA"; flowbits:set,fb.queue; sid:1;)"#,
        "alert udp any any -> any 80 (flowbits:isset,fb.queue; prefilter; sid:2;)",
    ];
    assert_eq!(replay(101, std::slice::from_ref(&first), &rules), [1]);
    assert_eq!(replay(101, &[first, second], &rules), [1, 1, 2]);
}
