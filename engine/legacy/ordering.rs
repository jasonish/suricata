//! src/detect-engine-sigorder.c, using the original signatures, action
//! overrides and expected SID sequences. The native ordering key is
//! fixed when the engine is compiled.
use super::{replay, tcp_exchange, Rule};

fn check(case: &str, expected: &[u32], actions: &[&str]) {
    let group = include_str!("ordering.txt").split("\n\n").find(|g|
        g.lines().next().and_then(|line| line.strip_prefix("# ")) == Some(case)).unwrap();
    let input: Vec<_> = group.lines().skip(1).collect();
    let mut rules: Vec<_> = input.iter().map(|s| Rule::parse(s).unwrap()).collect();
    let config = actions.iter().enumerate().map(|(i, &action)|
        (format!("action-order.{i}"), action.to_owned())).collect();
    crate::rules::order(&mut rules, &config).unwrap();
    assert_eq!(rules.iter().map(|r| r.sid).collect::<Vec<_>>(), expected);
}

#[test]
fn test02() {
    check("SCSigOrderingTest02", &[6, 4, 8, 7, 10, 9, 13, 2, 3, 14, 5, 1, 11, 12], &[]);
}

#[test]
fn test03() {
    check("SCSigOrderingTest03", &[3, 8, 9, 7, 14, 6, 4, 13, 2, 5, 1, 10, 11, 12], &[]);
}

#[test]
fn test04() {
    check("SCSigOrderingTest04", &[2, 3, 4, 7, 8, 9, 5, 6, 1], &[]);
}

#[test]
fn test05() {
    check("SCSigOrderingTest05", &[2, 3, 4, 7, 8, 1, 5, 6], &[]);
}

#[test]
fn test06() {
    check("SCSigOrderingTest06", &[6, 2, 4, 5, 7, 8, 1, 3], &[]);
}

#[test]
fn test07() {
    check("SCSigOrderingTest07", &[2, 4, 5, 7, 6, 8, 1, 3], &[]);
}

#[test]
fn test08() {
    check("SCSigOrderingTest08", &[6, 8, 1, 3, 2, 4, 5, 7], &["reject", "drop", "alert", "pass"]);
}

#[test]
fn test09() {
    check("SCSigOrderingTest09", &[6, 7, 8, 1, 3, 2, 4, 5], &["drop", "reject", "alert", "pass"]);
}

#[test]
fn test10() {
    check("SCSigOrderingTest10", &[2, 4, 5, 8, 1, 3, 6, 7], &["pass", "alert", "drop", "reject"]);
}

#[test]
fn test11() {
    check("SCSigOrderingTest11", &[2, 3, 1], &[]);
}

#[test]
fn test12() {
    let input = [
        r#"alert tcp any any -> any any (content:"test"; dsize:>0; flowbits:isset,one; flowbits:set,two; sid:1;)"#,
        r#"alert tcp any any -> any any (content:"test"; dsize:>0; flowbits:set,one; sid:2;)"#,
    ];
    let mut rules = input.map(|s| Rule::parse(s).unwrap());
    crate::rules::order(&mut rules, &Default::default()).unwrap();
    let ordered = rules.map(|rule| input[(rule.sid - 1) as usize]);
    let packets = tcp_exchange(80, &[(false, b"test message\0")]);
    assert_eq!(replay(101, &packets, &ordered), [2, 1]);
}

#[test]
fn test13() {
    check("SCSigOrderingTest13", &[7, 6, 5], &[]);
}

#[test]
fn test01() {
    // Exercise the five independent criteria from the registration
    // test. A fixed tuple replaces callback registration. Repeated
    // ordering must leave the same precedence even when priorities tie.
    let mut group = [
        "alert tcp any any -> any any (priority:3; sid:1;)",
        "alert tcp any any -> any any (priority:2; sid:2;)",
        r#"alert tcp any any -> any any (pktvar:test,"a"; priority:4; sid:3;)"#,
        r#"alert tcp any any -> any any (flowvar:test,"b"; priority:5; sid:4;)"#,
        "alert tcp any any -> any any (flowbits:isset,test; priority:6; sid:5;)",
        "pass tcp any any -> any any (priority:7; sid:6;)",
        "alert tcp any any -> any any (flowbits:set,test; priority:8; sid:7;)",
        r#"alert tcp any any -> any any (pcre:"/(?P<flow_test>.)/"; priority:9; sid:8;)"#,
        r#"alert tcp any any -> any any (pcre:"/(?P<pkt_test>.)/"; priority:10; sid:9;)"#,
    ].map(|line| Rule::parse(line).unwrap());
    for _ in 0..11 {
        crate::rules::order(&mut group, &Default::default()).unwrap();
        assert_eq!(group.each_ref().map(|r| r.sid), [6, 7, 5, 8, 4, 9, 3, 2, 1]);
    }
}
