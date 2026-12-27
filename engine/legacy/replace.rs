//! detect-replace.c runs a second rule over the first rule's packet.
//! Use DLT_RAW for both passes to exercise the actual network-layer verdict.
use super::replay_configured;
use crate::decode::Packet;
use crate::flow::Policy;
use crate::rules::Rule;
use std::collections::BTreeMap;

const TCP: &[u8] = b"E\x00\x00\x85\x00\x01\x00\x00@\x06|p\x7f\x00\x00\x01\x7f\x00\x00\x01\x00\x14\x00P\x00\x00\x00\x00\x00\x00\x00\x00P\x02 \x00\xc9\xad\x00\x00Hi, this is a big test to check content matches of splitted patterns between multiple chunks!";
const UDP: &[u8] = b"E\x00\x00:\x92O@\x00@\x111\x1a\xc0\xa8\x00\x02\xc1\xbd\xf4\xe1;~\x005\x00&\xcb\x817b\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x02a1\x05twimg\x03com\x00\x00\x01\x00\x01";

fn config() -> BTreeMap<String, String> {
    BTreeMap::from([("engine.queue-mode".into(), "yes".into())])
}

fn check(packet: &[u8], replace: &str, after: &str, matched: bool) {
    let run = |frame: &[u8], signature: &str| {
        let settings = config();
        let mut policy = Policy::from_config(&settings).unwrap();
        policy.ips = true;
        replay_configured(101, &[frame.to_vec()], &[signature], &settings, policy, false)
    };
    let result = run(packet, replace);
    if !matched {
        assert!(result.sids.is_empty());
        assert!(result.replacements.is_empty());
        return;
    }
    assert_eq!(result.sids, [1]);
    assert_eq!(result.replacements.len(), 1);
    let edited = &result.replacements[0];
    assert_eq!(packet.len(), edited.len());
    let decoded = Packet::decode(101, edited, true).unwrap();
    assert!(decoded.transport_checksum());
    assert!(decoded.ipv4_checksum());
    assert_eq!(run(edited, after).sids, [2]);
}

#[test]
fn match01() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; replace:"pig"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"this is a pig test"; sid:2;)"#,
        true);
}

#[test]
fn match02() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"th"; offset: 4; replace:"TH"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"THis"; offset:4; sid:2;)"#,
        true);
}

#[test]
fn match03() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"th"; replace:"TH"; offset: 4; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"THis"; offset:4; sid:2;)"#,
        true);
}

#[test]
fn match04() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"th"; replace:"TH"; content:"patter"; replace:"matter"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"THis"; content:"matterns"; sid:2;)"#,
        true);
}

#[test]
fn match05() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"th"; replace:"TH"; content:"nutella"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"TH"; sid:2;)"#,
        false);
}

#[test]
fn match06() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"nutella"; replace:"commode"; content:"this is"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"commode"; sid:2;)"#,
        false);
}

#[test]
fn match07() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"BiG"; nocase; replace:"pig"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"this is a pig test"; sid:2;)"#,
        true);
}

#[test]
fn match08() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; depth:17; replace:"pig"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"this is a pig test"; sid:2;)"#,
        true);
}

#[test]
fn match09() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; depth:16; replace:"pig"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"this is a pig test"; sid:2;)"#,
        false);
}

#[test]
fn match10() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; depth:17; replace:"pig"; offset: 14; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"pig"; depth:17; offset:14; sid:2;)"#,
        true);
}

#[test]
fn match11() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; replace:"pig"; content:"to"; within: 11; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"pig"; depth:17; offset:14; sid:2;)"#,
        true);
}

#[test]
fn match12() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; replace:"pig"; content:"to"; within: 4; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"pig"; depth:17; offset:14; sid:2;)"#,
        false);
}

#[test]
fn match13() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; replace:"pig"; content:"test"; distance: 1; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"pig"; depth:17; offset:14; sid:2;)"#,
        true);
}

#[test]
fn match14() {
    check(TCP,
        r#"alert tcp any any -> any any (msg:"Nothing.."; content:"big"; replace:"pig"; content:"test"; distance: 2; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"replace worked"; content:"pig"; depth:17; offset:14; sid:2;)"#,
        false);
}

#[test]
fn match15() {
    check(UDP,
        r#"alert udp any any -> any any (msg:"Nothing.."; content:"com"; replace:"org"; sid:1;)"#,
        r#"alert udp any any -> any any (msg:"replace worked"; content:"twimg|03|org"; sid:2;)"#,
        true);
}

#[test]
fn parse01() {
    assert!(Rule::compile(r#"alert udp any any -> any any (msg:"test"; content:"doh"; replace:"; sid:238012;)"#, &config()).is_err());
}

#[test]
fn parse02() {
    assert!(Rule::compile(r#"alert http any any -> any any (msg:"test"; content:"doh"; replace:"bon"; sid:238012;)"#, &config()).is_ok());
}

#[test]
fn parse03() {
    assert!(Rule::compile(r#"alert tcp any any -> any any (msg:"test"; content:"doh"; replace:"don"; http_header; sid:238012;)"#, &config()).is_err());
}

#[test]
fn parse04() {
    assert!(Rule::compile(r#"alert tcp any any -> any any (msg:"test"; replace:"don"; sid:238012;)"#, &config()).is_err());
}

#[test]
fn parse05() {
    assert!(Rule::compile(r#"alert tcp any any -> any any (msg:"test"; replace:"don"; content:"doh"; sid:238012;)"#, &config()).is_err());
}

#[test]
fn parse06() {
    assert!(Rule::compile(r#"alert tcp any any -> any any (msg:"test"; content:"don"; replace:"donut"; sid:238012;)"#, &config()).is_err());
}

#[test]
fn parse07() {
    assert!(Rule::compile(r#"alert tcp any any -> any any (msg:"test"; content:"don"; replace:"dou"; content:"jpg"; http_header; sid:238012;)"#, &config()).is_err());
}

#[test]
fn http_raw_packet_edit_requires_identification() {
    let settings = config();
    let mut policy = Policy::from_config(&settings).unwrap();
    policy.ips = true;
    let frames = super::tcp_exchange(80, &[
        (false, b"GET / HTTP/1.1\r\nHost: test.local\r\n\r\n"),
        (true, b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ndoh"),
    ]);
    let rule = r#"alert http any any -> any any (content:"doh"; replace:"bon"; sid:1;)"#;
    let result = replay_configured(101, &frames, &[rule], &settings, policy, false);
    assert_eq!(result.sids, [1]);
    assert_eq!(result.replacements.len(), 1);
    assert!(result.replacements[0].ends_with(b"bon"));
    let other = super::tcp_exchange(2311, &[(false, b"doh")]);
    let mut policy = Policy::from_config(&settings).unwrap();
    policy.ips = true;
    let result = replay_configured(101, &other, &[rule], &settings, policy, false);
    assert!(result.sids.is_empty());
    assert!(result.replacements.is_empty());
}
