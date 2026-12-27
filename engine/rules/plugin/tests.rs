use super::*;
use crate::rules::{Catalog, Rule};
use std::io;

struct Example;

impl Keyword for Example {
    fn name(&self) -> &str { "util-plugin-test" }
    fn description(&self) -> &str { "test packet TTL" }

    fn compile(&self, value: &str, negated: bool, previous: &[Prior<'_>]) -> io::Result<Vec<u8>> {
        let value = value.parse::<u8>().map_err(io::Error::other)?;
        let previous = previous.last().map_or(0, |p| p.bytes[0]);
        Ok(vec![value, negated.into(), previous])
    }

    fn matches(&self, compiled: &[u8], packet: &keyword::Packet) -> Option<bool> {
        (compiled[0] != 255).then_some(packet.ttl == compiled[0])
    }
}

fn parse(signature: &str) -> Result<Rule> {
    let mut catalog = Catalog::default();
    catalog.keywords.insert(Example.name().to_owned(), Arc::new(Example));
    Rule::compile_at(signature, &Default::default(), std::path::Path::new("."), false, &mut catalog)
}

#[test]
fn requires_and_case_insensitive_lookup() {
    let line = "alert tcp any any -> any any (requires: keyword util-plugin-test; Util-Plugin-Test:64; sid:1;)";
    let rule = parse(line).unwrap();
    assert!(Rule::parse(line).is_err());
    let bytes = crate::legacy::tcp_frame(80, 0, 1, 1, 16, b"data");
    let p = Packet::decode(101, &bytes, false).unwrap();
    assert!(rule.matches(&p, None, None));
}

#[test]
fn failed_inspection_never_matches() {
    let bytes = crate::legacy::tcp_frame(80, 0, 1, 1, 16, b"data");
    let p = Packet::decode(101, &bytes, false).unwrap();
    for value in ["255", "!255"] {
        let rule = parse(&format!("alert ip any any -> any any (util-plugin-test:{value}; sid:1;)")).unwrap();
        assert!(!rule.matches(&p, None, None));
    }
}

#[test]
fn negation() {
    let rule = parse("alert ip any any -> any any (util-plugin-test:1; util-plugin-test:!2; sid:1;)").unwrap();
    let mut prior = instances(&rule.conditions, Example.name()).rev();
    let second = prior.next().unwrap();
    assert!(second.negated);
    assert_eq!(second.bytes, [2, 1, 1]);
    let first = prior.next().unwrap();
    assert!(!first.negated);
    assert_eq!(first.bytes, [1, 0, 0]);
    assert!(prior.next().is_none());
    let bytes = crate::legacy::tcp_frame(80, 0, 1, 1, 16, b"");
    let mut p = Packet::decode(101, &bytes, false).unwrap();
    p.ttl = 1;
    assert!(rule.matches(&p, None, None));
    p.ttl = 2;
    assert!(!rule.matches(&p, None, None));
}

#[test]
fn setup_after_sticky_buffer() {
    let rule = parse(r#"alert tcp any any -> any any (util-plugin-test:1; ttl:10; util-plugin-test:2; tcp.hdr; content:"|00|"; util-plugin-test:3; sid:1;)"#).unwrap();
    let mut prior = instances(&rule.conditions, Example.name()).rev();
    for (value, previous) in [(3, 2), (2, 1), (1, 0)] {
        assert_eq!(prior.next().unwrap().bytes, [value, 0, previous]);
    }
    assert!(prior.next().is_none());
}

#[test]
fn lookup_outside_packet_list() {
    let rule = parse("alert tcp any any -> any any (util-plugin-test:1; sid:1;)").unwrap();
    assert!(instances(&rule.conditions, Example.name()).next_back().is_some());
    // Buffer and postmatch lists are separate types. There is no numeric
    // list index to alias packet tests or to read past an empty list.
    assert!(instances(&[], Example.name()).next_back().is_none());
    assert!(instances(&rule.conditions, "unused").next_back().is_none());
    assert!(parse("alert tcp any any -> any any (util-plugin-test:no; sid:1;)").is_err());
}

#[test]
fn template_argument() {
    let (rest, parsed) = crate::uint::detect_parse_uint::<u8>("10").unwrap();
    assert!(rest.is_empty());
    assert_eq!(parsed.arg1, 10);
    assert_eq!(parsed.mode, crate::uint::DetectUintMode::DetectUintModeEqual);
}

#[test]
fn template_rule() {
    let rule = Rule::parse("alert ip any any -> any any (template:<10; sid:1; rev:1;)").unwrap();
    let bytes = crate::legacy::tcp_frame(80, 0, 1, 1, 16, b"");
    let mut p = Packet::decode(101, &bytes, false).unwrap();
    p.ttl = 9;
    assert!(rule.matches(&p, None, None));
    p.ttl = 10;
    assert!(!rule.matches(&p, None, None));
}
