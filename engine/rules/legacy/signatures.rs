//! Packet, flow and transaction cases from src/tests/detect.c.
use super::*;
use crate::legacy::{established_tcp, replay, tcp_exchange};

fn compile(text: &str) -> Rule {
    let vars = BTreeMap::from([
        ("vars.port-groups.HTTP_PORTS".into(), "[80,8080]".into()),
        ("vars.address-groups.HOME_NET".into(), "192.168.0.0/16".into()),
    ]);
    Rule::compile(text, &vars).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn check(data: &[u8], ports: [u16; 2], signatures: &[&str], expected: &[u32]) {
    let frames = tcp_exchange(ports[1], &[(false, data)]);
    let mut packet = Packet::decode(101, &frames[3], false).unwrap();
    packet.ports = ports;
    packet.src = "192.168.0.1".parse().unwrap();
    packet.dst = "1.2.3.4".parse().unwrap();
    let rules = prefilter::Compiled::new(signatures.iter().map(|s| compile(s)).collect());
    let matches = rules.select(None).candidates(data, &mut Vec::new())
        .filter(|(_, r)| r.matches(&packet, None, None)).map(|(_, r)| r.sid).collect::<Vec<_>>();
    assert_eq!(matches, expected);
}

const REQUESTS: &[u8] = b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n\r\n\r\nGET /two/ HTTP/1.1\r\nHost: two.example.org\r\n\r\n\r\n";
const HTTP10: &[u8] = b"GET /one/ HTTP/1.0\r\nHost: one.example.org\r\n\r\n\r\nGET /two/ HTTP/1.0\r\nHost: two.example.org\r\n\r\n\r\n";
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+";
const LONG: &[u8] = b"01234567890123456789012345678901abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const CONNECT: &[u8] = b"CONNECT 213.92.8.7:31204 HTTP/1.1";
const BANNER: &[u8] = b"220 (vsFTPd 2.0.5)\r\n";

#[test]
fn sig01() {
    check(REQUESTS, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:1;)"#,
    ], &[1]);
}

#[test]
fn sig02() {
    check(REQUESTS, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"HTTP TEST"; content:"Host: one.example.org"; offset:20; depth:41; sid:1;)"#,
    ], &[1]);
}

#[test]
fn sig03() {
    check(REQUESTS, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"HTTP TEST"; content:"Host: one.example.org"; offset:20; depth:39; sid:1;)"#,
    ], &[1]);
}

#[test]
fn sig04() {
    check(REQUESTS, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"HTTP TEST"; content:"Host:"; offset:20; depth:25; content:"Host:"; distance:42; within:47; sid:1;)"#,
    ], &[1]);
}

#[test]
fn sig05() {
    check(REQUESTS, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"HTTP TEST"; content:"Host:"; offset:20; depth:25; content:"Host:"; distance:48; within:52; sid:1;)"#,
    ], &[]);
}

// The capture rule has depth, so the passive exchange yields a packet
// match on the request and a second match on the acknowledged block.
// check_stream_content.py also checks the capture value on both alerts.
#[test]
fn sig06() {
    let frames = tcp_exchange(80, &[(false, REQUESTS)]);
    let mut alerts = replay(101, &frames, &[
        r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"HTTP URI test"; uricontent:"two"; sid:2;)"#,
    ]);
    alerts.sort_unstable();
    assert_eq!(alerts, [1, 1, 2]);
}

#[test]
fn sig07() {
    let frames = tcp_exchange(80, &[(false, REQUESTS)]);
    let mut alerts = replay(101, &frames, &[
        r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"HTTP URI test"; uricontent:"three"; sid:2;)"#,
    ]);
    alerts.sort_unstable();
    assert_eq!(alerts, [1, 1]);
}

#[test]
fn sig08() {
    let frames = tcp_exchange(80, &[(false, HTTP10)]);
    let mut alerts = replay(101, &frames, &[
        r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/1\.0\r\n/G"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"HTTP URI test"; uricontent:"one"; sid:2;)"#,
    ]);
    alerts.sort_unstable();
    assert_eq!(alerts, [1, 1, 2]);
}

#[test]
fn sig09() {
    let frames = tcp_exchange(80, &[(false, HTTP10)]);
    let mut alerts = replay(101, &frames, &[
        r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/1\.0\r\n/G"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"HTTP URI test"; uricontent:"two"; sid:2;)"#,
    ]);
    alerts.sort_unstable();
    assert_eq!(alerts, [1, 1, 2]);
}

#[test]
fn sig10() {
    check(b"ABC", [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Long content test (1)"; content:"ABCD"; depth:4; sid:1;"#,
        r#"alert tcp any any -> any any (msg:"Long content test (2)"; content:"VWXYZ"; sid:2;"#,
    ], &[]);
}

#[test]
fn sig11() {
    check(ALPHABET, [12345, 80], &[
        r#"alert tcp any any -> any any (content:"ABCDEFGHIJ"; content:"klmnop"; content:"1234"; sid:1;)"#,
        r#"alert tcp any any -> any any (content:"VWXYZabcde"; content:"5678"; content:"89"; sid:2;)"#,
    ], &[1, 2]);
}

#[test]
fn sig12() {
    check(ALPHABET, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Content order test"; content:"ABCDEFGHIJ"; content:"klmnop"; content:"1234"; sid:1;)"#,
    ], &[1]);
}

#[test]
fn sig13() {
    check(ALPHABET, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Content order test"; content:"ABCDEFGHIJ"; content:"1234"; content:"klmnop"; sid:1;)"#,
    ], &[1]);
}

#[test]
fn sig14() {
    check(ALPHABET, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Content order test"; content:"ABCDEFGHIJ"; content:"1234"; content:"klmnop"; distance:0; sid:1;)"#,
    ], &[]);
}

#[test]
fn sig15() {
    check(CONNECT, [0, 80], &[
        r#"alert tcp any any -> any !$HTTP_PORTS (msg:"ET POLICY Inbound HTTP CONNECT Attempt on Off-Port"; content:"CONNECT "; nocase; depth:8; content:" HTTP/1."; nocase; within:1000; sid:2008284; rev:2;)"#,
    ], &[]);
}

#[test]
fn sig16() {
    check(CONNECT, [12345, 1234], &[
        r#"alert tcp any any -> any !$HTTP_PORTS (msg:"ET POLICY Inbound HTTP CONNECT Attempt on Off-Port"; content:"CONNECT "; nocase; depth:8; content:" HTTP/1."; nocase; within:1000; sid:2008284; rev:2;)"#,
    ], &[2008284]);
}

#[test]
fn sig17() {
    let rule = compile(r#"alert tcp any any -> any $HTTP_PORTS (msg:"HTTP host cap"; content:"Host:"; pcre:"/^Host: (?P<pkt_http_host>.*)\r\n/m"; noalert; sid:1;)"#);
    let frames = tcp_exchange(80, &[(false, REQUESTS)]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    assert!(rule.matches(&packet, None, None) && rule.noalert);
    let mut fields = crate::variables::PacketVars::new();
    rule.capture_packet(None, packet.payload, &mut fields);
    assert_eq!(fields, [("http_host".into(), b"one.example.org".to_vec())]);
}

#[test]
fn sig18() {
    check(BANNER, [21, 34260], &[
        r#"alert tcp any !21:902 -> any any (msg:"ET MALWARE Suspicious 220 Banner on Local Port"; content:"220"; offset:0; depth:4; pcre:"/220[- ]/"; sid:2003055; rev:4;)"#,
    ], &[]);
}

#[test]
fn sig19() {
    check(BANNER, [21, 34260], &[
        r#"alert ip $HOME_NET any -> 1.2.3.4 any (msg:"IP-ONLY test (1)"; sid:999; rev:1;)"#,
    ], &[999]);
}

#[test]
fn sig20() {
    check(BANNER, [21, 34260], &[
        r#"alert ip $HOME_NET any -> [99.99.99.99,1.2.3.0/24,1.1.1.1,3.0.0.0/8] any (msg:"IP-ONLY test (2)"; sid:999; rev:1;)"#,
    ], &[999]);
}

#[test]
fn sig21() {
    let mut flow = established_tcp(80);
    let frames = tcp_exchange(80, &[(false, b"GET /one/ HTTP/1.0\r\n\r\n\r\n"), (false, b"GET /two/ HTTP/1.0\r\n\r\n\r\n")]);
    let first = Packet::decode(101, &frames[3], false).unwrap();
    let second = Packet::decode(101, &frames[5], false).unwrap();
    let set = compile(r#"alert tcp any any -> any any (msg:"FLOWBIT SET"; content:"/one/"; flowbits:set,TEST.one; flowbits:noalert; sid:1;)"#);
    let get = compile(r#"alert tcp any any -> any any (msg:"FLOWBIT TEST"; content:"/two/"; flowbits:isset,TEST.one; sid:2;)"#);
    assert!(set.matches(&first, Some((&flow, false)), None) && set.noalert);
    set.vars.apply(&mut flow.vars);
    assert!(get.matches(&second, Some((&flow, false)), None));
}

#[test]
fn sig22() {
    let mut flow = established_tcp(80);
    let frames = tcp_exchange(80, &[(false, b"GET /one/ HTTP/1.0\r\n\r\n\r\n"), (false, b"GET /two/ HTTP/1.0\r\n\r\n\r\n")]);
    let first = Packet::decode(101, &frames[3], false).unwrap();
    let second = Packet::decode(101, &frames[5], false).unwrap();
    let set = compile(r#"alert tcp any any -> any any (msg:"FLOWBIT SET"; content:"/one/"; flowbits:set,TEST.one; flowbits:noalert; sid:1;)"#);
    let get = compile(r#"alert tcp any any -> any any (msg:"FLOWBIT TEST"; content:"/two/"; flowbits:isset,TEST.abc; sid:2;)"#);
    assert!(set.matches(&first, Some((&flow, false)), None) && set.noalert);
    set.vars.apply(&mut flow.vars);
    assert!(!get.matches(&second, Some((&flow, false)), None));
}

#[test]
fn sig23() {
    let mut flow = established_tcp(80);
    let frames = tcp_exchange(80, &[(false, b"GET /one/ HTTP/1.0\r\n\r\n\r\n"), (false, b"GET /two/ HTTP/1.0\r\n\r\n\r\n")]);
    let first = Packet::decode(101, &frames[3], false).unwrap();
    let second = Packet::decode(101, &frames[5], false).unwrap();
    let set = compile(r#"alert tcp any any -> any any (msg:"FLOWBIT SET"; content:"/one/"; flowbits:set,TEST.one; flowbits:noalert; sid:1;)"#);
    let get = compile(r#"alert tcp any any -> any any (msg:"FLOWBIT TEST"; content:"/two/"; flowbits:isset,TEST.one; sid:2;)"#);
    assert!(set.matches(&first, Some((&flow, false)), None) && set.noalert);
    set.vars.apply(&mut flow.vars);
    assert!(get.matches(&second, Some((&flow, false)), None));
}

#[test]
fn content01() {
    check(b"01234567890123456789012345678901", [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Test 32"; content:"01234567890123456789012345678901"; sid:1;)"#,
    ], &[1]);
}

#[test]
fn content02() {
    check(b"01234567890123456789012345678901", [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Test 32"; content:"01234567890123456789012345678901"; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Test 31"; content:"0123456789012345678901234567890"; sid:2;)"#,
    ], &[1, 2]);
}

#[test]
fn content03() {
    check(LONG, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Test 32"; content:"01234567890123456789012345678901"; content:"abcdefghijklmnopqrstuvwxyzABCDEF"; distance:0; sid:1;)"#,
    ], &[1]);
}

#[test]
fn content04() {
    check(LONG, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Test 32"; content:"01234567890123456789012345678901"; content:"abcdefghijklmnopqrstuvwxyzABCDEF"; distance:0; within:32; sid:1;)"#,
    ], &[1]);
}

#[test]
fn content05() {
    check(b"01234567890123456789012345678901PADabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"Test 32"; content:"01234567890123456789012345678901"; content:"abcdefghijklmnopqrstuvwxyzABCDEF"; distance:0; within:32; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Test 32"; content:"01234567890123456789012345678901"; content:"abcdefghijklmnopqrstuvwxyzABCDEF"; distance:1; within:32; sid:2;)"#,
    ], &[]);
}

#[test]
fn content06() {
    check(LONG, [12345, 80], &[
        r#"alert ip any any -> any any (msg:"Test 32 sig1"; content:"01234567890123456789012345678901"; content:"abcdefghijklmnopqrstuvwxyzABCDEF"; distance:0; within:32; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Test 32 sig2"; content:"01234567890123456789012345678901"; content:"abcdefg"; sid:2;)"#,
    ], &[1, 2]);
}

#[test]
fn bug01() {
    check(b"!mymy", [12345, 80], &[
        r#"alert tcp any any -> any any (content:"Omymy"; nocase; sid:1;)"#,
        r#"alert tcp any any -> any any (content:"!mymy"; nocase; sid:2;)"#,
    ], &[2]);
}

#[test]
fn depth_offset() {
    check(LONG, [12345, 80], &[
        r#"alert tcp any any -> any any (msg:"depth offset"; content:"456"; offset:4; depth:3; sid:1;)"#,
    ], &[1]);
}
