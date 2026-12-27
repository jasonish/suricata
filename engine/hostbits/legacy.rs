//! Table operations and signatures from host-bit, ippair-bit, detect-hostbits
//! and detect-xbits. The Rust table indexes names directly.
use super::*;
use crate::legacy::{replay, tcp_exchange};
use crate::rules::Rule;

fn host() -> Key {
    Key::Ip("192.0.2.1".parse().unwrap())
}

fn pair() -> Key {
    Key::Pair("192.0.2.1".parse().unwrap(), "198.51.100.1".parse().unwrap())
}

fn exercise(key: Key, count: usize, lifetime: u32, index: &str, remove: bool) {
    let mut table = State::default();
    for bit in 0..count {
        assert!(table.set_key(key, &bit.to_string(), 0, lifetime));
    }
    let deadline = i64::from(lifetime) * SECOND;
    let get = |t: &State| t.hosts.get(&key).and_then(|h| h.bits.get(index)).copied();
    assert_eq!(get(&table), (count != 0).then_some(deadline));
    if remove {
        assert!(table.remove_key(key, index));
        assert_eq!(get(&table), None);
    }
    assert_eq!(table.deadlines.len(), count - usize::from(remove));
    for bit in 0..count {
        let name = bit.to_string();
        if !remove || name != index {
            assert_eq!(table.hosts[&key].bits[&name], deadline);
        }
    }
    table.expire(deadline + 1);
    assert!(table.hosts.is_empty());
    assert!(table.deadlines.is_empty());
}

#[test]
fn host_bit01() {
    exercise(host(), 1, 0, "0", false);
}

#[test]
fn host_bit02() {
    exercise(host(), 0, 0, "0", false);
}

#[test]
fn host_bit03() {
    exercise(host(), 1, 30, "0", true);
}

#[test]
fn host_bit04() {
    exercise(host(), 4, 30, "0", false);
}

#[test]
fn host_bit05() {
    exercise(host(), 4, 30, "1", false);
}

#[test]
fn host_bit06() {
    exercise(host(), 4, 90, "2", false);
}

#[test]
fn host_bit07() {
    exercise(host(), 4, 90, "3", false);
}

#[test]
fn host_bit08() {
    exercise(host(), 4, 90, "0", true);
}

#[test]
fn host_bit09() {
    exercise(host(), 4, 90, "1", true);
}

#[test]
fn host_bit10() {
    exercise(host(), 4, 90, "2", true);
}

#[test]
fn host_bit11() {
    exercise(host(), 4, 90, "3", true);
}

#[test]
fn ip_pair_bit01() {
    exercise(pair(), 1, 0, "0", false);
}

#[test]
fn ip_pair_bit02() {
    exercise(pair(), 0, 0, "0", false);
}

#[test]
fn ip_pair_bit03() {
    exercise(pair(), 1, 30, "0", true);
}

#[test]
fn ip_pair_bit04() {
    exercise(pair(), 4, 30, "0", false);
}

#[test]
fn ip_pair_bit05() {
    exercise(pair(), 4, 90, "1", false);
}

#[test]
fn ip_pair_bit06() {
    exercise(pair(), 4, 90, "2", false);
}

#[test]
fn ip_pair_bit07() {
    exercise(pair(), 4, 90, "3", false);
}

#[test]
fn ip_pair_bit08() {
    exercise(pair(), 4, 90, "0", true);
}

#[test]
fn ip_pair_bit09() {
    exercise(pair(), 4, 90, "1", true);
}

#[test]
fn ip_pair_bit10() {
    exercise(pair(), 4, 90, "2", true);
}

#[test]
fn ip_pair_bit11() {
    exercise(pair(), 4, 90, "3", true);
}

#[test]
fn host_bits_parse01() {
    for text in [
        "isset,name",
        "isset, name",
        "isset,name ",
        "isset, name ",
        "isset,name,src",
        "isset, name ,src",
        "isset, name , src ",
    ] {
        let op = operation(text, false);
        assert_eq!(op.name, "name");
        assert!(matches!(op.action, Action::Test(true)));
        assert!(matches!(op.track, Track::Src));
        assert_eq!(op.seconds, 300);
    }
    assert!(parse("isset, name withspace ", false).is_err());
}

#[test]
fn host_bits_sig01() {
    let frames = tcp_exchange(80, &[(false, b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n\r\n")]);
    let sids = replay(101, &frames, &[r#"alert ip any any -> any any (hostbits:set,abc; content:"GET "; sid:1;)"#]);
    assert_eq!(sids, [1]);
}

#[test]
fn host_bits_sig02() {
    Rule::parse(r#"alert ip any any -> any any (hostbits:isset,abc,src; content:"GET "; sid:1;)"#).unwrap();
    Rule::parse(r#"alert ip any any -> any any (hostbits:isnotset,abc,dst; content:"GET "; sid:2;)"#).unwrap();
    assert!(Rule::parse(r#"alert ip any any -> any any (hostbits:!isset,abc,dst; content:"GET "; sid:3;)"#).is_err());
    Rule::parse(r#"alert ip any any -> any any (hostbits:unset,abc,src; content:"GET "; sid:4;)"#).unwrap();
    Rule::parse(r#"alert ip any any -> any any (hostbits:toggle,abc,dst; content:"GET "; sid:5;)"#).unwrap();
}

#[test]
fn host_bits_sig03() {
    let frames = tcp_exchange(80, &[(false, b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n\r\n")]);
    let sids = replay(101, &frames, &[r#"alert ip any any -> any any (msg:"isset option"; hostbits:isset,fbt; content:"GET "; sid:1;)"#]);
    assert!(sids.is_empty());
}

#[test]
fn xbits_parse01() {
    for text in [
        "alert",
        "n0alert",
        "nOalert",
        "set,abc,track nonsense, expire 3600",
        "set,abc,track ip_source, expire 3600",
        "set,abc,track ip_src, expire -1",
        "set,abc,track ip_src, expire 0",
    ] {
        assert!(parse(text, true).is_err(), "{text}");
    }
    let op = operation("set,abc,track ip_pair", true);
    assert_eq!(op.name, "abc");
    assert!(matches!(op.action, Action::Set));
    assert!(matches!(op.track, Track::Pair));
    assert_eq!(op.seconds, 30);
    let op = operation("set,abc,track ip_pair, expire 3600", true);
    assert_eq!(op.name, "abc");
    assert!(matches!(op.action, Action::Set));
    assert!(matches!(op.track, Track::Pair));
    assert_eq!(op.seconds, 3600);
    let op = operation("set,abc,track ip_src, expire 1234", true);
    assert_eq!(op.name, "abc");
    assert!(matches!(op.action, Action::Set));
    assert!(matches!(op.track, Track::Src));
    assert_eq!(op.seconds, 1234);
}

#[test]
fn xbits_sig01() {
    let frames = tcp_exchange(80, &[(false, b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n\r\n")]);
    let sids = replay(101, &frames, &[r#"alert ip any any -> any any (xbits:set,abc,track ip_pair; content:"GET "; sid:1;)"#]);
    assert_eq!(sids, [1]);
}

#[test]
fn xbits_sig02() {
    Rule::parse(r#"alert ip any any -> any any (xbits:isset,abc,track ip_src; content:"GET "; sid:1;)"#).unwrap();
    Rule::parse(r#"alert ip any any -> any any (xbits:isnotset,abc,track ip_dst; content:"GET "; sid:2;)"#).unwrap();
    Rule::parse(r#"alert ip any any -> any any (xbits:set,abc,track ip_pair; content:"GET "; sid:3;)"#).unwrap();
    Rule::parse(r#"alert ip any any -> any any (xbits:unset,abc,track ip_src; content:"GET "; sid:4;)"#).unwrap();
    Rule::parse(r#"alert ip any any -> any any (xbits:toggle,abc,track ip_dst; content:"GET "; sid:5;)"#).unwrap();
    assert!(Rule::parse(r#"alert ip any any -> any any (xbits:!set,abc,track ip_dst; content:"GET "; sid:6;)"#).is_err());
}

#[test]
fn xbits_sig03() {
    Rule::parse(r#"alert http any any -> any any (msg:"TEST - No Error")";            flow:established,to_server; http.method; content:"GET";             xbits:set,ET.2020_8260.1,track ip_src,expire 10; sid:1;)"#).unwrap();
}

#[test]
fn xbits_sig04() {
    assert!(Rule::parse(r#"alert http any any -> any any (msg:"TEST - Error")";             flow:established,to_server; http.method; content:"GET";             xbits:set,ET.2020_8260.1,noalert,track ip_src,expire 10; sid:2;)"#).is_err());
}

#[test]
fn xbits_sig05() {
    Rule::parse(r#"alert http any any -> any any (msg:"ET EXPLOIT Possible Pulse Secure VPN RCE Chain Stage 1 Inbound - Request Config Backup (CVE-2020-8260)"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"/dana-admin/cached/config/config.cgi?type=system"; fast_pattern; xbits:set,ET.2020_8260.1,track ip_src,expire 10; xbits:noalert; classtype:attempted-admin; sid:2033750; rev:1;"#).unwrap();
}

#[test]
fn xbits_sig06() {
    Rule::parse(r#"alert http any any -> any any (msg:"ET EXPLOIT Possible Pulse Secure VPN RCE Chain Stage 2 Inbound - Upload Malicious Config (CVE-2020-8260)"; flow:established,to_server; http.method; content:"POST"; http.uri; content:"/dana-admin/cached/config/import.cgi"; xbits:isset,ET.2020_8260.1,track ip_src,expire 10;xbits:set,ET.2020_8260.2,track ip_src,expire 10; classtype:attempted-admin; sid:2033751; rev:1;"#).unwrap();
}

#[test]
fn detect_xbits_bad_rules() {
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:set,bit1,noalert,track ip_src;sid:1;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:noalert,set,bit1,noalert,track ip_src;sid:10;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:isset,bit2,track ip_dst,asdf;sid:2;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:isnotset,track ip_pair;sid:3;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:toggle,track ip_pair,bit4;sid:4;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:unset,bit5,track ipsrc;sid:5;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:bit6,set,track ip_src,expire 10;sid:6;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:set,bit7,track ip_pair,expire;sid:7;)"#).is_err());
    assert!(Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:set,bit7,trackk ip_pair,expire 3600, noalert;sid:8;)"#).is_err());
}

#[test]
fn detect_xbits_good_rules() {
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:set,bit1,track ip_src;sid:1;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:isset,bit2,track ip_dst;sid:2;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:isnotset, bit3,  track ip_pair;sid:3;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:toggle,bit4, track   ip_pair;sid:4;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:  unset ,bit5,track ip_src;sid:5;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:set,bit6 ,track ip_src, expire 10 ;sid:6;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:set, bit7, track ip_pair, expire 3600;sid:7;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:set, bit7, track ip_pair, expire 3600; xbits:noalert; sid:8;)"#).unwrap();
    Rule::parse(r#"alert http any any -> any any (content:"abc"; xbits:noalert; xbits:set, bit7, track ip_pair, expire 3600;sid:9;)"#).unwrap();
}
