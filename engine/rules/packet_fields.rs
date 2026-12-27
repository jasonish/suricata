//! Registered packet keyword and protocol tests. The numeric parsers are
//! shared with the C engine through the native Rust modules.
use super::{Comparison, Condition, Header, Rule, ip};
use crate::decode::Protocol;
use crate::legacy::{replay, tcp_frame};
use crate::uint::DetectUintMode::*;
use crate::verdict::Mark;

fn ip_packet(proto: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = tcp_frame(80, 0, 1, 0, 2, &[]);
    frame.truncate(20);
    frame[2..4].copy_from_slice(&u16::try_from(20 + body.len()).unwrap().to_be_bytes());
    frame[9] = proto;
    frame.extend_from_slice(body);
    frame
}

fn udp(data: &[u8]) -> Vec<u8> {
    let mut header = vec![0x12, 0x34, 0x20, 0x01, 0, 0, 0, 0];
    header[4..6].copy_from_slice(&u16::try_from(8 + data.len()).unwrap().to_be_bytes());
    header.extend_from_slice(data);
    ip_packet(17, &header)
}

#[test]
fn icmp_id_parse01() {
    let (_, field) = crate::uint::detect_parse_unquote_uint::<u16>("300").unwrap();
    assert_eq!((field.arg1, field.mode), (300, DetectUintModeEqual));
}

#[test]
fn icmp_id_parse02() {
    let (_, field) = crate::uint::detect_parse_unquote_uint::<u16>("  300  ").unwrap();
    assert_eq!((field.arg1, field.mode), (300, DetectUintModeEqual));
}

#[test]
fn icmp_id_parse03() {
    let (_, field) = crate::uint::detect_parse_unquote_uint::<u16>(r#""300""#).unwrap();
    assert_eq!((field.arg1, field.mode), (300, DetectUintModeEqual));
}

#[test]
fn icmp_id_parse04() {
    let (_, field) = crate::uint::detect_parse_unquote_uint::<u16>(r#"   "   300 ""#).unwrap();
    assert_eq!((field.arg1, field.mode), (300, DetectUintModeEqual));
}

#[test]
fn icmp_id_parse05() {
    assert!(crate::uint::detect_parse_unquote_uint::<u16>(r#""300"#).is_err());
}

#[test]
fn icmp_id_match01() {
    let rules = [
        "alert icmp any any -> any any (icmp_id:21781; sid:1;)",
        "alert icmp any any -> any any (icmp_id:21782; sid:2;)",
    ];
    let mut echo = [8, 0, 0, 0, 0, 0, 0, 1];
    echo[4..6].copy_from_slice(&21781u16.to_be_bytes());
    assert_eq!(replay(101, &[ip_packet(1, &echo)], &rules), [1]);
}

#[test]
fn icmp_id_match02() {
    let rules = [
        "alert icmp any any -> any any (icmp_id:0; sid:1;)",
    ];
    let icmp = b"\x0b\x00\x8a\xdf\x00\x00\x00\x00E\x00\x00\x14%\x0c\x00\x00\xff\x11\x00\x00\x85d\xea[Q\xa6\xbb5Y\x8aZ\xe2\x00\x14\x00\x00";
    assert!(replay(101, &[ip_packet(1, icmp)], &rules).is_empty());
}

#[test]
fn id_parse01() {
    let ip::Field::Id(field) = ip::Field::parse("id", " 35402 ").unwrap() else { panic!("wrong field") };
    assert_eq!((field.arg1, field.mode), (35402, DetectUintModeEqual));
}

#[test]
fn id_parse02() {
    assert!(ip::Field::parse("id", "65537").is_err());
}

#[test]
fn id_parse03() {
    assert!(ip::Field::parse("id", "12what?").is_err());
}

#[test]
fn id_parse04() {
    let ip::Field::Id(field) = ip::Field::parse("id", r#" "35402" "#).unwrap() else { panic!("wrong field") };
    assert_eq!((field.arg1, field.mode), (35402, DetectUintModeEqual));
}

#[test]
fn id_match01() {
    let rules = [
        r#"alert ip any any -> any any (msg:"Testing id 1"; id:1234; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 2"; id:5678; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 3"; id:5101; sid:3;)"#,
    ];
    let mut echo = vec![8, 0, 0, 0, 0, 0, 0, 1];
    echo.extend_from_slice(b"Hi all!");
    let frames = [tcp_frame(80, 0, 1, 0, 2, b"Hi all!"), udp(b"Hi all!"), ip_packet(1, &echo)];
    for (mut frame, id, sid) in [(frames[0].clone(), 1234u16, 1), (frames[1].clone(), 5678, 2), (frames[2].clone(), 5101, 3)] {
        frame[4..6].copy_from_slice(&id.to_be_bytes());
        assert_eq!(replay(101, &[frame], &rules), [sid]);
    }
}

#[test]
fn window_parse01() {
    let (_, field) = crate::uint::detect_parse_uint::<u16>("35402").unwrap();
    assert_eq!((field.arg1, field.mode), (35402, DetectUintModeEqual));
}

#[test]
fn window_parse02() {
    let (_, field) = crate::uint::detect_parse_uint::<u16>("!35402").unwrap();
    assert_eq!((field.arg1, field.mode), (35402, DetectUintModeNe));
}

#[test]
fn window_parse03() {
    assert!(crate::uint::detect_parse_uint::<u16>("").is_err());
}

#[test]
fn window_parse04() {
    assert!(crate::uint::detect_parse_uint::<u16>("1235402").is_err());
}

#[test]
fn window_packet01() {
    let rules = [
        r#"alert tcp any any -> any any (msg:"Testing window 1"; window:40; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing window 2"; window:41; sid:2;)"#,
    ];
    for (window, sid) in [(40u16, 1), (41, 2)] {
        let mut frame = tcp_frame(80, 0, 1, 0, 2, b"Hi all!");
        frame[34..36].copy_from_slice(&window.to_be_bytes());
        assert_eq!(replay(101, &[frame], &rules), [sid]);
    }
    assert!(replay(101, &[ip_packet(1, b"\x08\0\0\0\0\0\0\0Hi all!")], &rules).is_empty());
}

#[test]
fn rpc_sig01() {
    let rules = [
        r#"alert udp any any -> any any (msg:"RPC Get Port Call"; rpc:100000, 2, 3; sid:1;)"#,
        r#"alert udp any any -> any any (msg:"RPC Get Port Call"; rpc:100000, 2, *; sid:2;)"#,
        r#"alert udp any any -> any any (msg:"RPC Get Port Call"; rpc:100000, *, 3; sid:3;)"#,
        r#"alert udp any any -> any any (msg:"RPC Get Port Call"; rpc:100000, *, *; sid:4;)"#,
        r#"alert udp any any -> any any (msg:"RPC Get XXX Call.. no match"; rpc:123456, *, 3; sid:5;)"#,
    ];
    let rpc = b"d\xb2\xb3u\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x86\xa2\x00\x00\x00\x02\x00\x00\x00\x11\x00\x00\x00\x00";
    assert_eq!(replay(101, &[udp(rpc)], &rules), [1, 2, 3, 4]);
}

#[test]
fn sid_parse01() {
    assert_eq!(Rule::parse("alert tcp 1.2.3.4 any -> any any (sid:1; gid:1;)").unwrap().sid, 1);
}

#[test]
fn sid_parse02() {
    assert!(Rule::parse("alert tcp 1.2.3.4 any -> any any (sid:a; gid:1;)").is_err());
}

#[test]
fn sid_parse03() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"ABC"; sid:";)"#).is_err());
}

#[test]
fn sid_parse04() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"ABC"; sid: 0;)"#).is_err());
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"ABC";)"#).is_err());
}

#[test]
fn rev_parse01() {
    assert_eq!(Rule::parse("alert tcp 1.2.3.4 any -> any any (sid:1; rev:1;)").unwrap().rev, 1);
}

#[test]
fn rev_parse02() {
    assert!(Rule::parse("alert tcp 1.2.3.4 any -> any any (sid:1; rev:a;)").is_err());
}

#[test]
fn rev_parse03() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"ABC"; rev:";)"#).is_err());
}

#[test]
fn rev_parse04() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"ABC"; rev:0;)"#).is_err());
}

#[test]
fn gid_parse01() {
    assert_eq!(Rule::parse("alert tcp 1.2.3.4 any -> any any (sid:1; gid:1;)").unwrap().gid, 1);
}

#[test]
fn gid_parse02() {
    assert!(Rule::parse("alert tcp 1.2.3.4 any -> any any (sid:1; gid:a;)").is_err());
}

#[test]
fn gid_parse03() {
    assert!(Rule::parse(r#"alert tcp any any -> any any (content:"ABC"; gid:";)"#).is_err());
}

#[test]
fn priority01() {
    assert_eq!(Rule::parse(r#"alert tcp any any -> any any (msg:"Priority test"; priority:2; sid:1;)"#).unwrap().priority, 2);
}

#[test]
fn priority02() {
    assert_eq!(Rule::parse(r#"alert tcp any any -> any any (msg:"Priority test"; priority:1; sid:1;)"#).unwrap().priority, 1);
    assert!(Rule::parse(r#"alert tcp any any -> any any (msg:"Priority test"; priority:boo; sid:2;)"#).is_err());
}

#[test]
fn mark_parse01() {
    assert_eq!(Mark::parse("1/1").unwrap().bits(), (1, 1));
}

#[test]
fn mark_parse02() {
    assert!(Mark::parse("4").is_err());
}

#[test]
fn mark_parse03() {
    assert_eq!(Mark::parse("0x10/0xff").unwrap().bits(), (0x10, 0xff));
}

#[test]
fn mark_parse04() {
    assert!(Mark::parse("0x1g/0xff").is_err());
}

#[test]
fn ttl_parse01() {
    let ttl = Comparison::parse("10").unwrap();
    assert_eq!((ttl.arg1, ttl.arg2, ttl.mode), (10, 0, DetectUintModeEqual));
}

#[test]
fn ttl_parse02() {
    let ttl = Comparison::parse("<10").unwrap();
    assert_eq!((ttl.arg1, ttl.arg2, ttl.mode), (10, 0, DetectUintModeLt));
}

#[test]
fn ttl_parse03() {
    let ttl = Comparison::parse("1-3").unwrap();
    assert_eq!((ttl.arg1, ttl.arg2, ttl.mode), (1, 3, DetectUintModeRange));
}

#[test]
fn ttl_parse04() {
    let ttl = Comparison::parse(" > 10 ").unwrap();
    assert_eq!((ttl.arg1, ttl.arg2, ttl.mode), (10, 0, DetectUintModeGt));
}

#[test]
fn ttl_parse05() {
    let ttl = Comparison::parse(" 1 - 3 ").unwrap();
    assert_eq!((ttl.arg1, ttl.arg2, ttl.mode), (1, 3, DetectUintModeRange));
}

#[test]
fn ttl_parse06() {
    assert!(Comparison::parse(" 1 = 2 ").is_err());
}

#[test]
fn ttl_parse07() {
    assert!(Comparison::parse(" 1<>2 ").is_err());
}

#[test]
fn ttl_setup01() {
    let rule = Rule::parse(r#"alert ip any any -> any any (msg:"with in ttl limit"; ttl:1 - 3; sid:1;)"#).unwrap();
    let [Condition::Ttl(ttl)] = rule.conditions.as_slice() else { panic!("missing TTL") };
    assert_eq!((ttl.arg1, ttl.arg2), (1, 3));
    assert_eq!(ttl.mode, DetectUintModeRange);
}

#[test]
fn ttl_sig1() {
    let rules = [
        r#"alert ip any any -> any any (msg:"with in ttl limit"; ttl: >16; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Less than 17"; ttl: <17; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Greater than 5"; ttl:15; sid:3;)"#,
        r#"alert ip any any -> any any (msg:"Equals tcp"; ttl: 1-30; sid:4;)"#,
    ];
    let mut frame = tcp_frame(80, 0, 1, 0, 2, &[]);
    frame[8] = 15;
    assert_eq!(replay(101, &[frame], &rules), [2, 3, 4]);
}

#[test]
fn proto_parse01() {
    assert!(Header::parse("6 any any -> any any", &Default::default()).is_err());
}

#[test]
fn proto_parse02() {
    let h = Header::parse("tcp any any -> any any", &Default::default()).unwrap();
    assert_eq!((h.proto, h.stream), (Some(Protocol::Tcp), None));
}

#[test]
fn proto_parse03() {
    let h = Header::parse("ip any any -> any any", &Default::default()).unwrap();
    assert_eq!((h.proto, h.stream), (None, None));
}

#[test]
fn proto_parse04() {
    assert!(Header::parse("4242 any any -> any any", &Default::default()).is_err());
}

#[test]
fn proto_parse05() {
    assert!(Header::parse("tcp/udp any any -> any any", &Default::default()).is_err());
}

#[test]
fn proto_parse06() {
    let h = Header::parse("tcp-pkt any any -> any any", &Default::default()).unwrap();
    assert_eq!((h.proto, h.stream), (Some(Protocol::Tcp), Some(false)));
}

#[test]
fn proto_parse07() {
    let h = Header::parse("tcp-stream any any -> any any", &Default::default()).unwrap();
    assert_eq!((h.proto, h.stream), (Some(Protocol::Tcp), Some(true)));
}

#[test]
fn proto_setup01() {
    let h = Header::parse("tcp any any -> any any", &Default::default()).unwrap();
    assert_eq!((h.proto, h.stream), (Some(Protocol::Tcp), None));
    let ip = "192.0.2.1".parse().unwrap();
    for proto in [Protocol::Udp, Protocol::Icmp, Protocol::Tcp, Protocol::Sctp] {
        assert_eq!(h.matches_tuple(ip, ip, proto, [100, 200]), proto == Protocol::Tcp);
    }
}

#[test]
fn proto_setup02() {
    let v4 = "192.0.2.1".parse().unwrap();
    let v6 = "2001:db8::1".parse().unwrap();
    for (protocol, ipv4, ipv6) in [("icmpv4", true, false), ("icmpv6", false, true), ("icmp", true, true)] {
        let h = Header::parse(&format!("{protocol} any any -> any any"), &Default::default()).unwrap();
        assert_eq!(h.matches_tuple(v4, v4, Protocol::Icmp, [0; 2]), ipv4);
        assert_eq!(h.matches_tuple(v6, v6, Protocol::Icmp6, [0; 2]), ipv6);
    }
}

#[test]
fn proto_sig01() {
    let rules = [
        r#"alert tcp-pkt any any -> any any (msg:"tcp-pkt"; content:"blah"; sid:1;)"#,
        r#"alert tcp-stream any any -> any any (msg:"tcp-stream"; content:"blah"; sid:2;)"#,
    ];
    assert_eq!(Rule::parse(rules[0]).unwrap().header.stream, Some(false));
    assert_eq!(Rule::parse(rules[1]).unwrap().header.stream, Some(true));
}

#[test]
fn engine_event_parse01() {
    let rule = Rule::parse("alert ip any any -> any any (engine-event:decoder.ipv4.pkt_too_small; sid:1;)").unwrap();
    let [Condition::EngineEvent(name)] = rule.conditions.as_slice() else { panic!("missing event") };
    assert_eq!(name, "ipv4.pkt_too_small");
}

#[test]
fn engine_event_parse02() {
    let rule = Rule::parse("alert ip any any -> any any (engine-event:decoder.PPP.pkt_too_small; sid:1;)").unwrap();
    let [Condition::EngineEvent(name)] = rule.conditions.as_slice() else { panic!("missing event") };
    assert_eq!(name, "ppp.pkt_too_small");
}

#[test]
fn engine_event_parse03() {
    let rule = Rule::parse("alert ip any any -> any any (engine-event:decoder.IPV6.PKT_TOO_SMALL; sid:1;)").unwrap();
    let [Condition::EngineEvent(name)] = rule.conditions.as_slice() else { panic!("missing event") };
    assert_eq!(name, "ipv6.pkt_too_small");
}

#[test]
fn engine_event_parse04() {
    assert!(Rule::parse("alert ip any any -> any any (engine-event:decoder.IPV6.INVALID_EVENT; sid:1;)").is_err());
}

#[test]
fn engine_event_parse05() {
    assert!(Rule::parse("alert ip any any -> any any (engine-event:decoder.IPV-6,INVALID_CHAR; sid:1;)").is_err());
}

#[test]
fn engine_event_parse06() {
    let rule = Rule::parse("alert ip any any -> any any (engine-event:decoder.ppp.pkt_too_small; sid:1;)").unwrap();
    let [Condition::EngineEvent(name)] = rule.conditions.as_slice() else { panic!("missing event") };
    assert_eq!(name, "ppp.pkt_too_small");
    let wire = crate::decoder_events::Wire { interface: None, time: chrono::DateTime::UNIX_EPOCH,
        link: 9, number: 1, frame: &[], ingress: Default::default() };
    assert!(wire.events(Some("ppp.pkt_too_small"), None).contains(&name.as_str()));
    assert!(!wire.events(None, None).contains(&name.as_str()));
}

#[test]
fn frag_offset_parse01() {
    let ip::Field::Offset(field) = ip::Field::parse("fragoffset", "300").unwrap() else { panic!("wrong field") };
    assert_eq!((field.arg1, field.mode), (300, DetectUintModeEqual));
}

#[test]
fn frag_offset_parse02() {
    let ip::Field::Offset(field) = ip::Field::parse("fragoffset", ">300").unwrap() else { panic!("wrong field") };
    assert_eq!((field.arg1, field.mode), (300, DetectUintModeGt));
}

#[test]
fn frag_offset_parse03() {
    assert!(ip::Field::parse("fragoffset", "badc").is_err());
}

#[test]
fn frag_offset_match01() {
    let rules = [
        "alert ip any any -> any any (fragoffset:546; sid:1;)",
        "alert ip any any -> any any (fragoffset:5000; sid:2;)",
    ];
    let mut frame = ip_packet(17, &[0; 8]);
    frame[6..8].copy_from_slice(&0x2222u16.to_be_bytes());
    assert_eq!(replay(101, &[frame], &rules), [1]);
}
