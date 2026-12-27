//! Packet inspection controls, ownership and actions from src/tests/detect.c.
use super::*;
use crate::legacy::{established_tcp, replay_stats, tcp_exchange};
use std::sync::Arc;

fn lifecycle(text: &[&str]) {
    let engine = prefilter::Compiled::new(text.iter().map(|s| Rule::parse(s).unwrap()).collect());
    let reference = Arc::downgrade(&engine);
    let worker = engine.clone();
    drop(engine);
    assert_eq!(worker.len(), text.len());
    drop(worker);
    assert!(reference.upgrade().is_none());
}

#[test]
fn sig_40nopacketinspection01() {
    let signature = r#"alert tcp any any -> 1.2.3.4 any (msg:"No Packet Inspection Test"; flow:to_server; sid:2; rev:1;)"#;
    let mut frames = tcp_exchange(34260, &[(false, b"220 (vsFTPd 2.0.5)\r\n")]);
    for frame in &mut frames {
        let (client, server) = if frame[12] == 192 { (12, 16) } else { (16, 12) };
        frame[client..client+4].copy_from_slice(&[192, 168, 0, 1]);
        frame[server..server+4].copy_from_slice(&[1, 2, 3, 4]);
        let port = if client == 12 { 20 } else { 22 };
        frame[port..port+2].copy_from_slice(&21u16.to_be_bytes());
    }
    let normal = replay_stats(101, &frames, &[signature], false);
    assert!(normal.sids.contains(&2));
    let skip = "pass tcp any any -> any any (bypass; sid:1;)";
    let suppressed = replay_stats(101, &frames, &[skip, signature], false);
    assert!(suppressed.bypassed > 0);
    assert!(!suppressed.sids.contains(&2));
}

#[test]
fn sig_40nopayloadinspection02() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"No Payload TEST"; content:"220 (vsFTPd 2.0.5)"; sid:1;)"#).unwrap();
    let frames = tcp_exchange(21, &[(false, b"220 (vsFTPd 2.0.5)\r\n")]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    let mut flow = established_tcp(21);
    assert!(rule.matches(&packet, Some((&flow, false)), None));
    flow.skip_payload = true;
    assert!(!rule.matches(&packet, Some((&flow, false)), None));
}

#[test]
fn sig_memory01() {
    lifecycle(&[
        r#"alert tcp any any -> any any (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:1;)"#,
    ]);
}

#[test]
fn sig_memory02() {
    lifecycle(&[
        r#"alert tcp any any -> any 456 (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:1;)"#,
        r#"alert tcp any any -> any 1:1000 (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:2;)"#,
    ]);
}

#[test]
fn sig_memory03() {
    lifecycle(&[
        r#"alert tcp any any -> 1.2.3.4 456 (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:1;)"#,
        r#"alert tcp any any -> 1.2.3.3-1.2.3.6 1:1000 (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:2;)"#,
        r#"alert tcp any any -> !1.2.3.5 1:990 (msg:"HTTP URI cap"; content:"GET "; depth:4; pcre:"/GET (?P<pkt_http_uri>.*) HTTP\/\d\.\d\r\n/G"; sid:3;)"#,
    ]);
}

#[test]
fn sig_withinreal01() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"within test"; content:"Hi, this is a big test to check "; content:"content matches"; distance:0; within:15; sid:556;)"#).unwrap();
    for frame in [
        b"\x00\x04v\xd3\xd8j\x00$\xe8)\xfaO\x08\x00E\x00\x00\x8c\x95P\x00\x00@\x06-E\xc0\xa8\x02\x03\xd0E$\xe6\x06\xcc\x03\t\x18r\xd0\xe3\x1a\xab|\x98P\x00\x02\x00F\xa0\x00\x00Hi, this is a big test to check content matches\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x00\x04v\xd3\xd8j\x00$\xe8)\xfaO\x08\x00E\x00\x00\x8c0\x87\x00\x00@\x06\x92\x0e\xc0\xa8\x02\x03\xd0E$\xe6\x06\xcd\x03\ts\xec\xd55\x14}|\x12P\x00\x02\x00\xed\x86\x00\x00Hi, this is a big test to check content matches\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x00\x04v\xd3\xd8j\x00$\xe8)\xfaO\x08\x00E\x00\x00\x8cW\xd8\x00\x00@\x06j\xbd\xc0\xa8\x02\x03\xd0E$\xe6\x06\xce\x03\t\x06=\x02\"/\x9bo\x8fP\x00\x02\x00\x1f\xae\x00\x00Hi, this is a big test to check content matches\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        b"\x00\x04v\xd3\xd8j\x00$\xe8)\xfaO\x08\x00E\x00\x00\x8c\xa7.\x00\x00@\x06\x1bg\xc0\xa8\x02\x03\xd0E$\xe6\x06\xcf\x03\t\x00\x0e\xdfr=\xc2!\xceP\x00\x02\x00\x88%\x00\x00Hi, this is a big test to check content matches\n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    ] {
        let packet = Packet::decode(1, frame, false).unwrap();
        assert!(rule.matches(&packet, None, None));
    }
    let frames = tcp_exchange(80, &[(false, b"Hi, this is a big test to check content matches")]);
    let packet = Packet::decode(101, &frames[3], false).unwrap();
    assert!(rule.matches(&packet, None, None));
}

#[test]
fn sig_detectalertcounter() {
    // Each original packet is independent. A single stream would coalesce
    // adjacent deliveries into one inspection window.
    let mut frames = Vec::new();
    let messages = [b"boo".as_slice(), b"boo", b"roo", b"laboosa"];
    for (i, (data, count)) in messages.into_iter().zip([1, 2, 2, 3]).enumerate() {
        let mut frame = tcp_exchange(80, &[(false, data)]).swap_remove(3);
        frame[20..22].copy_from_slice(&(4000 + i as u16).to_be_bytes());
        frames.push(frame);
        let stats = replay_stats(101, &frames, &[r#"alert tcp any any -> any any (msg:"Test counter"; content:"boo"; sid:1;)"#], false);
        assert_eq!(stats.count, count);
        assert_eq!(stats.sids, vec![1; count as usize]);
    }
}

#[test]
fn sig_dropflow01() {
    let frames = tcp_exchange(80, &[(false, b"POST /one HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatch\r\n\r\n")]);
    let stats = replay_stats(101, &frames, &[
        r#"drop http any any -> any any (msg:"Test proto match"; sid:1;)"#,
    ], true);
    assert_eq!(stats.sids, [1]);
    assert_eq!(stats.actions, [Some(Action::Drop)]);
}

#[test]
fn sig_dropflow02() {
    let frames = tcp_exchange(80, &[(false, b"POST /one HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatch\r\n\r\n")]);
    let stats = replay_stats(101, &frames, &[
        r#"drop tcp any any -> any 80 (msg:"Test proto match"; uricontent:"one";sid:1;)"#,
    ], true);
    assert_eq!(stats.sids, [1]);
    assert_eq!(stats.actions, [Some(Action::Drop)]);
}

#[test]
fn sig_dropflow03() {
    let frames = tcp_exchange(80, &[(false, b"POST /one HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatch\r\n\r\n"), (false, b"POST /two HTTP/1.0\r\nUser-Agent: Mozilla/1.0\r\nCookie: hellocatch\r\n\r\n")]);
    let stats = replay_stats(101, &frames, &[
        r#"drop tcp any any -> any 80 (msg:"Test proto match"; uricontent:"one";sid:1;)"#,
        r#"alert tcp any any -> any 80 (msg:"Test proto match"; uricontent:"two";sid:2;)"#,
    ], true);
    assert_eq!(stats.sids, [1]);
    assert_eq!(stats.actions, [Some(Action::Drop)]);
    assert!(stats.dropped > 0);
}

#[test]
fn sig_ports01() {
    let frame = crate::legacy::bytes::datagram(1, b"AAAAAAAAAAAAAAAAAA");
    let packet = Packet::decode(101, &frame, false).unwrap();
    assert!(!Rule::parse(r#"alert ip any any -> any 80 (content:"AAA"; sid:1;)"#).unwrap().matches(&packet, None, None));
}
