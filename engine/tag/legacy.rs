//! The seven packet sequences from detect-engine-tag.c and tag parsing
//! tests from detect-tag.c. A TCP frame is 40 bytes plus seven data bytes.
use super::*;
use crate::decode::Packet;
use crate::legacy::{tcp_flow, tcp_frame};

fn inspect(signatures: &[&str], session: bool, repeat: bool, seconds: i64, expected: &[usize]) {
    let rules: Vec<_> = signatures.iter().map(|s| Rule::parse(s).unwrap()).collect();
    let mut table = Table::default();
    let mut flow = tcp_flow(80);
    let hosts = if session {
        [(5, 1), (5, 1), (5, 1), (5, 1), (1, 5), (1, 5), (5, 1)]
    } else {
        [(5, 1), (5, 1), (5, 9), (5, 9), (1, 9), (1, 11), (5, 11)]
    };
    for (i, (src, dst)) in hosts.into_iter().enumerate() {
        let matched = i == 0 || (repeat && i == 3);
        let data = if matched { b"Hi all!" } else { b"lalala!" };
        let mut frame = tcp_frame(80, 0, 1, 0, 0, data);
        frame[12..20].copy_from_slice(&[192, 168, 1, src, 192, 168, 1, dst]);
        frame[20..22].copy_from_slice(&41424u16.to_be_bytes());
        let packet = Packet::decode(101, &frame, false).unwrap();
        flow.end = chrono::DateTime::from_timestamp(seconds * i as i64, 0).unwrap();
        if !session { flow.id = (u64::from(src) << 8) | u64::from(dst); }
        let mut sids = Vec::new();
        for rule in &rules {
            if rule.matches(&packet, Some((&flow, src == 1)), None) {
                sids.push(rule.sid);
                table.install(rule, Some(&flow), &packet);
            }
        }
        let alerts: &[u32] = if !matched { &[] } else if session { &[1] } else { &[1, 2] };
        assert_eq!(sids, alerts, "packet {i}");
        assert_eq!(table.check(&flow, &packet, frame.len()), expected.contains(&i), "packet {i}");
    }
}

#[test]
fn packet01() {
    inspect(&[
        r#"alert tcp any any -> any any (msg:"Testing tag 1"; content:"Hi all"; tag:host,3,packets,src; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"Hi all"; tag:host,4,packets,dst; sid:2;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:3;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:4;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:5;)"#,
    ], false, false, 0, &[1, 2, 4, 5]);
}

#[test]
fn packet02() {
    inspect(&[
        r#"alert tcp any any -> any any (msg:"Testing tag 1"; content:"Hi all"; tag:host,3,seconds,src; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"Hi all"; tag:host,8,seconds,dst; sid:2;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:3;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:4;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:5;)"#,
    ], false, false, 2, &[1, 4]);
}

#[test]
fn packet03() {
    inspect(&[
        r#"alert tcp any any -> any any (msg:"Testing tag 1"; content:"Hi all"; tag:host, 150, bytes, src; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"Hi all"; tag:host, 150, bytes, dst; sid:2;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:3;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:4;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:5;)"#,
    ], false, false, 0, &[1, 2, 4]);
}

#[test]
fn packet04() {
    inspect(&[
        r#"alert tcp any any -> any any (msg:"Testing tag 1"; content:"Hi all"; tag:session,4,packets; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"blahblah"; sid:2;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:3;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:4;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:5;)"#,
    ], true, false, 0, &[1, 2, 3]);
}

#[test]
fn packet05() {
    inspect(&[
        r#"alert tcp any any -> any any (msg:"Testing tag 1"; content:"Hi all"; tag:session,8,seconds; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"blahblah"; sid:2;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:3;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:4;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:5;)"#,
    ], true, false, 2, &[1, 2, 3, 4]);
}

#[test]
fn packet06() {
    inspect(&[
        r#"alert tcp any any -> any any (msg:"Testing tag 1"; content:"Hi all"; tag:session,150,bytes; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"blahblah"; sid:2;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:3;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:4;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:5;)"#,
    ], true, false, 0, &[1, 2]);
}

#[test]
fn packet07() {
    inspect(&[
        r#"alert tcp any any -> any any (msg:"Testing tag 1"; content:"Hi all"; tag:session,150,bytes; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"blahblah"; sid:2;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:3;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:4;)"#,
        r#"alert tcp any any -> any any (msg:"Testing tag 2"; content:"no match"; sid:5;)"#,
    ], true, true, 0, &[1, 2, 3, 4, 5]);
}

#[test]
fn parse01() {
    let tag = Tag::parse("session, 123, packets").unwrap();
    assert_eq!((tag.source, tag.count), (None, 123));
    assert!(matches!(tag.metric, Metric::Packets));
}

#[test]
fn parse02() {
    let tag = Tag::parse("host, 200, bytes, src").unwrap();
    assert_eq!((tag.source, tag.count), (Some(true), 200));
    assert!(matches!(tag.metric, Metric::Bytes));
}

#[test]
fn parse03() {
    let tag = Tag::parse("host, 200, bytes, dst").unwrap();
    assert_eq!((tag.source, tag.count), (Some(false), 200));
    assert!(matches!(tag.metric, Metric::Bytes));
}

#[test]
fn parse04() {
    let tag = Tag::parse("session").unwrap();
    assert_eq!((tag.source, tag.count), (None, 256));
    assert!(matches!(tag.metric, Metric::Packets));
}

#[test]
fn parse05() {
    let tag = Tag::parse("host").unwrap();
    assert_eq!((tag.source, tag.count), (Some(false), 256));
    assert!(matches!(tag.metric, Metric::Packets));
}
