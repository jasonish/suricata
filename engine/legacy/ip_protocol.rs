//! DetectIPProtoTestSig1..3 in src/detect-ipproto.c.
use super::{replay, tcp_exchange};

#[test]
fn sig1() {
    let frames = tcp_exchange(80, &[(false, b"GET /one/ HTTP/1.1\r\nHost: one.example.org\r\n\r\n")]);
    let mut alerts = replay(101, &frames, &[
        r#"alert ip any any -> any any (msg:"Not tcp"; ip_proto:!tcp; content:"GET "; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Less than 7"; content:"GET "; ip_proto:<7; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Greater than 5"; content:"GET "; ip_proto:>5; sid:3;)"#,
        r#"alert ip any any -> any any (msg:"Equals tcp"; content:"GET "; ip_proto:tcp; sid:4;)"#,
    ]);
    alerts.sort_unstable();
    assert_eq!(alerts, [2, 3, 4]);
}

const PIM: &[u8] = &[
    0x01, 0x00, 0x5e, 0x00, 0x00, 0x0d, 0x00, 0x26, 0x88, 0x61, 0x3a, 0x80,
    0x08, 0x00, 0x45, 0xc0, 0x00, 0x36, 0xe4, 0xcd, 0x00, 0x00, 0x01, 0x67,
    0xc7, 0xab, 0xac, 0x1c, 0x7f, 0xfe, 0xe0, 0x00, 0x00, 0x0d, 0x20, 0x00,
    0x90, 0x20, 0x00, 0x01, 0x00, 0x02, 0x00, 0x69, 0x00, 0x02, 0x00, 0x04,
    0x81, 0xf4, 0x07, 0xd0, 0x00, 0x13, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x14, 0x00, 0x04, 0x4a, 0xea, 0x7a, 0x8e,
];

#[test]
fn sig2() {
    assert!(replay(1, &[PIM.to_vec()], &[
        r#"alert ip any any -> any any (msg:"Check ipproto usage"; ip_proto:!103; sid:1;)"#
    ]).is_empty());
}

#[test]
fn sig3() {
    assert_eq!(replay(1, &[PIM.to_vec()], &[
        r#"alert ip any any -> any any (msg:"Check ipproto usage"; ip_proto:103; sid:1;)"#
    ]), [1]);
}
