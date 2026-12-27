//! IPv4 option and checksum vectors from decode-ipv4.c and detect-ipopts.c.
use super::*;

fn packet(options: &[u8]) -> Packet<'_> {
    Packet {
        src: "192.0.2.1".parse().unwrap(), dst: "192.0.2.2".parse().unwrap(),
        proto: Protocol::Tcp, context: Default::default(), ignore_checksum: false,
        options, ip_header: &[], header: &[0; 20], payload: &[], ports: [123, 80],
        sctp: None, ttl: 64,
    }
}

fn option(data: &[u8], invalid: bool, fatal: bool) {
    let mut events = Vec::new();
    let aborted = ipv4_options(data, |name| events.push(name));
    assert_eq!(aborted, fatal, "{events:?}");
    let error = events.iter().any(|s| matches!(*s, "ipv4.opt_invalid_len" | "ipv4.opt_malformed"));
    assert_eq!(error, invalid, "{events:?}");
    assert_eq!(option_present(data, None), !data.is_empty());
    if let Some(&kind) = data.first() {
        assert_eq!(option_present(data, Some(kind)), !invalid);
    }
}

fn parse(value: &str) -> anyhow::Result<Rule> {
    Rule::parse(&format!("alert ip any any -> any any (ipopts:{value}; sid:1;)"))
}

#[test]
fn option_none_01() {
    option(&[], false, false);
}

#[test]
fn option_eol_01() {
    option(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], false, false);
}

#[test]
fn option_nop_01() {
    option(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], false, false);
}

#[test]
fn option_rr_01() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x07, 0x27, 0x08, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, false, false);
}

#[test]
fn option_rr_02() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x07, 0xff, 0x08, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, true);
}

#[test]
fn option_rr_03() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x07, 0x27, 0xff, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, false);
}

#[test]
fn option_rr_04() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x07, 0x27, 0x05, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, false);
}

#[test]
fn option_qs_01() {
    option(&[0x19, 0x08, 0x0d, 0x00, 0xbe, 0xef, 0x00, 0x00], false, false);
}

#[test]
fn option_qs_02() {
    option(&[0x19, 0x07, 0x0d, 0x00, 0xbe, 0xef, 0x00, 0x00], true, false);
}

#[test]
fn option_ts_01() {
    option(&[
        0x44, 0x24, 0x0d, 0x01, 0x0a, 0x0a, 0x0a, 0x69,
        0x04, 0xce, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ], false, false);
}

#[test]
fn option_ts_02() {
    option(&[
        0x44, 0x24, 0x04, 0x01, 0x0a, 0x0a, 0x0a, 0x69,
        0x04, 0xce, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ], true, false);
}

#[test]
fn option_ts_03() {
    option(&[
        0x44, 0x24, 0xff, 0x01, 0x0a, 0x0a, 0x0a, 0x69,
        0x04, 0xce, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ], true, false);
}

#[test]
fn option_ts_04() {
    option(&[
        0x44, 0x24, 0x0a, 0x01, 0x0a, 0x0a, 0x0a, 0x69,
        0x04, 0xce, 0x0d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ], true, false);
}

#[test]
fn option_sec_01() {
    let mut data = [0; 17];
    data[..4].copy_from_slice(&[0x82, 0x0b, 0xf1, 0x35]);
    option(&data, false, false);
}

#[test]
fn option_sec_02() {
    let mut data = [0; 16];
    data[..4].copy_from_slice(&[0x82, 0x02, 0xf1, 0x35]);
    option(&data, true, true);
    let mut errors = Vec::new();
    ipv4_options(&data, |name| errors.push(name));
    assert_eq!(errors, ["ipv4.opt_invalid_len", "ipv4.opt_invalid_len"]);
}

#[test]
fn option_esec_01() {
    let mut data = [0; 17];
    data[..4].copy_from_slice(&[0x85, 0x0b, 0xf1, 0x35]);
    option(&data, false, false);
}

#[test]
fn option_esec_02() {
    let mut data = [0; 16];
    data[..4].copy_from_slice(&[0x85, 0x02, 0xf1, 0x35]);
    option(&data, true, true);
    let mut errors = Vec::new();
    ipv4_options(&data, |name| errors.push(name));
    assert_eq!(errors, ["ipv4.opt_invalid_len", "ipv4.opt_invalid_len"]);
}

#[test]
fn option_lsrr_01() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x83, 0x27, 0x08, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, false, false);
}

#[test]
fn option_lsrr_02() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x83, 0xff, 0x08, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, true);
}

#[test]
fn option_lsrr_03() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x83, 0x27, 0xff, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, false);
}

#[test]
fn option_lsrr_04() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x83, 0x27, 0x05, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, false);
}

#[test]
fn option_cipso_01() {
    option(&[
        0x86, 0x18, 0x00, 0x00, 0x00, 0x05, 0x05, 0x12,
        0x00, 0x03, 0x00, 0xef, 0x00, 0xef, 0x00, 0x06,
        0x00, 0x04, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00,
    ], false, false);
}

#[test]
fn option_sid_01() {
    option(&[0x88, 0x04, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00], false, false);
}

#[test]
fn option_sid_02() {
    option(&[0x88, 0x05, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00], true, false);
}

#[test]
fn option_ssrr_01() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x89, 0x27, 0x08, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, false, false);
}

#[test]
fn option_ssrr_02() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x89, 0xff, 0x08, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, true);
}

#[test]
fn option_ssrr_03() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x89, 0x27, 0xff, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, false);
}

#[test]
fn option_ssrr_04() {
    let mut data = [0; 40];
    data[..7].copy_from_slice(&[0x89, 0x27, 0x05, 0xc0, 0xa8, 0x2a, 0x64]);
    option(&data, true, false);
}

#[test]
fn option_rtralt_01() {
    option(&[0x94, 0x04, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00], false, false);
}

#[test]
fn option_rtralt_02() {
    option(&[0x94, 0x05, 0xbe, 0xef, 0x00, 0x00, 0x00, 0x00], true, false);
}

#[test]
fn checksum_valid() {
    let header = [
        0x45, 0x00, 0x00, 0x54, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01,
        0xb7, 0x52, 0xc0, 0xa8, 0x01, 0x03, 0xc0, 0xa8, 0x01, 0x03,
    ];
    let mut p = packet(&[]);
    p.ip_header = &header;
    assert!(p.ipv4_checksum());
}

#[test]
fn checksum_invalid() {
    let header = [
        0x45, 0x00, 0x00, 0x54, 0x00, 0x00, 0x40, 0x00, 0x40, 0x01,
        0xb7, 0x52, 0xc0, 0xa8, 0x01, 0x03, 0xc0, 0xa8, 0x01, 0x07,
    ];
    let mut p = packet(&[]);
    p.ip_header = &header;
    assert!(!p.ipv4_checksum());
}

#[test]
fn ipopts_parse01() {
    assert!(parse("lsrr").is_ok());
}

#[test]
fn ipopts_parse02() {
    assert!(parse("invalidopt").is_err());
}

#[test]
fn ipopts_parse03() {
    assert!(parse("rr").unwrap().matches(&packet(&[7, 3, 4, 0]), None, None));
}

#[test]
fn ipopts_parse04() {
    assert!(!parse("lsrr").unwrap().matches(&packet(&[7, 3, 4, 0]), None, None));
}

#[test]
fn ipopts_parse05() {
    assert!(parse("").is_err());
    assert!(Rule::parse("alert ip any any -> any any (ipopts; sid:1;)").is_err());
}

#[test]
fn ipopts_any() {
    let rule = parse("any").unwrap();
    assert!(!rule.matches(&packet(&[]), None, None));
    for data in [&[7, 3, 4, 0][..], &[1], &[0], &[7, 3, 4, 68, 5, 5, 0, 0], &[99, 2]] {
        assert!(rule.matches(&packet(data), None, None));
    }
}

#[test]
fn ipopts_anyipv6() {
    let mut p = packet(&[]);
    p.src = "2001:db8::1".parse().unwrap();
    p.dst = "2001:db8::2".parse().unwrap();
    assert!(!parse("any").unwrap().matches(&p, None, None));
}
