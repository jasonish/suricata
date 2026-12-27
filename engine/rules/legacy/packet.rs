//! Packet keyword parser and matcher cases from detect-{icode,itype,
//! tcp-flags,tcp-session,tos}.c.
use super::*;
use crate::legacy::{tcp_exchange, tcp_flow};
use crate::uint::DetectUintMode::*;

fn flags(text: &str, packet_flags: u8, mode: crate::uint::DetectUintMode,
         mask: u8, value: u8, expected: bool) {
    let comparison = crate::detect::tcp::tcp_flags_parse(text).unwrap();
    assert_eq!((comparison.mode, comparison.arg1, comparison.arg2), (mode, mask, value));
    let rule = Rule::parse(&format!("alert tcp any any -> any any (flags:{text}; sid:1;)")).unwrap();
    let mut frame = tcp_exchange(80, &[]).swap_remove(0);
    frame[33] = packet_flags;
    let packet = Packet::decode(101, &frame, false).unwrap();
    assert_eq!(rule.matches(&packet, None, None), expected);
}

fn data_flow(midstream: bool) -> crate::flow::Flow {
    let frames = tcp_exchange(80, &[(false, b"data"), (false, b"more")]);
    let mut policy = crate::flow::Policy::from_config(&Default::default()).unwrap();
    policy.midstream = midstream;
    let mut table = crate::flow::Table::new(policy);
    // The ACK completing the handshake still carries the setup flag.
    // For midstream pickup observe a second packet in the same direction.
    for &index in if midstream { &[3, 5][..] } else { &[0, 1, 2, 3] } {
        let frame = &frames[index];
        let packet = Packet::decode(101, frame, false).unwrap();
        table.track(&packet, chrono::DateTime::UNIX_EPOCH, index as u64 + 1, frame.len()).unwrap().unwrap();
    }
    let flow = table.into_flows().next().unwrap();
    assert_eq!(flow.session.midstream, midstream);
    flow
}

fn session(flow: &crate::flow::Flow, phases: &str) -> bool {
    let frames = tcp_exchange(80, &[]);
    let packet = Packet::decode(101, &frames[usize::from(flow.packet_established()) * 2], false).unwrap();
    let text = format!("alert tcp any any -> any any (tcp.session:{phases}; sid:1;)");
    Rule::parse(&text).unwrap().matches(&packet, Some((flow, false)), None)
}

#[test]
fn icodeparse01() {
    let result = Rule::parse("alert icmp any any -> any any (icode:8; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Code(c)] = rule.conditions.as_slice() else { panic!("missing icode") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeEqual, 8, 0));
}

#[test]
fn icodeparse02() {
    let result = Rule::parse("alert icmp any any -> any any (icode:>8; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Code(c)] = rule.conditions.as_slice() else { panic!("missing icode") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeGt, 8, 0));
}

#[test]
fn icodeparse03() {
    let result = Rule::parse("alert icmp any any -> any any (icode:<8; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Code(c)] = rule.conditions.as_slice() else { panic!("missing icode") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeLt, 8, 0));
}

#[test]
fn icodeparse04() {
    let result = Rule::parse("alert icmp any any -> any any (icode:8<>20; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Code(c)] = rule.conditions.as_slice() else { panic!("missing icode") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeRange, 8, 20));
}

#[test]
fn icodeparse05() {
    let result = Rule::parse("alert icmp any any -> any any (icode:  8 ; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Code(c)] = rule.conditions.as_slice() else { panic!("missing icode") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeEqual, 8, 0));
}

#[test]
fn icodeparse06() {
    let result = Rule::parse("alert icmp any any -> any any (icode:  >  8 ; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Code(c)] = rule.conditions.as_slice() else { panic!("missing icode") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeGt, 8, 0));
}

#[test]
fn icodeparse07() {
    let result = Rule::parse("alert icmp any any -> any any (icode:  8  <>  20 ; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Code(c)] = rule.conditions.as_slice() else { panic!("missing icode") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeRange, 8, 20));
}

#[test]
fn icodeparse08() {
    let result = Rule::parse("alert icmp any any -> any any (icode:> 8 <> 20; sid:1;)");
    assert!(result.is_err());
}

#[test]
fn icodeparse09() {
    let result = Rule::parse("alert icmp any any -> any any (icode:8<<20; sid:1;)");
    assert!(result.is_err());
}

#[test]
fn icodematch01() {
    let mut frame = crate::legacy::bytes::datagram(1, b"");
    frame[21] = 10;
    let rules = [
        "alert icmp any any -> any any (icode:10; sid:1;)",
        "alert icmp any any -> any any (icode:<15; sid:2;)",
        "alert icmp any any -> any any (icode:>20; sid:3;)",
        "alert icmp any any -> any any (icode:8<>20; sid:4;)",
    ];
    assert_eq!(crate::legacy::replay(101, &[frame], &rules), [1, 2, 4]);
    assert!(Rule::parse("alert icmp any any -> any any (icode:20<>8; sid:5;)").is_err());
}

#[test]
fn itypeparse01() {
    let result = Rule::parse("alert icmp any any -> any any (itype:8; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Type(c)] = rule.conditions.as_slice() else { panic!("missing itype") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeEqual, 8, 0));
}

#[test]
fn itypeparse02() {
    let result = Rule::parse("alert icmp any any -> any any (itype:>8; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Type(c)] = rule.conditions.as_slice() else { panic!("missing itype") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeGt, 8, 0));
}

#[test]
fn itypeparse03() {
    let result = Rule::parse("alert icmp any any -> any any (itype:<8; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Type(c)] = rule.conditions.as_slice() else { panic!("missing itype") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeLt, 8, 0));
}

#[test]
fn itypeparse04() {
    let result = Rule::parse("alert icmp any any -> any any (itype:8<>20; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Type(c)] = rule.conditions.as_slice() else { panic!("missing itype") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeRange, 8, 20));
}

#[test]
fn itypeparse05() {
    let result = Rule::parse("alert icmp any any -> any any (itype:   8 ; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Type(c)] = rule.conditions.as_slice() else { panic!("missing itype") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeEqual, 8, 0));
}

#[test]
fn itypeparse06() {
    let result = Rule::parse("alert icmp any any -> any any (itype:  >  8  ; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Type(c)] = rule.conditions.as_slice() else { panic!("missing itype") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeGt, 8, 0));
}

#[test]
fn itypeparse07() {
    let result = Rule::parse("alert icmp any any -> any any (itype:  8  <> 20  ; sid:1;)");
    let rule = result.unwrap();
    let [Condition::Type(c)] = rule.conditions.as_slice() else { panic!("missing itype") };
    assert_eq!((&c.mode, c.arg1, c.arg2), (&DetectUintModeRange, 8, 20));
}

#[test]
fn itypeparse08() {
    let result = Rule::parse("alert icmp any any -> any any (itype:> 8 <> 20; sid:1;)");
    assert!(result.is_err());
}

#[test]
fn tcpsession01() {
    assert_eq!(session_phases("setup").unwrap(), 1);
    assert_eq!(session_phases("established").unwrap(), 2);
    assert_eq!(session_phases("closing").unwrap(), 4);
}

#[test]
fn tcpsession02() {
    assert_eq!(session_phases("setup,established").unwrap(), 3);
    assert_eq!(session_phases("established,setup").unwrap(), 3);
    assert_eq!(session_phases("setup,established,closing").unwrap(), 7);
}

#[test]
fn tcpsession03() {
    assert_eq!(session_phases("closing").unwrap(), 4);
    assert_eq!(session_phases("established,closing").unwrap(), 6);
}

#[test]
fn tcpsession04() {
    for arg in ["", ",", ",setup", "setup,", "setup,,established"] {
        assert!(session_phases(arg).is_err(), "{arg}");
    }
}

#[test]
fn tcpsession05() {
    for arg in ["bogus", "setup,bogus", "SETUP", " setup", "setup ", "setu p"] {
        assert!(session_phases(arg).is_err(), "{arg}");
    }
    assert!(session_phases(&"a".repeat(127)).is_err());
}

#[test]
fn tcpsession06() {
    for arg in ["setup,setup", "established,established", "setup,established,setup"] {
        assert!(session_phases(arg).is_err(), "{arg}");
    }
}

#[test]
fn tcpsession07() {
    assert!(session(&data_flow(false), "established"));
}

#[test]
fn tcpsession08() {
    let flow = tcp_flow(80);
    assert_eq!(flow.tcp_state, "syn_sent");
    assert!(session(&flow, "setup"));
    assert!(!session(&flow, "established"));
}

#[test]
fn tcpsession09() {
    let flow = data_flow(true);
    assert!(session(&flow, "established"));
    assert!(!session(&flow, "setup"));
}

#[test]
fn tcpsession10() {
    for state in ["none", "syn_sent", "syn_recv", "established"] {
        for established in [false, true] {
            assert_eq!(session_matches(1, state, established), !established);
            assert_eq!(session_matches(2, state, established), established);
        }
    }
}

#[test]
fn tcpsessionmatchexhaustive() {
    for (states, closing) in [
        (["none", "syn_sent", "syn_recv", "established", "closed"].as_slice(), false),
        (["fin_wait1", "fin_wait2", "time_wait", "last_ack", "close_wait", "closing"].as_slice(), true),
    ] {
        for &state in states {
            for established in [false, true] {
                for mask in 0..=7 {
                    let expected = (mask & 4 != 0 && closing) || (mask & 2 != 0 && established) ||
                        (mask & 1 != 0 && !established);
                    assert_eq!(session_matches(mask, state, established), expected, "{state} {established} {mask}");
                }
            }
        }
    }
}

#[test]
fn tos01() {
    assert!(matches!(ip::Field::parse("tos", "12"), Ok(ip::Field::Tos(12, false))));
}

#[test]
fn tos02() {
    assert!(matches!(ip::Field::parse("tos", "123"), Ok(ip::Field::Tos(123, false))));
}

#[test]
fn tos04() {
    assert!(ip::Field::parse("tos", "256").is_err());
}

#[test]
fn tos05() {
    assert!(ip::Field::parse("tos", "boom").is_err());
}

#[test]
fn tos06() {
    assert!(matches!(ip::Field::parse("tos", "x12"), Ok(ip::Field::Tos(0x12, false))));
}

#[test]
fn tos07() {
    assert!(matches!(ip::Field::parse("tos", "X12"), Ok(ip::Field::Tos(0x12, false))));
}

#[test]
fn tos08() {
    assert!(ip::Field::parse("tos", "x121").is_err());
}

#[test]
fn tos09() {
    assert!(matches!(ip::Field::parse("tos", "!12"), Ok(ip::Field::Tos(12, true))));
}

#[test]
fn tos10() {
    assert!(matches!(ip::Field::parse("tos", "!x12"), Ok(ip::Field::Tos(0x12, true))));
}

#[test]
fn tos12() {
    let mut frame = tcp_exchange(80, &[(false, b"Hi all!")]).swap_remove(3);
    frame[1] = 10;
    let rules = [
        r#"alert ip any any -> any any (msg:"Testing id 1"; tos: 10 ; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 2"; tos: ! 10; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 3"; tos:20 ; sid:3;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 3"; tos:! 20; sid:4;)"#,
    ];
    assert_eq!(crate::legacy::replay(101, &[frame], &rules), [1, 4]);
}

#[test]
fn flagsparse03() {
    flags("AP+", 0x1e, DetectUintModeBitmask, 0x18, 0x18, true);
}

#[test]
fn flagsparse04() {
    flags("A", 0x02, DetectUintModeBitmask, 0xff, 0x10, false);
}

#[test]
fn flagsparse05() {
    flags("AP,SR", 0x1e, DetectUintModeBitmask, 0xf9, 0x18, true);
}

#[test]
fn flagsparse06() {
    flags("AP,UR", 0x1e, DetectUintModeBitmask, 0xdb, 0x18, false);
}

#[test]
fn flagsparse07() {
    flags("*AP", 0x06, DetectUintModeNegBitmask, 0x18, 0x00, false);
}

#[test]
fn flagsparse08() {
    flags("*SA", 0x06, DetectUintModeNegBitmask, 0x12, 0x00, true);
}

#[test]
fn flagsparse09() {
    flags("!PA", 0x06, DetectUintModeNegBitmask, 0x18, 0x18, true);
}

#[test]
fn flagsparse10() {
    flags("!AP", 0x06, DetectUintModeNegBitmask, 0x18, 0x18, true);
}

#[test]
fn flagsparse11() {
    flags("AP,SR", 0x26, DetectUintModeBitmask, 0xf9, 0x18, false);
}

#[test]
fn flagsparse12() {
    flags("0", 0x02, DetectUintModeEqual, 0x00, 0x00, false);
}

#[test]
fn flagsparse15() {
    flags("EC+", 0xc6, DetectUintModeBitmask, 0xc0, 0xc0, true);
}

#[test]
fn flagsparse16() {
    flags("EC*", 0x46, DetectUintModeNegBitmask, 0xc0, 0x00, true);
}

#[test]
fn flagsparse17() {
    flags("EC+", 0x46, DetectUintModeBitmask, 0xc0, 0xc0, false);
}
