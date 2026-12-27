//! IP-only classification and address group matches from detect-engine-iponly.c.
use super::*;

fn packet(src: &str, dst: &str, icmp: bool, signatures: &[&str], expected: &[u32]) {
    let data = b"Hi all!";
    let frame = if icmp {
        crate::legacy::bytes::datagram(1, data)
    } else {
        crate::legacy::tcp_exchange(80, &[(false, data)]).swap_remove(3)
    };
    let mut packet = Packet::decode(101, &frame, false).unwrap();
    packet.src = src.parse().unwrap();
    packet.dst = dst.parse().unwrap();
    let mut flow = crate::legacy::established_tcp(80);
    let mut matches = Vec::new();
    for signature in signatures {
        let rule = Rule::parse(signature).unwrap_or_else(|e| panic!("{signature}: {e}"));
        if rule.matches(&packet, Some((&flow, false)), None) {
            matches.push(rule.sid);
            rule.vars.apply(&mut flow.vars);
        }
    }
    assert_eq!(matches, expected);
}

#[test]
fn sig01() {
    let rule = Rule::parse("alert tcp any any -> any any (sid:400001; rev:1;)").unwrap();
    assert!(rule.once_per_direction(Protocol::Tcp));
}

#[test]
fn sig02() {
    let rule = Rule::parse("alert tcp any any -> any 80 (sid:400001; rev:1;)").unwrap();
    assert!(rule.once_per_direction(Protocol::Tcp));
}

#[test]
fn sig03() {
    for text in [
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (pcre and content) "; content:"php"; pcre:"/require(_once)?/i"; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (content) "; content:"match something"; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (uricontent) "; uricontent:"match something"; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (pcre) "; pcre:"/e?idps rule[sz]/i"; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (flow) "; flow:to_server; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (dsize) "; dsize:100; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (flowbits) "; flowbits:unset; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (flowvar) "; pcre:"/(?<flow_var>.*)/i"; flowvar:var,"str"; classtype:misc-activity; sid:400001; rev:1;)"#,
        r#"alert tcp any any -> any any (msg:"SigTest40-03 sig is not IPOnly (pktvar) "; pcre:"/(?<pkt_var>.*)/i"; pktvar:var,"str"; classtype:misc-activity; sid:400001; rev:1;)"#,
    ] {
        if text.contains("flowbits:unset;") {
            // The original declaration has no name and both loaders reject it.
            assert!(Rule::parse(text).is_err());
        } else {
            assert!(!Rule::parse(text).unwrap().once_per_direction(Protocol::Tcp), "{text}");
        }
    }
}

#[test]
fn sig05() {
    let signatures = &[
        r#"alert tcp 192.168.1.5 any -> any any (msg:"Testing src ip (sid 1)"; sid:1;)"#,
        r#"alert tcp any any -> 192.168.1.1 any (msg:"Testing dst ip (sid 2)"; sid:2;)"#,
        r#"alert tcp 192.168.1.5 any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 3)"; sid:3;)"#,
        r#"alert tcp 192.168.1.5 any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 4)"; sid:4;)"#,
        r#"alert tcp 192.168.1.0/24 any -> any any (msg:"Testing src/dst ip (sid 5)"; sid:5;)"#,
        r#"alert tcp any any -> 192.168.0.0/16 any (msg:"Testing src/dst ip (sid 6)"; sid:6;)"#,
        r#"alert tcp 192.168.1.0/24 any -> 192.168.0.0/16 any (msg:"Testing src/dst ip (sid 7)"; content:"Hi all";sid:7;)"#,
    ];
    packet("192.168.1.5", "192.168.1.1", false, signatures, &[1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn sig06() {
    let signatures = &[
        r#"alert tcp 192.168.1.5 any -> any any (msg:"Testing src ip (sid 1)"; sid:1;)"#,
        r#"alert tcp any any -> 192.168.1.1 any (msg:"Testing dst ip (sid 2)"; sid:2;)"#,
        r#"alert tcp 192.168.1.5 any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 3)"; sid:3;)"#,
        r#"alert tcp 192.168.1.5 any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 4)"; sid:4;)"#,
        r#"alert tcp 192.168.1.0/24 any -> any any (msg:"Testing src/dst ip (sid 5)"; sid:5;)"#,
        r#"alert tcp any any -> 192.168.0.0/16 any (msg:"Testing src/dst ip (sid 6)"; sid:6;)"#,
        r#"alert tcp 192.168.1.0/24 any -> 192.168.0.0/16 any (msg:"Testing src/dst ip (sid 7)"; content:"Hi all";sid:7;)"#,
    ];
    packet("80.58.0.33", "195.235.113.3", false, signatures, &[]);
}

#[test]
fn sig08() {
    let signatures = &[
        r#"alert tcp 192.168.1.5 any -> 192.168.0.0/16 any (msg:"Testing src/dst ip (sid 1)"; sid:1;)"#,
        r#"alert tcp [192.168.1.2,192.168.1.5,192.168.1.4] any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 2)"; sid:2;)"#,
        r#"alert tcp [192.168.1.0/24,!192.168.1.1] any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 3)"; sid:3;)"#,
        r#"alert tcp [192.0.0.0/8,!192.168.0.0/16,192.168.1.0/24,!192.168.1.1] any -> [192.168.1.0/24,!192.168.1.5] any (msg:"Testing src/dst ip (sid 4)"; sid:4;)"#,
        r#"alert tcp any any -> !192.168.1.5 any (msg:"Testing src/dst ip (sid 5)"; sid:5;)"#,
        r#"alert tcp any any -> [192.168.0.0/16,!192.168.1.0/24,192.168.1.1] any (msg:"Testing src/dst ip (sid 6)"; sid:6;)"#,
        r#"alert tcp [78.129.202.0/24,192.168.1.5,78.129.205.64,78.129.214.103,78.129.223.19,78.129.233.17,78.137.168.33,78.140.132.11,78.140.133.15,78.140.138.105,78.140.139.105,78.140.141.107,78.140.141.114,78.140.143.103,78.140.143.13,78.140.145.144,78.140.170.164,78.140.23.18,78.143.16.7,78.143.46.124,78.157.129.71] any -> 192.168.1.1 any (msg:"ET RBN Known Russian Business Network IP TCP - BLOCKING (246)"; sid:7;)"#,
    ];
    packet("192.168.1.1", "192.168.1.5", false, signatures, &[]);
}

#[test]
fn sig09() {
    let signatures = &[
        r#"alert tcp 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565 any -> any any (msg:"Testing src ip (sid 1)"; sid:1;)"#,
        r#"alert tcp any any -> 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562 any (msg:"Testing dst ip (sid 2)"; sid:2;)"#,
        r#"alert tcp 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565 any -> 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562 any (msg:"Testing src/dst ip (sid 3)"; sid:3;)"#,
        r#"alert tcp 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565 any -> 3FFE:FFFF:7654:FEDA:1245:BA98:3210:0/96 any (msg:"Testing src/dst ip (sid 4)"; sid:4;)"#,
        r#"alert tcp 3FFE:FFFF:7654:FEDA:0:0:0:0/64 any -> any any (msg:"Testing src/dst ip (sid 5)"; sid:5;)"#,
        r#"alert tcp any any -> 3FFE:FFFF:7654:FEDA:0:0:0:0/64 any (msg:"Testing src/dst ip (sid 6)"; sid:6;)"#,
        r#"alert tcp 3FFE:FFFF:7654:FEDA:0:0:0:0/64 any -> 3FFE:FFFF:7654:FEDA:0:0:0:0/64 any (msg:"Testing src/dst ip (sid 7)"; content:"Hi all";sid:7;)"#,
    ];
    packet("3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565", "3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562", false, signatures, &[1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn sig10() {
    let signatures = &[
        r#"alert tcp 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565 any -> any any (msg:"Testing src ip (sid 1)"; sid:1;)"#,
        r#"alert tcp any any -> 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562 any (msg:"Testing dst ip (sid 2)"; sid:2;)"#,
        r#"alert tcp 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565 any -> 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562 any (msg:"Testing src/dst ip (sid 3)"; sid:3;)"#,
        r#"alert tcp 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565 any -> !3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562/96 any (msg:"Testing src/dst ip (sid 4)"; sid:4;)"#,
        r#"alert tcp !3FFE:FFFF:7654:FEDA:0:0:0:0/64 any -> any any (msg:"Testing src/dst ip (sid 5)"; sid:5;)"#,
        r#"alert tcp any any -> !3FFE:FFFF:7654:FEDA:0:0:0:0/64 any (msg:"Testing src/dst ip (sid 6)"; sid:6;)"#,
        r#"alert tcp 3FFE:FFFF:7654:FEDA:0:0:0:0/64 any -> 3FFE:FFFF:7654:FEDB:0:0:0:0/64 any (msg:"Testing src/dst ip (sid 7)"; content:"Hi all";sid:7;)"#,
    ];
    packet("3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562", "3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565", false, signatures, &[]);
}

#[test]
fn sig12() {
    let signatures = &[
        r#"alert tcp 3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565,192.168.1.1 any -> 3FFE:FFFF:7654:FEDA:0:0:0:0/64,192.168.1.5 any (msg:"Testing src/dst ip (sid 1)"; sid:1;)"#,
        r#"alert tcp [192.168.1.1,3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565,192.168.1.4,192.168.1.5,!192.168.1.0/24] any -> [3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562,192.168.1.0/24] any (msg:"Testing src/dst ip (sid 2)"; sid:2;)"#,
        r#"alert tcp [3FFE:FFFF:7654:FEDA:0:0:0:0/64,!3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562,192.168.1.1] any -> [3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562,192.168.1.5] any (msg:"Testing src/dst ip (sid 3)"; sid:3;)"#,
        r#"alert tcp [3FFE:FFFF:0:0:0:0:0:0/32,!3FFE:FFFF:7654:FEDA:0:0:0:0/64,3FFE:FFFF:7654:FEDA:0:0:0:0/64,!3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562,192.168.1.1] any -> [3FFE:FFFF:7654:FEDA:0:0:0:0/64,192.168.1.0/24,!3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565] any (msg:"Testing src/dst ip (sid 4)"; sid:4;)"#,
        r#"alert tcp any any -> [!3FBE:FFFF:7654:FEDA:1245:BA98:3210:4565,!80.198.1.5] any (msg:"Testing src/dst ip (sid 5)"; sid:5;)"#,
        r#"alert tcp any any -> [3FFE:FFFF:7654:FEDA:0:0:0:0/64,!3FFE:FFFF:7654:FEDA:0:0:0:0/64,3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562,192.168.1.5] any (msg:"Testing src/dst ip (sid 6)"; sid:6;)"#,
        r#"alert tcp [78.129.202.0/24,3FFE:FFFF:7654:FEDA:1245:BA98:3210:4565,192.168.1.1,78.129.205.64,78.129.214.103,78.129.223.19,78.129.233.17,78.137.168.33,78.140.132.11,78.140.133.15,78.140.138.105,78.140.139.105,78.140.141.107,78.140.141.114,78.140.143.103,78.140.143.13,78.140.145.144,78.140.170.164,78.140.23.18,78.143.16.7,78.143.46.124,78.157.129.71] any -> [3FFE:FFFF:7654:FEDA:1245:BA98:3210:4562,192.0.0.0/8] any (msg:"ET RBN Known Russian Business Network IP TCP - BLOCKING (246)"; sid:7;)"#,
    ];
    packet("3FBE:FFFF:7654:FEDA:1245:BA98:3210:4562", "3FBE:FFFF:7654:FEDA:1245:BA98:3210:4565", false, signatures, &[]);
    packet("195.85.1.1", "80.198.1.5", false, signatures, &[]);
}

#[test]
fn sig13() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"Test flowbits ip only"; flowbits:set,myflow1; sid:1; rev:1;)"#).unwrap();
    assert!(rule.once_per_direction(Protocol::Tcp));
}

#[test]
fn sig14() {
    let rule = Rule::parse(r#"alert tcp any any -> any any (msg:"Test flowbits ip only"; flowbits:set,myflow1; flowbits:isset,myflow2; sid:1; rev:1;)"#).unwrap();
    assert!(!rule.once_per_direction(Protocol::Tcp));
}

#[test]
fn sig15() {
    let signatures = &[
        r#"alert tcp 192.168.1.5 any -> any any (msg:"Testing src ip (sid 1)"; flowbits:set,one; sid:1;)"#,
        r#"alert tcp any any -> 192.168.1.1 any (msg:"Testing dst ip (sid 2)"; flowbits:set,two; sid:2;)"#,
        r#"alert tcp 192.168.1.5 any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 3)"; flowbits:set,three; sid:3;)"#,
        r#"alert tcp 192.168.1.5 any -> 192.168.1.1 any (msg:"Testing src/dst ip (sid 4)"; flowbits:set,four; sid:4;)"#,
        r#"alert tcp 192.168.1.0/24 any -> any any (msg:"Testing src/dst ip (sid 5)"; flowbits:set,five; sid:5;)"#,
        r#"alert tcp any any -> 192.168.0.0/16 any (msg:"Testing src/dst ip (sid 6)"; flowbits:set,six; sid:6;)"#,
        r#"alert tcp 192.168.1.0/24 any -> 192.168.0.0/16 any (msg:"Testing src/dst ip (sid 7)"; flowbits:set,seven; content:"Hi all"; sid:7;)"#,
    ];
    packet("192.168.1.5", "192.168.1.1", false, signatures, &[1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn sig16() {
    let signatures = &[
        r#"alert tcp !100.100.0.1 any -> any any (msg:"Testing src ip (sid 1)"; sid:1;)"#,
        r#"alert tcp any any -> !50.0.0.1 any (msg:"Testing dst ip (sid 2)"; sid:2;)"#,
    ];
    packet("100.100.0.0", "50.0.0.0", false, signatures, &[1, 2]);
}

#[test]
fn sig17() {
    let signatures = &[
        r#"alert ip 100.100.0.0 80 -> any any (msg:"Testing src ip (sid 1)"; sid:1;)"#,
        r#"alert ip any any -> 50.0.0.0 123 (msg:"Testing dst ip (sid 2)"; sid:2;)"#,
    ];
    packet("100.100.0.0", "50.0.0.0", true, signatures, &[]);
}

#[test]
fn sig18() {
    let signatures = &[
        "alert ip 1.2.3.4-219.6.7.8 any -> any any (sid:1;)",
        "alert ip 51.2.3.4-253.1.2.3 any -> any any (sid:2;)",
        "alert ip 0.0.0.0-50.0.0.2 any -> any any (sid:3;)",
        "alert ip 50.0.0.0-255.255.255.255 any -> any any (sid:4;)",
    ];
    packet("10.10.10.1", "50.0.0.1", false, signatures, &[1, 3]);
    packet("220.10.10.1", "5.0.0.1", false, signatures, &[2, 4]);
    packet("0.0.0.1", "50.0.0.1", false, signatures, &[3]);
    packet("255.255.255.254", "5.0.0.1", false, signatures, &[4]);
}

#[test]
fn bug5066v1() {
    let signatures = &[
        "alert ip [1.2.3.4/24,1.2.3.64/27] any -> any any (sid:1;)",
        "alert ip [1.2.3.4/24] any -> any any (sid:2;)",
    ];
    let rules = prefilter::Compiled::new(signatures.iter().map(|s| Rule::parse(s).unwrap()).collect());
    assert_eq!(rules.select(None).rules.len(), 2);
    for src in ["1.2.3.4", "1.2.3.65", "1.2.3.255"] {
        packet(src, "192.0.2.1", false, signatures, &[1, 2]);
    }
}

#[test]
fn yamlparsing01() {
    let vars = crate::config::from_yaml("%YAML 1.1\n---\nvars:\n\n  address-groups:\n\n    HOME_NET: \"[10.10.10.0/24, !10.10.10.247]\"\n\n    EXTERNAL_NET: \"any\"\n\n  port-groups:\n\n    HTTP_PORTS: \"80:81,88\"\n\n");
    for text in [
        "alert tcp $HOME_NET any -> any any (sid:1;)",
        "alert tcp any any -> $HOME_NET any (sid:2;)",
        "alert tcp $HOME_NET any -> $HOME_NET any (sid:3;)",
    ] {
        let rule = Rule::compile(text, &vars).unwrap();
        let frame = crate::legacy::tcp_exchange(80, &[(false, b"test")]);
        let mut packet = Packet::decode(101, &frame[3], false).unwrap();
        packet.src = "10.10.10.11".parse().unwrap();
        packet.dst = "10.10.10.12".parse().unwrap();
        assert!(rule.matches(&packet, None, None));
        packet.src = "10.10.10.247".parse().unwrap();
        packet.dst = packet.src;
        assert!(!rule.matches(&packet, None, None));
    }
}

#[test]
fn yamlparsing02() {
    let vars = crate::config::from_yaml("%YAML 1.1\n---\nvars:\n\n  address-groups:\n\n    HOME_NET: \"[10.10.10.0/24, !10.10.10.247/32]\"\n\n    EXTERNAL_NET: \"any\"\n\n  port-groups:\n\n    HTTP_PORTS: \"80:81,88\"\n\n");
    for text in [
        "alert tcp $HOME_NET any -> any any (sid:1;)",
        "alert tcp any any -> $HOME_NET any (sid:2;)",
        "alert tcp $HOME_NET any -> $HOME_NET any (sid:3;)",
    ] {
        let rule = Rule::compile(text, &vars).unwrap();
        let frame = crate::legacy::tcp_exchange(80, &[(false, b"test")]);
        let mut packet = Packet::decode(101, &frame[3], false).unwrap();
        packet.src = "10.10.10.11".parse().unwrap();
        packet.dst = "10.10.10.12".parse().unwrap();
        assert!(rule.matches(&packet, None, None));
        packet.src = "10.10.10.247".parse().unwrap();
        packet.dst = packet.src;
        assert!(!rule.matches(&packet, None, None));
    }
}

#[test]
fn yamlparsing03() {
    let vars = crate::config::from_yaml("%YAML 1.1\n---\nvars:\n\n  address-groups:\n\n    HOME_NET: \"[10.10.10.0/24,       !10.10.10.247/32]\"\n\n    EXTERNAL_NET: \"any\"\n\n  port-groups:\n\n    HTTP_PORTS: \"80:81,88\"\n\n");
    for text in [
        "alert tcp $HOME_NET any -> any any (sid:1;)",
        "alert tcp any any -> $HOME_NET any (sid:2;)",
        "alert tcp $HOME_NET any -> $HOME_NET any (sid:3;)",
    ] {
        let rule = Rule::compile(text, &vars).unwrap();
        let frame = crate::legacy::tcp_exchange(80, &[(false, b"test")]);
        let mut packet = Packet::decode(101, &frame[3], false).unwrap();
        packet.src = "10.10.10.11".parse().unwrap();
        packet.dst = "10.10.10.12".parse().unwrap();
        assert!(rule.matches(&packet, None, None));
        packet.src = "10.10.10.247".parse().unwrap();
        packet.dst = packet.src;
        assert!(!rule.matches(&packet, None, None));
    }
}

#[test]
fn yamlparsing04() {
    let vars = crate::config::from_yaml("%YAML 1.1\n---\nvars:\n\n  address-groups:\n\n    HOME_NET: \"[10.196.0.0/24, !10.196.0.15]\"\n\n    EXTERNAL_NET: \"any\"\n\n  port-groups:\n\n    HTTP_PORTS: \"80:81,88\"\n\n");
    for text in [
        "alert tcp $HOME_NET any -> any any (sid:1;)",
        "alert tcp any any -> $HOME_NET any (sid:2;)",
        "alert tcp $HOME_NET any -> $HOME_NET any (sid:3;)",
    ] {
        let rule = Rule::compile(text, &vars).unwrap();
        let frame = crate::legacy::tcp_exchange(80, &[(false, b"test")]);
        let mut packet = Packet::decode(101, &frame[3], false).unwrap();
        packet.src = "10.196.0.11".parse().unwrap();
        packet.dst = "10.196.0.12".parse().unwrap();
        assert!(rule.matches(&packet, None, None));
        packet.src = "10.196.0.15".parse().unwrap();
        packet.dst = packet.src;
        assert!(!rule.matches(&packet, None, None));
    }
}
