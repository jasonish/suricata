//! Packet rule tests migrated from the C registration table.
use super::{Condition, Rule, ip::Field};
use crate::decode::Packet;
use crate::legacy::{bytes::datagram, tcp_frame};

fn inspect(link: u32, frame: &[u8], signatures: &[&str]) -> Vec<u32> {
    let packet = Packet::decode(link, frame, false).unwrap();
    signatures.iter().map(|s| Rule::parse(s).unwrap())
        .filter(|rule| rule.matches(&packet, None, None)).map(|rule| rule.sid).collect()
}

fn tcp(ipv6: bool) -> Vec<u8> {
    let raw = tcp_frame(80, 0, 100, 0, 2, b"");
    if !ipv6 { return raw }
    let mut packet = vec![0; 40];
    packet[0] = 0x60;
    packet[4..8].copy_from_slice(&[0, 20, 6, 64]);
    packet[23] = 1;
    packet[39] = 2;
    packet.extend_from_slice(&raw[20..]);
    packet
}

const CHECKSUMS: [&str; 7] = ["ipv4", "tcpv4", "tcpv6", "udpv4", "udpv6", "icmpv4", "icmpv6"];

fn checksum(name: &str, value: &str) -> anyhow::Result<Rule> {
    Rule::parse(&format!("alert ip any any -> any any ({name}-csum:{value}; sid:1;)"))
}

const FRAGMENT: &[u8] = &[
    0x00, 0x40, 0x33, 0xd9, 0x7c, 0xfd, 0x00, 0x00, 0x39, 0xcf, 0xd9, 0xcd, 0x08, 0x00, 0x45, 0x00,
    0x01, 0x13, 0x9c, 0x5d, 0x40, 0x00, 0xf6, 0x11, 0x44, 0xca, 0x97, 0xa4, 0x01, 0x08, 0x0a, 0x00,
    0x00, 0x06, 0x00, 0x35, 0x04, 0x0b, 0x00, 0xff, 0x3c, 0x87, 0x7d, 0x9e, 0x85, 0x80, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x05, 0x00, 0x05, 0x06, 0x70, 0x69, 0x63, 0x61, 0x72, 0x64, 0x07, 0x75, 0x74,
    0x68, 0x73, 0x63, 0x73, 0x61, 0x03, 0x65, 0x64, 0x75, 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0, 0x0c,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x81, 0x6f, 0x1e, 0x1b, 0x07, 0x75,
    0x74, 0x68, 0x73, 0x63, 0x73, 0x61, 0x03, 0x65, 0x64, 0x75, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00,
    0x00, 0x0e, 0x10, 0x00, 0x09, 0x06, 0x6b, 0x65, 0x6e, 0x6f, 0x62, 0x69, 0xc0, 0x34, 0xc0, 0x34,
    0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x07, 0x04, 0x6a, 0x69, 0x6e, 0x6e, 0xc0,
    0x34, 0xc0, 0x34, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x0c, 0x04, 0x64, 0x6e,
    0x73, 0x31, 0x04, 0x6e, 0x6a, 0x69, 0x74, 0xc0, 0x3c, 0xc0, 0x34, 0x00, 0x02, 0x00, 0x01, 0x00,
    0x00, 0x0e, 0x10, 0x00, 0x08, 0x05, 0x65, 0x6c, 0x7a, 0x69, 0x70, 0xc0, 0x34, 0xc0, 0x34, 0x00,
    0x02, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x08, 0x05, 0x61, 0x72, 0x77, 0x65, 0x6e, 0xc0,
    0x34, 0xc0, 0x4b, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x81, 0x6f, 0x1a,
    0x06, 0xc0, 0x60, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x81, 0x6f, 0x1a,
    0x07, 0xc0, 0x73, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x03, 0x82, 0x00, 0x04, 0x80, 0xeb, 0xfb,
    0x0a, 0xc0, 0x8b, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x81, 0x6f, 0x01,
    0x0b, 0xc0, 0x9f, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x81, 0x6f, 0x0b,
    0x51,
];

const ASN1: &[u8] = &[
    0x60, 0x81, 0x85, 0x61, 0x10, 0x1a, 0x04, 0x4a, 0x6f, 0x68, 0x6e, 0x1a, 0x01, 0x50, 0x1a, 0x05,
    0x53, 0x6d, 0x69, 0x74, 0x68, 0xa0, 0x0a, 0x1a, 0x08, 0x44, 0x69, 0x72, 0x65, 0x63, 0x74, 0x6f,
    0x72, 0x42, 0x01, 0x33, 0xa1, 0x0a, 0x43, 0x08, 0x31, 0x39, 0x37, 0x31, 0x30, 0x39, 0x31, 0x37,
    0xa2, 0x12, 0x61, 0x10, 0x1a, 0x04, 0x4d, 0x61, 0x72, 0x79, 0x1a, 0x01, 0x54, 0x1a, 0x05, 0x53,
    0x6d, 0x69, 0x74, 0x68, 0xa3, 0x42, 0x31, 0x1f, 0x61, 0x11, 0x1a, 0x05, 0x52, 0x61, 0x6c, 0x70,
    0x68, 0x1a, 0x01, 0x54, 0x1a, 0x05, 0x53, 0x6d, 0x69, 0x74, 0x68, 0xa0, 0x0a, 0x43, 0x08, 0x31,
    0x39, 0x35, 0x37, 0x31, 0x31, 0x31, 0x31, 0x31, 0x1f, 0x61, 0x11, 0x1a, 0x05, 0x53, 0x75, 0x73,
    0x61, 0x6e, 0x1a, 0x01, 0x42, 0x1a, 0x05, 0x4a, 0x6f, 0x6e, 0x65, 0x73, 0xa0, 0x0a, 0x43, 0x08,
    0x31, 0x39, 0x35, 0x39, 0x30, 0x37, 0x31, 0x37, 0x60, 0x81, 0x85, 0x61, 0x10, 0x1a, 0x04, 0x4a,
    0x6f, 0x68, 0x6e, 0x1a, 0x01, 0x50, 0x1a, 0x05, 0x53, 0x6d, 0x69, 0x74, 0x68, 0xa0, 0x0a, 0x1a,
    0x08, 0x44, 0x69, 0x72, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x42, 0x01, 0x33, 0xa1, 0x0a, 0x43, 0x08,
    0x31, 0x39, 0x37, 0x31, 0x30, 0x39, 0x31, 0x37, 0xa2, 0x12, 0x61, 0x10, 0x1a, 0x04, 0x4d, 0x61,
    0x72, 0x79, 0x1a, 0x01, 0x54, 0x1a, 0x05, 0x53, 0x6d, 0x69, 0x74, 0x68, 0xa3, 0x42, 0x31, 0x1f,
    0x61, 0x11, 0x1a, 0x05, 0x52, 0x61, 0x6c, 0x70, 0x68, 0x1a, 0x01, 0x54, 0x1a, 0x05, 0x53, 0x6d,
    0x69, 0x74, 0x68, 0xa0, 0x0a, 0x43, 0x08, 0x31, 0x39, 0x35, 0x37, 0x31, 0x31, 0x31, 0x31, 0x31,
    0x1f, 0x61, 0x11, 0x1a, 0x05, 0x50, 0x61, 0x62, 0x6c, 0x6f, 0x1a, 0x01, 0x42, 0x1a, 0x05, 0x4a,
    0x6f, 0x6e, 0x65, 0x73, 0xa0, 0x0a, 0x43, 0x08, 0x31, 0x39, 0x35, 0x39, 0x30, 0x37, 0x31,
];

#[test]
fn checksum_values() {
    for key in CHECKSUMS {
        for value in ["valid", "invalid", "vaLid", "VALID", "iNvaLid"] {
            checksum(key, value).unwrap();
        }
    }
}

#[test]
fn checksum_invalid_arguments() {
    for key in CHECKSUMS {
        for value in ["xxxx", "xxxxxxxx", "xxxxxx", "XXXXXX", "XxXxXxX"] {
            assert!(checksum(key, value).is_err());
        }
    }
}

#[test]
fn checksum_polarity() {
    for key in CHECKSUMS {
        for (value, expected) in [("valid", true), ("INVALID", false)] {
            let rule = checksum(key, value).unwrap();
            let [Condition::Ip(Field::Checksum { name, valid, .. })] = rule.conditions.as_slice()
                else { panic!("missing checksum condition") };
            assert_eq!(*name, format!("{key}-csum"));
            assert_eq!(*valid, expected);
        }
    }
}

#[test]
fn checksum_icmpv6() {
    let bytes = &[
        0x00, 0x30, 0x18, 0xa8, 0x7c, 0x23, 0x2c, 0x41, 0x38, 0xa7, 0xea, 0xeb, 0x86, 0xdd, 0x60, 0x00,
        0x00, 0x00, 0x00, 0x40, 0x3c, 0x40, 0xad, 0xa1, 0x09, 0x80, 0x00, 0x01, 0xd6, 0xf3, 0x20, 0x01,
        0xf4, 0xbe, 0xea, 0x3c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x32, 0xb2, 0x00, 0x01, 0x32, 0xb2,
        0x09, 0x80, 0x20, 0x01, 0x00, 0x00, 0x3c, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00,
        0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00,
        0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x3a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80, 0x00,
        0x63, 0xc2, 0x00, 0x00, 0x00, 0x00,
    ];
    assert_eq!(inspect(1, bytes, &["alert ip any any -> any any (icmpv6-csum:valid; sid:1;)"]), [1]);
}

#[test]
fn fragment_bits_3() {
    let rule = Rule::parse("alert ip any any -> any any (fragbits:D; sid:1;)").unwrap();
    let [Condition::Ip(Field::Bits(bits))] = rule.conditions.as_slice() else { panic!("missing flags") };
    assert_eq!(bits.arg1, 0x4000);
    assert_eq!(bits.mode, crate::uint::DetectUintMode::DetectUintModeEqual);
    let packet = Packet::decode(1, FRAGMENT, false).unwrap();
    assert!(rule.matches(&packet, None, None));
}

#[test]
fn fragment_bits_4() {
    let rule = Rule::parse("alert ip any any -> any any (fragbits:!D; sid:1;)").unwrap();
    let [Condition::Ip(Field::Bits(bits))] = rule.conditions.as_slice() else { panic!("missing flags") };
    assert_eq!(bits.arg1, 0x4000);
    assert_eq!(bits.arg2, 0x4000);
    assert_eq!(bits.mode, crate::uint::DetectUintMode::DetectUintModeNegBitmask);
    let packet = Packet::decode(1, FRAGMENT, false).unwrap();
    assert!(!rule.matches(&packet, None, None));
}

#[test]
fn l3_protocol_1() {
    let signatures = &[
        r#"alert ip any any -> any any (msg:"l3proto ipv4"; l3_proto:ipv4; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ipv6"; l3_proto:ipv6; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ip4"; l3_proto:ip4; sid:3;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ip6"; l3_proto:ip6; sid:4;)"#,
    ];
    assert_eq!(inspect(101, &tcp(false), signatures), [1, 3]);
}

#[test]
fn l3_protocol_2() {
    let signatures = &[
        r#"alert ip any any -> any any (msg:"l3proto ipv4"; l3_proto:ipv4; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ipv6"; l3_proto:ipv6; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ip4"; l3_proto:ip4; sid:3;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ip6"; l3_proto:ip6; sid:4;)"#,
    ];
    assert_eq!(inspect(101, &tcp(true), signatures), [2, 4]);
}

#[test]
fn l3_protocol_3() {
    let signatures = &[
        r#"alert ip any any -> any any (msg:"l3proto ipv4 and ip_proto udp"; l3_proto:ipv4; ip_proto:17; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ipv6 and ip_proto udp"; l3_proto:ipv6; ip_proto:17; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ip4 and ip_proto tcp"; l3_proto:ipv4; ip_proto:6; sid:3;)"#,
        r#"alert ip any any -> any any (msg:"l3proto ipv6 and ip_proto tcp"; l3_proto:ipv6; ip_proto:6; sid:4;)"#,
    ];
    assert_eq!(inspect(101, &tcp(true), signatures), [4]);
}

#[test]
fn sequence_invalid() {
    for signature in &[
        r#"alert tcp any any -> any any (msg:"Testing seq";seq:foo;sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing seq";seq:9999999999;sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing seq";seq:-100;sid:1;)"#,
    ] {
        assert!(Rule::parse(signature).is_err());
    }
}

#[test]
fn sequence_matches() {
    let signatures = &[
        r#"alert tcp any any -> any any (msg:"Testing seq"; seq:41; sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing seq"; seq:42; sid:2;)"#,
    ];
    let packet = |value| tcp_frame(80, 0, value, 0, 2, b"Hi all!");
    assert_eq!(inspect(101, &packet(42), signatures), [2]);
    assert!(inspect(101, &packet(100), signatures).is_empty());
    assert!(inspect(101, &datagram(1, b"Hi all!"), signatures).is_empty());
}

#[test]
fn acknowledgement() {
    for signature in &[
        r#"alert tcp any any -> any any (msg:"Testing ack";ack:foo;sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing ack";ack:9999999999;sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing ack";ack:-100;sid:1;)"#,
    ] {
        assert!(Rule::parse(signature).is_err());
    }
    let signatures = &[
        r#"alert tcp any any -> any any (msg:"Testing ack";ack:41;sid:1;)"#,
        r#"alert tcp any any -> any any (msg:"Testing ack";ack:42;sid:2;)"#,
    ];
    let packet = |value| tcp_frame(80, 0, 0, value, 16, b"");
    assert_eq!(inspect(101, &packet(42), signatures), [2]);
    assert!(inspect(101, &packet(100), signatures).is_empty());
    assert!(inspect(101, &datagram(1, b"Hi all!"), signatures).is_empty());
}

#[test]
fn same_ip() {
    let signatures = &[
        r#"alert tcp any any -> any any (msg:"Testing sameip"; sameip; sid:1;)"#,
    ];
    let mut packet = tcp(false);
    packet[12..20].copy_from_slice(&[1, 2, 3, 4, 1, 2, 3, 4]);
    assert_eq!(inspect(101, &packet, signatures), [1]);
    packet[16..20].copy_from_slice(&[4, 3, 2, 1]);
    assert!(inspect(101, &packet, signatures).is_empty());
}

#[test]
fn md5_lookup() {
    let entries = &[
        "d80f93a93dc5f3ee945704754d6e0a36",
        "92a49985b384f0d993a36e4c2d45e206",
        "11adeaacc8c309815f7bc3e33888f281",
        "22e10a8fe02344ade0bea8836a1714af",
        "c3db2cbf02c68f073afcaee5634677bc",
        "7ed095da259638f42402fb9e74287a17",
    ];
    let list = super::parse_hash_list::<16>(&entries.join("\n"), false).unwrap();
    assert_eq!(list.hashes.len(), 6);
    for entry in entries {
        let digest = hex::decode(entry).unwrap();
        assert!(list.matches(digest.as_slice().try_into().unwrap()));
    }
    let missing = hex::decode("33333333333333333333333333333333").unwrap();
    assert!(!list.matches(missing.as_slice().try_into().unwrap()));
}

#[test]
fn sha1_lookup() {
    let entries = &[
        "447661c5de965bd4d837b50244467e37bddc184d",
        "75a9af1e34dc0bb2f7fcde9d56b2503072ac35dd",
        "53224a297bbb30631670fdcd2d295d87a1d328e9",
        "3395856ce81f2b7382dee72602f798b642f14140",
        "65559245709fe98052eb284577f1fd61c01ad20d",
        "0931fd4e05e6ea81c75f8488ecc1db9e66f22cbb",
    ];
    let list = super::parse_hash_list::<20>(&entries.join("\n"), false).unwrap();
    assert_eq!(list.hashes.len(), 6);
    for entry in entries {
        let digest = hex::decode(entry).unwrap();
        assert!(list.matches(digest.as_slice().try_into().unwrap()));
    }
    let missing = hex::decode("3333333333333333333333333333333333333333").unwrap();
    assert!(!list.matches(missing.as_slice().try_into().unwrap()));
}

#[test]
fn sha256_lookup() {
    let entries = &[
        "9c891edb5da763398969b6aaa86a5d46971bd28a455b20c2067cb512c9f9a0f8",
        "6eee51705f34b6cfc7f0c872a7949ec3e3172a908303baf5d67d03b98f70e7e3",
        "b12c7d57507286bbbe36d7acf9b34c22c96606ffd904e3c23008399a4a50c047",
        "ca496e1ddadc290050339dd75ce8830ad3028ce1556a5368874a4aec3aee114b",
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "d765e722e295969c0a5c2d90f549db8b89ab617900bf4698db41c7cdad993bb9",
    ];
    let list = super::parse_hash_list::<32>(&entries.join("\n"), false).unwrap();
    assert_eq!(list.hashes.len(), 6);
    for entry in entries {
        let digest = hex::decode(entry).unwrap();
        assert!(list.matches(digest.as_slice().try_into().unwrap()));
    }
    let missing = hex::decode("3333333333333333333333333333333333333333333333333333333333333333").unwrap();
    assert!(!list.matches(missing.as_slice().try_into().unwrap()));
}

#[test]
fn parse_etherhdr() {
    Rule::parse(r#"alert ether any any -> any any (ether.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_icmpv4hdr() {
    Rule::parse(r#"alert icmp any any -> any any (icmpv4.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_icmpv6mtu() {
    Rule::parse("alert ip any any -> any any (icmpv6.mtu:<1280; sid:1; rev:1;)").unwrap();
}

#[test]
fn parse_icmpv6hdr() {
    Rule::parse(r#"alert ip any any -> any any (icmpv6.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_igmphdr() {
    Rule::parse(r#"alert igmp any any -> any any (igmp.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_ipaddr() {
    Rule::parse(r#"alert ip any any -> any any (ip.src; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_ipv4hdr() {
    Rule::parse(r#"alert ip any any -> any any (ipv4.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_ipv6hdr() {
    Rule::parse(r#"alert ip any any -> any any (ipv6.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_tcphdr() {
    Rule::parse(r#"alert tcp any any -> any any (tcp.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn parse_udphdr() {
    Rule::parse(r#"alert udp any any -> any any (udp.hdr; content:"A"; sid:1; rev:1;)"#).unwrap();
}

#[test]
fn asn1_real_1() {
    let first = ASN1;
    let second = &[b"AA".as_slice(), &ASN1[..245], b"Susan", &ASN1[250..]].concat();
    let signatures = &[
        r#"alert ip any any -> any any (msg:"Testing id 1"; content:"Pablo"; asn1:absolute_offset 0, oversize_length 130; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 2"; content:"AA"; asn1:relative_offset 0, oversize_length 130; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 3"; content:"lalala"; asn1: oversize_length 2000; sid:3;)"#,
    ];
    let alerts = |payload: &[u8]| inspect(101, &tcp_frame(80, 0, 101, 401, 24, payload), signatures);
    assert_eq!(alerts(first), [1]);
    assert_eq!(alerts(second), [2]);
}

#[test]
fn asn1_real_2() {
    let first = ASN1;
    let second = &[b"AA".as_slice(), &ASN1[..245], b"Susan", &ASN1[250..]].concat();
    let signatures = &[
        r#"alert ip any any -> any any (msg:"Testing id 1"; content:"Pablo"; asn1:absolute_offset 0, oversize_length 140; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 2"; content:"AA"; asn1:relative_offset 0, oversize_length 140; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 3"; content:"lalala"; asn1: oversize_length 2000; sid:3;)"#,
    ];
    let alerts = |payload: &[u8]| inspect(101, &tcp_frame(80, 0, 101, 401, 24, payload), signatures);
    assert!(alerts(first).is_empty());
    assert!(alerts(second).is_empty());
}

#[test]
fn asn1_real_3() {
    let mut real = [0u8; 261];
    real[..4].copy_from_slice(&[9, 0x82, 1, 1]);
    real[4..257].fill(5);
    let first = &real;
    let second = b"AA\x03\x01\xff";
    let signatures = &[
        r#"alert ip any any -> any any (msg:"Testing id 1"; asn1:absolute_offset 0, double_overflow; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 2"; asn1:relative_offset 2, bitstring_overflow,oversize_length 140; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 3"; asn1: oversize_length 2000; sid:3;)"#,
    ];
    let alerts = |payload: &[u8]| inspect(101, &tcp_frame(80, 0, 101, 401, 24, payload), signatures);
    assert_eq!(alerts(first), [1]);
    assert_eq!(alerts(second), [2]);
}

#[test]
fn asn1_real_4() {
    let first = ASN1;
    let second = &[b"AA".as_slice(), &ASN1[..245], b"Susan", &ASN1[250..]].concat();
    let signatures = &[
        r#"alert ip any any -> any any (msg:"Testing id 1"; content:"Pablo"; asn1:absolute_offset 0, oversize_length 140; sid:1;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 2"; content:"John"; asn1:relative_offset -11, oversize_length 140; sid:2;)"#,
        r#"alert ip any any -> any any (msg:"Testing id 3"; content:"lalala"; asn1: oversize_length 2000; sid:3;)"#,
    ];
    let alerts = |payload: &[u8]| inspect(101, &tcp_frame(80, 0, 101, 401, 24, payload), signatures);
    assert!(alerts(first).is_empty());
    assert!(alerts(second).is_empty());
}
