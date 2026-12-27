//! Packet header fields shared by packet and fragment inspection.
use crate::{decode::{word, Packet, Protocol}, detect::fragbits::detect_ipv4_fragbits,
    uint::{detect_match_uint, detect_parse_uint, detect_parse_unquote_uint, DetectUintData}};
use anyhow::{bail, ensure, Context, Result};

pub(super) const OPTIONS: &[(&str, Option<u8>)] = &[
    ("any", None), ("eol", Some(0)), ("nop", Some(1)), ("rr", Some(7)),
    ("qs", Some(25)), ("ts", Some(68)), ("sec", Some(130)), ("lsrr", Some(131)), ("esec", Some(133)),
    ("cipso", Some(134)), ("satid", Some(136)), ("ssrr", Some(137)), ("rtralt", Some(148)),
];

pub(super) enum Field {
    Checksum { name: &'static str, ipv6: bool, proto: Option<Protocol>, valid: bool },
    SameIp,
    Id(DetectUintData<u16>),
    Tos(u8, bool),
    Bits(DetectUintData<u16>),
    Offset(DetectUintData<u16>),
    Mtu(DetectUintData<u32>),
}

// IPv6 records the fragment offset in bytes. IPv4 uses eight-byte units.
fn ipv6_offset(ip: &[u8]) -> Option<u16> {
    let mut next = *ip.get(6)?;
    let mut data = ip.get(40..)?;
    while let Some(h) = data.get(..8) {
        let len = match next {
            44 => return Some(word(&h[2..]) & 0xfff8),
            51 => (usize::from(h[1]) + 2) * 4,
            0 | 43 | 60 => (usize::from(h[1]) + 1) * 8,
            _ => break,
        };
        data = data.get(len..)?;
        next = h[0];
    }
    None
}

impl Field {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Checksum { name, .. } => name,
            Self::SameIp => "sameip",
            Self::Id(_) => "id",
            Self::Tos(..) => "tos",
            Self::Bits(_) => "fragbits",
            Self::Offset(_) => "fragoffset",
            Self::Mtu(_) => "icmpv6.mtu",
        }
    }

    pub fn parse(key: &str, value: &str) -> Result<Self> {
        Ok(match key {
            "id" => Self::Id(detect_parse_unquote_uint(value).ok().context("invalid IP ID")?.1),
            "tos" => {
                let n = value.strip_prefix('!').unwrap_or(value).trim_start();
                let tos = match n.strip_prefix(['x', 'X']) {
                    Some(hex) if hex.len() <= 2 && hex.bytes().all(|c| c.is_ascii_hexdigit()) =>
                        u8::from_str_radix(hex, 16)?,
                    _ if n.len() <= 3 && n.bytes().all(|c| c.is_ascii_digit()) => n.parse()?,
                    _ => bail!("invalid IPv4 TOS"),
                };
                Self::Tos(tos, value.starts_with('!'))
            }
            "fragbits" => Self::Bits(detect_ipv4_fragbits(value).context("invalid IPv4 fragment flags")?),
            "fragoffset" => Self::Offset(detect_parse_uint(value).ok().context("invalid fragment offset")?.1),
            "icmpv6.mtu" => Self::Mtu(detect_parse_uint(value).ok().context("invalid ICMPv6 MTU")?.1),
            _ => {
                let (name, ipv6, proto) = match key {
                    "ipv4-csum" => ("ipv4-csum", false, None),
                    "tcpv4-csum" => ("tcpv4-csum", false, Some(Protocol::Tcp)),
                    "tcpv6-csum" => ("tcpv6-csum", true, Some(Protocol::Tcp)),
                    "udpv4-csum" => ("udpv4-csum", false, Some(Protocol::Udp)),
                    "udpv6-csum" => ("udpv6-csum", true, Some(Protocol::Udp)),
                    "icmpv4-csum" => ("icmpv4-csum", false, Some(Protocol::Icmp)),
                    "icmpv6-csum" => ("icmpv6-csum", true, Some(Protocol::Icmp6)),
                    "igmp-csum" => ("igmp-csum", false, Some(Protocol::Igmp)),
                    _ => bail!("unknown IP field {key}"),
                };
                let value = value.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(value);
                let valid = value.eq_ignore_ascii_case("valid");
                ensure!(valid || value.eq_ignore_ascii_case("invalid"), "expected valid or invalid checksum");
                Self::Checksum { name, ipv6, proto, valid }
            }
        })
    }

    pub fn matches(&self, p: &Packet) -> bool {
        let v4 = p.src.is_ipv4() && p.ip_header.len() >= 20;
        match self {
            Self::Checksum { ipv6, proto, valid, .. } => {
                if p.src.is_ipv6() != *ipv6 { return false }
                match proto {
                    None => v4 && (p.ignore_checksum || p.ipv4_checksum()) == *valid,
                    Some(proto) if p.proto == *proto && !p.header.is_empty() => {
                        // A zero UDPv4 checksum means the sender omitted it.
                        if *proto == Protocol::Udp && v4 && p.header.get(6..8) == Some(&[0, 0]) {
                            return false;
                        }
                        (p.ignore_checksum || p.transport_checksum()) == *valid
                    }
                    Some(_) => false,
                }
            }
            Self::SameIp => p.src == p.dst,
            Self::Id(n) => v4 && detect_match_uint(n, word(&p.ip_header[4..])),
            Self::Tos(n, negated) => v4 && (p.ip_header[1] == *n) != *negated,
            Self::Bits(n) => v4 && detect_match_uint(n, word(&p.ip_header[6..])),
            Self::Offset(n) if v4 => detect_match_uint(n, word(&p.ip_header[6..]) & 0x1fff),
            Self::Offset(n) => p.src.is_ipv6() && ipv6_offset(p.ip_header).is_some_and(|v| detect_match_uint(n, v)),
            Self::Mtu(n) => p.proto == Protocol::Icmp6 && p.header.starts_with(&[2, 0]) &&
                p.header.get(4..8).is_some_and(|v| detect_match_uint(n, u32::from_be_bytes(v.try_into().unwrap()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Rule;

    fn rule(key: &str) -> Result<Rule> {
        Rule::parse(&format!("alert ip any any -> any any ({key}; sid:1;)"))
    }

    fn matches(key: &str, p: &Packet) -> bool {
        rule(key).unwrap().matches(p, None, None)
    }

    #[test]
    fn ipv4_id_tos_flags_and_family() {
        let data = [0x45, 0xab, 0, 28, 0x12, 0x34, 0x40, 0, 64, 17, 0, 0,
                    192, 0, 2, 1, 192, 0, 2, 1, 0, 53, 0, 53, 0, 8, 0, 0];
        let p = Packet::decode(228, &data, false).unwrap();
        for key in ["sameip", "id:4660", "id:\"4660\"", "id:4600<>5000", "fragbits:D",
                "fragbits:!M", "fragoffset:0", "l3_proto:IP4", "tos:xab", "tos:!0", "tos:171"] {
            assert!(matches(key, &p), "{key}");
        }
        for key in ["fragbits:M", "fragoffset:>0", "id:0", "l3_proto:ipv6", "tos:!XAB"] {
            assert!(!matches(key, &p), "{key}");
        }
        for key in ["l3_proto:ip", "id:65536", "fragbits:G", "tos:256", "tos:X200", "tos:0x12",
                    "icmpv6.mtu:4294967296", "sameip:1", "udpv6-csum:bad"] {
            assert!(rule(key).is_err(), "{key}");
        }
    }

    #[test]
    fn checksum_capture_override_and_omitted_udp() {
        let mut data = [0x45, 0, 0, 28, 0, 1, 0, 0, 64, 1, 0xf7, 0x89,
                        192, 168, 1, 5, 192, 168, 1, 1, 8, 0, 0xa2, 0xea, 0x55, 0x15, 0, 0];
        let p = Packet::decode(228, &data, true).unwrap();
        assert!(matches("icmpv4-csum:VALID; ipv4-csum:valid", &p));
        assert!(!matches("icmpv6-csum:invalid", &p));
        data[4] += 1;
        data[27] += 1;
        let mut p = Packet::decode(228, &data, false).unwrap();
        assert!(matches("ipv4-csum:invalid; icmpv4-csum:invalid", &p));
        p.ignore_checksum = true;
        assert!(matches("ipv4-csum:valid; icmpv4-csum:valid", &p));
        data[9] = 17;
        data[24..].copy_from_slice(&[0, 8, 0, 0]);
        let mut p = Packet::decode(228, &data, false).unwrap();
        for ignore in [false, true] {
            p.ignore_checksum = ignore;
            assert!(!matches("udpv4-csum:valid", &p));
            assert!(!matches("udpv4-csum:invalid", &p));
        }
    }

    #[test]
    fn packet_too_big_requires_type_and_code() {
        let mut data = [0; 48];
        data[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, 8, 58, 64]);
        data[40..].copy_from_slice(&[2, 0, 0, 0, 0, 0, 5, 0]);
        let p = Packet::decode(229, &data, false).unwrap();
        let hdr = Rule::parse("alert icmpv6 any any -> any any (icmpv6.hdr; content:\"|02 00|\"; startswith; sid:1;)").unwrap();
        assert!(hdr.matches(&p, None, None));
        assert!(matches("icmpv6.mtu:1280", &p));
        assert!(!matches("icmpv6.mtu:<1280", &p));
        assert!(!matches("fragoffset:0", &p));
        for (kind, code) in [(2, 1), (128, 0)] {
            data[40..42].copy_from_slice(&[kind, code]);
            assert!(!matches("icmpv6.mtu:1280", &Packet::decode(229, &data, false).unwrap()));
        }
    }

    #[test]
    fn fragment_has_ip_fields_without_transport_header() {
        let v4 = [0x45, 0, 0, 28, 0, 1, 0x20, 1, 64, 6, 0, 0,
                  192, 0, 2, 1, 192, 0, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0];
        let p = crate::fragment::Piece::parse(228, &v4).unwrap().packet(false);
        // Exact mode compares the full offset word. The plus modifier
        // checks just the requested bits.
        assert!(matches("fragoffset:1; fragbits:+M; ip_proto:6", &p));
        assert!(!matches("fragbits:M", &p));
        let tcp = Rule::parse("alert tcp any any -> any any (tcp.flags:S; sid:1;)").unwrap();
        assert!(!tcp.matches(&p, None, None));
        assert!(!matches("tcpv4-csum:invalid", &p));
        let mut v6 = [0; 64];
        v6[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, 24, 0, 64]);
        v6[40] = 44;
        v6[48..52].copy_from_slice(&[6, 0, 0, 9]);
        let p = crate::fragment::Piece::parse(229, &v6).unwrap().packet(false);
        assert!(matches("fragoffset:8; ip_proto:44", &p));
        assert!(!matches("fragbits:!D", &p));
    }
}
