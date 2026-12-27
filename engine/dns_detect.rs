use crate::dns::{DNSMessage, DNSRData};
use crate::dns::{DNSEvent, DNSRcode, DNSRecordType};
use crate::uint::{detect_match_uint, detect_parse_array_uint_enum, detect_parse_uint,
    detect_parse_uint_enum, detect_uint_match_at_index, DetectUintArrayData, DetectUintData};
use anyhow::{bail, Context, Result};

#[derive(Clone, Copy, PartialEq)]
pub enum Buffer {
    Query, QueryName, AnswerName, Queries, Answers, Authorities, Additionals, Response, MdnsResponse,
}

impl Buffer {
    pub fn parse(s: &str) -> Option<(crate::dns::Kind, Self)> {
        let (prefix, suffix) = s.split_once('.').unwrap_or(("dns", s));
        let kind = crate::dns::Kind::parse(prefix)?;
        Some((kind, match suffix {
            "query" | "dns_query" if kind == crate::dns::Kind::Dns => Self::Query,
            "query.name" if kind == crate::dns::Kind::Dns => Self::QueryName,
            "answer.name" if kind == crate::dns::Kind::Dns => Self::AnswerName,
            "queries.rrname" => Self::Queries,
            "answers.rrname" => Self::Answers,
            "authorities.rrname" => Self::Authorities,
            "additionals.rrname" => Self::Additionals,
            "response.rrname" if kind == crate::dns::Kind::Mdns => Self::MdnsResponse,
            "response.rrname" => Self::Response,
            _ => return None,
        }))
    }

    pub fn direction(self) -> Option<bool> {
        match self {
            // mDNS uses the to-server direction for responses as well.
            Self::Query | Self::MdnsResponse => Some(false),
            Self::Response => Some(true),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Query => "dns_query",
            Self::QueryName => "dns.query.name",
            Self::AnswerName => "dns.answer.name",
            Self::Queries => "dns.queries.rrname",
            Self::Answers => "dns.answers.rrname",
            Self::Authorities => "dns.authorities.rrname",
            Self::Additionals => "dns.additionals.rrname",
            Self::Response | Self::MdnsResponse => "dns.response.rrname",
        }
    }

    pub fn matches(self, msg: &DNSMessage, mut test: impl FnMut(&[u8]) -> bool) -> bool {
        let response = msg.header.flags & 0x8000 != 0;
        let mut queries = || msg.queries.iter().any(|q| test(&q.name.value));
        match self {
            Self::Query => !response && queries(),
            Self::Queries | Self::QueryName => queries(),
            Self::Answers | Self::AnswerName => msg.answers.iter().any(|r| test(&r.name.value)),
            Self::Authorities => msg.authorities.iter().any(|r| test(&r.name.value)),
            Self::Additionals => response && msg.additionals.iter()
                .take_while(|r| !r.name.value.is_empty()).any(|r| test(&r.name.value)),
            Self::Response | Self::MdnsResponse => response && (queries() ||
                msg.answers.iter().chain(&msg.authorities).chain(&msg.additionals).any(|r| {
                    test(&r.name.value) || match &r.data {
                        DNSRData::CNAME(n) | DNSRData::PTR(n) | DNSRData::MX(n) | DNSRData::NS(n) =>
                            test(&n.value),
                        DNSRData::SOA(s) => test(&s.mname.value) || test(&s.rname.value),
                        DNSRData::SRV(s) => test(&s.target.value),
                        _ => false,
                    }
                })),
        }
    }
}

pub enum Field {
    Rcode(DetectUintData<u16>),
    Opcode(DetectUintData<u8>),
    Rrtype(DetectUintArrayData<u16>),
    Event(DNSEvent),
}

impl Field {
    pub fn parse(name: &str, value: &str) -> Result<Self> {
        Ok(match name {
            "dns.rcode" => Self::Rcode(detect_parse_uint_enum::<u16, DNSRcode>(value)
                .context("invalid DNS response code")?),
            "dns.opcode" => Self::Opcode(detect_parse_uint(value).ok().context("invalid DNS opcode")?.1),
            "dns.rrtype" => Self::Rrtype(detect_parse_array_uint_enum::<u16, DNSRecordType>(value)
                .context("invalid DNS record type")?),
            "app-layer-event" => {
                let name = value.split_once('.').map_or("", |(_, event)| event);
                Self::Event(DNSEvent::from_string(name).with_context(|| format!("unknown DNS event {value}"))?)
            }
            _ => bail!("unsupported DNS field {name}:{value}"),
        })
    }

    pub fn matches(&self, message: &crate::dns::Message) -> bool {
        let flags = message.header.flags;
        match self {
            Self::Rcode(c) => detect_match_uint(c, flags & 15),
            Self::Opcode(c) => detect_match_uint(c, ((flags >> 11) & 15) as u8),
            Self::Event(event) => message.events.contains(&event.as_str()),
            Self::Rrtype(c) if flags & 0x8000 != 0 =>
                detect_uint_match_at_index(&message.answers, c, |rr| Some(rr.rrtype), true) == 1,
            Self::Rrtype(c) =>
                detect_uint_match_at_index(&message.queries, c, |rr| Some(rr.rrtype), true) == 1,
        }
    }
}

include!("../rust/src/dns/detect_tests.rs");

#[cfg(test)]
mod fields {
    use super::*;

    #[test]
    fn named_values_and_indexed_questions() {
        let msg = crate::dns::parse(&[0,1,0,0,0,2,0,0,0,0,0,0, 0,0,1,0,1, 0,0,28,0,1], false).unwrap();
        for arg in ["a,0", "AAAA,-1", "AAAA,any", "AAAA,nb 1"] {
            assert!(Field::parse("dns.rrtype", arg).unwrap().matches(&msg), "{arg}");
        }
        assert!(!Field::parse("dns.rrtype", "AAAA,0").unwrap().matches(&msg));
        let reply = crate::dns::parse(&[0,1,128,3,0,0,0,0,0,0,0,0], true).unwrap();
        assert!(Field::parse("dns.rcode", "NxDomain").unwrap().matches(&reply));
        assert!(Field::parse("dns.rcode", "123").is_ok());
        assert!(Field::parse("dns.opcode", "256").is_err());
        assert!(Field::parse("dns.rrtype", "invalid").is_err());
    }
}
