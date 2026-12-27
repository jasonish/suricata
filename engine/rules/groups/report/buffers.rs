//! Matchers are shared by groups with the same selected signatures.
//! Registration order and per-buffer direction come from the inspection
//! engines. A buffer can have registrations for more than one parser.
use super::{analysis, Buffer, Content, Rule, SIDES};
use std::collections::{BTreeMap, BTreeSet};

const ORDER: &[&str] = &[
    "http_uri", "http_raw_uri", "http_request_line", "http_client_body", "http_response_line",
    "http_header", "http_request_header", "http_response_header", "http_header_names",
    "http_content_type", "http_connection", "http.location", "http_referer", "http.server",
    "http_protocol", "http_start", "http_raw_header", "http_method", "http_cookie",
    "http_user_agent", "http_host", "http_raw_host", "http_stat_msg", "http_stat_code",
    "dns.queries.rrname", "dns.answers.rrname", "dns.authorities.rrname", "dns.additionals.rrname",
    "dns.response.rrname", "tls.sni", "tls.cert_issuer", "tls.cert_subject", "tls.cert_serial",
    "tls.cert_fingerprint", "tls.certs", "tls.subjectaltname", "tls.alpn", "tls.random",
    "tls.random_time", "tls.random_bytes", "ja3.hash", "ja3.string", "ja3s.hash", "ja3s.string",
    "ja4.hash", "dns_query",
];

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Registration {
    name: &'static str,
    protocols: &'static [&'static str],
    sides: &'static [usize],
}

impl Registration {
    fn lookup(rule: &Rule, content: &Content) -> Option<Self> {
        use crate::{http::Buffer as Http, tls::Buffer as Tls};
        let name;
        let protocols: &'static [&str];
        let direction;
        match content.buffer {
            Buffer::Http(field) => {
                direction = field.direction();
                name = match field {
                    Http::Names => "http_header_names", Http::Start => "http_start",
                    Http::ContentType => "http_content_type", Http::Connection => "http_connection",
                    Http::Cookie => "http_cookie", Http::Protocol => "http_protocol",
                    Http::Server => "http.server", Http::Location => "http.location",
                    Http::ResponseBody | Http::Stream | Http::Message(_) | Http::Upload |
                    Http::Filename | Http::Extension | Http::Frame(_) | Http::Field(_) |
                    Http::HeaderName => return None,
                    _ => analysis::describe(field).0,
                };
                protocols = match field {
                    Http::Start | Http::RawHeaders => &["http"],
                    Http::RequestHeader | Http::ResponseHeader => &["http2", "http"],
                    _ => &["http", "http2"],
                };
            }
            Buffer::Tls(field) => {
                direction = field.direction();
                name = field.name();
                protocols = match field {
                    Tls::Ja3(..) | Tls::Ja4 => &["tls", "quic"],
                    _ => &["tls"],
                };
            }
            Buffer::Dns(field) if rule.header.dns == Some(crate::dns::Kind::Dns) => {
                direction = field.direction();
                name = field.name();
                protocols = &["dns", "doh2"];
            }
            _ => return None,
        }
        let sides: &'static [usize] = match direction {
            Some(false) => &[0], Some(true) => &[1], None if name == "tls.certs" => &[1, 0],
            None => &[0, 1],
        };
        Some(Self { name, protocols, sides })
    }

    fn report(&self, log: &mut Vec<String>, count: usize) {
        let mut emit = |side: usize, proto: &str| {
            log.push(format!("Perf: detect: AppLayer MPM \"{} {} ({proto})\": {count}", SIDES[side], self.name));
        };
        if matches!(self.name, "http_content_type" | "http_connection") {
            for &side in self.sides {
                for proto in self.protocols { emit(side, proto); }
            }
        } else {
            for proto in self.protocols {
                for &side in self.sides { emit(side, proto); }
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Group(BTreeMap<(Registration, &'static str), Vec<usize>>);

impl Group {
    pub(super) fn add(&mut self, index: usize, rule: &Rule, content: &Content) {
        let Some(registration) = Registration::lookup(rule, content) else { return };
        for &proto in registration.protocols {
            if match proto {
                "http" => rule.header.http_version == Some(2),
                "http2" => rule.header.http_version == Some(1),
                "quic" => rule.header.tls,
                _ => false,
            } { continue }
            self.0.entry((registration, proto)).or_default().push(index);
        }
    }
}

type Context = (usize, &'static str, Vec<usize>);

#[derive(Default)]
pub(super) struct Buffers(BTreeMap<Registration, BTreeSet<Context>>);

impl Buffers {
    pub(super) fn insert(&mut self, group: Group, side: usize) {
        for ((registration, proto), members) in group.0 {
            self.0.entry(registration).or_default().insert((side, proto, members));
        }
    }

    pub(super) fn report(self, log: &mut Vec<String>) {
        let mut entries: Vec<_> = self.0.into_iter().collect();
        entries.sort_by_key(|(r, _)| ORDER.iter().position(|name| *name == r.name).unwrap_or(usize::MAX));
        for (registration, contexts) in entries { registration.report(log, contexts.len()); }
    }
}
