//! Directional pattern selection for HTTP/1 and SIP. A confirmed parser
//! takes precedence over a plain pattern. A pending parser can defer a
//! TCP match until more bytes arrive. It cannot defer a datagram or EOF.
use super::{App, Protocol};
use std::sync::LazyLock;

#[cfg(test)]
mod legacy;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Confirmation { Yes, No, Pending }

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum Decision { Match(App), Pending, NoMatch }

struct Pattern {
    app: App,
    bytes: Box<[u8]>,
    offset: usize,
    depth: usize,
    nocase: bool,
    confirm: Option<fn(&[u8]) -> Confirmation>,
}

impl Pattern {
    fn new(app: App, bytes: &[u8], depth: usize) -> Self {
        Self { app, bytes: bytes.into(), offset: 0, depth, nocase: false, confirm: None }
    }

    fn matches(&self, input: &[u8]) -> bool {
        if self.nocase { input.eq_ignore_ascii_case(&self.bytes) } else { input == &*self.bytes }
    }
}

struct Group {
    // Index fully anchored patterns by their first byte. Patterns with
    // an offset or a search window use the bounded scan below.
    buckets: [Vec<usize>; 256],
    scan: Vec<usize>,
    entries: Vec<Pattern>,
}

impl Group {
    fn compile(patterns: Vec<Pattern>) -> Self {
        let entries: Vec<_> = patterns.into_iter().rev().collect();
        let mut buckets: [Vec<usize>; 256] = std::array::from_fn(|_| Vec::new());
        let mut scan = Vec::new();
        for (id, rule) in entries.iter().enumerate() {
            assert!(!rule.bytes.is_empty() && rule.offset + rule.bytes.len() <= rule.depth);
            if rule.bytes.len() == rule.depth {
                buckets[rule.bytes[0].to_ascii_uppercase() as usize].push(id);
            } else {
                scan.push(id);
            }
        }
        Self { buckets, scan, entries }
    }

    fn inspect(&self, bytes: &[u8], last: bool, sip: bool) -> Decision {
        let Some(first) = bytes.first() else { return Decision::NoMatch };
        let mut plain = None;
        let mut pending = false;
        let mut prefix = false;
        let bucket = &self.buckets[first.to_ascii_uppercase() as usize];
        for &id in bucket.iter().chain(&self.scan) {
            let rule = &self.entries[id];
            if !sip && rule.app == App::Sip { continue }
            let n = rule.bytes.len();
            if rule.depth > bytes.len() {
                let partial = bytes.get(rule.offset..).unwrap_or_default();
                prefix |= partial.len() < n && if rule.nocase {
                    rule.bytes[..partial.len()].eq_ignore_ascii_case(partial)
                } else { rule.bytes.starts_with(partial) };
                // An existing probe signature may still require a deeper
                // search window before its callback can run.
                pending |= rule.confirm.is_some() && partial.windows(n).any(|w| rule.matches(w));
                continue
            }
            let window = &bytes[rule.offset..rule.depth];
            let found = if window.len() == n { rule.matches(window) }
                else { window.windows(n).any(|w| rule.matches(w)) };
            if !found { continue }
            if let Some(confirm) = rule.confirm {
                match confirm(bytes) {
                    Confirmation::Yes => return Decision::Match(rule.app),
                    Confirmation::Pending => pending = true,
                    Confirmation::No => (),
                }
            } else if plain.is_none() {
                plain = Some(rule.app);
            }
        }
        if !last && (pending || (prefix && plain.is_none())) { Decision::Pending }
        else { plain.map_or(Decision::NoMatch, Decision::Match) }
    }
}

#[derive(Default)]
struct Builder {
    tcp: [Vec<Pattern>; 2],
    udp: [Vec<Pattern>; 2],
}

struct Patterns {
    tcp: [Group; 2],
    udp: [Group; 2],
}

impl Builder {
    fn compile(self) -> Patterns {
        Patterns { tcp: self.tcp.map(Group::compile), udp: self.udp.map(Group::compile) }
    }
}

fn sip_probe(input: &[u8]) -> Confirmation {
    match crate::sip::parser::sip_probe_protocol(input) {
        Ok(_) => Confirmation::Yes,
        Err(nom8::Err::Incomplete(_)) if input.len() <= 32 => Confirmation::Pending,
        Err(_) => Confirmation::No,
    }
}

static TEXT: LazyLock<Patterns> = LazyLock::new(|| {
    let mut registry = Builder::default();
    for method in [
        "GET", "PUT", "POST", "HEAD", "TRACE", "OPTIONS", "CONNECT", "DELETE", "PATCH",
        "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "CHECKOUT",
        "UNCHECKOUT", "CHECKIN", "UPDATE", "LABEL", "REPORT", "MKWORKSPACE", "MKACTIVITY",
        "MERGE", "INVALID", "VERSION-CONTROL", "BASELINE-CONTROL",
    ] {
        for space in [' ', '\t'] {
            let signature = format!("{method}{space}");
            let mut rule = Pattern::new(App::Http, signature.as_bytes(), signature.len());
            rule.nocase = true;
            registry.tcp[0].push(rule);
        }
    }
    for version in ["HTTP/0.9", "HTTP/1.0", "HTTP/1.1"] {
        let mut rule = Pattern::new(App::Http, version.as_bytes(), version.len());
        rule.nocase = true;
        registry.tcp[1].push(rule);
    }
    for sides in [&mut registry.tcp, &mut registry.udp] {
        for method in ["REGISTER", "INVITE", "BYE", "CANCEL", "REFER", "PRACK", "PUBLISH", "MESSAGE"] {
            sides[0].push(Pattern::new(App::Sip, method.as_bytes(), method.len()));
        }
        for method in ["ACK", "INFO", "NOTIFY", "SUBSCRIBE", "OPTIONS", "UPDATE"] {
            let mut rule = Pattern::new(App::Sip, method.as_bytes(), method.len());
            rule.confirm = Some(sip_probe);
            sides[0].push(rule);
        }
        sides[1].push(Pattern::new(App::Sip, b"SIP/2.0", 8));
    }
    registry.compile()
});

impl Patterns {
    fn lookup(&self, proto: Protocol, response: bool, data: &[u8], eof: bool, sip: bool) -> Decision {
        let group = match proto {
            Protocol::Tcp => &self.tcp,
            Protocol::Udp => &self.udp,
            _ => return Decision::NoMatch,
        };
        group[usize::from(response)].inspect(data, eof || proto == Protocol::Udp, sip)
    }
}

pub(crate) fn sip_datagram(data: &[u8], reverse: bool) -> bool {
    TEXT.lookup(Protocol::Udp, reverse, data, true, true) == Decision::Match(App::Sip)
}

pub(crate) fn tcp_side(data: &[u8], reverse: bool, sip: bool) -> Decision {
    TEXT.lookup(Protocol::Tcp, reverse, data, false, sip)
}

pub(crate) fn tcp_response(data: &[u8], sip: bool) -> Option<App> {
    match tcp_side(data, true, sip) {
        Decision::Match(app) => Some(app),
        Decision::Pending | Decision::NoMatch => None,
    }
}

pub(crate) fn text(proto: Protocol, data: &[u8], eof: bool, sip: bool) -> Decision {
    // Requests and responses can arrive first on a midstream connection.
    // The caller determines flow direction and whether to admit the match.
    let request = TEXT.lookup(proto, false, data, eof, sip);
    if matches!(request, Decision::Match(_)) { return request }
    let response = TEXT.lookup(proto, true, data, eof, sip);
    if response == Decision::NoMatch { request } else { response }
}

#[test]
fn responder_patterns_use_direction_and_protocol_settings() {
    assert_eq!(tcp_response(b"HTTP/1.1 200 OK", false), Some(App::Http));
    assert_eq!(tcp_response(b"http/1.0 200 OK", true), Some(App::Http));
    assert_eq!(tcp_response(b"HTTP/1.", true), None);
    assert_eq!(tcp_response(b"GET / HTTP/1.1", true), None);
    assert_eq!(tcp_response(b"SIP/2.0 200 OK", true), Some(App::Sip));
    assert_eq!(tcp_response(b"SIP/2.0 200 OK", false), None);
}
