//! Resolve a frame selector before compiling its sticky buffer. A qualified
//! selector on a transport rule narrows the parser, retaining the transport.
use super::*;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Selector {
    pub protocol: &'static str,
    pub kind: &'static str,
}

// Frame admission and frame inspection use different protocol checks.
// A positive pattern is nominated only by its registered parser. Rules
// without one may inspect a compatible flow's already enabled frame at
// the same numeric type. They must never enable those extra frames.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Related {
    protocols: u8,
    index: u8,
}

impl Related {
    const HTTP1: u8 = 1;
    const HTTP2: u8 = 2;
    const DOH2: u8 = 4;
    const DNS: u8 = 8;
    const DCERPC: u8 = 16;
    const SMB: u8 = 32;

    fn bit(protocol: &str) -> u8 {
        match protocol {
            "http" => Self::HTTP1,
            "http2" => Self::HTTP2,
            "doh2" => Self::DOH2,
            "dns" => Self::DNS,
            "dcerpc" => Self::DCERPC,
            "smb" => Self::SMB,
            _ => 0,
        }
    }

    fn new(header: &str, app: &str, kind: &str) -> Self {
        let protocols = match header {
            "http" => Self::HTTP1 | Self::HTTP2,
            "http2" => Self::HTTP2 | Self::DOH2,
            "dns" => Self::DNS | Self::DOH2,
            "doh2" => Self::DNS | Self::HTTP2 | Self::DOH2,
            "dcerpc" => Self::DCERPC | Self::SMB,
            _ => return Self::default(),
        };
        // These catalogs follow the parser enum order after the common
        // stream slot. Generic http.stream has no parser of its own.
        let key = if app == "http1" { "http" } else { app };
        let primary = if app == "http" { 0 } else { Self::bit(key) };
        let Some(index) = crate::inventory::frame_types(key).iter().position(|&s| s == kind)
            else { return Self::default() };
        Self { protocols: protocols & !primary, index: index as u8 }
    }

    pub(super) fn kind(self, protocol: &str) -> Option<&'static str> {
        if self.protocols == 0 || self.protocols & Self::bit(protocol) == 0 { return None }
        crate::inventory::frame_types(protocol).get(usize::from(self.index)).copied()
    }
}

pub(super) fn bind(parsed: &mut Header, name: &str, header: &str, options: &str,
                   vars: &BTreeMap<String, String>) -> Result<(Option<Selector>, Related)> {
    let Some(value) = rule_options(options).find_map(|option| {
        let (keyword, arg) = option.split_once(':')?;
        keyword.trim().eq_ignore_ascii_case("frame").then_some(arg.trim())
    }) else { return Ok((None, Related::default())) };
    // An application can be known through a carrier even if its own
    // parser is disabled. A named frame requires a registered parser on
    // a transport available to this rule. The built-in TCP stream exists
    // even if only detection is enabled for that application.
    let ip = matches!(name, "ip" | "ip4" | "ip6" | "ipv4" | "ipv6");
    let transport = matches!(name, "tcp" | "tcp-stream" | "udp");
    let qualified = value.split_once('.').filter(|(app, _)|
        *app == "http1" || crate::inventory::frame_protocol(app).is_some());
    ensure!(qualified.is_some() || !(transport || ip), "frame requires an application protocol");
    let (app, kind) = qualified.unwrap_or((name, value));
    let key = if app == "http1" { "http" } else { app };
    let Some(protocol) = crate::inventory::frame_protocol(key) else { return Ok((None, Related::default())) };
    let Some(&kind) = crate::inventory::frame_types(key).iter().find(|&&s| s == kind)
        else { return Ok((None, Related::default())) };
    ensure!(!matches!(name, "icmp" | "icmpv4" | "icmpv6" | "igmp" | "sctp" | "tcp-pkt"),
        "frame requires TCP or UDP");
    if !ip && !transport && app != name && !matches!((name, app),
            ("http", "http1" | "http2") | ("dcerpc", "smb") | ("dns" | "http2", "doh2") |
            ("doh2", "http" | "http2" | "dns")) {
        bail!("frame '{value}' protocol mismatch with rule protocol '{name}'")
    }
    let modes = crate::inventory::registered(vars, key)?;
    let available = if kind == "stream" {
        name != "udp" && (modes[1].enabled() || ((ip || transport) && modes[0].enabled()))
    } else {
        use crate::config::ParserMode;
        ensure!(app != "http", "HTTP frames require a version");
        (parsed.proto != Some(Protocol::Udp) && modes[1] == ParserMode::Parse) ||
            (parsed.proto != Some(Protocol::Tcp) && key != "dcerpc" && modes[0] == ParserMode::Parse)
    };
    ensure!(available, "unknown frame '{kind}' for protocol '{app}'");
    let (_, endpoints) = header.trim_start().split_once(char::is_whitespace).context("missing endpoints")?;
    let family = parsed.ipv6;
    let wire = parsed.proto;
    let compatible = !ip && !transport && name != app;
    let selector = if kind == "stream" && !matches!(app, "tls" | "smtp" | "http1") {
        *parsed = Header::parse(&format!("tcp {endpoints}"), vars)?;
        Some(Selector { protocol, kind })
    } else if protocol == "ldap" && kind == "pdu" {
        if !transport { *parsed = Header::parse(&format!("ip {endpoints}"), vars)?; }
        Some(Selector { protocol, kind })
    } else {
        // A qualified IP selector supplies the normal application
        // header. Keep explicit transport and address family constraints.
        if ip || compatible || (transport && matches!(protocol, "smtp" | "ssh" | "dcerpc" | "enip" |
                "sip" | "rfb" | "mqtt" | "http2" | "doh2" | "nfs")) {
            let mut selected = Header::parse(&format!("{app} {endpoints}"), vars)?;
            if transport || compatible { selected.proto = wire; }
            *parsed = selected;
        } else if name == "tcp-stream" {
            *parsed = Header::parse(&format!("tcp {endpoints}"), vars)?;
        }
        None
    };
    parsed.ipv6 = family;
    let rule_app = if ip || transport { app } else { name };
    Ok((selector, Related::new(rule_app, app, kind)))
}

impl Buffer {
    pub(super) fn is_frame(self) -> bool {
        match self {
            Self::Smb(name) => name.contains('.'),
            Self::Sip(name) | Self::Mqtt(name) => name.starts_with("frame:"),
            Self::Websocket(part) => part != crate::websocket::Part::Payload,
            Self::Telnet(_) | Self::DceFrame(_) | Self::Imap("pdu") | Self::RfbFrame => true,
            _ => false,
        }
    }
}

impl Rule {
    pub(crate) fn related_frame(&self, protocol: &str) -> Option<&'static str> {
        self.related.kind(protocol)
    }

    pub(crate) fn dns_pdu(&self) -> bool {
        self.dns_frame || self.related.kind("dns") == Some("pdu")
    }

    pub(crate) fn h2_section(&self, doh2: bool) -> Option<crate::http2::Section> {
        use crate::http2::Section;
        if self.header.doh2 == doh2 && self.frame.is_some() { return self.frame }
        match self.related.kind(if doh2 { "doh2" } else { "http2" })? {
            "hdr" => Some(Section::Header),
            "data" => Some(Section::Data),
            "pdu" => Some(Section::Pdu),
            _ => None,
        }
    }

    pub(crate) fn inspects_frame(&self, protocol: &str, kind: &str) -> bool {
        if self.related.kind(protocol) == Some(kind) { return true }
        if protocol == "smtp" { return self.smtp_frame == Some(kind) }
        if protocol == "tls" { return self.tls_frame == Some(kind) }
        if protocol == "http" { return kind == "stream" && self.http_stream_buffer() }
        self.frame_filter.is_some_and(|s| s.kind == kind && s.protocol == protocol)
    }

    pub(crate) fn stream_frame(&self) -> Option<&'static str> {
        if self.smtp_frame == Some("stream") { return Some("smtp") }
        if self.tls_frame == Some("stream") { return Some("tls") }
        if self.header.http && self.http_stream_buffer() { return Some("http") }
        self.frame_filter.filter(|s| s.kind == "stream").map(|s| s.protocol)
    }

    pub(crate) fn matches_frame(&self, flow: &crate::flow::Flow, reverse: bool, data: &[u8]) -> bool {
        self.matches_frame_window(flow, reverse, data, 0)
    }

    pub(crate) fn matches_frame_window(&self, flow: &crate::flow::Flow, reverse: bool, data: &[u8],
            offset: usize) -> bool {
        let decoded;
        let data = if self.smtp_base64 {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let Ok(bytes) = STANDARD.decode(data.trim_ascii_end()) else { return false };
            decoded = bytes;
            decoded.as_slice()
        } else { data };
        let mut values = ByteValues::default();
        self.header.flow_matches(flow, reverse) && self.matches_variables(flow) &&
            self.conditions.iter().all(|c| match c {
                // An open stream has no declared length. The frame
                // engine applies endswith and negation to the current
                // inspection buffer. Only its first window can start at 0.
                Condition::Content(content) => (!content.start || offset == 0) &&
                    content.matches_at(data, offset, &mut values),
                Condition::FrameSize(_, size) => size.matches(offset as u64 + data.len() as u64),
                Condition::BufferSize(crate::http::Buffer::Frame(_), size, ..) =>
                    size.matches(offset as u64 + data.len() as u64),
                Condition::BufferSize(crate::http::Buffer::Message(_) | crate::http::Buffer::Stream, size, transforms, _) =>
                    size.matches(transforms.apply_with_values(data, &values).len() as u64),
                Condition::Reverse(side) => *side == reverse,
                Condition::Established(want) => *want == flow.established(),
                _ => false,
            })
    }

    pub(crate) fn matches_http_regions(&self, flow: &crate::flow::Flow, reverse: bool,
            frame: &suricata_htp::native::Frame, offset: usize) -> bool {
        let mut values = ByteValues::default();
        self.header.flow_matches(flow, reverse) && self.matches_variables(flow) &&
            self.conditions.iter().all(|c| match c {
                Condition::Content(content) => content.matches_frame_from(frame, offset, &mut values),
                Condition::FrameSize(_, size) => size.matches(frame.data.len() as u64),
                Condition::BufferSize(crate::http::Buffer::Message(_), size, transforms, _) => {
                    let mut start = offset;
                    frame.gaps.iter().map(|&(end, _)| end).chain([frame.data.len()]).any(|end| {
                        let data = frame.data.get(start..end);
                        start = start.max(end);
                        data.is_some_and(|bytes| !bytes.is_empty() &&
                            size.matches(transforms.apply_with_values(bytes, &values).len() as u64))
                    })
                }
                Condition::Reverse(side) => *side == reverse,
                Condition::Established(want) => *want == flow.established(),
                _ => false,
            })
    }

    // The frame prefilter runs separately on each contiguous TCP region.
    // Retain its first-hit ordering when a second region nominates the
    // same rule again. Full content inspection still decides the match.
    pub(crate) fn frame_candidate_end(&self, data: &[u8]) -> Option<usize> {
        let c = prefilter::pattern(self)?;
        if c.negative || !c.transforms.is_empty() || c.modifiers.is_some() { return None }
        let end = c.depth.map_or(data.len(), |n| c.offset.saturating_add(n).min(data.len()));
        let window = data.get(c.offset..end)?;
        spm::search(window, &c.bytes, c.nocase, c.shifts.as_deref()).next()
            .map(|start| c.offset + start + c.bytes.len())
    }

    pub(super) fn validate_frame(&self) -> Result<()> {
        ensure!(self.frame_filter.is_none() || (self.header.protocols.is_empty() &&
            self.script.is_none() && self.app_phase.is_none() &&
            self.conditions.iter().all(|c| matches!(c, Condition::Reverse(_) | Condition::Established(_) |
                Condition::FrameSize(..) | Condition::Content(Content { buffer: Buffer::Payload, .. })))),
            "incompatible frame conditions");
        Ok(())
    }
}
