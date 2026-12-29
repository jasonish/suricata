//! Resolve a frame selector before compiling its sticky buffer. A qualified
//! selector on a transport rule narrows the parser, retaining the transport.
use super::*;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Selector {
    pub protocol: &'static str,
    pub kind: &'static str,
}

pub(super) fn bind(parsed: &mut Header, name: &str, header: &str, options: &str,
                   vars: &BTreeMap<String, String>) -> Result<Option<Selector>> {
    let Some(value) = rule_options(options).find_map(|option| {
        let (keyword, arg) = option.split_once(':')?;
        keyword.trim().eq_ignore_ascii_case("frame").then_some(arg.trim())
    }) else { return Ok(None) };
    let (_, endpoints) = header.trim_start().split_once(char::is_whitespace).context("missing endpoints")?;
    // A qualified selector can supply the application for an IP rule.
    // Use the application header's normal buffer setup, retaining the
    // original address family even when the selector needs a TCP stream.
    let family = parsed.ipv6;
    let mut name = name;
    if let Some((app, kind)) = value.split_once('.') {
        let key = if app == "http1" { "http" } else { app };
        if crate::inventory::frame_types(key).contains(&kind) {
            ensure!(!matches!(name, "icmp" | "icmpv4" | "icmpv6" | "igmp" | "sctp" | "tcp-pkt"),
                "frame requires TCP or UDP");
            if name == "udp" {
                ensure!(kind != "stream" && key != "dcerpc" &&
                    crate::inventory::registered(vars, key)?[0] == crate::config::ParserMode::Parse,
                    "unknown frame '{kind}' for protocol '{app}'");
            }
            if matches!(name, "ip" | "ip4" | "ip6" | "ipv4" | "ipv6") {
                name = app;
                *parsed = Header::parse(&format!("{name} {endpoints}"), vars)?;
            } else if name == "tcp-stream" {
                name = "tcp";
                *parsed = Header::parse(&format!("tcp {endpoints}"), vars)?;
            }
        }
    }
    let selector = resolve(parsed, name, endpoints, value, vars)?;
    parsed.ipv6 = family;
    Ok(selector)
}

fn resolve(parsed: &mut Header, name: &str, endpoints: &str, value: &str,
           vars: &BTreeMap<String, String>) -> Result<Option<Selector>> {
    let transport = matches!(name, "tcp" | "udp");
    let (proto, kind) = value.split_once('.').filter(|(p, _)|
        !crate::inventory::frame_types(p).is_empty()).unwrap_or((name, value));
    let Some(protocol) = crate::inventory::frame_protocol(proto) else { return Ok(None) };
    if !transport && proto != name { return Ok(None) }
    let Some(&kind) = crate::inventory::frame_types(proto).iter().find(|&&s| s == kind)
        else { return Ok(None) };
    let wire = parsed.proto;
    if kind == "stream" && (crate::inventory::frame_types(protocol) == ["stream"] ||
            matches!(protocol, "ssh" | "imap" | "dcerpc" | "dns" | "llmnr" |
            "enip" | "sip" | "rfb" | "mqtt" | "websocket" | "ldap" | "doh2" | "http2" | "telnet" | "nfs" | "smb")) {
        let app = if protocol == "ftp-data" { "ftp" } else { protocol };
        ensure!(crate::config::transports(vars, app)?.iter().any(|m| m.enabled()),
            "protocol {protocol} is disabled");
        ensure!(wire != Some(Protocol::Udp) && (transport || !matches!(protocol,
            "dnp3" | "ntp" | "tftp" | "ike" | "quic" | "dhcp" | "snmp" | "bittorrent-dht")),
            "stream frames require TCP");
        *parsed = Header::parse(&format!("tcp {endpoints}"), vars)?;
        return Ok(Some(Selector { protocol, kind }))
    }
    if protocol == "ldap" && kind == "pdu" {
        if !transport { *parsed = Header::parse(&format!("ip {endpoints}"), vars)?; }
        return Ok(Some(Selector { protocol, kind }))
    }
    if transport && matches!(protocol, "smtp" | "ssh" | "dcerpc" | "enip" | "sip" | "rfb" |
            "mqtt" | "http2" | "doh2" | "nfs") {
        let mut app = Header::parse(&format!("{protocol} {endpoints}"), vars)?;
        ensure!(app.proto.is_none_or(|p| Some(p) == wire) &&
            !(protocol == "dcerpc" && wire == Some(Protocol::Udp)), "frame transport mismatch");
        app.proto = wire;
        *parsed = app;
    }
    Ok(None)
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
    pub(crate) fn inspects_frame(&self, protocol: &str, kind: &str) -> bool {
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
