//! Human-readable rule diagnostics. The reference counts matches on the
//! static payload list separately from dynamically registered buffers.
use super::{buffers, fast_text, pattern, Buffer, Condition, Config, Content, Protocol, Rule, Value};
use std::io::{self, Write};

#[derive(Default)]
struct Payload {
    contents: usize,
    regexes: usize,
    bounded: bool,
}

impl Payload {
    fn inspect(rule: &Rule) -> Self {
        let mut counts = Self::default();
        if rule.dns_frame { return counts }
        for test in &rule.conditions {
            let Condition::Content(first) = test else { continue };
            for c in std::iter::once(first).chain(&first.following) {
                if !matches!(c.buffer, Buffer::Payload) ||
                        c.modifiers.as_ref().is_some_and(|m| m.operation.is_some()) { continue }
                if c.pattern.is_some() || c.literal_pcre {
                    counts.regexes += 1;
                } else {
                    counts.contents += 1;
                    counts.bounded |= c.offset_set || c.depth.is_some() || c.start;
                }
            }
        }
        counts
    }

    fn any(&self) -> bool { self.contents != 0 || self.regexes != 0 }
}

pub(in crate::rules) fn prefilter(rule: &Rule, selected: Option<&Content>) -> Option<&'static str> {
    if selected.is_some_and(|c| c.explicit_prefilter) { return Some("content") }
    if let Some(filter) = super::Keyword::select(rule, selected) { return Some(filter.name()) }
    rule.conditions.iter().find_map(|test| match test {
        Condition::Elephant(_, true) => Some("flow.elephant"),
        _ => None,
    })
}

fn kind(row: &Value) -> &'static str {
    match row["type"].as_str() {
        Some("ip_only") => "ip only",
        Some("like_ip_only") => "like ip only",
        Some("pd_only") => "PD only",
        Some("de_only") => "DE only",
        Some("stream") => "stream inspecting",
        Some("pkt_stream") => "packet and stream inspecting",
        Some("app_layer") => "app-layer inspecting",
        Some("app_tx") => "App-layer TX inspecting",
        _ => "packet inspecting",
    }
}

// The offset/depth diagnostic uses the registration number, including
// the reserved slots for protocols with no active parser.
fn proto_id(name: &str) -> usize {
    ["unknown", "failed", "http", "ftp", "smtp", "tls", "ssh", "imap", "jabber", "smb",
        "dcerpc", "irc", "dns", "modbus", "enip", "dnp3", "nfs", "ntp", "ftp-data", "tftp",
        "ike", "krb5", "quic", "dhcp", "sip", "rfb", "mqtt", "pgsql", "telnet", "websocket",
        "ldap", "doh2", "template", "rdp", "http2", "bittorrent-dht", "pop3", "mdns", "llmnr",
        "http_any", "snmp"].iter().position(|p| *p == name).unwrap_or_default()
}

pub(super) fn write(rule: &Rule, row: &Value, config: &Config, warnings_only: bool,
        out: &mut impl Write) -> io::Result<()> {
    let flags = |name: &str| row["flags"].as_array().is_some_and(|v| v.iter().any(|flag| flag == name));
    let (packet, stream) = (flags("need_packet"), flags("need_stream"));
    let (to_server, to_client) = (flags("toserver"), flags("toclient"));
    let app = row["app_proto"].as_str().unwrap_or("unknown");
    let payload = Payload::inspect(rule);
    let selected = pattern(rule);
    let flow = rule.header.flow.required();
    let checks = payload.any() || rule.vars.reads_flow();
    let source = rule.source.as_deref().unwrap_or_default();
    let proto = source.split_ascii_whitespace().nth(1).unwrap_or_default().to_ascii_lowercase();
    let tcp = rule.header.proto == Some(Protocol::Tcp) ||
        (rule.header.proto.is_none() && !matches!(app, "unknown" | "mdns" | "llmnr"));
    let mut warnings = Vec::new();
    if payload.regexes > 0 && payload.contents == 0 {
        warnings.push("Rule uses pcre without a content option present.\n             -Consider adding a content to improve performance of this rule.\n");
    }
    if app == "http" {
        if payload.regexes > 0 {
            warnings.push("Rule app layer protocol is http, but pcre options do not have http modifiers.\n             -Consider adding http pcre modifiers.\n");
        }
        if payload.contents > 0 {
            warnings.push("Rule app layer protocol is http, but content options do not have http_* modifiers.\n             -Consider adding http content modifiers.\n");
        }
    }
    if tcp && checks && !flow && !rule.conditions.iter().any(|c| matches!(c, Condition::Flags(_))) {
        warnings.push("TCP rule without a flow or flags option.\n             -Consider adding flow or flags to improve performance of this rule.\n");
    }
    if flow && to_server != to_client {
        if rule.header.both {
            warnings.push("Rule is bidirectional and has a flow option with a specific direction.\n");
        } else if (to_server && !flags("sp_any") && flags("dp_any")) ||
                (to_client && flags("sp_any") && !flags("dp_any")) {
            warnings.push("Rule contains ports or port variables only on the client side.\n             -Flow direction possibly inconsistent with rule.\n");
        }
    }
    let offset;
    if packet && payload.bounded {
        if stream {
            warnings.push("Rule has depth/offset with raw content keywords.  Please note the offset/depth will be checked against both packet payloads and stream.  If you meant to have the offset/depth checked against just the payload, you can update the signature as \"alert tcp-pkt...\"\n");
        } else if app != "unknown" {
            offset = format!("Rule has offset/depth set along with a match on a specific app layer protocol - {}.  This can lead to FNs if we have a offset/depth content match on a packet payload before we can detect the app layer protocol for the flow.\n", proto_id(app));
            warnings.push(&offset);
        }
    }
    if app == "http" && selected.is_some_and(|c| matches!(c.buffer, Buffer::Payload)) {
        // This particular message has no trailing line break.
        warnings.push("Rule app layer protocol is http, but the fast_pattern is set on the raw stream.  Consider adding fast_pattern over a http buffer for increased performance.");
    }
    if !to_server && !to_client {
        warnings.push("Rule has no direction indicator.\n");
    } else if to_server && to_client && (app != "unknown" ||
            !matches!(proto.as_str(), "pkthdr" | "ip" | "ip4" | "ipv4" | "ip6" | "ipv6" | "icmp")) {
        warnings.push("Rule is inspecting both the request and the response.\n");
    }
    if rule.filestore && !config.iter().any(|(k, v)| k.ends_with(".file-store.enabled") &&
            crate::config::boolean(v) == Some(true)) {
        warnings.push("Rule requires file-store but the output file-store is not enabled.\n");
    }
    if row["warnings"].as_array().is_some_and(|v| v.iter().any(|w|
            w == "threshold by_flow with an IP Only rule is ineffective for higher counts")) {
        warnings.push("Rule uses threshold by_flow with an IP Only rule which is ineffective for higher counts.\n");
    }
    if warnings.is_empty() && warnings_only { return Ok(()) }

    writeln!(out, "== Sid: {} ==\n{source}", rule.sid)?;
    writeln!(out, "    Rule is {}.", kind(row))?;
    if let Some(ipv6) = rule.header.ipv6 {
        writeln!(out, "    Rule is IPv{} only.", if ipv6 { 6 } else { 4 })?;
    }
    if packet { writeln!(out, "    Rule matches on packets.")?; }
    if stream && (flow || checks) && rule.header.stream != Some(false) {
        writeln!(out, "    Rule matches on reassembled stream.")?;
    }
    if app != "unknown" { writeln!(out, "    App layer protocol is {app}.")?; }
    if payload.any() {
        writeln!(out, "    Rule contains {} content options, 0 http content options, {} pcre options, and 0 pcre options with http modifiers.",
            payload.contents, payload.regexes)?;
    }
    if let Some(filter) = prefilter(rule, selected) {
        writeln!(out, "    Prefilter on: {filter}.")?;
    } else if let Some(c) = selected {
        let label = if matches!(c.buffer, Buffer::Payload) {
            match (packet, stream) {
                (true, true) => "payload and reassembled stream",
                (false, true) => "reassembled stream",
                _ => "payload",
            }.to_string()
        } else { buffers::label(rule, c) };
        write!(out, "    Fast Pattern \"{}\" on \"{label}\" ", fast_text(c.fast_bytes(), c.nocase))?;
        let count = c.transforms.names().count();
        if count != 0 { write!(out, "(with {count} transform(s)) ")?; }
        writeln!(out, "buffer.")?;
    }
    if warnings.is_empty() { writeln!(out, "    No warnings for this rule.")?; }
    for message in warnings { write!(out, "    Warning: {message}")?; }
    writeln!(out)
}
