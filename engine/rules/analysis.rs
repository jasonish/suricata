//! Offline analysis of compiled rules and transport port groups.
use super::groups::direction;
use super::prefilter::pattern;
use super::{Action, Buffer, Condition, Content, Rule};
use crate::decode::Protocol;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufWriter, Write};
use std::path::Path;

mod buffers;
pub(super) use buffers::name as buffer_name;
mod flowbits;
pub(crate) use flowbits::{Kind, Names};
mod keyword;
pub(super) use keyword::Keyword;
mod patterns;
mod text;

pub(super) use patterns::Views;
pub(super) use text::prefilter;

type Config = BTreeMap<String, String>;

pub(super) fn buffer_order(rule: &Rule, field: Buffer) -> usize {
    buffers::registration(&buffers::name(rule, field)).map_or(usize::MAX, |(id, _)| id)
}

fn enabled(config: &Config, key: &str) -> bool {
    crate::config::flag(config, key, false)
}

fn generic_files(rule: &Rule) -> bool {
    rule.header.plain_tcp && rule.header.http && rule.conditions.iter().any(|c|
        matches!(c, Condition::Content(content) if content.file_buffer().is_some())) &&
        !rule.conditions.iter().any(|c| matches!(c, Condition::Content(content)
            if matches!(content.buffer, Buffer::Http(_)) && content.file_buffer().is_none()))
}

pub(super) fn protocol(rule: &Rule) -> &'static str {
    if let Some(app) = rule.packet_protocol() { return app.name() }
    let h = &rule.header;
    if generic_files(rule) { return "unknown" }
    if h.template.as_deref() == Some("template") { return "template" }
    if h.doh2 { return "doh2" }
    if h.http_version == Some(2) { return "http2" }
    if h.http { return "http" }
    if let Some(kind) = h.dns { return kind.name() }
    if let Some(kind) = h.datagram { return kind.name() }
    [
        (h.smtp, "smtp"), (h.ssh, "ssh"), (h.pgsql, "pgsql"), (h.ftp, "ftp"),
        (h.smb, "smb"), (h.dcerpc, "dcerpc"), (h.tls, "tls"), (h.imap, "imap"),
        (h.rdp, "rdp"), (h.rfb, "rfb"), (h.nfs, "nfs"), (h.ldap, "ldap"),
        (h.enip, "enip"), (h.modbus, "modbus"), (h.dnp3, "dnp3"), (h.tftp, "tftp"),
        (h.transfer, "ftp-data"), (h.mqtt, "mqtt"), (h.dhcp, "dhcp"), (h.sip, "sip"),
        (h.krb, "krb5"), (h.websocket, "websocket"), (h.telnet, "telnet"),
        (h.pop3, "pop3"), (h.ike, "ike"), (h.quic, "quic"),
    ].into_iter().find_map(|(yes, name)| yes.then_some(name)).unwrap_or("unknown")
}

fn printable(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::new();
    let mut hex = false;
    for &byte in bytes {
        if byte.is_ascii_graphic() && !matches!(byte, b'/' | b';' | b':' | b'\\' | b'|' | b'"' | b'`' | b'\'') {
            if hex { result.push('|'); hex = false; }
            result.push(byte as char);
        } else {
            result.push(if hex { ' ' } else { '|' });
            hex = true;
            write!(result, "{byte:02X}").unwrap();
        }
    }
    if hex { result.push('|'); }
    result.truncate(1023);
    result
}

fn comparison(c: &super::Comparison) -> Value {
    numeric_comparison(&c.mode, c.arg1, c.arg2)
}

fn numeric_comparison(mode: &crate::uint::DetectUintMode, a: u64, b: u64) -> Value {
    use crate::uint::DetectUintMode::*;
    match mode {
        DetectUintModeEqual => json!({"equal":a}),
        DetectUintModeNe => json!({"diff":a}),
        DetectUintModeLt => json!({"lt":a}),
        DetectUintModeLte => json!({"lte":a}),
        DetectUintModeGt => json!({"gt":a}),
        DetectUintModeGte => json!({"gte":a}),
        DetectUintModeRange => json!({"range":{"min":a,"max":b}}),
        DetectUintModeNegRg => json!({"negated_range":{"min":a,"max":b}}),
        DetectUintModeBitmask => json!({"bitmask":{"mask":a,"value":b}}),
        DetectUintModeNegBitmask => json!({"negated_bitmask":{"mask":a,"value":b}}),
    }
}

fn packet_field(c: &Condition) -> Option<Value> {
    Some(match c {
        Condition::Flags(_) => json!({"name":"tcp.flags"}),
        Condition::Type(_) => json!({"name":"itype"}),
        Condition::Code(n) => json!({"name":"icode","code":comparison(n)}),
        Condition::Sequence(_) => json!({"name":"icmp_seq"}),
        Condition::Template(_) => json!({"name":"template"}),
        Condition::Ttl(n) => json!({"name":"ttl","ttl":comparison(n)}),
        Condition::IpOption(option) => {
            let name = super::ip::OPTIONS.iter().find(|(_, value)| value == option)?.0;
            json!({"name":"ipopts","ipopts":{"option":name}})
        }
        Condition::Variable(v) => json!({"name":if v.packet { "pktvar" } else { "flowvar" }}),
        Condition::EngineEvent(_) => json!({"name":"engine-event"}),
        Condition::DetectionEvent(_) => json!({"name":"app-layer-event"}),
        Condition::AnalysisTest(key @ ("stream-event" | "engine-event")) => json!({"name":key}),
        Condition::DecodeEvent(_) => json!({"name":"decode-event"}),
        Condition::Rpc(_) => json!({"name":"rpc"}),
        Condition::Ip(field) => json!({"name":field.name()}),
        Condition::WindowScale(_) => json!({"name":"tcp.wscale"}),
        Condition::Size(n) => json!({"name":"dsize","dsize":comparison(n)}),
        _ => return None,
    })
}

type InspectionList<'a, T> = (T, &'a super::Transforms, Vec<Value>);

fn inspection_list<'a, 'b, T: PartialEq>(lists: &'a mut Vec<InspectionList<'b, T>>, field: T,
                     transforms: &'b super::Transforms) -> &'a mut Vec<Value> {
    let index = lists.iter().position(|(b, t, _)| *b == field && *t == transforms)
        .unwrap_or_else(|| {
            lists.push((field, transforms, Vec::new()));
            lists.len() - 1
        });
    &mut lists[index].2
}

// A new fast pattern goes to the front. Only the first engine
// stays ahead of later checks with earlier parser progress.
fn insert_by_progress(engines: &mut Vec<Value>, engine: Value) {
    let mut at = 0;
    if engine["is_mpm"] != true {
        at = usize::from(engines.first().is_some_and(|e| e["is_mpm"] == true));
        let progress = engine["progress"].as_u64();
        at += engines[at..].iter().take_while(|e| e["progress"].as_u64() <= progress).count();
    }
    engines.insert(at, engine);
}

fn engine_order(engine: &Value) -> u64 {
    if engine["is_mpm"] == true { 0 } else { 1 + engine["progress"].as_u64().unwrap_or_default() }
}

fn dns_name(rule: &Rule, field: crate::dns_detect::Buffer) -> String {
    field.name().replacen("dns", rule.header.dns.unwrap_or_default().name(), 1)
}

fn add_engine(engines: &mut Vec<Value>, mut engine: Value, transforms: &super::Transforms) {
    let ops: Vec<_> = transforms.names().map(|name| json!({"name":name})).collect();
    if !ops.is_empty() { engine["transforms"] = Value::Array(ops); }
    // The reference prepends engines containing the selected pattern.
    if engine["is_mpm"] == true { engines.insert(0, engine); } else { engines.push(engine); }
}

// A disabled parser can still have inspection engines. Only a registered
// HTTP/2 parser supplies the stream sub-state for the corresponding list.
#[derive(Clone, Copy)]
struct SubStates {
    http2: bool,
    doh2: bool,
}

impl SubStates {
    const ALL: Self = Self { http2: true, doh2: true };

    fn new(config: &Config) -> Self {
        let active = |name| crate::inventory::registered(config, name)
            .is_ok_and(|modes| modes[1] == crate::config::ParserMode::Parse);
        Self { http2: active("http2"), doh2: active("doh2") }
    }
}

fn dns_engines(rule: &Rule, selected: Option<&Content>, doh2: bool,
               lists: Vec<InspectionList<crate::dns_detect::Buffer>>) -> Vec<Value> {
    let mut engines = Vec::new();
    let kind = rule.header.dns.unwrap_or_default();
    for (field, transforms, checks) in lists {
        let mpm = selected.is_some_and(|c| matches!(c.buffer, Buffer::Dns(f) if f == field) &&
            &c.transforms == transforms);
        let name = dns_name(rule, field);
        for (proto, progress) in [(kind.name(), 1), ("doh2", 3)] {
            if proto == "doh2" && kind != crate::dns::Kind::Dns { continue }
            for (reverse, side) in [(false, "toserver"), (true, "toclient")] {
                if !rule.group_direction(reverse) || field.direction().is_some_and(|d| d != reverse) { continue }
                let mut engine = json!({"name":name,"direction":side,"is_mpm":mpm,
                    "app_proto":proto,"progress":progress,"matches":checks});
                if proto == "doh2" && doh2 { engine["sub_state"] = json!("stream"); }
                add_engine(&mut engines, engine, transforms);
            }
        }
    }
    engines.sort_by_key(engine_order);
    engines
}

fn tls_engines(rule: &Rule, selected: Option<&Content>,
               lists: Vec<InspectionList<(crate::tls::Buffer, Option<bool>)>>) -> Vec<Value> {
    use crate::tls::Buffer as Tls;
    let mut engines = Vec::new();
    for ((field, dir), transforms, checks) in lists {
        let mpm = selected.is_some_and(|c| matches!(c.buffer, Buffer::Tls(f) if f == field) &&
            c.side.or(field.direction()) == dir && &c.transforms == transforms);
        let progress = field.progress();
        // The raw chain, serial and digest register the server certificate first.
        let server_first = matches!(field, Tls::Certs | Tls::Serial | Tls::Fingerprint);
        for reverse in [server_first, !server_first] {
            if !rule.group_direction(reverse) || dir.is_some_and(|d| d != reverse) { continue }
            let side = if reverse { "toclient" } else { "toserver" };
            // A fingerprint alone on a generic header registers the
            // same list with both transports. A second keyword can
            // narrow that choice to one parser before this point.
            for proto in ["tls", "quic"] {
                if proto == "quic" && rule.header.proto.is_some() { continue }
                let engine = json!({"name":field.name(),"direction":side,"is_mpm":mpm,
                    "app_proto":proto,"progress":progress,"matches":checks});
                add_engine(&mut engines, engine, transforms);
            }
        }
    }
    engines.sort_by_key(engine_order);
    engines
}

fn uri_depth(rule: &Rule, field: crate::http::Buffer) -> Option<u64> {
    use crate::uint::DetectUintMode::*;
    rule.conditions.iter().find_map(|condition| {
        let Condition::BufferSize(f, test, _, super::LengthKeyword::Uri) = condition else { return None };
        if field != *f { return None }
        match test.mode {
            DetectUintModeLt if test.arg1 < 65535 => Some(test.arg1 + 1),
            DetectUintModeRange if test.arg2 < 65535 => Some(test.arg2 + 1),
            DetectUintModeLte | DetectUintModeEqual => Some(test.arg1),
            _ => None,
        }
    })
}

pub(super) fn describe(field: crate::http::Buffer) -> (&'static str, usize) {
    use crate::http::Buffer::*;
    if let Some(name) = field.frame_name() { return (name, 0) }
    match field {
        Method => ("http_method", 1),
        Line => ("http_request_line", 1),
        ResponseLine => ("http_response_line", 1),
        UserAgent => ("http_user_agent", 2),
        Referer => ("http_referer", 2),
        Host => ("http_host", 2),
        HostRaw => ("http_raw_host", 2),
        StatusMessage => ("http_stat_msg", 1),
        RequestHeader => ("http_request_header", 2),
        ResponseHeader => ("http_response_header", 2),
        RawHeaders => ("http_raw_header", 3),
        Location => ("http.location", 2),
        Server => ("http.server", 2),
        Field(b"accept") => ("http_accept", 2),
        Field(b"accept-encoding") => ("http_accept_enc", 2),
        Field(b"accept-language") => ("http_accept_lang", 2),
        Field(b"content-length") => ("http_content_len", 2),
        ContentType => ("http_content_type", 2),
        Connection => ("http_connection", 2),
        Cookie => ("http_cookie", 2),
        Names => ("http_header_names", 2),
        Start => ("http_start", 2),
        Protocol => ("http_protocol", 1),
        Status => ("http_stat_code", 1),
        Uri => ("http_uri", 1),
        RawUri => ("http_raw_uri", 1),
        RequestBody => ("http_client_body", 3),
        ResponseBody | Upload => ("file_data", 3),
        Filename => ("file.name", 3),
        _ => ("http_header", 2),
    }
}

pub(super) fn ip_only(rule: &Rule) -> bool {
    !rule.app_protocol() && !rule.header.smb && rule.script.is_none() &&
        !rule.header.ether && !rule.header.arp && !rule.header.pkthdr &&
        rule.header.sizes.is_empty() && rule.header.protocols.is_empty() &&
        !rule.header.flow.required() && rule.stream_events.empty() &&
        !rule.header.complex_addresses() && rule.conditions.is_empty() && rule.vars.only_bit_sets()
}

pub(super) fn pattern_depth(rule: &Rule, selected: &Content) -> bool {
    if selected.start || selected.depth.is_some() { return true }
    if let Buffer::Http(field) = selected.buffer {
        if uri_depth(rule, field).is_some() { return true }
    }
    let payload = matches!(selected.buffer, Buffer::Payload);
    let mut offset = 0;
    for test in &rule.conditions {
        let Condition::Content(head) = test else { continue };
        if payload && !matches!(head.buffer, Buffer::Payload) { continue }
        for (index, part) in std::iter::once(head).chain(&head.following).enumerate() {
            if std::ptr::eq(part, selected) {
                if index == 0 && part.modifiers.as_ref().is_some_and(|m|
                        m.within.is_some() && super::sequence::convertible(m.distance, m.within)) {
                    return true
                }
                let bounds = if payload { super::sequence::payload_bounds(&rule.conditions) }
                    else { super::sequence::chain_bounds(head) };
                return bounds.get(if payload { offset } else { index })
                    .is_some_and(|b| b.show_depth && b.depth.is_some())
            }
            if !part.size_only() { offset += 1; }
        }
    }
    false
}

pub(super) fn selected_pattern(rule: &Rule) -> Option<&Content> {
    if rule.keyword_prefilter.is_some() { None } else { pattern(rule) }
}

pub(super) fn inspects_payload(rule: &Rule) -> bool {
    !rule.dns_frame && rule.conditions.iter().any(|c| matches!(c,
        Condition::Content(Content { buffer: Buffer::Payload, .. }) |
        Condition::Entropy(Buffer::Payload, _) | Condition::Dataset(Buffer::Payload, _)))
}

/// Use the precedence of DetectEngineBuild. Protocol detection rules
/// contribute to the total only. Payload takes priority over app-layer.
pub(crate) fn summary(rules: &[Rule], tenant: Option<u32>) -> String {
    let mut counts = [0usize; 6];
    let mut total = 0;
    for rule in rules {
        let signatures = 1 + usize::from(rule.header.both);
        total += signatures;
        if rule.detection_only() { continue }
        let payload = inspects_payload(rule);
        let event = !rule.stream_events.empty() || rule.needs_decoder_events();
        let kind = if ip_only(rule) { 0 }
            else if payload { 1 }
            else if rule.decoder_only() { 3 }
            else if event && rule.conditions.iter().all(Condition::packet_test) { 4 }
            else if rule.app_protocol() || rule.header.smb || rule.legacy_magic { 2 }
            else if rule.header.stream == Some(true) { 5 }
            else { 4 };
        counts[kind] += signatures;
    }
    let [ip, payload, app, event, packet, stream] = counts;
    let prefix = tenant.map_or(String::new(), |id| format!("tenant id {id}: "));
    // The tenant and default summaries have distinct punctuation.
    let comma = if tenant.is_some() { "," } else { "" };
    format!("Info: detect: {prefix}{} signatures processed. {ip} are IP-only rules, {payload} are inspecting packet payload, \
        {app} inspect application layer, {event} are decoder event only{comma} {packet} are packet inspecting, \
        {stream} are packet-stream inspecting", total)
}

pub(super) fn needs_packet(rule: &Rule) -> bool {
    let tcp_packet = rule.header.stream == Some(false);
    rule.header.ip_protocols.is_some() || tcp_packet || rule.conditions.iter().any(|c| match c {
        Condition::Ip(super::ip::Field::Checksum { .. }) => false,
        Condition::Flags(_) | Condition::Session(_) | Condition::FlowAge(_) | Condition::Elephant(..) |
        Condition::Mss(_) | Condition::Window(_) | Condition::Rpc(_) | Condition::Ip(_) | Condition::Ttl(_) | Condition::Template(_) | Condition::IpOption(_) |
        Condition::Type(_) | Condition::Code(_) | Condition::Id(_) | Condition::Sequence(_) |
        Condition::Ack(_) | Condition::Seq(_) | Condition::WindowScale(_) | Condition::Size(_) |
        Condition::Content(Content { buffer: Buffer::Header(_) | Buffer::IpHeader(_), .. }) => true,
        _ => false,
    })
}

pub(super) fn anchored(rule: &Rule) -> bool {
    !rule.header.sizes.is_empty() ||
        (rule.header.stream != Some(true) && rule.conditions.iter().any(|part| matches!(part,
            Condition::Content(c) if matches!(c.buffer, Buffer::Payload) &&
                (c.start || c.depth.is_some() || c.offset_set))))
}

pub(crate) fn rule_json(rule: &Rule) -> Value {
    describe_rule(rule, SubStates::ALL, None)
}

// Compilation separates variable tests from writes and from ordinary
// packet conditions. Analysis lists retain the order of each declaration,
// including repeated uses of a keyword on both sides of the split.
fn declaration_order(rule: &Rule, list: &mut Vec<Value>, post: bool) {
    if list.len() < 2 { return }
    if rule.vars.empty() && rule.hosts.is_empty() && rule.captures.is_none() && rule.script.is_none() {
        return
    }
    let Some((_, options)) = rule.source.as_deref().and_then(|line| line.split_once('(')) else { return };
    let mut positions = BTreeMap::<_, std::collections::VecDeque<_>>::new();
    for (i, option) in super::rule_options(options).enumerate() {
        let (name, value) = option.split_once(':').unwrap_or((option, ""));
        let key = match name.trim() {
            key @ ("flowbits" | "hostbits" | "xbits") => {
                let op = value.split(',').next().unwrap_or("").trim();
                if op == "noalert" || post != matches!(op, "set" | "unset" | "toggle") { continue }
                key
            }
            "flowint" => {
                let op = value.split(',').nth(1).unwrap_or("").trim();
                let write = op.starts_with(['+', '-']) || (op.starts_with('=') && !op.starts_with("=="));
                if post != write { continue }
                "flowint"
            }
            "pcre" if post => "__flowvar__postmatch__",
            "flags" => "tcp.flags",
            "seq" => "tcp.seq",
            "ack" => "tcp.ack",
            "window" => "tcp.window",
            name => name,
        };
        positions.entry(key).or_default().push_back(i);
    }
    let mut ordered: Vec<_> = list.drain(..).map(|item| {
        let name = item["name"].as_str().unwrap_or("");
        let index = positions.get_mut(name).and_then(|indices| {
            if name == "__flowvar__postmatch__" { indices.front().copied() } else { indices.pop_front() }
        });
        (index.unwrap_or(usize::MAX), item)
    }).collect();
    ordered.sort_by_key(|(i, _)| *i);
    list.extend(ordered.into_iter().map(|(_, item)| item));
}

fn describe_rule<'a>(rule: &'a Rule, states: SubStates,
                     mut contents: Option<&mut Vec<patterns::Entry<'a>>>) -> Value {
    let shared_fingerprint = rule.header.tls && rule.header.proto.is_none();
    let proto = if shared_fingerprint { "unknown" } else { protocol(rule) };
    let app = proto != "unknown" || rule.legacy_magic;
    let selected = selected_pattern(rule);
    // DNS PDU contents use a frame window even when their backing bytes
    // are stored in a payload Content.
    let payload = inspects_payload(rule);
    let dsize = rule.conditions.iter().find_map(|c| match c { Condition::Size(n) => Some(n), _ => None });
    let http = rule.conditions.iter().find_map(|c| match c {
        Condition::Content(c) if c.file_buffer().is_some() => None,
        Condition::Content(Content { buffer: Buffer::Http(field), .. }) |
        Condition::Entropy(Buffer::Http(field), _) |
        Condition::Dataset(Buffer::Http(field), _) |
        Condition::BufferSize(field, ..) => Some(*field),
        _ => None,
    });
    let dce_tx = rule.header.dcerpc && rule.conditions.iter().any(|c| matches!(c,
        Condition::DceIface(..) | Condition::DceOp(_) | Condition::DceSize(_) |
        Condition::Content(Content { buffer: Buffer::DceStub, .. })));
    let tls_tx = rule.header.tls && rule.conditions.iter().any(|c| matches!(c,
        Condition::Content(Content { buffer: Buffer::Tls(_), .. }) |
        Condition::Dataset(Buffer::Tls(_), _)));
    let dns_tx = rule.dns_frame || (rule.header.dns.is_some() || rule.header.doh2) && rule.conditions.iter().any(|c|
        matches!(c, Condition::Dns(_) | Condition::Dataset(Buffer::Dns(_), _) |
            Condition::Content(Content { buffer: Buffer::Dns(_), .. })));
    let application = rule.conditions.iter().any(|test| match test {
        Condition::Content(c) => c.buffer.transaction_progress().is_some(),
        Condition::Dataset(b, _) | Condition::Entropy(b, _) => b.transaction_progress().is_some(),
        _ => false,
    });
    let file = rule.conditions.iter().any(|c| matches!(c, Condition::Content(content)
        if content.file_buffer().is_some()));
    let inspect_side = |reverse| if tls_tx || dns_tx || application || file {
        rule.group_direction(reverse)
    } else { direction(rule, reverse) };
    let packet_event = rule.conditions.iter().any(|c| matches!(c, Condition::DetectionEvent(_)));
    let file_data = rule.conditions.iter().any(|c| matches!(c,
        Condition::Content(content) if content.file_buffer() == Some("file_data")));
    let shared_file = generic_files(rule);
    let template_tx = rule.header.template.is_some() && rule.conditions.iter().any(|c|
        matches!(c, Condition::Content(Content { buffer: Buffer::Template, .. })));
    let transaction = application || file || rule.tx_event_count > 0 || tls_tx || template_tx ||
        rule.magic_file.is_some() || dce_tx || http.is_some() || dns_tx || rule.ftp_bounce || rule.h2_global.is_some();
    let real_packet = needs_packet(rule);
    let tcp_flags = rule.conditions.iter().any(|c| matches!(c, Condition::Flags(..)));
    // An unconstrained payload uses the stateful match policy even on a
    // datagram. Only TCP-capable rules also request stream inspection.
    let stateful = payload && !real_packet;
    let stream = stateful && rule.header.proto.is_none_or(|proto| proto == Protocol::Tcp);
    let paired_http = rule.header.paired && rule.header.http && rule.header.dns.is_none();
    let flush = stream && (file_data || paired_http && rule.http_buffer(crate::http::Buffer::RequestBody));
    let packet = real_packet || (stream && anchored(rule));
    let ip_only = !transaction && rule.vars.only_bit_sets() && (rule.ip_header_only() || ip_only(rule));
    let mut checks = Vec::new();
    let mut writes = Vec::new();
    rule.vars.describe(&mut checks, &mut writes);
    let need_var = checks.iter().any(|c| c["flowbits"]["cmd"] == "isset");
    let bit_writes = writes.iter().any(|c| c["name"] == "flowbits");
    let elephant = rule.conditions.iter().any(|c| matches!(c, Condition::Elephant(_, true)));
    let packet_prefilter = Keyword::select(rule, selected).map(Keyword::name);
    let mut flags = Vec::new();
    for (flag, set) in ["src_any", "dst_any", "sp_any", "dp_any"].into_iter().zip(rule.header.wildcards()) {
        if set { flags.push(flag); }
    }
    if rule.noalert || rule.action == Action::Pass { flags.push("noalert"); }
    if dsize.is_some() { flags.push("dsize"); }
    if app { flags.push("applayer"); }
    if packet { flags.push("need_packet"); }
    let event = !rule.stream_events.empty() || rule.needs_decoder_events();
    if stream || rule.header.stream == Some(true) || ((event || app || shared_fingerprint) && rule.header.stream_fallback) {
        flags.push("need_stream");
    }
    if selected.is_some_and(|c| c.negative) { flags.push("negated_mpm"); }
    if rule.filestore { flags.push("filestore"); }
    if flush { flags.push("flush"); }
    if need_var { flags.push("need_flowvar"); }
    // Frame selectors choose a frame type. The signature itself can
    // still run on both packet directions unless flow restricts it.
    let http_side = |reverse| shared_file || rule.header.paired || rule.http_frame() ||
        http.and_then(crate::http::Buffer::direction).is_none_or(|d| d == reverse);
    if inspect_side(false) && http_side(false) { flags.push("toserver"); }
    if inspect_side(true) && !rule.ftp_bounce && http_side(true) { flags.push("toclient"); }
    if selected.is_some() || elephant || packet_prefilter.is_some() { flags.push("prefilter"); }
    let mut actions = vec![if rule.config_action { "config" } else { rule.action.name() }];
    if rule.action == Action::Drop && !rule.noalert { actions.insert(0, "alert"); }
    if rule.noalert && rule.action == Action::Alert { actions.clear(); }
    if let Some(reject) = rule.reject { actions.push(reject.analysis()); }
    let mut requirements = Vec::new();
    if let Some(size) = dsize {
        use crate::uint::DetectUintMode::*;
        match (&size.mode, size.arg1) {
            (DetectUintModeEqual | DetectUintModeLte, 0) | (DetectUintModeLt, 1) => requirements.push("no_payload"),
            _ if payload || !size.matches(0) => requirements.push("payload"),
            _ => {}
        }
    } else if payload { requirements.push("payload"); }
    if app || !checks.is_empty() || rule.conditions.iter().any(|c| matches!(c, Condition::Established(_) | Condition::AnalysisTest("flow"))) {
        requirements.push("flow");
    }
    if event || packet_event { requirements.push("engine_event"); }
    if tcp_flags {
        let mut mask = 0;
        for condition in &rule.conditions {
            use crate::uint::DetectUintMode::*;
            let Condition::Flags(test) = condition else { continue };
            mask |= match test.mode {
                DetectUintModeBitmask => test.arg2,
                DetectUintModeNegBitmask if test.arg2 == 0 => test.arg1,
                DetectUintModeEqual => test.arg1,
                _ => 0,
            };
        }
        if mask & 0x07 != 0 { requirements.push("tcp_flags_init_deinit"); }
        if mask & 0xe0 != 0 { requirements.push("tcp_flags_unusual"); }
    }
    if real_packet { requirements.push("real_pkt"); }
    let scope = if dsize.is_some() { "packet" } else if transaction || dce_tx || rule.magic_file.is_some() { "flow" } else if stateful { "flow_if_stateful" } else if app || ip_only { "flow" } else { "packet" };
    let mut row = json!({
        "class":"threat detection", "raw":rule.source, "id":rule.sid, "gid":rule.gid, "rev":rule.rev,
        "app_proto":if rule.header.http && rule.header.http_version.is_none() && !shared_file { "http_any" } else { proto }, "requirements":requirements,
        "match_policy":{"actions":actions, "scope":scope},
        "type":if ip_only {
            if rule.header.complex_addresses() { "like_ip_only" } else { "ip_only" }
        } else if transaction { "app_tx" } else if app && !stream && dsize.is_none() { "app_layer" } else if stateful && (!stream || packet) {
            "pkt_stream"
        } else if stream { "stream" } else { "pkt" },
        "flags":flags, "pkt_engines":[], "frame_engines":[], "lists":{}
    });
    if rule.ftp_bounce {
        row["engines"] = json!([{"name":"ftp:request_complete:generic","direction":"toserver",
            "is_mpm":false,"app_proto":"ftp","progress":1,"matches":[{"name":"ftpbounce"}]}]);
    }
    if ip_only && bit_writes { row["type"] = json!("ip_only"); }
    for condition in &rule.conditions {
        if let Condition::Elephant(direction, explicit) = condition {
            checks.push(json!({"name":"flow.elephant","flow_elephant":{"dir":direction.name()}}));
            if *explicit { row["prefilter"] = json!({"buffer":"packet","name":"flow.elephant"}); }
        }
    }
    for _ in &rule.header.reputation { checks.push(json!({"name":"iprep"})); }
    if !rule.header.reputation.is_empty() && !transaction && !stream {
        row["type"] = json!(if ip_only { "ip_only" } else { "pkt" });
        if app { row["match_policy"]["scope"] = json!("packet"); }
    }
    for host in &rule.hosts { host.describe(&mut checks, &mut writes); }
    if ip_only && !rule.hosts.is_empty() { row["type"] = json!("ip_only"); }
    if let Some(filter) = &rule.threshold {
        let filters: Vec<_> = filter.iter().map(|f| json!({"name":f.keyword()})).collect();
        row["lists"]["threshold"] = json!({"matches":filters});
        if ip_only {
            row["type"] = json!("ip_only");
            if filter.by_flow() {
                row["warnings"] = json!(["threshold by_flow with an IP Only rule is ineffective for higher counts"]);
            }
        }
    }
    if !rule.message.is_empty() { row["msg"] = json!(rule.message); }
    if let Some(name) = packet_prefilter {
        row["prefilter"] = json!({"buffer":"packet", "name":name});
    }
    for c in &rule.conditions {
        if matches!(c, Condition::Established(_) | Condition::AnalysisTest("flow")) {
            checks.push(json!({"name":"flow"}));
            continue
        }
        if let Some(field) = packet_field(c) { checks.push(field); continue }
        let (name, field, mode, a, b) = match c {
            Condition::Id(t) => ("icmp_id", "id", &t.mode, t.arg1.into(), t.arg2.into()),
            Condition::Seq(t) => ("tcp.seq", "seq", &t.mode, t.arg1, t.arg2),
            Condition::Ack(t) => ("tcp.ack", "ack", &t.mode, t.arg1, t.arg2),
            Condition::FlowAge(t) => ("flow.age", "flow_age", &t.mode, t.arg1, t.arg2),
            Condition::Mss(t) => ("tcp.mss", "tcp_mss", &t.mode, t.arg1.into(), t.arg2.into()),
            Condition::Window(t) => ("tcp.window", "window", &t.mode, t.arg1.into(), t.arg2.into()),
            _ => continue,
        };
        let value = numeric_comparison(mode, a.into(), b.into());
        checks.push(json!({"name":name,(field):value}));
    }
    if rule.detection_only() {
        row["type"] = json!("pd_only");
        row["match_policy"]["scope"] = json!("flow");
    }
    if rule.script.is_some() { checks.push(json!({"name":"lua"})); }
    checks.extend(rule.header.protocols.iter().map(|p| p.describe()));
    checks.extend(rule.header.sizes.iter().map(|_| json!({"name":"stream_size"})));
    if let Some(captures) = &rule.captures {
        for _ in 0..captures.target_count() {
            writes.push(json!({"name":"__flowvar__postmatch__"}));
        }
    }
    if rule.filestore { writes.push(json!({"name":"__filestore__postmatch__"})); }
    declaration_order(rule, &mut writes, true);
    if !writes.is_empty() { row["lists"]["postmatch"] = json!({"matches":writes}); }
    let mut matches = Vec::new();
    let mut stub = Vec::new();
    let mut files = Vec::new();
    let mut paired = Vec::new();
    let mut payload_bounds = super::sequence::payload_bounds(&rule.conditions).into_iter();
    let mut stub_notes = Vec::new();
    let mut generic = Vec::new();
    let mut tls = Vec::new();
    let mut buffers = Vec::new();
    let plain = super::Transforms::default();
    let mut queries = Vec::new();
    let mut template = Vec::new();
    let mut transactions = Vec::new();
    let mut base64 = Vec::new();
    for condition in &rule.conditions {
        let first = match condition {
            Condition::DceIface(..) => { generic.push(json!({"name":"dcerpc.iface"})); continue }
            Condition::DceOp(_) => { generic.push(json!({"name":"dcerpc.opnum"})); continue }
            Condition::FileSize(side, _) if paired_http => {
                inspection_list(&mut files, ("files", 0, 0, *side), &plain).push(json!({"name":"filesize"}));
                continue
            }
            Condition::DceSize(_) => {
                inspection_list(&mut stub, "dce_stub_data", &plain).push(json!({"name":"bsize"}));
                continue
            }
            Condition::Entropy(Buffer::Payload, _) => {
                matches.push(json!({"name":"entropy"}));
                continue
            }
            Condition::Entropy(Buffer::Http(field), test) => {
                inspection_list(&mut buffers, (*field, None), &test.transforms).push(json!({"name":"entropy"}));
                continue
            }
            Condition::Dataset(Buffer::Payload, test) => {
                matches.insert(test.position.min(matches.len()), json!({"name":test.keyword()}));
                continue
            }
            Condition::Dataset(Buffer::Tls(field), test) => {
                let list = inspection_list(&mut tls, (*field, field.direction()), &test.transforms);
                list.insert(test.position.min(list.len()), json!({"name":test.keyword()}));
                continue
            }
            Condition::Dataset(Buffer::Dns(field), test) => {
                let list = inspection_list(&mut queries, *field, &test.transforms);
                list.insert(test.position.min(list.len()), json!({"name":test.keyword()}));
                continue
            }
            Condition::Dataset(Buffer::Http(field), test) => {
                let list = inspection_list(&mut buffers, (*field, None), &test.transforms);
                list.insert(test.position.min(list.len()), json!({"name":test.keyword()}));
                continue
            }
            Condition::BufferSize(field, _, transforms, kind) => {
                let keyword = if *kind == super::LengthKeyword::Uri { "urilen" } else { "bsize" };
                inspection_list(&mut buffers, (*field, None), transforms).push(json!({"name":keyword}));
                continue
            }
            Condition::Dataset(field, test) if field.transaction_progress().is_some() => {
                let list = inspection_list(&mut transactions, (*field, super::groups::buffer_direction(condition), test.record_instance), &test.transforms);
                list.insert(test.position.min(list.len()), json!({"name":test.keyword()}));
                continue
            }
            Condition::Entropy(field, test) if field.transaction_progress().is_some() => {
                let list = inspection_list(&mut transactions, (*field, super::groups::buffer_direction(condition), test.record_instance), &test.transforms);
                list.push(json!({"name":"entropy"}));
                continue
            }
            Condition::Content(first) => first,
            _ => continue,
        };
        let matches = if first.buffer.transaction_progress().is_some() {
            let side = first.side.or_else(|| super::groups::buffer_direction(condition));
            inspection_list(&mut transactions, (first.buffer, side, first.record_instance), &first.transforms)
        } else if let Buffer::Dns(field) = first.buffer {
            if first.transforms.decode.is_some() {
                inspection_list(&mut queries, field, &plain).push(json!({"name":"base64_decode"}));
                &mut base64
            } else {
                inspection_list(&mut queries, field, &first.transforms)
            }
        } else if matches!(first.buffer, Buffer::Template) {
            inspection_list(&mut template, (), &first.transforms)
        } else if let Some(name) = first.file_buffer() {
            let side = if paired_http { first.side } else { None };
            let key = (name, first.record_instance, first.file_instance, side);
            inspection_list(&mut files, key, &first.transforms)
        } else if matches!(first.buffer, Buffer::DceStub) {
            inspection_list(&mut stub, "dce_stub_data", &first.transforms)
        } else if let Buffer::Tls(field) = first.buffer {
            let side = first.side.or(field.direction());
            inspection_list(&mut tls, (field, side), &first.transforms)
        } else if let Buffer::Http(field) = first.buffer {
            let side = if paired_http && field.direction().is_none() { first.side } else { None };
            if first.transforms.decode.is_some_and(|d| d.legacy) {
                inspection_list(&mut buffers, (field, side), &plain).push(json!({"name":"base64_decode"}));
                &mut base64
            } else {
                inspection_list(&mut buffers, (field, side), &first.transforms)
            }
        } else { &mut matches };
        if first.optional() && matches.is_empty() {
            matches.push(json!({"name":"absent","absent":{"or_else":first.presence == super::Presence::OrElse}}));
        }
        if first.presence == super::Presence::Absent { continue }
        let start = matches.len();
        let mut chain_bounds = super::sequence::chain_bounds(first).into_iter();
        let mut decoded = false;
        for (index, c) in std::iter::once(first).chain(&first.following).enumerate() {
            if c.size_only() { continue }
            // The sequence compiler records a legacy decoder only at
            // the transition. Later tests still inspect base64_data.
            decoded |= c.transforms.decode.is_some_and(|d| d.legacy);
            let bounds = if matches!(c.buffer, Buffer::Payload) { payload_bounds.next() } else { chain_bounds.next() };
            if let Some(op) = c.modifiers.as_ref().and_then(|m| m.operation.as_ref()) {
                matches.push(op.describe());
                continue
            }
            let relative = first.following.get(index).and_then(|part| part.modifiers.as_ref())
                .is_some_and(|m| m.distance.is_some() || m.within.is_some() ||
                    m.operation.as_ref().is_some_and(|op| op.relative()));
            let distance = c.modifiers.as_ref().and_then(|m| m.distance);
            let within = c.modifiers.as_ref().and_then(|m| m.within);
            let mpm = selected.is_some_and(|p| std::ptr::eq(p, c));
            if c.pattern.is_some() || c.literal_pcre {
                matches.push(json!({"name":"pcre","pcre":{"relative":distance.is_some(),"relative_next":relative,
                    "nocase":c.nocase,"negated":c.negative}}));
                continue;
            }
            if ["GET /", "POST /", "HEAD /", "PUT /"].iter().any(|p| c.bytes.starts_with(p.as_bytes())) {
                stub_notes.push("pattern looks like it inspects HTTP, use http.request_line or http.method and http.uri instead for improved performance");
            }
            if c.bytes.starts_with(b"User-Agent: ") || c.bytes.starts_with(b"\nUser-Agent: ") {
                stub_notes.push("pattern looks like it inspects HTTP, use http.user_agent or http.header for improved performance");
            }
            let pattern = if c.nocase { printable(&c.bytes.to_ascii_lowercase()) } else { printable(&c.bytes) };
            let mut info = json!({"pattern":pattern, "length":c.bytes.len(),
                "nocase":c.nocase, "negated":c.negative, "starts_with":c.start, "ends_with":c.end,
                "is_mpm":mpm, "no_double_inspect":mpm && !c.negative && !c.start && !c.offset_set && c.depth.is_none() && !relative &&
                    c.fast_bytes().len() == c.bytes.len() &&
                    distance.is_none() && within.is_none(),
                "fast_pattern":c.fast_pattern, "relative_next":relative});
            if c.start { info["depth"] = json!(c.bytes.len()); }
            if let Some(n) = c.depth { info["depth"] = json!(c.offset.saturating_add(n)); }
            if c.offset_set { info["offset"] = json!(c.offset); }
            if let Buffer::Http(field) = c.buffer {
                if let Some(depth) = uri_depth(rule, field) {
                    if info.get("depth").and_then(Value::as_u64).is_none_or(|n| n > depth) {
                        info["depth"] = json!(depth);
                        info["no_double_inspect"] = json!(false);
                    }
                }
            }
            if index == 0 && super::sequence::convertible(distance, within) {
                if c.buffer.transaction_progress().is_some() || matches!(c.buffer,
                        Buffer::Http(_) | Buffer::Dns(_) | Buffer::Tls(_) | Buffer::DceStub | Buffer::FileMagic | Buffer::Payload) {
                    if within.is_some() {
                        stub_notes.push("'within' option for pattern w/o previous content was converted to 'depth'");
                    }
                    if distance.is_some() {
                        stub_notes.push("'distance' option for pattern w/o previous content was converted to 'offset'");
                    }
                }
                let offset = distance.unwrap_or(0).max(0) as usize;
                if offset > 0 { info["offset"] = json!(offset); }
                if let Some(n) = within { info["depth"] = json!(offset.saturating_add(n)); }
            } else {
                if let Some(n) = distance { info["distance"] = json!(n); }
                if let Some(n) = within { info["within"] = json!(n); }
            }
            if let Some(b) = bounds {
                if c.offset_set { info["offset"] = json!(b.offset); }
                if let Some(n) = b.depth.filter(|_| b.show_depth) {
                    let limit = info.get("depth").and_then(Value::as_u64).unwrap_or(u64::MAX);
                    info["depth"] = json!(limit.min(n as u64));
                }
            }
            if let Some(entries) = contents.as_mut().filter(|_| !decoded) {
                entries.push(patterns::Entry::new(c, &info, mpm));
            }
            matches.push(json!({"name":"content","content":info}));
            if mpm && !rule.dns_frame && !rule.http_frame() {
                info["buffer"] = Value::String(match c.buffer {
                    _ if c.file_buffer().is_some() => buffers::name(rule, c.buffer),
                    field if field.transaction_progress().is_some() => buffers::name(rule, field),
                    Buffer::Dns(field) => dns_name(rule, field),
                    Buffer::Http(field) => describe(field).0.into(),
                    Buffer::Tls(field) => field.name().into(),
                    Buffer::Template => "template.buffer".into(),
                    Buffer::DceStub => "dce_stub_data".into(),
                    _ => "payload".into(),
                });
                // With repeated selectors the summary looks in the
                // first instance. A later fast pattern has only a name
                // here, but its complete entry stays in the engine.
                let earlier = c.file_buffer().is_some() && rule.conditions.iter()
                    .take_while(|test| !std::ptr::eq(*test, condition))
                    .any(|test| matches!(test, Condition::Content(p)
                        if p.file_buffer() == c.file_buffer() && p.transforms == c.transforms));
                row["mpm"] = if earlier { json!({"buffer":info["buffer"]}) } else { info };
            }
        }
        for size in first.sizes.iter().rev() {
            matches.insert((start + size.position).min(matches.len()), json!({"name":"bsize"}));
        }
    }
    if !base64.is_empty() { row["lists"]["base64_data"] = json!({"matches":base64}); }
    if !transactions.is_empty() {
        let mut engines = Vec::new();
        for ((field, side, _), transforms, checks) in transactions {
            let name = buffers::name(rule, field);
            let progress = field.transaction_progress().unwrap();
            let mpm = selected.is_some_and(|c| c.buffer == field && &c.transforms == transforms);
            // The public MPM summary describes the first instance only.
            if mpm && !engines.iter().any(|e: &Value| e["name"] == name) &&
                    !checks.iter().any(|m| m["content"]["is_mpm"] == true) {
                row["mpm"] = json!({"buffer":name});
            }
            for (reverse, label) in [(false, "toserver"), (true, "toclient")] {
                if !inspect_side(reverse) || side.is_some_and(|s| s != reverse) { continue }
                let engine = json!({"name":name, "direction":label, "is_mpm":mpm,
                    "app_proto":proto, "progress":progress, "matches":checks});
                add_engine(&mut engines, engine, transforms);
            }
        }
        engines.sort_by_key(engine_order);
        if !stub_notes.is_empty() { row["notes"] = json!(stub_notes.repeat(engines.len())); }
        row["engines"] = Value::Array(engines);
    }
    if !template.is_empty() {
        let mut engines = Vec::new();
        for ((), transforms, checks) in template {
            let mpm = selected.is_some_and(|c| matches!(c.buffer, Buffer::Template) &&
                &c.transforms == transforms);
            for (reverse, side) in [(false, "toserver"), (true, "toclient")] {
                if !direction(rule, reverse) { continue }
                let engine = json!({"name":"template.buffer","direction":side,"is_mpm":mpm,
                    "app_proto":"template","progress":0,"matches":checks});
                add_engine(&mut engines, engine, transforms);
            }
        }
        row["engines"] = Value::Array(engines);
    }
    if !queries.is_empty() || !tls.is_empty() {
        let engines = if queries.is_empty() {
            tls_engines(rule, selected, tls)
        } else {
            dns_engines(rule, selected, states.doh2, queries)
        };
        if !stub_notes.is_empty() { row["notes"] = json!(stub_notes.repeat(engines.len())); }
        row["engines"] = Value::Array(engines);
    }
    if !buffers.is_empty() {
        let mut engines = Vec::new();
        for ((field, side), transforms, checks) in buffers {
            let (name, progress) = describe(field);
            let mpm = selected.is_some_and(|c| matches!(c.buffer, Buffer::Http(f) if f == field) &&
                &c.transforms == transforms);
            let ops: Vec<_> = transforms.names().map(|name| json!({"name":name})).collect();
            if let Some(name) = field.frame_name() {
                let mut engine = json!({"name":name, "is_mpm":mpm, "matches":checks});
                if !ops.is_empty() { engine["transforms"] = json!(ops); }
                for reverse in [false, true] {
                    if direction(rule, reverse) {
                        row["frame_engines"].as_array_mut().unwrap().push(engine.clone());
                    }
                }
                continue
            }
            use crate::http::Buffer as H;
            let h2_progress = match field {
                H::Line | H::ResponseLine | H::RequestBody | H::ResponseBody => 2,
                H::StatusMessage | H::Protocol => 0,
                _ => 1,
            };
            // The first match in a list becomes the last MPM engine.
            // Most buffers register both directions on HTTP/1 first.
            // Header-specific registrations alternate the two parsers.
            let registration = match field {
                H::Connection | H::ContentType | H::Field(b"content-length") =>
                    [(1, false), (2, false), (1, true), (2, true)],
                H::RequestHeader | H::ResponseHeader =>
                    [(2, false), (2, true), (1, false), (1, true)],
                _ => [(1, false), (1, true), (2, false), (2, true)],
            };
            let position = paired_http.then(|| rule.conditions.iter().position(|test| match test {
                Condition::Content(c) => c.buffer == Buffer::Http(field) &&
                    side.is_none_or(|s| c.side == Some(s)) && c.transforms == *transforms,
                Condition::BufferSize(f, ..) | Condition::Entropy(Buffer::Http(f), _) => *f == field,
                _ => false,
            }).unwrap_or(usize::MAX));
            for (version, reverse) in registration {
                if rule.header.http_version.is_some_and(|v| v != version) ||
                        !direction(rule, reverse) ||
                        side.or(field.direction()).is_some_and(|d| d != reverse) {
                    continue
                }
                let mut engine = json!({"name":name,"direction":if reverse { "toclient" } else { "toserver" },
                    "is_mpm":mpm,"app_proto":"http","progress":progress,"matches":checks});
                if version == 2 {
                    engine["app_proto"] = json!("http2");
                    if states.http2 { engine["sub_state"] = json!("stream"); }
                    engine["progress"] = json!(h2_progress);
                }
                if !ops.is_empty() { engine["transforms"] = json!(ops); }
                if let Some(index) = position {
                    paired.push((index, engine));
                } else if mpm { engines.insert(0, engine); } else { engines.push(engine); }
            }
        }
        if !stub_notes.is_empty() { row["notes"] = json!(stub_notes.repeat(engines.len())); }
        engines.sort_by_key(engine_order);
        if !engines.is_empty() { row["engines"] = Value::Array(engines); }
    }
    if dce_tx {
        let mut engines = Vec::new();
        for (name, transforms, parts) in std::iter::once(("dce_generic", &plain, generic)).chain(stub) {
            if parts.is_empty() { continue }
            let mpm = name == "dce_stub_data" && selected.is_some_and(|c|
                c.buffer == Buffer::DceStub && &c.transforms == transforms);
            for app in ["dcerpc", "smb"] {
                if rule.header.smb && app != "smb" { continue }
                let app = if rule.detection.buffers.detected(app) { app } else { "unknown" };
                for (reverse, side) in [(false, "toserver"), (true, "toclient")] {
                    if !direction(rule, reverse) { continue }
                    let engine = json!({"name":name,"direction":side,"is_mpm":mpm,
                        "app_proto":app,"progress":0,"matches":parts});
                    add_engine(&mut engines, engine, transforms);
                }
            }
        }
        if !stub_notes.is_empty() {
            let copies = engines.iter().filter(|e| e["name"] == "dce_stub_data").count();
            row["notes"] = json!(stub_notes.repeat(copies));
        }
        row["engines"] = Value::Array(engines);
    }
    if rule.filestore {
        files.push((("files", 0, 0, None), &plain, vec![json!({"name":"filestore"})]));
    }
    if !files.is_empty() {
        let mut engines = Vec::new();
        for ((name, record, file, bound), transforms, checks) in files {
            let mpm = selected.is_some_and(|c| c.file_buffer() == Some(name) && &c.transforms == transforms);
            let position = paired_http.then(|| rule.conditions.iter().position(|test| match test {
                Condition::FileSize(..) => name == "files",
                Condition::Content(c) => c.file_buffer() == Some(name) && c.side == bound &&
                    c.record_instance == record && c.file_instance == file && c.transforms == *transforms,
                _ => false,
            }).unwrap_or(usize::MAX));
            // File buffers are shared across parsers. Register in the
            // same order as the transaction inspector. Its fast patterns
            // go to the head and the other checks follow parser progress.
            for (app, progress) in [("nfs", 0), ("smb", 0), ("ftp", 0), ("ftp-data", 0),
                                    ("http", 3), ("http2", 2), ("smtp", 1)] {
                if !shared_file && !match app {
                    "smtp" => rule.header.smtp,
                    "smb" => rule.header.smb,
                    "nfs" => rule.header.nfs,
                    "ftp" => rule.header.ftp,
                    "ftp-data" => rule.header.transfer,
                    "http" => rule.header.http && rule.header.http_version != Some(2),
                    _ => rule.header.http && rule.header.http_version != Some(1),
                } { continue }
                for (reverse, side) in [(true, "toclient"), (false, "toserver")] {
                    if !inspect_side(reverse) || (reverse && app == "smtp") ||
                            bound.is_some_and(|dir| dir != reverse) { continue }
                    let mut engine = json!({"name":name,"direction":side,"is_mpm":mpm,
                        "app_proto":app,"progress":progress,"matches":checks});
                    if app == "http2" && states.http2 { engine["sub_state"] = json!("stream"); }
                    let ops: Vec<_> = transforms.names().map(|n| json!({"name":n})).collect();
                    if !ops.is_empty() { engine["transforms"] = Value::Array(ops); }
                    if let Some(index) = position {
                        paired.push((index, engine));
                    } else {
                        insert_by_progress(&mut engines, engine);
                    }
                }
            }
        }
        if !stub_notes.is_empty() { row["notes"] = json!(stub_notes.repeat(engines.len())); }
        if flush && selected.is_some_and(|c| c.file_buffer() == Some("file_data")) {
            row["notes"] = json!(["mpm in file_data combined with stream match leads to stream buffering"]);
        }
        row.as_object_mut().unwrap().entry("engines").or_insert_with(|| json!([]))
            .as_array_mut().unwrap().extend(engines);
    }
    if paired_http {
        // HTTP fields and file selectors register in declaration order.
        paired.sort_by_key(|(index, _)| *index);
        let mut engines = Vec::new();
        for (_, engine) in paired { insert_by_progress(&mut engines, engine); }
        if flush && selected.is_some_and(|c| c.buffer == Buffer::Http(crate::http::Buffer::RequestBody)) {
            row["notes"] = json!(["mpm in http_client_body combined with stream match leads to stream buffering"]);
        }
        if !engines.is_empty() { row["engines"] = Value::Array(engines); }
    }
    if rule.tx_event_count > 0 {
        let events = vec![json!({"name":"app-layer-event"}); rule.tx_event_count];
        let list = row.as_object_mut().unwrap().entry("engines").or_insert_with(|| json!([]))
            .as_array_mut().unwrap();
        // Transaction events run at progress zero. A later registration
        // can follow the head fast pattern but precede another instance
        // of that same pattern registered for a different protocol.
        let mut at = if rule.tx_event_after_buffer {
            let first = usize::from(list.first().is_some_and(|e| e["is_mpm"] == true));
            first + list[first..].iter().take_while(|e| e["progress"] == 0).count()
        } else {
            list.iter().take_while(|e| e["is_mpm"] == true).count()
        };
        for (reverse, side) in [(false, "toserver"), (true, "toclient")] {
            if inspect_side(reverse) && http_side(reverse) {
                list.insert(at, json!({"name":"app-layer-events","direction":side,"is_mpm":false,
                    "app_proto":"unknown","progress":0,"matches":events}));
                at += 1;
            }
        }
    }
    if !matches.is_empty() && rule.dns_frame {
        row["frame_engines"] = json!([{"name":format!("{}.pdu", rule.header.dns.unwrap_or_default().name()),"is_mpm":selected.is_some(),"matches":matches}]);
    } else if !matches.is_empty() && (stream || application && stateful) && row.get("engines").is_some() {
        let mpm = selected.is_some_and(|c| matches!(c.buffer, Buffer::Payload));
        let list = row["engines"].as_array_mut().unwrap();
        for label in ["toserver", "toclient"] {
            if !flags.contains(&label) { continue }
            list.insert(if mpm { 0 } else { list.len() }, json!({"name":"stream", "direction":label, "app_proto":"unknown",
                "progress":0, "is_mpm":mpm, "matches":matches}));
        }
    } else if !matches.is_empty() {
        row["pkt_engines"].as_array_mut().unwrap().push(json!({"name":"payload", "is_mpm":selected.is_some()}));
        row["lists"]["payload"] = json!({"matches":matches});
        if !stub_notes.is_empty() { row["notes"] = json!(stub_notes); }
    }
    if rule.conditions.iter().any(|c| matches!(c, Condition::Content(first) if
        std::iter::once(first).chain(&first.following).any(super::pcre::cluster))) {
        row.as_object_mut().unwrap().entry("notes").or_insert_with(|| json!([]))
            .as_array_mut().unwrap().push(json!(r"pcre with \X (Unicode extended grapheme cluster) may be slow"));
    }
    if rule.fast_pattern_only {
        row.as_object_mut().unwrap().entry("notes").or_insert_with(|| json!([]))
            .as_array_mut().unwrap().push(json!("'fast_pattern:only' option is silently ignored and is interpreted as regular 'fast_pattern'"));
    }
    if rule.rawbytes_pcre {
        row.as_object_mut().unwrap().entry("notes").or_insert_with(|| json!([]))
            .as_array_mut().unwrap().push(json!("'/B' (rawbytes) option is a no-op and is silently ignored"));
    }
    if let Some(phases) = rule.session_names() {
        checks.push(json!({"name":"tcp.session", "tcp_session":{"phases":phases}}));
    }
    if event && !payload && !transaction {
        row["type"] = json!(if rule.decoder_only() { "de_only" } else { "pkt" });
        row["match_policy"]["scope"] = json!("packet");
    }
    if !checks.is_empty() {
        row["pkt_engines"].as_array_mut().unwrap().push(json!({"name":"packet","is_mpm":false}));
        declaration_order(rule, &mut checks, false);
        row["lists"]["packet"] = json!({"matches":checks});
    }
    row
}

// Packet and stream tests can depend on a write from transaction
// inspection. Keep the producer ordering consistent with the rule order.
fn flowbit_sources(rules: &[Rule]) -> BTreeMap<&str, Vec<(usize, u32)>> {
    let mut writers: BTreeMap<&str, Vec<(usize, u32)>> = BTreeMap::new();
    let mut state_tests = BTreeSet::new();
    for (i, rule) in rules.iter().enumerate().filter(|(_, r)| r.vars.bit_count() != 0) {
        if rule_json(rule)["type"] != "app_tx" { continue }
        state_tests.extend(rule.vars.required_bits());
        for bit in rule.vars.set_bits() { writers.entry(bit).or_default().push((i, rule.sid)); }
    }
    writers.retain(|bit, _| !state_tests.contains(bit));
    writers
}

fn add_dependencies(rule: &Rule, row: &mut Value, writers: &BTreeMap<&str, Vec<(usize, u32)>>) {
    let mut pairs = Vec::new();
    for name in rule.vars.required_bits() {
        if let Some(sources) = writers.get(name) {
            pairs.extend(sources.iter().map(|&(i, sid)| (i, sid, name)));
        }
    }
    if pairs.is_empty() { return }
    pairs.sort_unstable();
    pairs.dedup();
    let (sids, names): (Vec<_>, Vec<_>) = pairs.into_iter().map(|(_, sid, name)| (sid, name)).unzip();
    row["dependencies"]["flowbits"]["upstream"]["state_modifying_rules"] = json!({"sids":sids,"names":names});
    let mut engines = Vec::new();
    if let Some(matches) = row["lists"].as_object_mut().and_then(|lists| lists.remove("payload")) {
        let mpm = row["mpm"]["buffer"] == "payload";
        if let Some(packet) = row["pkt_engines"].as_array_mut() { packet.retain(|v| v["name"] != "payload"); }
        for (reverse, side) in [(true, "toclient"), (false, "toserver")] {
            if direction(rule, reverse) {
                engines.push(json!({"name":"stream", "direction":side, "app_proto":"unknown", "progress":0,
                    "is_mpm":mpm, "matches":matches["matches"]}));
            }
        }
    }
    row["engines"] = Value::Array(engines);
}

fn fast_text(bytes: &[u8], nocase: bool) -> String {
    use std::fmt::Write;
    let mut text = String::new();
    for &byte in bytes {
        let byte = if nocase { byte.to_ascii_lowercase() } else { byte };
        match byte {
            b'\\' => text.push_str("\\\\"),
            b' '..=b'~' if byte != b'"' => text.push(char::from(byte)),
            _ => write!(text, "\\x{byte:02X}").unwrap(),
        }
    }
    text
}

fn fast_report(rule: &Rule, out: &mut impl Write) -> std::io::Result<Option<usize>> {
    let selected = pattern(rule);
    if let Some(filter) = text::prefilter(rule, selected) {
        writeln!(out, "        Prefilter on: {filter}\n")?;
        return Ok(None);
    }
    let Some(c) = selected else {
        writeln!(out, "        No content present\n")?;
        return Ok(None);
    };
    let m = c.modifiers.as_deref();
    let mut flags = Vec::new();
    if c.offset_set { flags.push("Offset"); }
    if c.start || c.depth.is_some() { flags.push("Depth"); }
    if m.is_some_and(|m| m.within.is_some()) { flags.push("Within"); }
    if m.is_some_and(|m| m.distance.is_some()) { flags.push("Distance"); }
    if c.nocase { flags.push("Nocase"); }
    if c.negative { flags.push("Negated"); }
    if flags.is_empty() { flags.push("None"); }
    let yes = |value| if value { "yes" } else { "no" };
    let raw = matches!(c.buffer, Buffer::Payload);
    let label = if raw { "content".into() } else { buffers::label(rule, c) };
    writeln!(out, "        Fast pattern matcher: {label}")?;
    writeln!(out, "        Flags: {}", flags.join(" "))?;
    writeln!(out, "        Fast pattern set: {}", yes(c.fast_pattern))?;
    writeln!(out, "        Fast pattern only set: {}", yes(c.only))?;
    writeln!(out, "        Fast pattern chop set: {}", yes(c.fast_slice.is_some()))?;
    if let Some((offset, length)) = c.fast_slice {
        writeln!(out, "        Fast pattern offset, length: {offset}, {length}")?;
    }
    writeln!(out, "        Original content: {}", fast_text(&c.bytes, c.nocase))?;
    writeln!(out, "        Final content: {}\n", fast_text(c.fast_bytes(), c.nocase))?;
    // Only static match lists take part in the summary.
    Ok(raw.then(|| c.fast_bytes().len()))
}

// The two human-readable reports open during initialization. Keep
// their handles until the compiled rules are available. JSON is an
// independent output even when the text report selects warnings only.
pub(crate) struct Files {
    pub(super) names: Names,
    listings: std::sync::Mutex<Listings>,
    warnings_only: bool,
    states: SubStates,
}

struct Listings {
    fast: Option<BufWriter<std::fs::File>>,
    rules: Option<BufWriter<std::fs::File>>,
    sizes: Vec<usize>,
    views: patterns::Views,
}

impl Files {
    pub(crate) fn open(config: &Config) -> Result<Self> {
        let dir = Path::new(config.get("default-log-dir").map_or(".", String::as_str));
        let line = "-".repeat(67);
        let date = chrono::Local::now();
        let open = |name| -> std::io::Result<_> {
            let mut out = BufWriter::new(std::fs::File::create(dir.join(name))?);
            writeln!(out, "{line}\nDate: {}\n{line}", date.format("%d/%m/%Y -- %H:%M:%S"))?;
            Ok(out)
        };
        let warnings_only = config.get("engine-analysis.rules")
            .is_some_and(|s| s.eq_ignore_ascii_case("warnings-only"));
        let fast = enabled(config, "engine-analysis.rules-fast-pattern")
            .then(|| open("rules_fast_pattern.txt")).transpose()?;
        let rules = (enabled(config, "engine-analysis.rules") || warnings_only)
            .then(|| open("rules_analysis.txt")).transpose()?;
        let rules_enabled = rules.is_some();
        let listings = std::sync::Mutex::new(Listings {
            fast, rules, sizes: Vec::new(), views: Views::new(config),
        });
        Ok(Self { names: Names::new(rules_enabled), listings, warnings_only, states: SubStates::new(config) })
    }

    // Listings preserve source order and every accepted revision. The
    // later JSON pass uses the installed, ordered set of signatures.
    pub(super) fn accepted(&self, rule: &Rule, config: &Config) -> Result<()> {
        let mut listings = self.listings.lock().unwrap();
        if let Some(out) = &mut listings.fast {
            writeln!(out, "== Sid: {} ==\n{}\n    Fast Pattern analysis:", rule.sid,
                rule.source.as_deref().unwrap_or_default())?;
            if let Some(n) = fast_report(rule, out)? { listings.sizes.push(n); }
        }
        if listings.rules.is_some() { listings.views.register(rule); }
        if let Some(out) = &mut listings.rules {
            text::write(rule, &describe_rule(rule, self.states, None), config, self.warnings_only, out)?;
        }
        Ok(())
    }

    pub(super) fn rejected(&self, line: &str, path: &Path, number: usize) -> Result<()> {
        let mut listings = self.listings.lock().unwrap();
        let Listings { rules, fast, .. } = &mut *listings;
        // With both reports enabled the failure is printed just once,
        // in the fast pattern file. A fast-pattern-only run omits it.
        if let Some(rules) = rules {
            let out = fast.as_mut().unwrap_or(rules);
            writeln!(out, "== Sid: UNKNOWN ==\n{line}\n    FAILURE: invalid rule.")?;
            writeln!(out, "    File: {}.\n    Line: {number}.\n", path.display())?;
        }
        Ok(())
    }

    pub(super) fn announce(&self, config: &Config) -> Result<()> {
        let dir = Path::new(config.get("default-log-dir").map_or(".", String::as_str));
        let listings = self.listings.lock().unwrap();
        if listings.fast.is_some() {
            super::log_load(config, &format!("Info: detect: Engine-Analysis for fast_pattern printed to file - {}",
                dir.join("rules_fast_pattern.txt").display()))?;
        }
        if listings.rules.is_some() {
            super::log_load(config, &format!("Info: detect: Engine-Analysis for rules printed to file - {}",
                dir.join("rules_analysis.txt").display()))
        } else {
            super::log_load(config, "Info: detect: Engine-Analysis for rules disabled in conf file.")
        }
    }
}

/// Group profiling is independent of the optional analysis listings.
/// Run after rule ordering, including during -T and ordinary startup.
pub(crate) fn write_groups(rules: &[Rule], config: &Config) -> Result<()> {
    if !enabled(config, "detect.profiling.grouping.dump-to-disk") { return Ok(()) }
    let dir = Path::new(config.get("default-log-dir").map_or(".", String::as_str));
    let report = super::groups::grouping(rules, config)?;
    // A profiling destination is optional. As in RulesDumpGrouping,
    // a failed open or write cannot prevent inspection from starting.
    if let Ok(file) = std::fs::File::create(dir.join("rule_group.json")) {
        let mut file = BufWriter::new(file);
        if let Err(err) = serde_json::to_writer(&mut file, &report) {
            if !err.is_io() { return Err(err.into()) }
        }
        let _ = file.flush();
    }
    Ok(())
}

pub(crate) fn write(files: Files, rules: &[Rule], config: &Config, firewall: Option<&crate::firewall::Firewall>) -> Result<()> {
    let dir = Path::new(config.get("default-log-dir").map_or(".", String::as_str));
    let open = |name| std::fs::File::create(dir.join(name)).map(BufWriter::new);
    let Listings { rules: listing, fast, sizes, views } = files.listings.into_inner().unwrap();
    let mut patterns = patterns::Patterns::new(views);
    let dump_patterns = listing.is_some();
    if let Some(mut listing) = listing {
        listing.flush()?;
        let mut json = open("rules.json")?;
        if let Some(fw) = firewall { fw.write_rules(&mut json)?; }
        files.names.write(rules, dir);
        let writers = flowbit_sources(rules);
        for rule in rules {
            let mut entries = Vec::new();
            let mut row = describe_rule(rule, files.states, Some(&mut entries));
            add_dependencies(rule, &mut row, &writers);
            patterns.add(rule, &row, entries);
            writeln!(json, "{row}")?;
        }
        json.flush()?;
    }
    if let Some(mut text) = fast {
        writeln!(text, "============\nSummary:\n============")?;
        if let (Some(min), Some(max)) = (sizes.iter().min(), sizes.iter().max()) {
            let n = sizes.len();
            let avg = (sizes.iter().sum::<usize>() as f64 / n as f64) as f32;
            writeln!(text, "packet/stream payload, smallest pattern {min} byte(s), longest pattern {max} byte(s), number of patterns {n}, avg pattern len {avg:.2} byte(s)")?;
        }
        text.flush()?;
    }
    if dump_patterns {
        let mut file = open("patterns.json")?;
        writeln!(file, "{}", patterns.report())?;
        file.flush()?;
    }
    Ok(())
}
