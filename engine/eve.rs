use crate::driver::{Alert, FlowRecord, Sink, Stats};
use crate::flow::Flow;
use crate::decode::{word, Protocol};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Local, Utc};
use serde_json::{json, Value};
use std::io::{self, Write};

pub(crate) fn address(ip: std::net::IpAddr) -> String {
    format_ip(ip, false)
}

// Format the wire address before deriving flow, target and tunnel fields.
// A forwarded HTTP header has its own spelling, even with compression on.
pub(crate) fn format_ip(ip: std::net::IpAddr, compress: bool) -> String {
    if compress { return ip.to_string() }
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => {
            let [a, b, c, d, e, f, g, h] = v6.segments();
            format!("{a:04x}:{b:04x}:{c:04x}:{d:04x}:{e:04x}:{f:04x}:{g:04x}:{h:04x}")
        }
    }
}

mod clock;
mod delivery;
pub(crate) use delivery::Delivery as PacketDelivery;
mod dns_log;
mod transport;
pub(crate) use clock::{fast_time, timestamp};

// SCTime_t retains the low 20 bits of tv_usec. Its formatter
// pads to at least six digits, even for a fraction above 999999.
pub(crate) fn capture_time(t: DateTime<Utc>, carry: bool) -> String {
    if !carry { return timestamp(t) }
    let raw = (t - chrono::TimeDelta::seconds(1)).with_timezone(&Local);
    format!("{}.{:07}{}", raw.format("%Y-%m-%dT%H:%M:%S"),
        1_000_000 + t.timestamp_subsec_micros(), raw.format("%z"))
}

fn ssh_frame(f: &crate::ssh::Frame, reverse: bool, available: bool) -> Value {
    let missing;
    let bytes = if available { f.bytes.as_slice() } else {
        missing = format!("[{} bytes missing]", f.length);
        missing.as_bytes()
    };
    json!({"type":f.name, "id":f.id, "stream_offset":f.offset, "length":f.length,
        "direction":if reverse { "toclient" } else { "toserver" }, "complete":true, "tx_id":0,
        "payload":STANDARD.encode(bytes), "payload_printable":printable_ascii(bytes)})
}

fn smb_metadata(event: &mut Value, tx: &Value) {
    event["smb"] = tx.clone();
    #[cfg(not(feature = "debug"))]
    if let Some(fields) = event["smb"].as_object_mut() {
        fields.remove("request_done");
        fields.remove("response_done");
    }
}

fn ssh_transaction(event: &mut Value, state: &crate::ssh::State) {
    event["tx_id"] = json!(0);
    for (dir, key) in ["ts_progress", "tc_progress"].iter().enumerate() {
        event[*key] = json!(crate::firewall::SSH[dir][state.sides[dir].progress()]);
    }
}

fn ssh_metadata(event: &mut serde_json::Value, state: &crate::ssh::State) {
    for (name, side) in ["client", "server"].into_iter().zip(&state.sides) {
        if let Some((error, state)) = side.failure {
            event["ssh"][name] = json!({"error": error, "state": state});
        }
        if side.protocol.is_empty() { continue }
        event["ssh"][name]["proto_version"] = json!(crate::ssh::display(&side.protocol));
        event["ssh"][name]["software_version"] = json!(crate::ssh::display(&side.software));
        if !side.hash.is_empty() {
            event["ssh"][name]["hassh"] = json!({"hash": String::from_utf8_lossy(&side.hash),
                "string": String::from_utf8_lossy(&side.algorithms)});
        }
    }
}

fn http2_progress(event: &mut Value, tx: &crate::http2::Transaction) {
    event["sub_state"] = json!(if tx.stream == 0 { "global" } else { "stream" });
    for (dir, key) in ["ts_progress", "tc_progress"].into_iter().enumerate() {
        let states: &[&str] = if tx.stream == 0 { &crate::firewall::H2_GLOBAL[dir] }
            else { &crate::firewall::H2_STREAM[dir] };
        // On the stream limit all open transactions advance to the stream
        // terminal state. Global transactions have no label for that state.
        if let Some(state) = states.get(tx.sides[dir].progress) {
            event[key] = json!(state);
        }
    }
}

fn imap_progress(event: &mut Value, tx: &crate::imap::ImapTransaction) {
    let [request, response] = tx.progress();
    event["ts_progress"] = json!(if request { "request_complete" } else { "request_in_progress" });
    event["tc_progress"] = json!(if response { "response_complete" } else { "response_in_progress" });
}

fn http_progress_labels(tx: suricata_htp::native::View<'_>) -> [Option<&'static str>; 2] {
    let (req, resp) = tx.progress();
    [crate::firewall::HTTP[0].get(req as usize).copied(),
        crate::firewall::HTTP[1].get(resp as usize).copied()]
}

fn http_progress(event: &mut Value, tx: suricata_htp::native::View<'_>) {
    for (key, progress) in ["ts_progress", "tc_progress"].into_iter().zip(http_progress_labels(tx)) {
        if let Some(label) = progress {
            event[key] = json!(label);
        }
    }
}

impl Flow {
    fn timeout_timestamp(&self) -> String {
        capture_time(self.timeout_time, self.timeout_carry)
    }

    fn reverse_tuple(&self, event: &mut Value, compress: bool) {
        event["src_ip"] = json!(format_ip(self.dst, compress));
        event["dest_ip"] = json!(format_ip(self.src, compress));
        event["src_port"] = json!(self.ports[1]);
        event["dest_port"] = json!(self.ports[0]);
    }

    fn application(&self, proto: &str, number: Option<u64>, rule: Option<&crate::rules::Rule>, reverse: bool, compress: bool) -> Value {
        let mut event = self.event(if rule.is_some() { "alert" } else { proto }, compress);
        if let Some(rule) = rule {
            // Format each address once. The embedded endpoints always
            // follow the flow, even for a packet in the reply direction.
            let (src, dst) = (event["src_ip"].clone(), event["dest_ip"].clone());
            let summary = &mut event["flow"];
            summary["src_ip"] = src;
            summary["dest_ip"] = dst;
            summary["src_port"] = self.ports[0].into();
            summary["dest_port"] = self.ports[1].into();
            if reverse {
                let source = event["src_ip"].take();
                let destination = std::mem::replace(&mut event["dest_ip"], source);
                event["src_ip"] = destination;
                event["src_port"] = self.ports[1].into();
                event["dest_port"] = self.ports[0].into();
            }
            let blocked = self.app_alerts.rate_action(rule.rank, None) == Some(crate::rules::Action::Drop);
            event["alert"] = signature(rule, blocked, &event);
            event["app_proto"] = json!(proto);
            event["direction"] = json!(if reverse { "to_client" } else { "to_server" });
        } else {
            event.as_object_mut().unwrap().remove("flow");
        }
        if let Some(tags) = self.packet_vlan.as_deref().filter(|_| number.is_some()) {
            if tags.is_empty() { event.as_object_mut().unwrap().remove("vlan"); }
            else { event["vlan"] = json!(tags); }
        }
        if let Some(vars) = self.vars.packet.as_ref().filter(|_| number.is_some() || rule.is_some() ||
                matches!(proto, "http" | "stream_tcp")) {
            Self::add_packet_vars(vars, &mut event);
        }
        if number.is_none() {
            // A timeout is a synthetic packet on the inner flow. The
            // encapsulating wire packet is no longer the event source.
            event["pkt_src"] = json!("stream (flow timeout)");
            event["timestamp"] = json!(self.timeout_timestamp());
        } else if self.context.recursion() != 0 {
            tunnel_metadata(&mut event, self.context, number.filter(|_| rule.is_some()), reverse, compress);
        } else if let Some(number) = number {
            event["pcap_cnt"] = json!(number);
            event["pkt_src"] = json!("wire/pcap");
        }
        event
    }

    fn event(&self, event_type: &str, compress: bool) -> Value {
        // Leave room for the packet and protocol fields appended by the
        // logger. Move formatted strings directly into the ordered maps.
        let mut event = Value::Object(serde_json::Map::with_capacity(18));
        event["timestamp"] = if event_type == "flow" { self.timeout_timestamp() }
            else { capture_time(self.packet_time, self.packet_carry) }.into();
        event["flow_id"] = self.public_id.into();
        event["event_type"] = event_type.into();
        event["src_ip"] = format_ip(self.src, compress).into();
        event["dest_ip"] = format_ip(self.dst, compress).into();
        event["proto"] = self.proto.name().into();
        event["ip_v"] = if self.src.is_ipv4() { 4 } else { 6 }.into();
        if matches!(event_type, "flow" | "alert") {
            let size = if event_type == "flow" { 13 } else { 9 };
            let mut flow = Value::Object(serde_json::Map::with_capacity(size));
            flow["pkts_toserver"] = self.packets[0].into();
            flow["pkts_toclient"] = self.packets[1].into();
            flow["bytes_toserver"] = self.bytes[0].into();
            flow["bytes_toclient"] = self.bytes[1].into();
            flow["start"] = capture_time(self.start, self.start_carry).into();
            if self.bypassed {
                flow["bypassed"] = json!({"pkts_toserver":0,"pkts_toclient":0,
                    "bytes_toserver":0,"bytes_toclient":0});
            }
            event["flow"] = flow;
        } else {
            // Application logs remove this slot after adding the endpoint
            // fields. Preserve their order without allocating a summary.
            event["flow"] = Value::Null;
        }
        if let Some(name) = self.interface.as_deref() { event["in_iface"] = json!(name); }
        if let Some(tx) = self.transfer.as_ref().filter(|tx| tx.size != 0) {
            event["parent_id"] = json!(tx.parent);
        }
        if let Some(id) = self.context.tunnel_id { event["tunnel_id"] = json!(id); }
        if let Some(id) = self.context.tenant_id.filter(|&id| id != 0) { event["tenant_id"] = json!(id); }
        self.add_vars(&mut event);
        if !self.context.vlan().is_empty() {
            event["vlan"] = json!(self.context.vlan());
        }
        if let Some(spi) = self.spi {
            // Only flow and its derived netflow records include the ESP index.
            if event_type == "flow" { event["spi"] = json!(spi); }
        } else if self.proto.is_icmp() {
            event["icmp_type"] = json!(self.kind);
            event["icmp_code"] = json!(self.code);
        } else if !matches!(self.proto, Protocol::IpTunnel(_)) {
            event["src_port"] = json!(self.ports[0]);
            event["dest_port"] = json!(self.ports[1]);
        }
        event
    }

    fn add_packet_vars(vars: &[(String, Vec<u8>)], event: &mut Value) {
        event["metadata"]["pktvars"] = json!(vars.iter().map(|(name, value)|
            json!({(name):String::from_utf8_lossy(value)})).collect::<Vec<_>>());
    }

    fn add_scores(vars: &crate::variables::Variables, event: &mut Value) {
        for score in vars.entropy.borrow().iter() {
            let value = score.value;
            // The reference JSON builder uses the shortest representation
            // of an entropy score, including integers such as 0 and 2.
            event["metadata"]["entropy"][score.name.as_ref()] = if value.fract() == 0.0 {
                json!(value as i64)
            } else { json!(value) };
        }
    }

    fn add_vars(&self, event: &mut Value) {
        if self.vars.threshold { event["metadata"] = json!({}); }
        Self::add_scores(&self.vars, event);
        if !self.vars.named().strings.is_empty() {
            event["metadata"]["flowvars"] = json!(self.vars.named().strings.iter().map(|(name, value)|
                json!({(name): String::from_utf8_lossy(value)})).collect::<Vec<_>>());
        }
        if !self.vars.named().bits.is_empty() || self.vars.unnamed_bit {
            let mut bits = Vec::new();
            let mut ids = Vec::new();
            let mut labels = Vec::new();
            for name in &self.vars.named().bits {
                if let Some(id) = name.strip_prefix("traffic/id/") { ids.push(id); }
                else if let Some(label) = name.strip_prefix("traffic/label/") { labels.push(label); }
                else { bits.push(name.as_ref()); }
            }
            if !bits.is_empty() { event["metadata"]["flowbits"] = json!(bits); }
            else if event.get("metadata").is_none() { event["metadata"] = json!({}); }
            if !ids.is_empty() { event["traffic"]["id"] = json!(ids); }
            if !labels.is_empty() { event["traffic"]["label"] = json!(labels); }
        }
        if !self.vars.named().integers.is_empty() {
            for (name, value) in &self.vars.named().integers {
                event["metadata"]["flowints"][name.as_ref()] = json!(value);
            }
        }
    }
}

// Community ID v1 uses the two endpoints in network byte order, with
// ports breaking ties on same-address flows. The digest is an event label.
fn community_id(seed: u16, proto: Protocol, src: std::net::IpAddr,
                dst: std::net::IpAddr, ports: [u16; 2]) -> String {
    use sha1::{Digest, Sha1};
    use std::net::IpAddr;
    let mut endpoints = [(src, ports[0]), (dst, ports[1])];
    endpoints.sort_unstable();
    let mut hash = Sha1::new();
    hash.update(seed.to_be_bytes());
    for (address, _) in endpoints {
        match address {
            IpAddr::V4(ip) => hash.update(ip.octets()),
            IpAddr::V6(ip) => hash.update(ip.octets()),
        }
    }
    hash.update([proto.number(), 0]);
    for (_, port) in endpoints { hash.update(port.to_be_bytes()); }
    format!("1:{}", STANDARD.encode(hash.finalize()))
}

pub(crate) fn text(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_owned();
    }
    bytes.iter().map(|b| {
        if b.is_ascii() { char::from(*b).to_string() } else { format!("\\x{b:02x}") }
    }).collect()
}

fn printable_ascii(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| if (32..127).contains(&b) || matches!(b, 10 | 13) {
        char::from(b)
    } else { '.' }).collect()
}

fn frame_json(frame: crate::frames::Frame<'_>, reverse: bool) -> Value {
    let data = &frame.bytes[..frame.bytes.len().min(4095)];
    let mut value = json!({"type":frame.kind, "id":frame.id, "stream_offset":frame.offset,
        "length":frame.length, "direction":if reverse { "toclient" } else { "toserver" },
        "payload":STANDARD.encode(data), "payload_printable":printable_ascii(data), "complete":frame.complete});
    if let Some(id) = frame.tx { value["tx_id"] = json!(id); }
    value
}

fn application_frame_json(flow: &Flow, frame: crate::frames::Frame<'_>, reverse: bool) -> Value {
    let mut preview = Vec::new();
    let frame = if flow.proto == Protocol::Tcp && frame.kind != "stream" {
        frame.acknowledged(flow, usize::from(reverse), &mut preview)
    } else if flow.proto == Protocol::Udp {
        crate::frames::Frame { bytes: &frame.bytes[..frame.bytes.len().min(256)], ..frame }
    } else { frame };
    frame_json(frame, reverse)
}

fn http_frame_json(frame: &suricata_htp::native::Frame, id: usize, reverse: bool, stream: bool) -> Value {
    let mut preview = Vec::new();
    let mut cursor = 0;
    for &(end, length) in &frame.gaps {
        if end > 4096 { break }
        preview.extend_from_slice(&frame.data[cursor..end]);
        preview.extend_from_slice(format!("[{length} bytes missing]").as_bytes());
        cursor = end;
    }
    let visible = frame.data.len().saturating_sub(frame.pending).min(4096);
    if cursor < visible { preview.extend_from_slice(&frame.data[cursor..visible]); }
    if frame.complete && frame.pending != 0 {
        preview.extend_from_slice(format!("[{} bytes missing]", frame.pending).as_bytes());
    }
    let bytes = &preview[..preview.len().min(4096)];
    json!({"type":if reverse { "response" } else { "request" }, "id":id + 1 + usize::from(stream),
        "direction":if reverse { "toclient" } else { "toserver" }, "stream_offset":frame.offset,
        "length":frame.length, "payload":STANDARD.encode(bytes), "payload_printable":String::from_utf8_lossy(bytes),
        "complete":(frame.complete || frame.pending == 0) && frame.retained() && frame.length <= 4096, "tx_id":id})
}

// With no visible TCP region the reference writer reports the unsigned
// distance from the frame offset to a zero right edge. Keep that wire
// representation in EVE only. Never use the value to index a buffer.
fn empty_region_length(offset: u64) -> Value {
    json!(0u64.wrapping_sub(offset))
}

fn smtp_frame_json(frame: &crate::smtp::Frame, acknowledged: Option<usize>) -> Value {
    let mut value = json!({"type": frame.kind, "id": frame.id,
        "direction": if frame.reverse { "toclient" } else { "toserver" },
        "stream_offset": frame.offset, "length": frame.length + frame.preview});
    if frame.abandoned { value["length"] = empty_region_length(frame.offset as u64); }
    if let Some(tx) = frame.tx { value["tx_id"] = json!(tx); }
    // Frame detection can see unacknowledged bytes in inline mode.
    // The JSON logger reads only the acknowledged prefix of the stream.
    let source = if frame.kind == "stream" || frame.kind == "data" &&
            !frame.prefix.is_empty() && !frame.pruned { &frame.prefix[..] }
        else if frame.inspected == 0 { &frame.bytes[..] } else { &[] };
    let limit = acknowledged.unwrap_or(usize::MAX).min(4095);
    let mut bytes = source[..limit.min(source.len())].to_vec();
    if frame.complete && bytes.len() < frame.length && bytes.len() < 4095 {
        let missing = format!("[{} bytes missing]", frame.length - bytes.len());
        bytes.extend_from_slice(&missing.as_bytes()[..(4095 - bytes.len()).min(missing.len())]);
    }
    if !bytes.is_empty() {
        value["payload"] = json!(STANDARD.encode(&bytes));
        value["payload_printable"] = json!(printable_ascii(&bytes));
        value["complete"] = json!(frame.complete);
    }
    value
}

fn fragment_source(event: &mut Value, number: u64, ipv6: bool, alert: bool) {
    event["pkt_src"] = json!("defrag");
    event.as_object_mut().unwrap().remove("pcap_cnt");
    if alert {
        event["tunnel"] = json!({
            "src_ip": event["src_ip"], "dest_ip": event["dest_ip"],
            "src_port": 0, "dest_port": 0, "depth": 0,
            "proto": if ipv6 { json!("IPv6-Frag") } else { event["proto"].clone() },
            "pcap_cnt": number, "pkt_src": "wire/pcap"
        });
    }
}

fn tunnel_metadata(event: &mut Value, context: crate::decode::Context, number: Option<u64>, reverse: bool, compress: bool) {
    let source = if context.gre.is_some() { "gre tunnel" }
        else if let Some(v6) = context.ip_parent_v6 { if v6 { "ipv6 tunnel" } else { "ipv4 tunnel" } }
        else if let Some(layer) = context.overlay { layer.kind.source() }
        else { return };
    event["pkt_src"] = json!(source);
    event.as_object_mut().unwrap().remove("pcap_cnt");
    let (Some((src, dst)), Some(number)) = (context.tunnel, number) else { return };
    let (src, dst) = if reverse && matches!(context.root_proto, 4 | 41) { (dst, src) } else { (src, dst) };
    let (proto, ports) = match context.root_proto {
        4 | 41 => (Protocol::IpTunnel(context.root_proto).name(), [0, 0]),
        47 => ("GRE", [0, 0]),
        _ => ("UDP", context.overlay.map_or([0, 0], |layer| layer.ports)),
    };
    event["tunnel"] = json!({"src_ip":format_ip(src, compress), "dest_ip":format_ip(dst, compress),
        "src_port":ports[0], "dest_port":ports[1], "proto":proto, "depth":context.recursion(),
        "pcap_cnt":number, "pkt_src":"wire/pcap"});
}

fn flow_macs(flow: &Flow, dir: usize) -> Value {
    let addresses = |i| flow.mac_addresses(i).map(|a| mac(a)).collect::<Vec<_>>();
    json!({"src_macs":addresses(dir), "dest_macs":addresses(1 - dir)})
}

fn mac(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02x}")).collect::<Vec<_>>().join(":")
}

fn packet_tuple(event: &mut Value, p: &crate::decode::Packet, compress: bool) {
    event["src_ip"] = format_ip(p.src, compress).into();
    event["dest_ip"] = format_ip(p.dst, compress).into();
    event["proto"] = json!(p.proto.name());
    event["ip_v"] = json!(if p.src.is_ipv4() { 4 } else { 6 });
    if p.proto.is_icmp() {
        event["icmp_type"] = json!(p.header[0]);
        event["icmp_code"] = json!(p.header[1]);
        event.as_object_mut().unwrap().remove("src_port");
        event.as_object_mut().unwrap().remove("dest_port");
    } else if p.proto == Protocol::Igmp {
        crate::igmp::metadata(p, event);
    } else if !matches!(p.proto, Protocol::Gre | Protocol::IpTunnel(_) | Protocol::Other(_) | Protocol::Esp) && !matches!(p.proto, Protocol::Fragment(n) if !matches!(n, 6 | 17 | 132)) {
        if let Some(chunks) = &p.sctp { event["sctp"] = chunks.metadata(); }
        event["src_port"] = json!(p.ports[0]);
        event["dest_port"] = json!(p.ports[1]);
    }
}

pub(crate) mod timeout;

fn packet_info(event: &mut Value, link: u32, frame: &[u8]) {
    let name = match link {
        0 => "NULL", 1 => "EN10MB", 9 => "PPP", 101 => "RAW", 104 => "C_HDLC", 108 => "LOOP", 113 => "LINUX_SLL",
        228 => "IPv4", 229 => "IPv6", 276 => "LINUX_SLL2", 778 => "GRE_RAW", _ => "Unknown",
    };
    event["packet"] = json!(STANDARD.encode(frame));
    let link = crate::pcap::datalink(link);
    event["packet_info"] = json!({"linktype": link, "linktype_name": name});
}

fn signature(rule: &crate::rules::Rule, blocked: bool, event: &Value) -> Value {
    let mut alert = serde_json::to_value(transport::Signature::new(rule, blocked))
        .expect("signature contains only strings and integers");
    if let Some(id) = event.get("tenant_id") { alert["tenant_id"] = id.clone(); }
    // A decoder or ARP alert has no flow-level tenant field.
    else if let Some(id) = rule.tenant { alert["tenant_id"] = json!(id); }
    if let Some(source_is_target) = rule.target {
        let endpoint = |ip: &str, port: &str| {
            let mut value = json!({"ip": event[ip]});
            if let Some(p) = event.get(port) { value["port"] = p.clone(); }
            value
        };
        alert[if source_is_target { "target" } else { "source" }] = endpoint("src_ip", "src_port");
        alert[if source_is_target { "source" } else { "target" }] = endpoint("dest_ip", "dest_port");
    }
    if let Some(source) = &rule.source { alert["rule"] = json!(source); }
    if !rule.references.is_empty() { alert["references"] = json!(rule.references); }
    if !rule.metadata.is_empty() { alert["metadata"] = json!(rule.metadata); }
    alert
}

mod stream;
mod http_log;

// Application loggers can run later in the same packet than the
// decoder. Keep one reusable copy per active worker only when an EVE
// output requests packet, Ethernet or payload fields. Never use it at EOF.
#[derive(Default)]
struct PacketData {
    number: u64,
    link: u32,
    ethernet: Option<([u8; 14], bool)>,
    frame: Vec<u8>,
    payload: Vec<u8>,
}

pub struct Writer<W, H = ()> {
    current: std::collections::HashMap<std::thread::ThreadId, PacketData>,
    hooks: H,
    open_thread: Option<fn(&mut W, std::thread::ThreadId) -> io::Result<()>>,
    worker_log: bool,
    tcp_trace: stream::Triggers,
    origin: crate::output::Origin,
    single: bool,
    shutdown_cursor: Option<u64>,
    drops: bool,
    all_drops: bool,
    alert_verdict: bool,
    ethernet: bool,
    filename: Option<String>,
    first_packet: Option<(u64, String)>,
    drop_verdict: bool,
    drop_alerts: bool,
    out: W,
    alerts: bool,
    common_metadata: bool,
    metadata: bool,
    alert_flow: bool,
    alert_app: bool,
    alert_rule: bool,
    alert_references: bool,
    alert_raw: bool,
    firewall: bool,
    // Shared destinations interleave calls from different workers. Keep
    // tentative hook metadata with the worker that owns the verdict.
    pending_hooks: std::collections::HashMap<std::thread::ThreadId, Vec<Value>>,
    pending_frames: std::collections::HashMap<std::thread::ThreadId, Vec<(Value, Option<usize>)>>,
    guess_tx: bool,
    guess_limit: u8,
    tls: Vec<TlsLogger>,
    ja3: bool,
    anomalies: bool,
    transaction_loggers: Option<std::collections::BTreeSet<String>>,
    decode_anomaly: bool,
    anomaly_header: bool,
    stream_anomaly: bool,
    file_store: bool,
    file_sha256: bool,
    file_md5: bool,
    magic: Option<String>,
    application_frames: bool,
    storing: bool,
    community_seed: Option<u16>,
    smb: bool,
    smb_types: crate::smb::LogTypes,
    tftp: bool,
    ftp_data: bool,
    ftp: bool,
    smtp: bool,
    smtp_fields: Vec<String>,
    http_log: http_log::Settings,
    mqtt: bool,
    mqtt_passwords: bool,
    mqtt_limit: usize,
    pgsql: bool,
    pgsql_passwords: bool,
    rdp: bool,
    rfb: bool,
    dcerpc: bool,
    nfs: bool,
    file_sha1: bool,
    ldap: bool,
    enip: bool,
    modbus: bool,
    messages: std::collections::BTreeSet<String>,
    dnp3: bool,
    printable: bool,
    payload: bool,
    payload_length: bool,
    payload_size: usize,
    version: bool,
    sensor: Option<String>,
    prefix: String,
    record: Vec<u8>,
    delivery: Option<delivery::Delivery>,
    capture_index: Option<usize>,
    packet_order: Option<PacketOrder>,
    imap: bool,
    krb: bool,
    websocket: bool,
    websocket_text: bool,
    websocket_base64: bool,
    pop3: bool,
    ike: bool,
    ike_extended: bool,
    quic: bool,
    datagram: [bool; 3],
    dhcp: bool,
    dhcp_extended: bool,
    sip: bool,
    arp: bool,
    ssh: bool,
    http2: bool,
    http: bool,
    files: bool,
    mdns: bool,
    llmnr: bool,
    dns: Option<crate::dns_eve::Settings>,
    doh2: Option<crate::dns_eve::Settings>,
    tagged: bool,
    packet: bool,
    compress_ipv6: bool,
    netflow: bool,
    packet_vars: bool,
    flows: bool,
    stats: bool,
    stats_format: crate::stats::Format,
}

impl<W: Write, H: crate::observe::Enrich> Writer<W, H> {
    // A single-mode drain at EOF inherits the capture cursor. An idle
    // timeout during replay originates in the manager and has no cursor.
    fn timeout_cursor(&self, flow: &Flow, event: &mut Value) {
        if self.single && flow.reason == "shutdown" {
            event["pcap_cnt"] = json!(flow.last_packet);
        }
    }

    fn identify(&self, info: &mut Value, bytes: &[u8]) {
        let Some(magic) = &self.magic else { return };
        if bytes.len() < 512 && info["state"] == "UNKNOWN" { return }
        match suricata_magic::identify(magic, bytes) {
            Ok(Some(value)) => info["magic"] = json!(value),
            Ok(None) => {}
            Err(error) => eprintln!("Warning: file magic disabled: {error}"),
        }
    }

    fn inspected_magic(&self, db: Option<&str>, info: &mut Value, data: &[u8], log: bool) {
        if let Some(db) = db {
            if let Some(name) = crate::http::magic(db, data, info["state"] != "UNKNOWN") {
                info["magic"] = json!(name);
            }
        } else if log {
            self.identify(info, data);
        }
    }

    fn h2_file(&self, flow: &Flow, side: &crate::http2::Side, id: usize, dir: usize, file: bool) -> Value {
        let state = if side.file_closed() { "CLOSED" }
            else if file || side.file_truncated { "TRUNCATED" }
            else { "UNKNOWN" };
        let mut info = json!({"size":side.length, "stored":false, "gaps":false, "tx_id":id, "state":state});
        if let Some(digest) = side.md5.filter(|_| self.file_md5 || flow.file_hashes.md5) {
            info["md5"] = json!(hex::encode(digest));
        }
        if let Some(digest) = side.sha1.filter(|_| self.file_sha1 || flow.file_hashes.sha1) { info["sha1"] = json!(hex::encode(digest)); }
        if let Some(digest) = side.sha256.filter(|_| self.file_sha256 || flow.file_hashes.sha256 || self.file_store) {
            info["sha256"] = json!(hex::encode(digest));
        }
        self.inspected_magic(flow.magic_db(dir, side.magic_inspected.get()), &mut info, &side.body, file);
        info
    }

    fn http_entity(&self, item: crate::http::Event<'_>) -> Option<(Value, bool)> {
        let crate::http::Event { flow, tx, id, reverse, file, .. } = item;
        // The alert can still see an error on the initial write.
        // Range logging starts only after that write succeeds.
        let path = if file { crate::http::filename(tx, reverse)? }
            else { crate::http::inspect_filename(tx, reverse)? };
        let crate::http::Entity { size, matches, complete, gaps, clipped, truncated } = item.entity();
        let state = if tx.file_error(reverse) { "ERROR" } else if complete { "CLOSED" }
            else if truncated { "TRUNCATED" } else { "UNKNOWN" };
        let mut info = json!({
            "filename": text(&path), "size": size, "stored": false,
            "tx_id": id, "gaps": gaps, "state": state,
        });
        if reverse && !tx.file_open_failed(true) {
            if let Some((start, end)) = tx.response_header(b"content-range").and_then(crate::ranges::partial) {
                info["start"] = json!(start);
                info["end"] = json!(end);
            }
        }
        let digests = crate::http::Digests::default();
        let prefix = if clipped && !gaps {
            tx.file_data(reverse).unwrap_or_else(|| tx.body(reverse)).get(..size as usize)
        } else { None };
        if flow.file_magic[usize::from(reverse)].is_some() || self.magic.is_some() {
            let data = prefix.or_else(|| tx.file_data(reverse)).unwrap_or_else(|| tx.body(reverse));
            if let Some(name) = item.file_type(data, file || complete) {
                info["magic"] = json!(name);
            } else if file || (!self.firewall && size >= 512 && tx.past_body_limit(reverse, 512)) {
                // Forced type lookup runs after alerts. The first alert
                // can only see a type requested by inspection itself.
                self.identify(&mut info, data);
            }
        }
        // DetectPostInspectFileFlagsUpdate normally disables unused
        // hashes after the first packet in each direction. A flow pass
        // can prevent the peer group from ever being selected.
        let defaults = item.default_file_hashes();
        if complete && (defaults || self.file_md5 || flow.file_hashes.md5) {
            if let Some(data) = prefix {
                use md5::Digest;
                info["md5"] = json!(hex::encode(md5::Md5::digest(data)));
            } else if let Some(digest) = digests.md5(tx, reverse).filter(|_| !clipped) {
                info["md5"] = json!(hex::encode(digest));
            }
        }
        if complete && (defaults || self.file_sha1 || flow.file_hashes.sha1) {
            if let Some(data) = prefix {
                use sha1::Digest;
                info["sha1"] = json!(hex::encode(sha1::Sha1::digest(data)));
            } else if let Some(digest) = digests.sha1(tx, reverse).filter(|_| !clipped) {
                info["sha1"] = json!(hex::encode(digest));
            }
        }
        // At TCP depth the logger can observe a still-open file.
        // Closing at the HTTP body limit has already finalized SHA256.
        let at_depth = flow.streams[usize::from(reverse)].as_ref().is_some_and(|s| s.at_depth());
        let hash = defaults || self.file_sha256 || flow.file_hashes.sha256 ||
            self.file_store && (complete || !at_depth || self.storing);
        if (complete || truncated) && hash {
            if let Some(data) = prefix {
                use sha2::Digest;
                info["sha256"] = json!(hex::encode(sha2::Sha256::digest(data)));
            } else if let Some(digest) = digests.sha256(tx, reverse).filter(|_| !clipped) {
                info["sha256"] = json!(hex::encode(digest));
            }
        }
        if self.file_store && !matches.is_empty() { info["sid"] = json!(matches); }
        Some((info, complete))
    }

    fn http_alert_files(&self, event: &mut Value, item: crate::http::Event<'_>) {
        if let Some(files) = self.http_file_list(item) { event["files"] = files; }
    }

    fn http_file_list(&self, item: crate::http::Event<'_>) -> Option<Value> {
        let crate::http::Event { flow, tx, id, number, reverse, file_sids, .. } = item;
        if !reverse {
            if let Some(parts) = crate::multipart::parts(tx, flow.http_limits[0]) {
                let start = item.frame.map(|v| v.first_part).unwrap_or_else(||
                    flow.http.as_ref().and_then(|s| s.current_parts(id)).map_or(0, |r| r.start));
                let files = parts.iter().enumerate().skip(start).map(|(index, p)| {
                    let mut value = self.part_info(flow, id, false, p);
                    if !p.closed { value["state"] = json!("UNKNOWN"); }
                    let sids = item.state().and_then(|s| s.part_rules(id, index)).unwrap_or(file_sids);
                    if self.file_store && !sids.is_empty() { value["sid"] = json!(sids); }
                    if self.storing || (self.file_store && item.storing(sids)) {
                        value["storing"] = json!(true);
                    }
                    value
                }).collect::<Vec<_>>();
                return (!files.is_empty()).then_some(Value::Array(files))
            }
        }
        let size = if reverse { tx.length() } else { tx.request_length() };
        let expired = reverse && (item.file_expired ||
            flow.http.as_ref().is_some_and(|s| s.file_expired(id, number)));
        if !expired && size > 0 && (reverse || crate::http::upload_method(tx)) {
            if let Some((mut info, _)) = self.http_entity(item) {
                if self.file_store && !file_sids.is_empty() {
                    info["sid"] = json!(file_sids);
                    if let Some(digest) = crate::http::Digests::default().sha256(tx, reverse) {
                        info["sha256"] = json!(hex::encode(digest));
                    }
                }
                if self.storing || self.file_store && item.storing(file_sids) { info["storing"] = json!(true); }
                let mut files = vec![info];
                if let Some(whole) = item.assembled() {
                    files.push(self.range_info(flow, &files[0], &files[0]["filename"], whole));
                }
                return Some(Value::Array(files))
            }
        }
        None
    }

    fn transfer_info(&self, flow: &Flow, transfer: &crate::ftp::data::Transfer, name: &str) -> Value {
        use sha2::{Digest, Sha256};
        use md5::Digest as _;
        let mut info = json!({"filename":name, "size":transfer.size, "tx_id":0, "gaps":false,
            "state": if transfer.file_failed { "ERROR" } else if transfer.truncated { "TRUNCATED" } else if transfer.closed { "CLOSED" } else { "UNKNOWN" },
            "stored":transfer.stored.is_some()});
        if let Some(magic) = &transfer.magic {
            info["magic"] = json!(magic);
        } else {
            self.identify(&mut info, &transfer.bytes);
        }
        if !transfer.file_sids.is_empty() && (transfer.stored.is_some() || self.storing) {
            info["sid"] = json!(transfer.file_sids);
            if !transfer.closed { info["storing"] = json!(true); }
        }
        if let Some(file) = transfer.stored { info["file_id"] = json!(file.id); }
        if transfer.closed && transfer.size == transfer.bytes.len() {
            if self.file_sha1 || flow.file_hashes.sha1 {
                info["sha1"] = json!(hex::encode(sha1::Sha1::digest(&transfer.bytes)));
            }
            if self.file_sha256 || flow.file_hashes.sha256 || self.file_store || transfer.stored.is_some() {
                info["sha256"] = json!(hex::encode(Sha256::digest(&transfer.bytes)));
            }
            if self.file_md5 || flow.file_hashes.md5 { info["md5"] = json!(hex::encode(md5::Md5::digest(&transfer.bytes))); }
        }
        info
    }

    fn mail_files(&self, state: &crate::smtp::State, alert: bool) -> Vec<Value> {
        let start = if alert { state.first_file } else { 0 };
        let mut files: Vec<_> = state.files.iter().enumerate().skip(start).map(|(index, attachment)| {
            let pending = alert && self.file_store && state.file_pending(index, self.storing);
            let mut info = json!({"filename": attachment.name, "size": attachment.data.len(),
                "stored": false, "gaps": false, "tx_id": state.id,
                "state": if attachment.truncated { "TRUNCATED" } else { "CLOSED" }});
            if !attachment.selection.sids.is_empty() { info["sid"] = json!(attachment.selection.sids); }
            if pending { info["storing"] = json!(true); }
            if let Some(name) = attachment.magic.get() {
                info["magic"] = json!(name);
            } else if !alert || !self.firewall {
                self.identify(&mut info, &attachment.data);
            }
            if !attachment.truncated {
                if let Some(id) = attachment.stored {
                    info["stored"] = json!(true);
                    info["file_id"] = json!(id);
                }
                if self.file_sha1 || state.file_hashes.sha1 {
                    use sha1::Digest;
                    info["sha1"] = json!(hex::encode(sha1::Sha1::digest(&attachment.data)));
                }
                if self.file_sha256 || state.file_hashes.sha256 || self.file_store || attachment.stored.is_some() { info["sha256"] = json!(hex::encode(attachment.sha256)); }
                if self.file_md5 || state.file_hashes.md5 { info["md5"] = json!(hex::encode(attachment.md5)); }
            }
            info
        }).collect();
        if alert {
            if let Some((name, size)) = state.open_file() {
                let mut info = json!({"filename":name, "gaps":false, "stored":false, "size":size,
                    "tx_id":state.id, "state":"UNKNOWN"});
                if let Some(name) = state.open_magic() { info["magic"] = json!(name); }
                if !state.open_selection.sids.is_empty() { info["sid"] = json!(state.open_selection.sids); }
                if self.storing || state.open_selection.store { info["storing"] = json!(true); }
                files.push(info);
            }
        }
        files
    }

    // Multipart extraction ends at the first hole. A gap in the
    // enclosing request never becomes part of an extracted file.
    fn part_info(&self, flow: &Flow, id: usize, file: bool, p: &crate::multipart::Part<'_>) -> Value {
        use md5::Digest as _;
        use sha2::Digest;
        let mut info = json!({"filename":text(&p.name), "size":p.data.len(),
            "stored":false, "tx_id":id, "gaps":false,
            "state":if p.closed { "CLOSED" } else { "TRUNCATED" }});
        if p.closed && (self.file_sha1 || flow.file_hashes.sha1) {
            info["sha1"] = json!(hex::encode(sha1::Sha1::digest(p.data)));
        }
        let at_depth = flow.streams[0].as_ref().is_some_and(|s| s.at_depth());
        let hash = self.file_sha256 || flow.file_hashes.sha256 ||
            self.file_store && (p.closed || !at_depth || self.storing);
        if (p.closed || file) && hash {
            info["sha256"] = json!(hex::encode(sha2::Sha256::digest(p.data)));
        }
        if let Some(db) = &flow.file_magic[0] {
            if let Some(name) = crate::http::magic(db, p.data, p.closed) {
                info["magic"] = json!(name);
            }
        } else if file { self.identify(&mut info, p.data); }
        if p.closed && (self.file_md5 || flow.file_hashes.md5) {
            info["md5"] = json!(hex::encode(md5::Md5::digest(p.data)));
        }
        info
    }

    fn log_payload(&self, event: &mut Value, packet: &[u8], stream: Option<(&Flow, bool)>) {
        if self.payload_limit() == 0 { return }
        event["stream"] = json!(u8::from(stream.is_some()));
        // The reference stream logger reserves one byte for the
        // terminator. The packet fallback is not subject to that limit.
        let bytes = stream.and_then(|(flow, reverse)|
            flow.payloads.as_ref().map(|log| log.render(reverse, self.payload_size.saturating_sub(1))));
        let data = bytes.as_deref().filter(|b| !b.is_empty()).unwrap_or(packet);
        if stream.is_some() && data.is_empty() { return }
        if self.payload && !data.is_empty() { event["payload"] = json!(STANDARD.encode(data)); }
        if self.payload_length { event["payload_length"] = json!(data.len()); }
        if self.printable && !data.is_empty() { event["payload_printable"] = json!(printable_ascii(data)); }
    }

    fn application_data(&self, event: &mut Value, flow: &Flow, reverse: bool, number: Option<u64>, switching: bool) {
        if !self.needs_packet_data() { return }
        let current = number.and_then(|n| self.current.get(&crate::output::thread_id())
            .filter(|p| p.number == n));
        let tcp = flow.proto == Protocol::Tcp;
        self.log_payload(event, current.map_or(&[], |p| p.payload.as_slice()), tcp.then_some((flow, reverse)));
        if self.packet {
            if let Some(p) = current {
                packet_info(event, p.link, &p.frame);
            } else if tcp && number.is_none() {
                if switching { timeout::flush(event, flow, reverse); }
                else { timeout::log(event, flow, reverse); }
            }
        }
    }

    fn drain_hooks(&mut self, last: Option<&Value>) -> io::Result<()> {
        if self.pending_hooks.is_empty() { return Ok(()) }
        let id = crate::output::thread_id();
        let Some(hooks) = self.pending_hooks.get_mut(&id) else { return Ok(()) };
        if hooks.is_empty() { return Ok(()) }
        let mut pending = std::mem::take(hooks);
        // A packet can have many matching hooks. Resolve the final values
        // once, before serializing in the original order.
        let events = || last.into_iter().chain(pending.iter().rev());
        let metadata = events().find_map(|e| e.get("metadata")).cloned();
        let protocol = events().find_map(|e| e.get("app_proto")).cloned();
        let verdict = events().filter_map(|e| e.get("verdict"))
            .find(|v| v.get("reject").is_some()).cloned();
        // Detection tables order packet filters, packet threat rules,
        // application filters and application threat rules in that order.
        // Preserve rule order within each table.
        pending.sort_by_key(|e| match e.get("firewall").and_then(|v| v["hook"].as_str()) {
            Some(hook) if hook.starts_with("packet:") => 0,
            None if e.get("tx_id").is_none() || e.get("tx_guessed").is_some() => 1,
            Some(_) => 2,
            None => 3,
        });
        for mut hook in pending.drain(..) {
            if let Some(value) = &metadata { hook["metadata"] = value.clone(); }
            if let Some(value) = &protocol {
                if hook.get("app_proto").is_none() && hook.pointer("/firewall/hook")
                        .is_some_and(|v| v == "packet:pre_stream" || v == "packet:pre_flow") {
                    hook["app_proto"] = value.clone();
                }
            }
            if let (Some(value), Some(field)) = (&verdict, hook.get_mut("verdict")) {
                *field = value.clone();
            }
            let reply = PacketOrder::response(&hook);
            self.serialize(&mut hook, None, reply)?;
        }
        self.pending_hooks.insert(id, pending);
        Ok(())
    }

    fn write_event(&mut self, event: &mut Value) -> io::Result<()> {
        self.write_ranked(event, None)
    }

    // Several parsers retire frame bytes before transaction detection.
    // Hold the EVE view until scores or packet variables are available.
    // Keep worker queues independent on AutoFP.
    fn drain_frames(&mut self, vars: Option<&crate::variables::Variables>,
                    packet: Option<&crate::variables::PacketVars>) -> io::Result<()> {
        if self.pending_frames.is_empty() { return Ok(()) }
        if let Some(frames) = self.pending_frames.remove(&crate::output::thread_id()) {
            for (mut event, rank) in frames {
                if let Some(vars) = vars { Flow::add_scores(vars, &mut event); }
                if let Some(packet) = packet { Flow::add_packet_vars(packet, &mut event); }
                self.write_ranked(&mut event, rank)?;
            }
        }
        Ok(())
    }

    fn write_ranked(&mut self, event: &mut Value, rank: Option<usize>) -> io::Result<()> {
        self.write_positioned(event, rank, PacketOrder::response(event))
    }

    fn write_positioned(&mut self, event: &mut Value, rank: Option<usize>, reply: bool) -> io::Result<()> {
        if !self.pending_frames.is_empty() && event.get("frame").is_some() {
            if let Some(frames) = self.pending_frames.get_mut(&crate::output::thread_id()) {
                if frames.len() < delivery::MAX_RECORDS {
                    frames.push((event.take(), rank));
                    return Ok(())
                }
                self.drain_frames(None, None)?;
            }
        }
        if self.firewall {
            // The packet filter runs before application hooks. Serialize
            // their alerts together so earlier hooks see final flowbits
            // and any active response chosen by the later verdict.
            let id = crate::output::thread_id();
            let pending = self.pending_hooks.get(&id).map_or(&[][..], Vec::as_slice);
            let hook = event.get("pcap_cnt").is_some() &&
                (event.get("firewall").is_some() || event["event_type"] == "alert" && !pending.is_empty());
            if let Some(first) = pending.first() {
                let same = first.get("pcap_cnt") == event.get("pcap_cnt") &&
                    first.get("flow_id") == event.get("flow_id");
                if !same || !hook || pending.len() >= 256 {
                    self.drain_hooks(same.then_some(&*event))?;
                }
            }
            if hook {
                self.pending_hooks.entry(id).or_default().push(event.take());
                return Ok(())
            }
        }
        self.serialize(event, rank, reply)
    }

    // All alerts on a packet share the final verdict. The signature's
    // action is independent, e.g. an alert alongside a packet drop.
    fn application_event(&self, flow: &Flow, proto: &str, number: Option<u64>,
                         rule: Option<&crate::rules::Rule>, reverse: bool) -> Value {
        use crate::rules::Action;
        let mut event = flow.application(proto, number, rule, reverse, self.compress_ipv6);
        if rule.is_some() && !matches!(proto, "http" | "tls") {
            let switching = flow.protocol_switching || proto == "frame" && (flow.connect_pending ||
                flow.ssh.as_ref().is_some_and(|s| s.detect_end) || flow.ldap_tls);
            self.application_data(&mut event, flow, reverse, number, switching);
        }
        let decision = flow.verdict();
        if self.origin.ips && decision == Some(Action::Drop) && rule.is_some_and(|r| r.action == Action::Drop) {
            event["alert"]["action"] = json!("blocked");
        }
        if let Some(rule) = rule.filter(|_| self.alert_verdict) {
            let action = match decision {
                Some(Action::Drop) if self.origin.ips => "drop",
                Some(Action::Pass) => "pass",
                _ if self.firewall => "accept",
                _ if rule.action == Action::Pass => "pass",
                _ => "alert",
            };
            event["verdict"] = match flow.packet_reject.or(rule.reject) {
                Some(reject) => reject.event(flow.proto, action == "drop"),
                None => json!({"action":action}),
            };
        }
        event
    }

    fn protocol_metadata(event: &mut Value, flow: &Flow) {
        if let Some(app) = flow.pending_starttls() {
            event["app_proto"] = json!(app.name());
            event["app_proto_expected"] = json!("tls");
            if app == crate::app_proto::App::Smtp && flow.detection.failed_request() {
                event["app_proto_tc"] = json!("failed");
            }
        } else {
            flow.detection.metadata(event);
        }
    }

    fn http2_alert_files(&self, event: &mut Value, flow: &Flow, tx: &crate::http2::Transaction,
                         reverse: bool, number: Option<u64>) {
        let side = &tx.sides[usize::from(reverse)];
        if tx.alert_file(usize::from(reverse), number) {
            let mut file = self.h2_file(flow, side, tx.id, usize::from(reverse), false);
            if self.file_store && !side.file_sids.is_empty() {
                file["sid"] = json!(side.file_sids);
                file["storing"] = json!(true);
            }
            if self.storing { file["storing"] = json!(true); }
            let mut files = Vec::new();
            if let Some(body) = &side.assembled {
                let name = json!(tx.sides[0].field(b":path").map(String::from_utf8_lossy));
                let whole = self.range_info(flow, &file, &name, body);
                if side.single_data {
                    files.push(whole);
                } else {
                    files.push(std::mem::replace(&mut file, whole));
                }
            }
            files.push(file);
            event["files"] = Value::Array(files);
        }
    }

    fn nfs_fields(&self, event: &mut Value, flow: &Flow, tx: &crate::nfs::Transaction,
                  reverse: bool, file: bool, rule: Option<&crate::rules::Rule>) {
        use sha1::Digest as _;
        if rule.is_none() || (self.metadata && !rule.is_some_and(crate::rules::Rule::nfs_payload)) {
            event["rpc"] = tx.rpc.clone();
            event["nfs"] = tx.metadata();
        }
        let packet = rule.is_some_and(|r| r.packet_protocol() == Some(crate::app_proto::App::Nfs));
        let data = if packet { tx.packet_file() } else { tx.data.as_deref() };
        if let Some(data) = data.filter(|_| file || rule.is_some_and(|r|
                reverse == tx.is_read() && (!tx.file_logged || r.hook().is_none()))) {
            let mut info = json!({"size":data.len(),"gaps":false,"stored":false,"tx_id":tx.id - 1,
                "state":if tx.last && !tx.truncated {"CLOSED"} else if file || tx.truncated {"TRUNCATED"} else {"UNKNOWN"}});
            // The file logger performs identification after detection on
            // the closing packet. An earlier alert only sees prior results.
            if let Some(name) = &tx.magic {
                info["magic"] = json!(name);
            } else if file || tx.file_logged {
                self.identify(&mut info, data);
            }
            let default_hashes = tx.hashes && !(self.file_md5 || self.file_sha1 || self.file_sha256);
            if (default_hashes || self.file_md5) && tx.last && !tx.truncated { info["md5"] = json!(hex::encode(md5::Md5::digest(data))); }
            if (default_hashes || self.file_sha1) && tx.last && !tx.truncated { info["sha1"] = json!(hex::encode(sha1::Sha1::digest(data))); }
            if !tx.name.is_empty() { info["filename"] = json!(text(&tx.name)); }
            if let Some(stored) = tx.stored {
                Self::stored(&mut info, Some(stored));
            } else if (default_hashes || self.file_sha256 || self.file_store) && tx.last && !tx.truncated {
                use sha2::Digest as _;
                info["sha256"] = json!(hex::encode(sha2::Sha256::digest(data)));
            }
            if file {
                if reverse { flow.reverse_tuple(event, self.compress_ipv6); }
                event["event_type"] = json!("fileinfo");
                event["app_proto"] = json!("nfs");
                event["fileinfo"] = info;
            } else { event["files"] = json!([info]); }
        }
    }

    fn guessed_transaction(&self, event: &mut Value, flow: &Flow, reverse: bool,
                            rule: &crate::rules::Rule, number: Option<u64>) -> io::Result<()> {
        use crate::packet_tx::Transaction;
        if flow.proto == Protocol::Udp {
            if !matches!(rule.packet_protocol(), Some(crate::app_proto::App::Nfs | crate::app_proto::App::Enip | crate::app_proto::App::Dcerpc)) {
                return Ok(())
            }
        } else if !self.guess_tx { return Ok(()) }
        if let Some(state) = flow.http_guess() {
            if let Some((id, tx)) = state.guess_packet(self.guess_limit) {
                event["tx_id"] = json!(id);
                event["tx_guessed"] = json!(true);
                http_progress(event, tx);
                if flow.websocket.as_ref().is_some_and(|ws| ws.previous.is_some()) ||
                        flow.protocol_switching && flow.detection.http_upgrade() {
                    event["tc_progress"] = json!("response_headers");
                }
                if self.metadata {
                    self.http_log.alert(event, tx, reverse, flow.http_limits);
                    self.http_alert_files(event, crate::http::Event { frame: None,
                        flow, tx, id, reverse, number, rule: Some(rule), file: false,
                        file_sids: state.store_rules(id, reverse).unwrap_or_default(),
                        part: None, detached: None, file_expired: false, stored: None, whole: state.whole(id),
                        payload: None, wire: None,
                    });
                }
            }
            return Ok(())
        }
        if let Some(state) = flow.tls.as_deref().filter(|_| rule.app_payload) {
            self.guessed_tls(event, flow, state, reverse);
            return Ok(())
        }
        let Some(tx) = flow.guessed(self.guess_limit) else { return Ok(()) };
        event["tx_id"] = json!(tx.id());
        if flow.proto == Protocol::Tcp { event["tx_guessed"] = json!(true); }
        match tx {
            Transaction::Nfs(tx) => self.nfs_fields(event, flow, tx, reverse, false, Some(rule)),
            Transaction::Http2(tx) => {
                http2_progress(event, tx);
                if self.metadata {
                    event["http"] = tx.metadata();
                    self.http2_alert_files(event, flow, tx, reverse, number);
                }
            }
            Transaction::FtpData(transfer) => {
                if self.metadata {
                    event["ftp_data"] = json!({"command":transfer.command});
                    if let Some(name) = &transfer.filename {
                        event["ftp_data"]["filename"] = json!(name);
                        if reverse == transfer.reverse {
                            event["files"] = json!([self.transfer_info(flow, transfer, name)]);
                        }
                    }
                }
            }
            Transaction::Ssh(state) => {
                ssh_transaction(event, state);
                if self.metadata { ssh_metadata(event, state); }
            }
            Transaction::Smtp(state) => {
                event["ts_progress"] = json!(crate::firewall::SMTP[0][state.progress[0]]);
                event["tc_progress"] = json!(crate::firewall::SMTP[1][state.progress[1]]);
                if self.metadata { state.metadata(event); }
            }
            Transaction::Imap(tx) => {
                imap_progress(event, tx);
                if self.metadata && (!tx.requests.is_empty() || !tx.response_lines.is_empty()) {
                    event["imap"] = tx.log();
                }
            }
            _ if !self.metadata => (),
            Transaction::Pop3(tx) => event["pop3"] = tx.metadata(),
            Transaction::Modbus(tx) => event["modbus"] = tx.metadata()?,
            Transaction::Enip(tx) => event["enip"] = tx.metadata()?,
            Transaction::Template(name, tx) => event[name] = tx.metadata(),
            Transaction::Dnp3(tx) => {
                let item = crate::dnp3::Event { flow, tx, rule: Some(rule), wire: None, payload: &[] };
                if let Some(value) = item.metadata() { event["dnp3"] = value; }
            }
            Transaction::Krb(tx) => event["krb5"] = tx.metadata(),
            Transaction::Sip(tx) => {
                if !tx.log.is_null() { event["sip"] = tx.log.clone(); }
            }
            Transaction::Rdp(tx) => event["rdp"] = tx.metadata()?,
            Transaction::Rfb(tx) => {
                if let Some(value) = tx.metadata() { event["rfb"] = value; }
            }
            Transaction::Websocket(tx) => self.websocket_metadata(event, tx, true),
            Transaction::Ftp(tx) => event["ftp"] = tx.metadata(),
            Transaction::Pgsql(tx) => {
                if let Some(value) = tx.metadata(self.pgsql_passwords) { event["pgsql"] = value; }
            }
            Transaction::Mqtt(tx) => event["mqtt"] = tx.value(self.mqtt_passwords, 1024)?,
            Transaction::Dcerpc(tx) => event["dcerpc"] = tx.metadata(),
            Transaction::DcerpcRetired(tx) => event["dcerpc"] = tx.metadata.clone(),
            Transaction::Smb(tx) => smb_metadata(event, tx),
            Transaction::Ldap(tx) => event["ldap"] = tx.metadata()?,
        }
        Ok(())
    }

    fn websocket_metadata(&self, event: &mut Value, tx: &crate::websocket::Transaction, alert: bool) {
        event["websocket"] = tx.metadata();
        let data = tx.bytes(crate::websocket::Part::Payload);
        if alert && self.websocket_text { event["websocket"]["payload_printable"] = json!(String::from_utf8_lossy(data)); }
        if alert && self.websocket_base64 { event["websocket"]["payload_base64"] = json!(STANDARD.encode(data)); }
    }

    // Both packet and raw stream matches can refer to a single
    // message. A TCP association is a guess, UDP has a direct ID.
    fn message_transaction(&self, event: &mut Value, proto: Protocol, tx: Option<&crate::driver::DatagramTx>) {
        if let Some(tx) = tx.filter(|tx| tx.visible(proto, self.guess_tx, self.guess_limit)) {
            event["tx_id"] = json!(tx.id);
            if proto == Protocol::Tcp { event["tx_guessed"] = json!(true); }
            if self.metadata && !tx.log.is_null() {
                let name = if tx.app == crate::app_proto::App::Dht { "bittorrent_dht" } else { tx.app.name() };
                event[name] = tx.log.clone();
            }
        }
    }

    // DNS comes last in the packet application fields. Keep the records
    // borrowed until a logger or hook needs to materialize them.
    fn packet_application<'a>(&self, event: &mut Value, alert: Alert<'a>)
            -> io::Result<Option<crate::dns_eve::Payload<'a>>> {
        let Alert { tracked, rule, packet: p, dns, .. } = alert;
        if let Some((flow, reverse)) = tracked {
            if p.proto == Protocol::Udp && flow.sip.is_some() { event["app_proto"] = json!("sip"); }
            if let Some(state) = flow.ssh.as_ref().filter(|_| flow.detection.name() == Some("ssh")) {
                event["app_proto"] = json!("ssh");
                if rule.ssh_transaction_pass() {
                    ssh_transaction(event, state);
                    if self.metadata { ssh_metadata(event, state); }
                }
            }
            if flow.proto == Protocol::Udp && flow.dcerpc.is_some() { event["app_proto"] = json!("dcerpc"); }
            if let Some(state) = flow.http.as_ref().filter(|s| s.detected()) {
                event["app_proto"] = json!("http");
                self.http_log.packet(event, state, reverse);
            }
            if !rule.ssh_transaction_pass() { self.guessed_transaction(event, flow, reverse, rule, Some(alert.number))?; }
            if let Some(state) = &flow.http2 {
                if state.upgrade_pending {
                    event["app_proto"] = json!("http");
                    event["app_proto_expected"] = json!("http2");
                } else if state.packet_version().is_some() {
                    event["app_proto"] = json!(if state.doh2 { "doh2" } else { "http2" });
                    if flow.tunnel { event["app_proto_orig"] = json!("http"); }
                    else if state.doh2 { event["app_proto_orig"] = json!("http2"); }
                }
            }
            if flow.tunnel && flow.tls.is_some() {
                // CONNECT remains the active protocol until a TLS
                // record is delivered to the parser in either direction.
                event["app_proto"] = json!("http");
            }
            if let Some(state) = flow.tls.as_ref().filter(|s| flow.detection.name() == Some("tls") &&
                    (s.record_version(0) != 0 || s.record_version(1) != 0)) {
                event["app_proto"] = json!("tls");
                if flow.tunnel { event["app_proto_orig"] = json!("http"); }
                self.guessed_tls(event, flow, state, reverse);
            }
            if let Some(state) = flow.dns.as_ref().filter(|_| flow.transactions > 0) {
                event["app_proto"] = json!(state.kind.name());
            }
            // Detection-only DNS, SIP and RPC have no transactions.
            // On TCP a probe can be allocated before the peer ACK
            // identifies the stream. Use the actual detection result.
            if flow.proto == Protocol::Udp && flow.transactions == 0 && !flow.firewall.skipped_udp_probe {
                event["app_proto"] = json!(flow.detection.name().unwrap_or("failed"));
            }
            if flow.tftp { event["app_proto"] = json!("tftp"); }
            if flow.proto == Protocol::Udp && flow.krb.is_some() { event["app_proto"] = json!("krb5"); }
            if flow.websocket.is_some() {
                flow.detection.metadata(event);
                if flow.detection.current() == crate::app_proto::App::Http {
                    event["app_proto_expected"] = json!("websocket");
                }
            }
            if flow.ike.is_some() { event["app_proto"] = json!("ike"); }
            if flow.quic.is_some() { event["app_proto"] = json!("quic"); }
            if let Some(proto) = flow.datagram { event["app_proto"] = json!(proto.name()); }
            if flow.proto == Protocol::Udp && matches!(flow.detection.name(), Some("dhcp" | "ldap")) {
                flow.detection.metadata(event);
            }
            if let Some(proto @ ("rdp" | "dnp3" | "enip" | "modbus")) = flow.detection.name() {
                event["app_proto"] = json!(proto);
            }
            if flow.nfs.as_ref().is_some_and(|s| s.detected) { event["app_proto"] = json!("nfs"); }
            // The allocation of a TCP parser can precede protocol
            // detection. Header and payload alerts see the same
            // protocol and upgrade state on this packet.
            // ICMP errors are associated with the quoted transport flow.
            if (flow.proto == Protocol::Tcp && flow.http2.is_none()) ||
                    rule.packet_protocol().is_some() || rule.tls_packet() {
                if !flow.reset_before_command(p) { Self::protocol_metadata(event, flow); }
            } else if rule.detection_only() || flow.detection.probe_only() || flow.detection.failed() ||
                    flow.detection.has_events() || flow.detection.failed_response() || flow.detection.failed_request() {
                flow.detection.metadata(event);
            }
        }
        self.message_transaction(event, p.proto, alert.datagram);
        if let Some((id, message)) = dns {
            event["app_proto"] = json!(message.kind.name());
            event["tx_id"] = json!(id);
            if rule.dns_pdu() {
                event["tx_id"] = json!(id + 1);
                event["frame"] = message.metadata(tracked, id);
                if let Some(log) = &message.next_log { event[message.kind.name()] = log.clone(); }
            } else if message.kind != crate::dns::Kind::Dns {
                event[message.kind.name()] = crate::dns_eve::local(message);
            } else {
                // UDP application signatures use the current datagram's
                // transaction even when TCP guessing is disabled. Only
                // packet signatures consume the per-transaction limit.
                let packet = rule.guess_dns_transaction();
                let guess = packet && p.proto == Protocol::Tcp;
                if (guess && !self.guess_tx) || (packet && message.packet_alerts > u16::from(self.guess_limit)) {
                    event.as_object_mut().unwrap().remove("tx_id");
                } else {
                    if guess { event["tx_guessed"] = json!(true); }
                    return Ok(Some(crate::dns_eve::Settings::alert_payload(message, id)))
                }
            }
        }
        Ok(None)
    }

    fn encode(record: &mut Vec<u8>, prefix: &str, event: &impl serde::Serialize) -> io::Result<()> {
        // Serialize into a reusable record so unbuffered destinations
        // still receive an entire line per write, including the prefix.
        record.clear();
        record.extend_from_slice(prefix.as_bytes());
        serde_json::to_writer(&mut *record, event)?;
        record.push(b'\n');
        Ok(())
    }

    fn capture_filename<'a>(path: &'a str, first: Option<&'a (u64, String)>, number: Option<u64>) -> &'a str {
        // In single mode the reader processes the prefetched packet
        // synchronously before it publishes the new capture filename.
        match (first, number) {
            (Some((first, previous)), Some(n)) if n == *first => previous.as_str(),
            (None, Some(1)) => "unknown",
            _ => path,
        }
    }

    fn deliver_transaction(&mut self) -> io::Result<()> {
        if let Some(queue) = &mut self.delivery {
            queue.transaction(&mut self.out, &mut self.record)?;
        } else {
            self.out.write_all(&self.record)?;
        }
        if self.record.capacity() > 64 * 1024 { self.record = Vec::new(); }
        Ok(())
    }

    fn deliver_alert(&mut self, rank: Option<usize>, signature: Option<(u32, u32)>, reply: bool) -> io::Result<()> {
        if let Some(queue) = &mut self.delivery {
            // Even a sole alert logger can receive both timeout
            // packets. Sort by signature rank within each direction.
            let index = self.packet_order.as_ref().map_or(usize::from(reply), |s| s.position(reply, s.alert));
            queue.packet_record(&mut self.out, index, rank.unwrap_or_default(), signature, &mut self.record)?;
        } else {
            self.out.write_all(&self.record)?;
        }
        if self.record.capacity() > 64 * 1024 { self.record = Vec::new(); }
        Ok(())
    }

    fn serialize(&mut self, event: &mut Value, rank: Option<usize>, reply: bool) -> io::Result<()> {
        // At EOF the single packet thread also handles final synthetic
        // packets. Use the capture cursor after the logger has identified
        // the source, so a protocol switch cannot inherit it.
        if let Some(number) = self.shutdown_cursor {
            if event["pkt_src"] == "stream (flow timeout)" && event.get("pcap_cnt").is_none() {
                event["pcap_cnt"] = json!(number);
            }
        }
        // The common metadata flag controls packet and flow variables.
        // Explicit metadata events still log them. Rule metadata lives
        // inside the alert and has its own set of switches.
        if !self.common_metadata && event["event_type"] != "metadata" {
            event.as_object_mut().unwrap().remove("metadata");
        }
        if let Some(id) = self.origin.sensor_id {
            if !matches!(event["event_type"].as_str(), Some("flow" | "netflow")) {
                event["sensor_id"] = json!(id);
            }
        }
        if let Some(name) = &self.sensor { event["host"] = json!(name); }
        if let Some(path) = &self.filename {
            let number = if self.single {
                event["pcap_cnt"].as_u64().or_else(|| event["tunnel"]["pcap_cnt"].as_u64())
            } else { None };
            event["pcap_filename"] = json!(Self::capture_filename(path, self.first_packet.as_ref(), number));
        }
        if self.version { event["suricata_version"] = json!(env!("CARGO_PKG_VERSION")); }
        if event.get("event_type").and_then(Value::as_str) == Some("alert") {
            let fields = event.as_object_mut().unwrap();
            if !self.alert_flow { fields.remove("flow"); }
            // AlertAddFiles follows LOG_JSON_RULE_METADATA independently
            // of protocol metadata and progress.
            if !self.alert_rule { fields.remove("files"); }
            if !self.alert_app {
                for name in &self.messages { fields.remove(name); }
                for key in ["ts_progress", "tc_progress", "http", "tls", "ssh", "dns", "smtp",
                    "email", "ftp", "smb", "dcerpc", "nfs", "rpc", "ldap", "mqtt", "pgsql",
                    "rdp", "rfb", "enip", "modbus", "dnp3", "template", "imap", "sip", "snmp", "ntp"] {
                    fields.remove(key);
                }
            }
        }
        if let Some(alert) = event.get_mut("alert").and_then(Value::as_object_mut) {
            if !self.alert_rule { alert.remove("metadata"); }
            if !self.alert_references { alert.remove("references"); }
            if !self.alert_raw { alert.remove("rule"); }
        }
        if event.get("tunnel").is_some() && event.get("tunnel_id").is_some() {
            event["tunnel"]["tunnel_id"] = event["tunnel_id"].clone();
        }
        if let Some(iface) = &self.origin.iface {
            if event.get("flow_id").is_some() { event["in_iface"] = json!(iface); }
        }
        if self.origin.omit_pcap_count {
            event.as_object_mut().unwrap().remove("pcap_cnt");
            if let Some(tunnel) = event.get_mut("tunnel").and_then(Value::as_object_mut) {
                tunnel.remove("pcap_cnt");
            }
        }
        self.hooks.enrich(event)?;
        Self::encode(&mut self.record, &self.prefix, event)?;
        if event["event_type"] == "alert" {
            if let (Some(queue), Some(packet)) = (&mut self.delivery, event["packet"].as_str()) {
                queue.share_packet(packet);
            }
            let alert = &event["alert"];
            let id = alert["gid"].as_u64().zip(alert["signature_id"].as_u64());
            return self.deliver_alert(rank, id.map(|(gid, sid)| (gid as u32, sid as u32)), reply)
        }
        // JsonAlertLogger emits a tagged packet after the last alert,
        // at the same position in the configured list of packet loggers.
        if event["event_type"] == "packet" { return self.deliver_alert(Some(usize::MAX), None, reply) }
        if let Some(queue) = &mut self.delivery {
            if let Some(index) = self.packet_order.as_ref().and_then(|s| s.logger(event, reply)) {
                queue.packet(&mut self.out, index, rank.unwrap_or_default(), &mut self.record)?;
            } else if event["event_type"] == "drop" && queue.pending() {
                // Ranked transaction alerts may still be queued when the
                // packet verdict arrives. Keep the drop behind them.
                queue.packet(&mut self.out, 1, 0, &mut self.record)?;
            } else if event["event_type"] == "anomaly" && rank.is_some() {
                queue.packet(&mut self.out, 0, 0, &mut self.record)?;
            } else {
                queue.write(&mut self.out, event, &mut self.record)?;
            }
        } else {
            self.out.write_all(&self.record)?;
        }
        if self.record.capacity() > 64 * 1024 { self.record = Vec::new(); }
        Ok(())
    }

    fn diagnostic(&mut self, flow: &Flow, number: Option<u64>, reverse: bool, kind: &str, name: &str,
                  wire: Option<crate::decoder_events::Wire>) -> io::Result<()> {
        let enabled = match kind {
            "stream" => self.stream_anomaly,
            _ if name.starts_with("APPLAYER_") => self.anomalies,
            "imap" | "http" => self.anomalies,
            _ => self.decode_anomaly,
        };
        if !enabled { return Ok(()) }
        let mut event = flow.application("anomaly", number, None, false, self.compress_ipv6);
        if number.is_none() {
            self.timeout_cursor(flow, &mut event);
            if !self.single { event["timestamp"] = json!(flow.timeout_timestamp()); }
        }
        if let Some(wire) = wire {
            event["timestamp"] = json!(capture_time(wire.time, wire.ingress.timestamp_carry));
            if self.anomaly_header {
                packet_info(&mut event, wire.link, &wire.frame[..wire.frame.len().min(32)]);
            }
        }
        self.community(&mut event, flow);
        if reverse {
            event["src_ip"] = json!(format_ip(flow.dst, self.compress_ipv6));
            event["dest_ip"] = json!(format_ip(flow.src, self.compress_ipv6));
            if !flow.proto.is_icmp() {
                event["src_port"] = json!(flow.ports[1]);
                event["dest_port"] = json!(flow.ports[0]);
            }
        }
        flow.add_vars(&mut event);
        event["anomaly"] = if matches!(kind, "imap" | "http") || name.starts_with("APPLAYER_") {
            json!({"event": name, "type":"applayer", "app_proto":kind, "layer":"proto_detect"})
        } else { json!({"event": name, "type": kind}) };
        // The reference checks for a resumed session after TCP state
        // dispatch, including any gaps reported by reassembly. Keep the
        // event available to rules during dispatch and order it on output.
        let late = name == "stream.suspected_rst_inject";
        // Detector anomalies omit the direction field. Use the
        // synthetic packet that produced this event for logger order.
        let reply = reverse && event["pkt_src"] == "stream (flow timeout)";
        self.write_positioned(&mut event, late.then_some(1), reply)
    }

    fn stored(info: &mut Value, stored: Option<crate::ranges::Stored>) {
        if let Some(file) = stored {
            info["stored"] = json!(true);
            info["file_id"] = json!(file.id);
            info["sha256"] = json!(hex::encode(file.digest));
        }
    }

    fn range_info(&self, flow: &Flow, file: &Value, name: &Value, whole: &crate::ranges::Complete) -> Value {
        use md5::Digest as _;
        use sha2::Digest as _;
        let body = &whole[..];
        let mut info = json!({"filename":name, "size":body.len(), "gaps":false,
            "tx_id":file["tx_id"], "state":"CLOSED", "stored":false});
        for key in ["storing", "sid"] {
            if let Some(value) = file.get(key) { info[key] = value.clone(); }
        }
        if self.file_md5 || flow.file_hashes.md5 { info["md5"] = json!(hex::encode(md5::Md5::digest(body))); }
        if self.file_sha1 || flow.file_hashes.sha1 { info["sha1"] = json!(hex::encode(sha1::Sha1::digest(body))); }
        if (self.file_sha256 || flow.file_hashes.sha256 || self.file_store) && whole.stored.is_none() {
            info["sha256"] = json!(hex::encode(sha2::Sha256::digest(body)));
        }
        self.inspected_magic(flow.magic_db(1, whole.magic_inspected.get()), &mut info, body, true);
        Self::stored(&mut info, whole.stored);
        info
    }

    fn range(&mut self, flow: &Flow, event: &mut Value, whole: Option<&crate::ranges::Complete>) -> io::Result<()> {
        let Some(whole) = whole else { return Ok(()) };
        let file = &event["fileinfo"];
        let name = file.get("filename").unwrap_or(&event["http"]["url"]);
        event["fileinfo"] = self.range_info(flow, file, name, whole);
        self.write_event(event)
    }
}

fn tls_progress(event: &mut Value, state: &crate::tls::State, closed: [bool; 2]) {
    for (dir, key) in ["ts_progress", "tc_progress"].iter().enumerate() {
        event[*key] = json!(crate::firewall::TLS[dir][state.progress(dir, closed[dir])]);
    }
}

impl<W, H: crate::observe::Enrich> Writer<W, H> {
    fn guessed_tls(&self, event: &mut Value, flow: &Flow, state: &crate::tls::State, reverse: bool) {
        if !self.guess_tx || !state.guess_packet(reverse, self.guess_limit) {
            return
        }
        event["tx_guessed"] = json!(true);
        event["tx_id"] = json!(0);
        tls_progress(event, state, state.packet_eof);
        event["tls"] = self.tls_metadata(flow, state, None);
    }

    fn tls_metadata(&self, flow: &Flow, state: &crate::tls::State, logger: Option<&TlsLogger>) -> Value {
        let alert = logger.is_none();
        let mut tls = state.cert.as_ref().map_or_else(|| json!({}), |cert| json!(cert));
        tls["version"] = json!(state.version());
        if !alert {
            if flow.detection.started_as_http() { tls["from_proto"] = json!("http"); }
            if flow.pgsql_tls { tls["from_proto"] = json!("pgsql"); }
            if flow.ldap_tls { tls["from_proto"] = json!("ldap"); }
            if flow.pop3_tls { tls["from_proto"] = json!("pop3"); }
            if flow.imap_tls { tls["from_proto"] = json!("imap"); }
            if flow.detection.started_as_ftp() { tls["from_proto"] = json!("ftp"); }
            if flow.detection.started_as_smtp() { tls["from_proto"] = json!("smtp"); }
        }
        // The fingerprint option controls rule availability. The EVE
        // logger derives JA4 directly from the recorded handshake.
        if let Some(hash) = &state.ja4 { tls["ja4"] = json!(hash.as_ref()); }
        if state.resumed && !alert {
            tls["session_resumed"] = json!(true);
        }
        let custom = |name| logger.is_some_and(|log| log.fields.iter().any(|field| field == name));
        for (dir, key) in ["client_handshake", "server_handshake"].into_iter().enumerate() {
            if !custom(key) { continue }
            let Some(hello) = &state.sides[dir].hello else { continue };
            if let Some(version) = hello.tls_version {
                tls[key]["version"] = json!(crate::tls::State::version_name(version.0));
            }
            if dir == 1 {
                tls[key]["cipher"] = json!(hello.ciphersuites.first().map_or(0, |c| c.0));
            } else {
                if !hello.ciphersuites.is_empty() {
                    tls[key]["ciphers"] = json!(hello.ciphersuites.iter().map(|c| c.0).collect::<Vec<_>>());
                }
                if !hello.signature_algorithms.is_empty() {
                    tls[key]["sig_algs"] = json!(hello.signature_algorithms);
                }
            }
            if !hello.extensions.is_empty() {
                tls[key]["exts"] = json!(hello.extensions.iter().map(|e| e.0).collect::<Vec<_>>());
            }
        }
        if let Some(client) = &state.client {
            tls["client"] = json!(client);
            if custom("client_certificate") {
                tls["client"]["certificate"] = json!(STANDARD.encode(&state.client_chain[0]));
            }
            if custom("client_chain") {
                tls["client"]["chain"] = json!(state.client_chain.iter().map(|v| STANDARD.encode(v)).collect::<Vec<_>>());
            }
        }
        if custom("certificate") && !state.chain.is_empty() {
            tls["certificate"] = json!(STANDARD.encode(&state.chain[0]));
        }
        if custom("chain") && !state.chain.is_empty() {
            tls["chain"] = json!(state.chain.iter().map(|v| STANDARD.encode(v)).collect::<Vec<_>>());
        }
        if let Some(sni) = &state.sni { tls["sni"] = json!(String::from_utf8_lossy(sni)); }
        for (dir, name) in ["client_alpns", "server_alpns"].iter().enumerate() {
            if self.ja3 || state.log_ja3 {
                if let Some(fp) = &state.sides[dir].ja3 {
                    tls[if dir == 0 { "ja3" } else { "ja3s" }] = json!(fp);
                }
            }
            let values = &state.sides[dir].alpns;
            if !values.is_empty() {
                tls[*name] = json!(values.iter().map(|v| String::from_utf8_lossy(v)).collect::<Vec<_>>());
            }
        }
        if let Some(log) = logger.filter(|log| !log.fields.is_empty() || !log.extended) {
            tls.as_object_mut().unwrap().retain(|k, _| {
                matches!(k.as_str(), "session_resumed" | "from_proto") || if log.fields.is_empty() {
                    matches!(k.as_str(), "subject" | "issuerdn" | "subjectaltname")
                } else {
                    log.fields.contains(k) || (k == "client" && (custom("client_certificate") || custom("client_chain")))
                }
            });
        }
        tls
    }

    // None follows packet direction. Transaction records can ask for
    // the flow's request or response direction regardless of the wire.
    fn ethernet_fields(&self, event: &mut Value, flow: &Flow, direction: Option<bool>) {
        if !self.ethernet { return }
        if event["pkt_src"] != "stream (flow timeout)" {
            let current = self.current.get(&crate::output::thread_id())
                .filter(|p| p.number == flow.last_packet);
            if let Some((header, reverse)) = current.and_then(|p| p.ethernet.as_ref()) {
                let (src, dst) = if direction.is_some_and(|dir| dir != *reverse) {
                    (&header[..6], &header[6..12])
                } else {
                    (&header[6..12], &header[..6])
                };
                event["ether"] = json!({"src_mac":mac(src), "dest_mac":mac(dst),
                    "ether_type":word(&header[12..])});
                return
            }
        }
        // Pseudopackets carry the first pair in flow order without a type.
        if let Some([src, dst]) = flow.macs() {
            event["ether"] = json!({"src_mac":mac(&src), "dest_mac":mac(&dst)});
        }
    }

    fn community(&self, event: &mut Value, flow: &Flow) {
        if self.ethernet && event["event_type"] != "flow" {
            // Packet alerts and drops retain wire order on the reply.
            let direction = (event["event_type"] != "alert" && event["event_type"] != "drop").then_some(false);
            self.ethernet_fields(event, flow, direction);
        }
        let Some(seed) = self.community_seed else { return };
        let ports = if flow.proto.is_icmp() {
            [u16::from(flow.kind), u16::from(flow.response.map_or(0, |v| v.0))]
        } else { flow.ports };
        event["community_id"] = json!(community_id(seed, flow.proto, flow.src, flow.dst, ports));
    }

}

impl<W> Writer<W> {
    pub fn new(out: W, config: &std::collections::BTreeMap<String, String>, prefix: &str, firewall: bool, origin: crate::output::Origin) -> Self {
        Self::with_hooks(out, config, prefix, firewall, origin, ())
    }
}

type Settings = std::collections::BTreeMap<String, String>;

// Stream traces, alerts and packet anomalies originate in different
// processing phases. Their EVE loggers still run in configuration order.
struct PacketOrder {
    width: usize,
    stream: usize,
    alert: usize,
    anomaly: usize,
    drop: usize,
    frame: usize,
    metadata: usize,
}

impl PacketOrder {
    fn configured(config: &Settings, types: &str) -> Option<Self> {
        let order = ["stream", "alert", "anomaly", "drop", "frame", "metadata"]
            .map(|name| logger_index(config, types, name).unwrap_or(usize::MAX));
        // A single packet logger needs no cross-logger ordering.
        if order.iter().filter(|&&index| index != usize::MAX).count() < 2 { return None }
        let [stream, alert, anomaly, drop, frame, metadata] = order;
        let width = order.into_iter().filter(|&i| i != usize::MAX).max()? + 1;
        Some(Self { width, stream, alert, anomaly, drop, frame, metadata })
    }

    fn response(event: &Value) -> bool {
        // Determine the packet before the output hooks edit the
        // record. Standalone frames carry their direction inside it.
        event["pkt_src"] == "stream (flow timeout)" &&
            (event["direction"] == "to_client" || event["frame"]["direction"] == "toclient")
    }

    fn position(&self, reply: bool, index: usize) -> usize {
        // Both timeout packets share the worker queue. Finish all
        // request loggers before running the response packet loggers.
        if reply {
            index.saturating_add(self.width)
        } else { index }
    }

    fn logger(&self, event: &Value, reply: bool) -> Option<usize> {
        let index = match event["event_type"].as_str()? {
            "stream_tcp" => Some(self.stream),
            "drop" => Some(self.drop),
            "alert" => Some(self.alert),
            "frame" => Some(self.frame),
            "metadata" => Some(self.metadata),
            "anomaly" if event.get("tx_id").is_none() => Some(self.anomaly),
            _ => None,
        }?;
        Some(self.position(reply, index))
    }
}

#[derive(Default)]
struct TlsLogger {
    fields: Vec<String>,
    extended: bool,
    resumption: Option<bool>,
}

impl TlsLogger {
    fn configured(config: &Settings, types: &str) -> Vec<Self> {
        if types == ".types." { return vec![Self::default()] }
        // A repeated type installs another logger. Keep the options
        // together by list index, even for non-adjacent declarations.
        let mut entries = std::collections::BTreeMap::<usize, Self>::new();
        for (key, value) in config {
            let Some(local) = key.strip_prefix(types) else { continue };
            let (slot, name) = local.split_once('.').unwrap_or((local, value.as_str()));
            let Ok(index) = slot.parse() else { continue };
            if name == "tls" {
                entries.entry(index).or_default();
            } else if let Some(field) = name.strip_prefix("tls.") {
                // The reference enables resumed sessions by default
                // for an options mapping but not for a bare type name.
                let logger = entries.entry(index).or_default();
                logger.resumption.get_or_insert(true);
                match field {
                    "extended" => logger.extended = crate::config::boolean(value) == Some(true),
                    "session-resumption" => logger.resumption = Some(crate::config::boolean(value) == Some(true)),
                    k if k.starts_with("custom.") => logger.fields.push(match value.as_str() {
                        "issuer" => "issuerdn", "not_before" => "notbefore", "not_after" => "notafter", other => other,
                    }.to_string()),
                    _ => (),
                }
            }
        }
        entries.into_values().collect()
    }
}

fn logger_index(config: &Settings, types: &str, name: &str) -> Option<usize> {
    config.iter().filter_map(|(key, value)| {
        let mut parts = key.strip_prefix(types)?.split('.');
        let index = parts.next()?.parse::<usize>().ok()?;
        (parts.next().unwrap_or(value) == name).then_some(index)
    }).min()
}

fn event_enabled(config: &Settings, types: &str, name: &str) -> bool {
    // Internal writers (file-store sidecars and Lua) have no output
    // prefix. An explicit eve-log with no types registers no loggers.
    types == ".types." || config.iter().any(|(k, v)| {
        k.strip_prefix(types).is_some_and(|rest|
            rest.split('.').nth(1).map_or(v == name, |key| key == name))
    })
}

#[test]
fn event_lists_are_local_to_the_output() {
    let config = Settings::from([
        ("outputs.0.eve-log.enabled".into(), "yes".into()),
        ("outputs.1.eve-log.types.0".into(), "flow".into()),
        ("outputs.1.eve-log.types.1.alert.payload".into(), "yes".into()),
    ]);
    assert!(!event_enabled(&config, "outputs.0.eve-log.types.", "flow"));
    assert!(event_enabled(&config, "outputs.1.eve-log.types.", "flow"));
    assert!(event_enabled(&config, "outputs.1.eve-log.types.", "alert"));
    assert!(!event_enabled(&config, "outputs.1.eve-log.types.", "stats"));
    assert!(event_enabled(&config, ".types.", "fileinfo"));
}

fn option(config: &Settings, types: &str, suffix: &str, default: bool) -> bool {
    config.iter().find(|(k, _)| k.starts_with(types) && k.ends_with(suffix))
        .map_or(default, |(_, value)| crate::config::boolean(value) == Some(true))
}

// Only an explicit false scalar clears the default alert fields. Nested
// options use SetFlag semantics, where any non-true value clears the bit.
fn alert_metadata(config: &Settings, types: &str) -> bool {
    config.iter().find(|(k, _)| k.starts_with(types) && k.ends_with(".alert.metadata"))
        .is_none_or(|(_, value)| crate::config::boolean(value) != Some(false))
}

// Output registration controls whether the rule compiler retains metadata.
// Multiple EVE outputs can have different per-alert settings.
pub(crate) fn needs_rule_metadata(config: &Settings) -> bool {
    config.iter().any(|(k, v)| {
        if v != "eve-log" || !k.strip_prefix("outputs.").is_some_and(|s| s.parse::<usize>().is_ok()) { return false }
        let prefix = format!("{k}.eve-log");
        let types = format!("{prefix}.types.");
        config.get(&format!("{prefix}.enabled")).and_then(|v| crate::config::boolean(v)) != Some(false) &&
            event_enabled(config, &types, "alert") && alert_metadata(config, &types) &&
            option(config, &types, ".alert.metadata.rule.metadata", true)
    })
}

impl<W, H: crate::observe::Enrich> Writer<W, H> {
    pub fn with_hooks(out: W, config: &std::collections::BTreeMap<String, String>, prefix: &str,
                      firewall: bool, origin: crate::output::Origin, hooks: H) -> Self {
        let types = format!("{prefix}.types.");
        let enabled = |name: &str| event_enabled(config, &types, name);
        let type_option = |suffix: &str, default| option(config, &types, suffix, default);
        let metadata = alert_metadata(config, &types);
        let files = crate::config::outputs::FileOptions::from_config(config);
        let flag = |key: &str| crate::config::flag(config, &format!("{prefix}.{key}"), false);
        let anomalies = enabled("anomaly") && type_option(".anomaly.enabled", true);
        let anomaly = |kind| anomalies && config.iter()
            .find(|(k, _)| k.starts_with(&types) && k.ends_with(&format!(".anomaly.types.{kind}")))
            .map_or(kind == "applayer", |(_, v)| crate::config::boolean(v) == Some(true));
        let worker_log = config.iter().any(|(k, v)| k.strip_prefix(&types)
            .is_some_and(|rest| rest.split('.').nth(1).unwrap_or(v.as_str()) != "stats"));
        Self {
            hooks, open_thread: None, worker_log, shutdown_cursor: None,
            ja3: crate::config::JA3.built && crate::config::flag(config, "app-layer.protocols.tls.ja3-fingerprints", false),
            firewall, pending_hooks: Default::default(), pending_frames: Default::default(), origin, single: config.get("runmode").is_some_and(|mode| mode == "single"),
            guess_limit: crate::packet_tx::log_limit(config),
            guess_tx: crate::config::flag(config, "detect.guess-applayer-tx", false),
            // File-store sidecars have no EVE common settings.
            common_metadata: !prefix.is_empty() && config.get(&format!("{prefix}.metadata"))
                .and_then(|v| crate::config::boolean(v)) != Some(false),
            metadata,
            alert_flow: metadata && type_option(".alert.metadata.flow", true),
            alert_app: metadata && type_option(".alert.metadata.app-layer", true),
            alert_rule: metadata && type_option(".alert.metadata.rule.metadata", true),
            alert_references: metadata && type_option(".alert.metadata.rule.reference", false),
            alert_raw: metadata && type_option(".alert.metadata.rule.raw", false),
            anomaly_header: type_option(".anomaly.packethdr", false),
            transaction_loggers: None,
            anomalies: anomaly("applayer"), decode_anomaly: anomaly("decode"), stream_anomaly: anomaly("stream"),
            file_store: files.store,
            file_sha256: files.hashes.sha256,
            magic: files.magic,
            file_md5: files.hashes.md5,
            storing: files.forced,
            application_frames: config.iter().any(|(k, v)| k.starts_with(&types) &&
                ((k.ends_with(".frame.enabled") && matches!(v.as_str(), "yes" | "true")) ||
                (v == "frame" && !config.contains_key(&format!("{k}.frame.enabled"))))),
            community_seed: flag("community-id").then(|| config.get(&format!("{prefix}.community-id-seed"))
                    .and_then(|seed| crate::config::decimal_u64(seed).ok())
                    .and_then(|seed| u16::try_from(seed).ok()).unwrap_or(0)),
            smb: enabled("smb"),
            smb_types: crate::smb::LogTypes::load(config.iter()
                .filter(|(k, _)| k.starts_with(&types) && k.contains(".smb.types."))
                .map(|(_, value)| value.as_str())),
            tftp: enabled("tftp"),
            ftp_data: enabled("ftp") || enabled("ftp_data"),
            ftp: enabled("ftp"),
            smtp: enabled("smtp"),
            http_log: http_log::Settings::load(config, prefix),
            smtp_fields: config.iter().filter(|(k, _)| k.starts_with(&types))
                .filter_map(|(k, v)| {
                    if k.contains(".smtp.custom.") { Some(v.clone()) }
                    else if k.contains(".smtp.md5.") { Some(format!("{v}_md5")) }
                    else { None }
                }).collect(),
            mqtt: enabled("mqtt"),
            mqtt_passwords: !config.iter().any(|(k,v)| k.starts_with(&types) && k.ends_with(".mqtt.passwords")
                && matches!(v.as_str(), "no" | "false")),
            mqtt_limit: config.iter().find(|(k,_)| k.starts_with(&types) && k.ends_with(".mqtt.string-log-limit"))
                .and_then(|(_,v)| crate::flow::byte_size(v).ok()).unwrap_or(1024),
            pgsql: enabled("pgsql") && !config.iter().any(|(k, v)| k.starts_with(&types) &&
                k.ends_with(".pgsql.enabled") && matches!(v.as_str(), "no" | "false" | "0")),
            pgsql_passwords: config.iter().any(|(k, v)| k.starts_with(&types) &&
                k.ends_with(".pgsql.passwords") && matches!(v.as_str(), "yes" | "true" | "1")),
            rdp: enabled("rdp"),
            rfb: enabled("rfb"),
            dcerpc: enabled("dcerpc"),
            nfs: enabled("nfs"),
            file_sha1: files.hashes.sha1,
            ldap: enabled("ldap"),
            enip: enabled("enip"),
            modbus: enabled("modbus"),
            messages: crate::template::names(config).chain(["template"])
                .filter(|name| enabled(name)).map(str::to_owned).collect(),
            dnp3: enabled("dnp3"),
            payload: type_option(".alert.payload", false),
            payload_length: type_option(".alert.payload-length", false),
            payload_size: config.iter().find(|(k, _)| k.starts_with(&types) && k.ends_with(".alert.payload-buffer-size"))
                .and_then(|(_, s)| crate::flow::byte_size(s).ok()).unwrap_or(4096),
            sensor: config.get(&format!("{prefix}.sensor-name")).or_else(|| config.get("sensor-name")).cloned(),
            prefix: config.get(&format!("{prefix}.prefix")).cloned().unwrap_or_default(),
            record: Vec::new(), delivery: None,
            capture_index: prefix.strip_prefix("outputs.").and_then(|s| s.split('.').next()?.parse().ok())
                .filter(|_| config.iter().any(|(key, kind)| kind == "pcap-log" &&
                    key.strip_prefix("outputs.").is_some_and(|s| s.parse::<usize>().is_ok()) &&
                    crate::config::flag(config, &format!("{key}.pcap-log.enabled"), true))),
            packet_order: PacketOrder::configured(config, &types),
            version: flag("suricata-version"),
            imap: enabled("imap"),
            krb: enabled("krb5"),
            websocket: enabled("websocket"),
            websocket_text: type_option(".alert.websocket-payload-printable", false),
            websocket_base64: type_option(".alert.websocket-payload", false),
            pop3: enabled("pop3"),
            ike: enabled("ike") || enabled("ikev2"),
            ike_extended: config.iter().any(|(k,v)| k.starts_with(&types) &&
                (k.ends_with(".ike.extended") || k.ends_with(".ikev2.extended")) && matches!(v.as_str(), "yes" | "true")),
            quic: enabled("quic"),
            datagram: [enabled("ntp"), enabled("snmp"), enabled("bittorrent-dht")],
            dhcp: enabled("dhcp"),
            dhcp_extended: type_option(".dhcp.extended", false),
            sip: enabled("sip"),
            arp: enabled("arp") && !config.iter().any(|(k, v)| k.starts_with(&types) &&
                k.ends_with(".arp.enabled") && matches!(v.as_str(), "no" | "false" | "0")),
            ssh: enabled("ssh"),
            tls: TlsLogger::configured(config, &types),
            http2: enabled("http2"),
            http: enabled("http"), files: enabled("files"),
            drops: enabled("drop"),
            all_drops: config.iter().any(|(k, v)| k.starts_with(&types) && k.ends_with(".drop.flows") && v == "all"),
            printable: type_option(".alert.payload-printable", false),
            alert_verdict: type_option(".alert.verdict", false),
            ethernet: flag("ethernet"),
            filename: config.get(&format!("{prefix}.pcap-file")).filter(|v| crate::config::boolean(v) == Some(true))
                .and_then(|_| config.get("pcap-file.file").cloned()),
            first_packet: None,
            drop_verdict: config.iter().any(|(k, v)| k.starts_with(&types) && k.contains(".drop.") &&
                (firewall ||
                    (k.ends_with(".verdict") && crate::config::boolean(v) == Some(true)))),
            drop_alerts: type_option(".drop.alerts", false),
            mdns: enabled("mdns"), llmnr: enabled("llmnr"),
            dns: enabled("dns").then(|| crate::dns_eve::Settings::new(config, &types)),
            doh2: enabled("doh2").then(|| crate::dns_eve::Settings::for_protocol(config, &types, "doh2")),
            tagged: type_option(".alert.tagged-packets", false),
            current: Default::default(),
            packet: type_option(".alert.packet", false),
            compress_ipv6: flag("ipv6-compress"),
            tcp_trace: stream::Triggers::load(config, &types),
            stats_format: crate::stats::Format::eve(config, &types),
            out, alerts: enabled("alert"), flows: enabled("flow"), netflow: enabled("netflow"), packet_vars: enabled("metadata"), stats: enabled("stats"),
        }
    }
}

impl Writer<&mut Vec<u8>> {
    pub(crate) fn nfs_sidecar(&mut self, item: crate::nfs::Event<'_>) -> io::Result<()> {
        // The storage logger runs before the file logger closes a
        // truncated transfer. A short prefix is still unidentified.
        if (!item.tx.last || item.tx.truncated) && item.tx.data.as_ref().is_some_and(|data| data.len() < 512) {
            self.magic = None;
        }
        self.nfs(item)
    }
}

impl<H> Writer<crate::control::EveLog, H> {
    pub(crate) fn file_output(mut self) -> Self {
        self.open_thread = Some(crate::control::EveLog::open_thread);
        self
    }
}

impl<W: Write, H: crate::observe::Enrich> Sink for Writer<W, H> {
    fn open_thread(&mut self, role: crate::driver::LogThread) -> io::Result<()> {
        use crate::driver::LogThread;
        let Some(open) = self.open_thread else { return Ok(()) };
        let enabled = match role {
            LogThread::Counters => self.stats && self.stats_format.enabled,
            LogThread::Receiver | LogThread::Recycler => self.flows || self.netflow,
            LogThread::Worker(_) => self.worker_log,
        };
        if enabled {
            let owner = match role {
                LogThread::Worker(owner) => owner,
                _ => crate::output::thread_id(),
            };
            open(&mut self.out, owner)?;
        }
        Ok(())
    }

    fn shutdown_cursor(&mut self, number: Option<u64>) -> io::Result<()> {
        self.shutdown_cursor = number;
        Ok(())
    }

    fn input_file(&mut self, path: &std::path::Path, first: u64) -> io::Result<()> {
        if let Some(current) = self.filename.as_mut() {
            let previous = std::mem::replace(current, path.to_string_lossy().into_owned());
            self.first_packet = Some((first, if self.first_packet.is_none() { "unknown".into() } else { previous }));
        }
        Ok(())
    }

    fn finalize_verdict(&mut self, flow_id: u64, number: u64, action: crate::rules::Action) -> io::Result<()> {
        if self.alert_verdict {
            if let Some(queue) = &mut self.delivery {
                queue.finalize_verdict(&self.prefix, flow_id, number, action.name())?;
            }
        }
        Ok(())
    }

    fn defer_frames(&mut self) -> io::Result<()> {
        if self.common_metadata && (self.application_frames || self.alerts) {
            self.pending_frames.entry(crate::output::thread_id()).or_default();
        }
        Ok(())
    }

    fn score_frames(&mut self, flow: &Flow) -> io::Result<()> { self.drain_frames(Some(&flow.vars), None) }

    fn has_pending(&self) -> bool {
        if !self.pending_frames.is_empty() && self.pending_frames.contains_key(&crate::output::thread_id()) {
            return true
        }
        // A firewall accept can finish inspection before any transaction
        // or threat detection logger queues a serialized record.
        self.firewall && self.pending_hooks.get(&crate::output::thread_id()).is_some_and(|v| !v.is_empty()) ||
            self.delivery.as_ref().is_some_and(delivery::Delivery::pending)
    }

    fn order_alerts(&mut self, order: &crate::driver::AlertOrder) -> io::Result<()> {
        if let Some(queue) = &mut self.delivery { queue.order_alerts(order); }
        Ok(())
    }

    fn complete_packet(&mut self) -> io::Result<()> { self.complete_capture(None) }

    fn complete_capture(&mut self, files: Option<crate::pcap_log::CaptureFiles<'_>>) -> io::Result<()> {
        if !self.has_pending() { return Ok(()) }
        self.drain_frames(None, None)?;
        self.drain_hooks(None)?;
        if let Some(queue) = &mut self.delivery {
            if let Some(path) = files.and_then(|files| files.at(self.capture_index?)) {
                queue.capture_file(path)?;
            }
            let spare = queue.complete(&mut self.out)?;
            if spare.capacity() > self.record.capacity() { self.record = spare; }
        }
        Ok(())
    }

    fn needs_packet_data(&self) -> bool {
        self.ethernet || self.alerts && (self.packet || self.payload_limit() > 0)
    }

    fn packet_data(&mut self, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire, reverse: bool) -> io::Result<()> {
        if !self.needs_packet_data() { return Ok(()) }
        let payload = self.payload_limit() > 0;
        let current = self.current.entry(crate::output::thread_id()).or_default();
        current.number = wire.number;
        current.link = wire.link;
        if self.ethernet {
            current.ethernet = packet.context.ethernet(wire.link, wire.frame)
                .map(|header| (*header, reverse));
        }
        if self.packet {
            current.frame.clear();
            current.frame.extend_from_slice(wire.frame);
        }
        if payload {
            current.payload.clear();
            current.payload.extend_from_slice(packet.payload);
        }
        Ok(())
    }

    fn payload_limit(&self) -> usize {
        if self.alerts && (self.payload || self.payload_length || self.printable) { self.payload_size } else { 0 }
    }
    fn transaction_logs(&self) -> crate::driver::TransactionLogs {
        crate::driver::TransactionLogs {
            enip: self.enip, tls: !self.tls.is_empty(), nfs: self.nfs || self.files, http: self.http,
            smb: self.smb, dcerpc: self.dcerpc, smtp: self.smtp, pgsql: self.pgsql,
            http2: self.http2, doh2: self.doh2.is_some(), ftp_data: self.ftp || self.ftp_data,
        }
    }
    fn file_logging(&self) -> bool { self.files }
    fn transaction_loggers(&mut self, loggers: &std::collections::BTreeSet<String>) {
        if self.anomalies { self.transaction_loggers = Some(loggers.clone()); }
    }

    fn tcp_trace_enabled(&self) -> bool { self.tcp_trace.enabled() }
    fn tcp_trace(&mut self, trace: crate::stream_events::Trace<'_>) -> io::Result<()> {
        if !self.tcp_trace.matches(trace) { return Ok(()) }
        let flow = trace.flow;
        let mut event = flow.application("stream_tcp", trace.number, None, false, self.compress_ipv6);
        if let Some(time) = trace.flush_time {
            event["pkt_src"] = json!("stream (detect/log)");
            event["timestamp"] = json!(timestamp(time));
        } else if trace.packet.is_none() {
            event["timestamp"] = json!(flow.timeout_timestamp());
            // Only the single packet reader owns a capture cursor
            // when it delivers synthetic shutdown packets.
            self.timeout_cursor(flow, &mut event);
        }
        // A detect/log packet takes the original addresses and ports
        // even when application detection has reversed the stream.
        if trace.reverse ^ (trace.flush_time.is_some() && flow.session.reversed_tuple) {
            flow.reverse_tuple(&mut event, self.compress_ipv6);
        }
        self.community(&mut event, flow);
        let reverse = trace.reverse && !trace.packet.is_some_and(|p| flow.pending_orientation(p));
        event["direction"] = json!(if reverse { "to_client" } else { "to_server" });
        event["stream_tcp"] = stream::record(trace);
        self.write_event(&mut event)
    }

    fn icmp_anomaly(&mut self, flow: Option<&Flow>, packet: &crate::decode::Packet,
                    wire: crate::decoder_events::Wire, name: &str) -> io::Result<()> {
        if !self.decode_anomaly { return Ok(()) }
        let mut event = if let Some(flow) = flow {
            let mut event = flow.application("anomaly", Some(wire.number), None, false, self.compress_ipv6);
            self.community(&mut event, flow);
            event
        } else {
            json!({"timestamp":capture_time(wire.time, wire.ingress.timestamp_carry), "event_type":"anomaly",
                "pcap_cnt":wire.number, "pkt_src":"wire/pcap"})
        };
        packet_tuple(&mut event, packet, self.compress_ipv6);
        event["anomaly"] = json!({"type":"decode", "event":name});
        if self.anomaly_header {
            packet_info(&mut event, wire.link, &wire.frame[..wire.frame.len().min(32)]);
        }
        self.write_event(&mut event)
    }

    fn firewall_decode_drop(&mut self, item: crate::firewall::LinkDrop<'_>) -> io::Result<()> {
        if !self.drops { return Ok(()) }
        let crate::firewall::LinkDrop { wire, context, reason, rule } = item;
        let mut event = json!({"event_type":"drop", "timestamp":capture_time(wire.time, wire.ingress.timestamp_carry),
            "pkt_src":"wire/pcap", "drop":{"reason":reason}});
        if context.gre.is_some() { event["pkt_src"] = json!("gre tunnel"); }
        else if context.overlay.is_some() { tunnel_metadata(&mut event, context, None, false, self.compress_ipv6); }
        else { event["pcap_cnt"] = json!(wire.number); }
        if context.gre.is_none() && !context.vlan().is_empty() { event["vlan"] = json!(context.vlan()); }
        if let Some(rule) = rule.filter(|_| self.drop_alerts) {
            event["alert"] = signature(rule, true, &event);
            event["alert"]["engine"] = json!("fw");
        }
        if self.drop_verdict { event["verdict"] = json!({"action":"drop"}); }
        self.write_event(&mut event)
    }

    fn decoder(&mut self, item: crate::decoder_events::Event<'_>) -> io::Result<()> {
        let wire = item.wire;
        // A failed TCP decode still has an IP header. With stream.all
        // it is logged once, independently of alerts and anomalies.
        let partial = item.rule.is_none() && self.tcp_trace.all() && matches!(item.name,
            "tcp.pkt_too_small" | "tcp.hlen_too_small" | "tcp.invalid_optlen");
        if (item.dropped && !self.drops) || (!item.dropped && item.rule.is_some() && !self.alerts) ||
                (item.rule.is_none() && !self.decode_anomaly && !partial) {
            return Ok(());
        }
        let mut event = json!({"timestamp": capture_time(wire.time, wire.ingress.timestamp_carry), "pcap_cnt": wire.number, "pkt_src": "wire/pcap"});
        if let Some(name) = wire.interface { event["in_iface"] = json!(name); }
        let link = crate::decode::link_layer(wire.link, wire.frame).ok();
        if let Some((context, _, _)) = &link {
            if !context.vlan().is_empty() { event["vlan"] = json!(context.vlan()); }
        }
        if let Some((src, dst, name)) = item.endpoints() {
            event["src_ip"] = json!(format_ip(src, self.compress_ipv6));
            event["dest_ip"] = json!(format_ip(dst, self.compress_ipv6));
            event["ip_v"] = json!(if src.is_ipv4() { 4 } else { 6 });
            event["proto"] = json!(name);
            if matches!(name.as_ref(), "TCP" | "UDP" | "SCTP") {
                event["src_port"] = json!(0);
                event["dest_port"] = json!(0);
            }
        }
        if self.ethernet && wire.link == 1 && wire.frame.len() >= 14 {
            event["ether"] = json!({"src_mac":mac(&wire.frame[6..12]), "dest_mac":mac(&wire.frame[..6]),
                "ether_type":word(&wire.frame[12..])});
        }
        if partial {
            if let Some((_, kind, ip)) = link.filter(|_| event["proto"] == "TCP") {
                // endpoints() validated the fixed IPv4 or IPv6 header.
                let mut packet = json!({});
                stream::ip_fields(&mut packet, ip, kind == 0x0800);
                let mut trace = event.clone();
                trace["event_type"] = json!("stream_tcp");
                trace["stream_tcp"] = json!({"packet":packet, "session":{}});
                self.write_event(&mut trace)?;
            }
            if !self.decode_anomaly { return Ok(()) }
        }
        if item.dropped {
            event["event_type"] = json!("drop");
            event["drop"] = json!({"reason":"rules"});
            if self.drop_alerts { event["alert"] = signature(item.rule.unwrap(), true, &event); }
        } else if let Some(rule) = item.rule {
            event["event_type"] = json!("alert");
            event["alert"] = signature(rule, item.blocked, &event);
            if self.payload_limit() > 0 {
                event["stream"] = json!(0);
                if self.payload_length { event["payload_length"] = json!(0); }
            }
            if self.packet { packet_info(&mut event, wire.link, wire.frame); }
            if self.alert_verdict {
                let action = if item.blocked { "drop" } else if rule.action == crate::rules::Action::Pass { "pass" } else { "alert" };
                event["verdict"] = json!({"action":action});
            }
        } else {
            event["event_type"] = json!("anomaly");
            event["anomaly"] = json!({"type":"decode","event":format!("decoder.{}",item.name)});
            if self.anomaly_header {
                packet_info(&mut event, wire.link, &wire.frame[..wire.frame.len().min(32)]);
            }
        }
        self.write_event(&mut event)
    }

    fn tagged_flush(&mut self, flow: &Flow, reverse: bool) -> io::Result<()> {
        if !self.alerts || !self.tagged { return Ok(()) }
        let mut event = flow.application("packet", None, None, reverse, self.compress_ipv6);
        packet_tuple(&mut event, &flow.endpoint_packet(reverse ^ flow.session.reversed_tuple), self.compress_ipv6);
        event["timestamp"] = json!(capture_time(flow.packet_time, flow.packet_carry));
        event["pkt_src"] = json!("stream (detect/log)");
        self.community(&mut event, flow);
        timeout::flush(&mut event, flow, reverse);
        self.write_event(&mut event)
    }

    fn tagged(&mut self, flow: Option<&Flow>, packet: &crate::decode::Packet, wire: crate::decoder_events::Wire) -> io::Result<()> {
        if !self.alerts || !self.tagged { return Ok(()) }
        let mut event = if let Some(flow) = flow {
            let mut event = flow.application("packet", Some(wire.number), None, false, self.compress_ipv6);
            self.community(&mut event, flow);
            event
        } else {
            let mut event = json!({"event_type":"packet", "pcap_cnt":wire.number, "pkt_src":"wire/pcap"});
            if !packet.context.vlan().is_empty() { event["vlan"] = json!(packet.context.vlan()); }
            event
        };
        event["timestamp"] = json!(capture_time(wire.time, wire.ingress.timestamp_carry));
        packet_tuple(&mut event, packet, self.compress_ipv6);
        packet_info(&mut event, wire.link, wire.frame);
        self.write_event(&mut event)
    }

    fn detection_anomaly(&mut self, flow: &Flow, number: Option<u64>, reverse: bool, kind: &str, name: &str) -> io::Result<()> {
        self.diagnostic(flow, number, reverse, kind, name, None)
    }

    fn wire_anomaly(&mut self, flow: &Flow, wire: crate::decoder_events::Wire, reverse: bool, kind: &str, name: &str) -> io::Result<()> {
        self.diagnostic(flow, Some(wire.number), reverse, kind, name, Some(wire))
    }

    fn anomaly(&mut self, flow: &Flow, number: Option<u64>, reverse: bool, proto: &str, name: &str, tx: usize) -> io::Result<()> {
        if !self.anomalies { return Ok(()) }
        // Detector events belong to a packet, even when emitted on a
        // timeout. They do not need a protocol transaction logger.
        let detector = matches!(proto, "tls" | "ldap" | "unknown") && name.starts_with("APPLAYER_");
        if !detector && self.transaction_loggers.as_ref().is_some_and(|set| !set.contains(proto)) {
            return Ok(())
        }
        let mut event = flow.application("anomaly", number, None, false, self.compress_ipv6);
        flow.add_vars(&mut event);
        self.community(&mut event, flow);
        if reverse {
            flow.reverse_tuple(&mut event, self.compress_ipv6);
        }
        if proto == "nfs" && number.is_some() && flow.reassembled {
            event.as_object_mut().unwrap().remove("pcap_cnt");
            event["pkt_src"] = json!("defrag");
        }
        if number.is_none() && proto == "http" && flow.protocol_switching {
            event["pkt_src"] = json!("stream (detect/log)");
        }
        if number.is_none() && !self.single && matches!(proto, "mqtt" | "ssh") { event["timestamp"] = json!(capture_time(flow.start, flow.start_carry)); }
        if matches!(proto, "tls" | "smb" | "smtp" | "nfs") && number.is_none() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if name.starts_with("APPLAYER_") && proto == "tls" {
            event["anomaly"] = json!({"app_proto":proto, "event": name, "type":"applayer", "layer":"proto_detect"});
            return self.write_event(&mut event);
        }
        if proto == "unknown" && number.is_none() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if matches!(proto, "ldap" | "unknown") && name.starts_with("APPLAYER_") {
            event["anomaly"] = json!({"event": name, "type":"applayer", "layer":"proto_detect"});
            return self.write_event(&mut event);
        }
        event["anomaly"] = json!({"app_proto": proto, "event": name, "type": "applayer", "layer": "proto_parser"});
        event["tx_id"] = json!(tx);
        self.write_event(&mut event)
    }

    fn mqtt(&mut self, item: crate::mqtt::Event<'_>) -> io::Result<()> {
        let crate::mqtt::Event { flow, number, tx, rule } = item;
        if (rule.is_some() && !self.alerts) || (rule.is_none() && !self.mqtt) { return Ok(()) }
        let mut event = self.application_event(flow, "mqtt", number, rule, tx.reverse);
        self.community(&mut event, flow);
        if number.is_none() && !self.single { event["timestamp"] = json!(capture_time(flow.start, flow.start_carry)); }
        if rule.is_none() && tx.reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if rule.is_some() {
            event["tx_id"] = json!(tx.id);
            if self.metadata { event["mqtt"] = tx.value(self.mqtt_passwords, 1024)?; }
        } else {
            event["mqtt"] = tx.value(self.mqtt_passwords, self.mqtt_limit)?;
        }
        self.write_event(&mut event)
    }

    fn smb(&mut self, item: crate::smb::Event<'_>) -> io::Result<()> {
        let crate::smb::Event { flow, number, reverse, tx, rule, file } = item;
        if (rule.is_some() && !self.alerts) || (rule.is_none() && !if file.is_some() { self.files } else { self.smb }) { return Ok(()) }
        if rule.is_none() && file.is_none() && !self.smb_types.accepts(tx) { return Ok(()) }
        let mut event = self.application_event(flow, "smb", number, rule, reverse);
        if number.is_none() {
            event["timestamp"] = json!(flow.timeout_timestamp());
            self.timeout_cursor(flow, &mut event);
        }
        self.community(&mut event, flow);
        if let Some(info) = file.filter(|_| rule.is_none()) {
            event["event_type"] = json!("fileinfo");
            event["app_proto"] = json!("smb");
            event["fileinfo"] = info.clone();
            if reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        } else {
            event["tx_id"] = json!(tx["id"].as_u64().unwrap() - 1);
            if let Some(info) = file.filter(|_| self.metadata) {
                event["files"] = json!([info]);
            }
        }
        if rule.is_none() || self.metadata {
            smb_metadata(&mut event, tx);
        }
        self.write_event(&mut event)
    }

    fn tftp(&mut self, flow: &Flow, number: u64, tx: &crate::tftp::Request, rule: Option<&crate::rules::Rule>) -> io::Result<()> {
        if !if rule.is_some() { self.alerts } else { self.tftp } { return Ok(()) }
        let mut event = self.application_event(flow, "tftp", Some(number), rule, false);
        self.community(&mut event, flow);
        if rule.is_some() { event["tx_id"] = json!(flow.transactions - 1); }
        event["tftp"] = crate::driver::tftp_metadata(tx);
        self.write_event(&mut event)
    }

    fn pgsql(&mut self, item: crate::pgsql::Event<'_>) -> io::Result<()> {
        let crate::pgsql::Event { flow, tx, rule, number, reverse, payload } = item;
        if !rule.map_or(self.pgsql, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "pgsql", number, rule, reverse);
        self.community(&mut event, flow);
        if flow.pgsql_tls { event["pkt_src"] = json!("stream (detect/log)"); }
        let guessed = rule.is_some_and(crate::rules::Rule::guess_pgsql_transaction);
        if !self.metadata { event.as_object_mut().unwrap().remove("flow"); }
        let associated = !guessed || (self.guess_tx && tx.has_direction(reverse));
        if rule.is_some() {
            if associated {
                event["tx_id"] = json!(tx.tx_id - 1);
                if guessed { event["tx_guessed"] = json!(true); }
            }
            if self.printable {
                event["payload_printable"] = json!(printable_ascii(payload));
                event["stream"] = json!(1);
            }
        }
        if rule.is_none() || (self.metadata && associated) {
            if let Some(value) = tx.metadata(self.pgsql_passwords) { event["pgsql"] = value; }
        }
        self.write_event(&mut event)
    }

    fn rdp(&mut self, flow: &Flow, reverse: bool, number: Option<u64>,
           tx: &crate::rdp::Transaction, rule: Option<&crate::rules::Rule>) -> io::Result<()> {
        if !rule.map_or(self.rdp, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "rdp", number, rule, reverse);
        if reverse && rule.is_none() { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if rule.is_some() {
            event["tx_id"] = json!(tx.id - 1);
            if number.is_none() { self.timeout_cursor(flow, &mut event); }
        }
        self.community(&mut event, flow);
        event["rdp"] = tx.metadata()?;
        self.write_event(&mut event)
    }

    fn rfb(&mut self, item: crate::rfb::Event<'_>) -> io::Result<()> {
        let crate::rfb::Event { flow, tx, rule, number, reverse } = item;
        if !rule.map_or(self.rfb, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "rfb", number, rule, reverse);
        if rule.is_none() && reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        self.community(&mut event, flow);
        if rule.is_some() { event["tx_id"] = json!(0); }
        if rule.is_none() || self.metadata {
            if let Some(value) = tx.metadata() { event["rfb"] = value; }
        }
        self.write_event(&mut event)
    }

    fn dcerpc(&mut self, item: crate::dcerpc::Event<'_>) -> io::Result<()> {
        let crate::dcerpc::Event { flow, tx, rule, number, reverse } = item;
        if !rule.map_or(self.dcerpc, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "dcerpc", number, rule, reverse);
        self.community(&mut event, flow);
        if rule.is_some() {
            event["tx_id"] = json!(tx.id);
            if number.is_none() { self.timeout_cursor(flow, &mut event); }
        }
        if rule.is_none() || self.metadata { event["dcerpc"] = tx.metadata(); }
        self.write_event(&mut event)
    }

    fn nfs(&mut self, item: crate::nfs::Event<'_>) -> io::Result<()> {
        let crate::nfs::Event { flow, tx, rule, number, reverse, file, wire, payload } = item;
        if !rule.map_or(if file { self.files } else { self.nfs }, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "nfs", number, rule, reverse);
        self.community(&mut event, flow);
        if number.is_none() {
            event["timestamp"] = json!(flow.timeout_timestamp());
            self.timeout_cursor(flow, &mut event);
        }
        if rule.is_some() {
            if flow.detection.failed_response() { flow.detection.metadata(&mut event); }
            if !rule.is_some_and(crate::rules::Rule::nfs_payload) { event["tx_id"] = json!(tx.id - 1); }
            if let Some(w) = wire.filter(|w| self.ethernet && w.link == 1 && w.frame.len() >= 14) {
                event["ether"] = json!({"src_mac":mac(&w.frame[6..12]), "dest_mac":mac(&w.frame[..6]),
                    "ether_type":word(&w.frame[12..])});
            }
            if self.printable {
                event["payload_printable"] = json!(printable_ascii(payload));
            }
            if let Some(w) = wire.filter(|_| self.packet) { packet_info(&mut event, w.link, w.frame); }
            if self.payload {
                event["payload"] = json!(STANDARD.encode(payload));
                event["stream"] = json!(u8::from(flow.proto == crate::decode::Protocol::Tcp));
            }
        }
        if rule.is_none() && reverse {
            self.ethernet_fields(&mut event, flow, Some(true));
        }
        self.nfs_fields(&mut event, flow, tx, reverse, file, rule);
        self.write_ranked(&mut event, rule.filter(|r| r.hook().is_none()).map(|r| r.rank))
    }

    fn ldap(&mut self, item: crate::ldap::Event<'_>) -> io::Result<()> {
        if !item.rule.map_or(self.ldap, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(item.flow, "ldap", item.number, item.rule, item.reverse);
        self.community(&mut event, item.flow);
        if let Some(rule) = item.rule {
            event["tx_id"] = json!(item.tx.id);
            if item.number.is_none() && rule.hook().is_some() { self.timeout_cursor(item.flow, &mut event); }
        }
        if item.rule.is_none() && item.number.is_none() && item.flow.proto == Protocol::Tcp {
            event["pcap_cnt"] = json!(item.flow.last_packet);
        }
        if let Some(frame) = item.frame {
            event["frame"] = application_frame_json(item.flow, frame, item.reverse);
            if item.flow.proto == Protocol::Udp { event["frame"].as_object_mut().unwrap().remove("stream_offset"); }
        }
        if item.flow.ldap_tls {
            event.as_object_mut().unwrap().remove("pcap_cnt");
            event["pkt_src"] = json!("stream (detect/log)");
            if item.rule.is_some() { event["app_proto_expected"] = json!("tls"); }
        }
        if item.rule.is_none() || self.metadata { event["ldap"] = item.tx.metadata()?; }
        self.write_event(&mut event)
    }

    fn enip(&mut self, item: crate::enip::Event<'_>) -> io::Result<()> {
        if !item.rule.map_or(self.enip, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(item.flow, "enip", item.number, item.rule, item.reverse);
        if item.number.is_none() {
            event["timestamp"] = json!(item.flow.timeout_timestamp());
            self.timeout_cursor(item.flow, &mut event);
        }
        self.community(&mut event, item.flow);
        if item.rule.is_some() { event["tx_id"] = json!(item.tx.id); }
        if item.rule.is_none() || self.metadata { event["enip"] = item.tx.metadata()?; }
        if let Some(frame) = item.frame {
            let view = frame.view(item.tx.id);
            event["frame"] = application_frame_json(item.flow, view, item.reverse);
            if !view.complete && event["frame"]["payload"] == "" {
                for key in ["complete", "payload", "payload_printable"] {
                    event["frame"].as_object_mut().unwrap().remove(key);
                }
            }
            if item.flow.proto != Protocol::Tcp { event["frame"].as_object_mut().unwrap().remove("stream_offset"); }
        }
        self.write_event(&mut event)
    }

    fn modbus(&mut self, item: crate::modbus::Event<'_>) -> io::Result<()> {
        if !item.rule.map_or(self.modbus, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(item.flow, "modbus", item.number, item.rule, item.reverse);
        self.community(&mut event, item.flow);
        if let Some(rule) = item.rule {
            event["tx_id"] = json!(item.tx.id - 1);
            if rule.hook().is_some() && item.number.is_none() {
                self.timeout_cursor(item.flow, &mut event);
                event["timestamp"] = json!(item.flow.timeout_timestamp());
            }
        }
        if item.rule.is_none() || self.metadata { event["modbus"] = item.tx.metadata()?; }
        self.write_event(&mut event)
    }

    fn template(&mut self, item: crate::template::Event<'_>) -> io::Result<()> {
        if !item.rule.map_or(self.messages.contains(item.name), |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(item.flow, item.name, item.number, item.rule, item.reverse);
        self.community(&mut event, item.flow);
        if item.rule.is_some() { event["tx_id"] = json!(item.tx.id); }
        if item.rule.is_none() && item.reverse { item.flow.reverse_tuple(&mut event, self.compress_ipv6); }
        event[item.name] = item.tx.metadata();
        self.write_event(&mut event)
    }

    fn dnp3(&mut self, item: crate::dnp3::Event<'_>) -> io::Result<()> {
        if !item.rule.map_or(self.dnp3, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(item.flow, "dnp3", item.wire.map(|w| w.number), item.rule, !item.tx.is_request);
        self.community(&mut event, item.flow);
        if item.wire.is_none() { event["timestamp"] = json!(item.flow.timeout_timestamp()); }
        if item.rule.is_some() {
            event["tx_id"] = json!(item.tx.tx_num - 1);
            if let Some(wire) = item.wire.filter(|_| self.packet) { packet_info(&mut event, wire.link, wire.frame); }
            if self.payload {
                event["payload"] = json!(STANDARD.encode(item.payload));
                event["stream"] = json!(1);
            }
        }
        if let Some(metadata) = item.metadata() { event["dnp3"] = metadata; }
        self.write_event(&mut event)
    }

    fn imap(&mut self, item: crate::imap::Event<'_>) -> io::Result<()> {
        let crate::imap::Event { flow, number, reverse, tx, rule, frame } = item;
        if !rule.map_or(self.imap, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "imap", number, rule, reverse);
        if rule.is_some() && self.firewall { event["alert"]["engine"] = json!("td"); }
        if number.is_none() && (flow.imap_tls || flow.protocol_switching) {
            event["pkt_src"] = json!("stream (detect/log)");
        }
        self.community(&mut event, flow);
        if rule.is_some() {
            flow.detection.metadata(&mut event);
            if flow.imap_tls && flow.protocol_switching { event["app_proto_expected"] = json!("tls"); }
            event["tx_id"] = json!(tx.tx_id - 1);
            imap_progress(&mut event, tx);
        }
        if let Some(pdu) = frame {
            let mut view = pdu.view(flow);
            if pdu.pruned() {
                let missing = format!("[{} bytes missing]", view.length);
                view.bytes = missing.as_bytes();
                event["frame"] = frame_json(view, reverse);
            } else {
                event["frame"] = application_frame_json(flow, view, reverse);
            }
        }
        if tx.requests.is_empty() && tx.response_lines.is_empty() {
            if rule.is_none() { return Ok(()) }
        } else if rule.is_none() || self.metadata { event["imap"] = tx.log(); }
        self.write_event(&mut event)
    }

    fn link(&mut self, item: crate::driver::LinkEvent<'_>) -> io::Result<()> {
        if !(if item.rule.is_some() { self.alerts } else { self.arp }) { return Ok(()) }
        let wire = item.wire;
        let mut event = json!({"timestamp": capture_time(wire.time, wire.ingress.timestamp_carry), "pkt_src": "wire/pcap"});
        if item.context.recursion() != 0 {
            tunnel_metadata(&mut event, item.context, item.rule.map(|_| wire.number), false, self.compress_ipv6);
        } else {
            event["pcap_cnt"] = json!(wire.number);
        }
        if item.context.gre.is_none() && !item.context.vlan().is_empty() { event["vlan"] = json!(item.context.vlan()); }
        if let Some(rule) = item.rule {
            event["event_type"] = json!("alert");
            event["alert"] = signature(rule, item.firewall_drop.unwrap_or(false), &event);
            if self.firewall {
                event["alert"]["engine"] = json!(if item.firewall_drop.is_some() { "fw" } else { "td" });
            }
            if self.packet { packet_info(&mut event, wire.link, wire.frame); }
        } else if let Some(item) = item.arp {
            event["event_type"] = json!("arp");
            event["arp"] = json!({"hw_type":"ethernet","proto_type":"ipv4","opcode": item.opcode,
                "src_ip":item.source,"dest_ip":item.target,
                "src_mac":mac(item.source_mac),"dest_mac":mac(item.target_mac)});
        }
        self.write_event(&mut event)
    }

    fn krb(&mut self, item: crate::krb::Event<'_>) -> io::Result<()> {
        let crate::krb::Event { flow, number, tx, reverse, rule } = item;
        if !rule.map_or(self.krb, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "krb5", number, rule, reverse);
        self.community(&mut event, flow);
        if number.is_none() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if rule.is_some() { event["tx_id"] = json!(tx.id); }
        else if reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if rule.is_none() || self.metadata { event["krb5"] = tx.metadata(); }
        self.write_event(&mut event)
    }

    fn application_frame(&mut self, item: crate::frames::Event<'_>) -> io::Result<()> {
        let crate::frames::Event { flow, protocol, number, reverse, frame, rule } = item;
        if !rule.map_or(self.application_frames, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "frame", number, rule, reverse);
        self.community(&mut event, flow);
        if reverse && rule.is_none() { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if number.is_none() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        event["app_proto"] = json!(protocol);
        // IMAP may include acknowledged bytes beyond the first gap
        // in an open line. Its preview is already limited at the ACK.
        event["frame"] = if (protocol == "imap" && frame.kind == "pdu" && !frame.complete) ||
                (protocol == "http" && !flow.protocol_switching) {
            frame_json(frame, reverse)
        } else { application_frame_json(flow, frame, reverse) };
        if protocol == "imap" && frame.kind == "stream" && !frame.complete &&
                frame.offset != 0 && frame.bytes.is_empty() && flow.gap[usize::from(reverse)] {
            event["frame"]["length"] = empty_region_length(frame.offset);
        }
        if let Some(rule) = rule {
            if matches!(protocol, "ldap" | "imap" | "http" | "nfs" | "ftp" | "smtp") &&
                    (flow.detection.failed_request() || flow.detection.failed_response() ||
                     protocol == "http" && flow.protocol_switching ||
                     protocol == "smtp" && flow.detection.smtp_mismatch()) {
                flow.detection.metadata(&mut event);
            }
            if flow.app_alerts.rate_action(rule.rank, Some(frame.id as usize)) == Some(crate::rules::Action::Drop) {
                event["alert"]["action"] = json!("blocked");
            }
            if let Some(id) = frame.tx { event["tx_id"] = json!(id); }
            if matches!(protocol, "http2" | "doh2" | "websocket") && flow.tunnel {
                event["app_proto_orig"] = json!("http");
            } else if protocol == "doh2" {
                event["app_proto_orig"] = json!("http2");
            } else if protocol == "tls" {
                if let Some(original) = flow.starttls_protocol() {
                    event["app_proto_orig"] = json!(original.name());
                } else if flow.detection.started_as_http() {
                    event["app_proto_orig"] = json!("http");
                }
            }
        }
        if let Some(n) = number.filter(|_| flow.reassembled && flow.proto == Protocol::Udp) {
            fragment_source(&mut event, n, flow.src.is_ipv6(), rule.is_some());
        }
        if flow.proto == Protocol::Udp {
            event["frame"].as_object_mut().unwrap().remove("stream_offset");
        }
        if frame.length == 0 || event["frame"]["payload"] == "" {
            for key in ["complete", "payload", "payload_printable"] {
                event["frame"].as_object_mut().unwrap().remove(key);
            }
        }
        if number.is_none() {
            if protocol == "http" && flow.connect_pending {
                event["pkt_src"] = json!("stream (detect/log)");
            } else if (protocol == "ssh" && flow.ssh.as_ref().is_some_and(|s| s.detect_end)) ||
                    (matches!(protocol, "http" | "imap" | "pgsql" | "pop3" | "ftp") && flow.protocol_switching) ||
                    (protocol == "ldap" && flow.ldap_tls) {
                if (matches!(protocol, "ldap" | "pgsql" | "pop3" | "ftp") || protocol == "imap" && flow.imap_tls) && rule.is_some() {
                    event["app_proto_expected"] = json!("tls");
                }
                event["pkt_src"] = json!("stream (detect/log)");
                event["timestamp"] = json!(capture_time(flow.packet_time, flow.packet_carry));
            } else {
                self.timeout_cursor(flow, &mut event);
            }
        }
        // A retired HTTP transaction still shares the alert queue
        // with live transactions selected by the same frame rule.
        self.write_ranked(&mut event, rule.filter(|_| matches!(protocol, "smtp" | "http")).map(|r| r.rank))
    }

    fn websocket(&mut self, item: crate::websocket::Event<'_>) -> io::Result<()> {
        let crate::websocket::Event { flow, number, tx, reverse, rule, frame } = item;
        if !rule.map_or(self.websocket, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "websocket", number, rule, reverse);
        self.community(&mut event, flow);
        if number.is_none() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if let Some(rule) = rule {
            if number.is_none() && rule.hook().is_some() { self.timeout_cursor(flow, &mut event); }
            event["app_proto_orig"] = json!("http");
            if let Some((source, part)) = frame {
                let (kind, id, offset, bytes) = source.frame(part);
                event["tx_id"] = json!(source.id + 1);
                event["frame"] = application_frame_json(flow, crate::frames::Frame { kind, id, offset, length: bytes.len() as u64,
                    bytes, tx: Some(source.id + 1), complete: true }, reverse);
            } else if let Some(tx) = tx { event["tx_id"] = json!(tx.id); }
        } else if reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if let Some(tx) = tx.filter(|_| rule.is_none() || self.metadata) {
            self.websocket_metadata(&mut event, tx, rule.is_some());
        }
        self.write_event(&mut event)
    }

    fn pop3(&mut self, item: crate::pop3::Event<'_>) -> io::Result<()> {
        let crate::pop3::Event { flow, number, tx, reverse, rule } = item;
        if !rule.map_or(self.pop3, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "pop3", number, rule, reverse);
        if flow.pop3_tls { event["pkt_src"] = json!("stream (detect/log)"); }
        else if number.is_none() && rule.is_some_and(|r| r.hook().is_some()) {
            self.timeout_cursor(flow, &mut event);
        }
        self.community(&mut event, flow);
        if number.is_none() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if rule.is_some() { event["tx_id"] = json!(tx.id); }
        if rule.is_none() || self.metadata { event["pop3"] = tx.metadata(); }
        self.write_event(&mut event)
    }

    fn ike(&mut self, item: crate::ike::Event<'_>) -> io::Result<()> {
        let crate::ike::Event { flow, number, tx, reverse, rule } = item;
        if !rule.map_or(self.ike, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "ike", number, rule, reverse);
        if flow.reassembled {
            event["pkt_src"] = json!("defrag");
            event.as_object_mut().unwrap().remove("pcap_cnt");
        }
        self.community(&mut event, flow);
        if number.is_none() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if rule.is_some() { event["tx_id"] = json!(tx.id); }
        else if reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if rule.is_none() || self.metadata { event["ike"] = item.metadata(rule.is_some() || self.ike_extended)?; }
        self.write_event(&mut event)
    }

    fn quic(&mut self, item: crate::quic::Event<'_>) -> io::Result<()> {
        let crate::quic::Event { flow, number, tx, id, rule } = item;
        if !rule.map_or(self.quic, |_| self.alerts) { return Ok(()) }
        let mut event = self.application_event(flow, "quic", Some(number), rule, tx.reverse);
        self.community(&mut event, flow);
        if rule.is_some() { event["tx_id"] = json!(id); }
        else if tx.reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if rule.is_none() || self.metadata { event["quic"] = tx.metadata(); }
        self.write_event(&mut event)
    }

    fn datagram(&mut self, item: crate::datagram::Event<'_>) -> io::Result<()> {
        let crate::datagram::Event { flow, number, reverse, tx, rule } = item;
        if !rule.map_or(self.datagram[tx.protocol as usize], |_| self.alerts) { return Ok(()) }
        let name = tx.protocol.eve_name();
        let mut event = self.application_event(flow, if rule.is_some() { tx.protocol.name() } else { name }, Some(number), rule, reverse);
        self.community(&mut event, flow);
        if rule.is_some() { event["tx_id"] = json!(flow.transactions - 1); }
        else if reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        if (rule.is_none() || self.metadata) && !tx.log.is_null() { event[name] = tx.log.clone(); }
        self.write_event(&mut event)
    }

    fn dhcp(&mut self, item: crate::dhcp::Event<'_>) -> io::Result<()> {
        let crate::dhcp::Event { flow, number, reverse, tx, rule } = item;
        if rule.is_some() {
            if !self.alerts { return Ok(()) }
        } else if !self.dhcp || (!self.dhcp_extended && !crate::dhcp::ack(tx)) {
            return Ok(());
        }
        let mut event = self.application_event(flow, "dhcp", Some(number), rule, reverse);
        self.community(&mut event, flow);
        if rule.is_some() {
            event["tx_id"] = json!(flow.transactions - 1);
        } else if reverse {
            flow.reverse_tuple(&mut event, self.compress_ipv6);
        }
        if rule.is_none() || self.metadata {
            event["dhcp"] = crate::dhcp::log(tx, rule.is_some() || self.dhcp_extended);
        }
        self.write_event(&mut event)
    }

    fn sip(&mut self, item: crate::sip::Event<'_>) -> io::Result<()> {
        let crate::sip::Event { flow, number, reverse, tx, rule } = item;
        if (rule.is_some() && !self.alerts) || (rule.is_none() && !self.sip) { return Ok(()) }
        let mut event = self.application_event(flow, "sip", number, rule, reverse);
        self.community(&mut event, flow);
        if number.is_none() { event["timestamp"] = json!(capture_time(flow.start, flow.start_carry)); }
        if rule.is_none() && reverse {
            flow.reverse_tuple(&mut event, self.compress_ipv6);
        }
        if let Some(name) = rule.and_then(|r| r.sip_frame()) {
            if number.is_none() {
                event["timestamp"] = json!(flow.timeout_timestamp());
                self.timeout_cursor(flow, &mut event);
            }
            event["frame"] = application_frame_json(flow, tx.view(name).unwrap(), reverse);
            if flow.proto == Protocol::Udp { event["frame"].as_object_mut().unwrap().remove("stream_offset"); }
            if let Some(log) = tx.frame_log() { event["sip"] = log.clone(); }
            if !event["frame"]["tx_id"].is_null() { event["tx_id"] = event["frame"]["tx_id"].clone(); }
        } else {
            if rule.is_some() { event["tx_id"] = json!(tx.id); }
            if !tx.log.is_null() { event["sip"] = tx.log.clone(); }
        }
        self.write_event(&mut event)
    }

    fn ssh(&mut self, flow: &Flow, number: Option<u64>, alert: Option<(&crate::rules::Rule, bool)>,
           frame: Option<&crate::ssh::Frame>) -> io::Result<()> {
        if (alert.is_some() && !self.alerts) || (alert.is_none() && !self.ssh) { return Ok(()) }
        let state = flow.ssh.as_ref().unwrap();
        let reverse = alert.is_some_and(|a| a.1);
        let hook = alert.is_some_and(|(rule, _)| rule.plain_hook());
        // Inline stream candidates belong to the packet carrying the
        // bytes, even when the same packet also completed NEWKEYS.
        let wire = number.is_some() && alert.is_some_and(|(rule, _)| rule.payload_prefilter());
        let transition = state.detect_end && !wire && (!hook || (number.is_none() && !state.hook_eof));
        let tunneled = flow.context.gre.is_some() || flow.context.overlay.is_some();
        let mut event = flow.application("ssh", number.filter(|_| !transition || tunneled), alert.map(|a| a.0), reverse, self.compress_ipv6);
        if let Some((rule, _)) = alert {
            self.application_data(&mut event, flow, reverse, number.filter(|_| !transition), transition);
            let drop = state.packet_drop || flow.action == Some(crate::rules::Action::Drop);
            if drop && rule.action == crate::rules::Action::Drop {
                event["alert"]["action"] = json!("blocked");
            }
            if self.alert_verdict {
                event["verdict"] = match flow.packet_reject.or(rule.reject) {
                    Some(reject) => reject.event(flow.proto, drop),
                    None => json!({"action": if drop { "drop" } else { flow.action.unwrap_or(crate::rules::Action::Alert).name() }}),
                };
            }
        }
        if hook && state.hook_eof { self.timeout_cursor(flow, &mut event); }
        if transition && (!tunneled || number.is_none()) {
            event["pkt_src"] = json!("stream (detect/log)");
        } else if number.is_none() && event["pkt_src"] == "stream (flow timeout)" {
            event["timestamp"] = json!(flow.timeout_timestamp());
        }
        if let Some(f) = frame {
            event["frame"] = application_frame_json(flow, crate::frames::Frame { kind: f.name, id: f.id,
                offset: f.offset, bytes: &f.bytes, length: f.length, complete: f.complete, tx: Some(0) }, reverse);
            if event["frame"]["payload"] == "" {
                for field in ["complete", "payload", "payload_printable"] {
                    event["frame"].as_object_mut().unwrap().remove(field);
                }
            }
        }
        self.community(&mut event, flow);
        if frame.is_none() && alert.is_some_and(|(rule, _)| rule.ssh_record() || rule.protocol_hostbits()) {
            return self.write_event(&mut event);
        }
        if alert.is_some_and(|(rule, _)| rule.ssh_protocol_pass()) {
            event["pkt_src"] = json!("stream (detect/log)");
            return self.write_event(&mut event)
        }
        if alert.is_some() { ssh_transaction(&mut event, state); }
        if alert.is_none() || self.metadata {
            ssh_metadata(&mut event, flow.ssh.as_ref().unwrap());
        }
        self.write_event(&mut event)
    }

    fn packet_vars(&mut self, flow: &Flow, reverse: bool, number: Option<u64>,
                   vars: &crate::variables::PacketVars) -> io::Result<()> {
        self.drain_frames(None, Some(vars))?;
        if !self.packet_vars { return Ok(()) }
        let mut event = flow.application("metadata", number, None, false, self.compress_ipv6);
        if reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        self.community(&mut event, flow);
        Flow::add_packet_vars(vars, &mut event);
        // Packet metadata has no direction field in the EVE schema.
        let reply = reverse && event["pkt_src"] == "stream (flow timeout)";
        self.write_positioned(&mut event, None, reply)
    }

    fn raw(&mut self, flow: &Flow, rule: &crate::rules::Rule, reverse: bool, trigger: Option<crate::stream::Trigger<'_>>, context: Option<&serde_json::Value>) -> io::Result<()> {
        let number = trigger.map(|t| t.number);
        if !self.alerts { return Ok(()) }
        let mut event = flow.application("tcp", number, Some(rule), reverse, self.compress_ipv6);
        if let Some(context) = context { event["alert"]["context"] = context.clone(); }
        let signature = flow.app_alerts.rate_action(rule.rank, None).unwrap_or(rule.action);
        let blocked = self.origin.ips && signature == crate::rules::Action::Drop &&
            (flow.verdict() == Some(crate::rules::Action::Drop) || number.is_none() &&
                (rule.packet_protocol().is_some() || rule.tls_packet() || rule.protocol_only()));
        if blocked { event["alert"]["action"] = json!("blocked"); }
        if self.alert_verdict {
            let action = if blocked { "drop" } else { flow.verdict().unwrap_or(crate::rules::Action::Alert).name() };
            event["verdict"] = match flow.packet_reject.or(rule.reject) {
                Some(reject) => reject.event(flow.proto, action == "drop"),
                None => json!({"action":action}),
            };
        }
        self.log_payload(&mut event, trigger.map_or(&[], |t| t.payload), Some((flow, reverse)));
        if let Some(wire) = trigger.and_then(|t| t.wire).filter(|_| self.packet) {
            packet_info(&mut event, wire.link, wire.frame);
        }
        if number.is_none() && flow.protocol_switching {
            event["pkt_src"] = json!("stream (detect/log)");
            if self.packet { timeout::flush(&mut event, flow, reverse); }
        } else if number.is_none() && !flow.bypassed {
            // In single mode the EOF packet inherits the capture cursor.
            // Worker threads have no packet number on a timeout.
            self.timeout_cursor(flow, &mut event);
            event["timestamp"] = json!(flow.timeout_timestamp());
            event["pkt_src"] = json!("stream (flow timeout)");
            if self.packet { timeout::log(&mut event, flow, reverse); }
        }
        if number.is_none() && flow.bypassed && flow.tls.is_some() { event["pkt_src"] = json!("stream (detect/log)"); }
        self.community(&mut event, flow);
        if rule.packet_protocol().is_some() || rule.tls_packet() || flow.pending_starttls().is_some() {
            Self::protocol_metadata(&mut event, flow);
        }
        else if flow.protocol_switching && flow.detection.current() == crate::app_proto::App::Http &&
                flow.websocket.is_none() && flow.http2.is_none() {
            // The first tunnel packet can allocate a parser before the
            // peer's ACK. A detect/log packet still belongs to CONNECT.
            flow.detection.metadata(&mut event);
        }
        else if flow.session.change_at.is_some() && (flow.websocket.is_some() ||
                flow.http2.as_ref().is_some_and(|s| s.upgrade_pending)) {
            event["app_proto"] = json!("http");
            event["app_proto_expected"] = json!(if flow.websocket.is_some() { "websocket" } else { "http2" });
        }
        else if flow.tls.is_some() {
            event["app_proto"] = json!("tls");
            if flow.detection.name() == Some("tls") { flow.detection.metadata(&mut event); }
        }
        else if flow.detection.name() == Some("ssh") { event["app_proto"] = json!("ssh"); }
        else if flow.imap.is_some() { event["app_proto"] = json!("imap"); flow.detection.metadata(&mut event); }
        else if flow.smtp.is_some() && flow.detection.name() == Some("smtp") {
            event["app_proto"] = json!("smtp");
        }
        else if flow.nfs.as_ref().is_some_and(|n| n.detected) {
            event["app_proto"] = json!("nfs");
        }
        else if flow.ftp.is_some() { event["app_proto"] = json!("ftp"); }
        else if flow.transfer.is_some() { event["app_proto"] = json!("ftp-data"); }
        else if flow.smb.is_some() { event["app_proto"] = json!("smb"); }
        else if flow.dcerpc.is_some() { event["app_proto"] = json!("dcerpc"); }
        else if let Some(state) = flow.http.as_ref().filter(|s| s.detected()) {
            // A response-side timeout can select HTTP after the request
            // packet has already passed detection. The parser may have
            // allocated a transaction while both probes were unresolved.
            let late = number.is_none() && flow.detection.name().is_none() && state.exhausted_request();
            if late && !reverse {
                event.as_object_mut().unwrap().remove("app_proto");
            } else {
                event["app_proto"] = json!("http");
                if late || flow.detection.failed_request() { event["app_proto_ts"] = json!("failed"); }
            }
            if self.guess_tx && !rule.protocol_only() && !rule.protocol_guess() {
                if let Some((id, tx)) = state.guess(reverse).filter(|(id, _)| state.can_guess(*id, self.guess_limit)) {
                    event["tx_id"] = json!(id);
                    event["tx_guessed"] = json!(true);
                    http_progress(&mut event, tx);
                    if self.metadata { self.http_log.alert(&mut event, tx, reverse, flow.http_limits); }
                    if reverse && tx.length() > 0 && !state.file_expired(id, number) {
                        let item = crate::http::Event { frame: None, flow, tx, id, reverse, number,
                            file: false, file_sids: state.store_rules(id, true).unwrap_or_default(),
                            part: None, rule: Some(rule), detached: None, file_expired: false, stored: None, whole: None, payload: None, wire: None };
                        if let Some((info, _)) = self.http_entity(item) {
                            event["files"] = json!([info]);
                        }
                    }
                }
            }
        }
        else if flow.protocol_switching {
            event["app_proto"] = json!("http");
            if flow.http2.as_ref().is_some_and(|s| s.upgrade_pending) {
                event["app_proto_expected"] = json!("http2");
            } else if flow.websocket.is_some() {
                event["app_proto_expected"] = json!("websocket");
            }
        }
        else if let Some(state) = flow.http2.as_ref().filter(|_| rule.protocol_only() || flow.tunnel) {
            event["app_proto"] = json!(if state.doh2 { "doh2" } else { "http2" });
            if flow.tunnel { event["app_proto_orig"] = json!("http"); }
        }
        else if flow.detection.name().is_some() { flow.detection.metadata(&mut event); }
        else { event.as_object_mut().unwrap().remove("app_proto"); }
        if number.is_none() && rule.tls_packet() && !flow.protocol_switching {
            if let Some(state) = &flow.tls {
                self.guessed_tls(&mut event, flow, state, reverse);
            }
        }
        if self.guess_tx && !rule.protocol_guess() && !rule.protocol_only() &&
                (flow.http_guess().is_none() || flow.protocol_switching && flow.detection.http_upgrade()) {
            if let Some(state) = flow.tls.as_deref() {
                self.guessed_tls(&mut event, flow, state, reverse);
            } else {
                self.guessed_transaction(&mut event, flow, reverse, rule, number)?;
            }
        }
        if number.is_some() && rule.protocol_guess() && self.guess_tx {
            self.guessed_transaction(&mut event, flow, reverse, rule, number)?;
            self.message_transaction(&mut event, flow.proto, trigger.and_then(|t| t.transaction));
        }
        if number.is_none() && (rule.protocol_guess() ||
                rule.protocol_only() && (!flow.protocol_switching || flow.websocket.is_some() ||
                    flow.http.is_some() || flow.connect_guess().is_some())) {
            self.guessed_transaction(&mut event, flow, reverse, rule, None)?;
            if let Some(state) = flow.dns.as_ref().filter(|_| self.guess_tx) {
                if let [(id, msg)] = state.pending[usize::from(reverse)].as_slice() {
                    if (1..=u16::from(self.guess_limit)).contains(&msg.packet_alerts) {
                        event["tx_id"] = json!(id);
                        event["tx_guessed"] = json!(true);
                        if self.metadata {
                            event[msg.kind.name()] = msg.alert_log(*id);
                        }
                    }
                }
            }
        }
        // Merge header and raw alerts by rank within a detect/log
        // packet. Each direction completes its own packet queue.
        let rank = (flow.smtp.is_some() && rule.app_payload ||
            flow.protocol_switching && number.is_none() || flow.nfs.is_some() && number.is_some() ||
            flow.http.is_some() && number.is_none()).then_some(rule.rank);
        self.write_ranked(&mut event, rank)
    }

    fn tls(&mut self, item: crate::tls::Event<'_>) -> io::Result<()> {
        let crate::tls::Event { flow, state, number, trigger, alert, blocked } = item;
        if (alert.is_some() && !self.alerts) || (alert.is_none() && self.tls.is_empty()) { return Ok(()) }
        let mut event = self.application_event(flow, "tls", number, alert.map(|a| a.0), alert.is_some_and(|a| a.1 == 1));
        if number.is_none() && !self.single && !flow.bypassed { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if number.is_none() && flow.bypassed { event["pkt_src"] = json!("stream (detect/log)"); }
        else if number.is_none() && alert.is_some_and(|(rule, _)| rule.hook().is_some()) {
            self.timeout_cursor(flow, &mut event);
        }
        self.community(&mut event, flow);
        if let Some((_, dir)) = alert {
            self.log_payload(&mut event, trigger.map_or(&[], |t| t.payload), Some((flow, dir == 1)));
            if self.packet {
                if let Some(wire) = trigger.and_then(|t| t.wire) { packet_info(&mut event, wire.link, wire.frame); }
                else if number.is_none() { timeout::log(&mut event, flow, dir == 1); }
            }
            event["tx_id"] = json!(0);
            if self.firewall { event["alert"]["engine"] = json!("td"); }
            if blocked { event["alert"]["action"] = json!("blocked"); }
            if !self.metadata {
                event.as_object_mut().unwrap().remove("flow");
                return self.write_event(&mut event);
            }
            let closing_hook = flow.tcp_state == "closed" &&
                alert.is_some_and(|(r, _)| r.plain_hook() || state.inline && r.tls_event_rule());
            let closed = if number.is_none() && !flow.bypassed || closing_hook && state.inline {
                state.packet_eof
            } else {
                [closing_hook; 2]
            };
            tls_progress(&mut event, state, closed);
            event["tls"] = self.tls_metadata(flow, state, None);
            return self.write_event(&mut event)
        }
        let resumed = state.resumed || (state.session_ticket && state.cert.is_none() &&
            (state.sides[1].version < 0x304 || state.smtp_reply));
        for i in 0..self.tls.len() {
            let logger = &self.tls[i];
            if resumed && logger.resumption != Some(true) { continue }
            let tls = self.tls_metadata(flow, state, Some(logger));
            // Hooks can edit a transaction record. Each logger starts
            // with the same envelope and adds its own selection.
            if i + 1 == self.tls.len() {
                event["tls"] = tls;
                return self.write_event(&mut event)
            }
            let mut record = event.clone();
            record["tls"] = tls;
            self.write_event(&mut record)?;
        }
        Ok(())
    }

    fn transfer(&mut self, item: crate::ftp::data::Event<'_>) -> io::Result<()> {
        let crate::ftp::data::Event { flow, transfer, number, alert, file } = item;
        if (file && !self.files) || (alert.is_some() && !self.alerts) ||
            (!file && alert.is_none() && !self.ftp_data) { return Ok(()) }
        let mut event = self.application_event(flow, "ftp-data", number, alert.map(|a| a.0), alert.is_some_and(|a| a.1));
        self.community(&mut event, flow);
        if transfer.size == 0 {
            event["event_type"] = json!("ftp_data");
            event["ftp_data"] = json!({});
            return self.write_event(&mut event)
        }
        event["parent_id"] = json!(transfer.parent);
        event["ftp_data"] = json!({"command":transfer.command});
        if alert.is_some() {
            event["tx_id"] = json!(0);
        } else if file {
            if transfer.reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
            event["event_type"] = json!("fileinfo");
            event["app_proto"] = json!("ftp-data");
        } else {
            event["event_type"] = json!("ftp_data");
        }
        if let Some(name) = &transfer.filename {
            event["ftp_data"]["filename"] = json!(name);
            let info = self.transfer_info(flow, transfer, name);
            if file { event["fileinfo"] = info.clone(); }
            if alert.is_some_and(|a| a.1 == transfer.reverse) { event["files"] = json!([info]); }
        }
        self.write_event(&mut event)
    }

    fn ftp(&mut self, item: crate::ftp::Event<'_>) -> io::Result<()> {
        let crate::ftp::Event { flow, tx, number, alert } = item;
        if (alert.is_some() && !self.alerts) || (alert.is_none() && !self.ftp) { return Ok(()) }
        let mut event = self.application_event(flow, "ftp", number, alert.map(|a| a.0), alert.is_some_and(|a| a.1));
        self.community(&mut event, flow);
        if alert.is_some() {
            event["tx_id"] = json!(tx.id);
            if flow.detection.failed_request() || flow.detection.failed_response() { flow.detection.metadata(&mut event); }
        }
        if number.is_none() && flow.protocol_switching {
            event["pkt_src"] = json!("stream (detect/log)");
            event["timestamp"] = json!(capture_time(flow.packet_time, flow.packet_carry));
            if alert.is_some() { event["app_proto_expected"] = json!("tls"); }
        } else if number.is_none() && alert.is_some_and(|(r, _)| r.hook().is_some()) {
            event["timestamp"] = json!(flow.timeout_timestamp());
            self.timeout_cursor(flow, &mut event);
        } else if number.is_none() && !self.single && !tx.failed { event["timestamp"] = json!(capture_time(flow.start, flow.start_carry)); }
        event["ftp"] = tx.metadata();
        self.write_event(&mut event)
    }

    fn http_frame(&mut self, flow: &Flow, number: Option<u64>, id: usize, reverse: bool,
                  frame: &suricata_htp::native::Frame) -> io::Result<()> {
        if !self.application_frames { return Ok(()) }
        let mut event = flow.application("frame", number, None, false, self.compress_ipv6);
        self.community(&mut event, flow);
        if reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        event["app_proto"] = json!("http");
        event["frame"] = http_frame_json(frame, id, reverse, true);
        self.write_event(&mut event)
    }

    fn smtp_frame(&mut self, flow: &Flow, number: Option<u64>, frame: &crate::smtp::Frame) -> io::Result<()> {
        if !self.application_frames { return Ok(()) }
        let mut event = flow.application("frame", number, None, false, self.compress_ipv6);
        self.community(&mut event, flow);
        if number.is_none() {
            if flow.protocol_switching { event["pkt_src"] = json!("stream (detect/log)"); }
            else { event["timestamp"] = json!(flow.timeout_timestamp()); }
        }
        if frame.reverse { flow.reverse_tuple(&mut event, self.compress_ipv6); }
        event["app_proto"] = json!("smtp");
        event["frame"] = smtp_frame_json(frame, frame.acknowledged(flow));
        self.write_event(&mut event)
    }

    fn smtp(&mut self, item: crate::smtp::Event<'_>) -> io::Result<()> {
        let crate::smtp::Event { flow, state, number, file, alert, frame } = item;
        if (alert.is_some() && !self.alerts) || (file.is_some() && !self.files) || (file.is_none() && alert.is_none() && !self.smtp) { return Ok(()) }
        let mut event = self.application_event(flow, "smtp", number, alert.map(|a| a.0), alert.is_some_and(|a| a.1));
        if alert.is_some() && (flow.detection.failed_request() || flow.detection.failed_response() ||
                flow.detection.smtp_mismatch()) {
            flow.detection.metadata(&mut event);
        }
        if number.is_none() && !state.upgrading() { event["timestamp"] = json!(flow.timeout_timestamp()); }
        if state.upgrading() {
            event["pkt_src"] = json!("stream (detect/log)");
            if alert.is_some() { event["app_proto_expected"] = json!("tls"); }
        }
        else if number.is_none() && alert.is_some_and(|(r, _)| r.hook().is_some()) {
            self.timeout_cursor(flow, &mut event);
        }
        self.community(&mut event, flow);
        let rank = alert.filter(|_| frame.is_some()).map(|(rule, _)| rule.rank);
        let state = if let Some(frame) = frame {
            event["frame"] = smtp_frame_json(frame, state.frame_limit(flow, frame));
            let Some(id) = frame.tx else {
                event.as_object_mut().unwrap().remove("tx_id");
                return self.write_ranked(&mut event, rank);
            };
            // A pipelined command can already have selected the next
            // message. Only attach metadata from the frame's own tx.
            event["tx_id"] = json!(id);
            let Some(tx) = state.frame_transaction(id, frame) else { return self.write_ranked(&mut event, rank) };
            tx
        } else { state };
        event["tx_id"] = json!(state.id);
        state.metadata(&mut event);
        let files = if alert.is_some_and(|a| a.1) { Vec::new() }
            else { self.mail_files(state, alert.is_some()) };
        if let Some(index) = file {
            event.as_object_mut().unwrap().remove("tx_id");
            event["event_type"] = json!("fileinfo");
            event["app_proto"] = json!("smtp");
            event["fileinfo"] = files.into_iter().nth(index).expect("SMTP file index");
        } else if alert.is_none() {
            state.custom(&mut event, &self.smtp_fields);
        } else {
            if !files.is_empty() { event["files"] = json!(files); }
            event["ts_progress"] = json!(crate::firewall::SMTP[0][state.progress[0]]);
            event["tc_progress"] = json!(crate::firewall::SMTP[1][state.progress[1]]);
        }
        self.write_ranked(&mut event, rank)
    }

    fn http2(&mut self, item: crate::http2::Event<'_>) -> io::Result<()> {
        let crate::http2::Event { flow, tx, number, frame, file, alert, .. } = item;
        if (alert.is_some() && !self.alerts) || (alert.is_none() && !self.http2 && !self.files && self.doh2.is_none()) { return Ok(()) }
        let dns = tx.dns();
        let is_doh2 = item.doh2 || dns.is_some() || flow.detection.name() == Some("doh2");
        let proto = if is_doh2 { "doh2" } else { "http2" };
        let mut event = self.application_event(flow, proto, number, alert.map(|a| a.0), alert.is_some_and(|a| a.1));
        if number.is_none() && !self.single { event["timestamp"] = json!(flow.timeout_timestamp()); }
        self.community(&mut event, flow);
        event["http"] = tx.metadata();
        if number.is_none() && alert.is_some_and(|(rule, _)| rule.plain_hook()) {
            self.timeout_cursor(flow, &mut event);
        }
        let log_http = tx.sides.iter().any(|s| s.has_headers() || !s.settings.is_empty() ||
            s.error.is_some() || s.priority.is_some());
        // The DNS parser creates an independent one-message transaction.
        // Keep its index separate from the outer HTTP/2 stream's tx_id.
        if let Some(dns) = dns {
            if alert.is_none() && file.is_none() {
                let Some(settings) = &self.doh2 else { return Ok(()) };
                // The inner transaction sets the event type before the
                // direction and question filters decide which fields to add.
                event["event_type"] = json!("dns");
                if let Some(data) = settings.message(dns, 0) {
                    event["dns"] = data;
                } else if !log_http {
                    return Ok(())
                }
                // A logged inner message still identifies its outer
                // stream when no HTTP/2 header frames were retained.
                return self.write_event(&mut event)
            }
            event["dns"] = crate::dns_eve::Settings::alert(dns, 0);
        }
        if let Some((rule, reverse)) = alert {
            if flow.tunnel { event["app_proto_orig"] = json!("http"); }
            else if proto == "doh2" { event["app_proto_orig"] = json!("http2"); }
            http2_progress(&mut event, tx);
            if let Some(frame) = frame {
                event["frame"] = application_frame_json(flow, frame, reverse);
            }
            let index = frame.map_or(tx.id, |f| f.id as usize);
            let blocked = flow.app_alerts.rate_action(rule.rank, Some(index)).map_or(
                self.origin.ips && rule.action == crate::rules::Action::Drop,
                |action| action == crate::rules::Action::Drop);
            if blocked { event["alert"]["action"] = json!("blocked"); }
            if number.is_none() && rule.h2_complete() {
                self.timeout_cursor(flow, &mut event);
            }
            self.http2_alert_files(&mut event, flow, tx, reverse, number);
            event["tx_id"] = json!(tx.id);
            return self.write_event(&mut event);
        }
        if let Some(dir) = file {
            if !self.files { return Ok(()) }
            let side = &tx.sides[dir];
            event["event_type"] = json!("fileinfo");
            event["app_proto"] = json!(proto);
            if dir == 1 {
                event["src_ip"] = json!(format_ip(flow.dst, self.compress_ipv6));
                event["dest_ip"] = json!(format_ip(flow.src, self.compress_ipv6));
                event["src_port"] = json!(flow.ports[1]);
                event["dest_port"] = json!(flow.ports[0]);
            }
            event["fileinfo"] = self.h2_file(flow, side, tx.id, dir, true);
            Self::stored(&mut event["fileinfo"], item.stored);
            if item.stored.is_some() && !side.file_sids.is_empty() { event["fileinfo"]["sid"] = json!(side.file_sids); }
            if item.whole_first() {
                self.range(flow, &mut event.clone(), item.whole)?;
                return self.write_event(&mut event);
            }
            self.write_event(&mut event)?;
            return self.range(flow, &mut event, item.whole)
        }
        if log_http && (if proto == "doh2" { self.doh2.is_some() } else { self.http2 }) {
            event["event_type"] = json!("http");
            self.write_event(&mut event)?;
        }
        Ok(())
    }

    fn http(&mut self, item: crate::http::Event<'_>) -> io::Result<()> {
        let crate::http::Event { flow, tx, id, number, rule, reverse, file, part, file_sids, stored, payload, wire, .. } = item;
        if (rule.is_some() && !self.alerts) || (rule.is_none() && !file && !self.http) || (file && !self.files) { return Ok(()) }
        if self.http_record(item)? { return Ok(()) }
        let mut event = self.application_event(flow, "http", number, rule, reverse);
        if number.is_none() && (flow.detection.failed_change.is_some() ||
                (!crate::http::h2c(tx) && !crate::http::websocket_upgrade(tx))) {
            event["timestamp"] = json!(flow.timeout_timestamp());
        }
        self.community(&mut event, flow);
        if let Some(rule) = rule {
            if self.firewall { event["alert"]["engine"] = json!("td"); }
            let switching = number.is_none() && (crate::http::connected(tx) ||
                crate::http::h2c(tx) || crate::http::websocket_upgrade(tx));
            if switching {
                event["timestamp"] = json!(capture_time(flow.packet_time, flow.packet_carry));
                event["pkt_src"] = json!("stream (detect/log)");
                if self.packet { timeout::flush(&mut event, flow, reverse); }
            } else if number.is_none() {
                self.timeout_cursor(flow, &mut event);
            }
            if let Some(wire) = wire.filter(|_| self.packet) { packet_info(&mut event, wire.link, wire.frame); }
            if self.packet && number.is_none() && !switching { timeout::log(&mut event, flow, reverse); }
            self.log_payload(&mut event, payload.unwrap_or_default(), Some((flow, reverse)));
            let blocked = flow.app_alerts.rate_action(rule.rank, Some(id)).map_or(
                rule.action == crate::rules::Action::Drop && (self.origin.ips || flow.action == Some(rule.action)),
                |action| action == crate::rules::Action::Drop);
            if blocked { event["alert"]["action"] = json!("blocked"); }
        }
        if let Some(rule) = rule {
            if http_log::protocol_metadata(item) {
                flow.detection.metadata(&mut event);
            }
            if let Some(alert) = item.frame {
                let frame = alert.frame;
                event["frame"] = frame_json(frame, reverse);
                if frame.bytes.is_empty() {
                    for key in ["complete", "payload", "payload_printable"] {
                        event["frame"].as_object_mut().unwrap().remove(key);
                    }
                }
            } else if rule.http_frame() {
                if let Some(frame) = tx.frame(reverse) {
                    event["frame"] = http_frame_json(frame, id, reverse, self.application_frames);
                }
            }
            rule.http_context(flow, tx, reverse, &mut event);
        }
        if rule.is_some() {
            self.http_log.alert(&mut event, tx, reverse, flow.http_limits);
        } else if file {
            event["http"] = http_log::metadata(tx, true);
        } else {
            self.http_log.log(&mut event, tx, reverse);
        }
        event["tx_id"] = json!(id);
        if number.is_none() && crate::http::connected(tx) {
            event["pkt_src"] = json!("stream (detect/log)");
            event["timestamp"] = json!(if flow.protocol_switching { capture_time(flow.packet_time, flow.packet_carry) } else { flow.timeout_timestamp() });
        }
        if number.is_none() && crate::http::websocket_upgrade(tx) {
            event["pkt_src"] = json!("stream (detect/log)");
        }
        if number.is_none() && (flow.protocol_switching || flow.detection.failed_change == Some(id)) && crate::http::h2c(tx) {
            event["pkt_src"] = json!("stream (detect/log)");
            // A midstream response triggered the switch before the HTTP/2
            // preface supplied the canonical direction of the conversation.
            if tx.method().is_none() && flow.midstream.is_some() {
                flow.reverse_tuple(&mut event, self.compress_ipv6);
                if let Some(fields) = event.get_mut("flow") { flow.reverse_tuple(fields, self.compress_ipv6); }
            }
            if rule.is_some_and(crate::rules::Rule::protocol_only) {
                event["app_proto_expected"] = json!("http2");
                for key in ["pcap_cnt", "tx_id", "http"] { event.as_object_mut().unwrap().remove(key); }
                return self.write_event(&mut event)
            }
        }
        if number.is_none() && rule.is_none() && event["pkt_src"] == "stream (flow timeout)" {
            self.timeout_cursor(flow, &mut event);
        }
        if rule.is_some() {
            http_progress(&mut event, tx);
            // The parser handoff flushes HTTP/1 inspection at the end of
            // response headers, before the new protocol consumes data.
            if number.is_none() || flow.protocol_switching {
                let next = if crate::http::h2c(tx) {
                    Some("http2")
                } else if flow.protocol_switching && crate::http::websocket_upgrade(tx) {
                    Some("websocket")
                } else { None };
                if let Some(protocol) = next {
                    if number.is_none() {
                        event["pkt_src"] = json!("stream (detect/log)");
                        event.as_object_mut().unwrap().remove("pcap_cnt");
                    }
                    event["tc_progress"] = json!("response_headers");
                    event["app_proto_expected"] = json!(protocol);
                }
            }
        }
        if rule.is_some() {
            self.http_alert_files(&mut event, item);
        }
        if file {
            if let Some(p) = part {
                event["fileinfo"] = self.part_info(flow, id, true, p);
                if self.file_store && !file_sids.is_empty() {
                    event["fileinfo"]["sid"] = json!(file_sids);
                }
                Self::stored(&mut event["fileinfo"], stored);
                event.as_object_mut().unwrap().remove("tx_id");
                event["app_proto"] = json!("http");
                event["event_type"] = json!("fileinfo");
                self.http_log.file(&mut event, tx, reverse);
                return self.write_event(&mut event);
            }
            if let Some((info, complete)) = self.http_entity(item) {
                event["fileinfo"] = info;
                if !file_sids.is_empty() && stored.is_some() { event["fileinfo"]["sid"] = json!(file_sids); }
                Self::stored(&mut event["fileinfo"], stored);
                event.as_object_mut().unwrap().remove("tx_id");
                if reverse {
                    self.ethernet_fields(&mut event, flow, Some(true));
                    event["src_ip"] = json!(format_ip(flow.dst, self.compress_ipv6));
                    event["dest_ip"] = json!(format_ip(flow.src, self.compress_ipv6));
                    event["src_port"] = json!(flow.ports[1]);
                    event["dest_port"] = json!(flow.ports[0]);
                }
                event["app_proto"] = json!("http");
                event["event_type"] = json!("fileinfo");
                self.http_log.file(&mut event, tx, reverse);
                self.write_event(&mut event)?;
                if reverse && complete && tx.body(true).len() as u64 == tx.length() {
                    self.range(flow, &mut event, item.whole)?;
                }
            }
        }
        if !file {
            self.write_ranked(&mut event, rule.filter(|_| item.frame.is_some() || number.is_none()).map(|r| r.rank))?;
        }
        Ok(())
    }

    fn dns_timeout(&mut self, flow: &Flow, rule: &crate::rules::Rule, reverse: bool,
                   id: u64, msg: &crate::dns::Message) -> io::Result<()> {
        if !self.alerts { return Ok(()) }
        let mut event = self.application_event(flow, msg.kind.name(), None, Some(rule), reverse);
        self.community(&mut event, flow);
        if rule.dns_pdu() {
            self.log_payload(&mut event, &[], Some((flow, reverse)));
            self.timeout_cursor(flow, &mut event);
            event["timestamp"] = json!(flow.timeout_timestamp());
            event["tx_id"] = json!(id + 1);
            event["frame"] = msg.metadata(Some((flow, reverse)), id);
            if let Some(log) = &msg.next_log { event[msg.kind.name()] = log.clone(); }
            if self.packet { timeout::log(&mut event, flow, reverse); }
            return self.write_event(&mut event)
        }
        if rule.hook().is_some() {
            self.timeout_cursor(flow, &mut event);
            event["timestamp"] = json!(flow.timeout_timestamp());
        } else {
            event["timestamp"] = json!(capture_time(flow.start, flow.start_carry));
        }
        event["tx_id"] = json!(id);
        event[msg.kind.name()] = msg.alert_log(id);
        self.write_event(&mut event)
    }

    fn dns(&mut self, tx: crate::driver::Transaction<'_>) -> io::Result<()> {
        if self.dns_record(tx)? { return Ok(()) }
        let local = crate::dns_eve::Settings::default();
        let settings = match tx.message.kind {
            crate::dns::Kind::Dns => self.dns.as_ref(),
            crate::dns::Kind::Llmnr => self.llmnr.then_some(&local),
            crate::dns::Kind::Mdns => self.mdns.then_some(&local),
        };
        if let Some(settings) = settings {
            let direction = if tx.message.kind != crate::dns::Kind::Dns || settings.v2() {
                Some(false)
            } else if tx.packet.proto == Protocol::Tcp {
                // The ACK delivering the transaction may be in the other direction.
                Some(tx.message.header.flags & 0x8000 != 0)
            } else { None };
            for mut event in settings.events(tx, self.compress_ipv6) {
                tx.flow.add_vars(&mut event);
                if let Some(name) = tx.wire.interface { event["in_iface"] = json!(name); }
                let context = tx.packet.context;
                if context.gre.is_some() || context.overlay.is_some() {
                    event.as_object_mut().unwrap().remove("pcap_cnt");
                    if context.gre.is_some() { event["pkt_src"] = json!("gre tunnel"); }
                    else { tunnel_metadata(&mut event, context, None, false, self.compress_ipv6); }
                }
                self.ethernet_fields(&mut event, tx.flow, direction);
                if let Some(seed) = self.community_seed {
                    let p = tx.packet;
                    event["community_id"] = json!(community_id(seed, p.proto, p.src, p.dst, p.ports));
                }
                self.write_event(&mut event)?;
            }
        }
        Ok(())
    }

    fn alert(&mut self, alert: Alert<'_>) -> io::Result<()> {
        if !self.alerts { return Ok(()) }
        // The first inline DNS message has already established the server
        // direction even though packet inspection is still finishing.
        let pickup = alert.dns.is_none() &&
            alert.tracked.is_some_and(|(flow, reverse)| reverse && flow.pending_orientation(alert.packet));
        if !pickup && self.transport_alert(alert)? { return Ok(()) }
        let Alert { reject, pre_flow, packet_vars, timestamp_carry, time, blocked, dns, reassembled, frame, link, packet: p, number, rule, tracked, .. } = alert;
        let mut event = if let Some((flow, reverse)) = tracked {
            let mut event = flow.event("alert", self.compress_ipv6);
            self.community(&mut event, flow);
            if reassembled { event.as_object_mut().unwrap().remove("ether"); }
            // A server-first pickup keeps its original counters for
            // the alert on the first unacknowledged segment.
            let reverse = reverse && !pickup;
            if pickup {
                event["flow"]["pkts_toserver"] = flow.packets[1].into();
                event["flow"]["pkts_toclient"] = 0.into();
                event["flow"]["bytes_toserver"] = flow.bytes[1].into();
                event["flow"]["bytes_toclient"] = 0.into();
            }
            // The quoted transport identifies the related flow, but the
            // alert's endpoints come from the outer packet in flow order.
            let (src, dst) = if reverse { (p.dst, p.src) } else { (p.src, p.dst) };
            event["flow"]["src_ip"] = format_ip(src, self.compress_ipv6).into();
            event["flow"]["dest_ip"] = format_ip(dst, self.compress_ipv6).into();
            if matches!(p.proto, Protocol::Tcp | Protocol::Udp | Protocol::Sctp) {
                event["flow"]["src_port"] = json!(flow.ports[usize::from(pickup)]);
                event["flow"]["dest_port"] = json!(flow.ports[usize::from(!pickup)]);
            }
            event["direction"] = json!(if reverse { "to_client" } else { "to_server" });
            event
        } else {
            json!({"event_type": "alert", "proto": "ICMP", "ip_v": 4})
        };
        if tracked.is_none_or(|(flow, _)| flow.packet_time != time || flow.packet_carry != timestamp_carry) {
            event["timestamp"] = Value::String(capture_time(time, timestamp_carry));
        }
        // Forward TCP/UDP alerts normally already have the wire tuple.
        // Keep the full packet override for quoted and reverse traffic.
        if !tracked.is_some_and(|(f, _)| matches!(p.proto, Protocol::Tcp | Protocol::Udp) &&
                (f.proto, f.src, f.dst, f.ports) == (p.proto, p.src, p.dst, p.ports)) {
            packet_tuple(&mut event, p, self.compress_ipv6);
        }
        if let Some(name) = alert.interface.filter(|_| tracked.is_none()) { event["in_iface"] = json!(name); }
        if tracked.is_none() && !p.context.vlan().is_empty() { event["vlan"] = json!(p.context.vlan()); }
        if self.ethernet && tracked.is_none() {
            if let Some(header) = p.context.ethernet(link, frame) {
                event["ether"] = json!({"src_mac":mac(&header[6..12]), "dest_mac":mac(&header[..6]),
                    "ether_type":word(&header[12..])});
            }
        }
        if self.packet {
            packet_info(&mut event, link, frame);
        }
        if p.context.overlay.is_some() || p.context.gre.is_some() {
            tunnel_metadata(&mut event, p.context, Some(number), false, self.compress_ipv6);
            if reassembled { event["pkt_src"] = json!("defrag"); }
            if self.packet {
                event["packet_info"] = json!({"linktype":12, "linktype_name":"RAW"});
            }
        } else if p.context.tunnel_depth != 0 {
            tunnel_metadata(&mut event, p.context, Some(number), false, self.compress_ipv6);
            if self.packet { event["packet_info"] = json!({"linktype":12,"linktype_name":"RAW"}); }
            if reassembled { event["pkt_src"] = json!("defrag"); }
        } else if reassembled {
            event["pkt_src"] = json!("defrag");
            event["tunnel"] = json!({
                "src_ip": format_ip(p.src, self.compress_ipv6), "dest_ip": format_ip(p.dst, self.compress_ipv6),
                "src_port": 0, "dest_port": 0, "depth": 0,
                "proto": if p.src.is_ipv6() { "IPv6-Frag" } else { p.proto.name() },
                "pcap_cnt": number, "pkt_src": "wire/pcap"
            });
        } else {
            event["pcap_cnt"] = json!(number);
            event["pkt_src"] = json!("wire/pcap");
        }
        if let Some(dns) = self.packet_application(&mut event, alert)? {
            event["dns"] = json!(dns);
        }
        let rate_drop = tracked.is_some_and(|(f, _)| f.app_alerts.rate_drop(rule.rank));
        // Derive the signature endpoints after applying a forwarded
        // address. Keep the header on the packet alert as well.
        let mut fields = signature(rule, blocked || rate_drop, &event);
        if let Some(xff) = event.get_mut("alert").and_then(|a| a.get_mut("xff")) {
            fields["xff"] = xff.take();
        }
        event["alert"] = fields;
        rule.packet_context(p, &mut event);
        if let Some(vars) = packet_vars.filter(|vars| !vars.is_empty()) {
            Flow::add_packet_vars(vars, &mut event);
        }
        if let Some((_, message)) = dns { rule.dns_context(message, &mut event); }
        if self.alert_verdict {
            let action = if blocked || p.context.child_dropped { "drop" } else if self.firewall { "accept" } else {
                alert.packet_verdict.or_else(|| tracked.and_then(|(f, _)| f.verdict()))
                    .filter(|&v| self.origin.ips || v != crate::rules::Action::Drop).unwrap_or_else(|| {
                    if rule.action == crate::rules::Action::Pass { rule.action } else { crate::rules::Action::Alert }
                }).name()
            };
            let reject = tracked.and_then(|(flow, _)| flow.packet_reject).or(reject).or(rule.reject);
            event["verdict"] = match reject {
                // A reject marks the rule action blocked even in IDS.
                // All alerts on a packet share its actual inline verdict.
                Some(reject) => reject.event(p.proto, self.origin.ips && action == "drop"),
                None => json!({"action":action}),
            };
        }
        let stream = tracked.filter(|_| p.proto == Protocol::Tcp && rule.dns_pdu());
        self.log_payload(&mut event, p.payload, stream);
        if let Some((hook, policy)) = pre_flow {
            event["alert"]["engine"] = json!("fw");
            event["firewall"] = json!({"hook":hook, "policy":policy});
        } else if self.firewall { event["alert"]["engine"] = json!("td"); }
        if !self.metadata { event.as_object_mut().unwrap().remove("flow"); }
        self.write_event(&mut event)
    }

    fn firewall_shutdown(&mut self, rule: &crate::rules::Rule, blocked: bool) -> io::Result<()> {
        if !self.alerts { return Ok(()) }
        let mut event = json!({"timestamp": timestamp(chrono::DateTime::UNIX_EPOCH),
            "event_type": "alert", "pkt_src": "shutdown flush"});
        event["alert"] = signature(rule, blocked, &event);
        event["alert"]["engine"] = json!("fw");
        self.write_event(&mut event)
    }

    fn firewall(&mut self, alert: crate::firewall::Event<'_>) -> io::Result<()> {
        if !self.alerts { return Ok(()) }
        let proto = alert.hook.split_once(':').unwrap().0;
        let mut event = alert.flow.application(proto, alert.number, Some(alert.rule), alert.reverse, self.compress_ipv6);
        if alert.flow.firewall.timeout {
            event["timestamp"] = json!(alert.flow.timeout_timestamp());
            self.timeout_cursor(alert.flow, &mut event);
        } else if alert.number.is_none() { event["pkt_src"] = json!("stream (detect/log)"); }
        self.community(&mut event, alert.flow);
        if let Some(id) = alert.tx {
            event["tx_id"] = json!(id);
            if let Some(tx) = alert.flow.http.as_ref().and_then(|s| s.transaction(id)) {
                self.http_log.alert(&mut event, tx, alert.reverse, alert.flow.http_limits);
                let flow = alert.flow;
                let reverse = alert.reverse;
                let file_sids = flow.http.as_ref().and_then(|s| s.store_rules(id, reverse)).unwrap_or_default();
                self.http_alert_files(&mut event, crate::http::Event { frame: None,
                    flow, tx, id, reverse, number: alert.number, file: false, file_sids,
                    part: None, rule: Some(alert.rule), detached: None, file_expired: false, stored: None, whole: None, payload: None, wire: None,
                });
                http_progress(&mut event, tx);
                // The EOF hook closes a started message before HTP
                // releases the transaction to the normal logger.
                if flow.firewall.timeout {
                    let (req, resp) = tx.progress();
                    if reverse && resp as usize != 0 { event["tc_progress"] = json!("response_complete"); }
                    if !reverse && req as usize != 0 { event["ts_progress"] = json!("request_complete"); }
                }
            }
            if let Some(tx) = alert.flow.ftp.as_ref().and_then(|s| s.pending.iter().find(|t| t.id == id)) {
                event["ftp"] = tx.metadata();
            }
            if let Some(tx) = &alert.flow.transfer {
                event["ftp_data"] = json!({"command":tx.command});
                if let Some(name) = &tx.filename {
                    event["ftp_data"]["filename"] = json!(name);
                    if tx.size > 0 && alert.reverse == tx.reverse {
                        event["files"] = json!([self.transfer_info(alert.flow, tx, name)]);
                    }
                }
            }
            if let Some(state) = &alert.flow.tls {
                tls_progress(&mut event, state, [false; 2]);
                event["tls"] = self.tls_metadata(alert.flow, state, None);
            }
            if let Some(state) = &alert.flow.ssh {
                ssh_metadata(&mut event, state);
                if let Some(Some(frame)) = state.firewall_frames.get(&(alert.rule.gid, alert.rule.sid)).and_then(|v| v.first()) {
                    event["frame"] = ssh_frame(frame, alert.reverse, false);
                }
                for (i, key) in ["ts_progress", "tc_progress"].iter().enumerate() {
                    event[*key] = json!(crate::firewall::SSH[i][state.sides[i].progress()]);
                }
            }
            if let Some(state) = alert.flow.smtp.as_ref().and_then(|s| s.transaction(id)) {
                state.metadata(&mut event);
                if !alert.reverse {
                    let files = self.mail_files(state, true);
                    if !files.is_empty() { event["files"] = json!(files); }
                }
                event["ts_progress"] = json!(crate::firewall::SMTP[0][state.progress[0]]);
                event["tc_progress"] = json!(crate::firewall::SMTP[1][state.progress[1]]);
            }
            if let Some(tx) = alert.flow.http2.as_ref().and_then(|s| s.transactions.get(&id)) {
                event["http"] = tx.metadata();
                http2_progress(&mut event, tx);
                if let Some(dns) = tx.dns() {
                    event["dns"] = crate::dns_eve::Settings::alert(dns, 0);
                }
                let side = &tx.sides[usize::from(alert.reverse)];
                if tx.alert_file(usize::from(alert.reverse), alert.number) {
                    event["files"] = json!([self.h2_file(alert.flow, side, id, usize::from(alert.reverse), false)]);
                }
            }
        } else {
            event.as_object_mut().unwrap().remove("app_proto");
            if let Some(proto) = alert.protocol { event["app_proto"] = json!(proto); }
            if alert.rule.tests_protocol() { alert.flow.detection.metadata(&mut event); }
        }
        if alert.flow.detection.failed_response() || alert.flow.detection.smtp_mismatch() ||
                alert.flow.smtp.is_some() && alert.flow.detection.failed_request() {
            alert.flow.detection.metadata(&mut event);
        }
        if let Some(app) = alert.flow.starttls_protocol() {
            if proto == "tls" || alert.protocol == Some("tls") {
                event["app_proto_orig"] = json!(app.name());
            } else if proto == app.name() || alert.protocol == Some(app.name()) {
                event["app_proto_expected"] = json!("tls");
                if alert.flow.detection.started_as_smtp() && alert.flow.detection.failed_request() {
                    event["app_proto_tc"] = json!("failed");
                }
            }
        }
        if alert.flow.detection.expecting_websocket() {
            event["app_proto_expected"] = json!("websocket");
            if alert.tx.is_some() { event["tc_progress"] = json!("response_headers"); }
        } else if proto == "websocket" || alert.protocol == Some("websocket") {
            event["app_proto_orig"] = json!("http");
        }
        if let Some(state) = &alert.flow.http2 {
            if state.doh2 {
                event["app_proto"] = json!("doh2");
                event["app_proto_orig"] = json!("http2");
            } else if proto == "doh2" {
                // The policy may inspect an outer field before the
                // flow is promoted to DoH2.
                event["app_proto"] = json!("http2");
            }
        }
        if let Some(inspection) = alert.imap {
            if let Some(tx) = inspection.tx {
                let [request, response] = tx.progress();
                event["ts_progress"] = json!(crate::firewall::IMAP[0][usize::from(request)]);
                event["tc_progress"] = json!(crate::firewall::IMAP[1][usize::from(response)]);
                if self.metadata && (!tx.requests.is_empty() || !tx.response_lines.is_empty()) {
                    event["imap"] = tx.log();
                }
            }
            if let Some(pdu) = inspection.frame {
                // Inline frame data is consumed before the firewall logger.
                let missing = format!("[{} bytes missing]", pdu.length);
                event["frame"] = json!({"id":pdu.id, "type":"pdu", "length":pdu.length,
                    "direction":if pdu.reverse { "toclient" } else { "toserver" },
                    "stream_offset":pdu.offset, "complete":pdu.length == pdu.bytes.len(),
                    "payload":STANDARD.encode(&missing), "payload_printable":missing});
                if let Some(tx) = alert.tx { event["frame"]["tx_id"] = json!(tx); }
            }
        }
        if alert.packet.proto.is_icmp() {
            let p = alert.packet;
            event["src_ip"] = json!(format_ip(p.src, self.compress_ipv6));
            event["dest_ip"] = json!(format_ip(p.dst, self.compress_ipv6));
            event["proto"] = json!(p.proto.name());
            event["icmp_type"] = json!(p.header[0]);
            event["icmp_code"] = json!(p.header[1]);
            for field in ["src_port", "dest_port"] {
                event.as_object_mut().unwrap().remove(field);
                event["flow"].as_object_mut().unwrap().remove(field);
            }
        }
        event["alert"] = signature(alert.rule, alert.blocked, &event);
        event["alert"]["engine"] = json!("fw");
        if self.alert_verdict {
            event["verdict"] = match alert.flow.packet_reject {
                Some(reject) => reject.event(alert.packet.proto, true),
                None => json!({"action": if alert.verdict_drop { "drop" } else { "accept" }}),
            };
        }
        if matches!(proto, "ftp" | "ftp-data") {
            event["firewall"] = json!({"policy":alert.policy});
        } else if let Some(message) = alert.message {
            use crate::firewall::Message;
            event["firewall"] = json!({"policy": alert.policy});
            match message {
                Message::Datagram(msg) => event[msg.protocol.eve_name()] = msg.log.clone(),
                Message::Dns(id, msg) => event[msg.kind.name()] = msg.alert_log(id),
                Message::Dhcp(tx) => event["dhcp"] = crate::dhcp::log(tx, true),
                Message::Tftp(tx) => event["tftp"] = crate::driver::tftp_metadata(tx),
                Message::Quic(_, tx) => event["quic"] = tx.metadata(),
                Message::Sip(tx) => event["sip"] = tx.log.clone(),
                Message::Krb(tx) => event["krb5"] = tx.metadata(),
                Message::Enip(tx) => event["enip"] = tx.metadata()?,
                Message::Mqtt(tx) => event["mqtt"] = tx.value(self.mqtt_passwords, 1024)?,
                Message::Dcerpc(tx) => event["dcerpc"] = tx.metadata(),
                Message::Modbus(tx) => event["modbus"] = tx.metadata()?,
                Message::Pgsql(tx) => if let Some(value) = tx.metadata(self.pgsql_passwords) {
                    event["pgsql"] = value;
                },
                Message::Rdp(tx) => event["rdp"] = tx.metadata()?,
                Message::Pop3(tx) => event["pop3"] = tx.metadata(),
                Message::Rfb(tx, _) => if let Some(value) = tx.metadata() {
                    event["rfb"] = value;
                },
                Message::Websocket(tx) => self.websocket_metadata(&mut event, tx, true),
                Message::Ldap(tx) => event["ldap"] = tx.metadata()?,
                Message::Template(tx) => event["template"] = tx.metadata(),
                Message::Nfs(tx) => self.nfs_fields(&mut event, alert.flow, tx, alert.reverse, false, Some(alert.rule)),
                Message::Smb(tx) => {
                    smb_metadata(&mut event, tx.tx);
                    if let Some(info) = tx.info { event["files"] = json!([info]); }
                }
                Message::Ike(tx) => {
                    let item = crate::ike::Event { flow: alert.flow, number: alert.number, reverse: alert.reverse,
                        tx, rule: Some(alert.rule) };
                    event["ike"] = item.metadata(true)?;
                }
                Message::Dnp3(tx) => {
                    let item = crate::dnp3::Event { flow: alert.flow, tx, wire: None,
                        rule: Some(alert.rule), payload: &[] };
                    if let Some(value) = item.metadata() { event["dnp3"] = value; }
                }
            }
        } else {
            event["firewall"] = json!({"hook": alert.hook, "policy": alert.policy});
        }
        self.write_event(&mut event)
    }

    fn dropped(&mut self, drop: crate::driver::DropEvent<'_>) -> io::Result<()> {
        if !self.drops || (!drop.first && !self.all_drops) { return Ok(()) }
        let p = drop.packet;
        let mut event = json!({
            "event_type": "drop", "timestamp": capture_time(drop.time, drop.timestamp_carry), "pcap_cnt": drop.number,
            "pkt_src": "wire/pcap",
        });
        packet_tuple(&mut event, p, self.compress_ipv6);
        if drop.tracked.is_some_and(|(f, _)| f.reassembled) || p.context.gre.is_some() {
            event.as_object_mut().unwrap().remove("pcap_cnt");
            event["pkt_src"] = json!(if drop.tracked.is_some_and(|(f, _)| f.reassembled) {
                "defrag"
            } else { "gre tunnel" });
        } else if p.context.overlay.is_some() {
            event.as_object_mut().unwrap().remove("pcap_cnt");
            tunnel_metadata(&mut event, p.context, None, false, self.compress_ipv6);
        } else if p.context.tunnel_depth != 0 { tunnel_metadata(&mut event, p.context, None, false, self.compress_ipv6); }
        if let Some(name) = drop.interface { event["in_iface"] = json!(name); }
        if let Some((flow, reverse)) = drop.tracked {
            flow.add_vars(&mut event);
            if let Some(vars) = &flow.vars.packet {
                Flow::add_packet_vars(vars, &mut event);
            }
            event["flow_id"] = json!(flow.public_id);
            if let Some(transfer) = flow.transfer.as_ref().filter(|tx| tx.size != 0) {
                event["parent_id"] = json!(transfer.parent);
            }
            if let Some(name) = flow.interface.as_deref() { event["in_iface"] = json!(name); }
            self.community(&mut event, flow);
            event["direction"] = json!(if reverse { "to_client" } else { "to_server" });
        }
        if !p.context.vlan().is_empty() { event["vlan"] = json!(p.context.vlan()); }
        let h = p.ip_header;
        let mut fields = if p.src.is_ipv4() {
            json!({"len": word(&h[2..]), "tos": h[1], "ttl": p.ttl, "ipid": word(&h[4..])})
        } else {
            json!({"len": word(&h[4..]), "tc": (word(h) >> 4) & 255, "hoplimit": p.ttl,
                "flowlbl": u32::from_be_bytes(h[..4].try_into().unwrap()) & 0xfffff})
        };
        match p.proto {
            Protocol::Tcp => {
                let tcp = p.header;
                fields["tcpseq"] = json!(u32::from_be_bytes(tcp[4..8].try_into().unwrap()));
                fields["tcpack"] = json!(u32::from_be_bytes(tcp[8..12].try_into().unwrap()));
                fields["tcpwin"] = json!(word(&tcp[14..]));
                fields["tcpres"] = json!(tcp[12] & 15);
                fields["tcpurgp"] = json!(word(&tcp[18..]));
                for (i, name) in ["fin", "syn", "rst", "psh", "ack", "urg"].iter().enumerate() {
                    fields[*name] = json!(tcp[13] & (1 << i) != 0);
                }
            }
            Protocol::Udp => fields["udplen"] = json!(word(&p.header[4..])),
            Protocol::Icmp => {
                // The drop logger uses the decoder's network-order
                // fields. An ICMP error carries neither value.
                fields["icmp_id"] = json!(p.identifier().unwrap_or_default().to_be());
                fields["icmp_seq"] = json!(p.sequence().unwrap_or_default().to_be());
            }
            _ => {}
        }
        // A child sets the drop reason on the root packet. Intermediate
        // carriers may have a flow but no reason of their own.
        let inherited = p.context.tunnel_depth != 0 && drop.reason == Some("tunnel packet drop");
        if let Some(reason) = drop.reason.or_else(|| drop.rule.map(|_| "rules"))
                .or_else(|| drop.tracked.map(|_| "flow drop")).filter(|_| !inherited) {
            fields["reason"] = json!(reason);
        }
        event["drop"] = fields;
        if self.drop_verdict {
            let reject = drop.reject.or_else(|| drop.tracked.and_then(|(flow, _)| flow.packet_reject))
                .or_else(|| drop.rule.and_then(|rule| rule.reject));
            event["verdict"] = match reject {
                Some(reject) => reject.event(p.proto, true),
                None => json!({"action":"drop"}),
            };
        }
        if let Some(rule) = drop.rule.filter(|_| self.drop_alerts) {
            event["alert"] = signature(rule, true, &event);
            rule.packet_context(p, &mut event);
            if let Some(tx) = drop.tx {
                use crate::driver::DropTransaction;
                match tx {
                    DropTransaction::Matched(id) => event["tx_id"] = json!(id),
                    DropTransaction::Packet { id, ordinal } => {
                        if ordinal <= u16::from(self.guess_limit) && (p.proto == Protocol::Udp || self.guess_tx) {
                            event["tx_id"] = json!(id);
                            if p.proto == Protocol::Tcp { event["tx_guessed"] = json!(true); }
                        }
                    }
                }
            } else if self.guess_tx && !rule.noalert && drop.tracked.is_some_and(|(flow, _)|
                flow.tls.as_ref().is_some_and(|state| (1..=u16::from(self.guess_limit)).contains(&state.packet_alerts))) {
                event["tx_id"] = json!(0);
                event["tx_guessed"] = json!(true);
            }
            if drop.reason.is_some_and(|reason| reason.starts_with("firewall") ||
                    reason == "tunnel packet drop" && self.firewall) &&
                    !drop.tracked.is_some_and(|(flow, _)| flow.firewall.td_drop_reason.is_some()) {
                event["alert"]["engine"] = json!("fw");
            }
            else if self.firewall { event["alert"]["engine"] = json!("td"); }
        }
        self.write_event(&mut event)
    }

    fn flow(&mut self, flow: &Flow) -> io::Result<()> {
        let mut records = Vec::new();
        self.prepare_flow(flow, &mut records)?;
        for mut record in records { self.write_flow(&mut record)?; }
        Ok(())
    }

    fn write_flow(&mut self, record: &mut FlowRecord) -> io::Result<()> {
        match record {
            FlowRecord::Fields(event) => self.write_event(event),
            FlowRecord::Encoded(line) => self.out.write_all(line),
        }
    }

    fn prepare_flow(&mut self, flow: &Flow, records: &mut Vec<FlowRecord>) -> io::Result<()> {
        if !self.flows && !self.netflow { return Ok(()) }
        let direct = self.plain_transport(flow);
        let mut event = if direct {
            Value::Object(Default::default())
        } else {
            let mut event = flow.event("flow", self.compress_ipv6);
            self.community(&mut event, flow);
            event
        };
        // A verdict on the upgrade response can leave the HTTP
        // transaction as the last one seen by either direction.
        let pending_ws = flow.websocket.as_ref().filter(|_| flow.transactions == 0 &&
            flow.detection.current() == crate::app_proto::App::Http);
        let transactions = pending_ws.map_or(flow.transactions, |state| state.http_count);
        if flow.tunnel && flow.http.is_none() && pending_ws.is_none() {
            event["app_proto_orig"] = json!("http");
            event["app_proto"] = json!("failed");
        }
        if flow.proto == Protocol::Udp && flow.transactions == 0 && !flow.firewall.skipped_udp_probe {
            event["app_proto"] = json!("failed");
        }
        if flow.transactions == 0 && flow.http.as_ref().is_some_and(|s| s.detected()) {
            event["app_proto"] = json!("http");
        }
        // A recognized preface may be the only data delivered before
        // an inline stream policy stops the flow.
        if flow.http2.is_some() && flow.detection.name() == Some("http2") {
            event["app_proto"] = json!("http2");
        }
        if flow.transactions > 0 {
            event["app_proto"] = json!(if flow.smb.is_some() { "smb" } else if flow.tftp { "tftp" } else if flow.transfer.is_some() { "ftp-data" } else if flow.ftp.is_some() { "ftp" } else if flow.mqtt.is_some() { "mqtt" } else if flow.dhcp { "dhcp" } else if flow.sip.is_some() { "sip" } else if flow.smtp.is_some() { "smtp" } else if flow.http2.is_some() { "http2" } else if flow.ssh.is_some() { "ssh" } else if flow.tls.is_some() { "tls" } else if flow.http.is_some() || flow.connect_pending { "http" } else { flow.dns.as_ref().map_or("dns", |s| s.kind.name()) });
        }
        if let Some(state) = flow.dns.as_ref().filter(|s| s.detect_only) {
            event["app_proto"] = json!(state.kind.name());
        }
        if flow.smb.is_some() && flow.detection.current() == crate::app_proto::App::Smb {
            event["app_proto"] = json!("smb");
        }
        if flow.sip.is_some() { event["app_proto"] = json!("sip"); }
        if flow.imap.is_some() { event["app_proto"] = json!("imap"); flow.detection.metadata(&mut event); }
        if let Some(ftp) = &flow.ftp {
            event["app_proto"] = json!("ftp");
            if ftp.starttls { event["app_proto_expected"] = json!("tls"); }
        }
        if flow.smtp.is_some() && flow.detection.name() == Some("smtp") {
            event["app_proto"] = json!("smtp");
        }
        if flow.pgsql_tls { event["app_proto_orig"] = json!("pgsql"); }
        if flow.pop3_tls { event["app_proto_orig"] = json!("pop3"); }
        if flow.imap_tls {
            if flow.tls.is_some() {
                event["app_proto_orig"] = json!("imap");
            } else {
                // A discarded first TLS segment leaves the negotiation
                // on IMAP, including the transactions already logged.
                event["app_proto"] = json!("imap");
                event["app_proto_expected"] = json!("tls");
            }
        }
        if flow.pgsql.as_ref().is_some_and(|s| s.detected) { event["app_proto"] = json!("pgsql"); }
        if flow.rfb.is_some() { event["app_proto"] = json!("rfb"); }
        if flow.dcerpc.is_some() { event["app_proto"] = json!("dcerpc"); }
        if flow.nfs.as_ref().is_some_and(|state| state.detected) { event["app_proto"] = json!("nfs"); }
        if flow.detection.name() == Some("rdp") { event["app_proto"] = json!("rdp"); }
        if flow.ldap_tls {
            if flow.tls.is_none() && !flow.detection.identified_without_parser() {
                event["app_proto_expected"] = json!("tls");
            }
            if flow.firewall.blocked && flow.tls.is_none() {
                // A flow blocked during the LDAP flush never tried TLS.
                event["app_proto"] = json!("ldap");
            } else {
                event["app_proto_orig"] = json!("ldap");
                if flow.tls.is_none() { event["app_proto"] = json!("failed"); }
            }
        } else if flow.ldap.is_some() { event["app_proto"] = json!("ldap"); }
        if flow.enip.is_some() { event["app_proto"] = json!("enip"); }
        if flow.modbus.is_some() { event["app_proto"] = json!("modbus"); }
        if flow.dnp3.is_some() { event["app_proto"] = json!("dnp3"); }
        if let Some(state) = &flow.template { event["app_proto"] = json!(state.name()); }
        if flow.ike.is_some() { event["app_proto"] = json!("ike"); }
        if flow.pop3.is_some() { event["app_proto"] = json!("pop3"); }
        if flow.telnet.is_some() { event["app_proto"] = json!("telnet"); }
        if flow.mqtt.is_some() { event["app_proto"] = json!("mqtt"); }
        if pending_ws.is_some() {
            event["app_proto"] = json!("http");
            event["app_proto_expected"] = json!("websocket");
        } else if flow.websocket.is_some() { event["app_proto"] = json!("websocket"); }
        if flow.krb.is_some() { event["app_proto"] = json!("krb5"); }
        if flow.quic.is_some() { event["app_proto"] = json!("quic"); }
        if let Some(proto) = flow.datagram { event["app_proto"] = json!(proto.name()); }
        if flow.detection.probe_only() || flow.detection.failed() || flow.detection.failed_response() || matches!(flow.detection.name(), Some("doh2" | "dcerpc" | "ftp-data")) || flow.detection.different_response() ||
                ((flow.proto == Protocol::Udp || flow.smtp.is_some() || flow.ftp.is_some() || flow.dns.is_some() || flow.http.is_some() || flow.smb.is_some()) && flow.detection.failed_request()) || flow.detection.started_as_ftp() || flow.detection.started_as_smtp() || flow.detection.smtp_mismatch() || flow.detection.failed_change.is_some() { flow.detection.metadata(&mut event); }
        if flow.proto == Protocol::Tcp {
            let [ts, tc] = flow.flags;
            let flags = ts | tc;
            let mut tcp = json!({
                "tcp_flags": format!("{flags:02x}"), "tcp_flags_ts": format!("{ts:02x}"),
                "tcp_flags_tc": format!("{tc:02x}"),
            });
            if let Some(urgent) = &flow.urgent {
                let [ts, tc] = urgent.offsets();
                if ts > 0 { tcp["ts_urgent_oob_data"] = json!(ts); }
                if tc > 0 { tcp["tc_urgent_oob_data"] = json!(tc); }
            }
            if flow.gap[0] { tcp["ts_gap"] = json!(true); }
            if flow.gap[1] { tcp["tc_gap"] = json!(true); }
            for (i, name) in ["fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"].iter().enumerate() {
                if flags & (1 << i) != 0 {
                    tcp[*name] = json!(true);
                }
            }
            if flow.tcp_state != "none" {
                tcp["state"] = json!(flow.tcp_state);
            }
            for (dir, key) in ["ts_max_regions", "tc_max_regions"].into_iter().enumerate() {
                if flow.tcp_state != "none" || (flags != 0 && flow.progress[dir].initialized()) ||
                        (flow.midstream.is_some() && flow.action == Some(crate::rules::Action::Drop) &&
                         flow.progress.iter().any(|side| side.initialized())) ||
                        flow.dns.as_ref().is_some_and(|s| s.frames[dir] > 0) {
                    tcp[key] = json!(crate::stream::max_regions(flow, dir));
                }
            }
            event["tcp"] = tcp;
        }
        if let Some((kind, code)) = flow.response {
            event["response_icmp_type"] = json!(kind);
            event["response_icmp_code"] = json!(code);
        }
        // Age uses the capture's whole seconds, before normalizing
        // microseconds that overflowed into the following second.
        let start = flow.start.timestamp() - i64::from(flow.start_carry);
        let end = flow.end.timestamp() - i64::from(flow.end_carry);
        let age = (end - start).max(0);
        let tx_count = (!flow.bypassed && (flow.transactions > 0 || pending_ws.is_some()))
            .then_some(transactions);
        if direct {
            records.push(self.encode_transport(flow, tx_count, age, &event)?);
            return Ok(())
        }
        let fields = &mut event["flow"];
        if let Some(count) = tx_count { fields["tx_cnt"] = count.into(); }
        fields["end"] = capture_time(flow.end, flow.end_carry).into();
        fields["age"] = age.into();
        fields["state"] = json!(flow.state());
        let flags = flow.elephant();
        if flags.contains(&true) {
            fields["elephant"] = json!(true);
            fields["elephant_direction"] = json!(["toserver", "toclient"].into_iter().zip(flags)
                .filter_map(|(name, marked)| marked.then_some(name)).collect::<Vec<_>>());
        }
        if flow.bypassed {
            fields["bypass"] = json!(if flow.capture_bypass { "capture" } else { "local" });
        }
        let mut exceptions = Vec::new();
        if let Some(policy) = flow.session.slot.policy {
            exceptions.push(json!({"target":"stream_memcap", "policy":policy.name()}));
        }
        if let Some(policy) = flow.reassembly_error {
            exceptions.push(json!({"target":"stream_reassembly_memcap", "policy":policy.name()}));
        }
        if let Some(policy) = flow.midstream {
            exceptions.push(json!({"target":"stream_midstream", "policy":policy.name()}));
        }
        if let Some(policy) = flow.app_error {
            exceptions.push(json!({"target":"app_layer_error", "policy":policy.name()}));
        }
        if !exceptions.is_empty() { fields["exception_policy"] = Value::Array(exceptions); }
        if flow.reason == "forced" { fields["emergency"] = json!(true); }
        fields["reason"] = json!(flow.reason);
        fields["alerted"] = json!(flow.alerted);
        if flow.firewall.accepted && flow.action != Some(crate::rules::Action::Drop) {
            fields["action"] = json!("accept");
        } else if let Some(action) = flow.action { fields["action"] = json!(action.name()); }
        else if flow.passive_drop || flow.http2.as_ref().is_some_and(|s| s.passive_drop) { fields["action"] = json!("drop"); }
        if self.ethernet && flow.macs().is_some() {
            event["ether"] = flow_macs(flow, 0);
        }
        let first = records.len();
        if self.netflow {
            for dir in 0..2 {
                if flow.packets[dir] == 0 { continue }
                let mut record = event.clone();
                let map = record.as_object_mut().unwrap();
                for key in ["flow", "ip_v", "tcp"] { map.remove(key); }
                record["event_type"] = json!("netflow");
                if record.get("app_proto").is_none() { record["app_proto"] = json!("unknown"); }
                record["netflow"] = json!({"pkts":flow.packets[dir],"bytes":flow.bytes[dir],
                    "start":capture_time(flow.start, flow.start_carry),"end":capture_time(flow.end, flow.end_carry),"age":event["flow"]["age"],
                    "min_ttl":flow.ttl[dir][0],"max_ttl":flow.ttl[dir][1]});
                if flow.proto == Protocol::Tcp {
                    let flags = flow.flags[dir];
                    record["tcp"]["tcp_flags"] = json!(format!("{flags:02x}"));
                    for (i, name) in ["fin", "syn", "rst", "psh", "ack", "urg", "ecn", "cwr"].iter().enumerate() {
                        if flags & (1 << i) != 0 { record["tcp"][*name] = json!(true); }
                    }
                }
                if transactions > 0 { record["netflow"]["tx_cnt"] = json!(transactions); }
                if dir == 1 {
                    flow.reverse_tuple(&mut record, self.compress_ipv6);
                    if self.ethernet && flow.macs().is_some() {
                        record["ether"] = flow_macs(flow, 1);
                    }
                }
                records.push(FlowRecord::Fields(record));
            }
        }
        if self.flows { records.insert(first, FlowRecord::Fields(event)); }
        Ok(())
    }

    fn stats(&mut self, _: DateTime<Utc>, counts: &Stats) -> io::Result<()> {
        if !self.stats || !self.stats_format.enabled { return Ok(()) }
        // EVE stats use the publication time, including on old captures.
        let mut event = self.stats_record(Utc::now(), counts);
        if let Some(name) = &self.sensor { event["host"] = json!(name); }
        if let Some(path) = &self.filename { event["pcap_filename"] = json!(path); }
        self.hooks.enrich(&mut event)?;
        Self::encode(&mut self.record, &self.prefix, &event)?;
        self.out.write_all(&self.record)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.complete_packet()?;
        self.drain_hooks(None)?;
        self.out.flush()
    }
}

impl<W, H: crate::observe::Enrich> Writer<W, H> {
    // Sidecar renderers borrow a temporary output buffer and complete
    // immediately. Enable batching only for engine destinations.
    pub(crate) fn ordered(mut self) -> Self {
        self.delivery = Some(delivery::Delivery::default());
        self
    }

    pub(crate) fn stats_record(&mut self, time: DateTime<Utc>, counts: &Stats) -> Value {
        self.stats_format.record(time, counts)
    }
}

#[cfg(test)]
mod hook_tests {
    use super::*;

    #[test]
    fn frame_scores_belong_to_the_packet_worker() {
        let mut writer = Writer::new(Vec::new(), &Settings::new(), "eve", false, Default::default()).ordered();
        writer.application_frames = true;
        let frame = |id: u64| json!({"event_type":"frame", "pcap_cnt":id, "frame":{"id":id}});
        writer.defer_frames().unwrap();
        writer.write_event(&mut frame(1)).unwrap();
        assert!(writer.has_pending());
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(!writer.has_pending());
                writer.defer_frames().unwrap();
                writer.write_event(&mut frame(2)).unwrap();
                // A packet can finish before transaction detection.
                writer.complete_packet().unwrap();
                assert!(!writer.has_pending());
            }).join().unwrap();
        });
        let vars = crate::variables::Variables::default();
        vars.score(&"smtp.helo".into(), 1.5, 0);
        writer.drain_frames(Some(&vars), None).unwrap();
        writer.complete_packet().unwrap();
        let rows = serde_json::Deserializer::from_slice(&writer.out).into_iter::<Value>()
            .collect::<Result<Vec<_>, _>>().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["pcap_cnt"], 2);
        assert!(rows[0].get("metadata").is_none());
        assert_eq!(rows[1]["pcap_cnt"], 1);
        assert_eq!(rows[1]["metadata"]["entropy"]["smtp.helo"], 1.5);
    }

    #[test]
    fn pending_firewall_alerts_belong_to_the_packet_worker() {
        let mut writer = Writer::new(Vec::new(), &Settings::new(), "", true, Default::default()).ordered();
        let hook = |n: u64| json!({"event_type":"alert", "pcap_cnt":n, "flow_id":n,
            "firewall":{"hook":"packet:pre_flow"}, "alert":{"gid":1, "signature_id":42}});
        writer.write_event(&mut hook(1)).unwrap();
        assert!(writer.has_pending());
        std::thread::scope(|scope| {
            scope.spawn(|| {
                // Another worker can finish an unrelated packet between
                // the first worker's pre-flow hook and its final verdict.
                assert!(!writer.has_pending());
                writer.write_event(&mut hook(2)).unwrap();
                writer.complete_packet().unwrap();
                assert!(!writer.has_pending());
            }).join().unwrap();
        });
        assert!(writer.has_pending());
        writer.complete_packet().unwrap();
        let rows = serde_json::Deserializer::from_slice(&writer.out).into_iter::<Value>()
            .map(|row| row.unwrap()["pcap_cnt"].as_u64().unwrap()).collect::<Vec<_>>();
        assert_eq!(rows, [2, 1]);
    }
}
