//! Borrow fixed packet and flow fields for serialization. Filtering,
//! enrichment and loggers that can rewrite endpoints use the mutable
//! event path. Both paths use the same application and signature fields.
use super::*;
use crate::rules::Rule;
use serde::Serialize;

#[derive(Serialize)]
pub(super) struct Signature<'a> {
    action: &'static str,
    gid: u32,
    signature_id: u32,
    rev: u32,
    signature: &'a str,
    category: &'a str,
    severity: u64,
}

impl<'a> Signature<'a> {
    pub(super) fn new(rule: &'a Rule, blocked: bool) -> Self {
        Self {
            action: if blocked || rule.reject.is_some() { "blocked" } else { "allowed" },
            gid: rule.gid, signature_id: rule.sid, rev: rule.rev,
            signature: &rule.message, category: &rule.category, severity: rule.priority as u64,
        }
    }
}

#[derive(Serialize)]
pub(super) struct Summary<'a> {
    pkts_toserver: u64,
    pkts_toclient: u64,
    bytes_toserver: u64,
    bytes_toclient: u64,
    start: String,
    src_ip: &'a str,
    dest_ip: &'a str,
    src_port: u16,
    dest_port: u16,
}

impl<'a> Summary<'a> {
    pub(super) fn new(flow: &Flow, client: &'a str, server: &'a str) -> Self {
        Self {
            pkts_toserver: flow.packets[0], pkts_toclient: flow.packets[1],
            bytes_toserver: flow.bytes[0], bytes_toclient: flow.bytes[1],
            start: capture_time(flow.start, flow.start_carry), src_ip: client, dest_ip: server,
            src_port: flow.ports[0], dest_port: flow.ports[1],
        }
    }
}

#[derive(Serialize)]
struct Record<'a> {
    timestamp: String,
    flow_id: u64,
    event_type: &'static str,
    src_ip: &'a str,
    dest_ip: &'a str,
    proto: &'static str,
    ip_v: u8,
    flow: Summary<'a>,
    src_port: u16,
    dest_port: u16,
    direction: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pcap_cnt: Option<u64>,
    pkt_src: &'static str,
    #[serde(flatten)]
    application: &'a Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<crate::dns_eve::Payload<'a>>,
    alert: Signature<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sensor_id: Option<u64>,
}

#[derive(Serialize)]
struct Totals {
    pkts_toserver: u64,
    pkts_toclient: u64,
    bytes_toserver: u64,
    bytes_toclient: u64,
    start: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tx_cnt: Option<u64>,
    end: String,
    age: i64,
    state: &'static str,
    reason: &'static str,
    alerted: bool,
}

#[derive(Serialize)]
struct Final<'a> {
    timestamp: String,
    flow_id: u64,
    event_type: &'static str,
    src_ip: String,
    dest_ip: String,
    proto: &'static str,
    ip_v: u8,
    flow: Totals,
    src_port: u16,
    dest_port: u16,
    #[serde(flatten)]
    application: &'a Value,
}

impl<W: Write, H: crate::observe::Enrich> Writer<W, H> {
    // The recycler can write these completed records verbatim. Keep
    // mutable events for any field or callback that needs the full map.
    pub(super) fn plain_transport(&self, f: &Flow) -> bool {
        matches!(f.proto, Protocol::Tcp | Protocol::Udp) && !self.netflow &&
            !self.firewall && !self.hooks.needs_event() && self.community_seed.is_none() &&
            self.sensor.is_none() && self.filename.is_none() && !self.version &&
            self.origin.iface.is_none() && f.interface.is_none() && f.context == Default::default() &&
            (!self.ethernet || f.macs().is_none()) && f.vars.is_empty() && f.spi.is_none() &&
            f.transfer.is_none() && !f.bypassed && f.reason != "forced" && !f.firewall.accepted &&
            !f.elephant().contains(&true) && f.session.slot.policy.is_none() &&
            f.midstream.is_none() && f.reassembly_error.is_none() && f.app_error.is_none() &&
            f.action.is_none() && !f.passive_drop && !f.http2.as_ref().is_some_and(|s| s.passive_drop)
    }

    pub(super) fn encode_transport(&self, f: &Flow, tx_cnt: Option<u64>, age: i64,
                                   application: &Value) -> io::Result<FlowRecord> {
        let event = Final {
            timestamp: f.timeout_timestamp(), flow_id: f.public_id, event_type: "flow",
            src_ip: format_ip(f.src, self.compress_ipv6), dest_ip: format_ip(f.dst, self.compress_ipv6),
            proto: f.proto.name(), ip_v: if f.src.is_ipv4() { 4 } else { 6 },
            flow: Totals {
                pkts_toserver: f.packets[0], pkts_toclient: f.packets[1],
                bytes_toserver: f.bytes[0], bytes_toclient: f.bytes[1],
                start: capture_time(f.start, f.start_carry), tx_cnt,
                end: capture_time(f.end, f.end_carry), age, state: f.state(),
                reason: f.reason, alerted: f.alerted,
            },
            src_port: f.ports[0], dest_port: f.ports[1], application,
        };
        let mut line = Vec::with_capacity(if f.proto == Protocol::Udp { 512 } else { 768 });
        Self::encode(&mut line, &self.prefix, &event)?;
        Ok(FlowRecord::Encoded(line))
    }

    pub(super) fn plain_signature(&self, rule: &Rule) -> bool {
        self.alert_flow && self.alert_app && !self.packet && !self.alert_verdict &&
            self.payload_limit() == 0 && rule.target.is_none() && rule.tenant.is_none() &&
            (!self.alert_raw || rule.source.is_none()) &&
            (!self.alert_references || rule.references.is_empty()) &&
            (!self.alert_rule || rule.metadata.is_empty())
    }

    pub(super) fn transport_alert(&mut self, item: Alert<'_>) -> io::Result<bool> {
        let Some((flow, reverse)) = item.tracked else { return Ok(false) };
        let p = item.packet;
        let rule = item.rule;
        if !matches!(p.proto, Protocol::Tcp | Protocol::Udp) || flow.proto != p.proto ||
                item.reassembled || item.pre_flow.is_some() || item.packet_verdict.is_some() ||
                self.firewall || self.hooks.needs_event() || self.community_seed.is_some() ||
                self.filename.is_some() || self.sensor.is_some() ||
                self.version || self.origin.iface.is_some() || flow.interface.is_some() ||
                self.ethernet && flow.macs().is_some() || flow.bypassed || flow.transfer.is_some() ||
                p.context != Default::default() || flow.context != Default::default() ||
                flow.http.is_some() || !flow.vars.is_empty() ||
                item.packet_vars.is_some_and(|v| !v.is_empty()) ||
                !self.plain_signature(rule) || rule.has_packet_context() ||
                item.dns.is_some() && rule.has_application_context() {
            return Ok(false)
        }

        let render = |ip| format_ip(ip, self.compress_ipv6);
        let (src, dst) = (render(p.src), render(p.dst));
        let (client, server) = if reverse { (&dst, &src) } else { (&src, &dst) };
        let mut application = Value::Object(Default::default());
        let dns = self.packet_application(&mut application, item)?;
        let record = Record {
            timestamp: capture_time(item.time, item.timestamp_carry),
            flow_id: flow.public_id, event_type: "alert", src_ip: &src, dest_ip: &dst,
            proto: p.proto.name(), ip_v: if p.src.is_ipv4() { 4 } else { 6 },
            flow: Summary::new(flow, client, server),
            src_port: p.ports[0], dest_port: p.ports[1],
            direction: if reverse { "to_client" } else { "to_server" },
            pcap_cnt: (!self.origin.omit_pcap_count).then_some(item.number),
            pkt_src: "wire/pcap", application: &application, dns,
            alert: Signature::new(rule, item.blocked || flow.app_alerts.rate_drop(rule.rank)),
            sensor_id: self.origin.sensor_id,
        };
        Self::encode(&mut self.record, &self.prefix, &record)?;
        // A plain transport packet has completed inspection. Only
        // defer it when merging earlier application records or loggers.
        if self.capture_index.is_none() && self.packet_order.is_none() && !self.alert_verdict &&
                !self.delivery.as_ref().is_some_and(|queue| queue.pending()) {
            self.out.write_all(&self.record)?;
        } else {
            self.deliver_alert(None, Some((rule.gid, rule.sid)), false)?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Inspect;

    impl crate::observe::Enrich for Inspect {
        fn enrich(&self, event: &mut Value) -> io::Result<()> {
            if event["event_type"] == "alert" {
                assert!(event["alert"]["signature"].is_string());
            } else {
                assert_eq!(event["event_type"], "flow");
            }
            assert!(event["flow"]["pkts_toserver"].is_number());
            Ok(())
        }
    }

    #[test]
    fn encoded_flows_match_enriched_records_byte_for_byte() {
        let cfg = Settings::from([("eve.types.0".into(), "flow".into()),
            ("eve.prefix".into(), "test ".into())]);
        for (src, dst) in [("192.0.2.5", "198.51.100.3"), ("2001:db8::2", "2001:db8::3")] {
            for proto in [Protocol::Udp, Protocol::Tcp] {
                let mut flow = crate::legacy::tcp_flow(9000);
                flow.proto = proto;
                flow.src = src.parse().unwrap();
                flow.dst = dst.parse().unwrap();
                flow.packets = [20, 13];
                flow.bytes = [2900, 1789];
                flow.alerted = true;
                for carry in [false, true] {
                    flow.start_carry = carry;
                    flow.end_carry = !carry;
                    flow.transactions = if carry { 3 } else { 0 };
                    let mut fast = Writer::new(Vec::new(), &cfg, "eve", false, Default::default()).ordered();
                    let mut full = Writer::with_hooks(Vec::new(), &cfg, "eve", false, Default::default(), Inspect).ordered();
                    fast.compress_ipv6 = carry;
                    full.compress_ipv6 = carry;
                    let mut encoded = Vec::new();
                    let mut fields = Vec::new();
                    fast.prepare_flow(&flow, &mut encoded).unwrap();
                    full.prepare_flow(&flow, &mut fields).unwrap();
                    assert!(matches!(encoded.as_slice(), [FlowRecord::Encoded(_)]));
                    assert!(matches!(fields.as_slice(), [FlowRecord::Fields(_)]));
                    fast.write_flow(&mut encoded[0]).unwrap();
                    full.write_flow(&mut fields[0]).unwrap();
                    fast.complete_packet().unwrap();
                    full.complete_packet().unwrap();
                    assert!(fast.out.starts_with(b"test "));
                    assert_eq!(String::from_utf8(fast.out).unwrap(), String::from_utf8(full.out).unwrap());
                }
            }
        }
    }

    #[test]
    fn additional_flow_fields_require_a_mutable_record() {
        let mut flow = crate::legacy::tcp_flow(9000);
        let mut writer = Writer::new(Vec::new(), &Settings::default(), "eve", false, Default::default());
        writer.flows = true;
        writer.netflow = false;
        assert!(writer.plain_transport(&flow));
        writer.netflow = true;
        assert!(!writer.plain_transport(&flow));
        writer.netflow = false;
        writer.community_seed = Some(0);
        assert!(!writer.plain_transport(&flow));
        writer.community_seed = None;
        flow.reason = "forced";
        assert!(!writer.plain_transport(&flow));
        flow.reason = "shutdown";
        flow.action = Some(crate::rules::Action::Drop);
        assert!(!writer.plain_transport(&flow));
    }

    #[test]
    fn borrowed_fields_match_mutable_packet_records() {
        let mut rule = Rule::parse("alert tcp any any -> any any (sid:4; rev:7;)").unwrap();
        rule.message = "line 1\n\"line 2\" — test".into();
        for (src, dst, proto) in [
            ("192.0.2.5", "198.51.100.3", Protocol::Udp),
            ("2001:db8::2", "2001:db8::3", Protocol::Tcp),
        ] {
            let mut flow = crate::legacy::tcp_flow(9000);
            flow.proto = proto;
            flow.src = src.parse().unwrap();
            flow.dst = dst.parse().unwrap();
            flow.packets = [20, 13];
            flow.bytes = [2900, 1789];
            for reverse in [false, true] {
                let mut packet = crate::decode::Packet {
                    context: Default::default(), src: flow.src, dst: flow.dst, ports: flow.ports, proto,
                    ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[],
                    header: &[0; 20], payload: &[],
                };
                if reverse {
                    std::mem::swap(&mut packet.src, &mut packet.dst);
                    packet.ports.reverse();
                }
                let item = Alert { interface: None, datagram: None, timestamp_carry: reverse, reject: None, pre_flow: None, packet_verdict: None, packet_vars: None,
                    time: flow.packet_time, reassembled: false, frame: &[], link: 101, packet: &packet,
                    number: 37, dns: None, blocked: reverse, rule: &rule, tracked: Some((&flow, reverse)) };
                let dns = crate::dns::parse(
                    b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x03www\0\0\x01\0\x01", false).unwrap();
                for (queued, message) in [(false, None), (true, None), (false, Some((3, &dns))), (true, Some((3, &dns)))] {
                    let item = Alert { dns: message, ..item };
                    let mut cfg = Settings::from([("eve.types.0.alert".into(), "".into())]);
                    if queued { cfg.insert("eve.types.1".into(), "stream".into()); }
                    let mut fast = Writer::new(Vec::new(), &cfg, "eve", false, Default::default()).ordered();
                    let mut full = Writer::with_hooks(Vec::new(), &cfg, "eve", false, Default::default(), Inspect).ordered();
                    fast.origin.sensor_id = queued.then_some(0);
                    full.origin.sensor_id = fast.origin.sensor_id;
                    fast.compress_ipv6 = queued;
                    full.compress_ipv6 = queued;
                    assert!(fast.transport_alert(item).unwrap());
                    assert!(!full.transport_alert(item).unwrap());
                    full.alert(item).unwrap();
                    assert_eq!(fast.out.is_empty(), queued);
                    fast.complete_packet().unwrap();
                    full.complete_packet().unwrap();
                    let record: Value = serde_json::from_slice(&fast.out).unwrap();
                    assert_eq!(record.get("sensor_id"), queued.then_some(json!(0)).as_ref());
                    assert_eq!(String::from_utf8(fast.out).unwrap(), String::from_utf8(full.out).unwrap());
                }
            }
        }
    }
}
