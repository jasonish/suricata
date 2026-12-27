//! Stream ordinary DNS transactions into the writer's record buffer.
//! Enrichment hooks, tunnels and legacy formats use the mutable logger.
use super::*;
use crate::driver::Transaction;

#[derive(serde::Serialize)]
struct Record<'a> {
    event_type: &'static str,
    timestamp: String,
    flow_id: u64,
    pcap_cnt: u64,
    pkt_src: &'static str,
    proto: &'static str,
    ip_v: u8,
    src_ip: String,
    dest_ip: String,
    src_port: u16,
    dest_port: u16,
    #[serde(skip_serializing_if = "<[u16]>::is_empty")]
    vlan: &'a [u16],
    dns: crate::dns_eve::Payload<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pcap_filename: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suricata_version: Option<&'static str>,
}

impl<W: Write, H: crate::observe::Enrich> Writer<W, H> {
    pub(super) fn dns_record(&mut self, tx: Transaction<'_>) -> io::Result<bool> {
        if tx.message.kind != crate::dns::Kind::Dns { return Ok(false) }
        let Some(settings) = &self.dns else { return Ok(true) };
        let p = tx.packet;
        // Live writers remove the packet number after decorating the
        // record, which can move the last field into that position.
        if self.origin.omit_pcap_count || self.origin.iface.is_some() ||
                settings.v2() || self.firewall || self.hooks.needs_event() ||
                self.community_seed.is_some() || self.ethernet ||
                p.context.gre.is_some() || p.context.overlay.is_some() || tx.wire.interface.is_some() {
            return Ok(false)
        }
        // Header-only messages can be attached to alerts but the
        // transaction logger requires at least one enabled question.
        if tx.message.queries.is_empty() { return Ok(true) }
        let Some(dns) = settings.payload(tx.message, tx.id) else { return Ok(true) };
        let render = |ip| format_ip(ip, self.compress_ipv6);
        let record = Record {
            event_type: "dns", timestamp: capture_time(tx.time, tx.wire.ingress.timestamp_carry),
            flow_id: tx.flow_id, pcap_cnt: tx.number,
            pkt_src: "wire/pcap", proto: p.proto.name(), ip_v: if p.src.is_ipv4() { 4 } else { 6 },
            src_ip: render(p.src), dest_ip: render(p.dst),
            src_port: p.ports[0], dest_port: p.ports[1], vlan: p.context.vlan(), dns,
            host: self.sensor.as_deref(),
            pcap_filename: self.filename.as_deref().map(|path|
                Self::capture_filename(path, self.first_packet.as_ref(), self.single.then_some(tx.number))),
            suricata_version: self.version.then_some(env!("CARGO_PKG_VERSION")),
        };
        Self::encode(&mut self.record, &self.prefix, &record)?;
        if let Some(queue) = &mut self.delivery {
            queue.transaction(&mut self.out, &mut self.record)?;
        } else {
            self.out.write_all(&self.record)?;
        }
        if self.record.capacity() > 64 * 1024 { self.record = Vec::new(); }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Inspect;

    impl crate::observe::Enrich for Inspect {
        fn enrich(&self, event: &mut Value) -> io::Result<()> {
            assert!(event["dns"]["queries"].is_array());
            Ok(())
        }
    }

    fn compare<W: crate::observe::Enrich>(writer: &mut Writer<Vec<u8>, W>, tx: Transaction, queued: bool) {
        writer.version = true;
        writer.filename = Some("capture\"2.pcap".into());
        writer.single = true;
        writer.compress_ipv6 = queued;
        if queued {
            writer.first_packet = Some((tx.number, "last.pcap".into()));
        }
        if writer.hooks.needs_event() {
            assert!(!writer.dns_record(tx).unwrap());
            writer.dns(tx).unwrap();
        } else {
            assert!(writer.dns_record(tx).unwrap());
        }
        assert_eq!(writer.out.is_empty(), queued);
        writer.complete_packet().unwrap();
        assert!(writer.out.starts_with(b"test "));
    }

    #[test]
    fn direct_and_enriched_dns_have_identical_wire_format() {
        let flow = crate::legacy::tcp_flow(9000);
        for packet in [
            &b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x02a\"\0\0\x01\0\x01"[..],
            &b"\0\x01\x85\x80\0\x01\0\x02\0\0\0\0\x03www\0\0\x01\0\x01\
                \xc0\x0c\0\x01\0\x01\0\0\0\x17\0\x04\xc0\0\x02\x01\
                \xc0\x0c\0\x10\0\x01\0\0\0\x18\0\x07\x03abc\x02de"[..],
        ] {
            let message = crate::dns::parse(packet, packet[2] & 0x80 != 0).unwrap();
            for queued in [false, true] {
                let p = crate::decode::Packet {
                    context: Default::default(), src: "2001:db8::1".parse().unwrap(),
                    dst: "2001:db8::2".parse().unwrap(), ports: [3456, 53], proto: Protocol::Udp,
                    ttl: 64, sctp: None, ignore_checksum: false, ip_header: &[], options: &[],
                    header: &[0; 8], payload: packet,
                };
                let wire = crate::decoder_events::Wire { ingress: Default::default(), interface: None,
                    link: 101, time: flow.packet_time, frame: &[], number: 1 };
                let tx = Transaction { flow: &flow, wire, time: wire.time, packet: &p,
                    number: wire.number, flow_id: 55, id: 3, message: &message };
                let cfg = Settings::from([
                    ("eve.types.0.dns.version".into(), "3".into()),
                    ("eve.prefix".into(), "test ".into()), ("eve.sensor-name".into(), "node\n1".into()),
                ]);
                let mut fast = Writer::new(Vec::new(), &cfg, "eve", false, Default::default());
                let mut full = Writer::with_hooks(Vec::new(), &cfg, "eve", false, Default::default(), Inspect);
                if queued { fast = fast.ordered(); full = full.ordered(); }
                compare(&mut fast, tx, queued);
                compare(&mut full, tx, queued);
                assert_eq!(String::from_utf8_lossy(&fast.out), String::from_utf8_lossy(&full.out));
                let event: Value = serde_json::from_slice(&fast.out[5..]).unwrap();
                assert_eq!(event["pcap_filename"], if queued { "last.pcap" } else { "unknown" });
                assert_eq!(event["pcap_cnt"], 1);
                fast.origin.omit_pcap_count = true;
                assert!(!fast.dns_record(tx).unwrap());
                fast.out.clear();
                let mut live = tx;
                live.wire.interface = Some("lan0");
                fast.dns(live).unwrap();
                fast.complete_packet().unwrap();
                let row: Value = serde_json::from_slice(&fast.out[5..]).unwrap();
                assert_eq!(row["in_iface"], "lan0");
                assert!(row.get("pcap_cnt").is_none());
                if packet[2] & 0x80 != 0 {
                    assert_eq!(event["dns"]["flags"], "8580");
                    assert_eq!(event["dns"]["grouped"], json!({"A": ["192.0.2.1"], "TXT": ["abc", "de"]}));
                    assert_eq!(event["dns"]["answers"].as_array().unwrap().len(), 3);
                }
            }
        }
    }
}
