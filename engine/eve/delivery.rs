//! Packet loggers run before files and transactions in the reference
//! dispatcher. A parser may finish its transaction before packet rules
//! finish. Keep only the serialized records until that packet closes.
use std::collections::HashMap;
use std::io::{self, Write};
use std::thread::ThreadId;
use crate::output::thread_id;

// One SMB parser flush can complete 1,024 handles, each with a
// file, an anomaly and a transaction. Apply this budget to ordinary
// records. Alerts are subject to packet-alert-max and cannot be sent
// until the packet verdict and signature order are final.
pub(super) const MAX_RECORDS: usize = 4096;
const MAX_BYTES: usize = 1 << 20;

struct PacketRecord {
    logger: usize,
    rank: usize,
    signature: Option<(u32, u32)>,
    line: Vec<u8>,
    attachment: Option<usize>,
}

impl PacketRecord {
    // The packet field is base64 and can occur in hundreds of alerts.
    // Share only exact bytes. Other records, including different payloads
    // on an encapsulated packet, remain independent.
    fn compact(&mut self, shared: &[u8]) {
        self.attachment = None;
        let Some(key) = shared.get(..32) else { return };
        let Some(start) = memchr::memmem::find(&self.line, key) else { return };
        if !self.line[start..].starts_with(shared) { return }
        let mut line = Vec::with_capacity(self.line.len() - shared.len());
        line.extend_from_slice(&self.line[..start]);
        line.extend_from_slice(&self.line[start + shared.len()..]);
        self.line = line;
        self.attachment = Some(start);
    }

    fn bytes<'a>(&'a self, shared: &[u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
        let Some(start) = self.attachment else { return &self.line };
        scratch.clear();
        scratch.extend_from_slice(&self.line[..start]);
        scratch.extend_from_slice(shared);
        scratch.extend_from_slice(&self.line[start..]);
        scratch
    }
}

#[derive(Default)]
struct Packet {
    packet_logs: Vec<PacketRecord>,
    shared: Vec<u8>,
    files: Vec<Vec<u8>>,
    transactions: Vec<Vec<u8>>,
    // File and transaction loggers can complete multiple requests out
    // of order in one compound SMB packet or NFS RPC segment.
    by_tx: Vec<((u64, u8), Vec<u8>)>,
    bytes: usize,
    records: usize,
}

impl Packet {
    fn finish_transactions(&mut self) {
        if self.by_tx.is_empty() { return }
        self.by_tx.sort_by_key(|(id, _)| *id);
        self.transactions.extend(self.by_tx.drain(..).map(|(_, line)| line));
    }

    fn drain(&mut self, out: &mut impl Write) -> io::Result<Vec<u8>> {
        self.finish_transactions();
        // Packet logger order comes from the EVE types list. Within an
        // alert logger, use detection order with stable ties for one rule.
        self.packet_logs.sort_by_key(|record| (record.logger, record.rank));
        // Preserve each line as one write for datagram destinations.
        let mut scratch = Vec::new();
        // Queueing takes ownership of the writer's buffer. Return one
        // allocation only after its last write. Apply the same size
        // bound as the unqueued path, including for compacted alerts.
        let mut spare = Vec::new();
        let mut keep = |line: Vec<u8>| {
            if line.capacity() > spare.capacity() && line.capacity() <= 64 * 1024 {
                spare = line;
            }
        };
        for record in self.packet_logs.drain(..) {
            out.write_all(record.bytes(&self.shared, &mut scratch))?;
            keep(record.line);
        }
        for line in self.files.drain(..).chain(self.transactions.drain(..)) {
            out.write_all(&line)?;
            keep(line);
        }
        self.bytes = 0;
        self.records = 0;
        spare.clear();
        Ok(spare)
    }

    fn flush_group(&mut self, out: &mut impl Write) -> io::Result<()> {
        // Even an oversized transaction must not publish tentative
        // alerts. Keep their relative order for equal signature ranks.
        let (held, ready) = std::mem::take(&mut self.packet_logs).into_iter()
            .partition(|record| record.signature.is_some());
        self.packet_logs = ready;
        self.drain(out)?;
        self.packet_logs = held;
        Ok(())
    }
}

// EVE file destinations can be shared between workers. Completing a
// packet must never flush a different worker's partially logged packet.
#[derive(Default)]
pub(crate) struct Delivery(HashMap<ThreadId, Packet>);

impl Delivery {
    pub(crate) fn pending(&self) -> bool {
        !self.0.is_empty() && self.0.contains_key(&thread_id())
    }

    pub(super) fn write(&mut self, out: &mut impl Write, event: &serde_json::Value,
                        line: &mut Vec<u8>) -> io::Result<()> {
        let kind = event["event_type"].as_str().unwrap_or("");
        let mut by_tx = None;
        let file_first = match kind {
            // SMB and NFS finish file extraction separately from the RPC
            // logger. Other parsers may emit several transactions per
            // packet, with files interleaved in transaction order.
            "fileinfo" => match event.get("app_proto").and_then(|p| p.as_str()) {
                // At timeout the client stream is flushed first. SMB
                // writes precede the server's transaction pass, while
                // reads are reported together with each transaction.
                Some("smb" | "nfs" | "smtp") if event["pkt_src"] != "stream (flow timeout)" ||
                        event["smb"]["command"].as_str().is_some_and(|name| name.contains("_READ")) => {
                    by_tx = event["fileinfo"]["tx_id"].as_u64().map(|id| (id, 0));
                    false
                }
                Some("smb") => true,
                _ => false,
            },
            "anomaly" if matches!(event["anomaly"]["app_proto"].as_str(), Some("smb" | "nfs" | "smtp")) &&
                    event.get("tx_id").is_some() => {
                // SMB shutdown reports parser errors before flushing
                // outstanding transactions from the connection.
                if event["pkt_src"] != "stream (flow timeout)" || event["anomaly"]["app_proto"] != "smb" {
                    by_tx = event["tx_id"].as_u64().map(|id| (id, 1));
                }
                false
            }
            "smb" | "nfs" | "smtp" => {
                // NFS exposes a one-based transaction ID in the
                // protocol object. fileinfo and anomalies are zero-based.
                let id = event["tx_id"].as_u64().or_else(||
                    event["nfs"]["id"].as_u64().and_then(|n| n.checked_sub(1)));
                by_tx = id.map(|id| (id, 2));
                false
            }
            // Packet and flow loggers are already in delivery order.
            "alert" | "drop" | "packet" | "metadata" | "frame" | "tcp" | "stream_tcp" |
            "flow" | "netflow" => return out.write_all(line),
            "anomaly" if event.get("tx_id").is_none() => return out.write_all(line),
            // Queue transaction anomalies with their parser's events.
            // Keep non-flow records (stats, engine diagnostics) immediate.
            _ if event.get("flow_id").is_some() => false,
            _ => return out.write_all(line),
        };
        self.enqueue(out, file_first, by_tx, line)
    }

    fn reserve(&mut self, out: &mut impl Write, line: &[u8]) -> io::Result<Option<&mut Packet>> {
        let packet = self.0.entry(thread_id()).or_default();
        // Bound retained data for large payloads and pipelined messages.
        // On overflow emit this group before accepting further records.
        if packet.records >= MAX_RECORDS || line.len() > MAX_BYTES - packet.bytes {
            packet.flush_group(out)?;
        }
        if line.len() > MAX_BYTES {
            out.write_all(line)?;
            return Ok(None)
        }
        packet.records += 1;
        packet.bytes += line.len();
        Ok(Some(packet))
    }

    pub(super) fn share_packet(&mut self, value: &str) {
        if value.len() < 4096 { return }
        let packet = self.0.entry(thread_id()).or_default();
        if packet.shared.is_empty() { packet.shared.extend_from_slice(value.as_bytes()); }
    }

    pub(super) fn packet(&mut self, out: &mut impl Write, logger: usize, rank: usize,
                         line: &mut Vec<u8>) -> io::Result<()> {
        self.packet_record(out, logger, rank, None, line)
    }

    pub(crate) fn packet_record(&mut self, out: &mut impl Write, logger: usize, rank: usize,
            signature: Option<(u32, u32)>, line: &mut Vec<u8>) -> io::Result<()> {
        // A logger can include a full packet in every alert. Crossing
        // the transaction byte budget must not commit a partial verdict.
        let packet = if signature.is_some() {
            self.0.entry(thread_id()).or_default()
        } else {
            let Some(packet) = self.reserve(out, line)? else { return Ok(()) };
            packet
        };
        let mut record = PacketRecord { logger, rank, signature, line: std::mem::take(line), attachment: None };
        if signature.is_some() { record.compact(&packet.shared); }
        packet.packet_logs.push(record);
        Ok(())
    }

    pub(crate) fn order_alerts(&mut self, order: &crate::driver::AlertOrder) {
        if let Some(packet) = self.0.get_mut(&thread_id()) {
            order.apply(&mut packet.packet_logs, |record| Some((record.signature?, &mut record.rank)));
        }
    }

    pub(super) fn transaction(&mut self, out: &mut impl Write, line: &mut Vec<u8>) -> io::Result<()> {
        self.enqueue(out, false, None, line)
    }

    fn enqueue(&mut self, out: &mut impl Write, file: bool, by_tx: Option<(u64, u8)>, line: &mut Vec<u8>) -> io::Result<()> {
        let Some(packet) = self.reserve(out, line)? else { return Ok(()) };
        let line = std::mem::take(line);
        if file {
            packet.files.push(line);
        } else if let Some(id) = by_tx {
            packet.by_tx.push((id, line));
        } else {
            packet.finish_transactions();
            packet.transactions.push(line);
        }
        Ok(())
    }

    // A later frame of the same packet can cross a rate threshold.
    // Keep the individual signature action on each earlier alert, but
    // give all of them the packet's final verdict. Only revisit the
    // bounded queue after deciding a pass or drop, before writing any
    // datagrams. An inline drop takes priority over a later pass.
    pub(super) fn finalize_verdict(&mut self, prefix: &str, flow_id: u64, number: u64, action: &str) -> io::Result<()> {
        let Some(packet) = self.0.get_mut(&thread_id()) else { return Ok(()) };
        let mut scratch = Vec::new();
        for record in &mut packet.packet_logs {
            let line = record.bytes(&packet.shared, &mut scratch);
            let Some(json) = line.strip_prefix(prefix.as_bytes()) else { continue };
            let mut event: serde_json::Value = serde_json::from_slice(json)?;
            if event["event_type"] != "alert" || event["flow_id"] != flow_id ||
                    event["pcap_cnt"].as_u64().is_some_and(|n| n != number) ||
                    !(event["verdict"]["action"] == "alert" ||
                      action == "drop" && event["verdict"]["action"] == "pass") { continue }
            event["verdict"]["action"] = action.into();
            record.line.clear();
            record.line.extend_from_slice(prefix.as_bytes());
            serde_json::to_writer(&mut record.line, &event)?;
            record.line.push(b'\n');
            record.compact(&packet.shared);
        }
        Ok(())
    }

    // Conditional logging and rotation are settled only at packet end.
    // Append to the serialized object after the shared packet attachment.
    // The prefix, field order and any compacted packet offsets stay valid.
    pub(super) fn capture_file(&mut self, path: &str) -> io::Result<()> {
        let Some(packet) = self.0.get_mut(&thread_id()) else { return Ok(()) };
        for record in packet.packet_logs.iter_mut().filter(|r| r.signature.is_some()) {
            let line = &mut record.line;
            if !line.ends_with(b"}\n") { return Err(io::Error::other("invalid queued EVE alert")) }
            line.truncate(line.len() - 2);
            line.extend_from_slice(b",\"capture_file\":");
            serde_json::to_writer(&mut *line, path)?;
            line.extend_from_slice(b"}\n");
        }
        Ok(())
    }

    pub(crate) fn complete(&mut self, out: &mut impl Write) -> io::Result<Vec<u8>> {
        match self.0.remove(&thread_id()) {
            Some(mut packet) => packet.drain(out),
            None => Ok(Vec::new()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_accept_hook_alone_needs_a_packet_flush() {
        use crate::driver::Sink;
        use crate::eve::Writer;
        let settings = std::collections::BTreeMap::from([("eve.types.0.alert.verdict".into(), "yes".into())]);
        for ordered in [true, false] {
            let writer = Writer::new(Vec::new(), &settings, "eve", true, Default::default());
            let mut writer = if ordered { writer.ordered() } else { writer };
            let mut event = serde_json::json!({"event_type":"alert", "pcap_cnt":4, "flow_id":13,
                "alert":{"signature_id":103,"engine":"fw"}, "verdict":{"action":"accept"},
                "firewall":{"hook":"http1:request_headers","policy":"accept:flow,alert"}});
            writer.write_event(&mut event).unwrap();
            assert!(writer.has_pending());
            writer.complete_packet().unwrap();
            assert!(!writer.has_pending());
            writer.complete_packet().unwrap();
            let record: serde_json::Value = serde_json::from_slice(&writer.out).unwrap();
            assert_eq!(record["alert"]["signature_id"], 103);
            assert_eq!(record["verdict"]["action"], "accept");
        }
    }

    #[test]
    fn a_late_rate_change_keeps_signature_actions_and_other_packets() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        for (flow, number, verdict) in [(4, 9, "alert"), (4, 9, "drop"), (4, 8, "alert"), (5, 9, "alert")] {
            let event = serde_json::json!({"flow_id":flow, "pcap_cnt":number, "event_type":"alert",
                "alert":{"action":"allowed"}, "verdict":{"action":verdict}});
            let mut line = format!("eve {event}\n").into_bytes();
            delivery.packet(&mut out, 0, 1, &mut line).unwrap();
        }
        delivery.finalize_verdict("eve ", 4, 9, "pass").unwrap();
        delivery.complete(&mut out).unwrap();
        let data = std::str::from_utf8(&out).unwrap();
        let events = data.lines().map(|line| serde_json::from_str::<serde_json::Value>(
            line.strip_prefix("eve ").unwrap()).unwrap()).collect::<Vec<_>>();
        assert_eq!(events.len(), 4);
        for (event, action) in events.iter().zip(["pass", "drop", "alert", "alert"]) {
            assert_eq!(event["verdict"]["action"], action);
            assert_eq!(event["alert"]["action"], "allowed");
        }
    }

    #[test]
    fn an_inline_drop_applies_to_a_queued_pass_alert() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        let event = serde_json::json!({"flow_id":9, "pcap_cnt":11, "event_type":"alert",
            "alert":{"action":"allowed"}, "verdict":{"action":"pass"}});
        delivery.packet(&mut out, 0, 1, &mut serde_json::to_vec(&event).unwrap()).unwrap();
        delivery.finalize_verdict("", 9, 11, "drop").unwrap();
        delivery.complete(&mut out).unwrap();
        let event: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(event["verdict"]["action"], "drop");
        assert_eq!(event["alert"]["action"], "allowed");
    }

    #[test]
    fn deferred_alerts_follow_frames_in_detection_order() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        delivery.packet(&mut out, 0, 2, &mut vec![3]).unwrap();
        delivery.enqueue(&mut out, true, None, &mut vec![4]).unwrap();
        delivery.packet(&mut out, 0, 1, &mut vec![1]).unwrap();
        delivery.packet(&mut out, 0, 1, &mut vec![2]).unwrap();
        delivery.write(&mut out, &serde_json::json!({"event_type":"frame"}), &mut vec![0]).unwrap();
        delivery.complete(&mut out).unwrap();
        assert_eq!(out, [0, 1, 2, 3, 4]);
        out.clear();
        delivery.packet(&mut out, 1, 0, &mut vec![2]).unwrap();
        delivery.enqueue(&mut out, true, None, &mut vec![3]).unwrap();
        delivery.packet(&mut out, 0, 0, &mut vec![1]).unwrap();
        delivery.complete(&mut out).unwrap();
        assert_eq!(out, [1, 2, 3]);
    }

    #[test]
    fn verdict_alerts_and_anomalies_follow_type_order_without_stream_tracing() {
        use crate::driver::Sink;
        use crate::eve::Writer;
        for types in [["alert", "anomaly", "drop"], ["drop", "anomaly", "alert"], ["anomaly", "alert", "drop"]] {
            let mut settings = std::collections::BTreeMap::new();
            for (index, kind) in types.iter().enumerate() {
                let option = if *kind == "alert" { "verdict" } else { "enabled" };
                settings.insert(format!("eve.types.{index}.{kind}.{option}"), "yes".into());
            }
            let mut writer = Writer::new(Vec::new(), &settings, "eve", false, Default::default()).ordered();
            for kind in ["anomaly", "drop", "alert"] {
                writer.write_event(&mut serde_json::json!({"event_type":kind, "pcap_cnt":3})).unwrap();
            }
            writer.complete_packet().unwrap();
            let records = std::str::from_utf8(&writer.out).unwrap().lines().map(|line| {
                let event: serde_json::Value = serde_json::from_str(line).unwrap();
                event["event_type"].as_str().unwrap().to_owned()
            }).collect::<Vec<_>>();
            assert_eq!(records, types);
        }
    }

    #[test]
    fn tagged_packets_follow_all_alerts_in_the_same_logger() {
        use crate::driver::Sink;
        use crate::eve::Writer;
        for types in [vec!["alert"], vec!["alert", "frame"], vec!["frame", "alert"]] {
            let mut settings = std::collections::BTreeMap::new();
            for (index, kind) in types.iter().enumerate() {
                settings.insert(format!("eve.types.{index}"), kind.to_string());
            }
            let mut writer = Writer::new(Vec::new(), &settings, "eve", false, Default::default()).ordered();
            writer.write_ranked(&mut serde_json::json!({"event_type":"alert"}), Some(23)).unwrap();
            writer.write_event(&mut serde_json::json!({"event_type":"packet"})).unwrap();
            if types.contains(&"frame") {
                writer.write_event(&mut serde_json::json!({"event_type":"frame"})).unwrap();
            }
            writer.complete_packet().unwrap();
            let records = std::str::from_utf8(&writer.out).unwrap().lines().map(|line| {
                let event: serde_json::Value = serde_json::from_str(line).unwrap();
                event["event_type"].as_str().unwrap().to_owned()
            }).collect::<Vec<_>>();
            let mut expected = types;
            let pos = expected.iter().position(|&kind| kind == "alert").unwrap();
            expected.insert(pos + 1, "packet");
            assert_eq!(records, expected);
        }
    }

    #[test]
    fn packet_loggers_respect_configured_order_before_transactions() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        delivery.packet(&mut out, 2, 0, &mut vec![4]).unwrap();
        delivery.enqueue(&mut out, false, None, &mut vec![5]).unwrap();
        delivery.packet(&mut out, 1, 10, &mut vec![3]).unwrap();
        delivery.packet(&mut out, 1, 2, &mut vec![2]).unwrap();
        delivery.packet(&mut out, 0, 0, &mut vec![1]).unwrap();
        delivery.complete(&mut out).unwrap();
        assert_eq!(out, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn return_one_bounded_buffer_only_after_the_packet_closes() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        let mut alert = Vec::with_capacity(1024);
        alert.extend_from_slice(b"alert\n");
        let capacity = alert.capacity();
        delivery.packet(&mut out, 0, 0, &mut alert).unwrap();
        let mut tx = Vec::with_capacity(64 * 1024 + 1);
        tx.extend_from_slice(b"tx\n");
        delivery.transaction(&mut out, &mut tx).unwrap();
        assert!(out.is_empty());
        let spare = delivery.complete(&mut out).unwrap();
        assert_eq!(out, b"alert\ntx\n");
        assert!(spare.is_empty());
        assert_eq!(spare.capacity(), capacity);
        assert_eq!(delivery.complete(&mut out).unwrap().capacity(), 0);
    }

    #[test]
    fn worker_order_and_record_bound() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        delivery.enqueue(&mut out, false, None, &mut b"first tx\n".to_vec()).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| {
                assert!(!delivery.pending());
                delivery.enqueue(&mut out, false, None, &mut b"other tx\n".to_vec()).unwrap();
                delivery.complete(&mut out).unwrap();
            });
        });
        assert_eq!(out, b"other tx\n");
        delivery.enqueue(&mut out, true, None, &mut b"file\n".to_vec()).unwrap();
        delivery.enqueue(&mut out, false, None, &mut b"second tx\n".to_vec()).unwrap();
        out.extend_from_slice(b"alert\n");
        delivery.complete(&mut out).unwrap();
        assert_eq!(out, b"other tx\nalert\nfile\nfirst tx\nsecond tx\n");
        assert!(!delivery.pending());
        out.clear();
        for _ in 0..=MAX_RECORDS { delivery.enqueue(&mut out, false, None, &mut vec![1]).unwrap(); }
        assert_eq!(out.len(), MAX_RECORDS);
        delivery.complete(&mut out).unwrap();
        assert_eq!(out.len(), MAX_RECORDS + 1);
    }

    #[test]
    fn files_and_anomalies_follow_their_transaction() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        for (idx, kind) in ["anomaly", "http", "fileinfo", "dns", "fileinfo", "alert",
                            "anomaly", "tls", "flow"].into_iter().enumerate() {
            let mut event = serde_json::json!({"event_type": kind, "flow_id": 1});
            if kind == "fileinfo" { event["app_proto"] = serde_json::json!("doh2"); }
            if kind == "anomaly" { event["tx_id"] = serde_json::json!(idx); }
            if kind == "flow" { delivery.complete(&mut out).unwrap(); }
            delivery.write(&mut out, &event, &mut vec![idx as u8]).unwrap();
        }
        assert_eq!(out, [5, 0, 1, 2, 3, 4, 6, 7, 8]);
        assert!(!delivery.pending());
    }

    #[test]
    fn compound_smb_uses_transaction_then_logger_order() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        for (index, kind, id) in [(1, "smb", 2), (2, "fileinfo", 2), (3, "smb", 1), (4, "anomaly", 2)] {
            let mut event = serde_json::json!({"event_type": kind, "flow_id": 1, "tx_id": id});
            if kind == "fileinfo" {
                event["app_proto"] = serde_json::json!("smb");
                event["fileinfo"] = serde_json::json!({"tx_id": id});
            }
            if kind == "anomaly" {
                event["anomaly"] = serde_json::json!({"app_proto": "smb"});
            }
            delivery.write(&mut out, &event, &mut vec![index]).unwrap();
        }
        delivery.complete(&mut out).unwrap();
        assert_eq!(out, [3, 2, 4, 1]);
    }

    #[test]
    fn nfs_replies_rejoin_their_files_by_transaction_id() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        for id in [3, 2] {
            let file = serde_json::json!({"event_type":"fileinfo", "app_proto":"nfs",
                "flow_id":1, "fileinfo":{"tx_id":id - 1}});
            let reply = serde_json::json!({"event_type":"nfs", "flow_id":1, "nfs":{"id":id}});
            delivery.write(&mut out, &file, &mut vec![id * 2]).unwrap();
            delivery.write(&mut out, &reply, &mut vec![id * 2 + 1]).unwrap();
        }
        delivery.complete(&mut out).unwrap();
        assert_eq!(out, [4, 5, 6, 7]);
    }

    #[test]
    fn shared_packets_round_trip_across_verdict_updates() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        let data = "A".repeat(8192);
        let other = "A".repeat(8191) + "B";
        let mut expected = Vec::new();
        for (sid, packet) in [(1, &data), (2, &other), (3, &data)] {
            let mut event = serde_json::json!({"event_type":"alert", "flow_id":1,
                "verdict":{"action":"alert"}, "packet":packet, "alert":{"signature_id":sid}});
            let mut line = format!("prefix {event}\n").into_bytes();
            delivery.share_packet(packet);
            delivery.packet_record(&mut out, 0, 0, Some((1, sid)), &mut line).unwrap();
            event["verdict"]["action"] = "drop".into();
            writeln!(&mut expected, "prefix {event}").unwrap();
        }
        let logs = &delivery.0[&thread_id()].packet_logs;
        assert!(logs[0].line.len() < 512 && logs[2].line.len() < 512);
        assert!(logs[1].attachment.is_none());
        delivery.finalize_verdict("prefix ", 1, 1, "drop").unwrap();
        delivery.complete(&mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn capture_paths_preserve_prefixes_and_shared_attachments() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        let data = "A".repeat(8192);
        let path = "capture/one \"host\".pcap";
        delivery.share_packet(&data);
        for sid in 1..=2 {
            let event = serde_json::json!({"event_type":"alert","packet":data,"alert":{"signature_id":sid}});
            let mut line = format!("prefix {event}\n").into_bytes();
            delivery.packet_record(&mut out, 0, 0, Some((1, sid)), &mut line).unwrap();
        }
        delivery.packet(&mut out, 1, 0, &mut b"prefix {\"event_type\":\"packet\"}\n".to_vec()).unwrap();
        delivery.capture_file(path).unwrap();
        delivery.complete(&mut out).unwrap();
        let rows = std::str::from_utf8(&out).unwrap().lines().map(|line|
            serde_json::from_str::<serde_json::Value>(line.strip_prefix("prefix ").unwrap()).unwrap()).collect::<Vec<_>>();
        assert_eq!(rows.len(), 3);
        assert!(rows[..2].iter().all(|row| row["capture_file"] == path && row["packet"] == data));
        assert!(rows[2].get("capture_file").is_none());
    }

    #[test]
    fn tentative_alerts_survive_transaction_and_alert_byte_pressure() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        for sid in 1..=3 {
            delivery.packet_record(&mut out, 0, 0, Some((1, sid)),
                &mut vec![sid as u8; MAX_BYTES / 2]).unwrap();
        }
        assert!(out.is_empty());
        delivery.transaction(&mut out, &mut vec![4; MAX_BYTES + 1]).unwrap();
        assert_eq!(out.len(), MAX_BYTES + 1);
        delivery.complete(&mut out).unwrap();
        assert_eq!(out.len(), MAX_BYTES + 1 + 3 * (MAX_BYTES / 2));
        assert_eq!(out.last(), Some(&3));
    }

    #[test]
    fn large_records_flush_instead_of_growing_the_queue() {
        let mut delivery = Delivery::default();
        let mut out = Vec::new();
        delivery.enqueue(&mut out, false, None, &mut vec![1; MAX_BYTES]).unwrap();
        assert!(out.is_empty());
        delivery.enqueue(&mut out, true, None, &mut vec![2; MAX_BYTES + 1]).unwrap();
        assert_eq!(out.len(), MAX_BYTES * 2 + 1);
        assert_eq!(out[MAX_BYTES], 2);
        delivery.complete(&mut out).unwrap();
        assert!(!delivery.pending());
    }
}
