import json
from pathlib import Path
import tempfile
import unittest

from compare import compare_application_stats, cursor_alerts, reference_tunnel_projection, records, proxy_capture, compare, compare_certificates, compare_lua, compare_smb


def event(kind, key):
    return {"event_type": kind, "flow_id": key}


def stats(count=2):
    return {"event_type": "stats", "stats": {
        "decoder": {"pkts": count, "bytes": 84, "icmpv4": 2},
        "detect": {"alert": 0}, "flow": {"total": 2},
    }}


class Comparison(unittest.TestCase):
    def test_lua_dataset_alert_names_the_winning_flow_and_capture_packet(self):
        import struct
        from compare import dataset_owners

        stamp = "1970-01-01T00:00:10.000011+0000"
        owner = dict(flow_id=1, src_ip="192.0.2.1", dest_ip="192.0.2.2", src_port=1001, dest_port=80,
                     proto="TCP", flow={"start": stamp})
        other = dict(owner, flow_id=2, src_port=1002)
        alert = dict(owner, timestamp=stamp, pcap_cnt=1, flow=dict(owner, start=stamp))
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / "proxy.pcap"
            with capture.open("wb") as out:
                out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for source in (1001, 1002):
                    tcp = struct.pack(">HH", source, 80) + bytes(16)
                    ip = struct.pack(">BBHHHBBHII", 0x45, 0, 40, 0, 0, 64, 6, 0, 0xc0000201, 0xc0000202)
                    out.write(struct.pack("<IIII", 10, 11, 54, 54) + bytes(12) + b"\x08\x00" + ip + tcp)
            for winner in (alert, dict(alert, flow_id=2, src_port=1002, pcap_cnt=2,
                                       flow=dict(alert["flow"], src_port=1002))):
                dataset_owners("eve.json", [winner], [owner, other], capture)
            for wrong in ([alert, alert], [dict(alert, flow_id=2)], [dict(alert, pcap_cnt=2)],
                          [dict(alert, pcap_cnt=3)], [dict(alert, timestamp="1970-01-01T00:00:10.000012+0000")]):
                with self.assertRaises(SystemExit):
                    dataset_owners("eve.json", wrong, [owner, other], capture)

    def test_empty_transfer_needs_matching_reference_counters_and_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def sample(side, name, n, size=122):
                base = {"event_type": "ftp", "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "flow_id": 1}
                flow = dict(base, event_type="flow", flow_id=2, proto="TCP", src_port=1103, dest_port=5500,
                            tcp={"tcp_flags_ts": "13", "tcp_flags_tc": "12"},
                            flow={"start": "a", "end": "b", "pkts_toserver": 3, "pkts_toclient": 2,
                                  "bytes_toserver": 170, "bytes_toclient": size})
                if n:
                    flow.update(app_proto="failed", app_proto_ts="ftp-data", app_proto_tc="ftp-data")
                rows = [dict(base, ftp={"command": "PASV", "dynamic_port": 5500, "completion_code": ["227"]}),
                        dict(base, ftp={"command": "RETR", "completion_code": ["550"]}), flow,
                        {"event_type": "stats", "stats": {"app_layer": {
                            "flow": {"ftp_data": n, "failed_tcp": n}}}}]
                folder = root / ("sip-" + side) / name / "output"
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "eve.json").write_text("".join(json.dumps(row) + chr(10) for row in rows))
            sample("reference", "first", 0)
            sample("rust", "first", 1)
            with self.assertRaises(SystemExit):
                compare_application_stats(root)
            for side in ("reference", "rust"):
                sample(side, "second", 1)
            compare_application_stats(root)
            sample("rust", "first", 1, 123)
            with self.assertRaises(SystemExit):
                compare_application_stats(root)

    def test_tunnel_carriers_require_exact_verdict_and_order(self):
        child = dict(event("drop", 1), proto="TCP")
        def carrier(flow, number):
            return dict(event("drop", flow), proto="UDP", pcap_cnt=number,
                        drop={"reason": "tunnel packet drop"}, verdict={"action": "drop"})
        single = [child, carrier(2, 30), carrier(3, 33), carrier(3, 37)]
        observed = [child, carrier(2, 33), carrier(2, 37)]
        self.assertEqual(reference_tunnel_projection(single, observed), observed)
        broken = [observed[1:], observed + [carrier(2, 38)],
                  [child, observed[2], observed[1]],
                  [child, observed[1], carrier(3, 37)],
                  [child, dict(observed[1], verdict={"action": "pass"}), observed[2]]]
        for rows in broken:
            self.assertNotEqual(reference_tunnel_projection(single, rows), rows)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, side, events, case="sample"):
        path = self.root / side / case / "output/eve.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(e) + "\n" for e in events))

    def test_nfs_idle_expiry_preserves_wire_and_rpc_association(self):
        def read(delay, wire=4, xid=2, flow=1):
            common = dict(src_ip="a", dest_ip="b", src_port=12, dest_port=2049)
            expired = dict(event("nfs", flow), **common, pkt_src="stream (flow timeout)",
                           timestamp="end" if delay else "earlier", rpc={"xid": xid})
            if delay:
                expired["pcap_cnt"] = 19
            self.write("nfs", [dict(event("alert", 1), **common, timestamp="wire",
                       pkt_src="wire/pcap", pcap_cnt=wire), expired])
            return records(self.root / "nfs/sample/output/eve.json", False, "nfs")

        replay = read(False)
        self.assertEqual(replay, read(True))
        self.assertNotEqual(replay, read(True, wire=5))
        self.assertNotEqual(replay, read(True, xid=3))
        self.assertNotEqual(replay, read(True, flow=2))

    def test_nfs_preserves_instant_on_microsecond_overflow(self):
        def read(timestamp):
            self.write("nfs", [dict(event("nfs", 1), timestamp=timestamp,
                       src_ip="a", dest_ip="b", pcap_cnt=1, pkt_src="wire/pcap")])
            return records(self.root / "nfs/sample/output/eve.json", False, "nfs")

        wrapped = read("1970-01-01T00:00:59.1046624+0000")
        self.assertEqual(wrapped, read("1970-01-01T00:01:00.046624+0000"))
        self.assertNotEqual(wrapped, read("1970-01-01T00:01:00.046623+0000"))

    def test_smtp_parallel_timeout_preserves_capture_and_attachment_relationships(self):
        case = "file-data-depth-inspection"
        def read(order, time, capture="wire", wrong=False):
            rows = []
            for i in order:
                endpoint = dict(src_ip="a", dest_ip="b", src_port=i, dest_port=25)
                rows.append(dict(event("fileinfo", i), **endpoint, timestamp=capture,
                                 pkt_src="wire/pcap", pcap_cnt=i, fileinfo={"tx_id": 0, "size": i}))
                rows.append(dict(event("smtp", 1 if wrong else i), **endpoint,
                                 timestamp=time, pkt_src="stream (flow timeout)", tx_id=0))
            self.write("smtp", rows, case)
            return records(self.root / "smtp" / case / "output/eve.json", False, "smtp")

        expected = read([1, 2], "first")
        self.assertEqual(expected, read([2, 1], "later"))
        self.assertNotEqual(expected, read([1, 2], "first", capture="changed"))
        self.assertNotEqual(expected, read([2, 1], "later", wrong=True))

    def test_firewall_keeps_complete_transactions_and_drop_trace(self):
        def read(capacity, packet=4, owner=10):
            region = {"sb_region_size": capacity, "sb_region_data": 16, "sb_region_defer": 0}
            record = {"reason": "firewall rules", "session": {"server": region, "client": region}}
            rows = [dict(event("drop", 10), pcap_cnt=4),
                    dict(event("stream_tcp", 10), pcap_cnt=4, stream_tcp=record),
                    dict(event("http", owner), pcap_cnt=packet, tx_id=0, http={"url": "/"})]
            self.write("firewall", rows)
            return records(self.root / "firewall/sample/output/eve.json", False, "firewall")

        expected = read(2048)
        self.assertEqual(read(16), expected)
        self.assertNotEqual(read(16, 5), expected)
        self.assertNotEqual(read(16, owner=20), expected)
        with self.assertRaises(ValueError):
            read(15)

    def test_reused_firewall_tuple_retains_flow_associations(self):
        def read(first, second, last_alert, progress="client_hello"):
            rows = []
            for fid, alert_id, n in [(first, first, 1), (second, last_alert, 9)]:
                flow = {"start": str(n), "alerted": True}
                rows.append(dict(event("alert", alert_id), flow=flow, pcap_cnt=n, ts_progress=progress))
                rows.append(dict(event("http", fid), pcap_cnt=n, tx_id=0))
                rows.append(dict(event("flow", fid), flow=flow, timestamp=str(n)))
            self.write("firewall", rows)
            return records(self.root / "firewall/sample/output/eve.json", False, "firewall")

        self.assertEqual(read(42, 42, 42), read(1, 2, 2))
        self.assertNotEqual(read(42, 42, 42), read(1, 2, 1))
        self.assertNotEqual(read(42, 42, 42), read(1, 2, 2, "client_data"))

    def test_reused_firewall_id_without_packet_owner(self):
        rows = [dict(event("flow", 7), flow={"start": s, "alerted": False}) for s in ("1", "9")]
        rows.append(dict(event("fileinfo", 7), pcap_cnt=3))
        self.write("firewall", rows)
        with self.assertRaisesRegex(SystemExit, "ambiguous reused flow ID"):
            records(self.root / "firewall/sample/output/eve.json", False, "firewall")

    def test_reject_keeps_per_flow_order_and_relationships(self):
        a = dict(event("alert", 14), proto="TCP", src_ip="a", dest_ip="b", timestamp="1")
        b = dict(event("alert", 15), proto="TCP", src_ip="c", dest_ip="b", timestamp="2")
        reply = dict(a, src_ip="b", dest_ip="a", event_type="drop", timestamp="3")

        def read(rows):
            self.write("reject", rows)
            return records(self.root / "reject/sample/output/eve.json", False, "reject")

        expected = read([a, b, reply])
        self.assertEqual(expected, read([b, a, reply]))
        self.assertNotEqual(expected, read([reply, b, a]))
        self.assertNotEqual(expected, read([a, b, dict(reply, flow_id=15)]))
        self.assertNotEqual(expected, read([a, b, dict(reply, timestamp="4")]))

    def test_proxy_capture_only_clears_bare_ack_checksums(self):
        import struct
        ack = bytearray.fromhex("450000280000000040060123") + bytearray(28)
        ack[32:38] = bytes.fromhex("50100a00abcd")
        wire = bytes(14) + ack
        def record(packet):
            return struct.pack("<IIII", 4, 5, len(packet), len(packet)) + packet
        data = bytes(24) + record(wire) + record(ack)
        clean = bytearray(ack)
        clean[10:12] = clean[36:38] = bytes(2)
        self.assertEqual(proxy_capture(data), bytes(24) + record(wire) + record(clean))
        ack[33] = 0
        data = bytes(24) + record(ack)
        self.assertEqual(proxy_capture(data), data)

    def test_certificate_comparison_pairs_chain_with_metadata(self):
        for side, serial in [("reference", 2), ("rust", 1)]:
            d = self.root / ("tls-" + side) / "sample/output/certs"
            d.mkdir(parents=True)
            path = d / f"client-100.123-{serial}.pem"
            path.write_bytes(b"-----BEGIN CERTIFICATE-----")
            path.with_suffix(".meta").write_text("TLS SUBJECT")
        compare_certificates(self.root, "sample", 1)
        path.with_suffix(".meta").write_text("another subject")
        with self.assertRaisesRegex(SystemExit, "storage differs"):
            compare_certificates(self.root, "sample", 1)
        path.with_suffix(".meta").unlink()
        with self.assertRaisesRegex(SystemExit, "unpaired"):
            compare_certificates(self.root, "sample", 1)

    def test_tls_uses_wire_order_and_includes_frames(self):
        first = dict(event("alert", 1), pcap_cnt=3)
        second = dict(event("frame", 1), pcap_cnt=3, frame={"type":"hdr"})
        self.write("tls-reference", [first, second])
        self.write("tls-rust", [first, second])
        compare(self.root, {"sample"}, "tls-", False, "tls")
        self.write("tls-rust", [second, first])
        with self.assertRaises(SystemExit):
            compare(self.root, {"sample"}, "tls-", False, "tls")

    def test_idle_timeout_clock_belongs_to_the_flow_and_has_no_cursor(self):
        def capture(when, reason="timeout", count=None, start="start"):
            alert = dict(event("alert", 1), pkt_src="stream (flow timeout)", timestamp=when,
                         flow={"start": start})
            if count is not None:
                alert["pcap_cnt"] = count
            flow = dict(event("flow", 1), timestamp=when, proto="TCP", src_ip="192.0.2.1",
                        dest_ip="192.0.2.2", src_port=1001, dest_port=80,
                        flow={"start": "start", "reason": reason})
            report = stats()
            report["stats"]["detect"]["alert"] = 1
            self.write("cursor", [alert, flow, report])
            return cursor_alerts(self.root / "cursor/sample/output/eve.json")
        self.assertEqual(capture("early"), capture("late"))
        self.assertNotEqual(capture("early", "shutdown", 2), capture("late", "shutdown", 2))
        with self.assertRaisesRegex(SystemExit, "capture cursor"):
            capture("early", "timeout", 2)
        with self.assertRaisesRegex(SystemExit, "shutdown capture cursor"):
            capture("early", "shutdown", 1)
        with self.assertRaisesRegex(SystemExit, "flow ownership"):
            capture("early", start="wrong")

    def test_smb_stored_data_matches_eve(self):
        import hashlib
        digest = hashlib.sha256(b"file").hexdigest()
        record = dict(event("fileinfo", 1), src_ip="a", dest_ip="b", src_port=445, dest_port=1024,
                      fileinfo={"size": 4, "stored": True, "sha256": digest, "tx_id": 1})
        for side in ("smb-reference", "smb-rust"):
            self.write(side, [record])
            path = self.root / side / "sample/output/filestore" / digest[:2] / digest
            path.parent.mkdir(parents=True)
            path.write_bytes(b"file")
        compare_smb(self.root, ["sample"])
        path.write_bytes(b"else")
        with self.assertRaisesRegex(SystemExit, "stored bytes"):
            compare_smb(self.root, ["sample"])

    def test_smb_frame_ids_and_offsets(self):
        first = dict(event("frame", 1), src_ip="a", dest_ip="b", src_port=445, dest_port=1024,
                     frame={"type": "smb2.data", "id": 5, "stream_offset": 68})
        other = dict(first, frame=dict(first["frame"], id=6, stream_offset=120))
        self.write("smb-reference", [first, other])
        self.write("smb-rust", [dict(other, flow_id=3), dict(first, flow_id=3)])
        compare_smb(self.root, ["sample"])
        other["frame"]["stream_offset"] += 1
        self.write("smb-rust", [other, first])
        with self.assertRaisesRegex(SystemExit, "SMB events differ"):
            compare_smb(self.root, ["sample"])

    def test_icmp_id_collisions(self):
        first = dict(event("anomaly", 1), pcap_cnt=1, icmp_type=24)
        other = dict(first, pcap_cnt=9, icmp_type=92)
        repeat = dict(first, pcap_cnt=18)
        self.write("reference", [first, other, repeat])
        self.write("rust", [first, dict(other, flow_id=9), repeat])
        compare(self.root, {"sample"}, require_stats=False, protocol="anomaly")
        self.write("rust", [first, other, dict(repeat, flow_id=18)])
        with self.assertRaisesRegex(SystemExit, "flow_id"):
            compare(self.root, {"sample"}, require_stats=False, protocol="anomaly")

    def test_link_icmp_ids_only_split_without_alerts(self):
        first = dict(event("flow", 1), timestamp="now", icmp_type=8)
        reply = dict(first, icmp_type=0)
        self.write("reference", [reply, first])
        self.write("rust", [first, dict(reply, flow_id=2)])
        compare(self.root, {"sample"}, require_stats=False, protocol="link")
        alert = dict(event("alert", 1), pcap_cnt=1, icmp_type=8)
        self.write("reference", [alert, reply, first])
        self.write("rust", [alert, first, dict(reply, flow_id=2)])
        with self.assertRaisesRegex(SystemExit, "flow_id"):
            compare(self.root, {"sample"}, require_stats=False, protocol="link")

    def test_anomaly_packet_order(self):
        alert = dict(event("alert", 1), pcap_cnt=2)
        anomaly = dict(event("anomaly", 1), pcap_cnt=2)
        other = dict(event("anomaly", 2), pcap_cnt=1)
        self.write("reference", [alert, anomaly, other])
        self.write("rust", [other, alert, anomaly])
        compare(self.root, {"sample"}, require_stats=False, protocol="anomaly")
        self.write("rust", [other, anomaly, alert])
        with self.assertRaisesRegex(SystemExit, "event_type"):
            compare(self.root, {"sample"}, require_stats=False, protocol="anomaly")

    def test_application_packet_order(self):
        msg = dict(event("krb5", 1), pcap_cnt=5, krb5={"msg_type": "KRB_AS_REQ"})
        alert = dict(event("alert", 1), pcap_cnt=5, tx_id=0)
        other = dict(event("krb5", 2), pcap_cnt=4)
        self.write("reference", [msg, alert, other])
        self.write("rust", [other, msg, alert])
        compare(self.root, {"sample"}, require_stats=False, protocol="krb")
        for changed in ([other, alert, msg], [other, msg, dict(alert, tx_id=1)],
                        [other, dict(msg, krb5={"msg_type": "KRB_ERROR"}), alert]):
            self.write("rust", changed)
            with self.assertRaises(SystemExit):
                compare(self.root, {"sample"}, require_stats=False, protocol="krb")

    def test_h2_order_expiry_and_dns_association(self):
        first = dict(event("dns", 1), pcap_cnt=3, tx_id=0, http={"http2": {"stream_id": 3}})
        second = dict(first, pcap_cnt=4, flow_id=2)
        end = dict(event("flow", 1), timestamp="later", flow={"age": 2})
        self.write("reference", [first, end, second])
        self.write("rust", [second, first, dict(end, timestamp="earlier")])
        compare(self.root, {"sample"}, require_stats=False, protocol="h2")
        for changed in (dict(first, tx_id=1), dict(first, flow_id=2),
                        dict(first, http={"http2": {"stream_id": 5}})):
            self.write("rust", [changed, second, end])
            with self.assertRaises(SystemExit):
                compare(self.root, {"sample"}, require_stats=False, protocol="h2")
        self.write("rust", [first, second, dict(end, flow={"age": 3})])
        with self.assertRaises(SystemExit):
            compare(self.root, {"sample"}, require_stats=False, protocol="h2")

    def test_h2_parser_and_alert_limits(self):
        summary = stats()
        counters = summary["stats"]
        counters["decoder"]["tcp"] = 2
        counters["detect"]["alert_queue_overflow"] = 1
        counters["app_layer"] = {"flow": {"http2": 1, "doh2": 0}, "tx": {"http2": 2, "doh2": 1},
                                 "error": {"http2": {"parser": 1}, "doh2": {"parser": 0}}}
        self.write("reference", [summary])
        self.write("rust", [summary])
        compare(self.root, {"sample"}, protocol="h2")
        for group, key in ((counters["detect"], "alert_queue_overflow"),
                           (counters["app_layer"]["tx"], "doh2"),
                           (counters["app_layer"]["error"]["http2"], "parser")):
            group[key] -= 1
            self.write("rust", [summary])
            with self.assertRaises(SystemExit):
                compare(self.root, {"sample"}, protocol="h2")
            group[key] += 1

    def test_quic_counters(self):
        msg = dict(event("quic", 1), pcap_cnt=2)
        summary = stats()
        summary["stats"]["app_layer"] = {
            "flow": {"quic": 1}, "tx": {"quic": 1}, "error": {"quic": {"parser": 0}}}
        summary["stats"]["flow_bypassed"] = {"local_pkts": 3, "local_bytes": 255}
        self.write("reference", [msg, summary])
        self.write("rust", [msg, summary])
        compare(self.root, {"sample"}, protocol="quic")
        summary["stats"]["flow_bypassed"]["local_bytes"] += 1
        self.write("rust", [msg, summary])
        with self.assertRaisesRegex(SystemExit, "local_bytes"):
            compare(self.root, {"sample"}, protocol="quic")

    def test_defrag_nfs_keeps_packet_identity(self):
        base = dict(event("anomaly", 1), src_ip="192.0.2.1", dest_ip="192.0.2.2",
                    timestamp="now", pkt_src="defrag", pcap_cnt=1)
        self.write("reference", [base])
        self.write("rust", [dict(base, pcap_cnt=99)])
        compare(self.root, {"sample"}, require_stats=False, protocol="nfs")
        self.write("rust", [dict(base, timestamp="later")])
        with self.assertRaisesRegex(SystemExit, "timestamp"):
            compare(self.root, {"sample"}, require_stats=False, protocol="nfs")
        self.write("reference", [dict(base, pkt_src="wire/pcap")])
        self.write("rust", [dict(base, pkt_src="wire/pcap", pcap_cnt=2)])
        with self.assertRaisesRegex(SystemExit, "pcap_cnt"):
            compare(self.root, {"sample"}, require_stats=False, protocol="nfs")

    def test_no_alerts(self):
        self.write("reference", [stats(1), event("flow", 4), event("flow", 7), stats()])
        self.write("rust", [event("flow", 77), event("flow", 44), stats()])
        compare(self.root, {"sample"})

    def test_transfer_parent(self):
        controls = [event("ftp", 4), event("ftp", 5)]
        transfer = dict(event("ftp_data", 6), parent_id=4)
        self.write("reference", controls + [transfer])
        self.write("rust", controls + [dict(transfer, parent_id=5)])
        with self.assertRaisesRegex(SystemExit, "parent_id"):
            compare(self.root, {"sample"}, require_stats=False, protocol="ftp")

    def test_association(self):
        self.write("reference", [event("alert", 4), event("flow", 4), event("flow", 7), stats()])
        self.write("rust", [event("alert", 9), event("flow", 8), event("flow", 9), stats()])
        with self.assertRaisesRegex(SystemExit, "flow_id"):
            compare(self.root, {"sample"})

    def test_missing_record(self):
        self.write("reference", [event("flow", 4), stats()])
        self.write("rust", [stats()])
        with self.assertRaisesRegex(SystemExit, "expected 1 events"):
            compare(self.root, {"sample"})

    def test_counter(self):
        self.write("reference", [stats()])
        self.write("rust", [stats(3)])
        with self.assertRaisesRegex(SystemExit, "decoder.pkts"):
            compare(self.root, {"sample"})

    def test_files(self):
        for side in ("reference", "rust"):
            with self.assertRaisesRegex(SystemExit, f"{side}: missing"):
                compare(self.root, {"sample"})
            self.write(side, [stats()])
        self.write("rust", [stats()], "unexpected")
        with self.assertRaisesRegex(SystemExit, "extra .*unexpected"):
            compare(self.root, {"sample"})

    def test_missing_stats(self):
        self.write("reference", [stats()])
        self.write("rust", [])
        with self.assertRaisesRegex(SystemExit, "missing stats"):
            compare(self.root, {"sample"})

    def test_ordered_app_records(self):
        self.write("reference", [event("http", 4), event("alert", 4)])
        self.write("rust", [event("alert", 5), event("http", 5)])
        with self.assertRaisesRegex(SystemExit, "event_type"):
            compare(self.root, {"sample"}, require_stats=False, protocol="app")

    def test_file_state(self):
        for side, state in [("reference", "CLOSED"), ("rust", "TRUNCATED")]:
            self.write(side, [dict(event("fileinfo", 1), fileinfo={"state": state})])
        with self.assertRaisesRegex(SystemExit, "fileinfo"):
            compare(self.root, {"sample"}, require_stats=False, protocol="http-file")

    def test_alert_after_http_file_close(self):
        for side, state in [("reference", "TRUNCATED"), ("rust", "UNKNOWN")]:
            self.write(side, [dict(event("fileinfo", 1), fileinfo={"state": "TRUNCATED"}),
                              dict(event("alert", 1), files=[{"state": state}])])
        with self.assertRaisesRegex(SystemExit, "files"):
            compare(self.root, {"sample"}, require_stats=False, protocol="http-file")

    def test_community_flow_association(self):
        def record(kind, key, port):
            return dict(event(kind, key), community_id=str(port), proto="TCP",
                        src_ip="::1", dest_ip="::2", src_port=port, dest_port=443)
        self.write("reference", [record("tls", 4, 9), record("tls", 5, 8),
                                 record("flow", 4, 9), record("flow", 5, 8)])
        events = [record("tls", 7, 8), record("tls", 6, 9),
                  record("flow", 6, 9), record("flow", 7, 8)]
        self.write("rust", events)
        compare(self.root, {"sample"}, require_stats=False, protocol="community")
        events[2]["flow_id"] = 7
        self.write("rust", events)
        with self.assertRaisesRegex(SystemExit, "flow_id"):
            compare(self.root, {"sample"}, require_stats=False, protocol="community")

    def test_lua_transaction_order_and_association(self):
        query = dict(event("alert", 10), tx_id=1)
        response = dict(event("alert", 10), tx_id=2)
        third = dict(event("alert", 11), tx_id=3)
        self.write("lua-reference", [query, third, response])
        self.write("lua-rust", [dict(third, flow_id=5), dict(query, flow_id=3), dict(response, flow_id=3)])
        compare_lua(self.root, ["sample"])
        for events in ([response, third, query], [query, third, dict(response, flow_id=11)],
                       [query, third, dict(response, tx_id=3)]):
            self.write("lua-rust", events)
            with self.assertRaisesRegex(SystemExit, "alerts"):
                compare_lua(self.root, ["sample"])

    def test_lua_counters_and_log_bytes(self):
        record = {"event_type": "stats", "stats": {
            "detect": {"lua": {"errors": 0}}, "transform": {"lua": {"errors": 1}},
        }}
        for side in ["lua-reference", "lua-rust"]:
            self.write(side, [record])
            (self.root / side / "sample/output/results.log").write_bytes(b"data\x00\xff\n")
        compare_lua(self.root, ["sample"])
        (self.root / "lua-rust/sample/output/results.log").write_bytes(b"data\x00\n")
        with self.assertRaisesRegex(SystemExit, "results.log"):
            compare_lua(self.root, ["sample"])
        record["stats"]["detect"]["lua"]["errors"] = 1
        self.write("lua-rust", [record])
        with self.assertRaisesRegex(SystemExit, "counters"):
            compare_lua(self.root, ["sample"])

    def test_lua_capture_time_carry(self):
        name = "lua-rule-missing-msg"
        alert = dict(event("alert", 1), timestamp="1970-01-01T00:00:00.1000001+0000")
        self.write("lua-reference", [alert], name)
        self.write("lua-rust", [dict(alert, timestamp="1970-01-01T00:00:01.000001+0000")], name)
        compare_lua(self.root, [name])
        self.write("lua-rust", [dict(alert, timestamp="1970-01-01T00:00:01.000002+0000")], name)
        with self.assertRaisesRegex(SystemExit, "alerts"):
            compare_lua(self.root, [name])

    def test_lua_callback_diagnostics(self):
        name = "lua-sbx-applayer-dns"
        for side, suffix in [("reference", " [Lua:./file.lua:2]"), ("rust", "")]:
            folder = self.root / f"lua-{side}" / name / "output"
            folder.mkdir(parents=True)
            path = folder / "stdout"
            path.write_text(f"Warning: lua-log: called{suffix}\n")
        compare_lua(self.root, [name])
        path.write_text("Warning: lua-log: different\n")
        with self.assertRaisesRegex(SystemExit, "diagnostics"):
            compare_lua(self.root, [name])
        path.write_text("")
        with self.assertRaisesRegex(SystemExit, "diagnostics"):
            compare_lua(self.root, [name])

    def test_lua_output_retained_memory(self):
        name = "lua-output-log-error-stack"
        for side, size in [("reference", "3.8"), ("rust", "4.4")]:
            folder = self.root / f"lua-{side}" / name / "output"
            folder.mkdir(parents=True)
            path = folder / "results.log"
            path.write_text(f"OK growth={size}KB\n")
        compare_lua(self.root, [name])
        for bad in ["OK growth=64.0KB\n", "LEAK growth=70.0KB\n", "OK\n"]:
            path.write_text(bad)
            with self.assertRaisesRegex(SystemExit, "memory"):
                compare_lua(self.root, [name])
