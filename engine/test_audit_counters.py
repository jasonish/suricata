import json
from pathlib import Path
import tempfile
import unittest

import audit_counters
import audit_flow_files
import audit_records
import replay_corpus


class Audit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    @staticmethod
    def write(path, events):
        path.write_text("".join(json.dumps(event) + "\n" for event in events))
        return path

    def test_final_counters_include_zero_and_missing(self):
        a, b = self.root / "a", self.root / "b"
        first = {"event_type": "stats", "stats": {"old": 2}}
        last = {"event_type": "stats", "stats": {"workers": [{"x": 0}], "enabled": False}}
        self.write(a, [first, {"stats": "other"}, last, {"event_type": "alert"}])
        self.write(b, [{"event_type": "stats", "stats": {"enabled": 0}}])
        report = audit_counters.compare([("both", a, b), ("one", self.root / "c", a),
                                         ("none", self.root / "d", self.root / "e")])
        self.assertEqual(report["compared"], 2)
        self.assertEqual(report["neither"], ["none"])
        self.assertEqual(report["fields"], {"workers[0].x": 1, "enabled": 1, "<stats>": 1})
        self.assertEqual(report["changes"]["both"]["workers[0].x"], [0, {"missing": True}])
        self.assertEqual(report["changes"]["one"], {"<stats>": [False, True]})
        self.assertEqual(audit_counters.required(report, []), {})
        self.assertEqual(audit_counters.required(report, ["workers"]),
                         {"<stats>": 1, "workers[0].x": 1})
        self.assertEqual(audit_counters.required(report, ["worker"]), {"<stats>": 1})

    def test_application_profile_checks_links_and_nonzero_exits(self):
        (self.root / "profile.json").write_text(json.dumps({"applications": True}))
        self.write(self.root / "inputs.json", [[{"input": "one"}, {"input": "empty"}]])
        for n in [0, 1]:
            path = self.root / str(n)
            path.mkdir()
            (path / "status.json").write_text(json.dumps({"reference": n, "rust": n}))
        for side, link in [("reference", 1), ("rust", 2)]:
            path = self.root / "0" / side
            path.mkdir()
            self.write(path / "eve.json", [
                {"event_type": "http", "flow_id": link, "tx_id": 0},
                {"event_type": "flow", "flow_id": 1},
                {"event_type": "stats", "stats": {"tcp": {"pseudo": link}}},
            ])
        report = audit_records.audit_corpus(self.root)
        self.assertEqual(report["shared"], 1)
        self.assertEqual(report["records"], [2, 2])
        self.assertEqual(report["skipped"][0]["input"], "empty")
        self.assertEqual(report["differences"], {"one": {"relationships": True}})
        stats = audit_counters.compare(audit_counters.corpus(self.root))
        self.assertEqual(stats["fields"], {"tcp.pseudo": 1})
        with self.assertRaisesRegex(ValueError, "audit_records"):
            audit_flow_files.audit(self.root)

    def test_application_audit_rejects_missing_logs_and_wrong_profile(self):
        profile = self.root / "profile.json"
        profile.write_text("{}")
        with self.assertRaisesRegex(ValueError, "applications"):
            audit_records.audit_corpus(self.root)
        profile.write_text(json.dumps({"applications": True}))
        self.write(self.root / "inputs.json", [[{"input": "missing"}]])
        (self.root / "0").mkdir()
        (self.root / "0/status.json").write_text(json.dumps({"reference": 0, "rust": 0}))
        with self.assertRaisesRegex(ValueError, "neither replay"):
            audit_records.audit_corpus(self.root)

    def test_capture_arguments_and_empty_input(self):
        tests = self.root / "tests"
        tests.mkdir()
        packet = tests / "empty capture.pcap"
        packet.write_bytes(bytes.fromhex("d4c3b2a102000400") + bytes(16))
        cmdline = self.root / "cmdline"
        eve = self.root / "eve.json"
        cmdline.write_text(f"suricata -r '{packet}'")
        self.assertEqual(replay_corpus.source(self.root, eve), packet)
        cmdline.write_text(f"suricata -r '{cmdline}'")
        self.assertIsNone(replay_corpus.source(self.root, eve))
        status = {"reference": 1, "rust": 1}
        self.assertTrue(replay_corpus.empty_input(packet, status))
        self.assertFalse(replay_corpus.empty_input(packet, dict(status, rust=0)))
        self.assertFalse(replay_corpus.empty_input(packet, dict(status, rust="timeout")))
        packet.write_bytes(bytes(24))
        self.assertFalse(replay_corpus.empty_input(packet, status))

    def flows(self, side, flows):
        path = self.root / side
        path.mkdir(exist_ok=True)
        for index in (2, 3):
            self.write(path / f"eve.{index}.json", [
                dict(event_type="flow", flow_id=label, src_ip="192.0.2.1", src_port=port,
                     dest_ip="192.0.2.2", dest_port=80, proto="TCP", flow={"start": 1}, **other)
                for num, port, label, other in flows if num == index])
        return path

    def test_shared_ids_parents_and_roles(self):
        a = self.flows("left", [(2, 20, 1, {}), (3, 21, 1, {}), (3, 22, 2, {"parent_id": 1})])
        b = self.flows("right", [(2, 20, 10, {}), (3, 21, 10, {}), (3, 22, 20, {"parent_id": 10})])
        self.assertEqual(audit_flow_files.compare(a, b)[:3], (3, 3, {}))
        self.assertEqual(audit_flow_files.compare(a, b, exact_ids=True)[2], {"flow_id": 3, "parent_id": 1})
        self.flows("right", [(2, 20, 10, {}), (2, 21, 11, {}), (3, 22, 20, {"parent_id": 10})])
        fields = audit_flow_files.compare(a, b)[2]
        self.assertEqual(fields, {"owner": 1, "parent[1]": 1, "<shared-ids>": 1})

    def test_external_parent_partition_and_duplicate_order(self):
        a = self.flows("left", [(2, 20, 1, {"parent_id": 0, "tag": 0}),
                                (2, 20, 2, {"parent_id": 0, "tag": 1})])
        b = self.flows("right", [(2, 20, 3, {"parent_id": 10, "tag": 1}),
                                 (2, 20, 4, {"parent_id": 11, "tag": 0})])
        fields = audit_flow_files.compare(a, b)[2]
        self.assertEqual(fields["tag"], 2)
        self.assertEqual(fields["external_parent_children[1]"], 2)
