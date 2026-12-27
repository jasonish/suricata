import json
from pathlib import Path
import tempfile
import unittest

from audit_events import application_differences, audit, read_log, outputs
from survey import batches_for


class SurveyComparison(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)

    def test_shared_basenames_across_batches(self):
        self.assertEqual(batches_for(["/z/a", "/a", "/q/b"]),
                         [{"a": "/a", "b": "/q/b"}, {"a": "/z/a"}])
        self.assertEqual([len(batch) for batch in batches_for([f"/t{i}" for i in range(351)])],
                         [350, 1])
        (self.tmp / "results.tsv").write_text("test\tstatus\treason\n/a\tpassed\tOK\n/z/a\tpassed\tOK\n")
        for index in range(2):
            (self.tmp / str(index) / "a/output").mkdir(parents=True)
        _, legacy = outputs(self.tmp)
        self.assertEqual(legacy["/z/a"], self.tmp / "1/a/output/eve.json")
        (self.tmp / "batches.tsv").write_text("test\tbatch\n/a\t1\n/z/a\t0\n")
        _, current = outputs(self.tmp)
        self.assertEqual(current["/z/a"], self.tmp / "0/a/output/eve.json")

    def test_alert_decision_separate_from_delivery(self):
        roots = [self.tmp / "left", self.tmp / "right"]
        for i, root in enumerate(roots):
            folder = root / "0/a/output"
            folder.mkdir(parents=True)
            (root / "versions.txt").write_text("os\ncompiler\nengine\nverify\n")
            (root / "results.tsv").write_text("test\tstatus\treason\n/a\tpassed\tOK\n/b\tskipped\tfeature\n")
            event = {"event_type": "alert", "alert": {"signature_id": 1, "action": "allowed"},
                     "flow_id": i + 1, "pcap_cnt": i + 2, "tx_id": 0}
            (folder / "eve.json").write_text(json.dumps(event) + "\n")
        result = audit(*roots)
        self.assertEqual(result["shared"], 1)
        self.assertEqual(set(result["differences"]), {"delivery", "excluded"})
        self.assertEqual(result["differences"]["excluded"]["/b"], ["skipped", "skipped"])
        (roots[1] / "versions.txt").write_text("os\ncompiler\nengine\nother\n")
        with self.assertRaises(ValueError):
            audit(*roots)

    def test_same_revision_needs_matching_default_configuration(self):
        from audit_counters import surveys
        roots = [self.tmp / "reference", self.tmp / "rust"]
        meta = "os\ncompiler\nengine\nverify\n"
        for root in roots:
            root.mkdir()
            (root / "results.tsv").write_text("test\tstatus\treason\n")
            (root / "versions.txt").write_text(meta + f"Engine SHA256 {root.name}\nDefault YAML SHA256 a\n")
        self.assertEqual(audit(*roots)["shared"], 0)
        self.assertEqual(list(surveys(*roots)), [])
        for other in ("", "Default YAML SHA256 b\n"):
            (roots[1] / "versions.txt").write_text(meta + other)
            with self.assertRaisesRegex(ValueError, "default YAML"):
                audit(*roots)
            with self.assertRaisesRegex(ValueError, "default YAML"):
                list(surveys(*roots))

    def test_invalid_event_cannot_be_treated_as_empty(self):
        path = self.tmp / "eve.json"
        path.write_text('@cee: {"event_type":"stats"}\n')
        self.assertEqual(read_log(path), ({}, {}))
        path.write_text("invalid\n")
        with self.assertRaisesRegex(ValueError, "eve.json:1"):
            read_log(path)

    def test_application_snapshot_and_registrations(self):
        path = self.tmp / "eve.json"
        def snapshot(n):
            return json.dumps({"event_type": "stats", "stats": {"app_layer": {
                "flow": {"smtp": n}, "tx": {"smtp": n + 1},
                "error": {"smtp": {"parser": 0, "gap": 1}}}}})
        path.write_text(snapshot(2) + "\n@cee: " + snapshot(4) + "\n")
        _, counters = read_log(path)
        self.assertEqual(counters, {"flow.smtp": 4, "tx.smtp": 5,
                                   "error.smtp.parser": 0, "error.smtp.gap": 1})
        changed = {**counters, "flow.smtp": 5}
        del changed["error.smtp.parser"]
        self.assertEqual(application_differences(counters, changed),
                         [["error.smtp.parser", 0, None], ["flow.smtp", 4, 5]])
