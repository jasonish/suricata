import json
from pathlib import Path
import tempfile
import unittest

from audit_repeats import audit


class RepeatTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.report = {"sv": "rev", "reference": str(self.root / "base"),
                       "rust": str(self.root / "rust"),
                       "residual": {"/one": {"fields": ["flow.flow.reason"]}}}
        self.write("base", [(3, "timeout")])
        self.write("rust", [(10, "shutdown")])

    def write(self, name, rows):
        root = self.root / name
        output = root / "0/one/output"
        output.mkdir(parents=True)
        build = "candidate" if name == "rust" else "reference"
        (root / "versions.txt").write_text(f"host\ncompiler\nhead\nrev\nbanner\n"
                                           f"Engine SHA256 {build}\nDefault YAML SHA256 abc\n")
        (root / "results.tsv").write_text("test\tstatus\treason\n/one\tpassed\tOK\n")
        (root / "batches.tsv").write_text("test\tbatch\n/one\t0\n")
        events = [dict(event_type="flow", flow_id=i, flow=dict(reason=reason)) for i, reason in rows]
        (output / "eve.json").write_text("".join(json.dumps(row) + "\n" for row in events))
        return root

    def test_field_values_and_multiplicity(self):
        other = self.write("other", [(1, "forced")])
        duplicate = self.write("duplicate", [(2, "shutdown"), (3, "shutdown")])
        exact = self.write("exact", [(1, "shutdown")])
        first = audit(self.report, [other, duplicate])["cases"]["/one"]
        self.assertEqual(first["unseen_fields"], ["flow.flow.reason"])
        self.assertEqual(first["matched"], [])
        second = audit(self.report, [other, duplicate, exact])["cases"]["/one"]
        self.assertEqual(second["matched"], [2])
        self.assertEqual(second["unseen_fields"], [])

    def test_matching_fields_do_not_hide_different_flow_ownership(self):
        self.report["rust"] = str(self.write("pair", [(2, "shutdown"), (3, "shutdown")]))
        reused = self.write("reused", [(1, "shutdown"), (1, "shutdown")])
        result = audit(self.report, [reused])["cases"]["/one"]
        self.assertEqual(result["matched"], [])
        self.assertEqual(result["unseen_fields"], [])

    def test_application_counters_must_match_in_the_same_run(self):
        same = self.write("same", [(1, "shutdown")])
        other = self.write("other", [(1, "timeout")])
        stats = dict(event_type="stats", stats={"app_layer": {"flow": {"dns": 2}}})
        with (same / "0/one/output/eve.json").open("a") as log:
            log.write(json.dumps(stats) + "\n")
        result = audit(self.report, [other, same])["cases"]["/one"]
        self.assertEqual(result["matching_records"], [1])
        self.assertEqual(result["matching_app"], [0])
        self.assertEqual(result["matched"], [])

    def test_no_passing_repeats(self):
        skipped = self.write("skipped", [])
        (skipped / "results.tsv").write_text("test\tstatus\treason\n/one\tskipped\tfeature\n")
        result = audit(self.report, [skipped])["cases"]["/one"]
        self.assertEqual(result["checked"], [])
        self.assertEqual(result["matched"], [])

    def test_reject_changed_inputs_and_duplicates(self):
        root = self.write("other", [(1, "shutdown")])
        with self.assertRaises(ValueError):
            audit(self.report, [root, root])
        (root / "single.txt").touch()
        with self.assertRaises(ValueError):
            audit(self.report, [root])
        (root / "single.txt").unlink()
        with (root / "versions.txt").open("a") as stream:
            stream.write("changed features\n")
        with self.assertRaises(ValueError):
            audit(self.report, [root])


if __name__ == "__main__":
    unittest.main()
