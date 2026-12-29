import json
from pathlib import Path
import tempfile
import unittest

from audit_changes import audit, transition


class ChangesTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.roots = [Path(work.name) / role for role in ("base", "old", "new")]
        for i, root in enumerate(self.roots):
            (root / "0" / "one" / "output").mkdir(parents=True)
            revision = str(i) * 40
            banner = f"This is Suricata version 9.0.0-dev ({revision[:10]} 2026-12-29)"
            (root / "versions.txt").write_text(f"host\ncompiler\n{revision}\nrev\n{banner}\n"
                                               f"Engine SHA256 {str(i) * 64}\nDefault YAML SHA256 abc\n")
            (root / "results.tsv").write_text("test\tstatus\treason\n/one\tpassed\tOK\n")
            (root / "batches.tsv").write_text("test\tbatch\n/one\t0\n")
            self.write(i)

    def write(self, i, *, reason="shutdown", sid=1, count=0, reverse=False):
        flow = dict(event_type="flow", flow_id=10 + i, flow=dict(reason=reason))
        alert = dict(event_type="alert", flow_id=10 + i, alert=dict(signature_id=sid, action="allowed"))
        stats = dict(event_type="stats", stats=dict(app_layer=dict(flow={} if count is None else {"dns": count})))
        rows = [flow, alert] if reverse else [alert, flow]
        path = self.roots[i] / "0" / "one" / "output" / "eve.json"
        path.write_text("".join(json.dumps(event) + "\n" for event in rows + [stats]))

    def test_reference_is_fixed(self):
        self.assertEqual([transition(1, a, b) for a, b in [(1, 1), (1, 2), (2, 1), (2, 2), (2, 3)]],
                         ["matched", "lost", "gained", "different", "changed"])
        self.assertEqual(audit(*self.roots)["summary"]["joint"], {"matched": 1})

    def test_check_each_survey_stamp(self):
        builds = audit(*self.roots)["builds"]
        for i, role in enumerate(("reference", "previous", "current")):
            self.assertEqual(builds[role], {"revision": str(i) * 40, "sha256": str(i) * 64})
            path = self.roots[i] / "versions.txt"
            original = path.read_text()
            path.write_text(original.replace(f"({str(i) * 10} ", "(fedcba9876 "))
            with self.assertRaisesRegex(ValueError, role + " survey"):
                audit(*self.roots)
            path.write_text(original)

    def test_one_fix_does_not_hide_another_loss(self):
        self.write(1, reason="timeout", count=1)
        self.write(2, sid=2, count=None)
        delta = audit(*self.roots)["cases"]["/one"]
        self.assertEqual(delta["joint"], "changed")
        self.assertEqual(delta["types"], {"flow": "gained", "alert": "lost"})
        self.assertEqual(delta["counters"], {"flow.dns": "changed"})

    def test_order_and_registration(self):
        self.write(1, count=None)
        self.write(2, reverse=True)
        delta = audit(*self.roots)["cases"]["/one"]
        self.assertEqual(delta["app_layer"], "gained")
        self.assertEqual(delta["records"], "lost")
        self.assertNotIn("types", delta)

    def test_exclusions_stay_visible(self):
        (self.roots[2] / "results.tsv").write_text("test\tstatus\treason\n/one\tfailed\tcheck\n")
        result = audit(*self.roots)
        self.assertEqual(result["shared"], 0)
        self.assertEqual(result["excluded"]["/one"], ["passed", "passed", "failed"])

    def test_refuse_unmatched_runs(self):
        base, prev, new = self.roots
        with self.assertRaises(ValueError):
            audit(base, prev, prev)
        version = prev / "versions.txt"
        version.write_text(version.read_text().replace("host", "other"))
        with self.assertRaisesRegex(ValueError, "platforms"):
            audit(*self.roots)
        (new / "single.txt").touch()
        with self.assertRaisesRegex(ValueError, "overrides"):
            audit(*self.roots)
