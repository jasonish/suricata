from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from survey import SV_SOURCES, check_coverage, fixed_replay, ok_status, runner_totals, single_replay, stage, survey_batches


class SummaryTests(unittest.TestCase):
    def test_repeat_preserves_output_path_without_adding_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = Path(tmp) / "batches.tsv"
            layout.write_text("test\tbatch\n/a/test\t0\n/b/test\t8\n/other\t8\n")
            self.assertEqual(survey_batches(["/b/test"], layout), {8: {"test": "/b/test"}})
            self.assertEqual(survey_batches(["/b/test"], None), {0: {"test": "/b/test"}})
            with self.assertRaises(ValueError):
                survey_batches(["/missing"], layout)
            for number in ("0", "../bad"):
                layout.write_text(f"test\tbatch\n/a/test\t0\n/b/test\t{number}\n")
                with self.assertRaises(ValueError):
                    survey_batches(["/a/test", "/b/test"], layout)

    def test_single_replay_is_an_explicit_diagnostic(self):
        original = {"args": ["-k none"], "checks": []}
        self.assertEqual(single_replay(original), {"args": ["--runmode single", "-k none"], "checks": []})
        self.assertEqual(original["args"], ["-k none"])
        self.assertIsNone(single_replay({"command": "custom command"}))
        self.assertIsNone(single_replay({"args": ["--runmode=autofp"]}))
        self.assertIsNone(single_replay({"args": ["--runmode", "workers"]}))

    def test_fixed_ids_preserve_modes_and_original_arguments(self):
        original = {"args": ["--runmode single", "-k none"], "checks": []}
        fixed = fixed_replay(original)
        self.assertEqual(fixed["args"], ["--no-random", "--runmode single", "-k none"])
        self.assertEqual(original["args"], ["--runmode single", "-k none"])
        self.assertEqual(fixed_replay(single_replay({"args": ["-k none"], "checks": []})), fixed)
        self.assertIsNone(fixed_replay(fixed))
        self.assertIsNone(fixed_replay({"command": "custom command"}))
        self.assertIsNone(fixed_replay({"args": ["-k none --no-random"]}))

    def test_all_checks_skipped(self):
        self.assertEqual(ok_status("OK (checks: 1, skipped: 1)"), "skipped")
        self.assertEqual(ok_status("OK (checks: 12, skipped: 12)"), "skipped")
        self.assertEqual(ok_status("OK (checks: 19, skipped: 3)"), "passed")
        self.assertEqual(ok_status("OK (2x)"), "passed")

    def test_strict_survey_requires_individual_results(self):
        self.assertTrue(list(check_coverage({})))
        rows = {"optional": ("skipped", "requires optional dependency")}
        self.assertTrue(list(check_coverage(rows)))
        rows["smoke"] = ("passed", "OK")
        self.assertEqual(list(check_coverage(rows)), [])
        for status in ["failed", "unresolved", "deferred"]:
            errors = list(check_coverage({**rows, "other": (status, "detail")}))
            self.assertEqual(errors, [f"other {status} detail"])

    @patch("survey.subprocess.check_output")
    def test_staged_source(self, show):
        show.side_effect = lambda cmd: cmd[-1].encode()
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d:
            run = Path(d)
            staged = stage(source, Path(__file__), run)
            self.assertEqual(staged.parent, run / "src")
            self.assertEqual(staged.read_bytes(), Path(__file__).read_bytes())
            for path in ("etc/classification.config", "etc/reference.config", "etc/schema.json", "threshold.config",
                         "doc/userguide/lua/libs/hashlib.rst"):
                self.assertEqual((source / path).read_bytes(), (run / path).read_bytes())
            with (source / "engine/legacy/registrations.tsv").open() as inventory:
                revision = inventory.readline().strip().split("\t")[1]
            self.assertEqual(show.call_count, 4)
            for path in SV_SOURCES:
                self.assertEqual((run / path).read_text(), f"{revision}:{path}")
            self.assertEqual((source / "engine/suricata.yaml").read_bytes(),
                             (run / "suricata.yaml").read_bytes())

    @patch("survey.subprocess.check_output", return_value=b"")
    def test_explicit_configuration_is_copied_unchanged(self, show):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d:
            custom = Path(d) / "custom.yaml"
            custom.write_bytes(b"%YAML 1.1\n---\nflow:\n  prealloc: 47\n")
            run = Path(d) / "run"
            stage(source, Path(__file__), run, custom)
            self.assertEqual((run / "suricata.yaml").read_bytes(), custom.read_bytes())

    def test_missing_history_stops_staging(self):
        import subprocess
        source = Path(__file__).resolve().parents[1]
        error = subprocess.CalledProcessError(128, "git")
        with tempfile.TemporaryDirectory() as d, patch("survey.subprocess.check_output", side_effect=error):
            with self.assertRaisesRegex(RuntimeError, "SURICATA_REFERENCE"):
                stage(source, Path(__file__), Path(d))

    def test_disabled_validation(self):
        from survey import validation_disabled
        self.assertTrue(validation_disabled("Warning: No schema.json to validate eve."))
        self.assertTrue(validation_disabled("error: Failed to build EVE validator, validation will be disabled"))
        self.assertFalse(validation_disabled("Number of concurrent jobs: 4"))

    def test_verify_totals(self):
        log = "===> a: Sub test #2: SKIPPED : for version less than 9\n"
        totals = "PASSED:  20\nFAILED:  0\nSKIPPED: 1\n"
        self.assertEqual(runner_totals(log + totals), {"passed": 20, "failed": 0, "skipped": 1})
        with self.assertRaises(ValueError):
            runner_totals(log)
        with self.assertRaises(ValueError):
            runner_totals(totals * 2)
