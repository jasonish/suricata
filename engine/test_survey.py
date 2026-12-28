from pathlib import Path
import tempfile
import unittest

from survey import check_coverage, fixed_replay, ok_status, runner_totals, single_replay, stage


class SummaryTests(unittest.TestCase):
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

    def test_staged_source(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d:
            run = Path(d)
            stage(source, Path(__file__), run)
            for path in ("etc/classification.config", "etc/reference.config", "etc/schema.json", "threshold.config",
                         "doc/userguide/lua/libs/hashlib.rst", "src/util-lua-hashlib.c",
                         "src/output-json-alert.c", "src/decode-ipv4.h", "src/app-layer-ssl.c"):
                if path.startswith("src/") and not (source / path).exists():
                    continue
                self.assertEqual((source / path).read_bytes(), (run / path).read_bytes())
            self.assertEqual((source / "engine/suricata.yaml").read_bytes(),
                             (run / "suricata.yaml").read_bytes())

    def test_explicit_configuration_is_copied_unchanged(self):
        source = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d:
            custom = Path(d) / "custom.yaml"
            custom.write_bytes(b"%YAML 1.1\n---\nflow:\n  prealloc: 47\n")
            run = Path(d) / "run"
            stage(source, Path(__file__), run, custom)
            self.assertEqual((run / "suricata.yaml").read_bytes(), custom.read_bytes())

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
