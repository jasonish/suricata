import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from check_regressions import check, compare, inputs, outcome, record_difference, replay


class RegressionTests(unittest.TestCase):
    def test_classification(self):
        good = {"inputs": "A", "events": "expected", "counts": {"flow": 2}}
        bad = dict(good, events="different")
        expected = {name: good for name in ("stable", "old", "new", "fixed", "changed")}
        before = dict(expected, old=bad, fixed=bad, changed=bad)
        after = dict(expected, old=bad, new=bad, changed=dict(bad, counts={"flow": 1}))
        report = compare(expected, after, before)
        self.assertEqual(report["stable"], ("matched", []))
        self.assertEqual(report["old"], ("still different", ["events"]))
        self.assertEqual(report["new"], ("regressed", ["events"]))
        self.assertEqual(report["fixed"], ("fixed", []))
        self.assertEqual(report["changed"], ("changed difference", ["counts", "events"]))
        self.assertEqual(compare(expected, after)["new"], ("different", ["events"]))

    def test_previous_rule_rejection(self):
        failure = SimpleNamespace(returncode=1, stderr=b"Error: detect: error parsing signature at test.rules:1: test")
        with tempfile.TemporaryDirectory() as temp, patch("check_regressions.subprocess.run", return_value=failure):
            root = Path(temp)
            options = ["--init-errors-fatal"]
            previous = replay(Path("old"), root, options, "before", previous=True)
            self.assertEqual(previous, {"rejected_rule": True})
            with self.assertRaises(RuntimeError):
                replay(Path("new"), root, options, "after")
            with self.assertRaises(RuntimeError):
                replay(Path("old"), root, [], "nonfatal", previous=True)
            failure.returncode = -1
            with self.assertRaises(RuntimeError):
                replay(Path("old"), root, options, "signal", previous=True)
            failure.returncode, failure.stderr = 1, b"failed to load config"
            with self.assertRaises(RuntimeError):
                replay(Path("old"), root, options, "config", previous=True)

    def test_previous_quoted_fixture_rejection(self):
        rule = b'alert smtp any any -> any any (file.magic:to_client; content:"text"; sid:1;)'
        message = (b'Error: detect: error parsing signature "' + rule +
                   b'" from file test.rules at line 1 [detect:engine/rules.rs:6091]')
        failure = SimpleNamespace(returncode=1, stderr=message)
        with tempfile.TemporaryDirectory() as temp, patch("check_regressions.subprocess.run", return_value=failure):
            root = Path(temp)
            (root / "test.rules").write_bytes(rule + b"\n")
            options = ["--init-errors-fatal"]
            self.assertEqual(replay(Path("old"), root, options, "old", previous=True), {"rejected_rule": True})
            with self.assertRaises(RuntimeError):
                replay(Path("new"), root, options, "new")
            for i, wrong in enumerate((b"line 2", b"other.rules", b"sid:2;")):
                failure.stderr = message.replace((b"line 1", b"test.rules", b"sid:1;")[i], wrong)
                with self.assertRaises(RuntimeError):
                    replay(Path("old"), root, options, f"other{i}", previous=True)

    def test_inventory_and_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("test.rules", "test.pcap", "test.yaml"):
                (root / name).write_bytes(b"fixture")
            stamp = inputs(root, [])
            self.assertNotEqual(stamp, inputs(root, [], ["decoder.event.ipv4.opt_pad_required"]))
            self.assertNotEqual(stamp, inputs(root, ["--simulate-ips"]))
            (root / "test.rules").write_bytes(b"changed")
            new = inputs(root, [])
        expected = {"a": {"inputs": stamp}}
        with self.assertRaises(ValueError):
            compare(expected, {})
        with self.assertRaises(ValueError):
            compare(expected, expected, {"a": {"inputs": new}})
        with self.assertRaises(ValueError):
            compare(expected, {"a": {"inputs": new}})

    def test_record_difference(self):
        flow = {"event_type": "flow", "flow_id": 1, "flow": {"reason": "shutdown"}}
        alert = {"event_type": "alert", "flow_id": 1, "pcap_cnt": 1}
        stats = {"event_type": "stats", "stats": {"uptime": 2, "detect": {"alert": 1}}}
        with tempfile.TemporaryDirectory() as temp:
            def write(name, *rows):
                path = Path(temp) / name
                path.write_text("".join(json.dumps(row) + "\n" for row in rows))
                return path

            left = write("left", alert, flow, stats)
            right = write("right", alert, dict(flow, flow={"reason": "timeout"}),
                          dict(stats, stats={"uptime": 3, "detect": {"alert": 0}}))
            self.assertEqual(record_difference(left, right), {
                "records": {"flow": [1, 1]}, "fields": ["flow.flow.reason"], "counters": ["detect.alert"],
            })
            self.assertEqual(record_difference(left, write("right", flow, alert, stats)),
                             {"within_flow_order": True})
            self.assertEqual(record_difference(left, write("right", alert, dict(flow, flow_id=2))),
                             {"relationships": True, "stats_present": [True, False]})
            self.assertEqual(record_difference(left, write("right", alert, flow, stats)), {})
            for count in (0, 1):
                extra = {"decoder": {"event": {"ipv4": {"opt_pad_required": count}}}}
                update = dict(stats, stats={**stats["stats"], **extra})
                right = write("right", alert, flow, update)
                keys = ["decoder.event.ipv4.opt_pad_required"]
                self.assertEqual(record_difference(left, right), {})
                self.assertEqual(record_difference(left, right, keys), {"counters": keys})
                self.assertNotEqual(outcome(left, extra=keys)["counters"], outcome(right, extra=keys)["counters"])

    def test_records(self):
        alert = {"event_type": "alert", "flow_id": 1, "parent_id": 2, "pcap_cnt": 1}
        flow = {"event_type": "flow", "flow_id": 1, "timestamp": "2026-01-01T00:00:01.000000+0000"}
        stats = {"event_type": "stats", "stats": {"uptime": 5, "detect": {"alert": 1}}}
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "eve.json"

            def observe(*rows):
                path.write_text("".join(json.dumps(row) + "\n" for row in rows))
                return outcome(path)

            expected = observe(alert, flow, stats)
            self.assertEqual(expected, observe(dict(alert, flow_id=7, parent_id=8),
                             dict(flow, flow_id=7, timestamp="2026-01-01T00:01:01.000000+0000"),
                             dict(stats, stats={"uptime": 9, "detect": {"alert": 1}})))
            forced = dict(flow, flow={"reason": "forced"})
            later = dict(forced, timestamp="2026-01-01T00:01:01.000000+0000")
            self.assertNotEqual(observe(forced)["events"], observe(later)["events"])
            self.assertNotEqual(expected["links"], observe(dict(alert, flow_id=3), flow, stats)["links"])
            self.assertNotEqual(expected["events"], observe(dict(alert, pcap_cnt=2), flow, stats)["events"])
            self.assertNotEqual(expected["order"], observe(flow, alert, stats)["order"])
            self.assertNotEqual(expected["counts"], observe(alert, flow, flow, stats)["counts"])
            self.assertNotEqual(expected["counters"],
                                observe(alert, flow, dict(stats, stats={"detect": {"alert": 0}}))["counters"])
            with self.assertRaises(ValueError):
                observe(stats)
            self.assertEqual(outcome(path, previous=True)["counts"], {})
            path.write_text("")
            with self.assertRaises(ValueError):
                outcome(path, previous=True)


class ExtensionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.saved = self.root / "baseline.json"
        self.output = self.root / "extended.json"
        self.args = SimpleNamespace(binary="c-build", sv=self.root, record=None,
                                    previous=None, extend=self.output)
        self.original = {"inputs": "old", "events": "saved"}
        self.saved.write_text(json.dumps({"reference": "version", "sv": "revision",
                                          "cases": {"prior": self.original}}))

    def extend(self, *names, version="version", sv="revision", stamps=None, varied=False):
        def run(binary, root, options, name, *, extra=()):
            self.assertEqual(binary, "c-build")
            self.assertNotEqual(options, "prior")
            return {"events": name if varied else "new"}

        with patch("check_regressions.BASELINE", self.saved), \
                patch("check_regressions.subprocess.check_output", side_effect=[version, sv]), \
                patch("check_regressions.fixtures", return_value=[(n, n) for n in names]), \
                patch("check_regressions.inputs", side_effect=stamps or ["old"] * len(names)), \
                patch("check_regressions.record_difference", return_value={}), \
                patch("check_regressions.replay", side_effect=run) as replay, \
                patch("builtins.print"):
            self.assertTrue(check(self.args))
        return replay.call_count

    def test_extend_preserves_old_outcome_and_repeats_only_new_cases(self):
        self.assertEqual(self.extend("prior", "next", stamps=["old", "fresh"]), 3)
        extended = json.loads(self.output.read_text())
        self.assertEqual(extended["cases"], {"prior": self.original,
                                             "next": {"inputs": "fresh", "events": "new"}})
        self.assertNotIn("next", json.loads(self.saved.read_text())["cases"])
        with self.assertRaises(FileExistsError):
            self.extend("prior", "other")
        self.assertEqual(json.loads(self.output.read_text()), extended)

    def test_extension_requires_identical_existing_inputs(self):
        for override in (dict(version="new"), dict(sv="new"), dict(stamps=["changed", "old"])):
            with self.subTest(override=override), self.assertRaises(ValueError):
                self.extend("prior", "next", **override)
            self.assertFalse(self.output.exists())

    def test_reject_removed_duplicate_unchanged_and_unstable_cases(self):
        for names in (("next",), ("prior", "prior"), ("prior",), ("prior", "next", "next")):
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.extend(*names)
            self.assertFalse(self.output.exists())
        with self.assertRaisesRegex(ValueError, "reference varies"):
            self.extend("prior", "next", varied=True)
        self.assertFalse(self.output.exists())
