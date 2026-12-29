import json
from pathlib import Path
import tempfile
import unittest

from check_regressions import compare, inputs, outcome, record_difference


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

    def test_inventory_and_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ("test.rules", "test.pcap", "test.yaml"):
                (root / name).write_bytes(b"fixture")
            stamp = inputs(root, [])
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
