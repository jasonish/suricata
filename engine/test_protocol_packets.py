"""Keep multi-year replay comparisons strict about whole outcomes."""
from contextlib import redirect_stdout
from io import StringIO
import unittest

from check_protocol_packets import check_retirement


def run(*timed_out):
    wire, by_id = [], {}
    for ident in range(2):
        alert = {"flow_id": ident, "event_type": "alert", "pcap_cnt": ident + 1}
        flow = {"end": "2015-03-31T11:41:40.543195-0600",
                "reason": "timeout" if ident in timed_out else "shutdown"}
        wire.append(alert)
        by_id[ident] = [alert, {"event_type": "flow", "flow": flow, "flow_id": ident,
                               "timestamp": "2020-07-14T08:35:41.561896-0600"}]
    return wire, by_id, 2, 2, 0


class TestRetirement(unittest.TestCase):
    def test_reports_exact_sample_indices_without_changing_rows(self):
        samples, candidate = [run(0), run(), run(0)], run()
        log = StringIO()
        with redirect_stdout(log):
            check_retirement("case", samples, candidate, run())
        self.assertIn("matches [1] of 3", log.getvalue())
        self.assertEqual(samples, [run(0), run(), run(0)])
        self.assertEqual(candidate, run())

    def test_cannot_mix_independent_samples(self):
        with redirect_stdout(StringIO()), self.assertRaises(AssertionError):
            check_retirement("case", [run(0), run(1), run()], run(0, 1), run())

    def test_no_other_reference_variation(self):
        for field, value in (("reason", "forced"), ("alerted", False),
                             ("end", "2020-07-14T08:35:41.561895-0600")):
            changed = run(0)
            changed[1][0][-1]["flow"][field] = value
            with self.subTest(field=field), self.assertRaises(AssertionError):
                check_retirement("case", [run(), changed, run()], run(), run())

    def test_control_requires_shutdown_and_ordered_alerts(self):
        reordered = run()
        reordered[0].reverse()
        for changed in (run(1), reordered):
            with self.assertRaises(AssertionError):
                check_retirement("case", [run()] * 3, run(), changed)
