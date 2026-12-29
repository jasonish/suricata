"""Keep multi-year replay comparisons strict about whole outcomes."""
from contextlib import redirect_stdout
from datetime import datetime
from io import StringIO
from pathlib import Path
import struct
import tempfile
import unittest

from check_frames import capture_times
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

    def test_timeout_clock_must_belong_to_the_capture_and_the_complete_sample(self):
        early = "2020-07-14T08:35:41.559858-0600"
        with tempfile.TemporaryDirectory() as folder:
            capture = Path(folder) / "clocks.pcap"
            header = struct.pack("<IHHiiii", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
            when = datetime.fromisoformat(early)
            packet = struct.pack("<IIII", int(when.timestamp()), when.microsecond, 1, 1) + b"x"
            capture.write_bytes(header + packet + packet)
            self.assertEqual(capture_times(capture), {1: when, 2: when})
            clocks = set(capture_times(capture).values())
        sample = run(0)
        sample[1][0][-1]["timestamp"] = early
        with redirect_stdout(StringIO()):
            check_retirement("case", [run(), sample, run()], sample, run(), clocks)
            with self.assertRaises(AssertionError):
                check_retirement("case", [run(), sample, run()], run(0), run(), clocks)
        self.assertEqual(sample[1][0][-1]["timestamp"], early)
        clocks.add(datetime.fromisoformat("2020-07-14T08:35:41.561897-0600"))
        for when, reason in ((early, "shutdown"), ("2020-07-14T08:35:41.559859-0600", "timeout"),
                             ("2020-07-14T14:35:41.559858+0000", "timeout"),
                             ("2020-07-14T08:35:41.559858-06:00", "timeout"),
                             ("2020-07-14T08:35:41.561897-0600", "timeout")):
            other = run()
            other[1][0][-1]["timestamp"] = when
            other[1][0][-1]["flow"]["reason"] = reason
            with self.subTest(when=when, reason=reason), self.assertRaises(AssertionError):
                check_retirement("case", [run(), other, run()], run(), run(), clocks)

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
