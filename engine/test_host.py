"""Protect event links and capture-time bits in the embedding comparison."""
import json
from pathlib import Path
import tempfile
import unittest

from check_host import command_output, flow_labels


class HostEvents(unittest.TestCase):
    def render(self, first, second, parent=None, time=9, extra=False):
        flow = (time << 32) | first
        child = (11 << 32) | second
        records = [
            dict(event_type="alert", flow_id=flow),
            dict(event_type="alert", flow_id=child, parent_id=flow if parent is None else parent),
            dict(event_type="flow", flow_id=flow, detail=extra),
            dict(event_type="flow", flow_id=child),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "eve.json"
            path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records))
            return command_output(path)

    def test_hashes_preserve_parent_and_repeated_flow_associations(self):
        self.assertEqual(self.render(41, 42), self.render(9, 8))
        self.assertNotEqual(self.render(41, 42), self.render(9, 8, parent=(9 << 32) | 8))
        self.assertNotEqual(self.render(41, 42), self.render(9, 9))

    def test_preserve_capture_bits_and_all_other_fields(self):
        expected = self.render(41, 42)
        self.assertNotEqual(expected, self.render(41, 42, time=10))
        self.assertNotEqual(expected, self.render(41, 42, extra=True))

    def test_invalid_identifiers(self):
        for value in (1 << 51, -1, True, None, "17"):
            with self.assertRaises(AssertionError):
                dict(flow_labels({"flow_id": value}, {}))
