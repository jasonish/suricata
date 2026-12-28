import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import audit_windows
from replay_corpus import window_config


class WindowAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.profiles = (self.root / "passive", self.root / "inline")
        for ips, root in enumerate(self.profiles):
            root.mkdir()
            (root / "survey.txt").write_text(f"{self.root}\n")
            (root / "inputs.json").write_text('[{"input":"sample.pcap"}]')
            (root / "profile.json").write_text(json.dumps({"applications": True, "simulate_ips": bool(ips)}))
            case = root / "0"
            case.mkdir()
            (case / "status.json").write_text('{"reference":0,"rust":0}')
            for side in ("reference", "rust"):
                (case / side).mkdir()
                self.stats(case / side, int(ips and side == "rust"))

    @staticmethod
    def stats(folder, segments):
        event = {"event_type": "stats", "stats": {"decoder": {"pkts": 5}, "tcp": {"segment_from_pool": segments}}}
        (folder / "eve.json").write_text(json.dumps(event) + "\n")

    def test_union_of_both_builds_and_modes_with_exclusive_limit(self):
        self.assertEqual(audit_windows.select(*self.profiles, 6), (self.root, [(0, {"input": "sample.pcap"})]))
        self.assertEqual(audit_windows.select(*self.profiles, 5)[1], [])

    def test_inventory_and_profile_validation(self):
        with self.assertRaisesRegex(ValueError, "simulate_ips"):
            audit_windows.select(*reversed(self.profiles), 6)
        (self.profiles[1] / "inputs.json").write_text("[]")
        with self.assertRaisesRegex(ValueError, "inventory"):
            audit_windows.select(*self.profiles, 6)

    def test_incomplete_source_run(self):
        (self.profiles[0] / "0/reference/eve.json").write_text("")
        with self.assertRaisesRegex(ValueError, "missing final"):
            audit_windows.select(*self.profiles, 6)
        (self.profiles[0] / "0/status.json").write_text('{"reference":1,"rust":0}')
        with self.assertRaisesRegex(ValueError, "failed"):
            audit_windows.select(*self.profiles, 6)

    def test_both_builds_rejected_empty_capture(self):
        for profile in self.profiles:
            (profile / "0/status.json").write_text('{"reference":1,"rust":1}')
        (self.root / "sample.pcap").write_bytes(bytes.fromhex("d4c3b2a102000400") + bytes(16))
        self.assertEqual(audit_windows.select(*self.profiles, 6)[1], [])

    def test_pair_retains_counter_differences_and_replay_errors(self):
        job = (0, self.root / "sample.pcap", 8, True)
        binaries = {"reference": "left", "rust": "right"}

        def replay(binary, config, path, out, **kwargs):
            self.assertEqual(config, self.root / "8.yaml")
            self.assertEqual(kwargs, {"simulate_ips": True, "rules": None})
            out.mkdir()
            self.stats(out, int(binary == "right"))
            return 0

        with patch.object(audit_windows, "replay", side_effect=replay):
            row = audit_windows.pair(job, binaries, self.root, None)
        self.assertEqual(row["counters"], {"tcp.segment_from_pool": [0, 1]})
        self.assertEqual(row["records"], [0, 0])
        self.assertEqual(row["changes"], {})
        with patch.object(audit_windows, "replay", side_effect=[0, "timeout"]):
            row = audit_windows.pair(job, binaries, self.root, None)
        self.assertEqual(row["error"], {"rust": "timeout"})
        with patch.object(audit_windows, "replay", return_value=0):
            row = audit_windows.pair(job, binaries, self.root, None)
        self.assertEqual(row["error"], "missing final statistics")

    def test_pressure_and_preallocation_profiles(self):
        self.assertNotIn("segment-prealloc", window_config("default"))
        self.assertNotIn("memcap:", window_config("auto"))
        self.assertIn("segment-prealloc: 0", window_config("auto"))
        self.assertIn("memcap: 8kb", window_config("8kb"))
        for proto in ("udp", "icmp", "default"):
            self.assertNotIn(f"  {proto}: {{new:", window_config("8kb"))
            self.assertIn(f"  {proto}: {{new:", window_config("8kb", retain_non_tcp=True))

    def test_hold_flows_keeps_caps_and_extends_all_timeouts(self):
        original = window_config("4kb", retain_non_tcp=True)
        self.assertEqual(original.count("86400"), 9)
        held = window_config("4kb", hold_flows=True)
        self.assertEqual(held.count("1261440000"), 16)
        self.assertNotIn("86400", held)
        self.assertEqual(held.split("stream:")[-1], original.split("stream:")[-1])
