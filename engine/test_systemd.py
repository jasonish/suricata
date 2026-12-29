import json
import unittest

from check_systemd import check, compare


def transcript():
    lines = ["GUEST BEGIN test"]
    for pid, stage in enumerate(("reference", "native", "rollback"), 10):
        stats = 'REPLY {"return":"OK","message":[{"id":0,"rules_loaded":1,"rules_failed":0,"rules_skipped":0}]}'
        clock = 'CLOCK {"message":[{"id":0,"last_reload":"2026-12-29T01:00:00.000000+0000"}],"return":"OK"}'
        lines.extend([f"RUN {stage}", f"ACTIVE {pid}", stats, clock, "RELOAD requested",
                      clock.replace("01:00:00", "01:00:01"), f"RELOADED {pid}", stats, f"STOPPED {pid}"])
        for flow, start in [(1, 1), (2, 17)]:
            for i in range(8):
                lines.append("EVE " + json.dumps({"flow_id": flow, "event_type": "alert", "pcap_cnt": start + i,
                                                  "alert": {"signature_id": flow}}))
            lines.append("EVE " + json.dumps({"flow_id": flow, "event_type": "flow", "reason": "shutdown"}))
        lines.extend(f"FAST alert {i}" for i in range(16))
        lines.extend(["decoder.pkts | Total | 24", "decoder.bytes | Total | 704", "detect.alert | Total | 16"])
    lines.append("GUEST PASSED")
    return lines


class SystemdTests(unittest.TestCase):
    def test_distinct_pids_and_interleaving(self):
        lines = transcript()
        i = lines.index("STOPPED 11") + 1
        lines[i:i + 18] = lines[i + 9:i + 18] + lines[i:i + 9]
        compare(check(lines))

    def test_reject_incomplete_or_inconsistent_service(self):
        data = "\n".join(transcript())
        for original, changed in [
                ("GUEST PASSED", "GUEST FAILED"), ("RUN rollback", "RUN native"),
                ("RELOADED 11", "RELOADED 12"), ("STOPPED 10", ""), ('"rules_loaded":1', '"rules_loaded":0'),
                ("01:00:01", "01:00:00"), ("01:00:01", "00:00:00"), ("Total | 704", "Total | 708"),
                ('"signature_id": 2', '"signature_id": 1'), ('"flow_id": 2', '"flow_id": 1'),
                ('"pcap_cnt": 18', '"pcap_cnt": 17'), ("FAST alert 2", ""), ("FAST alert 4", "FAST alert 5"),
                ("shutdown", "timeout")]:
            with self.subTest(original=original, changed=changed):
                altered = data.replace(original, changed, 1)
                self.assertNotEqual(data, altered)
                with self.assertRaises(ValueError):
                    compare(check(altered.splitlines()))

    def test_native_difference_even_when_rollback_matches(self):
        lines = transcript()
        i = lines.index("STOPPED 11") + 1
        lines[i], lines[i + 1] = lines[i + 1], lines[i]
        with self.assertRaisesRegex(ValueError, "native: flows differ"):
            compare(check(lines))
