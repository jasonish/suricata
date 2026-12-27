from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from bench_etopen import compare, compare_packets
from check_etopen import normalized


class ReplayComparison(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "traffic.pcap"
        self.source.touch()
        self.counters = (10, 20, 2000, {"accepted": 19, "blocked": 1})
        alert = {"pcap_filename": str(self.source), "pcap_cnt": 5, "flow_id": (7 << 32) | 1,
                 "timestamp": "2026-01-01T00:00:00.000001+0000", "proto": "TCP",
                 "src_ip": "192.0.2.1", "dest_ip": "192.0.2.2", "flow": {"start": "start"},
                 "alert": {"signature_id": 1, "action": "allowed"}}
        self.rows = [alert, {**deepcopy(alert), "pcap_cnt": 6, "flow_id": 2, "parent_id": alert["flow_id"]},
                     {**deepcopy(alert), "pcap_cnt": 10, "pkt_src": "stream (flow timeout)"}]
        self.reference, self.time = self.prepare(self.rows)

    def prepare(self, rows):
        wire, timers, time = normalized(deepcopy(rows), self.source, self.counters[1])
        return (self.counters, wire, timers), time

    def test_only_timer_coordinates_and_tuple_labels_can_vary(self):
        rows = deepcopy(self.rows)
        rows[-1].update(timestamp="2026-01-01T00:00:02.000002+0000", pcap_cnt=14)
        for row in rows:
            for key in ("flow_id", "parent_id"):
                if key in row:
                    row[key] += 42
        candidate, time = self.prepare([rows[0], rows[-1], rows[1]])
        compare(self.reference, candidate)
        self.assertNotEqual(self.time, time)

    def test_wire_order_position_and_flow_links(self):
        for pos, changes in [(0, {"pcap_cnt": 7}), (0, {"extra": None}),
                             (1, {"parent_id": 2}), (2, {"flow_id": (7 << 32) | 2}),
                             (2, {"flow_id": (8 << 32) | 1})]:
            with self.subTest(pos=pos, keys=changes.keys()):
                rows = deepcopy(self.rows)
                rows[pos].update(changes)
                with self.assertRaisesRegex(ValueError, "alerts differ at index"):
                    compare(self.reference, self.prepare(rows)[0])
        with self.assertRaisesRegex(ValueError, "packet alerts"):
            compare(self.reference, self.prepare(self.rows[::-1])[0])
        with self.assertRaisesRegex(ValueError, "timeout alerts differ in count"):
            compare(self.reference, self.prepare(self.rows[:2])[0])

    def test_packet_records_are_ordered_across_types_and_preserve_links(self):
        rows = [
            {"event_type": "dns", "pcap_cnt": 1, "flow_id": 9, "dns": {"tx_id": 2}},
            {"event_type": "alert", "pcap_cnt": 1, "flow_id": 9},
            {"event_type": "fileinfo", "pcap_cnt": 3, "flow_id": 10, "parent_id": 9},
        ]
        expected = [json.dumps(r) for r in rows]
        other = [dict(r, flow_id=r["flow_id"]+10) for r in rows]
        other[-1]["parent_id"] = 19
        extra = [{"event_type": "stats"}, {"event_type": "flow", "flow_id": 33},
                 {"event_type": "alert", "pcap_cnt": 5, "pkt_src": "stream (flow timeout)"}]
        self.assertEqual(compare_packets(expected, map(json.dumps, extra + other)), 3)
        for pos, change in [(0, {"dns": {"tx_id": 3}}), (0, {"pcap_cnt": 2}),
                            (1, {"flow_id": 12}), (2, {"parent_id": 20}),
                            (2, {"flow_id": (1 << 32) + 20})]:
            modified = deepcopy(other)
            modified[pos].update(change)
            with self.assertRaisesRegex(ValueError, f"index {pos}"):
                compare_packets(expected, map(json.dumps, modified))
        with self.assertRaisesRegex(ValueError, "count differs"):
            compare_packets(expected, expected[:-1])
        with self.assertRaisesRegex(ValueError, "index 0"):
            compare_packets(expected, reversed(expected))

    def test_verdict_and_counts(self):
        for index, value in enumerate((9, 19, 1999, {"accepted": 20, "blocked": 0})):
            counters = list(self.counters)
            counters[index] = value
            with self.assertRaisesRegex(ValueError, "counters differ"):
                compare(self.reference, (tuple(counters), *self.reference[1:]))
        changed = deepcopy(self.reference)
        changed[2][0]["alert"]["action"] = "blocked"
        with self.assertRaisesRegex(ValueError, "timeout alerts"):
            compare(self.reference, changed)
