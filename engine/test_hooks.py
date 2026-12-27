"""Check when a flow manager expiry warrants an exact reference replay."""
import unittest

from check_hooks import async_expiry, compare_at_eof


class Expiry(unittest.TestCase):
    def test_only_unindexed_timeout_records_can_move(self):
        wire = {"flow_id": 1, "pkt_src": "wire/pcap", "pcap_cnt": 2}
        other = dict(wire, flow_id=2, pcap_cnt=7)
        timer = {"flow_id": 1, "pkt_src": "stream (flow timeout)", "timestamp": "09:10",
                 "flow": {"start": "09:01"}, "alert": {"signature_id": 1}}
        eof = dict(timer, pcap_cnt=10, timestamp="09:20")
        expected = [wire, other, eof]
        self.assertTrue(async_expiry([wire, timer, other], expected))
        self.assertFalse(async_expiry([wire, other, eof], expected))
        self.assertFalse(async_expiry([wire, other], expected))
        self.assertFalse(async_expiry([wire, timer, timer, other], expected))
        self.assertFalse(async_expiry([timer, wire, other], expected))
        self.assertFalse(async_expiry([other, wire, timer], expected))
        for change in (dict(pcap_cnt=6), dict(timestamp="09:00"), dict(timestamp="09:21"),
                       dict(alert={"signature_id": 2}), dict(flow_id=3)):
            self.assertFalse(async_expiry([wire, dict(timer, **change), other], expected))

    def test_mixed_expiry_preserves_indexed_clocks_and_connection_boundaries(self):
        early = {"flow_id": 1, "pkt_src": "stream (flow timeout)",
                 "timestamp": "09:10", "flow": {"start": "09:01"}}
        eof = dict(early, pcap_cnt=10, timestamp="09:20")
        other = dict(eof, flow_id=2)
        final = [eof, other]
        self.assertTrue(async_expiry([early, other], final))
        self.assertTrue(async_expiry([eof, dict(early, flow_id=2)], final))
        self.assertFalse(async_expiry([early, dict(other, pcap_cnt=9)], final))
        self.assertFalse(async_expiry([early, dict(other, timestamp="09:11")], final))
        self.assertFalse(async_expiry([early, eof], [eof, eof]))
        self.assertFalse(async_expiry([early, dict(early, timestamp="09:12")], [eof, eof]))

    def test_repeated_expiry_requires_an_exact_final_sequence(self):
        timer = {"flow_id": 1, "pkt_src": "stream (flow timeout)", "timestamp": "09:10",
                 "flow": {"start": "09:01"}, "alert": {"signature_id": 1}}
        wire = {"flow_id": 2, "pkt_src": "wire/pcap", "pcap_cnt": 2}
        early = [timer, wire]
        later = [wire, dict(timer, timestamp="09:12")]
        final = [wire, dict(timer, pcap_cnt=3, timestamp="09:20")]
        self.assertEqual(compare_at_eof("test", early, lambda i: [later, final][i-1]), final)
        self.assertEqual(compare_at_eof("test", final, lambda _: self.fail()), final)
        with self.assertRaises(SystemExit):
            compare_at_eof("test", early, lambda _: later)
        with self.assertRaises(SystemExit):
            compare_at_eof("test", early, lambda i:
                           [dict(wire, flow_id=9), timer] if i == 1 else final)
        with self.assertRaises(SystemExit):
            compare_at_eof("test", early, lambda _: [dict(wire, pcap_cnt=1), final[1]])
