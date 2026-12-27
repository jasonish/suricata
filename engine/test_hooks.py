"""Check when a flow manager expiry warrants an exact reference replay."""
import unittest

from check_hooks import async_expiry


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
