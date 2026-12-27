"""Check the service replay population independently of both binaries."""
from collections import Counter
import json
from pathlib import Path
import struct
import tempfile
import unittest

from check_swap import workload
import swap_applications


class SwapWorkload(unittest.TestCase):
    def test_interleaved_population(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            count = workload(root, batches=2, patterns=3, flows=600)
            data = (root / "input.pcap").read_bytes()
            self.assertEqual(len(data), 24 + count * 45)
            self.assertEqual(len((root / "rules").read_text().splitlines()), 3)
            clients = Counter()
            for i in range(count):
                start = 24 + 45 * i
                sec, usec = struct.unpack_from(">II", data, start)
                self.assertEqual((sec, usec), (100 + i // 600, 1 + i % 600))
                src, dst = struct.unpack_from(">HH", data, start + 36)
                if sec % 2:
                    src, dst = dst, src
                self.assertEqual(dst, 9000)
                clients[src] += 1
                self.assertEqual(data[start + 44], (sec - 100) % 8)
            self.assertEqual(len(clients), 600)
            self.assertEqual(set(clients.values()), {16})

    def test_reject_invalid_population_before_writing(self):
        for flows in (0, -200, 201, 11200):
            with self.assertRaises(ValueError):
                workload(None, batches=1, flows=flows)

class ApplicationWorkload(unittest.TestCase):
    def test_interleaving(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            packets = swap_applications.workload(root, 2, 6, 4)
            self.assertEqual(len((root / "rules").read_text().splitlines()), 6)
            data = (root / "input.pcap").read_bytes()
        self.assertEqual(packets, 32)
        self.assertEqual(struct.unpack_from(">I", data, 20)[0], 101)
        offset = 24
        payloads = []
        for i in range(packets):
            sec, usec, size, wire = struct.unpack_from(">IIII", data, offset)
            self.assertEqual((sec, usec, size), (1700000000, i, wire))
            offset += 16
            pkt = data[offset:offset + size]
            offset += size
            dns = i // 2 in (0, 1, 8, 9)
            self.assertEqual(pkt[0] >> 4, 6 if dns else 4)
            ports = struct.unpack_from(">HH", pkt, 40 if dns else 20)
            self.assertEqual(sorted(ports), [53, 30000 + i % 2] if dns else [80, 10000 + i % 2])
            if dns:
                self.assertEqual(struct.unpack_from(">H", pkt, 48)[0], 1 + i // 16)
            elif pkt[40:43] == b"GET":
                payloads.append(pkt[40:].split()[1])
        self.assertEqual(offset, len(data))
        self.assertEqual(payloads, [b"/items/0-0.txt", b"/items/1-0.txt", b"/items/0-1.txt", b"/items/1-1.txt"])

    def test_invalid_counts(self):
        for args in [(0, 3, 4), (1001, 3, 4), (1, 3, 3), (1, 3, 0), (1, 2, 2), (1, 3, 11002)]:
            with self.subTest(args=args), self.assertRaises(ValueError):
                swap_applications.workload(None, *args)

    def test_relationships(self):
        dns = dict(proto="UDP", src_port=30000, dest_port=53, flow_id=91)
        http = dict(proto="TCP", src_port=10000, dest_port=80, flow_id=92)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            count = swap_applications.workload(root, 1, 3, 2)
            size = (root / "input.pcap").stat().st_size - 24 - 16 * count
            result = root / "run"
            (result / "logs").mkdir(parents=True)
            rows = [
                dict(dns, event_type="alert", tx_id=0, alert=dict(signature_id=1)),
                dict(dns, event_type="dns", dns=dict(id=1, tx_id=0)),
                dict(dns, event_type="dns", dns=dict(id=1, tx_id=1)),
                dict(http, event_type="alert", tx_id=0, alert=dict(signature_id=2)),
                dict(http, event_type="alert", tx_id=0, alert=dict(signature_id=3)),
                dict(http, event_type="http", tx_id=0),
                dict(http, event_type="fileinfo", fileinfo=dict(size=1024, state="CLOSED", tx_id=0)),
                dict(dns, event_type="flow", flow=dict(pkts_toserver=1, pkts_toclient=1, tx_cnt=2)),
                dict(http, event_type="flow", flow=dict(pkts_toserver=6, pkts_toclient=3, tx_cnt=1)),
                dict(event_type="stats", stats=dict(decoder=dict(pkts=11, bytes=size), flow=dict(total=2),
                     detect=dict(alert=3), app_layer=dict(tx=dict(dns_udp=2, http=1)))),
            ]

            def inspect(events):
                (result / "logs/eve.json").write_text("".join(json.dumps(row) + "\n" for row in events))
                return swap_applications.inspect(result, dict(seconds=1), count, 2)

            metrics, comparison = inspect(rows)
            self.assertEqual((metrics["pps"], metrics["alerts"], metrics["lost_packets"]), (11, 3, 0))
            normalized = [dict(r, flow_id=r["flow_id"] + 50) for r in rows[:-1]]
            normalized[7], normalized[8] = normalized[8], normalized[7]
            self.assertEqual(inspect(normalized + rows[-1:])[1], comparison)
            with self.assertRaises(ValueError):
                inspect(rows[1:])
            for index, fields in [(2, dict(dns=dict(id=2, tx_id=1))), (4, dict(tx_id=1)),
                                  (5, dict(flow_id=91)), (6, dict(fileinfo=dict(state="CLOSED", size=12))),
                                  (8, dict(flow=dict(pkts_toserver=5, pkts_toclient=4, tx_cnt=1)))]:
                with self.subTest(index=index), self.assertRaises(ValueError):
                    inspect(rows[:index] + [dict(rows[index], **fields)] + rows[index + 1:])
