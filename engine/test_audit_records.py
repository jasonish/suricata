import json
from pathlib import Path
import tempfile
import unittest

from audit_records import compare


class RecordTests(unittest.TestCase):
    def compare_rows(self, a, b, with_fields=True):
        with tempfile.TemporaryDirectory() as folder:
            paths = [Path(folder) / name for name in ("reference", "rust")]
            for path, rows in zip(paths, (a, b)):
                if rows is not None:
                    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            return compare(*paths, with_fields)

    def test_log_messages_preserve_thread_order(self):
        def entry(thread, text):
            return {"event_type": "engine", "engine": {"thread_name": thread, "message": text}}

        start, finish = entry("reader", "open"), entry("reader", "close")
        other = entry("main", "ready")
        rows = [start, other, finish]
        self.assertEqual(self.compare_rows(rows, [other, start, finish])[0], {})
        self.assertEqual(self.compare_rows(rows, [finish, other, start])[0], {"engine_thread_order": True})

    def test_generated_ids_and_worker_interleaving(self):
        first = {"event_type": "flow", "flow_id": 33, "src_port": 11}
        second = {"event_type": "alert", "flow_id": 34, "pcap_cnt": 1}
        stats = {"event_type": "stats", "stats": {"uptime": 2}}
        rows = [dict(second, flow_id=99), {"src_port": 11, "flow_id": 88, "event_type": "flow"}]
        self.assertEqual(self.compare_rows([first, second, stats], rows), ({}, 2, 2))

    def test_relationship_and_sequence(self):
        alert = {"event_type": "alert", "flow_id": 6, "pcap_cnt": 2}
        close = {"event_type": "flow", "flow_id": 6}
        self.assertEqual(self.compare_rows([alert, close], [close, alert])[0], {"within_flow_order": True})
        self.assertEqual(self.compare_rows([alert, close], [alert, dict(close, flow_id=7)])[0],
                         {"relationships": True})

    def test_parent(self):
        first = {"event_type": "ftp", "flow_id": 1, "pcap_cnt": 2}
        second = {"event_type": "ftp", "flow_id": 2, "pcap_cnt": 3}
        child = {"event_type": "ftp_data", "flow_id": 3, "parent_id": 1}
        rows = [first, second, child]
        self.assertEqual(self.compare_rows(rows, [first, second, dict(child, parent_id=2)])[0],
                         {"relationships": True})
        self.assertEqual(self.compare_rows(rows, [dict(first, flow_id=9), second,
                                                  dict(child, parent_id=9)])[0], {})

    def test_linked_and_reused_order(self):
        children = [{"event_type": "ftp_data", "flow_id": i, "parent_id": 99, "pcap_cnt": i}
                    for i in (1, 2)]
        self.assertEqual(self.compare_rows(children, children[::-1])[0], {"linked_flow_order": True})
        siblings = [dict(row, flow_id=1) for row in children]
        self.assertEqual(self.compare_rows(siblings, siblings[::-1])[0], {"within_flow_order": True})
        ends = [{"event_type": "flow", "flow_id": 1, "src_port": i} for i in (10, 20)]
        self.assertEqual(self.compare_rows(ends, ends[::-1])[0], {"shared_id_order": True})

    def test_type_and_order_inside_record(self):
        a = {"event_type": "alert", "tx_id": 1, "files": [{"size": 0}, {"size": 100}]}
        b = dict(a, tx_id=True, files=list(reversed(a["files"])))
        diff, left, right = self.compare_rows([a], [b])
        self.assertEqual((left, right), (1, 1))
        self.assertEqual(diff, {"records": {"alert": [1, 1]}, "fields": ["alert.files[].size", "alert.tx_id"]})

    def test_association_between_fields_and_multiplicity(self):
        a = [{"event_type": "dns", "id": i, "tx_id": i} for i in (0, 1)]
        # Marginal distributions alone cannot detect a swapped tx_id.
        b = [dict(row, tx_id=1-row["id"]) for row in a]
        self.assertEqual(self.compare_rows(a, b)[0], {"records": {"dns": [2, 2]}, "fields": []})
        self.assertEqual(self.compare_rows(a, a + a, False)[0], {"records": {"dns": [0, 2]}})

    def test_absence_and_invalid_id(self):
        self.assertEqual(self.compare_rows([], None)[0], {"presence": [True, False]})
        with self.assertRaisesRegex(ValueError, "invalid flow_id"):
            self.compare_rows([{"event_type": "alert", "flow_id": True}], [])
