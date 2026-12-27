import json
from pathlib import Path
import tempfile
import unittest

from audit_variation import audit, project, recorded_banner


class VariationTests(unittest.TestCase):
    def test_build_stamp_requires_matching_revision_and_version(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            banner = "This is Suricata version 9.0.0-dev (1234567890 2026-12-27)"
            path = root / "versions.txt"
            path.write_text("Linux\nrustc\n" + "1234567890" * 4 + "\nsv\n" + banner + "\n")
            verified = recorded_banner(root)
            self.assertEqual(verified, (banner, "This is Suricata version 9.0.0-dev"))

            def message(value):
                row = dict(event_type="engine", engine=dict(module="suricata", message=value))
                project(row, root, verified)
                return row["engine"]["message"]

            self.assertNotEqual(message(banner + " running in USER mode"),
                                message(banner + " running in SYSTEM mode"))
            self.assertEqual(message(banner + " running in USER mode")["recorded_build"], verified[1])
            for bad in (banner + " extra", banner.replace("9.0", "8.0"),
                        banner.replace("1234", "abcd"), banner.replace("12-27", "02-29")):
                full = bad + " running in USER mode"
                self.assertEqual(message(full), full)
            path.write_text(path.read_text().replace("1234567890" * 4, "a" * 40))
            self.assertIsNone(recorded_banner(root))

    def test_clock_scope(self):
        for kind, source, varies in (
                ("flow", None, True), ("netflow", None, True), ("engine", None, True),
                ("http", "stream (flow timeout)", True), ("alert", "wire/pcap", False),
                ("fileinfo", "stream (detect/log)", False), ("tls", None, False)):
            with self.subTest(kind=kind):
                clock = "2026-12-26T00:00:00.000007-0600"
                row = dict(event_type=kind, timestamp=clock, pkt_src=source,
                           flow=dict(start=clock, reason="shutdown"), pcap_cnt=1)
                project(row, Path("/one"))
                self.assertEqual(row["timestamp"], {"clock_zone": "-0600"} if varies else clock)
                self.assertEqual(row["flow"], {"start": clock, "reason": "shutdown"})
                self.assertEqual(row["pcap_cnt"], 1)
        for clock in (None, 123, "invalid", "2026-02-30T00:00:00.000000+0000"):
            row = dict(event_type="flow", timestamp=clock)
            project(row, Path("/one"))
            self.assertEqual(row["timestamp"], clock)

    def test_only_staged_inputs_and_ike_payload_lists(self):
        for name in ("/one/tests-other/a.pcap", "/two/tests/a.pcap", "tests/a.pcap"):
            row = dict(event_type="alert", pcap_filename=name, ike={"payload": [2, 1]})
            project(row, Path("/one"))
            self.assertEqual(row["pcap_filename"], name)
            self.assertEqual(row["ike"]["payload"], [2, 1])
        row = dict(event_type="ike", pcap_filename="/one/tests/b/../a.pcap",
                   ike={"payload": ["z", "a", "z"], "other": ["z", "a"]})
        project(row, Path("/one"))
        self.assertEqual(row["pcap_filename"], {"survey_input": "b/../a.pcap"})
        self.assertEqual(row["ike"], {"payload": ["a", "z", "z"], "other": ["z", "a"]})

    def test_engine_clock_and_directory_scope(self):
        def projected(module, msg):
            event = dict(event_type="engine", engine=dict(module=module, message=msg))
            project(event, Path("/one"))
            return event["engine"]["message"]
        self.assertEqual(projected("suricata", "time elapsed 0.121s"),
                         projected("suricata", "time elapsed 10.012s"))
        for msg in ("time elapsed 1.23s", "time elapsed 1.012s!", "117 flows processed"):
            self.assertEqual(projected("suricata", msg), msg)
        self.assertEqual(projected("detect", "time elapsed 0.121s"), "time elapsed 0.121s")
        msg = 'could not open: "/one/run/../run/classes": No such file or directory'
        self.assertEqual(projected("classification-config", msg),
                         {"diagnostic": 'could not open: "',
                          "survey_run": '../run/classes": No such file or directory'})
        for other in ("reference-config", "detect"):
            self.assertEqual(projected(other, msg), msg)
        path = 'Error opening file: "/one/run2/refs": Permission denied'
        self.assertEqual(projected("reference-config", path), path)
        proper = path.replace("run2", "run")
        self.assertEqual(projected("reference-config", proper)["survey_run"], 'refs": Permission denied')

    def test_staged_paths_are_limited_to_known_filename_fields(self):
        def projected(module, msg):
            event = dict(event_type="engine", engine=dict(module=module, message=msg))
            project(event, Path("/one"))
            return event["engine"]["message"]

        for module, start, tail in [
                ("pcap", 'Found "', 'tests/a//../b" at 123'),
                ("detect", 'error parsing signature "alert" from file ', "tests/s/rules at line 3"),
                ("log-pcap", "Using log dir ", "2/s/output"),
                ("log-pcap", "Initializing PCAP ring buffer for ", "5/s/output/log.%n.")]:
            msg = start + "/one/" + tail
            self.assertEqual(projected(module, msg), {"diagnostic": start, "survey_path": tail})
            self.assertEqual(projected("other", msg), msg)
            self.assertEqual(projected(module, "x" + msg), "x" + msg)
        for module, msg in [("detect", 'error parsing signature "/one/tests/a" from file b'),
                            ("log-pcap", "Using log dir /one/0/s/output2"),
                            ("pcap", "Starting file run for /one/tests2/input.pcap")]:
            self.assertEqual(projected(module, msg), msg)

    def test_projected_records_still_validate_associations(self):
        with tempfile.TemporaryDirectory() as base:
            roots = [Path(base) / n for n in ("one", "two")]
            for i, root in enumerate(roots):
                root.mkdir()
                (root / "versions.txt").write_text("os\nrustc\nbuild\nsv\n")
                (root / "results.tsv").write_text("test\tstatus\n/a\tpassed\n/b\tpassed\n")
                (root / "batches.tsv").write_text("test\tbatch\n/a\t0\n/b\t0\n")
                for case in ("a", "b"):
                    directory = root / "0" / case / "output"
                    directory.mkdir(parents=True)
                    records = [dict(event_type="flow", flow_id=k, src_port=k) for k in (1, 2)]
                    records.append(dict(event_type="alert", flow_id=1 + i * (case == "b"),
                                        pcap_filename=str(root / "tests" / case / "p.pcap")))
                    (directory / "eve.json").write_text("".join(json.dumps(r) + "\n" for r in records))
            report = audit(*roots)
            self.assertEqual(report["records"], [6, 6])
            self.assertEqual(set(report["differences"]), {"/a", "/b"})
            self.assertEqual(report["residual"], {"/b": {"relationships": True}})


if __name__ == "__main__":
    unittest.main()
