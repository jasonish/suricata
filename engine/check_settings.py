"""Compare settings with observable effects on validation, alerts and accounting."""
from collections import Counter
import csv
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile

from audit_records import compare
from check_flow_memory import CASE, prefix
from check_file_xff import fixture
from check_stats import counters as text_counters


def inventory(dump, out):
    """Require a reviewed entry for every distinct configuration leaf.

    Covers the paired build's active defaults, including empty options.
    A source/check mapping is a starting point for testing a subsystem.
    It does not assert that every possible setting is equivalent.
    """
    root = Path(__file__).parent
    index = {}
    with (root / "config-coverage.tsv").open(newline="") as stream:
        for row in csv.DictReader(stream, delimiter="\t"):
            key = row["path"]
            assert key not in index, key
            assert row["state"] in {"wired", "metadata", "partial", "inactive", "open"}, key
            for group in ("implementation", "checks"):
                for filename in row[group].split(","):
                    assert filename == "-" or (root / filename).is_file(), (key, filename)
            index[key] = row
    lines = [line.split(" = ", 1) for line in dump.splitlines()]
    parents = {name.rsplit(".", 1)[0] for name, _ in lines if "." in name}
    keys = {}
    with (out / "configuration-cases.tsv").open("w", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(["node", "default", *next(iter(index.values()))])
        for name, value in lines:
            key = re.sub(r"\.\d+(?=\.|$)", ".#", name)
            if name in parents:
                writer.writerow([name, value, key, "parent", "config.rs", "check_cli.py", "Ordered dump"])
                continue
            if key not in index:
                raise AssertionError(f"Unclassified release option {name} ({key})")
            writer.writerow([name, value, *index[key].values()])
            keys[key] = index[key]["state"]
    totals = Counter(keys.values())
    print(f"Classified {len(lines)} nodes and {len(keys)} distinct settings", dict(sorted(totals.items())))
    return index


def validation(binaries, root, rules):
    tests = {
        "default-packet-size": ("0 16 1514 2KiB 1.5kb", "4gb bad -1"),
        "max-pending-packets": ("1 9 10 010 0x20 bad", "0 -1 2147483649"),
        "mpm-algo": ("auto ac ac-bs ac-ks", "hs AC unknown"),
        "spm-algo": ("auto bm mm", "hs MM unknown"),
        "detect.sgh-mpm-context": ("auto single full", "SINGLE unknown"),
        "detect.sgh-mpm-caching": ("no yes unknown", ""),
        "detect.prefilter.default": ("auto mpm AUTO bad", ""),
        "detect.thresholds.hash-size": ("256 512 bad", "0 1 255 -1"),
        "detect.thresholds.memcap": ("0 2MiB 16MiB", "1 1KB 1MiB bad"),
        "detect.thresholds.cache.max-entries": ("256 257 4096 bad", "0 1 255 -1 1048577"),
        "stream.reassembly.toclient-chunk-size": ("0 1 1KiB 65535", "-1 64kb bad"),
        "stream.reassembly.toserver-chunk-size": ("1.5kb 2KiB", "bad"),
        "stream.reassembly.randomize-chunk-range": ("0 10 99", "100 101 bad"),
    }
    cases = [([f"{name}={value}"], code) for name, choices in tests.items()
             for code, values in enumerate(choices) for value in values.split()]
    cases.append((["stream.reassembly.randomize-chunk-size=no",
                   "stream.reassembly.randomize-chunk-range=100"], 0))
    for settings, expected in cases:
        args = ["-c", CASE / "suricata.yaml", "-l", root, "-T", "-S", rules]
        for setting in settings:
            args.extend(["--set", setting])
        for binary in binaries:
            result = subprocess.run([binary, *args], text=True, capture_output=True, timeout=20)
            assert result.returncode == expected, (binary, settings, result.returncode, result.stderr[-256:])
    return len(cases)


def replay(binary, root, rules, settings):
    with tempfile.TemporaryDirectory(dir=root) as out:
        cmd = [binary, "-c", CASE / "suricata.yaml", "-l", out, "-S", rules,
               "-k", "none", "--runmode=single", "-r", root / "input.pcap", "--no-random"]
        for setting in settings:
            cmd.extend(["--set", setting])
        status = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if status.returncode:
            assert status.returncode == 1, (cmd, status.stderr[-256:])
            return None
        events = list(map(json.loads, (Path(out) / "eve.json").read_text().splitlines()))
        ordered = [(e["pcap_cnt"], e["alert"]["signature_id"]) for e in events if e["event_type"] == "alert"]
        stats = [e["stats"]["detect"] for e in events if e["event_type"] == "stats"][-1]
        return ordered, stats["alert"], stats["alerts_suppressed"], stats["thresholds"]


def decode_anomalies(binaries, root):
    capture = Path("../../verify/master/tests/output-eve-anomaly-packethdr/anomaly.pcap")
    count = records = 0
    for decode in ("yes", "no", "1", "invalid", None):
        for header in ("yes", "no"):
            cfg = root / "anomaly.yaml"
            types = f", types: {{decode: {decode}}}" if decode else ""
            cfg.write_text("%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n"
                           f"      types:\n        - anomaly: {{packethdr: {header}{types}}}\n")
            paths = []
            for i, binary in enumerate(binaries):
                path = root / f"decode-{count}-{i}"
                path.mkdir()
                subprocess.run([binary, "-c", cfg, "-l", path, "-k", "none", "-r", capture,
                                "--disable-detection", "--no-random", "--runmode", "single"],
                               check=True, capture_output=True, timeout=20)
                paths.append(path / "eve.json")
            diff, _, _ = compare(*paths)
            assert not diff, (decode, header, diff)
            events = [json.loads(line) for line in paths[0].read_text().splitlines()]
            assert len(events) == (48 if decode in {"yes", "1"} else 0), (decode, len(events))
            for event in events:
                assert event["anomaly"]["type"] == "decode"
                assert ("packet" in event) == ("packet_info" in event) == (header == "yes")
            records += len(events)
            count += 1
    print(f"Matched {count} anomaly output settings and {records} complete decoder records")


def decoder_counters(binaries, root):
    capture = Path("../../verify/master/tests/output-eve-anomaly-packethdr/anomaly.pcap")
    default = "decoder.event"
    cases = [(None, None, default), ("", None, default), ("null", None, default), ("~", None, default),
             ("''", None, ""), ('""', None, ""), ("custom", "", ""), ("custom", "override", "override"),
             ("custom", None, "custom"), ("false", None, "false"), ("decoder.custom", None, "decoder.custom"),
             ("stats.events.", None, "stats.events."), ("nested.name.space", None, "nested.name.space")]
    baseline = None
    for n, (value, override, expected) in enumerate(cases):
        cfg = root / "prefix.yaml"
        cfg.write_text("%YAML 1.1\n---\nunix-command: {enabled: no}\noutputs:\n"
                       "  - stats: {enabled: yes, filename: stats.log}\n"
                       "  - eve-log: {enabled: yes, types: [stats]}\n"
                       + (f"stats:\n  decoder-events-prefix: {value}\n" if value is not None else ""))
        for i, binary in enumerate(binaries):
            out = root / f"prefix-{n}-{i}"
            out.mkdir()
            cmd = [binary, "-c", cfg, "-l", out, "-k", "none", "-r", capture,
                   "--disable-detection", "--no-random", "--runmode", "single"]
            if override is not None:
                cmd.extend(["--set", f"stats.decoder-events-prefix={override}"])
            subprocess.run(cmd, check=True, capture_output=True, timeout=20)
            # Flattening a dotted path can lose an empty leading object key.
            stats = json.loads((out / "eve.json").read_text().splitlines()[-1])["stats"]
            tree = stats
            if expected == "stats.events.":
                # A doubled dot is embedded in the field name.
                tree = {key.removeprefix("events.."): v for key, v in stats["stats"].items()}
            else:
                for key in expected.split("."):
                    tree = tree[key]
            if expected != default:
                assert "event" not in stats["decoder"], (binary, n)
            text = {k.removeprefix(expected + "."): count for (k, thread), count in
                    text_counters(out / "stats.log").items() if thread == "Total" and k.startswith(expected + ".")}
            if baseline is None:
                assert text["ipv4.trunc_pkt"] == tree["ipv4"]["trunc_pkt"] == 2
                baseline = tree, text
            assert (tree, text) == baseline, (binary, n)
    print(f"Matched {len(cases)} decoder counter prefixes in text and EVE")


def event_flags(binaries, root):
    capture = Path("../../verify/master/tests/output-eve-anomaly-packethdr/anomaly.pcap")
    cases = [("", True, False), ("null", True, False), ("''", False, False),
             ("invalid", False, False), ("enabled", False, False)]
    cases.extend((v, v in ("yes", "on", "true", "1"), v in ("yes", "on", "true", "1"))
                 for v in ("yes", "no", "on", "off", "true", "false", "1", "0"))
    for n, (value, decoder, stream) in enumerate(cases):
        cfg = root / "events.yaml"
        cfg.write_text("%YAML 1.1\n---\nunix-command: {enabled: no}\noutputs:\n"
                       "  - eve-log: {enabled: yes, types: [stats]}\n"
                       f"stats:\n  decoder-events: {value}\n  stream-events: {value}\n")
        trees = []
        for i, binary in enumerate(binaries):
            out = root / f"events-{n}-{i}"
            out.mkdir()
            args = [binary, "-c", cfg, "-l", out, "--runmode", "single", "--disable-detection"]
            # Check the warning without rendering colliding counter names.
            test = subprocess.run([*args, "-T", "--set", "stats.decoder-events-prefix=decoder"],
                                  capture_output=True, check=True, timeout=20)
            assert (b"ticket #2225" in test.stderr + test.stdout) == decoder, (binary, value)
            subprocess.run([*args, "-r", capture, "-k", "none", "--no-random"],
                           capture_output=True, check=True, timeout=20)
            stats = json.loads((out / "eve.json").read_text().splitlines()[-1])["stats"]
            tree = stats["decoder"].get("event"), stats.get("stream")
            assert tuple(map(bool, tree)) == (decoder, stream), (binary, value)
            trees.append(tree)
        assert trees[0] == trees[1], value
    print(f"Matched {len(cases)} decoder and stream event settings and prefix diagnostics")


def check(*binaries):
    with tempfile.TemporaryDirectory(dir="target", prefix="settings-") as tmp:
        root = Path(tmp).resolve()
        decode_anomalies(binaries, root)
        decoder_counters(binaries, root)
        event_flags(binaries, root)
        prefix(root / "input.pcap")
        rules = root / "test.rules"
        rules.write_text('alert udp any any -> any 9999 (content:"CACHE9"; sid:1;)\n')
        tested = validation(binaries, root, rules)
        runs = 0

        def pair(settings):
            nonlocal runs
            left, right = [replay(binary, root, rules, settings) for binary in binaries]
            if left != right:
                raise AssertionError((settings, [(result[1:], result[0][:5]) if result else None
                                                 for result in (left, right)]))
            runs += 1
            return left

        # The minimum pool size is enforced only after run mode startup.
        for pending in ("1", "9", "010"):
            assert pair([f"max-pending-packets={pending}"]) is None
        regular = pair(["max-pending-packets=10"])
        assert regular is not None and regular[0]
        for size in ("0", "16", "1514", "2KiB"):
            assert pair([f"default-packet-size={size}", "max-pending-packets=0x20"]) == regular

        base = ["detect.thresholds.hash-size=256"]
        minimum = pair(base)[3]["memuse"]
        assert pair([*base, f"detect.thresholds.memcap={minimum - 1}"]) is None
        for tracker in ("by_src", "by_dst"):
            rules.write_text(
                f'alert udp any any -> any 9999 (content:"CACHE9"; detection_filter:track {tracker}, '
                'count 1, seconds 60, unique_on src_port; sid:1;)\n'
                f'alert udp any any -> any 9999 (content:"CACHE9"; threshold:type both, track {tracker}, '
                'count 1, seconds 10; sid:2;)\n')
            for n in (0, 8191, 8192, 16384, 16777216):
                result = pair([*base, f"detect.thresholds.memcap={minimum + n}",
                               "detect.thresholds.cache.max-entries=257"])
                assert result and result[3]["bitmap_memuse"] == 8192 * min(
                    n // 8192, 200 if tracker == "by_src" else 1)
        # The cache holds at most N entries, independently of the number
        # of live trackers. Three rules share the table and have distinct keys.
        rules.write_text("".join(
            f'alert udp any any -> any 9999 (content:"CACHE9"; threshold:type limit, track by_src, '
            f'count 1, seconds 60; sid:{sid};)\n' for sid in range(1, 4)))
        for n in (256, 257, 512, 1024):
            assert pair([*base, f"detect.thresholds.cache.max-entries={n}"])[1] == 600
        assert pair(["thresholds.prealloc=0", "thresholds.hash-size=512"])[1] == 600
        # Force both packet port groups and literal indexes to be built.
        rules.write_text("".join(
            f'alert udp any any -> any {port} (content:"{value}"; nocase; sid:{sid};)\n'
            for sid, (port, value) in enumerate(
                ((port, v) for port in [9999, 8000] for v in ["cache9", *map(str, range(10, 22))]), 1)))
        for mpm in ("ac", "ac-ks"):
            for spm in ("mm", "bm"):
                for context in ("single", "full"):
                    assert pair([f"mpm-algo={mpm}", f"spm-algo={spm}", f"detect.sgh-mpm-context={context}",
                                 "detect.prefilter.default=auto"])[1] == 600
        rules.write_text("".join(
            f'alert udp any any -> any 9999 (ttl:{ttl}; sid:{ttl};)\n' for ttl in range(1, 256)))
        exhaustive = pair(["detect.prefilter.default=mpm"])
        assert exhaustive[1] == 600
        assert pair(["detect.prefilter.default=auto"]) == exhaustive
        assert pair(["detect.prefilter.default=AUTO"]) == exhaustive
        # Only the shared pattern context can nominate a UDP literal
        # through a TCP port group on this HTTP request buffer.
        fixture(root / "input.pcap", upload=True)
        rules.write_text("".join(
            f'alert {proto} any any -> any 80 (http.request_body; content:"example"; sid:{sid};)\n'
            for sid, proto in enumerate(("udp", "tcp"), 1)))
        for context, expected in [("single", [1, 2]), ("auto", [1, 2]), ("full", [2])]:
            result = pair([f"detect.sgh-mpm-context={context}"])
            assert [sid for _, sid in result[0]] == expected, result
        print(f"Matched {tested} matcher, stream and threshold settings and {runs} ordered replays with memory counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
