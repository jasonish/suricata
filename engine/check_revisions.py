"""Compare load counts, revision selection, rules.json and replay across files."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from check_packet_rules import check_declarations, signature


CAPTURE = (Path(__file__).resolve().parents[3] /
           "verify/master/tests/http-sticky-server/http-sticky-server.pcap")
SUMMARY = re.compile(r"(\d+) rule files processed\. (\d+) rules successfully loaded, "
                     r"(\d+) rules failed, (\d+) rules skipped")


def write_rules(root, label, declarations):
    path = root / (label + ".rules")
    path.write_text("".join(
        f'alert tcp any any -> any any (msg:"{label}-{i}"; sid:{sid}; gid:{gid}; rev:{rev};)\n'
        for i, (sid, gid, rev) in enumerate(declarations)))
    return path


def load(binary, root, options, extra):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        out = Path(tmp)
        cmd = [binary, "-vv", "-c", root / "config.yaml", "-l", out, *options]
        if extra:
            cmd.extend(["-s", extra])
        replay = "-T" not in options and "--engine-analysis" not in options
        if replay:
            cmd.extend(["--runmode", "single", "-k", "none", "-r", CAPTURE])
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        log = (out / "suricata.log").read_text()
        summary = SUMMARY.search(log)
        assert summary and proc.returncode in (0, 1), (binary, options, proc.stderr)
        alerts = []
        if replay and proc.returncode == 0:
            # Compare first appearances and subsequent references to each flow
            # without assuming that the two allocators choose the same ID.
            owners = {}
            with (out / "eve.json").open() as events:
                for event in map(json.loads, events):
                    if event["event_type"] != "alert":
                        continue
                    alert = event["alert"]
                    owner = owners.setdefault(event["flow_id"], len(owners))
                    alerts.append((event.get("pcap_cnt"), owner, event["direction"],
                                   alert["gid"], alert["signature_id"], alert["rev"],
                                   alert["signature"], alert["action"]))
            assert alerts, (binary, options)
        report = []
        if "--engine-analysis" in options and proc.returncode == 0:
            with (out / "rules.json").open() as rules:
                report = [row["raw"] for row in map(json.loads, rules)]
            assert report, (binary, options)
        return (proc.returncode, summary.groups(), log.count("Duplicate signature"),
                log.count("Signature with newer revision"), report, alerts)


def options():
    for key in ["sid", "gid", "rev", "priority"]:
        for value in ["0", "1", "-1", "+3", "123x", "1 2", "0x10", "4294967296",
                      " 3 ", f"1; {key}:2", '"1"', "0" * 22 + "5", "0" * 23 + "5"]:
            option = f"{key}:{value};"
            yield (f"alert tcp any any -> any any ({option})\n" if key == "sid"
                   else signature("tcp", option))
    for value in ['"foo"; msg:"bar"', '""; msg:"bar"', '"a"b"', '"a)"', '"a")"']:
        yield signature("tcp", f"msg:{value};")


def fields(binary, root, path):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        result = subprocess.run([binary, "-c", "engine/suricata.yaml", "-l", tmp, "-S", path,
                                 "--init-errors-fatal", "-r", CAPTURE, "--runmode", "single", "-k", "none"],
                                capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, (binary, result.stderr)
        with (Path(tmp) / "eve.json").open() as events:
            return [(e.get("pcap_cnt"), a["signature_id"], a["gid"], a["rev"], a["severity"], a["signature"])
                    for e in map(json.loads, events) if (a := e.get("alert"))]


def check_fields(reference, native, root):
    count = check_declarations(reference, native, root, options)
    path = root / "fields.rules"
    path.write_text('''alert tcp any any -> any any (msg:"TEST")"; sid:120x; rev:12more; gid:5 6; priority:2; priority:5;)
alert tcp any any -> any any (msg:"mixed"; sid:+12; rev:+14; gid:0; priority:4294967296;)
alert tcp any any -> any any (msg:"high"; sid:14; rev:7; gid:0x10; priority:4294967295;)
alert tcp any any -> any any (msg:"large"; sid:15; rev:10; gid:1; priority:2147483648;)
''')
    before, after = [fields(binary, root, path) for binary in (reference, native)]
    assert before == after and len({row[1] for row in before}) == 4, (before[:6], after[:6])
    print(f"Matched {count} metadata declarations and {len(before)} ordered alerts")


def check(reference, native):
    comparisons = 0
    cases = [
        ([(1, 1, 1)], [(1, 1, 1)]),
        ([(1, 1, 1)], [(1, 1, 2)]),
        ([(1, 1, 2), (1, 1, 1)], []),
        ([(1, 1, 1), (1, 2, 1)], []),
        ([(1, 2, 1), (1, 1, 1)], []),
        ([(1, 1, 1), (1, 1, 3)], [(1, 1, 2), (1, 1, 4)]),
    ]
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        check_fields(reference, native, root)
        for initial, more in cases:
            rules = write_rules(root, "first", initial)
            (root / "config.yaml").write_text(Path("engine/suricata.yaml").read_text() +
                                              "\nrule-files:\n  - " + json.dumps(str(rules)) + "\n")
            extra = write_rules(root, "extra", more) if more else None
            for options in ([], ["-T"], ["--init-errors-fatal"], ["--engine-analysis"]):
                expected, actual = [load(binary, root, options, extra) for binary in (reference, native)]
                assert expected[:-1] == actual[:-1], (initial, more, options, expected[:-1], actual[:-1])
                assert expected[-1] == actual[-1], (initial, more, options, len(expected[-1]), len(actual[-1]))
                comparisons += 1
    print(f"Matched {comparisons} signature revision and generator comparisons")


if __name__ == "__main__":
    check(*sys.argv[1:])
