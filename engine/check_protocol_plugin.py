"""Load an external protocol, inspect its sticky buffer and compare its transactions."""
import json
from pathlib import Path
import struct
import subprocess
import sys

from check_host import flow_labels
from check_protocol import write_stream


def fixture(path):
    frames = [(0, 2, b""), (1, 18, b""), (0, 16, b"")]
    for direction, data in [(0, b"1"), (0, b"2:Hello"), (0, b" World!5:Hello"),
                            (1, b"3:By"), (1, b"e3:Bye")]:
        frames.extend([(direction, 24, data), (1 - direction, 16, b"")])
    frames.extend([(0, 17, b""), (1, 17, b""), (0, 16, b"")])
    with path.open("wb") as stream:
        stream.write(struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 1500, 101))
        write_stream(stream, 1, 7001, frames)
        write_stream(stream, 2, 7002, frames)


def check(lib, out, binary=None):
    out.mkdir()
    binary = binary or lib / "suricata"
    native = Path("../../verify/master/tests/app-layer-template")
    plugin = Path("examples/plugins/altemplate")
    module = lib / "libsuricata_altemplate.so"
    load = ["--plugin", module]
    external = [*load, "-c", plugin / "altemplate.yaml", "-S", plugin / "altemplate.rules"]
    builtin = ["-c", native / "suricata.yaml", "-S", native / "test.rules"]

    def run(label, args, ok=True):
        folder = out / label
        folder.mkdir()
        result = subprocess.run([binary, "-l", folder, "--init-errors-fatal", "-k", "none", *args],
                                capture_output=True, text=True, timeout=15)
        (folder / "log").write_text(result.stdout + result.stderr)
        assert result.returncode == (0 if ok else 1), (label, result.stderr)
        path = folder / "eve.json"
        return result.stdout, [json.loads(s) for s in path.read_text().splitlines()] if path.exists() else []

    for listing in ("--list-rule-protos", "--list-app-layer-protos"):
        text, _ = run(listing[2:], [*load, listing])
        assert text.splitlines().count("altemplate") == 1, text
    text, _ = run("keywords", [*load, "--list-keywords=json"])
    assert "altemplate.buffer" in json.loads(text)
    run("load", [*external, "-T"])
    run("absent", [*external[2:], "-T", "--set", "engine.protocol.altemplate=0"], False)
    run("duplicate", [*external, *load, "-T"], False)
    run("disabled", [*external, "--set", "app-layer.protocols.altemplate.enabled=no", "-T"], False)
    bad = out / "bad.rules"
    bad.write_text("alert altemplate any any -> any any (template.buffer; content:\"Hello\"; sid:1;)\n")
    run("wrong-buffer", [*load, "-S", bad, "-T"], False)
    _, baseline = run("builtin", [*builtin, "-r", native / "input.pcap"])
    _, events = run("registered", [*external, "-r", native / "input.pcap"])
    assert [e["event_type"] for e in events] == ["alert", "altemplate", "alert", "flow"]
    assert [e["alert"]["signature_id"] for e in events if "alert" in e] == [1, 2]
    assert events[1]["altemplate"] == {"request": "Hello World!", "response": "Bye"}
    assert events[1]["pcap_cnt"] == 7 and events[3]["app_proto"] == "altemplate"
    # This fixture has exactly one flow. Check all links before replacing
    # the separately seeded tuple hash in each process.
    for records in (baseline, events):
        assert len({e["flow_id"] for e in records}) == 1
        labels = {}
        for event in records:
            event.update(dict(flow_labels(event, labels)))
    # Both parsers process the same wire format. Only their registered
    # names differ in the event type, app protocol and transaction key.
    assert json.loads(json.dumps(events).replace('"altemplate"', '"template"')) == baseline

    path = out / "split.pcap"
    fixture(path)
    cfg = out / "plugins.yaml"
    cfg.write_text((plugin / "altemplate.yaml").read_text().replace("dp: 7000", "dp: 7001")
                   .replace("- flow", "- flow\n        - stats") + f"\nplugins:\n  - {module}\n")
    rules = out / "split.rules"
    rules.write_text((plugin / "altemplate.rules").read_text().replace(
        "altemplate.buffer;", "requires:keyword altemplate.buffer; altemplate.buffer;") +
        '\nalert tcp any any -> any any (app-layer-protocol:altemplate; sid:3;)\n')
    args = ["-c", cfg, "-S", rules, "-r", path]
    for mode in ("single", "autofp"):
        _, events = run(mode, [*args, "--runmode", mode, "--set", "threading.detect-thread-ratio=0.1"])
        records = [e for e in events if e["event_type"] == "altemplate"]
        assert [e["altemplate"] for e in records] == [
            {"request": "Hello World!", "response": "Bye"}, {"request": "Hello", "response": "Bye"}], (mode, records)
        assert all(e["dest_port"] == 7001 for e in records)
        alerts = [e for e in events if e["event_type"] == "alert"]
        assert {e["flow_id"] for e in alerts} == {records[0]["flow_id"]}
        assert {e["alert"]["signature_id"] for e in alerts} == {1, 2, 3}
        for sid in (1, 2):
            assert [e["tx_id"] for e in alerts if e["alert"]["signature_id"] == sid] == [0, 1]
        stats = events[-1]["stats"]["app_layer"]
        assert stats["flow"]["altemplate"] == 1 and stats["tx"]["altemplate"] == 2, stats
    print("Protocol registration, split input, pipelined messages, alerts and worker counts passed")


if __name__ == "__main__":
    check(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
