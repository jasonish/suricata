"""Compare a running engine across changes to the default detection config."""
from pathlib import Path
import json
import struct
import sys
import tempfile

from check_tenants import prepare
from control_replay import active, with_traffic


CONFIG = """%YAML 1.1
---
unix-command:
  enabled: yes
logging:
  default-log-level: config
  outputs:
    - file:
        type: json
        filename: engine.log
default-rule-path: {rules}
vars:
  port-groups:
    SERVICE: {port}
outputs:
  - eve-log:
      enabled: yes
      filename: {eve}
      types: [alert, flow]
"""


def check(binary, root, mode, include):
    root.mkdir()
    prepare(root, "vlan")
    seed = root / "input.pcap"
    tick = root / "tick.pcap"
    tick.write_bytes(seed.read_bytes().replace(b"test", b"tick"))
    for dirname, sid in (("one", 1), ("two", 2)):
        folder = root / dirname
        folder.mkdir()
        for name, offset in (("a", 0), ("b", 10)):
            (folder / f"{name}.rules").write_text(
                f'alert udp any any -> any $SERVICE (msg:"phase"; content:"test"; sid:{sid + offset};)\n')

    cfg = root / "suricata.yaml"
    extra = root / "extra.yaml"

    def config(directory="one", name="a", port=32000, eve="ignored.json"):
        text = CONFIG.format(rules=directory, port=port, eve=eve)
        files = f"rule-files: [{name}.rules]\n" if name else ""
        if include:
            extra.write_text("%YAML 1.1\n---\n" + (files or "rule-files: []\n"))
            return text
        return text + files

    def packet(index):
        source = root / f"phase-{index}.pcap"
        data = seed.read_bytes()
        for i in range(6):
            data = data.replace(struct.pack(">HH", 31000 + i, 32000),
                                struct.pack(">HH", 31000 + i + index * 10, 32000))
        source.write_bytes(data)
        return source

    args = ["--include", str(extra), "--set", "default-rule-path=one"] if include else []
    results = []
    initial = config(eve="eve.json")
    with active(binary, root, initial, None, seed=seed, mode=mode, extra=args) as (command, feed, _, _):
        start = command("ruleset-reload-time")
        changes = [("two",), ("two", "b"), None, ("two", "b", 32001),
                   ("one", "b"), ("one", None), ("one",)]
        for i, change in enumerate(changes, 1):
            cfg.write_text(config(*change) if change else "%YAML 1.1\n---\nkey: [\n")
            response = with_traffic(lambda: feed(tick), command, "reload-rules")
            after = command("ruleset-reload-time")
            state = response, after != start, command("conf-get", variable="default-rule-path"), \
                command("ruleset-stats")[0]["rules_loaded"]
            assert state == ("done", change is not None, "one", int(i != 6)), (root, i, state)
            results.append(state)
            start = after
            feed(packet(i))

    events = [json.loads(line) for line in (root / "eve.json").read_text().splitlines()]
    alerts = sorted((e["src_port"], e["alert"]["signature_id"]) for e in events if e["event_type"] == "alert")
    ids = [1, 1 if include else 2, 11 if include else 12, 11 if include else 12, None, 11, None, 1]
    assert alerts == [(31000 + 10 * phase + i, sid) for phase, sid in enumerate(ids) if sid for i in range(6)], \
        (root, alerts)
    assert not (root / "ignored.json").exists()
    log = [json.loads(line)["engine"] for line in (root / "engine.log").read_text().splitlines()]
    messages = [m["message"].replace(str(root), "<dir>") for m in log
                if m["message"].startswith(("rule reload ", "failed to load yaml ", "Reloading "))]
    assert messages.count("rule reload starting") == len(changes)
    assert messages.count("rule reload complete") == len(changes) - 1
    assert messages.count("failed to load yaml <dir>/suricata.yaml") == 1
    return results, alerts, messages


def main(reference, native):
    root = Path(tempfile.mkdtemp(prefix="reload-rule.", dir="target")).resolve()
    print(root, flush=True)
    for mode, include in (("single", False), ("autofp", True)):
        expected = check(reference, root / f"{mode}-reference", mode, include)
        actual = check(native, root / f"{mode}-rust", mode, include)
        assert expected == actual, (mode, expected, actual)
        print(f"{mode} matched {len(actual[0])} reload attempts and {len(actual[1])} ordered alerts", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
