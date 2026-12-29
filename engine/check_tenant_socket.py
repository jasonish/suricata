"""Compare runtime tenant configuration, replies and the traffic it selects."""
from datetime import datetime
import json
import re
from pathlib import Path
import struct
import sys
import tempfile

from check_tenants import prepare
from control_replay import active, with_traffic


def check(binary, root, selector, mode, loaders):
    config = prepare(root, selector).read_text() + "unix-command:\n  enabled: yes\n"
    if loaders > 1:
        # Commands arrive after the process has disabled new threads.
        config = config.replace("loaders: 1", f"loaders: {loaders}") + """security:
  limit-noproc: yes
logging:
  default-log-level: config
  outputs:
    - file:
        type: json
        filename: engine.log
"""
    if selector == "direct":
        config += "pcap-file:\n  tenant-id: 2\n"
        handler = {"htype": "pcap"}
    else:
        config = config.replace("  loaders:", "  default: yes\n  loaders:")
        handler = {"htype": "vlan", "hargs": 222}
    for tenant in (1, 3):
        with (root / f"{tenant}.rules").open("a") as rules:
            rules.write('alert udp any any -> any any (content:"test"; ip.src; '
                        'dataset:isset,shared,type ipv4; sid:100;)\n')
    for tenant in [2, 4]:
        text = (root / "1.rules").read_text()
        (root / f"{tenant}.rules").write_text(text.replace("sid:11", f"sid:{tenant + 10}"))
        yaml = (root / "1.yaml").read_text()
        (root / f"{tenant}.yaml").write_text(yaml.replace("1.rules", f"{tenant}.rules"))
    (root / "broken.yaml").write_text("%YAML 1.1\n---\nkey: [\n")
    source = root / "input.pcap"
    tick = root / "tick.pcap"
    tick.write_bytes(source.read_bytes().replace(b"test", b"tick"))
    updates = {}
    with active(binary, root, config, None, seed=source, mode=mode) as (command, feed, replies, _):
        def change(cmd, **args):
            with_traffic(lambda: feed(tick), command, cmd, **args)

        def traffic(index):
            # A new source port for every phase avoids reusing old flows.
            data = source.read_bytes()
            for i in range(6):
                port = 31000 + i
                data = data.replace(struct.pack(">HH", port, 32000),
                                    struct.pack(">HH", port + index * 10, 32000))
            capture = root / "next.pcap"
            capture.write_bytes(data)
            feed(capture)

        def reports():
            stats = command("ruleset-stats")
            times = command("ruleset-reload-time")
            assert [r["id"] for r in stats] == [r["id"] for r in times]
            for report in times:
                current = datetime.fromisoformat(report["last_reload"])
                previous = updates.get(report["id"])
                if previous:
                    assert current >= previous
                updates[report["id"]] = current
                report["last_reload"] = previous != current

        names = command("command-list")
        assert names["count"] == len(names["commands"]) == 39
        command("iface-list")
        command("iface-stat", False, iface="none")
        command("iface-bypassed-stat", False)
        command("ebpf-bypassed-stat", False)
        reports()
        for cmd in ["register-tenant", "unregister-tenant", "reload-tenant",
                    "register-tenant-handler", "unregister-tenant-handler"]:
            for number in [-1, 2**32, True, "1"]:
                command(cmd, False, id=number)
        for cmd in ["register-tenant-handler", "unregister-tenant-handler"]:
            for args in [{}, {"htype": 1}, {"htype": "unknown"}, {"htype": "vlan"},
                         {"htype": "vlan", "hargs": -1}, {"htype": "vlan", "hargs": 65536},
                         {"htype": "pcap", "hargs": "0"}]:
                command(cmd, False, id=2, **args)
        for cmd in ["register-tenant", "reload-tenant"]:
            for path in [False, "missing.yaml"]:
                command(cmd, False, id=2, filename=path)
        command("register-tenant", False, id=2)
        command("register-tenant", False, id=2, filename="broken.yaml")
        command("register-tenant", False, id=1, filename="1.yaml")
        command("reload-tenant", False, id=2)
        entry = dict(setname="shared", settype="ipv4", datavalue="192.0.2.1")
        command("dataset-add", **entry)
        change("register-tenant", id=2, filename="2.yaml")
        reports()
        change("register-tenant-handler", id=2, **handler)
        command("register-tenant-handler", False, id=2, **handler)
        traffic(1)
        change("reload-tenant", id=2, filename="4.yaml")
        traffic(2)
        command("reload-tenant", False, id=2, filename="broken.yaml")
        traffic(3)
        change("reload-tenant", id=2)
        traffic(4)
        change("reload-tenants")
        traffic(5)
        reports()
        change("reload-rules")
        traffic(6)
        command("dataset-lookup", **entry)
        command("dataset-remove", **entry)
        command("dataset-lookup", False, **entry)
        reports()
        change("unregister-tenant-handler", id=2, **handler)
        command("unregister-tenant-handler", False, id=2, **handler)
        traffic(7)
        change("unregister-tenant", id=2)
        command("unregister-tenant", False, id=2)
        reports()
        traffic(8)
    rows = [json.loads(line) for line in (root / "eve.json").read_text().splitlines()]
    owners = {e["flow_id"]: e["src_port"] for e in rows if e["event_type"] == "flow"}
    alerts = []
    for e in rows:
        if e["event_type"] != "alert":
            continue
        assert owners[e["flow_id"]] == e["src_port"]
        alerts.append((e["src_port"], e.get("tenant_id"), e.get("vlan"), e["alert"]))
    assert any(a[1] == 2 and a[3]["signature_id"] == 12 for a in alerts)
    assert any(a[1] == 2 and a[3]["signature_id"] == 14 for a in alerts)
    shared = [a for a in alerts if a[3]["signature_id"] == 100]
    assert any(a[1] == 2 and 31060 <= a[0] < 31070 for a in shared), shared
    assert not any(a[0] >= 31070 for a in shared), shared
    if loaders > 1:
        # The reference inserts reports as each loader finishes. reports()
        # already checks the order across consecutive socket commands.
        for request, response in replies:
            if request.get("command") in ("ruleset-reload-time", "ruleset-stats"):
                response.sort(key=lambda r: r["id"])
        queues = {}
        for line in (root / "engine.log").read_text().splitlines():
            e = json.loads(line)["engine"]
            m = re.match(r"tenant id (\d+): Loading rule file:", e["message"])
            if m:
                queues.setdefault(int(m[1]), []).append(e["thread_name"])
        # Registering a duplicate consumed the next loader (DL#01).
        assert queues == {0: ["Suricata-Main"], 1: ["DL#01"] * 2, 3: ["DL#02"] * 2,
                          2: ["DL#02"] * 4}, queues
    return replies, sorted(alerts, key=lambda a: a[0])


def main(reference, native):
    root = Path(tempfile.mkdtemp(prefix="tenant-socket.", dir="target")).resolve()
    print(root, flush=True)
    for mode, selector, loaders in [("single", "vlan", 1), ("autofp", "direct", 1), ("autofp", "vlan", 2)]:
        results = []
        for name, binary in [("reference", reference), ("rust", native)]:
            folder = root / f"{selector}-{loaders}-{name}"
            folder.mkdir()
            results.append(check(binary, folder, selector, mode, loaders))
        for left, right in zip(*results, strict=True):
            for before, after in zip(left, right, strict=True):
                assert before == after, (selector, before, after)
        replies, alerts = results[0]
        print(f"{mode} {selector} loaders={loaders} matched {len(replies)} socket replies and {len(alerts)} alerts", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
