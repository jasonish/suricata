"""Check packet rule registration, alert placement and flow ownership."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import tempfile


def signature(proto, options, sid=1):
    return f"alert {proto} any any -> any any ({options} sid:{sid};)\n"


def replay(binary, root, mode, stateful=False, *, capture=None):
    with tempfile.TemporaryDirectory(dir=root) as output:
        proc = subprocess.run([binary, "-c", "engine/suricata.yaml", "-l", output, "-S", root / "test.rules",
                               "-k", "none", "-r", capture or root / "input.pcap", "--runmode", mode, "--init-errors-fatal",
                               "--set", "packet-alert-max=100"],
                              capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, (binary, proc.stderr)
        with (Path(output) / "eve.json").open() as log:
            events = list(map(json.loads, log))
        # Captures used here have a single flow per directed tuple.
        owners = {}
        for event in events:
            if event["event_type"] == "flow":
                key = (event["proto"], event["src_ip"], event["dest_ip"],
                       event.get("src_port"), event.get("dest_port"))
                assert key not in owners.values() and event["flow_id"] not in owners, event
                owners[event["flow_id"]] = key
        counts = Counter()
        order = 0
        for event in events:
            if event["event_type"] == "alert":
                alert = event["alert"]
                owner = owners[event["flow_id"]] if "flow_id" in event else None
                if stateful:
                    order += 1
                metadata = json.dumps(event.get("metadata"), sort_keys=True) if stateful else None
                counts[order, metadata, event.get("pcap_cnt"), event.get("pkt_src"), event["timestamp"],
                       event["proto"], event["src_ip"], event["dest_ip"], event.get("src_port"),
                       event.get("dest_port"), event.get("direction"), owner,
                       event.get("tx_id"), event.get("app_proto"),
                       alert["signature_id"], alert["action"]] += 1
        return counts


def check_declarations(reference, native, root, declarations):
    signatures = root / "test.rules"
    total = 0
    for item in declarations():
        text, args = (item, []) if isinstance(item, str) else item
        signatures.write_text(text)
        codes = [subprocess.run([binary, "-T", "-c", "engine/suricata.yaml", "-S", signatures,
                                 "-l", root, "--init-errors-fatal", *args], capture_output=True, timeout=30).returncode
                 for binary in (reference, native)]
        assert codes[0] in (0, 1) and codes[0] == codes[1], (codes, text, args)
        total += 1
    return total


def check(reference, native, keyword, declarations, fixture, batches, *, stateful=False):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        signatures = root / "test.rules"
        total = check_declarations(reference, native, root, declarations)
        fixture(root / "input.pcap")
        alerts = 0
        for mode, text in batches:
            signatures.write_text(text)
            before, after = [replay(binary, root, mode, stateful) for binary in (reference, native)]
            assert before and before == after, (mode, (before - after).most_common(5), (after - before).most_common(5))
            alerts += before.total()
        print(f"Matched {total} {keyword} declarations and {alerts} alerts")
