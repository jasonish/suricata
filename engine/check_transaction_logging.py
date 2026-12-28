"""Check transaction logging policy, sibling records and inspection order."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile

from check_hooks import CASES
from replay_corpus import window_config
from transaction_replay import compare_replay


# Keep flows through the last packet, including UDP on mixed FTP captures.
CONFIG = window_config("default", hold_flows=True).replace("flow, stats,", "alert, flow, stats,")
OPTIONS = ["--init-errors-fatal", "--no-random", "--set", "stream.midstream=true",
           "--set", "app-layer.protocols.template.enabled=yes"]


def captures():
    samples = {proto: cases.split() for proto, cases in CASES.items()}
    samples["smtp"] = ["smtp-quit", "smtp-eve", "smtp-file-data-01", "smtp-rset",
                       "smtp-pipelined-post-data-rset-sequence"]
    samples["dns"].extend(["dns/dns-tcp-www-google-com", "dns/dns-udp-double-request-response"])
    return samples


def profiles(proto, hooks):
    # A packet match addresses transaction zero. Later transactions on
    # this flow must still log. Cover protocol detection, both actions,
    # the transport directions and mixed-protocol captures.
    for action, header, condition in (
        ("alert", proto, ""),
        ("config", proto, ""),
        ("alert", "ip", ""),
        ("config", "ip", ""),
        ("alert", "tcp", ""),
        ("alert", "udp", ""),
        ("alert", "tcp", "flow:to_server;"),
        ("alert", "udp", "flow:to_client;"),
    ):
        label = f"packet-{header}-{action}" + ("-direction" if condition else "")
        yield label, (f"{action} {header} any any -> any any ({condition}"
                      "config: logging disable, type tx, scope tx; sid:1;)\n")

    # Passive ACKs and protocol changes can complete a transaction
    # before the packet which carries a rule match reaches the logger.
    for label, header, condition in (
        ("ts", "tcp", "flow:to_server; dsize:>0;"),
        ("tc", "tcp", "flow:to_client; dsize:>0;"),
        ("wire", "tcp-pkt", 'content:"GET ";'),
        ("raw", "tcp-stream", 'content:"GET ";'),
        ("http", "http", 'content:"GET ";'),
        ("select", "ip", "flow:to_server;"),
        ("udp", "udp", "dsize:>0;"),
        ("app", proto, "flow:to_server;"),
    ):
        yield "payload-" + label, (f"alert {header} any any -> any any ({condition}"
                                   "config: logging disable, type tx, scope tx; sid:1;)\n")

    yield "baseline", ""
    for name in ("alert", "config", "both", "request", "response", "start"):
        selected = hooks
        if name in ("request", "response"):
            selected = [hook for hook in hooks if name in hook]
        if name == "start":
            selected = hooks[:1]
        if not selected:
            continue
        action = "config" if name == "config" else "alert"
        option = "" if name == "alert" else "config: logging disable, type tx, scope tx;"
        yield name, "".join(f"{action} {hook} any any -> any any ({option} sid:{sid};)\n"
                            for sid, hook in enumerate(selected, 1))


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="tx-logging.", dir="target")).resolve()
    print(root, flush=True)
    config = root / "check.yaml"
    config.write_text(CONFIG)
    listing = subprocess.check_output([reference, "-c", config, "-l", root, *OPTIONS,
                                       "--list-app-layer-hooks"], text=True, timeout=60).splitlines()
    jobs = []
    total = 0
    for proto, cases in captures().items():
        hooks = [line for line in listing if line.startswith(proto + ":")]
        assert hooks, proto
        total += len(hooks)
        for case in cases:
            for name, rules in profiles(proto, hooks):
                for inline in (False, True):
                    jobs.append((proto, case, name, rules, inline))
    assert (len(CASES), total) == (36, 192)

    def compare(job):
        proto, case, name, rules, inline = job
        folder = root / proto / case / name
        folder = folder / ("inline" if inline else "passive")
        folder.mkdir(parents=True)
        (folder / "check.yaml").symlink_to(config)
        (folder / "test.rules").write_text(rules)
        flags = OPTIONS + (["--simulate-ips"] if inline else [])
        try:
            counts, _ = compare_replay(reference, native, folder, "events", flags, case)
        except AssertionError as error:
            raise AssertionError(f"{folder.relative_to(root)} {error}") from error
        return sum(counts.values()), counts["alert"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(compare, jobs))
    records, alerts = map(sum, zip(*results))
    print(f"Matched {len(results)} transaction logging pairs across {total} hooks, "
          f"{records} records including {alerts} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
