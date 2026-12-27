"""Compare transaction-scoped xbits across every registered application hook."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tempfile

from check_hooks import CASES, CONFIG, alerts


SET = "xbits:set,seen,track tx;"
WRITE = SET + " noalert;"
READ = "xbits:isset,seen,track tx;"
MISSING = "xbits:isset,missing,track tx;"


def operations(i, hook):
    # Keep the SID of a given hook stable even in single-rule variants.
    # Unique names isolate an individual hook. Sharing a name exercises
    # progress, opposite directions and transaction lifetime.
    write = SET.replace("seen", f"seen{i}")
    read = READ.replace("seen", f"seen{i}")
    return {
        "absent": (MISSING,),
        "silent": (write + " noalert;", read),
        "reply": (WRITE if "request" in hook else READ,),
        "both": (write, read),
        "first-writer": (SET if i == 1 else READ,),
        "late-writer": (READ if i == 1 else SET,),
        "plain": ("",),
        "alternate": (READ if i % 2 else SET,),
        "host-gate": ("xbits:isset,never,track ip_src; " + WRITE, READ),
        "flow-gate": ("flowbits:isset,never; " + WRITE, READ),
        "two": (SET + " xbits:set,other,track tx; noalert;",
                READ + " xbits:isset,other,track tx;"),
        "one-missing": (WRITE, READ + " " + MISSING),
        "failed-write": (SET + " " + MISSING + " noalert;", READ),
        # Flowbit writes affect signature ordering, so the reader can
        # run before the transaction writer at the same hook.
        "flow-write": (WRITE, READ + " flowbits:set,memo;"),
    }


def rulesets(hooks):
    result = {}
    for index, hook in enumerate(hooks, 1):
        for name, ops in operations(index, hook).items():
            lines = result.setdefault(name, [])
            for sid, op in enumerate(ops, 2 * index - 1):
                lines.append(f"alert {hook} any any -> any any ({op} sid:{sid};)\n")
    return {name: "".join(lines) for name, lines in result.items()}


def inspect(binary, folder, case, out, args):
    stats = []
    events = alerts(binary, folder, case, out, args, "single", stats=stats)
    counters = stats[-1]
    detect = counters["detect"]
    for engine in detect["engines"]:
        del engine["last_reload"]
    return events, detect, counters.get("ips")


def check(reference, rust):
    config = CONFIG.replace("        - anomaly", "        - flow\n        - stats\n        - anomaly")
    config = config.replace("stats:\n  enabled: no", "stats:\n  enabled: yes")
    args = ["--init-errors-fatal", "--set", "stream.midstream=true"]
    for name in ("template", "pgsql", "modbus", "dnp3", "enip"):
        args.extend(["--set", f"app-layer.protocols.{name}.enabled=yes"])
    with tempfile.TemporaryDirectory(prefix="tx-bits.", dir="target") as temp:
        root = Path(temp)
        path = root / "check.yaml"
        path.write_text(config)
        listing = subprocess.check_output([
            reference, "-c", path, "-l", root, *args, "--list-app-layer-hooks",
        ], text=True, timeout=60).splitlines()
        jobs = []
        count = 0
        for proto, cases in CASES.items():
            hooks = [line for line in listing if line.startswith(proto + ":")]
            assert hooks, proto
            count += len(hooks)
            for name, text in rulesets(hooks).items():
                for case in cases.split():
                    jobs.append((proto, name, text, case))
        assert (len(CASES), count, len(jobs)) == (36, 192, 1568)

        def compare(job):
            proto, name, text, case = job
            options = list(args)
            if case in ("modbus", "smtp-errors", "output-eve-ftp-data"):
                # Keep these long captures until shutdown. A manager tick
                # during replay would change the timeout packet and clock.
                for state in ("new", "established", "closed"):
                    options.extend(["--set", f"flow-timeouts.tcp.{state}=315360000"])
            totals = []
            with tempfile.TemporaryDirectory(dir=root) as work:
                folder = Path(work)
                (folder / "check.yaml").write_text(config)
                (folder / "test.rules").write_text(text)
                for inline in (False, True):
                    flags = options + (["--simulate-ips"] if inline else [])
                    a, b = (inspect(binary, folder, case, folder / f"{side}{int(inline)}", flags)
                            for side, binary in (("ref", reference), ("rust", rust)))
                    label = f"{proto} {case} {name} inline={inline}"
                    if a[0] != b[0]:
                        first = next((i for i, pair in enumerate(zip(a[0], b[0])) if pair[0] != pair[1]),
                                     min(len(a[0]), len(b[0])))
                        sys.exit(f"{label} alert {first} differs ({len(a[0])} vs {len(b[0])})")
                    if a[1:] != b[1:]:
                        sys.exit(f"{label} detection or IPS counters differ\n{a[1:]}\n{b[1:]}")
                    if name in ("absent", "host-gate", "flow-gate", "one-missing", "failed-write"):
                        assert not a[0], label
                    totals.append(len(a[0]))
            return totals

        with ThreadPoolExecutor(max_workers=4) as pool:
            totals = tuple(map(sum, zip(*pool.map(compare, jobs))))
        assert totals == (48070, 47334), totals
        print(f"Matched {len(jobs) * 2} transaction comparisons on {count} hooks, "
              f"{sum(totals)} ordered alerts and detection and IPS counters")


if __name__ == "__main__":
    check(*sys.argv[1:])
