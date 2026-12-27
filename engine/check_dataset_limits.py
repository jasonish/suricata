"""Dataset allocation, row limits, state and alert delivery in single and autofp modes."""
import base64
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def fixture(path, names):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i, name in enumerate(names):
            qname = b"".join(bytes([len(label)]) + label for label in name.split(b".")) + b"\0"
            request = struct.pack(">6H", i, 256, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
            udp = struct.pack(">HHHH", 20000 + i, 53, len(request) + 8, 0) + request
            ip = struct.pack(">BBHHHBBHII", 0x45, 0, len(udp) + 20, i, 0, 64, 17, 0,
                             0xc0000201, 0xc6336401) + udp
            out.write(struct.pack(">IIII", 100, i, len(ip), len(ip)) + ip)


def rule(options, sid=1):
    return f"alert dns any any -> any any (dns.query; dataset:{options}; sid:{sid};)\n"


def run(binary, root, rules, settings=(), replay=False):
    (root / "test.rules").write_text(rules)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        cmd = [Path(binary).resolve(), "-c", Path("engine/suricata.yaml").resolve(), "-S", root / "test.rules", "-l", tmp,
               "--data-dir", str(Path(tmp).resolve()), "--init-errors-fatal",
               "--no-random", "-k", "none", "--runmode", "single"]
        for value in settings:
            cmd.extend(["--set", "datasets." + value])
        cmd.extend(["-r", root / "input.pcap"] if replay else ["-T"])
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=60, cwd=tmp)
        assert p.returncode in (0, 1), (binary, cmd, p.returncode, p.stderr[-512:])
        if not replay:
            return p.returncode
        assert p.returncode == 0, (binary, p.stderr[-512:])
        with (Path(tmp) / "eve.json").open() as stream:
            alerts = [(e["pcap_cnt"], e["alert"]["signature_id"])
                      for e in map(json.loads, stream) if e["event_type"] == "alert"]
        saved = Path(tmp) / "saved.lst"
        return alerts, saved.read_bytes().splitlines() if saved.exists() else None


def check_reputation(root, reference, native):
    # Select the score column from the first row, independent of which
    # keyword creates the table. Compare exact SID and packet associations.
    keys = [b"zero.example", b"middle.example", b"high.example", b"absent.example"]
    fixture(root / "input.pcap", keys)
    rows = [base64.b64encode(k) for k in keys[:3]]
    scores = b"".join(k + b"," + str(n).encode() + b"\n" for k, n in zip(rows, [0, 42, 65535]))
    path = root / "scores.lst"
    path.write_bytes(scores)
    for op, value in [("=", "42"), (">=", "42"), ("==", "65536")]:
        test = f"alert dns any any -> any any (dns.query; datarep:sample,{op},{value},type string; sid:1;)\n"
        for binary in (reference, native):
            assert run(binary, root, test) == 1, (binary, test)
    tests = [("==", 42), (">", 41), ("<", 43), ("==", 0), ("<", 0), (">", 65535),
             ("==", 65535)]
    for plain in (False, True):
        path.write_bytes(b"\n".join(rows) + b"\n" if plain else scores)
        for first in ("dataset", "datarep", "yaml"):
            conditions = ["dataset:isset,Sample"] + [f"datarep:SAMPLE,{op},{n}" for op, n in tests]
            settings = []
            if first == "yaml":
                settings = ["sample.type=string", f"sample.load={path}"]
            else:
                index = int(first == "datarep")
                conditions[index] += ",type string,load scores.lst"
            # A datarep save option has no effect. It must not create a file.
            conditions[-1] += ",save saved.lst"
            order = [1, 0, *range(2, len(conditions))] if first == "datarep" else range(len(conditions))
            rules = "".join(f"alert dns any any -> any any (dns.query; {conditions[i]}; sid:{i+1};)\n"
                            for i in order)
            left, right = [run(b, root, rules, settings, replay=True) for b in (reference, native)]
            assert left == right and left[1] is None, (first, plain, left, right)
            expected = [[1, 4, 5]] * 3 if plain else [[1, 4, 5], [1, 2, 3, 4], [1, 3, 8]]
            assert sorted(left[0]) == [(i, sid) for i, ids in enumerate(expected, 1) for sid in ids]
    print("Matched scored and plain keys in six shared dataset replays and three invalid comparisons")


def declarations():
    for value in ("", ",memcap 4mb", ",memcap 0", ",memcap bogus", ",memcap 1kb",
                  ",hashsize 0", ",hashsize 128", ",hashsize 4kb", ",hashsize bogus",
                  ",hashsize 65537", ",hashsize 65536"):
        yield rule("set,cache,type string" + value), []
    for key in ["defaults.memcap", "defaults.hashsize"]:
        for value in ["bad", "0", "1kb", "4mb"]:
            yield rule("set,cache,type string"), [key + "=" + value]
    for size, total in [("256", "512"), ("256", "511"), ("255", "512"),
                        ("512", "511"), ("0", "256"), ("0", "0"), ("bad", "0"), ("0", "bad")]:
        args = ["limits.single-hashsize=" + size, "limits.total-hashsizes=" + total]
        first = rule("set,first,type string,hashsize 256")
        yield first + rule("isset,first", 2), args
        yield first + rule("set,second,type string,hashsize 256", 2), args
    for kind in ["string", "ip", "ipv4", "sha256", "md5"]:
        opts = f"isset,ctx,type {kind},format ndjson"
        yield rule(opts + ",value_key name,context_key event") + rule(f"set,ctx,type {kind}", 2), []
        yield rule(opts + ",value_key name"), []
        yield rule(opts + ",context_key event"), []
        yield rule(opts + ",value_key name,context_key event,save bad.lst"), []


def parallel(binary, root):
    # A repeated key can win on any worker. Require exactly one winner,
    # an alert on its own flow, and one saved entry even across restarts.
    rules = root / "shared.rules"
    rules.write_text(rule("set,shared,type string,memcap 4mb,hashsize 128,state saved.lst"))
    previous = set()
    for size in [512, 576]:
        names = [f"key{i:05}.example".encode() for i in range(size)] * 3
        fixture(root / "shared.pcap", names)
        output = root / str(size)
        output.mkdir()
        cmd = [Path(binary).resolve(), "-c", Path("engine/suricata.yaml").resolve(),
               "-r", root / "shared.pcap", "-S", rules, "-l", output, "--data-dir", root,
               "--init-errors-fatal", "--no-random", "-k", "none", "--runmode", "autofp",
               "--set", "outputs.1.eve-log.threaded=yes", "--set", "threading.set-cpu-affinity=yes",
               "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]
        p = subprocess.run(cmd, cwd=output, capture_output=True, text=True, timeout=60)
        assert p.returncode == 0, (binary, p.stderr[-512:])
        owners, flows, alerts = {}, {}, []
        for path in output.glob("eve*.json"):
            with path.open() as stream:
                for event in map(json.loads, stream):
                    if event["event_type"] in ("flow", "dns"):
                        index = event["src_port"] - 20000
                        if event["event_type"] == "dns":
                            assert index not in owners
                            owners[index] = (event["flow_id"], path)
                        else:
                            # A separate manager can flush the shutdown flows.
                            assert index not in flows
                            flows[index] = event["flow_id"]
                    elif event["event_type"] == "alert":
                        assert event["alert"]["signature_id"] == 1
                        alerts.append((event["pcap_cnt"] - 1, event["flow_id"], path))
        assert flows == {i: ident for i, (ident, _) in owners.items()}
        assert set(owners) == set(range(len(names))), (binary, len(owners))
        assert len({path for _, path in owners.values()}) == 4, binary
        assert all(owners[i] == (ident, path) for i, ident, path in alerts)
        expected = set(names)
        assert Counter(names[i] for i, _, _ in alerts) == Counter(expected - previous), (binary, len(alerts))
        saved = (root / "saved.lst").read_bytes().splitlines()
        assert sorted(saved) == sorted(map(base64.b64encode, expected)), (binary, len(saved), saved[:2])
        previous = expected


def check(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        check_reputation(root, reference, native)
        count = 0
        for rules, settings in declarations():
            a, b = [run(binary, root, rules, settings) for binary in (reference, native)]
            assert a == b, (rules, settings, a, b)
            count += 1
        names = [f"item{i:05}.example".encode() for i in range(1650)]
        fixture(root / "input.pcap", names + names[::5])
        records = 0
        for cap in ("128kb", "256kb"):
            rules = rule(f"set,cache,type string,memcap {cap},hashsize 128,save saved.lst")
            (a, x), (b, y) = [run(binary, root, rules, replay=True) for binary in (reference, native)]
            assert len(a) >= len(names) and x
            assert a == b, (cap, len(a), len(b), sorted(set(a) ^ set(b))[:8])
            assert x == y, (cap, len(x), len(y), sorted(set(x) ^ set(y))[:8])
            records += len(a)
        for binary in (reference, native):
            with tempfile.TemporaryDirectory(dir=root) as shared:
                parallel(binary, Path(shared).resolve())
        print("Matched four-worker insertions and restart with 576 shared keys")
        print(f"Matched {count} dataset declarations, {records} alerts and both ordered saved sets")


if __name__ == "__main__":
    check(*sys.argv[1:])
