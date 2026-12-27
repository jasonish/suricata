"""Use a FIFO to publish one host update before 128 other flows arrive."""
from collections import Counter
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_dataset_limits import fixture
from check_directory import wait_for


RULES = """alert udp any any -> any 53 (content:"write"; xbits:set,seen,track ip_src; xbits:set,pair,track ip_pair; tag:host,129,packets,src; sid:1;)
alert udp any any -> any 53 (content:"read"; xbits:isset,seen,track ip_src; sid:2;)
alert udp any any -> any 53 (content:"read"; xbits:isset,pair,track ip_pair; sid:3;)
"""


def run(binary, mode):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        fixture(root / "queries", [b"write.example"] + [b"read.example"] * 128)
        data = (root / "queries").read_bytes()
        split = 24 + 16 + struct.unpack_from(">I", data, 24 + 8)[0]
        rules = root / "test.rules"
        rules.write_text(RULES)
        pipe = root / "queue"
        os.mkfifo(pipe)
        cmd = [binary, "-c", "engine/suricata.yaml", "-S", rules, "-r", pipe, "-l", root,
               "-k", "none", "--runmode", mode, "--no-random",
               "--set", "outputs.1.eve-log.threaded=yes", "--set", "threading.set-cpu-affinity=yes",
               "--set", "threading.cpu-affinity.worker-cpu-set.threads=4"]
        with pipe.open("r+b", buffering=0) as writer, (root / "output").open("w") as log:
            proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
            try:
                writer.write(data[:split])
                # The DNS logger runs after the packet rules and tag update.
                wait_for(proc, lambda: any(b'"event_type":"dns"' in f.read_bytes()
                                           for f in root.glob("eve*.json")))
                writer.write(data[split:])
                writer.close()
                assert proc.wait(timeout=30) == 0
            except BaseException as exc:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
                exc.add_note((root / "output").read_text()[-800:])
                raise
        owners, hits = {}, Counter()
        for path in root.glob("eve*.json"):
            with path.open() as stream:
                for e in map(json.loads, stream):
                    kind = e["event_type"]
                    if kind not in ("alert", "dns", "packet"):
                        continue
                    port = e["src_port"]
                    assert owners.setdefault(port, (path, e["flow_id"])) == (path, e["flow_id"])
                    hits[port, e["alert"]["signature_id"] if kind == "alert" else kind] += 1
        assert len({path for path, _ in owners.values()}) == (1 if mode == "single" else 4)
        return hits


def check(reference, native):
    expected = Counter({(20000, 1): 1, (20000, "dns"): 1})
    expected.update((port, kind) for port in range(20001, 20129) for kind in (2, 3, "dns", "packet"))
    for mode in ("single", "autofp"):
        for program in (reference, native):
            result = run(program, mode)
            assert result == expected, (program, mode, list((expected - result).items())[:4],
                                        list((result - expected).items())[:4])
    print("Matched 257 host and IP-pair alerts and 128 tagged packets in single mode and on four workers")


if __name__ == "__main__":
    check(*sys.argv[1:])
