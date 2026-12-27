"""Compare detection settings on identical bytes, including repeated attempts."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

TESTS = ['content:"a";', 'content:"a"; content:"b"; distance:0; within:1;',
         'content:"b"; content:"b"; distance:0; within:1;',
         'content:"a"; content:"b"; distance:0; content:"c"; distance:0;',
         'content:"a"; content:"d";', 'content:"a"; fast_pattern:only;',
         'pcre:"/abcd/";', 'dsize:9;']


def replay(binary, config):
    with tempfile.TemporaryDirectory(dir="target") as directory:
        root = Path(directory).resolve()
        path = root / "input.pcap"
        data = b"abcdbbcde"
        size = len(data) + 28
        ip = struct.pack(">BBHHHBBHII", 0x45, 0, size, 0, 0, 64, 17, 0, 0xc0000201, 0xc6336401)
        udp = struct.pack(">HHHH", 4000, 9000, 8 + len(data), 0)
        path.write_bytes(struct.pack(">IHHIIIIIIII", 0xa1b2c3d4, 2, 4, 0, 0, 64, 101, 100, 1, size, size)
                         + ip + udp + data)
        yaml = root / "test.yaml"
        yaml.write_text("%YAML 1.1\n---\noutputs:\n  - eve-log:\n      enabled: yes\n      types: [alert]\n" + config)
        rules = root / "local.rules"
        rules.write_text("".join(f"alert udp any any -> any any ({key} sid:{i};)\n"
                                 for i, key in enumerate(TESTS, 1)))
        args = [binary, "--runmode", "single", "-c", yaml, "-l", root, "-S", rules, "-k", "none", "-r", path]
        result = subprocess.run(args, capture_output=True, text=True, timeout=15)
        log = root / "eve.json"
        events = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result.returncode, [(e["pcap_cnt"], e["alert"]["signature_id"]) for e in events if "alert" in e]


def check(*binaries):
    settings = []
    for prefix in ["detect:\n  ", "detect-engine:\n  - "]:
        settings.extend(f"{prefix}inspection-recursion-limit: {limit}\n"
                        for limit in ["", "null", "-1", "0", "1", "2", "3", "4", "10", "bad"])
        settings.extend(f"{prefix}profile: {name}\n" for name in
                        ["low", "lowest", "medium", "high", "highest", "custom", "wrong"])
    settings.extend([
        "detect-engine:\n  - inspection-recursion-limit: 1\ndetect:\n  inspection-recursion-limit: 3\n",
        "detect:\n  profile: custom\n  custom-values:\n    toclient-groups: xx\n    toserver-groups: 2\n",
        "detect:\n  inspection-recursion-limit: 0x02\n",
    ])
    decisions = 0
    for config in settings:
        reference, native = (replay(binary, config) for binary in binaries)
        assert reference == native, (config, reference, native)
        assert reference[0] == int("wrong" in config), (config, reference)
        decisions += len(reference[1])
    print(f"Matched {len(settings)} detection profiles and limits with {decisions} alerts")


if __name__ == "__main__":
    check(*sys.argv[1:])
