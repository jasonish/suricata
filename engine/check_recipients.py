"""Compare SMTP envelope limits and the associated per-direction events."""
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

from check_packet_rules import signature


def replay(binary, root, count, size, mode):
    capture = Path("../../verify/master/tests/firewall/ruletype-firewall-125-smtp-all-rcpts-required-drop/two-rcpt.pcap")
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        out = Path(tmp)
        cmd = [binary, "-c", "engine/suricata.yaml", "-l", out, "-k", "none", "--runmode", mode,
               "-r", capture, "-S", root / "test.rules", "--init-errors-fatal",
               "--set", f"app-layer.protocols.smtp.max-rcpt={count}",
               "--set", f"app-layer.protocols.smtp.max-rcpt-size={size}"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert proc.returncode == 0, (cmd, proc.stderr)
        # Only the final debug location is specific to the implementation.
        source = r" \[(?:SMTPConfigure:[^\]]+\.c|app-layer-smtp:engine/(?:config|smtp)\.rs):\d+\]$"
        warnings = [re.sub(source, "", line) for line in proc.stdout.splitlines()
                    if line.startswith("Warning: app-layer-smtp: max-rcpt")]
        with (out / "eve.json").open() as log:
            events = list(map(json.loads, log))
        owner, = [e["flow_id"] for e in events if e["event_type"] == "flow"]
        records = []
        for event in events:
            if event["event_type"] in ("smtp", "anomaly", "alert"):
                assert event.pop("flow_id") == owner
                records.append(event)
        assert records and records[-1]["event_type"] == "smtp"
        return records, warnings


def check(reference, native):
    overhead = 4 * struct.calcsize("P")
    first = overhead + len("<bob@example.com>")
    both = first + overhead + len("<alice@example.com>")
    total = 0
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for proto, mode in (("smtp", "single"), ("tcp", "autofp")):
            (root / "test.rules").write_text("".join(signature(proto, f"app-layer-event:smtp.{event};", sid)
                for sid, event in enumerate(("too_many_recipients", "max_rcpt_size_exceeded"), 1)))
            for count, size in ((0, 0), (1, 0), (2, 0), (1, 1), (1, first-1), (1, first),
                                (0, both-1), (0, both), (0, "1 KiB"), ("+1", 0), (" 1", 0),
                                (65536, 0), ("1x", 0), (1, "bad"), ("bad", "5 GiB")):
                x, y = (replay(b, root, count, size, mode) for b in (reference, native))
                assert x == y, (proto, count, size, x, y)
                total += 1
    print(f"Matched {total} SMTP recipient limit replays, including warnings and complete envelope events")


if __name__ == "__main__":
    check(*sys.argv[1:])
