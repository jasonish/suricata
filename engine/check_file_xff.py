"""Compare HTTP/1 file addresses and metadata in EVE and file-store sidecars."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_protocol import write_stream


def fixture(path, upload):
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        request = (b"POST" if upload else b"GET") + (
            b" /sample.txt HTTP/1.1\r\nHost: host.local\r\n"
            b"X-Forwarded-For: 203.0.113.4, 203.0.113.10\r\nX-Real-IP: 192.0.2.9\r\n")
        body = b"Content-Type: text/plain\r\nContent-Length: 7\r\n\r\nexample"
        request += body if upload else b"\r\n"
        response = b"HTTP/1.1 200 OK\r\n" + (b"Content-Length: 0\r\n\r\n" if upload else body)
        write_stream(out, 0, 80, [(0, 2, b""), (1, 18, b""), (0, 16, b""), (0, 24, request),
                                  (1, 16, b""), (1, 24, response), (0, 16, b""),
                                  (1, 17, b""), (0, 17, b""), (1, 16, b"")])


def replay(binary, root, xff, local):
    with tempfile.TemporaryDirectory(dir=root) as temp:
        out = Path(temp)
        override = "\n            xff: " + local if local else ""
        config = out / "test.yaml"
        config.write_text(f"""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      xff: {xff}
      types:
        - files:{override}
  - file-store:
      enabled: yes
      version: 2
      write-fileinfo: yes
      force-filestore: yes
      xff: {xff}
""")
        cmd = [binary, "-c", config, "-l", out, "-S", "/dev/null", "-r", root / "input.pcap",
               "-k", "none", "--runmode=single"]
        proc = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
        assert proc.returncode == 0, (cmd, proc.stderr[-220:])
        event, = map(json.loads, (out / "eve.json").read_text().splitlines())
        sidecar, = [json.loads(path.read_text()) for path in (out / "filestore").rglob("*.json")]
        # Flow ids are generated per process. Check the association first.
        assert event.pop("flow_id") == sidecar.pop("flow_id")
        assert event["fileinfo"] == sidecar["fileinfo"]
        return event, sidecar


def check(*binaries):
    count = 0
    with tempfile.TemporaryDirectory(dir="target", prefix="file-xff-") as tmp:
        root = Path(tmp).resolve()
        local_on = "{enabled: yes, deployment: forward, mode: overwrite, header: X-Real-IP}"
        for upload in (True, False):
            fixture(root / "input.pcap", upload)
            for mode in ("overwrite", "extra-data"):
                for deployment in ("forward", "reverse"):
                    for header in ("X-Forwarded-For", "X-Real-IP", "X-Absent"):
                        xff = f"{{enabled: yes, mode: {mode}, deployment: {deployment}, header: {header}}}"
                        for local in ("", "{enabled: no}", local_on):
                            left, right = [replay(binary, root, xff, local) for binary in binaries]
                            assert left == right, (upload, xff, local, left, right)
                            count += 1
    print(f"Matched {count} HTTP file address selections, EVE records and file-store sidecars")


if __name__ == "__main__":
    check(*sys.argv[1:])
