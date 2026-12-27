"""Compare EVE, fast and stats delivery to local Unix receivers."""
from pathlib import Path
import json
import os
import socket
import subprocess
import sys
import tempfile

from check_dataset_limits import fixture


def records(server):
    # Three packets fit in the local datagram queue and stream buffer.
    # The sender has exited, so every stream must end at EOF.
    if server.type == socket.SOCK_STREAM:
        stream, _ = server.accept()
        with stream:
            stream.settimeout(2)
            data = b"".join(iter(lambda: stream.recv(8192), b""))
            assert data.endswith(b"\n")
            return [data]
    server.setblocking(False)
    result = []
    while True:
        try:
            data = server.recv(1 << 20)
            assert data.endswith(b"\n")
            result.append(data)
        except BlockingIOError:
            return result


def run(binary, module, mode, *, missing=False, threaded=False):
    with tempfile.TemporaryDirectory(prefix="sc-log-") as tmp:
        root = Path(tmp)
        fixture(root / "input.pcap", [b"a.test", b"b.test", b"c.test"])
        (root / "test.rules").write_text('alert udp any any -> any any (msg:"sample"; sid:1; rev:1;)\n')
        options = ""
        if module == "eve-log":
            options = "      types: [alert, flow]\n"
            if threaded:
                options += "      threaded: yes\n"
        (root / "test.yaml").write_text(f"""%YAML 1.1
---
logging:
  default-log-level: info
  outputs:
    - file:
        type: json
        filename: engine.log
stats:
  enabled: yes
outputs:
  - {module}:
      enabled: yes
      filename: receive.sock
      filetype: {mode}
{options}  - eve-log:
      enabled: yes
      filetype: file
      filename: copy.json
      types: [alert, flow]
""")
        datagram = mode == "unix_dgram"
        kind = socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM
        path = root / "receive.sock"
        with socket.socket(socket.AF_UNIX, kind) as server:
            server.settimeout(2)
            if not missing:
                server.bind(str(path))
                if not datagram:
                    server.listen()
            args = [Path(binary).resolve(), "-l", ".", "-k", "none", "-c", "test.yaml",
                    "--runmode", "single", "-S", "test.rules", "-r", "input.pcap"]
            p = subprocess.run(args, capture_output=True, timeout=15, cwd=root)
            if threaded:
                assert p.returncode == 1, (binary, module, mode, p.returncode, p.stderr[-512:])
                return
            assert p.returncode == 0, (binary, module, mode, p.stderr[-512:])
            log = [json.loads(line)["engine"]["message"]
                   for line in (root / "engine.log").read_text().splitlines()]
            copy = [json.loads(line) for line in (root / "copy.json").read_bytes().splitlines()]
            assert len(copy) == 6, (binary, module, mode, len(copy))
            if missing:
                assert not path.exists()
                assert any("Error connecting to socket" in line for line in log), log
                assert any("6 events were dropped" in line for line in log), log
                return
            chunks = records(server)
        if datagram:
            assert len(chunks) == {"eve-log": 6, "fast": 3, "stats": 1}[module], (
                binary, module, mode, [len(b) for b in chunks])
        data = b"".join(chunks)
        if module == "fast":
            assert data.count(b"[1:1:1] sample") == 3
            return data
        if module == "stats":
            assert any("Alerts: 3" in line for line in log), log
            counters = {}
            for row in data.decode().splitlines():
                fields = [v.strip() for v in row.split("|")]
                if fields[0] in {"decoder.pkts", "detect.alert", "flow.total"}:
                    counters[fields[0]] = int(fields[-1])
            assert len(counters) == 3 and all(n == 3 for n in counters.values()), counters
            return counters
        events = [json.loads(line) for line in data.splitlines()]
        assert events == copy
        # Compare alert order and teardown associations. Flow IDs and
        # the order of independent flow expirations are process specific.
        flows = {e["flow_id"]: e["src_port"] for e in events if e["event_type"] == "flow"}
        assert len(flows) == 3
        alerts = []
        for event in events:
            if event["event_type"] == "alert":
                assert flows[event["flow_id"]] == event["src_port"]
                alerts.append((event["pcap_cnt"], event["src_port"], event["alert"]["signature_id"]))
        assert len(alerts) == 3
        return alerts


def reconnect(binary, mode):
    """Replace the receiver while the same reader is paused on a FIFO."""
    with tempfile.TemporaryDirectory(prefix="sc-log-") as tmp:
        root = Path(tmp)
        fixture(root / "sample", [b"record.test"] + [b"other.test"] * 110)
        batch = (root / "sample").read_bytes()
        (root / "test.rules").write_text(
            'alert udp any any -> any any (content:"record"; sid:1;)\n')
        (root / "test.yaml").write_text(f"""%YAML 1.1
---
outputs:
  - eve-log:
      enabled: yes
      filename: events.sock
      filetype: {mode}
      types: [alert]
""")
        path = root / "events.sock"
        fifo = root / "queue"
        os.mkfifo(fifo)
        args = [Path(binary).resolve(), "-l", ".", "-k", "none", "-c", "test.yaml",
                "--runmode", "single", "-S", "test.rules", "-r", fifo]

        def receive(writer, data):
            datagram = mode == "unix_dgram"
            kind = socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM
            with socket.socket(socket.AF_UNIX, kind) as server:
                server.bind(str(path))
                server.settimeout(10)
                if not datagram:
                    server.listen()
                writer.write(data)
                if datagram:
                    row = server.recv(65536)
                else:
                    stream, _ = server.accept()
                    with stream:
                        stream.settimeout(10)
                        with stream.makefile("rb") as reader:
                            row = reader.readline()
                assert row.endswith(b"\n")
                event = json.loads(row)
                assert event["alert"]["signature_id"] == 1
            path.unlink()
            return event["pcap_cnt"]

        with fifo.open("r+b", buffering=0) as writer:
            # Start the first receiver before startup. The FIFO prevents
            # the engine from reading any packet before receive() binds.
            proc = subprocess.Popen(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                first = receive(writer, batch)
                second = receive(writer, batch[24:])
                writer.close()
                output, _ = proc.communicate(timeout=15)
                assert proc.returncode == 0, (binary, proc.returncode, output[-400:])
                assert (first, second) == (1, 112), (binary, mode, first, second)
            finally:
                writer.close()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


def check(reference, native=None):
    if os.name != "posix":
        print("Skipping local Unix socket output checks on this platform")
        return
    binaries = [reference] if native is None else [reference, native]
    for mode in ("unix_stream", "unix_dgram"):
        for module in ("eve-log", "fast", "stats"):
            results = [run(binary, module, mode) for binary in binaries]
            assert results[0] == results[-1], (mode, module, results)
        for binary in binaries:
            reconnect(binary, mode)
            run(binary, "eve-log", mode, missing=True)
            run(binary, "eve-log", mode, threaded=True)
    print("Verified 12 Unix socket cases including reconnects and disconnected and threaded outputs")


if __name__ == "__main__":
    check(*sys.argv[1:])
