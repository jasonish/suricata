"""Compile a v1 packet keyword module and exercise its declarations and data."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import check_tenants

from check_workers import fixture


# Use the example's own state, but fail one open across all workers.
# Every earlier successful open must unwind without inspecting input.
FAILURE = r"""
#include <stdatomic.h>
#include <stdio.h>
#define sc_keyword_worker_open_v1 example_open
#define sc_keyword_worker_close_v1 example_close
#include "packet-keyword.c"
#undef sc_keyword_worker_open_v1
#undef sc_keyword_worker_close_v1
static atomic_flag failed = ATOMIC_FLAG_INIT;
int sc_keyword_worker_open_v1(size_t index)
{
    if (index == 0 && !atomic_flag_test_and_set(&failed))
        return -1;
    fprintf(stderr, "opened %zu\n", index);
    return example_open(index);
}
void sc_keyword_worker_close_v1(size_t index)
{
    if (index >= 2 || !active[index])
        fprintf(stderr, "wrong worker\n");
    fprintf(stderr, "closed %zu\n", index);
    example_close(index);
}
"""


def check(program, root, flags):
    root.mkdir()
    module = root / "keywords.so"
    source = Path(__file__).resolve().parents[1] / "examples/plugins/c-custom-loggers/packet-keyword.c"
    cc = ["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC", *flags]
    subprocess.run([*cc, source, "-o", module], check=True)
    combined = root / "combined.so"
    subprocess.run([*cc, source, source.with_name("rust-engine.c"),
                    source.parents[1] / "c-json-filetype/rust-engine.c", "-o", combined], check=True)
    shim = root / "failure.c"
    shim.write_text(FAILURE)
    failing = root / "failed.so"
    subprocess.run([*cc, shim, "-I", source.parent, "-o", failing], check=True)
    config = root / "module.yaml"
    config.write_text(f"""%YAML 1.1
---
plugins:
  - {module}
threading:
  set-cpu-affinity: yes
  cpu-affinity:
    worker-cpu-set:
      threads: 3
      cpu: [all]
logging:
  outputs:
    - file:
        filename: engine.log
outputs:
  - eve-log:
      enabled: yes
      types: [alert]
""")
    rules = root / "test.rules"
    capture = root / "input.pcap"
    fixture(capture)

    def run(*args, ok=True):
        result = subprocess.run([program, "-c", config, "-l", root, *args], capture_output=True,
                                text=True, timeout=30)
        assert result.returncode == (0 if ok else 1), (args, result.stdout, result.stderr)
        if "--runmode" in args:
            assert "Started 3 offline flow workers" in result.stderr, result.stderr
        return result.stdout

    for listing in ["--list-keywords", "--list-keywords=all", "--list-keywords=csv"]:
        text = run(listing)
        for name in ["example.ttl", "example.dport"]:
            assert text.count(name) == 1, (listing, name)
    metadata = json.loads(run("--list-keywords=json"))
    assert "negated" in metadata["example.ttl"]["features"]
    assert "destination port" in run("--list-keywords=example.dport")
    run("--plugin", module, "--list-keywords", ok=False)
    for arg in ("256", "no", "previous"):
        rules.write_text(f"alert udp any any -> any any (example.ttl:{arg}; sid:6;)\n")
        run("-S", rules, "-T", ok=False)
    rules.write_text("""alert udp any any -> any any (requires: keyword example.ttl; example.ttl:64; example.dport:9000; EXAMPLE.TTL:previous; sid:1;)
alert udp any any -> any any (example.ttl:!64; sid:2;)
alert udp any any -> any any (example.dport:!9000; sid:3;)
alert udp any any -> any any (example.ttl:63; sid:4;)
""")
    run("-S", rules, "-T")
    run("-r", capture, "-S", rules, "--runmode", "autofp", "-k", "none")
    events = [json.loads(line) for line in (root / "eve.json").read_text().splitlines()]
    actual = sorted((e["pcap_cnt"], e["alert"]["signature_id"]) for e in events)
    assert actual == [(n, 1 if ((n - 1) // 200) % 2 == 0 else 3) for n in range(1, 1601)], (
        len(actual), actual[:3], actual[-3:])
    print(f"{program} matched 2 registered packet keywords and 1600 ordered packet decisions")
    for mode, workers in [("single", 1), ("autofp", 3)]:
        output = root / mode
        output.mkdir()
        failed = output / "test.yaml"
        failed.write_text(config.read_text().replace(str(module), str(failing)))
        result = subprocess.run([program, "-c", failed, "-l", output, "-r", capture,
                                 "-S", rules, "--runmode", mode, "-k", "none"],
                                capture_output=True, text=True, timeout=10)
        assert result.returncode == 1 and "keyword example.ttl" in result.stderr, result.stderr
        lines = result.stderr.splitlines()
        assert "wrong worker" not in lines, lines
        for index, total in [(0, workers - 1), (1, workers)]:
            assert lines.count(f"opened {index}") == lines.count(f"closed {index}") == total, lines
        assert not (output / "eve.json").read_bytes()
    print(f"{program} cleaned up keyword workers on failed startup")
    check_reload(program, root / "tenants", combined)


def check_reload(program, root, module):
    root.mkdir()
    config = check_tenants.prepare(root, "vlan")
    with config.open("a") as output:
        output.write(f"""  - eve-log:
      enabled: yes
      filetype: example
      types: [flow]
plugins:
  - {module}
""")
    for tenant in [0, 1, 3]:
        rules = root / f"{tenant}.rules"
        rules.write_text(rules.read_text().replace('content:"test"', 'example.dport:32000'))
    expected = check_tenants.run(program, root, "single", [])
    assert {row[5] for row in expected if row[1] == "alert"} >= {11, 13}

    def command(text, ok=True):
        reply = json.loads(subprocess.check_output(
            [program.with_name("suricatasc"), path, "-c", text], timeout=5))
        assert reply["return"] == ("OK" if ok else "NOK"), reply
        return reply["message"]

    def replay(label):
        directory = root / label
        directory.mkdir()
        command(f"pcap-file {root / 'input.pcap'} {directory}")
        for _ in range(250):
            if not command("pcap-file-number") and command("pcap-current") == "None":
                return check_tenants.records(directory)
            time.sleep(0.02)
        raise TimeoutError("waiting for the tenant replay")

    with tempfile.TemporaryDirectory() as tmp, (root / "control.log").open("w") as log:
        path = Path(tmp) / "socket"
        process = subprocess.Popen([program, "-c", config, "-l", root, "-k", "none",
                                    "--init-errors-fatal", f"--unix-socket={path}"],
                                   stdout=log, stderr=log)
        try:
            for _ in range(250):
                if path.exists() or process.poll() is not None:
                    break
                time.sleep(0.02)
            assert path.is_socket(), (root / "control.log").read_text()
            original = rules.read_text()
            rules.write_text(original.replace("32000", "invalid"))
            # Global reload leaves tenant rules alone. Require a failed
            # tenant reload to preserve the registered keyword and SID.
            command("reload-rules")
            command("reload-tenants", ok=False)
            assert replay("rollback") == expected
            rules.write_text(original.replace("sid:13", "sid:23"))
            command("reload-tenants")
            assert replay("reloaded") == [
                (*row[:5], 23, *row[6:]) if row[5] == 13 else row for row in expected]
            command("shutdown")
            assert process.wait(timeout=5) == 0
        finally:
            if process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
    messages = (root / "control.log").read_text().splitlines()
    assert messages.count("Logger packets=6 flows=6 dns=0") == 2, messages
    assert messages.count("EVE records: 6") == 2, messages
    print(f"{program} preserved keyword registrations on tenant reload and rollback")


if __name__ == "__main__":
    check(Path(sys.argv[1]), Path(sys.argv[2]).resolve(), ["-Iengine"])
