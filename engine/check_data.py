"""Compare simultaneous file and directory streaming outputs."""
from pathlib import Path
import subprocess
from compare import proxy_capture
import sys
import tempfile


CONFIG = """%YAML 1.1
---
outputs:
  - tcp-data:
      enabled: yes
      type: both
  - http-body-data:
      enabled: yes
      type: both
"""


def replay(binary, root, name, source):
    out = root / name
    out.mkdir()
    subprocess.run([binary, "-l", out, "-c", root / "check.yaml", "-r", source,
                    "--runmode", "single", "-k", "none", "-S", "/dev/null"],
                   check=True, capture_output=True, timeout=60)
    return {p.relative_to(out): p.read_bytes() for p in out.rglob("*") if p.is_file()}


def pcap_filters(reference, rust, tests, root):
    """Compare bytes, ordering and captures suppressed altogether."""
    http = tests / "lua-output-http/input.pcap"
    mid = tests / "alert-testmyids-midstream5/input.pcap"
    tls = tests / "tls-dual-match-sni-cert/input.pcap"
    pass_rule = "pass tcp any any -> any any (flow:established; sid:1;)"
    cases = [
        (http, "use-stream-depth: yes", "stream.reassembly.depth=64", ""),
        (http, "use-stream-depth: off", "stream.reassembly.depth=64", ""),
        (http, "honor-pass-rules: true", "", pass_rule),
        (mid, "honor-pass-rules: yes", "stream.midstream=true stream.midstream-policy=pass-flow", ""),
        (mid, "honor-pass-rules: ON", "stream.midstream=false stream.midstream-policy=pass-flow", ""),
        (mid, "honor-pass-rules: no", "stream.midstream-policy=bypass", ""),
        (mid, "honor-pass-rules: yes", "stream.midstream-policy=bypass", ""),
        (mid, "honor-pass-rules: 1", "--simulate-ips stream.midstream-policy=drop-flow", ""),
        (tls, "use-stream-depth: yes", "app-layer.protocols.tls.encryption-handling=bypass", ""),
        (http, "honor-pass-rules: invalid", "", ""),
        (http, "use-stream-depth: invalid", "", ""),
    ]

    def capture(binary, output):
        output.mkdir()
        conf = output / "test.yaml"
        conf.write_text(f"""%YAML 1.1
---
outputs:
  - pcap-log:
      enabled: yes
      filename: sample.pcap
      {flag}
""")
        rules = output / "test.rules"
        rules.write_text(rule + "\n")
        command = [binary, "-l", output, "-c", conf, "-r", src, "--runmode", "single",
                   "-k", "none", "-S", rules, "--init-errors-fatal"]
        for option in options.split():
            command.extend([option] if option.startswith("--") else ["--set", option])
        result = subprocess.run(command, capture_output=True, timeout=60)
        files = sorted(output.glob("sample.pcap*"))
        if flag.endswith("invalid"):
            key = flag.split(":")[0].replace("use-stream-depth", "use_stream_depth")
            if result.returncode != 1 or f"{key} specified is invalid".encode() not in result.stderr or files:
                sys.exit(f"{binary} failed to reject {flag}")
        else:
            result.check_returncode()
        return [(p.name, proxy_capture(p.read_bytes()) if src == tls else p.read_bytes()) for p in files]

    for number, (src, flag, options, rule) in enumerate(cases):
        a = capture(reference, root / f"capture-{number}-ref")
        b = capture(rust, root / f"capture-{number}-rust")
        if a != b:
            sizes = [[(name, len(data)) for name, data in side] for side in (a, b)]
            sys.exit(f"pcap-log differs for {flag}, {options}, {rule}: {sizes}")
    print(f"PCAP output matched {len(cases)} depth, pass, bypass and validation checks")


def check(reference, rust):
    with tempfile.TemporaryDirectory(prefix="data.", dir="target") as folder:
        root = Path(folder)
        (root / "check.yaml").write_text(CONFIG)
        tests = Path(__file__).resolve().parents[3] / "verify/master/tests"
        pcap_filters(reference, rust, tests, root)
        source = tests / "lua-output-http/input.pcap"
        expected = replay(reference, root, "reference", source)
        actual = replay(rust, root, "rust", source)
        if not all(any(p.parent == Path(d) and b for p, b in expected.items()) for d in ("tcp", "http")):
            sys.exit("expected TCP and HTTP body streams")
        if expected != actual:
            changed = [str(p) for p in expected.keys() | actual.keys() if expected.get(p) != actual.get(p)]
            sys.exit(f"stream data differs in {sorted(changed)}")
        print(f"TCP and HTTP body outputs matched {len(actual)} files")


if __name__ == "__main__":
    check(*sys.argv[1:])
