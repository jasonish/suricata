"""Check cross-language logger state and lifetime using the in-memory DNS capture."""
import json
from pathlib import Path
import subprocess
import sys


def check(program, lib, root, config="engine/suricata.yaml"):
    out = root / f"logger-{program.name}"
    out.mkdir()
    rules = out / "empty.rules"
    rules.write_text("")
    args = [program, "-l", out, "-c", config, "-S", rules, "-k", "none",
            "--plugin", root / "capture.so", "--capture-plugin", "ci-capture",
            "--plugin", root / "loggers.so", "--plugin", lib / "libsuricata_rust_plugin.so"]
    module = ["--plugin", root / "example.so", "--set", "logging.outputs.0.console.enabled=no"]
    for name, extra in (("regular", []),
                        ("module", [*module, "--set", "outputs.1.eve-log.filetype=example",
                                    "--set", "outputs.1.eve-log.type=invalid"]),
                        ("legacy", [*module, "--set", "outputs.1.eve-log.type=example"])):
        result = subprocess.run([*args, *extra], text=True, capture_output=True, timeout=15)
        (out / f"{name}.log").write_text(result.stderr)
        assert result.returncode == 0, result.stderr
        assert "Packet 10.16.1.11 -> 10.16.1.1 (94 bytes)" in result.stderr, result.stderr
        assert "Flow 10.16.1.11:38295 -> 10.16.1.1:53" in result.stderr, result.stderr
        assert "Logger packets=1 flows=1 dns=1" in result.stderr
        assert "Flows started=1 finished=1 pending=0" in result.stderr
        raw = result.stdout if extra else (out / "eve.json").read_text()
        events = [json.loads(line) for line in raw.splitlines()]
        assert [e["event_type"] for e in events] == ["dns", "flow", "stats"], events
        dns, flow, stats = events
        assert dns["flow_id"] == flow["flow_id"]
        assert f'DNS id=56082 flow={flow["flow_id"]} tx=0' in result.stderr, result.stderr
        for e in (dns, flow):
            assert e["foobar"] == {"example": "eve-callback"}
            hook = e["rust_wrapped"]
            assert hook["has_flow"] and hook["flow_packets"] == 1
            assert hook["packet_accessors"]["frame_len"] == 94
            assert hook["packet_accessors"]["ip_proto"] == 17 and hook["packet_accessors"]["to_server"]
            assert hook["flow_accessors"]["src_ip"] == flow["src_ip"]
            assert hook["flow_accessors"]["dest_port"] == 53
            assert hook["flow_accessors"]["toserver_pkts"] == flow["flow"]["pkts_toserver"]
        assert not stats["rust_wrapped"]["has_flow"]
    # Two independent enrichers attempt to add the same fields. The failure
    # must reach the caller and both contexts must still close exactly once.
    fail = subprocess.run([*args, "--plugin", lib / "libsuricata_rust_plugin.so"],
                          capture_output=True, text=True, timeout=15)
    assert fail.returncode == 1 and "would overwrite EVE field" in fail.stderr, fail.stderr
    assert fail.stderr.count("Flows started=1") == 2, fail.stderr
    assert fail.stderr.count("Logger packets=1") == 1, fail.stderr
    print(program.name, "packet, flow, DNS, EVE fields and plugin failure cleanup passed")


if __name__ == "__main__":
    lib, root = [Path(s).resolve() for s in sys.argv[1:]]
    for host in [lib / "suricata", root / "simple", root / "cplusplus"]:
        check(host, lib, root)
