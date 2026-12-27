"""Compare startup, mapping errors and tenant ownership on VLAN-tagged input."""
from pathlib import Path
import json
import re
import subprocess
import sys
import tempfile

from check_tenants import prepare, records


def variants(base):
    yield "original", base
    for selector in ("auto", "direct", "device", "tunnel"):
        yield selector, base.replace("selector: vlan", f"selector: {selector}")
    device = base.replace("selector: vlan", "selector: device")
    yield "device-map", device.replace("vlan-id: 101", "device: test1").replace("vlan-id: 303", "device: test3")
    disabled = base.replace("  enabled: yes", "  enabled: no", 1)
    yield "disabled", disabled
    yield "disabled-zero", disabled.replace("loaders: 1", "loaders: 0")
    yield "disabled-tracking", base + "vlan:\n  use-for-tracking: no\n"
    for value in ("0", "1025", "-1", "words"):
        yield f"loaders-{value}", base.replace("loaders: 1", f"loaders: {value}")
    # Mapping and tenant lists are independent. In particular, a runtime
    # tenant registration may fill a hole in the table of known IDs.
    prefix, outputs = base.split("outputs:")
    outputs = "outputs:" + outputs
    tenants, mappings = prefix.split("  mappings:")
    no_tenants = tenants.split("  tenants:")[0]
    no_selector = "  selector: vlan\n"
    yield "no-selector", base.replace(no_selector, "")
    yield "empty", no_tenants + outputs
    yield "no-selector-no-tenants", no_tenants.replace(no_selector, "") + outputs
    yield "direct-empty", no_tenants.replace("selector: vlan", "selector: direct") + outputs
    yield "no-mappings", tenants + outputs
    yield "no-tenants", no_tenants + "  mappings:" + mappings + outputs
    yield "valid-then-duplicate", prefix + "    - vlan:\n      vlan-id: 101\n      tenant-id: 3\n" + outputs
    yield "unmapped", base.replace("vlan-id: 101", "vlan-id: 111").replace("vlan-id: 303", "vlan-id: 313")
    yield "above-table", base.replace("tenant-id: 1", "tenant-id: 4").replace("tenant-id: 3", "tenant-id: 5")
    yield "both-holes", base.replace("tenant-id: 1", "tenant-id: 2").replace("tenant-id: 3", "tenant-id: 2")
    for key, before, values in (
            ("vlan-id", "101", ("0", "4095", "303", "bad", None)),
            ("tenant-id", "1", ("0", "2", "3", "4", "text", None)),
            ("id", "1", ("words", None)),
            ("yaml", "1.yaml", ("unknown.yaml", None))):
        for value in values:
            replacement = f"      {key}: {value}\n" if value is not None else ""
            yield f"{key}-{value}", base.replace(f"      {key}: {before}\n", replacement)
    tunnel = base.replace("selector: vlan", "selector: tunnel").replace("vlan-id:", "tunnel-id:")
    tunnel += """decoder:
  tunnels:
    - id: 101
      type: vxlan
      src: 192.0.2.1
      dst: 192.0.2.2
      session: 123
"""
    for number in ("101", "0", "32767", "32768", "bad", "303"):
        yield f"tunnel-{number}", tunnel.replace("tunnel-id: 101", f"tunnel-id: {number}")


def run(binary, root, args, side):
    out = root / side
    out.mkdir()
    cmd = [binary, "-c", root / "0.yaml", "-l", out, "--runmode", "single", "-k", "none", *args]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=20)
    (out / "console").write_text(proc.stdout)
    assert proc.returncode in (0, 1), (out, proc.returncode)
    # Source locations and worker thread names are build-specific.
    messages = [line.split(" [", 1)[0] for line in proc.stdout.splitlines()
                if re.match(r"(Error|Warning): (detect|suricata|conf|conf-yaml-loader):", line)]
    rows = records(out) if not proc.returncode and "-r" in args else []
    return proc.returncode, messages, rows


def loader_logs(out, ids, count):
    # The loader threads interleave. Within each DL queue all startup
    # messages for a tenant must be complete before the next tenant.
    queues = {}
    assignments = []
    for line in (out / "engine.log").read_text().splitlines():
        row = json.loads(line)
        event = row["engine"]
        thread = event.get("thread_name", "")
        message = event["message"]
        if thread.startswith("DL#"):
            match = re.match(r"tenant id (\d+): Loading rule file:", message)
            if match:
                assignments.append((int(match[1]), thread))
        elif "detect loader threads" not in message and "tenant-id" not in message and \
                not message.startswith(("multi-tenant selector type", "tenants config path:")):
            continue
        queues.setdefault(thread, []).append((row["log_level"], event["module"], message))
    assert sorted(assignments) == sorted((tenant, f"DL#{1 + i % count:02}") for i, tenant in enumerate(ids)), out
    assert ("Info", "detect", f"using {count} detect loader threads") in queues["Suricata-Main"], out
    return queues


def loaders(reference, native, root, base):
    ids = (1, 3, 7, 20, 6, 9, 2)
    extra = ""
    for tenant in ids[2:]:
        (root / f"{tenant}.yaml").write_text((root / "1.yaml").read_text().replace("1.rules", f"{tenant}.rules"))
        (root / f"{tenant}.rules").write_text((root / "1.rules").read_text().replace("sid:11;", f"sid:{tenant + 10};"))
        extra += f"    - tenant:\n      id: {tenant}\n      yaml: {tenant}.yaml\n"
    text = base.replace("  mappings:", extra + "  mappings:") + """logging:
  default-log-level: config
  outputs:
    - file:
        type: json
        filename: engine.log
"""
    for n in (1, 2, 3, None, 8):
        (root / "0.yaml").write_text(text.replace("  loaders: 1\n", f"  loaders: {n}\n" if n else ""))
        results = []
        for side, binary in [("ref", reference), ("rust", native)]:
            dest = f"loaders-{n}-{side}"
            result = run(binary, root, ["-r", root / "input.pcap", "--no-random"], dest)
            assert not result[0], dest
            results.append((result, loader_logs(root / dest, ids, n or 4)))
        assert results[0] == results[1], n
    print(f"Matched five loader configurations with {len(ids)} tenants and per-thread diagnostic order")


def check(reference, native):
    root = Path(tempfile.mkdtemp(dir="target", prefix="tenant-startup.")).resolve()
    print(root, flush=True)
    base = prepare(root, "vlan").read_text()
    loaders(reference, native, root, base)
    total = rejected = 0
    for name, config in variants(base):
        (root / "0.yaml").write_text(config)
        for default in ("no", "yes"):
            for mode, args in (("test", ["-T"]), ("strict", ["--init-errors-fatal", "-r", root / "input.pcap"]),
                               ("replay", ["-r", root / "input.pcap"])):
                cmd = ["--set", f"multi-detect.default={default}", *args]
                case = f"{name}-{default}-{mode}"
                left = run(reference, root, cmd, f"{case}-reference")
                right = run(native, root, cmd, f"{case}-rust")
                assert left == right, (case, left, right)
                total += 1
                rejected += left[0]
    print(f"Matched {total} tenant startup and replay checks including {rejected} rejected configurations")


if __name__ == "__main__":
    check(*sys.argv[1:])
