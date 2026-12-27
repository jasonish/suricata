"""Compare tenant rule selection and EVE ownership on tagged and untagged traffic."""
from ipaddress import ip_address
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


def prepare(root, selector, *, short=False):
    for tenant in [0, 1, 3]:
        (root / f"{tenant}.rules").write_text(
            f'alert udp any any -> any any (msg:"tenant {tenant}"; content:"test"; sid:{10 + tenant};)\n')
        (root / f"{tenant}.yaml").write_text(f"""%YAML 1.1
---
default-rule-path: {root}
rule-files:
  - {tenant}.rules
""")
    yaml = root / "0.yaml"
    with yaml.open("a") as f:
        f.write(f"""multi-detect:
  enabled: yes
  selector: {selector}
  loaders: 1
  config-path: {root}
  tenants:
    - tenant:
      id: 1
      yaml: 1.yaml
    - tenant:
      id: 3
      yaml: 3.yaml
outputs:
  - eve-log:
      enabled: yes
      filename: eve.json
      types:
        - alert
        - flow
""")
    if selector == "vlan":
        yaml.write_text(yaml.read_text().replace("outputs:", """  mappings:
    - vlan:
      vlan-id: 101
      tenant-id: 1
    - vlan:
      vlan-id: 303
      tenant-id: 3
outputs:"""))
    with (root / "input.pcap").open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, tags in enumerate([[], [101], [303], [101, 303], [303, 101], [222]]):
            ether = bytes.fromhex("001122334455001122334466")
            for vlan in tags:
                ether += struct.pack(">HH", 0x8100, vlan)
            udp = struct.pack(">HHHH", 31000 + i, 32000, 13 if short else 12, 0) + b"test"
            ip = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0)
            packet = (ether + b"\x08\x00" + ip + ip_address("192.0.2.1").packed +
                      ip_address("192.0.2.2").packed + udp)
            out.write(struct.pack(">IIII", 1700000000, i, len(packet), len(packet)))
            out.write(packet)
    return yaml


def records(output):
    with (output / "eve.json").open() as log:
        events = [e for e in map(json.loads, log) if e["event_type"] in ("alert", "flow")]
    owners = {e["flow_id"]: e["src_port"] for e in events if e["event_type"] == "flow"}
    assert len(owners) == len(set(owners.values())) == 6, events
    assert all(owners[e["flow_id"]] == e["src_port"] for e in events)
    return sorted((e["src_port"], e["event_type"], e.get("tenant_id"), e.get("vlan"),
                   e.get("pcap_cnt"), e.get("alert", {}).get("signature_id"),
                   e.get("alert", {}).get("tenant_id")) for e in events)


def run(binary, root, mode, args, *, decoder=False, conflict=False):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        result = subprocess.run([binary, "-c", root / "0.yaml", "-k", "none", "-l", tmp, "-r", root / "input.pcap",
                                 "--runmode", mode, "--init-errors-fatal", *args],
                                capture_output=True, text=True, timeout=30)
        if conflict:
            assert result.returncode == 1 and "dataset" in result.stderr, (binary, result.stderr)
            return
        assert result.returncode == 0, (binary, result.stderr)
        if decoder:
            with (Path(tmp) / "eve.json").open() as log:
                return sorted((e["pcap_cnt"], e.get("vlan"), e.get("tenant_id"),
                               e["alert"].get("tenant_id"),
                               e["alert"]["signature_id"]) for e in map(json.loads, log)
                              if e["event_type"] == "alert")
        return records(Path(tmp))


def shared(root, reference, native):
    args = ["--set", "multi-detect.default=yes"]
    prepare(root, "vlan")
    (root / "1.rules").write_text(
        "alert udp any any -> any any (hostbits:set,active; sid:11;)\n"
        "alert udp any any -> any any (ip.src; dataset:set,seen,type ipv4; sid:12;)\n")
    (root / "3.rules").write_text(
        "alert udp any any -> any any (hostbits:isset,active; sid:31;)\n"
        "alert udp any any -> any any (ip.src; dataset:isset,seen; sid:32;)\n"
        "alert udp any any -> any any (ip.src; dataset:isset,separate,type ipv4; sid:33;)\n")
    # A single worker orders the writes on VLAN 101 before reads on 303.
    before, after = [run(binary, root, "single", args) for binary in (reference, native)]
    assert before == after, (before, after)
    assert [e[5] for e in before if e[1] == "alert" and e[2] == 3] == [31, 32, 31, 32]
    (root / "3.rules").write_text("alert udp any any -> any any (ip.src; dataset:isset,seen,type string; sid:33;)\n")
    for binary in (reference, native):
        run(binary, root, "single", args, conflict=True)

    # An incomplete UDP datagram has no flow. Both VLAN tags and the
    # selected rule's tenant must still be present on its decoder alert.
    for selector in ("vlan", "direct"):
        prepare(root, selector, short=True)
        for tenant in (0, 1, 3):
            (root / f"{tenant}.rules").write_text(
                f"alert pkthdr any any -> any any (decode-event:udp.pkt_too_small; sid:{tenant + 1};)\n")
        options = args + (["--set", "pcap-file.tenant-id=3"] if selector == "direct" else [])
        for mode in ("single", "autofp"):
            a, b = [run(binary, root, mode, options, decoder=True) for binary in (reference, native)]
            assert len(a) == 6 and a == b, (selector, mode, a, b)
    print("Matched tenant host bits, shared datasets, conflict handling and decoder alerts")


def main(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        tests = 0
        for selector in ["direct", "vlan"]:
            prepare(root, selector)
            for mode in ["single", "autofp"]:
                for fallback in ["yes", "no"]:
                    for tenant in ([None, 1, 2, 3, 4] if selector == "direct" else [None]):
                        args = ["--set", f"multi-detect.default={fallback}"]
                        if tenant is not None:
                            args.extend(["--set", f"pcap-file.tenant-id={tenant}"])
                        before, after = [run(binary, root, mode, args) for binary in [reference, native]]
                        assert before == after, (selector, mode, tenant, fallback, before, after)
                        tests += 1
        shared(root, reference, native)
        print(f"Matched {tests} tenant selections including VLAN stacks and direct replay")


if __name__ == "__main__":
    main(*sys.argv[1:])
