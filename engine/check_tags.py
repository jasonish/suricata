"""Compare tag lifetimes, encoded wire packets and parent flows."""
from ipaddress import ip_address
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from check_packet_rules import check_declarations, signature
from check_protocol_packets import compare_order
from check_sticky_buffers import CONTEXT_CASES, SV, mqtt_fixture, replay


def declarations():
    for scope in ["host", "session"]:
        for tail in ["", ",1", ",dest", ",1,bytes,src", ",0,packets", ",3,packets,dst",
                     ",+3,packets", ",-1,seconds", ",2,minutes", ", 3 , packets , dst",
                     ",257,packets", ",4294967296,seconds", ",4,packets,other", ",2,bytes,dst,dst"]:
            yield signature("udp", f"tag:{scope}{tail};")


def fixture(path, session, multicast=False):
    pairs = [(5, 1), (5, 1), (5, 9), (5, 9), (1, 9), (1, 11), (5, 11)]
    with path.open("wb") as out:
        out.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, (src, dst) in enumerate(pairs):
            if session:
                src, dst = (1, 5) if i in (4, 5) else (5, 1)
            ether = bytes.fromhex("0011223344550011223344660800")
            data = b"mark" if i == 0 else b"also" if i == 3 else b"next"
            udp = struct.pack(">HHHH", 20000 + src, 20000 + dst, 12, 0) + data
            ip = struct.pack(">BBHHHBBH", 0x45, 0, 32, i, 0, 64, 17, 0)
            addresses = ip_address(f"192.0.2.{src}").packed + ip_address(f"192.0.2.{dst}").packed
            if multicast and i in (1, 3):
                # IGMPv2 queries share the sender with the UDP datagrams.
                ip = struct.pack(">BBHHHBBH", 0x45, 0, 28, i, 0, 1, 2, 0)
                packet = (bytes.fromhex("01005e0000010011223344660800") + ip + addresses[:4] +
                          ip_address("224.0.0.1").packed + bytes.fromhex("110aeef500000000"))
            else:
                packet = ether + ip + addresses + udp
            out.write(struct.pack(">IIII", 1700000000 + i * 2, 0, len(packet), len(packet)))
            out.write(packet)


def run(binary, root):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        result = subprocess.run([binary, "-c", "engine/suricata.yaml", "-S", root / "test.rules",
                                 "-l", tmp, "-r", root / "input.pcap", "--runmode", "single",
                                 "--init-errors-fatal", "-k", "none"], capture_output=True, text=True, timeout=30)
        assert result.returncode == 0, (binary, result.stderr)
        with (Path(tmp) / "eve.json").open() as f:
            rows = list(map(json.loads, f))
    owners = {e["flow_id"]: (e["src_ip"], e["dest_ip"]) for e in rows if e["event_type"] == "flow"}
    assert len(owners) == len(set(owners.values()))
    return [(e["event_type"], e.get("pcap_cnt"), e["timestamp"], owners[e["flow_id"]],
             e["src_ip"], e["dest_ip"], e.get("src_port"), e.get("dest_port"),
             e.get("packet"), e.get("packet_info"), e.get("alert", {}).get("signature_id"))
            for e in rows if e["event_type"] in ["alert", "packet"]]


def application_cases(root):
    # Check silent verdicts and both results of threshold filtering.
    fixture(root / "input.pcap", True)
    for extra in ("", "noalert;", "flowbits:noalert;",
                  "threshold:type limit,track by_src,count 1,seconds 4;",
                  "threshold:type threshold,track by_src,count 2,seconds 5;"):
        for action in ("alert", "drop", "pass"):
            yield "udp", root / "input.pcap", action, f'content:"mark"; tag:session,3,packets; {extra}'

    igmp = SV / "igmp/igmp-v1-v2-rgmp-01/wireshark-wiki-IGMP-dataset.pcap"
    for test in ("", "igmp.hdr; bsize:>0;", 'igmp.hdr; content:"|16|"; startswith;',
                 'igmp.hdr; content:"|11|"; startswith;'):
        for scope in ("session,4,packets", "host,5,packets,src", "host,6,packets,dst"):
            yield "igmp", igmp, "alert", f"{test} tag:{scope};"
    mixed = root / "multicast.pcap"
    fixture(mixed, False, multicast=True)
    for proto, test in (("udp", 'content:"mark";'), ("igmp", "igmp.hdr; bsize:>0;")):
        for limit in ("5,packets", "134,bytes", "5,seconds"):
            yield proto, mixed, "alert", f"{test} tag:host,{limit},src;"

    mqtt_fixture(root / "mqtt.pcap")
    for proto, field, case in CONTEXT_CASES:
        path = SV / case if case else root / "mqtt.pcap"
        test = f"{field}; bsize:>0;"
        yield proto, path, "alert", f"{test} tag:session,4,packets; noalert;"
        for action in ("alert", "drop", "pass"):
            yield proto, path, action, f"{test} tag:session,4,packets;"
            # Include loopback, protocol handoff and responses in the
            # opposite direction from the packet that delivered them.
            if proto in ("http", "http2", "ftp", "dns", "tls", "smtp"):
                for side in ("src", "dst"):
                    yield proto, path, action, f"{test} tag:host,4,packets,{side};"


def check_flow_cap(reference, native, root):
    # One 64-byte hash row and room for one or two IPv4 UDP flows.
    # A host match can start on either side of the allocation failure.
    path = root / "limited.pcap"
    fixture(path, False)
    for slots in (1, 2):
        extra = ("--set", "flow.hash-size=1", "--set", "flow.prealloc=0",
                 "--set", f"flow.memcap={64 + 296 * slots}", "--set", "flow.memcap-policy=ignore")
        for marker in ("mark", "also"):
            for silent in ("", "noalert;"):
                test = f'content:"{marker}"; tag:host,5,packets,src; {silent}'
                (root / "test.rules").write_text(signature("udp", test))
                for inline in (False, True):
                    label = slots, marker, silent, inline
                    a, b = (replay(binary, root, "udp", path, inline, extra, tagged=True)
                            for binary in (reference, native))
                    assert a[2] == b[2] and len(a[2]) == slots, label
                    compare_order(label, a, b)
                    assert any(e["event_type"] == "packet" for e in a[1][None]), label
    print("Matched 16 host tag pairs with flow allocation failures")


def check_applications(reference, native, root):
    pairs = packets = alerts = synthetic = untracked = 0
    for proto, path, action, options in application_cases(root):
        text = signature(proto, options).replace("alert ", f"{action} ", 1)
        (root / "test.rules").write_text(text)
        for inline in (False, True):
            label = proto, path, action, options, inline
            a, b = (replay(binary, root, proto, path, inline, tagged=True)
                    for binary in (reference, native))
            assert a[2] == b[2], label
            compare_order(label, a, b)
            for group in a[1].values():
                for row in group:
                    alerts += row["event_type"] == "alert"
                    if row["event_type"] == "packet":
                        packets += 1
                        untracked += "flow_id" not in row
                        synthetic += row["pkt_src"] == "stream (detect/log)"
            pairs += 1
    assert packets and alerts and synthetic and untracked
    print(f"Matched {pairs} tag action pairs with {alerts} alerts and {packets} packets, "
          f"including {synthetic} synthetic and {untracked} untracked")


def main(reference, native):
    cases = packets = 0
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp)
        count = check_declarations(reference, native, root, declarations)
        for scope, side in [("host", "src"), ("host", "dst"), ("session", None)]:
            fixture(root / "input.pcap", scope == "session")
            for spec in ["3,packets", "138,bytes", "137,bytes", "8,seconds", "0,packets"]:
                for repeat in [False, True]:
                    trigger = 'pcre:"/mark|also/";' if repeat else 'content:"mark";'
                    tag = f"tag:{scope},{spec}" + (f",{side}" if side else "")
                    (root / "test.rules").write_text(signature("udp", f"{trigger} {tag};"))
                    before, after = [run(binary, root) for binary in [reference, native]]
                    assert before and before == after, (tag, repeat, before, after)
                    packets += sum(row[0] == "packet" for row in before)
                    cases += 1
        check_flow_cap(reference, native, root)
        check_applications(reference, native, root)
    print(f"Matched {count} tag declarations, {cases} replays and {packets} tagged packet records")


if __name__ == "__main__":
    main(*sys.argv[1:])
