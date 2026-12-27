"""Check protocol registration, rule validation and DNP3 packet vs transaction alerts."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import tempfile


TCP = "pop3 telnet websocket pgsql rdp rfb modbus dnp3 template smb mqtt ftp-data ftp imap smtp ssh tls http http1 http2 doh2"
UDP = "ike ikev2 quic tftp dhcp ntp snmp bittorrent-dht mdns"
BOTH = "krb5 enip ldap dcerpc nfs dns llmnr sip"
UUID = "12345678-0000-0000-0000-000012345678"
# Some malformed DNP3 object declarations are accepted with no filter.
# The replay below checks the actual matching behavior and the diagnostic.
VALIDATION = [
    ("dcerpc", "dcerpc.opnum", "0 1 1-2 0-0 1,2,3 2,4-9,16 <9 !22 65535 65536 65536-65537",
     "4<>5 3-2 1-2-3 1,,2 -2 5- 1, 1:3 foo 1|2"),
    ("dcerpc", "dce_opnum", "1 3-7 <6 2<>5 1-3,5", "3-1"),
    ("dcerpc", "dcerpc.iface", f"{UUID} {UUID},>1,any_frag {UUID},1 {UUID},any_frag", "invalid"),
    ("nfs", "nfs_procedure", "WRITE write !WRITE !read READ read Read PUTFH SETATTR 3 2<>4 !3 0 4294967295",
     "2:4 0-1 1,2 NOOPER 4294967296"),
    ("nfs", "nfs_version", "0 1 4 <2 =4 !3", "0<>4 18446744073709551615"),
    ("nfs", "nfs.version", "2 2<>4 4-5 !2", "3:5 UNKNOWN"),
    ("smb", "smb.version", "1 2", "0 3 >1 !2 <3 1<>2 1-2 1,2 4 255 256 abc"),
    ("dnp3", "dnp3_func dnp3.func", "1 read READ write 255 !read >3", "256 1,2 bad"),
    ("dnp3", "dnp3_obj dnp3.obj", "1,2 1,255 0,0 256,2 1 2,3,4 1,>1 bad", ""),
    ("dnp3", "dnp3_ind dnp3.ind", "1 class_1_events class_1_events,class_2_events device_restart 255 0xff",
     "65536 bad"),
]


def signature(proto, field="", sid=1):
    return f"alert {proto} any any -> any any ({field}sid:{sid};)\n"


def check(binaries, root):
    total = 0
    rules = root / "test.rules"
    minimal = root / "empty.yaml"
    minimal.write_text("%YAML 1.1\n---\n")

    def test(text, settings, expected=None, config="engine/suricata.yaml"):
        nonlocal total
        rules.write_text(text)
        options = [arg for item in settings for arg in ("--set", "app-layer.protocols." + item)]
        for binary in binaries:
            proc = subprocess.run([binary, "-T", "--init-errors-fatal", "-c", config, "-l", root,
                                   "-S", rules, *options], capture_output=True, text=True, timeout=30)
            if expected is None:
                expected = proc.returncode
            assert expected in (0, 1) and proc.returncode == expected, (
                binary, text, settings, config, expected, proc.returncode, proc.stderr)
        total += 1

    for proto in (TCP + " " + UDP + " " + BOTH).split():
        text = signature(proto)
        for value in (None, "yes", "no", "detection-only", "bad"):
            test(text, [] if value is None else [f"{proto}.enabled={value}"])
        key = {"http1": "http", "ftp-data": "ftp", "ikev2": "ike"}.get(proto, proto)
        for value in (None, "enabled=no", "tcp.enabled=no", "udp.enabled=no", "tcp.enabled=yes", "udp.enabled=yes",
                      "tcp.enabled=oops", "udp.enabled=oops"):
            test(text, [f"{key}.{value}"] if value else [], config=minimal)
        for transport in ("tcp", "udp"):
            test(text, [f"{key}.enabled=off", f"{key}.{transport}.enabled=ON"])
        test(text, [f"{key}.enabled=Detection-Only"])

    for proto, names in [("dns", "dns mdns llmnr doh2"), ("doh2", "doh2 http2"),
                         ("http", "http http2"), ("dcerpc", "dcerpc smb")]:
        test(signature(proto), [f"{name}.enabled=no" for name in names.split()], config=minimal)

    for proto, names, accepted, rejected in VALIDATION:
        config = ["dnp3.enabled=yes"] if proto == "dnp3" else []
        for name in names.split():
            for status, cases in enumerate((accepted, rejected)):
                for value in cases.split():
                    test(signature(proto, f"{name}:{value}; "), config, status)
    return total


def replay(binary, root, name):
    base = Path("../../verify/master/tests/dnp3")
    directory = root / name
    directory.mkdir()
    objects = ["22,1", "0x16,0x1", "026,01", "22,01", "22, 1", "22 ,1",
               "22,1,2", "bad", "256,1", "1", "22,>1", "22,2", "0,0", "0xff,1"]
    rules = directory / "test.rules"
    rules.write_text("".join(signature("dnp3", f"dnp3_obj:{item}; ", i)
                             for i, item in enumerate(objects, 1)) + signature("dnp3", sid=100))
    config = directory / "suricata.yaml"
    template = (base / "dnp3-dnp3_obj-alert/suricata.yaml").read_text()
    config.write_text(template.replace("app-layer:", "        - flow\n\napp-layer:", 1))
    proc = subprocess.run([binary, "-r", base / "dnp3-eve/input.pcap", "-k", "none",
                           "-c", config, "--runmode", "single",
                           "-l", directory, "-S", rules], capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, (binary, proc.stderr)
    if name == "native":
        assert proc.stderr.count("object filter") == 6, proc.stderr
    events = Counter()
    flows = set()
    alerted = set()
    with (directory / "eve.json").open() as log:
        for e in map(json.loads, log):
            if e["event_type"] == "alert":
                flows.add(e["flow_id"])
                events[e["alert"]["signature_id"], e["pcap_cnt"], e.get("tx_id"), e["app_proto"], e["direction"],
                       e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"], e["alert"]["action"]] += 1
            elif e["event_type"] == "flow" and e["flow"]["alerted"]:
                alerted.add(e["flow_id"])
    assert len(flows) == 1 and flows == alerted, (binary, flows, alerted)
    return events


def main(reference, native):
    with tempfile.TemporaryDirectory(dir="target") as tmp:
        root = Path(tmp).resolve()
        count = check((reference, native), root)
        print(f"Rule protocol and option checks matched on {count} cases")
        before = replay(reference, root, "reference")
        after = replay(native, root, "native")
        assert before == after, ((before - after).most_common(5), (after - before).most_common(5))
        assert before.total() == 965, before.total()
        print(f"DNP3 packet and transaction alerts matched on {before.total()} deliveries")


if __name__ == "__main__":
    main(*sys.argv[1:])
