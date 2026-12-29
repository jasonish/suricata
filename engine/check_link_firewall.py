"""Compare link and pre-flow policies with their carrier verdicts."""
from pathlib import Path
import struct
import sys
import tempfile

from check_message_hooks import replay
from check_shipped_rules import BASE


VLAN = "arp/detect-arp-03-vlan/input.pcap"
VXLAN = "arp/detect-arp-04-vxlan/vxlan-arp.pcap"
MIXED = "decode-arp-2/arp.pcap"
GRE = "decode-arp-3/arp-encap.pcap"
UDP = "dns/dns-eve/input.pcap"
TCP = "sip-tcp-method/sip-tcp.pcap"
IPV6 = "ipv6-evasion/ipv6-malformed-fragments-9/frag-9.pcap"


def policy(*selectors, header=False, silent=False):
    rows = []
    for i, selector in enumerate(selectors):
        test = "ether.hdr; bsize:14; " if header else ""
        alert = "" if silent and i == 0 else "alert; "
        rows.append(f"{selector} any any -> any any ({test}{alert}sid:{100+i};)\n")
    return "".join(rows)


def cases():
    links = (VLAN, VXLAN, MIXED, GRE)
    for capture in (*links, "decode-arp-1/input.pcap"):
        for selector in ("accept:hook ip:all", "drop:packet ip:all", "accept:hook arp:all",
                         "drop:packet arp:all", "accept:hook ether:all"):
            yield capture, policy(selector)
    for capture in (MIXED, UDP, TCP, IPV6, VXLAN):
        for selector in ("accept:hook ether:all", "drop:packet ether:all", "drop:packet ether:pre_flow",
                         "drop:packet arp:pre_flow", "accept:hook arp:all"):
            yield capture, policy(selector)
    for capture in links:
        yield capture, policy("accept:hook arp:pre_flow", "accept:hook arp:all")
        yield capture, policy("accept:hook ether:pre_flow", "drop:packet arp:all", "accept:hook ether:all")
        yield capture, policy("drop:packet arp:pre_flow", "accept:hook ether:all")
        yield capture, policy("accept:hook arp:pre_flow", "drop:packet ether:all")
        for action in ("drop:packet", "accept:hook"):
            yield capture, policy(f"{action} ether:all", header=True)
        for selector in ("drop:packet ip:pre_flow", "drop:packet tcp:pre_flow", "drop:packet udp:pre_flow",
                         "accept:hook ip:pre_flow", "drop:packet arp:pre_flow", "drop:packet ether:pre_flow"):
            yield capture, policy(selector)
    for capture in (VLAN, UDP, VXLAN, GRE):
        for silent in (False, True):
            yield capture, policy("accept:hook ether:pre_flow", silent=silent)
            for group in ("ether", "ip", "arp"):
                yield capture, policy("accept:hook ether:pre_flow", f"drop:packet {group}:all", silent=silent)
            yield capture, policy("accept:packet ether:pre_flow", "drop:packet ether:all", silent=silent)
            yield capture, policy("accept:hook ip:pre_flow", "drop:packet ether:all", silent=silent)


def unknown_types(root):
    # Both an 802.3 length field and an experimental EtherType leave
    # the Ethernet header available without a transport or IP tuple.
    path = root / "link.pcap"
    with path.open("wb") as stream:
        stream.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, kind in enumerate((46, 0x88b5)):
            frame = bytes.fromhex("020000000001020000000002") + struct.pack("!H", kind) + bytes(46)
            stream.write(struct.pack("<IIII", 1690000000, i, len(frame), len(frame)) + frame)
    for hook in ("ip:all", "ether:all", "arp:all", "ip:pre_flow", "ether:pre_flow",
                 "arp:pre_flow", "udp:pre_flow"):
        for action in ("drop:packet", "accept:hook"):
            yield path, policy(f"{action} {hook}")
    for group in ("ip", "ether", "arp"):
        yield path, policy("accept:hook ether:pre_flow", f"drop:packet {group}:all")


def untracked():
    # The inner ARP verdict decides whether the GRE carrier reaches
    # the ordinary filter. IGMP exercises both hooks without a flow.
    for capture in (GRE, "igmp/igmp-v3-queries-01/tcpdump-gh-igmpv3-queries.pcap",
                    "igmp/igmp-v1-v2-rgmp-01/wireshark-wiki-IGMP-dataset.pcap"):
        for default in ("accept:hook", "drop:packet"):
            for proto in ("ip", "ether"):
                for hook in ("pre_flow", "all"):
                    for action in ("accept:hook", "drop:packet"):
                        selector = f"{action} {proto}:{hook}"
                        # An Ethernet rule alone can leave the accepted
                        # IGMP trace without records. Keep a visible IP
                        # fallback so a missing inspection cannot pass.
                        fallback = default == "accept:hook" and capture != GRE and proto == "ether" and hook == "all"
                        yield capture, policy(selector, "drop:packet ip:all") if fallback else policy(selector), default
                        if hook == "pre_flow" and action == "accept:hook":
                            yield capture, policy(selector, "drop:packet ip:all"), default


def check(programs):
    root = Path(tempfile.mkdtemp(prefix="link-firewall.", dir="target")).resolve()
    print(root, flush=True)
    config = root / "suricata.yaml"
    base = BASE.read_text().replace("threaded: yes", "threaded: no")
    base = base.replace("- alert-debug:\n      enabled: no", "- alert-debug:\n      enabled: yes")
    config.write_text(base.replace("        - alert:", """        - arp
        - drop:
            alerts: yes
            flows: all
            verdict: yes
        - alert:"""))
    count = total = size = 0
    for capture, source in dict.fromkeys((*cases(), *unknown_types(root))):
        rules = root / f"{count}.rules"
        rules.write_text(source)
        records, length = replay(programs, root, config, rules, capture, count)
        total += records
        size += length
        count += 1
    for capture, source, default in untracked():
        settings = root / f"{count}.yaml"
        settings.write_text(config.read_text() + f"""
firewall:
  policies:
    packet:
      filter: ["{default}"]
""")
        rules = root / f"{count}.rules"
        rules.write_text(source)
        records, length = replay(programs, root, settings, rules, capture, count)
        total += records
        size += length
        count += 1
    print(f"Matched {count} link policies, {total} EVE records, counters and {size} text log bytes")


if __name__ == "__main__":
    check([Path(path).resolve() for path in sys.argv[1:]])
