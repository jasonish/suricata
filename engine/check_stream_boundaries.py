"""Compare raw TCP inspection timing across application message boundaries."""
from pathlib import Path
import sys
import tempfile

from check_protocol_packets import CAPTURES, configuration, exchanges, pair


def check(reference, native):
    root = Path(tempfile.mkdtemp(prefix="stream-boundaries.", dir="target")).resolve()
    print(root, flush=True)
    total = flows = pairs = 0
    configuration(root)
    for protocols, inputs in CAPTURES.items():
        if protocols in {"dhcp", "ike", "quic", "tftp", "ntp", "snmp", "bittorrent-dht"}:
            continue
        directory = root
        if protocols == "enip":
            # Capture timestamps span years. Give both runs a timeout
            # beyond the last packet so manager scheduling cannot vary
            # the flow retirement reason while testing raw detection.
            directory = root / protocols
            directory.mkdir()
            configuration(directory)
            config = directory / "test.yaml"
            config.write_text(config.read_text().replace("new: 500, closed: 500",
                "new: 410000000, established: 410000000, closed: 410000000"))
        rules = directory / (protocols.replace(" ", "-") + ".rules")
        rules.write_text("".join(
            f'alert tcp-stream any any -> any any (content:"|{octet}|"; sid:{sid};)\n'
            for sid, octet in enumerate(("00", "01", "0d", "20"), 1)))
        mixed = directory / "mixed" / rules.name
        mixed.parent.mkdir(exist_ok=True)
        size = 'alert tcp any any -> any any (dsize:>0; sid:1;)\n'
        mixed.write_text(size + 'alert tcp any any -> any any (flow:established; sid:2;)\n'
                         'alert tcp-stream any any -> any any (content:"|00|"; sid:3;)\n')
        for capture in inputs:
            if capture in ("serial", "noacks", "pipeline", "packed", "replies"):
                pcap = root / f"{capture}.pcap"
                exchanges(pcap, capture)
                label = capture
            else:
                path = Path("../../verify/master/tests") / capture
                pcap = path if path.suffix == ".pcap" else path / "input.pcap"
                label = pcap.parent.name
            if label in ("web", "llmnr-udp", "ldap-udp", "dns-single-request", "sip-options-method"):
                continue
            variants = [("", rules), ("mixed-", mixed)]
            # Once payload inspection ends, the packet size mask can
            # still be satisfied by stream data in this direction.
            if label.startswith(("ssh", "tls", "bug-8333", "imap-compress", "smtp-start",
                                 "pgsql-up", "ldap-start", "sslv2")):
                size_only = directory / "size" / rules.name
                size_only.parent.mkdir(exist_ok=True)
                size_only.write_text(size)
                variants.append(("size-", size_only))
            if label in ("enip-keywords", "nfs3-readdirplus", "dnp3-toclient-start"):
                # A packet without a reassembled stream can still match
                # tcp-stream. The explicit flow test requires stream data.
                fallback = directory / "fallback"
                fallback.mkdir(exist_ok=True)
                extra = fallback / rules.name
                extra.write_text("".join(
                    f'alert {proto} any any -> any any ({test}content:"|00|"; sid:{sid};)\n'
                    for sid, (proto, test) in enumerate((
                        ("tcp-stream", ""), ("tcp", "flow:only_stream; "),
                        ("tcp", ""), ("tcp-pkt", "")), 1)))
                variants.append(("fallback-", extra))
            for prefix, signatures in variants:
                for inline in (False, True):
                    name = f"{prefix}{label}-{int(inline)}"
                    a = pair(reference, native, directory, name, pcap, signatures, inline)
                    total += a[2]
                    flows += a[3]
                    pairs += 1
    assert (total, flows, pairs) == (22507, 844, 454), (total, flows, pairs)
    print(f"Matched {total} ordered stream and packet alerts and {flows} flows in {pairs} replays")


if __name__ == "__main__":
    check(*sys.argv[1:])
