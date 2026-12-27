"""A closed offline DNS and HTTP workload for check_swap.py."""
from collections import Counter
from ipaddress import IPv6Address
import json
import struct

from audit_records import fingerprint


def connection(client, rounds):
    # One IPv6 resolver flow and one IPv4 persistent HTTP connection
    # per client. All packet timestamps are assigned when interleaving.
    query_name = b"\x03www\x07example\x03org\x00\x00\x1c\x00\x01"
    src = IPv6Address("2001:db8::1").packed
    dst = IPv6Address("2001:db8::53").packed
    answer = struct.pack(">HHHIH", 0xc00c, 28, 1, 60, 16) + IPv6Address("2001:db8::80").packed

    def dns(n, reply):
        message = struct.pack(">6H", n, 0x8180 if reply else 0x0100, 1, int(reply), 0, 0)
        message += query_name + (answer if reply else b"")
        port = 30000 + client
        a, b, sp, dp = (dst, src, 53, port) if reply else (src, dst, port, 53)
        udp = struct.pack(">HHHH", sp, dp, len(message) + 8, 0) + message
        return struct.pack(">IHBB", 6 << 28, len(udp), 17, 64) + a + b + udp

    sequence = [100, 400]

    def tcp(direction, flags, body=b""):
        a, b = (0xc0000201, 10000 + client), (0xc6336401, 80)
        if direction:
            a, b = b, a
        seq = sequence[direction]
        ack = sequence[1 - direction] if flags & 16 else 0
        sequence[direction] += len(body) + int(bool(flags & 3))
        ip = struct.pack(">BBHHHBBHII", 0x45, 0, 40 + len(body), 0, 0, 64, 6, 0, a[0], b[0])
        header = struct.pack(">HHIIHHHH", a[1], b[1], seq, ack, 0x5000 | flags, 32768, 0, 0)
        return ip + header + body

    for n in range(rounds):
        yield dns(n + 1, False)
        yield dns(n + 1, True)
        if n == 0:
            yield tcp(0, 2)
            yield tcp(1, 18)
            yield tcp(0, 16)
        yield tcp(0, 24, f"GET /items/{client}-{n}.txt HTTP/1.1\r\nHost: www.example.org\r\n\r\n".encode())
        yield tcp(1, 24, b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1024\r\n\r\n"
                  + b"sample item 123\n" * 64)
        yield tcp(0, 16)
    yield tcp(0, 17)
    yield tcp(1, 17)
    yield tcp(0, 16)


def workload(root, batches, patterns, flows):
    if not 2 <= flows <= 11000 or flows % 2 or not 1 <= batches <= 1000:
        raise ValueError("expected 2 to 11000 flows in pairs and 1 to 1000 rounds")
    if patterns < 3:
        raise ValueError("expected at least 3 application rules")
    clients = flows // 2
    with (root / "rules").open("w") as rules:
        rules.write('alert dns any any -> any 53 (dns.query; content:"www.example.org"; sid:1;)\n')
        rules.write('alert http any any -> any 80 (http.uri; content:"/items/"; sid:2;)\n')
        rules.write('alert http any 80 -> any any (http.stat_code; content:"200"; sid:3;)\n')
        for sid in range(4, patterns + 1):
            rules.write(f'alert http any any -> any 80 (http.uri; content:"/other/{sid}"; sid:{sid};)\n')
    with (root / "input.pcap").open("wb") as output:
        output.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        count = 0
        # Keep all clients active without clock jumps across the timeout
        # boundary. Capture timestamps do not model the measured replay rate.
        streams = (connection(i, batches) for i in range(clients))
        for block in zip(*streams, strict=True):
            for data in block:
                sec, usec = divmod(count, 1_000_000)
                output.write(struct.pack(">IIII", 1700000000 + sec, usec, len(data), len(data)) + data)
                count += 1
    assert count == clients * (5 * batches + 6)
    return count


def inspect(result, metrics, packets, flows):
    """Check the generated population before comparing against another run."""
    clients = flows // 2
    rounds = (packets // clients - 6) // 5
    transactions = clients * rounds
    expected = Counter(dns=2 * transactions, http=transactions, fileinfo=transactions,
                       alert=3 * transactions, flow=flows)
    kinds = Counter()
    progress = Counter()
    labels = {}
    ids = {}
    summaries = {}
    wire = []
    stats = None
    with (result / "logs/eve.json").open() as events:
        for row in map(json.loads, events):
            kind = row["event_type"]
            if kind == "stats":
                stats = row["stats"]
                continue
            kinds[kind] += 1
            udp = row["proto"] == "UDP"
            client = max(row["src_port"], row["dest_port"]) - (30000 if udp else 10000)
            if (row["proto"] not in ("UDP", "TCP") or not 0 <= client < clients or
                    min(row["src_port"], row["dest_port"]) != (53 if udp else 80)):
                raise ValueError(f"unexpected endpoints in {kind}")
            flow = 2 * client + int(udp)
            ident = row["flow_id"]
            if ids.setdefault(flow, ident) != ident or labels.setdefault(ident, flow) != flow:
                raise ValueError(f"flow association changed for {kind} on flow {flow}")
            # This is the only variable field in a non-stats event. Keep all
            # other fields and the complete packet event sequence.
            row["flow_id"] = flow
            if kind == "flow":
                counters = row["flow"]
                counts = counters["pkts_toserver"], counters["pkts_toclient"], counters["tx_cnt"]
                target = (rounds, rounds, 2 * rounds) if udp else (4 + 2 * rounds, 2 + rounds, rounds)
                if flow in summaries or counts != target:
                    raise ValueError(f"invalid final record for flow {flow}: {counts}")
                summaries[flow] = fingerprint(row)
                continue
            sid = row["alert"]["signature_id"] if kind == "alert" else None
            key = flow, kind, sid
            index = progress[key]
            progress[key] += 1
            if kind == "alert":
                if sid not in ((1,) if udp else (2, 3)):
                    raise ValueError(f"unexpected signature {sid} on flow {flow}")
                tx = row["tx_id"]
                if udp:
                    index *= 2
            elif kind == "dns" and udp:
                tx = row["dns"]["tx_id"]
                if row["dns"]["id"] != index // 2 + 1:
                    raise ValueError("DNS query and reply do not match")
            elif kind == "http" and not udp:
                tx = row["tx_id"]
            elif kind == "fileinfo" and not udp:
                info = row["fileinfo"]
                if info["size"] != 1024 or info["state"] != "CLOSED":
                    raise ValueError("incomplete HTTP file")
                tx = info["tx_id"]
            else:
                raise ValueError(f"unexpected {kind} on flow {flow}")
            if tx != index or index >= (2 if udp else 1) * rounds:
                raise ValueError(f"unexpected {kind} transaction {tx} on flow {flow}, expected {index}")
            wire.append(fingerprint(row))

    if kinds != expected or len(ids) != flows or stats is None:
        raise ValueError(f"unexpected records {kinds}, expected {expected} on {flows} flows")
    size = (result.parent / "input.pcap").stat().st_size - 24 - 16 * packets
    counters = stats["decoder"], stats["app_layer"], stats.get("ips")
    observed = (stats["decoder"]["pkts"], stats["decoder"]["bytes"], stats["flow"]["total"],
                stats["detect"]["alert"], stats["app_layer"]["tx"]["dns_udp"], stats["app_layer"]["tx"]["http"])
    if observed != (packets, size, flows, expected["alert"], expected["dns"], expected["http"]):
        raise ValueError(f"unexpected final counters {observed}")
    metrics.update(packets=packets, bytes=size, alerts=kinds["alert"], flows=flows,
                   dns=kinds["dns"], http=kinds["http"], files=kinds["fileinfo"],
                   lost_packets=packets - observed[0], pps=round(packets / metrics["seconds"]))
    return metrics, (wire, summaries, counters)
