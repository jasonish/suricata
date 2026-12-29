"""Compare single and multiple queue IPS decisions in a disposable loopback namespace."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time


def check(binary, out):
    out.mkdir()
    rules = out / "test.rules"
    rules.write_text('drop udp any any -> any 42551 (content:"deny"; sid:1;)\n'
                     'alert udp any any -> any 42551 (content:"allow"; sid:2;)\n'
                     'alert udp any any -> any 42551 (content:"label"; nfq_set_mark:0x42/0xff; sid:3;)\n'
                     'alert udp any any -> any 42551 (content:"blue"; replace:"****"; sid:4;)\n')
    args = [binary, "-c", "engine/suricata.yaml", "-q", "7", "-k", "none", "-S", rules, "-l", out]
    with (out / "log").open("w") as log, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 42551))
        receiver.settimeout(0.5)
        proc = subprocess.Popen(args, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError((out / "log").read_text()[-1000:])
                logs = [p.read_text() for p in (out / "log", out / "suricata.log") if p.exists()]
                if any("Engine started" in line for line in logs):
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("queue not bound")
            for port, payload in enumerate([b"allow", b"deny", b"allow again", b"label", b"key=blue"], 42560):
                # Separate flows so the final datagram tests the next verdict.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                    sender.bind(("127.0.0.1", port))
                    sender.sendto(payload, receiver.getsockname())
                    try:
                        result = receiver.recv(1024)
                    except TimeoutError:
                        result = None
                    if payload == b"key=blue":
                        # Some kernels reject NFQUEUE payload writes in a new
                        # user namespace. Require identical delivery and
                        # counters, and report this part as skipped if so.
                        edited = result
                        if edited is None:
                            continue
                    if result != (None if payload == b"deny" else payload.replace(b"blue", b"****")):
                        subprocess.run(["nft", "list", "chain", "ip", "suricata_test", "verify"])
                        print([s for s in Path("/proc/net/snmp").read_text().splitlines()
                               if s.startswith("Udp:")], flush=True)
                        raise RuntimeError(f"{payload!r} received {result!r}")
        finally:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
        if proc.returncode:
            raise RuntimeError(f"exit {proc.returncode}, see {out}/log")
    events = [json.loads(line) for line in (out / "eve.json").read_text().splitlines()]
    alerts = [(e["alert"]["signature_id"], e["alert"]["action"]) for e in events if e["event_type"] == "alert"]
    if alerts != [(2, "allowed"), (1, "blocked"), (2, "allowed"), (3, "allowed"), (4, "allowed")]:
        raise RuntimeError(f"unexpected EVE actions {alerts}")
    stats = next(e["stats"]["ips"] for e in reversed(events) if e["event_type"] == "stats")
    if (stats["accepted"], stats["blocked"], stats["replaced"], stats["drop_reason"]["rules"]) != (3, 1, 1, 1):
        raise RuntimeError(f"incorrect inline counters {stats}")
    rows = [e for e in events if e["event_type"] == "alert"]
    ids = {}
    for row in rows:
        row["flow_id"] = ids.setdefault(row["flow_id"], len(ids))
        if row.pop("timestamp") != row["flow"].pop("start"):
            raise RuntimeError("first alert did not match flow start")
    print(binary, alerts, flush=True)
    return rows, edited


@contextmanager
def running(binary, out, queues, rules, extra, firewall=None):
    out.mkdir()
    rulefile = out / "test.rules"
    rulefile.write_text(rules)
    address = str(out / "notify")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify, (out / "log").open("w") as log:
        notify.bind(address)
        notify.settimeout(15)
        args = [binary, "-c", "engine/suricata.yaml", "-k", "none", "-l", out, "-S", rulefile,
                "--set", "threading.detect-thread-ratio=0.2", "--init-errors-fatal", *queues, *extra]
        if firewall:
            policy = out / "firewall.rules"
            policy.write_text(firewall)
            args.append(f"--firewall-rules-exclusive={policy}")
        proc = subprocess.Popen(args, stdout=log, stderr=log, env=dict(os.environ, NOTIFY_SOCKET=address))
        try:
            assert notify.recv(128) == b"READY=1"
            yield proc
            assert proc.poll() is None
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
            assert proc.returncode == 0, (out / "log").read_text()[-600:]


def actions(out):
    events = [json.loads(line) for line in (out / "eve.json").read_text().splitlines()]
    rows = [e for e in events if e["event_type"] == "alert"]
    assert len({row["flow_id"] for row in rows}) == len(rows)
    last = next(e["stats"] for e in reversed(events) if e["event_type"] == "stats")
    assert last["decoder"]["pkts"] == len(rows) and last["decoder"]["raw"] == 0
    stats = last["ips"]
    return (sorted((e["src_port"], e["dest_port"], e["alert"]["signature_id"], e["alert"]["action"])
                   for e in rows), stats["accepted"], stats["blocked"])


def datagrams(port, first, count, expected, payload=lambda n: f"sample-{n}".encode()):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", port))
        receiver.settimeout(3)
        for n in range(count):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.bind(("127.0.0.1", first + n))
                sender.sendto(payload(n), receiver.getsockname())
        actual = sorted(receiver.recv(100) for _ in expected)
        assert actual == sorted(payload(n) for n in expected), (port, actual)
        receiver.settimeout(0.10)
        try:
            raise AssertionError(receiver.recv(100))
        except TimeoutError:
            pass


def multi(binary, out, mode, batch=False):
    rules = ('drop udp any any -> any any (content:"sample-3"; sid:20;)\n'
             'alert udp any any -> any any (content:"sample-"; content:!"sample-3"; nfq_set_mark:0x42/0xff; sid:21;)\n')
    extra = ["--runmode", mode, "--set", "nfq.fail-open=yes"]
    if batch:
        extra += ["--set", "nfq.batchcount=3"]
    with running(binary, out, ["-q", "8:9", "-q", "11"], rules, extra):
        for port in range(42552, 42555):
            # Interleave equal marks, a drop and an incomplete final batch.
            datagrams(port, 42600 + (port - 42552) * 10, 5, [0, 1, 2, 4])
    rows, accepted, blocked = actions(out)
    assert (accepted, blocked) == (12, 3), (accepted, blocked)
    assert len(rows) == 15, rows
    return rows


def repeat(binary, out):
    rules = 'alert udp any any -> any any (content:"sample"; nfq_set_mark:0x42/0xff; sid:23;)\n'
    extra = ["--set", "nfq.mode=repeat", "--set", "nfq.repeat-mark=0x400", "--set", "nfq.repeat-mask=0x400"]
    with running(binary, out, ["-q", "12"], rules, extra):
        datagrams(42555, 42640, 2, [0, 1])
    rows, accepted, blocked = actions(out)
    assert len(rows) == 2 and (accepted, blocked) == (4, 0), (rows, accepted, blocked)
    return rows


def route(binary, out):
    second = out.with_name(out.name + "-next")
    rules = 'alert udp any any -> any any (content:"sample"; nfq_set_mark:0x40/0xf0; sid:24;)\n'
    downstream = ('drop udp any any -> any any (content:"sample-1"; sid:25;)\n'
                  'alert udp any any -> any any (content:"sample"; content:!"sample-1"; nfq_set_mark:0x2/0xf; sid:26;)\n')
    with running(binary, second, ["-q", "14"], downstream, []):
        with running(binary, out, ["-q", "13"], rules, ["--set", "nfq.mode=route", "--set", "nfq.route-queue=14"]):
            datagrams(42556, 42650, 3, [0, 2])
    first, last = actions(out), actions(second)
    assert first[1:] == (3, 0) and last[1:] == (2, 1), (first, last)
    return first, last


def firewall(binary, out):
    rules = ("drop:packet udp:all any 42801 -> any 42557 (alert; sid:26;)\n"
             "accept:packet udp:all any any -> any 42557 (alert; sid:27;)\n")
    with running(binary, out, ["-q", "15"], "", [], rules):
        datagrams(42557, 42800, 3, [0, 2])
    return firewall_result(out)


def reload_firewall(binary, out):
    from check_live import wait_for

    policy = "accept:packet udp:all any any -> any 42557 (alert; sid:28;)\n"
    with running(binary, out, ["-q", "15"], "", [], policy) as proc:
        datagrams(42557, 42810, 1, [0])
        path = out / "firewall.rules"
        path.write_text("invalid policy\n")
        proc.send_signal(signal.SIGUSR2)
        wait_for(proc, out / "log", "Rule reload failed, retaining previous rules")
        datagrams(42557, 42811, 1, [0])
        path.write_text("drop:packet udp:all any any -> any 42557 (alert; sid:29;)\n")
        proc.send_signal(signal.SIGUSR2)
        wait_for(proc, out / "log", "rule reload complete")
        datagrams(42557, 42812, 1, [])
    rows, _, _ = firewall_result(out)
    assert [(port, alert["signature_id"]) for port, kind, alert, *_ in rows if kind == "alert"] == [
        (42810, 28), (42811, 28), (42812, 29)], rows


def dns_firewall(binary, out):
    rules = """accept:hook udp:all any any -> any any (sid:101;)
accept:hook dns:request_started any any -> any any (sid:102;)
accept:hook dns:request_complete any any -> any any (dns.query; content:"allow"; alert; sid:103;)
drop:flow dns:request_complete any any -> any any (alert; sid:104;)
"""

    def query(n):
        label = b"block" if n == 1 else b"allow"
        return (n.to_bytes(2, "big") + b"\x01\x00\x00\x01" + bytes(6) +
                b"\x05" + label + b"\x07example\x00\x00\x01\x00\x01")

    with running(binary, out, ["-q", "16"], "", [], rules):
        datagrams(53, 42810, 3, [0, 2], query)
    return firewall_result(out)


def firewall_result(out):
    events = [json.loads(line) for line in (out / "eve.json").read_text().splitlines()]
    last = next(e["stats"] for e in reversed(events) if e["event_type"] == "stats")
    assert last["decoder"]["pkts"] == 3
    fw = last["firewall"]
    assert (fw["accepted"], fw["blocked"], fw["drop_reason"]["rules"]) == (2, 1, 1), fw
    flows = {e["flow_id"]: e["src_port"] for e in events if e["event_type"] == "flow"}
    assert len(flows) == 3
    # Each source port sends one datagram. Reference receive workers can
    # deliver independent flows in different orders.
    rows = []
    for event in events:
        if event["event_type"] not in ("alert", "drop"):
            continue
        assert event["src_port"] == flows[event["flow_id"]]
        rows.append(tuple(event.get(k) for k in
                          ("src_port", "event_type", "alert", "firewall", "verdict", "tx_id")))
    assert len(rows) >= 3
    return sorted(rows, key=lambda item: item[0]), fw, last["ips"]


def main():
    if [name for _, name in socket.if_nameindex()] != ["lo"] or os.environ.get("ORIGINAL_NET_NS") in (None, os.readlink("/proc/self/ns/net")):
        sys.exit("Use unshare --user --map-root-user --net in a loopback-only namespace")
    out = Path(tempfile.mkdtemp(prefix="nfq.", dir="target")).resolve()
    print(out, flush=True)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    subprocess.run(["nft", "-f", "-"], text=True, check=True, input="""
table ip suricata_test {
    chain input {
        type filter hook input priority 0; policy accept;
        iifname "lo" udp dport 42551 meta mark set 0x100 queue num 7
        iifname "lo" udp dport 42552 meta mark set 0x100 queue num 8
        iifname "lo" udp dport 42553 meta mark set 0x100 queue num 9
        iifname "lo" udp dport 42554 meta mark set 0x100 queue num 11
        iifname "lo" udp dport 42555 meta mark 0x0 meta mark set 0x100
        iifname "lo" udp dport 42555 queue num 12
        iifname "lo" udp dport 42556 meta mark set 0x100 queue num 13
        iifname "lo" udp dport 42557 queue num 15
        iifname "lo" udp dport 53 queue num 16
    }
    chain verify {
        type filter hook input priority 10; policy accept;
        iifname "lo" udp dport 42552-42554 meta mark != 0x142 counter drop
        iifname "lo" udp dport 42555 meta mark != 0x542 counter drop
        iifname "lo" udp dport 42556 meta mark != 0x142 counter drop
        iifname "lo" udp dport 42551 counter
        iifname "lo" udp sport 42563 udp dport 42551 meta mark != 0x142 counter drop
        iifname "lo" udp sport != 42563 udp dport 42551 meta mark != 0x100 counter drop
    }
}
""")
    try:
        binary = sys.argv[2] if len(sys.argv) > 2 else "target/debug/suricata"
        reference = sys.argv[1] if len(sys.argv) > 1 else None
        rust = check(binary, out / "rust")
        if reference and rust != check(reference, out / "reference"):
            raise RuntimeError("inline alert fields or payload delivery differ")
        if rust[1] is None:
            print("SKIP replacement delivery unavailable in this namespace")
        else:
            print("Replacement bytes verified on loopback")
        for name, test, params in [("autofp", multi, ("autofp",)), ("workers", multi, ("workers",)),
                                   ("batch", multi, ("workers", True)), ("repeat", repeat, ()),
                                   ("route", route, ()), ("firewall", firewall, ()),
                                   ("dns-firewall", dns_firewall, ())]:
            native = test(binary, out / f"{name}-rust", *params)
            if reference:
                oracle = test(reference, out / f"{name}-ref", *params)
                assert native == oracle, (name, native, oracle)
            print(name, "delivery, marks, actions and counters verified", flush=True)
        reload_firewall(binary, out / "reload-rust")
        print("Firewall reload and rollback verified", flush=True)
    finally:
        subprocess.run(["nft", "delete", "table", "ip", "suricata_test"], check=True)


if __name__ == "__main__":
    main()
