"""Compare transaction delivery and flow shutdown with the reference."""
from collections import Counter

from check_frames import records
from check_protocol_packets import compare_order, ordered


def replay(binary, root, case, out, args):
    events = []
    stats = None
    for event in records(binary, root, case, out, args):
        if event["event_type"] == "stats":
            stats = event["stats"]
        else:
            events.append(event)
    assert stats, out
    worker = stats["flow"]["wrk"]
    detect = stats["detect"]
    counters = (stats["app_layer"], stats.get("ips"), detect["alert"], detect["alerts_suppressed"],
                detect["alert_queue_overflow"], stats["tcp"]["pseudo"],
                worker["flows_evicted_needs_work"], worker["flows_evicted_pkt_inject"])
    return events, counters


def compare_replay(reference, rust, root, name, args, case=None, *, redacted_pgsql=False):
    """Preserve packet order, per-flow order, and selected deterministic counters."""
    a, left = replay(reference, root, case or root, root / (name + "-reference"), args)
    b, right = replay(rust, root, case or root, root / (name + "-rust"), args)
    if redacted_pgsql:
        # The reference can expose a password in alert metadata despite
        # the logger setting. Require native redaction and compare every
        # other field, including the standalone transaction logs.
        for rows in (a, b):
            for event in rows:
                if event["event_type"] != "alert":
                    continue
                request = event.get("pgsql", {}).get("request", {})
                if "password" in request:
                    assert rows is a, (case, name, "unredacted PostgreSQL alert")
                    del request["password"]
                    request["password_redacted"] = True
    expected = Counter(e["event_type"] for e in a)
    actual = Counter(e["event_type"] for e in b)
    assert expected == actual, (name, expected, actual)
    compare_order(name, ordered(a), ordered(b))
    assert left == right, (name, left, right)
    return expected, a
