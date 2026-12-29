"""Compare EVE records from paired Suricata-Verify runs."""
from datetime import datetime, timedelta
import hashlib
import json
import re
from pathlib import Path
import sys
import struct
import subprocess


FTP_CONFIG = {"ftp-command-02", "ftp-mode-03", "ftp-reply-received-03", "ftp-invalid-config"}

COUNTERS = {
    "decoder": ("pkts", "bytes", "icmpv4"),
    "detect": ("alert",),
    "flow": ("total",),
}


BYTE_ERRORS = {
    "detect-pcrexform-04": ("invalid formatting to pcrexform keyword", 1),
    "detect-bytetest-05": ("Unknown byte_extract var seen in byte_test - no_var", 1),
    "detect-bytemath-02": ("relative specified without previous pattern match", 1),
    "detect-bytemath-06": ("unknown byte_ keyword var seen in byte_math - no_var", 1),
    "detect-bytejump-03": ("Unknown byte_extract var seen in byte_jump - no_var", 1),
    "detect-bytejump-07": ("Invalid bitmask value", 1),
    "bug-8845-02": ("1 rules successfully loaded, 2 rules failed", 1),
    "detect-pcre-relative-invalid": ("needs preceding match", 3),
}

BYTE_NO_ALERT = {"detect-bytemath-div-01"} | {
    f"bug-5066-iponly-cidr-ordering-0{i}" for i in range(1, 5)
}

TEXT_ERRORS = {
    "detect-content-strip-whitespace-01": ("strip_whitespace", 4),
    "detect-strip_whitespace-01": ("strip_whitespace", 1),
    "detect-compress_whitespace-01": ("compress_whitespace", 1),
    "detect-to_lowercase-02": ("to_lowercase", 1),
    "detect-to_uppercase-02": ("to_uppercase", 1),
}

TUNNEL_ERRORS = {
    "decoder-tunnels-04-mt-empty-mapping": "no multi-detect mappings defined",
    "decoder-tunnels-09-mt-no-tunnels": "No decoder.tunnels section, can't use multi-detect selector 'tunnel'",
}


# Independent SMTP flows can finish on different workers. Their timeout
# clocks differ, even though all captured packets use the same timestamps.
SMTP_WORKERS = {"file-data-depth-inspection", "file-data-depth-inspection-alert", "file-data-prefilter"}


def check_stream_regions(record):
    # The C allocation spans holes, Rust retains separate runs.
    # Both must cover all consecutive data and deferred bytes.
    session = record["session"]
    if not session:
        return
    for direction in ("client", "server"):
        side = session[direction]
        capacity = side.pop("sb_region_size")
        if capacity < side["sb_region_data"] + side["sb_region_defer"]:
            raise ValueError(f"short {direction} stream region")


def records(path, require_stats=True, protocol=None):
    events = []
    ids = {}
    counters = None
    flow_only = False
    ssh_timeout = {}
    with path.open() as stream:
        lines = ((n, json.loads(line)) for n, line in enumerate(stream, 1))
        if protocol == "tag":
            lines = ((n, e) for n, e in lines if e["event_type"] in {"packet", "alert"})
        elif protocol in ("http-event", "subslice", "config-alert"):
            kinds = {"alert", "http", "anomaly"} if protocol == "http-event" else {"alert"}
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in kinds),
                           key=lambda item: (item[1].get("pcap_cnt", float("inf")),
                                             item[1]["src_ip"], item[1]["src_port"],
                                             item[1]["dest_ip"], item[1]["dest_port"],
                                             item[1].get("alert", {}).get("signature_id", 0)))
        elif protocol == "enip":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"enip", "alert", "anomaly"}),
                           key=lambda item: (item[1].get("pcap_cnt", float("inf")), item[1].get("src_port", -1),
                                             item[1].get("dest_port", -1), item[1].get("alert", {}).get("signature_id", 0)))
        elif protocol in ("modbus", "ldap", "rdp"):
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {protocol, "alert", "anomaly", "frame", "tls"}),
                           key=lambda item: (item[1].get("pcap_cnt", float("inf")),
                                             item[1]["src_ip"], item[1]["src_port"]))
        elif protocol in ("dht", "text"):
            types = {"alert"} if protocol == "text" else {"bittorrent_dht", "anomaly", "alert", "flow"}
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in types),
                           key=lambda item: (item[1].get("pcap_cnt", float("inf")), item[1]["src_ip"],
                                             item[1].get("src_port", 0)))
        elif protocol == "tunnels":
            lines = sorted(lines, key=lambda item: (item[1]["event_type"], item[1].get("tunnel_id", 0),
                           item[1].get("tunnel", {}).get("pcap_cnt", 0)))
        elif protocol == "dcerpc":
            # Workers may finish independent connections in either order.
            # Preserve ordering among all records for the same packet/flow.
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"dcerpc", "alert", "drop"}
                            or "dcerpc" in e.get("smb", {}) or
                            e.get("anomaly", {}).get("app_proto") == "dcerpc"),
                           key=lambda item: (item[1].get("pcap_cnt", float("inf")),
                               item[1]["src_ip"], item[1]["dest_ip"], item[1].get("src_port", -1), item[1].get("dest_port", -1)))
        elif protocol == "pgsql":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"pgsql", "alert", "anomaly", "tls"}),
                           key=lambda item: (item[1].get("pcap_cnt", float("inf")), item[1]["src_port"],
                               item[1]["dest_port"], item[1]["event_type"], item[1].get("pgsql", {}).get("tx_id", 0),
                               item[1].get("alert", {}).get("signature_id", 0)))
        elif protocol == "rfb":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"rfb", "alert", "anomaly"}),
                           key=lambda item: (item[1].get("pcap_cnt", float("inf")), item[1]["src_port"],
                               item[1]["dest_port"], item[1].get("alert", {}).get("signature_id", 0)))
        elif protocol == "anomaly":
            # Independent workers interleave packets. Preserve logger order
            # within each packet, including alerts before protocol anomalies.
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"anomaly", "alert"}),
                           key=lambda item: item[1]["pcap_cnt"])
        elif protocol == "metadata":
            # Alert and HTTP loggers can run in either order for the same packet.
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in
                {"alert", "metadata", "http", "flow", "netflow", "fileinfo"}), key=lambda item:
                (item[1]["event_type"], item[1]["src_ip"], item[1].get("pcap_cnt", float("inf"))))
        elif protocol == "http-exchange":
            # Workers can interleave independent connections. Keep every
            # logger in emission order within each bidirectional tuple.
            rows = [(n, e) for n, e in lines if e["event_type"] in
                    {"http", "fileinfo", "alert", "anomaly", "flow", "stats"}]
            expiry = {e["flow_id"]: e["timestamp"] for _, e in rows if e["event_type"] == "flow"}

            def endpoints(row):
                event = row[1]
                return sorted((event.get(key + "_ip", ""), event.get(key + "_port", 0))
                              for key in ("src", "dest"))
            lines = sorted(rows, key=endpoints)
        elif protocol == "ssh":
            lines = ((n, e) for n, e in lines if e["event_type"] in {"ssh", "alert", "anomaly", "stats"}
                     or (e["event_type"] == "flow" and e.get("app_proto") == "ssh"))
        elif protocol == "nfs":
            kinds = {"alert", "nfs", "anomaly", "fileinfo"}
            if path.parent.parent.name == "nfs4-compound-unsupported-op":
                # Unimplemented LOCK operations should yield just the
                # detected NFS flow, without transactions or anomalies.
                kinds.add("flow")
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in kinds),
                           key=lambda item: (float("inf") if item[1].get("pkt_src") in {"defrag", "stream (flow timeout)"} else item[1].get("pcap_cnt", float("inf")), item[1]["event_type"],
                               item[1].get("rpc", {}).get("xid", 0), item[1].get("alert", {}).get("signature_id", 0),
                               item[1]["src_ip"], item[1].get("src_port", 0), item[1]["dest_ip"],
                               item[1].get("dest_port", 0), item[1]["timestamp"]))
        elif protocol == "netflow":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] == "netflow"),
                           key=lambda item: tuple(item[1].get(k, "") for k in
                               ("proto", "src_ip", "dest_ip", "src_port", "dest_port", "spi")))
        elif protocol == "dnp3":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"alert", "dnp3", "anomaly"}),
                           key=lambda item: item[1].get("pcap_cnt", float("inf")))
        elif protocol == "truncated":
            # Prefix delivery is ACK-driven. The two stream engines reach
            # the limit on different packets, with different HTTP lengths.
            lines = ((n, e) for n, e in lines if e["event_type"] == "fileinfo")
        elif protocol == "overlay":
            # Link events can arrive from different workers. Compare all
            # signatures on each encapsulated packet independently of rule order.
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"alert", "arp"}),
                           key=lambda item: (item[1]["timestamp"], item[1].get("pcap_cnt",
                               item[1].get("tunnel", {}).get("pcap_cnt", 0)),
                               item[1].get("alert", {}).get("signature_id", 0)))
        elif protocol == "streamsize":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] == "alert"),
                           key=lambda item: item[1].get("pcap_cnt", float("inf")))
        elif protocol == "decoder":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"alert", "drop", "anomaly"}),
                           key=lambda item: item[1]["pcap_cnt"])
        elif protocol == "teredo":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"alert", "dns", "fileinfo"}),
                           key=lambda item: item[1]["pcap_cnt"])
        elif protocol == "appproto":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"alert", "drop"}),
                           key=lambda item: item[1]["pcap_cnt"])
        elif protocol in ("threshold", "limits", "family"):
            lines = ((n, e) for n, e in lines if e["event_type"] in {"alert", "drop"})
        elif protocol == "policies":
            lines = ((n, e) for n, e in lines if e["event_type"] in {"alert", "drop", "anomaly"})
        elif protocol in ("app", "uri", "decisions", "encoded", "smtp", "http-file", "http-gap", "gre", "filehash"):
            types = {
                "gre": {"alert", "ssh"},
                "filehash": {"alert", "fileinfo", "drop"},
                "app": {"alert", "smtp", "http"},
                "smtp": {"smtp", "alert", "fileinfo"},
                "uri": {"alert"},
                "decisions": {"alert"},
                "encoded": {"alert"},
                "http-file": {"http", "fileinfo", "alert", "anomaly"},
                "http-gap": {"http", "fileinfo", "alert"},
            }[protocol]
            if protocol == "smtp":
                types.add("anomaly")
                if path.parent.parent.name == "issue-4220-02-ips":
                    types.add("flow")
                if path.parent.parent.name.startswith("smtp-frames-offset-") or path.parent.parent.name == "smtp-bdat-pipelined-next-mail":
                    types.add("frame")
            lines = ((n, e) for n, e in lines if e["event_type"] in types)
            if protocol == "encoded":
                # Independent frame alerts at the same packet can arrive in either order.
                lines = sorted(lines, key=lambda item: (item[1].get("pcap_cnt", float("inf")),
                    item[1]["alert"]["signature_id"], item[1].get("frame", {}).get("id", 0),
                    item[1].get("src_ip", ""), item[1].get("src_port", 0),
                    item[1].get("dest_ip", ""), item[1].get("dest_port", 0)))
            if protocol == "smtp" and path.parent.parent.name in SMTP_WORKERS:
                lines = sorted(lines, key=lambda item: (item[1].get("pcap_cnt", float("inf")),
                               item[1]["src_ip"], item[1]["src_port"], item[1]["dest_ip"], item[1]["dest_port"]))
            if protocol == "smtp" and path.parent.parent.name == "smtp-errors":
                lines = sorted(lines, key=lambda item: item[1]["pcap_cnt"])
        elif protocol in ("dns-events", "dhcp"):
            app = "dhcp" if protocol == "dhcp" else "dns"
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in (app, "alert")
                            or (e["event_type"] == "anomaly" and e["anomaly"].get("app_proto") == app)),
                           key=lambda item: item[1]["pcap_cnt"])
        elif protocol == "community":
            lines = ((n, {k: e[k] for k in ("event_type", "community_id", "flow_id", "proto",
                      "src_ip", "dest_ip", "src_port", "dest_port")}) for n, e in lines
                     if e["event_type"] in ("flow", "tls"))
            # Independent workers can emit TLS events in either order.
            lines = sorted(lines, key=lambda item: tuple(item[1][k] for k in
                           ("proto", "src_ip", "src_port", "dest_ip", "dest_port")))
        elif protocol == "tftp":
            lines = ((n, e) for n, e in lines if e["event_type"] in ("tftp", "alert"))
        elif protocol == "ftp":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"ftp", "ftp_data", "alert"}
                            or (e["event_type"] == "fileinfo" and e.get("app_proto") == "ftp-data")
                            or (e["event_type"] == "anomaly" and e["anomaly"].get("app_proto") == "ftp")),
                           key=lambda item: item[1].get("pcap_cnt", float("inf")))
        elif protocol == "imap":
            # Packet order is stable. Timeout logs from independent flows
            # can interleave and use the worker clock at expiration.
            def order(item):
                event = item[1]
                if "pcap_cnt" in event:
                    return (0, event["pcap_cnt"])
                return (1, event["src_ip"], event["src_port"], event["dest_ip"], event["dest_port"])
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in
                           {"alert", "imap", "tls", "ftp", "frame", "anomaly"}), key=order)
        elif protocol == "datagram":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"alert", "ntp", "snmp"}),
                           key=lambda item: item[1]["pcap_cnt"])
        elif protocol == "mqtt":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"mqtt", "alert", "frame", "anomaly"}),
                           key=lambda item: item[1].get("pcap_cnt", float("inf")))
        elif protocol == "localdns":
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"alert", "llmnr", "mdns", "anomaly"}),
                           key=lambda item: item[1].get("pcap_cnt", float("inf")))
        elif protocol == "sip":
            # Keep the order within each packet, then include timeout alerts.
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in {"sip", "alert"}),
                           key=lambda item: item[1].get("pcap_cnt", float("inf")))
        elif protocol in ("quic", "krb"):
            # Workers can log independent conversations in either order.
            # Keep all events from each packet in their original sequence.
            def packet_order(item):
                e = item[1]
                if e["event_type"] == "stats":
                    return (2,)
                if "pcap_cnt" in e:
                    return (0, e["pcap_cnt"])
                return (1, e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"])
            lines = sorted(lines, key=packet_order)
        elif protocol in ("websocket", "telnet", "pop3", "ike"):
            # Preserve the order of HTTP handoff and frame inspection.
            # Flow timeouts are independent across worker queues.
            if protocol == "pop3":
                lines = sorted(lines, key=lambda item: item[1].get("pcap_cnt", float("inf")))
            lines = sorted(lines, key=lambda item: (1, *(item[1].get(k, "") for k in
                ("src_ip", "dest_ip", "proto", "src_port", "dest_port")))
                if item[1]["event_type"] == "flow" else (0,))
        elif protocol == "transport":
            # IGMP is stateless and can be delivered by different workers.
            # Preserve order within a packet, then compare flows by tuple.
            lines = sorted(lines, key=lambda item: (item[1].get("pcap_cnt", float("inf")),
                *(item[1].get(k, "") for k in ("src_ip", "dest_ip", "src_port", "dest_port"))))
        elif protocol == "xor":
            lines = ((n, e) for n, e in lines if e["event_type"] in ("alert", "stats"))
        elif protocol in ("h2", "link"):
            # Keep all wire records in packet order. Expiry and flow logging
            # on independent workers can interleave, even after the last packet.
            def packet_order(item):
                _, row = item
                if "pcap_cnt" in row:
                    return (0, row["pcap_cnt"])
                if "pcap_cnt" in row.get("tunnel", {}):
                    return (0, row["tunnel"]["pcap_cnt"])
                if row["event_type"] == "stats":
                    return (2,)
                return (1, row.get("src_ip"), row.get("dest_ip"), row.get("src_port", 0),
                        row.get("dest_port", 0), row["event_type"] == "flow", row.get("icmp_type", -1))
            lines = sorted(lines, key=packet_order)
            # Flow-only tunnel traces can have separate request/reply flows
            # with an identical reference ID, endpoints and start time.
            # Preserve cross-event ID comparisons whenever any other event
            # can point at one of these flows.
            flow_only = protocol == "link" and all(
                e["event_type"] in {"flow", "stats"} for _, e in lines)
        elif protocol == "reject":
            # Independent worker flows can be interleaved. Keep every
            # verdict in order within its bidirectional conversation.
            def endpoints(pair):
                event = pair[1]
                return (event["proto"], *sorted((event[side + "_ip"], event.get(side + "_port", 0))
                                                for side in ("src", "dest")))
            lines = sorted(((n, e) for n, e in lines if e["event_type"] != "stats"), key=endpoints)
        elif protocol in ("magic", "change"):
            lines = ((n, e) for n, e in lines if e["event_type"] != "stats")
        elif protocol == "firewall":
            # Expired flows can be logged in either worker order. Preserve
            # packet event order, then match flow decisions by tuple.
            lines = sorted(lines, key=lambda item: (1, *(item[1].get(k, "") for k in
                ("src_ip", "dest_ip", "proto", "src_port", "dest_port", "timestamp")))
                if item[1]["event_type"] == "flow" else (0, item[1].get("pcap_cnt", float("inf"))))
            # FlowGetId keeps only three seconds bits. A reused tuple can
            # repeat the same ID for distinct connections. Split only IDs
            # whose final flow records prove that the start times differ.
            starts = {}
            for _, e in lines:
                if e["event_type"] == "flow" and "start" in e["flow"]:
                    starts.setdefault(e["flow_id"], set()).add(e["flow"]["start"])
            collisions = {key for key, values in starts.items() if len(values) > 1}
            # A file or protocol record may omit flow.start. Require
            # evidence for the association on that exact wire packet.
            packet_starts = {}
            for _, e in lines:
                if e.get("flow_id") in collisions and "pcap_cnt" in e and "start" in e.get("flow", {}):
                    packet_starts.setdefault((e["flow_id"], e["pcap_cnt"]), set()).add(e["flow"]["start"])
            for n, e in lines:
                if e.get("flow_id") not in collisions:
                    continue
                key = e["flow_id"]
                start = e.get("flow", {}).get("start")
                if start is None:
                    owners = packet_starts.get((key, e.get("pcap_cnt")), set())
                    if len(owners) != 1:
                        sys.exit(f"{path}:{n}: ambiguous reused flow ID")
                    start, = owners
                if start not in starts[key]:
                    sys.exit(f"{path}:{n}: unknown start for reused flow ID")
                e["flow_id"] = (key, start)
        elif protocol == "tls":
            # Keep wire alert order. Workers can drain separate flows and
            # the two directions of a stream in either order at shutdown.
            def tls_order(item):
                e = item[1]
                if "pcap_cnt" in e:
                    return (e["pcap_cnt"],)
                return (float("inf"), e["src_ip"], e["dest_ip"], e["src_port"], e["dest_port"])
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in
                            {"tls", "alert", "anomaly", "frame", "drop"}), key=tls_order)
        elif protocol and protocol not in ("depth", "reset"):
            # Workers can finish independent flows in different orders.
            types = {protocol}
            lines = sorted(((n, e) for n, e in lines if e["event_type"] in types),
                           key=lambda item: item[1]["pcap_cnt"])
        for number, event in lines:
            if protocol in ("h2", "link"):
                if event["event_type"] == "stats":
                    stats = event["stats"]
                    if protocol == "link":
                        decoder = stats["decoder"]
                        fields = ("pkts", "bytes", "invalid", "ethernet", "ipv4", "ipv6", "sll", "sll2",
                                  "icmpv4", "icmpv6", "tcp", "udp", "gre", "erspan", "vlan", "etag",
                                  "vntag", "chdlc", "mpls", "nsh", "unknown_ethertype", "too_many_layers")
                        counters = {"decoder." + k: decoder[k] for k in fields}
                        for family in ("ipv4", "ipv6"):
                            for parent in ("ipv4", "ipv6"):
                                key = f"{family}_in_{parent}"
                                counters["decoder." + key] = decoder[key]
                            for key in ("fragments", "reassembled"):
                                counters[f"defrag.{family}.{key}"] = stats["defrag"][family][key]
                        counters["detect.alert"] = stats.get("detect", {}).get("alert", 0)
                        counters["flow.total"] = stats["flow"]["total"]
                        for layer, values in decoder.get("event", {}).items():
                            if isinstance(values, dict):
                                for name, value in values.items():
                                    if value:
                                        counters[f"event.{layer}.{name}"] = value
                            elif values:
                                counters["event." + layer] = values
                        continue
                    counters = {"decoder." + k: stats["decoder"][k] for k in ("pkts", "bytes", "tcp")}
                    counters.update({"detect." + k: stats["detect"].get(k, 0) for k in ("alert", "alert_queue_overflow")})
                    counters["flow.total"] = stats["flow"]["total"]
                    app = stats["app_layer"]
                    for proto in ("http2", "doh2"):
                        for kind in ("flow", "tx"):
                            counters[kind + "." + proto] = app[kind][proto]
                        counters["parser." + proto] = app["error"][proto]["parser"]
                    continue
                if event["event_type"] == "flow" or event.get("pkt_src") == "stream (flow timeout)":
                    # Only the expiry clock varies. Keep flow.start, end and age.
                    event.pop("timestamp")
            if protocol == "http-exchange":
                if event["event_type"] == "stats":
                    stats = event["stats"]
                    app = stats["app_layer"]
                    counters = {"packets": stats["decoder"]["pkts"], "alerts": stats.get("detect", {}).get("alert", 0),
                                "http": app["flow"]["http"], "http_tx": app["tx"]["http"]}
                    continue
                if event["event_type"] == "flow":
                    flow = event["flow"]
                    state = event.get("tcp", {}).get("state")
                    event = {k: event[k] for k in ("event_type", "flow_id", "src_ip", "src_port", "dest_ip", "dest_port",
                             "proto", "app_proto", "app_proto_ts", "app_proto_tc", "app_proto_orig") if k in event}
                    if state: event["tcp_state"] = state
                    event["flow"] = {k: flow[k] for k in ("start", "end", "tx_cnt", "pkts_toserver",
                                     "pkts_toclient", "bytes_toserver", "bytes_toclient") if k in flow}
                elif event.get("pkt_src", "").startswith("stream (") and event["timestamp"] == expiry.get(event["flow_id"]):
                    # Distinguish a protocol change logged during expiration
                    # from a wire-triggered change with a stable timestamp.
                    event["timestamp"] = "flow expiry"
            if protocol == "ssh" and event.get("pkt_src") == "stream (flow timeout)":
                # A timeout can move with the worker clock. Each record
                # must carry the expiry timestamp of the same flow.
                times = ssh_timeout.setdefault(event["flow_id"], set())
                times.add(event.pop("timestamp"))
            if protocol == "ssh" and event["event_type"] == "flow" and event["flow_id"] in ssh_timeout:
                if ssh_timeout.pop(event["flow_id"]) != {event["timestamp"]}:
                    sys.exit(f"{path}:{number}: incorrect SSH timeout timestamp")
            if protocol == "ssh" and event["event_type"] == "stats":
                stats = event["stats"]
                app = stats["app_layer"]
                counters = {"ssh": app["flow"]["ssh"], "tx": app["tx"]["ssh"],
                            "parser": app["error"]["ssh"]["parser"],
                            "alert": stats.get("detect", {}).get("alert", 0),
                            "packets": stats["decoder"]["pkts"]}
                if "ips" in stats:
                    counters["blocked"] = stats["ips"]["blocked"]
                    counters["app_drop"] = stats["ips"]["drop_reason"]["applayer_error"]
                continue
            if protocol == "transport" and event["event_type"] == "stats":
                stats = event["stats"]
                decoder = stats["decoder"]
                counters = {k: decoder[k] for k in ("pkts", "bytes", "ipv4", "ipv6", "sctp", "igmp", "invalid")}
                counters["alert"] = stats["detect"]["alert"]
                counters["sctp_chunks"] = stats["sctp"]
                for name in ("igmp", "sctp"):
                    counters[name + "_events"] = decoder["event"][name]
                continue
            if protocol == "xor" and event["event_type"] == "stats":
                stats = event["stats"]
                counters = {"alerts": stats["detect"]["alert"], "packets": stats["decoder"]["pkts"],
                            "http": stats["app_layer"]["tx"]["http"]}
                continue
            if protocol == "reset":
                if event["event_type"] == "stats":
                    stats = event["stats"]
                    app = stats["app_layer"]
                    counters = {"gaps": stats["tcp"]["reassembly_gap"], "packets": stats["decoder"]["pkts"],
                                "alert": stats.get("detect", {}).get("alert", 0), "http_tx": app["tx"]["http"],
                                "http_parser": app["error"]["http"]["parser"]}
                    # Redmine #7238 counts each HTTP re-detection as a flow.
                    if path.parent.parent.name != "tcp-rst-unacked-stream-12":
                        counters["http_flows"] = app["flow"]["http"]
                    continue
                if event.get("fileinfo", {}).get("stored"):
                    info = event["fileinfo"]
                    digest = info["sha256"]
                    obj = path.parent / "filestore" / digest[:2] / digest
                    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                        sys.exit(f"{path}: invalid file digest")
                    data = obj.read_bytes()
                    if hashlib.sha256(data).hexdigest() != digest or len(data) > info["size"] or (
                            not info["gaps"] and len(data) != info["size"]):
                        sys.exit(f"{obj}: stored bytes disagree with fileinfo")
                    metadata = list(obj.parent.glob(f"{digest}.*.{info['file_id']}.json"))
                    if len(metadata) != 1 or json.loads(metadata[0].read_text()) != event:
                        sys.exit(f"{obj}: stored metadata disagrees with fileinfo")
            if protocol == "ike" and event.get("ike", {}).get("version_major") == 1:
                # The legacy IKEv1 logger iterates a HashSet of payload types.
                # The proposal and transform arrays carry meaningful order.
                event["ike"]["payload"].sort()
            if protocol == "nfs":
                # Some old PCAP files have an out-of-range tv_usec. C
                # prints the raw 20-bit field, chrono carries it. Compare
                # the instant without discarding microseconds.
                if m := re.fullmatch(r"(.+)\.(1[0-9]{6})([+-][0-9]{4})", event["timestamp"]):
                    stamp = datetime.strptime(m[1] + m[3], "%Y-%m-%dT%H:%M:%S%z")
                    stamp += timedelta(microseconds=int(m[2]))
                    event["timestamp"] = stamp.strftime("%Y-%m-%dT%H:%M:%S.%f%z")
                if event.get("pkt_src") == "stream (flow timeout)":
                    # The manager can expire the same idle flow during
                    # replay (no index) or at shutdown (last index).
                    event.pop("timestamp")
                    event.pop("pcap_cnt", None)
            if protocol == "nfs" and event["event_type"] == "fileinfo":
                # File type descriptions depend on the libmagic database.
                event["fileinfo"].pop("magic", None)
            if protocol in ("websocket", "telnet", "pop3", "ike") and event["event_type"] == "stats":
                app = event["stats"]["app_layer"]
                counters = {"flow": app["flow"][protocol], "alert": event["stats"].get("detect", {}).get("alert", 0)}
                if protocol != "telnet":
                    counters.update(tx=app["tx"][protocol], parser=app["error"][protocol]["parser"])
                if protocol == "websocket":
                    counters.update(http=app["flow"]["http"], http_tx=app["tx"]["http"])
                continue
            if ((protocol == "telnet" and event["event_type"] == "frame") or
                    (protocol == "pop3" and event["event_type"] == "pop3")) and event.get("pkt_src") == "stream (flow timeout)":
                event.pop("timestamp")
            if protocol == "krb" and event["event_type"] == "stats":
                app = event["stats"]["app_layer"]
                counters = {}
                for key in ("krb5_udp", "krb5_tcp"):
                    for field in ("flow", "tx"):
                        counters[key + "." + field] = app[field][key]
                    counters[key + ".parser"] = app["error"][key]["parser"]
                continue
            if protocol == "quic" and event["event_type"] == "stats":
                stats = event["stats"]
                app = stats["app_layer"]
                counters = {key: app[key]["quic"] for key in ("flow", "tx")}
                counters["parser"] = app["error"]["quic"]["parser"]
                for key in ("local_pkts", "local_bytes"):
                    counters[key] = stats["flow_bypassed"][key]
                counters["lua"] = stats.get("detect", {}).get("lua", {}).get("errors", 0)
                continue
            if protocol == "depth" and event["event_type"] == "stats":
                stats = event["stats"]
                counters = {"tcp." + key: stats["tcp"][key] for key in ("stream_depth_reached", "reassembly_gap")}
                counters.update({"flow_bypassed." + key: stats["flow_bypassed"][key]
                                 for key in ("local_pkts", "local_bytes")})
                if path.parent.parent.name == "stream-depth-ack-tracking":
                    for key in ("reassembly_depth_reached", "reassembly_seq_gap",
                                "est_invalid_ack", "est_packet_out_of_window"):
                        counters["stream." + key] = stats["stream"][key]
                continue
            if protocol == "netflow" or (protocol in ("tunnels", "dht", "depth", "ssh", "metadata", "quic", "krb", "websocket", "telnet", "pop3", "ike") and event["event_type"] == "flow"):
                # Worker expiry clock differs. Keep the flow start, end and age.
                event.pop("timestamp")
            if protocol == "truncated":
                event.pop("pcap_cnt", None)
                event.pop("timestamp")
                event["http"].pop("length")
            if protocol in ("gre", "nfs") and event.get("pkt_src") == "defrag":
                # Synthetic packet indices vary across reference runs. GRE retains tunnel.pcap_cnt.
                event.pop("pcap_cnt", None)
            if protocol == "smtp" and path.parent.parent.name in SMTP_WORKERS and event.get("pkt_src") == "stream (flow timeout)":
                event.pop("timestamp")
            if protocol in ("imap", "streamsize", "rfb", "metadata", "encoded", "pgsql", "dcerpc", "modbus", "ldap", "enip") and event.get("pkt_src") == "stream (flow timeout)":
                event.pop("timestamp")
            if protocol == "reject" and (event["event_type"] == "flow"
                                         or event.get("pkt_src") == "stream (flow timeout)"):
                # Only the worker expiry clock varies. Retain start, end,
                # age and the timestamps on all captured packets.
                event.pop("timestamp")
            if protocol == "firewall":
                kind = event["event_type"]
                if kind == "stats":
                    counters = dict(event["stats"]["firewall"])
                    ips = event["stats"]["ips"]
                    for field in ("accepted", "blocked", "rejected"):
                        counters["ips." + field] = ips[field]
                    continue
                if kind == "flow":
                    event = {"flow_id": event["flow_id"], "action": event["flow"].get("action"),
                             "alerted": event["flow"]["alerted"]}
                elif kind == "stream_tcp":
                    check_stream_regions(event["stream_tcp"])
                # Preserve all protocol, file and stream records. In
                # particular the wire packet that logged a transaction
                # is significant even if the final verdict is identical.
            elif event["event_type"] == "stats":
                # Sampling intervals vary. Compare the last cumulative snapshot.
                stats = event["stats"]
                counters = {}
                for group, names in COUNTERS.items():
                    for name in names:
                        value = stats.get(group, {}).get(name)
                        if type(value) is not int:
                            sys.exit(f"{path}:{number}: missing or invalid {group}.{name}")
                        counters[f"{group}.{name}"] = value
                continue
            if "flow_id" in event:
                # Number by first appearance within this capture, across event types.
                key = event["flow_id"]
                if (protocol == "anomaly" or flow_only) and "icmp_type" in event:
                    # FlowGetId retains only three seconds bits. At whole-second
                    # intervals distinct ICMP types on one tuple can collide
                    # every eight seconds. Still check repeated types together.
                    key = (key, event["icmp_type"])
                event["flow_id"] = ids.setdefault(key, len(ids) + 1)
            if protocol == "firewall" and "parent_id" in event:
                # A transfer alert may precede the parent flow record.
                event["parent_id"] = ids.setdefault(event["parent_id"], len(ids) + 1)
            if protocol == "ftp" and "parent_id" in event:
                parent = event["parent_id"]
                if parent not in ids:
                    sys.exit(f"{path}:{number}: unknown parent FTP control flow")
                event["parent_id"] = ids[parent]
            events.append(event)
    if ssh_timeout:
        sys.exit(f"{path}: no matching flow for SSH timeout")
    if require_stats and counters is None:
        sys.exit(f"{path}: missing stats")
    return events, counters or {}


def compare(root, cases, prefix="", require_stats=True, protocol=None):
    if not cases:
        sys.exit("Empty case list")
    for side in (prefix + "reference", prefix + "rust"):
        found = {p.parent.parent.name for p in (root / side).glob("*/output/eve.json")}
        if prefix == "encoded-":
            for i in range(1, 8):
                name = f"bug-5220-{i}"
                output = root / side / name / "output"
                if i <= 4:
                    if "fast_pattern cannot be used with base64_data" not in (output / "suricata.log").read_text():
                        sys.exit(f"{output}: missing fast_pattern diagnostic")
                else:
                    expected = root / "encoded-reference" / name / "output/patterns.json"
                    if json.loads(expected.read_text()) != json.loads((output / "patterns.json").read_text()):
                        sys.exit(f"{output}: pattern analysis differs")
                if (output / "eve.json").exists() and (output / "eve.json").stat().st_size:
                    sys.exit(f"{output}: unexpected EVE data for analysis")
                found.discard(name)
        if prefix == "subslice-":
            output = root / side / "subslice-04" / "output"
            log = (output / "suricata.log").read_text()
            for error, count in (("nbytes value cannot be 0", 2), ("foobar not recognized", 1)):
                if log.count("Invalid subslice options; " + error) != count:
                    sys.exit(f"{output}: unexpected subslice diagnostics")
            if (output / "eve.json").exists() and (output / "eve.json").stat().st_size:
                sys.exit(f"{output}: unexpected events after invalid subslice")
            found.discard("subslice-04")
        if prefix == "anomaly-":
            output = root / side / "output-eve-anomaly-04" / "output"
            if (output / "stderr").read_bytes().count(b"only one 'anomaly' logger can be enabled") != 1:
                sys.exit(f"{output}: missing or repeated duplicate anomaly logger error")
            if (output / "eve.json").exists() and (output / "eve.json").stat().st_size:
                sys.exit(f"{output}: unexpected events after duplicate anomaly logger")
            found.discard("output-eve-anomaly-04")
        if prefix == "text-":
            for name, (transform, count) in TEXT_ERRORS.items():
                output = root / side / name / "output"
                if (output / "stderr").read_text().count(f"incompatible with {transform} transform") != count:
                    sys.exit(f"{output}: unexpected {transform} diagnostic count")
                if (output / "eve.json").exists() and (output / "eve.json").stat().st_size:
                    sys.exit(f"{output}: unexpected events after incompatible content")
                found.discard(name)
        if prefix == "tunnels-":
            for name, diagnostic in TUNNEL_ERRORS.items():
                output = root / side / name / "output"
                if diagnostic not in (output / "stderr").read_text():
                    sys.exit(f"{output}: expected {diagnostic}")
                if (output / "eve.json").exists() and (output / "eve.json").stat().st_size:
                    sys.exit(f"{output}: unexpected events after invalid tunnel configuration")
                found.discard(name)
        if prefix == "dcerpc-":
            bad = root / side / "dcerpc-dce-stub-data-06" / "output"
            if "Please specify a runmode or capture option" not in (bad / "stderr").read_text():
                sys.exit(f"{bad}: expected missing capture mode error")
            if (bad / "eve.json").exists() and (bad / "eve.json").stat().st_size:
                sys.exit(f"{bad}: unexpected EVE data without a capture mode")
            found.discard("dcerpc-dce-stub-data-06")
        if prefix == "bytes-":
            for name, (diagnostic, count) in BYTE_ERRORS.items():
                bad = root / side / name / "output"
                if (bad / "suricata.log").read_text().count(diagnostic) != count:
                    sys.exit(f"{bad}: expected {count} occurrences of {diagnostic}")
                if (bad / "eve.json").exists() and (bad / "eve.json").stat().st_size:
                    sys.exit(f"{bad}: unexpected EVE data after invalid byte rule")
                found.discard(name)
            for name in BYTE_NO_ALERT:
                path = root / side / name / "output/eve.json"
                events = [json.loads(line) for line in path.read_text().splitlines()]
                flows = [e for e in events if e["event_type"] == "flow"]
                expected = (None, None) if name == "detect-bytemath-div-01" else ("pass", "tls")
                if (any(e["event_type"] == "alert" for e in events) or len(flows) != 1 or
                        flows[0]["flow"]["alerted"] or
                        (flows[0]["flow"].get("action"), flows[0].get("app_proto")) != expected):
                    sys.exit(f"{path}: expected a single unalerted flow with {expected}")
                found.remove(name)
        if prefix == "quic-":
            for name, diagnostic in (("ja4-rules-disabled", "ja4 support is not enabled"),
                                     ("ja4-rules-invalid", "rule contains conflicting protocols")):
                bad = root / side / name / "output"
                if diagnostic not in (bad / "stderr").read_text().lower():
                    sys.exit(f"{bad}: missing JA4 error")
                if (bad / "eve.json").exists() and (bad / "eve.json").stat().st_size:
                    sys.exit(f"{bad}: unexpected EVE data for invalid rules")
                found.discard(name)
        if prefix == "bidir-":
            bad = root / side / "detect-bidir-impossible" / "output"
            if "error parsing signature" not in (bad / "stderr").read_text():
                sys.exit(f"{bad}: missing invalid signature diagnostic")
            if (bad / "eve.json").exists() and (bad / "eve.json").stat().st_size:
                sys.exit(f"{bad}: unexpected EVE data for invalid rules")
            found.discard("detect-bidir-impossible")
        if protocol == "ftp":
            found -= FTP_CONFIG
        if protocol == "decoder":
            found.discard("rule-type-de-only")  # Analysis output is checked separately.
        if protocol == "mqtt":
            # The reference opens an empty EVE file before rejecting the size.
            bad = root / side / "mqtt-limit-log-fail" / "output"
            if "invalid size argument" not in (bad / "stderr").read_text():
                sys.exit(f"{bad}: missing invalid size diagnostic")
            if (bad / "eve.json").exists() and (bad / "eve.json").stat().st_size:
                sys.exit(f"{bad}: unexpected EVE data for invalid configuration")
            found.discard("mqtt-limit-log-fail")
        if protocol == "threshold":
            found -= {"threshold-config-validate-01", "threshold-config-validate-02"}
        if found != cases:
            sys.exit(f"{root / side}: missing {sorted(cases - found)}, extra {sorted(found - cases)}")
    for case in sorted(cases):
        relative = Path(case) / "output/eve.json"
        expected, baseline = records(root / (prefix + "reference") / relative, require_stats, protocol)
        actual, counters = records(root / (prefix + "rust") / relative, require_stats, protocol)
        if case == "bpf-command-line":
            for side in ("reference", "rust"):
                path = root / (prefix + side) / relative
                events = [json.loads(line) for line in path.read_text().splitlines()]
                if not events or any(e["event_type"] != "stats" or e["stats"]["decoder"]["pkts"] != 0
                                     or e["stats"]["detect"]["alert"] != 0 for e in events):
                    sys.exit(f"{path}: expected zero packets and alerts after BPF filtering")
            continue
        if case in {"tcp-async-01", "http-async-cli", "bug-2491-01", "bug-2491-02", "alert-testmyids-async",
                    "ruletype-firewall-24-dnstcp-per-hook", "ruletype-firewall-25-tcp-udp"}:
            protocols = ("dns_udp", "dns_tcp") if protocol == "firewall" else ("http", "imap")
            first, second = [app_accounting(root / (prefix + side) / relative, protocols)
                             for side in ("reference", "rust")]
            if not first[0] or not first[1] or first != second:
                sys.exit(f"{case}: flow or transaction accounting differs")
        if protocol == "enip" and case == "enip-stats-udp":
            for side in ("reference", "rust"):
                path = root / (prefix + side) / relative
                events = [json.loads(line) for line in path.read_text().splitlines()]
                totals = next(e["stats"]["app_layer"]["flow"] for e in events if e["event_type"] == "stats")
                if totals["enip_tcp"] != 1 or totals["enip_udp"] != 0 or "enip" in totals:
                    sys.exit(f"{path}: invalid ENIP flow counters")
                if sum(e.get("app_proto") == "enip" and e["event_type"] == "flow" for e in events) != 1:
                    sys.exit(f"{path}: expected one ENIP flow")
            if expected or actual:
                sys.exit(f"{path}: unexpected ENIP transaction log")
            continue
        if protocol == "firewall" and case == "ruletype-firewall-42-pre-flow-notrack":
            if expected or actual or not baseline or not counters:
                sys.exit(f"{case}: expected only the firewall statistics")
        elif not require_stats and not expected and case not in {"transform-base64-7296", "pgsql-8349-default-disable", "detect-dotprefix-03", "detect-pcrexform-06"} and protocol not in ("sip", "uri", "decoder", "streamsize", "gre", "overlay"):
            sys.exit(f"{case}: empty event list")
        if len(expected) != len(actual):
            sys.exit(f"{case}: expected {len(expected)} events, got {len(actual)}")
        if protocol == "decisions" and case == "lua-sandbox-bytes-retention":
            lua_counters = []
            for side in ("reference", "rust"):
                path = root / (prefix + side) / relative
                stats = [e["stats"]["detect"]["lua"] for e in map(json.loads, path.read_text().splitlines())
                         if e["event_type"] == "stats"]
                if not stats or stats[-1]["memory_limit_errors"] == 0:
                    sys.exit(f"{path}: missing Lua memory limit errors")
                lua_counters.append(stats[-1])
            if lua_counters[0] != lua_counters[1]:
                sys.exit(f"{case}: Lua counters differ {lua_counters}")
        if protocol in ("smtp", "filehash", "nfs", "magic"):
            for event in expected:
                info = event.get("fileinfo", {})
                if not info.get("stored"):
                    continue
                digest = info["sha256"]
                if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                    sys.exit(f"{case}: invalid SHA256")
                objects = [(root / (prefix + side) / relative.parent / "filestore" /
                            digest[:2] / digest).read_bytes() for side in ("reference", "rust")]
                if objects[0] != objects[1] or len(objects[0]) != info["size"]:
                    sys.exit(f"{case}: stored attachment differs")
        if protocol == "firewall":
            paths = [root / (prefix + side) / case / "output/firewall.json"
                     for side in ("reference", "rust")]
            # An empty rule file with only default policies has no report.
            reports = [json.loads(path.read_text()) if path.exists() else None for path in paths]
            if reports[0] is None and not case.startswith(("ruletype-firewall-78-", "ruletype-firewall-80-",
                    "ruletype-firewall-81-", "ruletype-firewall-82-", "ruletype-firewall-83-", "ruletype-firewall-84-",
                    "ruletype-firewall-95-", "ruletype-firewall-106-", "ruletype-firewall-143-", "ruletype-firewall-144-", "ruletype-firewall-145-", "ruletype-firewall-146-")):
                sys.exit(f"{case}: reference firewall report missing")
            if reports[0] != reports[1]:
                sys.exit(f"{case}: firewall.json differs")
        if prefix == "link-events-" and (baseline or counters or not expected):
            sys.exit(f"{case}: expected nonempty link events without stats")
        for index, (left, right) in enumerate(zip(expected, actual), 1):
            if left != right:
                keys = sorted(k for k in left.keys() | right.keys()
                              if k not in left or k not in right or left[k] != right[k])
                sys.exit(f"{case}: event {index} differs in {keys}")
        if baseline.keys() != counters.keys():
            sys.exit(f"{case}: different counter names")
        for key, value in baseline.items():
            if counters[key] != value:
                sys.exit(f"{case}: {key} expected {value}, got {counters[key]}")
        print(f"{case} matched {len(actual)} events and {len(counters)} counters")


def compare_xor(root):
    # Valid captures include signatures with no expected alerts. A missing
    # stats event must never turn a replay into a passing negative test.
    names = {Path(name).name for name in Path(__file__).with_name("xor-cases.txt").read_text().split()}
    for side in ("reference", "rust"):
        if names != {p.name for p in (root / ("xor-" + side)).glob("*/") if (p / "output").is_dir()}:
            sys.exit(f"{side}: inconsistent transform outputs")
    for name in sorted(names):
        folders = [root / ("xor-" + s) / name / "output" for s in ("reference", "rust")]
        paths = [d / "eve.json" for d in folders]
        if name == "detect-xor-var-key-11":
            reports = [list(map(json.loads, (d / "rules.json").read_text().splitlines())) for d in folders]
            if reports[0] != reports[1] or not reports[0]:
                sys.exit(f"{name}: transform rule analysis differs")
        elif "Error:" in (folders[0] / "stderr").read_text():
            if "Error:" not in (folders[1] / "stderr").read_text():
                sys.exit(f"{name}: missing load error")
        else:
            if records(paths[0], True, "xor") != records(paths[1], True, "xor"):
                sys.exit(f"{name}: transform alerts or counters differ")
            continue
        if any(p.exists() and p.stat().st_size for p in paths):
            sys.exit(f"{name}: unexpected replay output")
    print(f"Matched {len(names)} transform cases including rule analysis and load errors")


def tcp_records(path):
    # Replays interleave workers differently. A connection's tuple and
    # start time identify it even when another SYN reuses its tuple.
    events = [json.loads(line) for line in path.read_text().splitlines()]
    ids = {e["flow_id"]: [e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"],
                           e["flow"]["start"]] for e in events if e["event_type"] == "flow"}
    records = []
    for e in events:
        kind = e["event_type"]
        if kind == "stats":
            stats = e["stats"]
            tcp = stats["tcp"]
            records.append({"tcp": {key: tcp[key] for key in (
                "sessions", "active_sessions", "syn", "synack", "rst", "midstream_pickups",
                "asymmetric_sessions", "urg", "urgent_oob_data", "stream_depth_reached",
                "reassembly_gap", "invalid_checksum", "pkt_on_wrong_thread")},
                "stream": stats.get("stream"), "alerts": stats["detect"].get("alert", 0),
                "packets": stats["decoder"]["pkts"], "bytes": stats["decoder"]["bytes"]})
            continue
        if kind not in ("flow", "alert", "anomaly", "drop", "stream_tcp"):
            continue
        if "flow_id" in e:
            fid = e["flow_id"]
            if fid not in ids:
                if any(x["event_type"] == "flow" for x in events):
                    sys.exit(f"{path}: missing flow for {fid}")
                ids[fid] = len(ids)
            e["flow_id"] = ids[fid]
        if e.get("pkt_src") == "stream (flow timeout)":
            e.pop("timestamp")
        if kind == "stream_tcp":
            session = e[kind]["session"]
            # Rust owns the buffer layout, allocation and private flags.
            session.pop("flags", None)
            for endpoint in ("client", "server"):
                session[endpoint] = {k: session[endpoint][k] for k in ("isn", "next_seq", "wscale")}
        records.append(e)
    return sorted(json.dumps(record, sort_keys=True) for record in records)


def compare_config(root):
    # Match diagnostic text independently of source locations and the
    # reference logger's thread/time prefix. Preserve order and duplicates.
    diagnostics = {
        "bug-3515": ("suricata.log", "Warning: decode-erspan: "),
        "bug-7389": ("suricata.log", "Running with verbose level "),
        "bug-7549": ("stderr", "Unknown byte_extract var seen in byte_jump"),
        "bug-8205": ("stdout", "Warning: app-layer-detect-proto: Inconsistent global"),
        "file-force-hash-invalid": ("stderr", "Invalid configuration: force-hash algorithm"),
        "detect-bsize-01": ("stderr", "signature can't match as required content length"),
        "detect-filestore-config-0": ("stdout", "Warning: detect-filestore: "),
    }

    def read(folder, name):
        data = {}
        for prefix, (filename, fragment) in diagnostics.items():
            if name.startswith(prefix):
                if name in ("detect-filestore-config-01", "detect-filestore-config-02"):
                    filename, fragment = "rules_analysis.txt", "Warning: Rule requires file-store"
                lines = (folder / filename).read_text().splitlines()
                data["messages"] = [line[line.index(fragment):].split(" [", 1)[0]
                                    for line in lines if fragment in line]
        if name == "list-frames":
            frames = (folder / "stdout").read_text().splitlines()
            data["frames"] = sorted(f for f in frames if f.startswith(
                ("tcp: http1.", "udp: mdns.", "udp: llmnr.", "tcp: llmnr.pdu")))
        if name == "linktype_name":
            data["alerts"], _ = records(folder / "eve.json", False, "config-alert")
        elif name.startswith(("bug-6875", "bug-7389", "bug-8205", "bug-8856", "derive-counter",
                              "iponly-", "test-dsize-", "bug-7549-02")):
            data["events"], data["stats"] = records(folder / "eve.json", False, "link")
            if name in ("derive-counter-01", "bug-8856-pppoe-session"):
                rows = map(json.loads, (folder / "eve.json").read_text().splitlines())
                decoder = next(r["stats"]["decoder"] for r in rows if r["event_type"] == "stats")
                data["sizes"] = [decoder[k] for k in ("avg_pkt_size", "max_pkt_size", "pppoe")]
        return data

    for case in Path(__file__).with_name("config-cases.txt").read_text().split():
        name = Path(case).name
        a, b = [read(root / f"config-{side}" / name / "output", name) for side in ("reference", "rust")]
        if not a or a != b:
            keys = [k for k in a.keys() | b.keys() if a.get(k) != b.get(k)]
            sys.exit(f"{name}: configuration comparison failed for {keys}")
        print(f"{name} matched {', '.join(a)}")


def compare_event_rules(root):
    def read(path):
        # Thread IDs and wall clock prefixes vary. Preserve full load
        # counts and every diagnostic in source order.
        warnings, summary = [], []
        for line in path.read_text().splitlines():
            if "Warning: detect-app-layer-event: " in line:
                warnings.append(line.split("Warning: detect-app-layer-event: ", 1)[1])
            if "rules successfully loaded" in line and "Info: detect: " in line:
                summary.append(line.split("Info: detect: ", 1)[1])
        if len(summary) != 1 or not summary[0].endswith(", 0 rules failed, 0 rules skipped"):
            sys.exit(f"{path}: unexpected load result {summary}")
        return warnings, summary[0]

    for case in Path(__file__).with_name("event-rules-cases.txt").read_text().split():
        name = Path(case).name
        a, b = [read(root / f"event-rules-{side}" / name / "output/suricata.log")
                for side in ("reference", "rust")]
        if a != b:
            sys.exit(f"{name}: event-rule diagnostics differ {a} vs {b}")
        print(f"{name} matched {a[1]} and {len(a[0])} warnings")


def compare_tcp(root):
    for case in Path(__file__).with_name("stream-cases.txt").read_text().split():
        name = Path(case).name
        a, b = [tcp_records(root / f"stream-{side}" / name / "output/eve.json")
                for side in ("reference", "rust")]
        if not a or a != b:
            from collections import Counter
            missing = list((Counter(a) - Counter(b)).elements())[:1]
            extra = list((Counter(b) - Counter(a)).elements())[:1]
            sys.exit(f"{name}: stream comparison failed, missing {missing}, extra {extra}")
        print(f"{name} matched {len(a)} TCP records")


def compare_streams(root, group):
    def read(path):
        events = []
        ids = {}
        counters = None
        for event in map(json.loads, path.read_text().splitlines()):
            kind = event["event_type"]
            if group == "http-frame":
                # Preserve alert and file metadata, packet bytes and
                # delivery order, including non-frame rules on this packet.
                if kind == "stats":
                    continue
                if "flow_id" in event:
                    event["flow_id"] = ids.setdefault(event["flow_id"], len(ids))
            elif kind == "stats":
                stats = event["stats"]
                tcp = stats["tcp"]
                counters = [tcp.get(key, 0) for key in ("urg", "urgent_oob_data", "reassembly_gap")]
                if "ips" in stats:
                    ips = stats["ips"]
                    counters.extend([ips["accepted"], ips["blocked"], ips["drop_reason"]["stream_urgent"]])
                continue
            elif kind in ("alert", "anomaly"):
                event.pop("flow_id")
            elif kind == "http":
                # Custom YAML may omit extended HTTP logging.
                event = {"event_type": kind, "pcap_cnt": event["pcap_cnt"], "url": event["http"]["url"]}
            else:
                continue
            events.append(event)
        if not events or (group == "urgent" and counters is None):
            sys.exit(f"{path}: missing {group} records")
        if group == "http-frame":
            if not any("frame" in event for event in events):
                sys.exit(f"{path}: missing HTTP frames")
            return events, counters
        # Packet logging and transaction logging can interleave within a packet.
        return sorted(events, key=lambda e: (e.get("pcap_cnt", float("inf")), e["event_type"],
                       e.get("sid") or e.get("alert", {}).get("signature_id", 0))), counters

    for case in Path(__file__).with_name(f"{group}-cases.txt").read_text().split():
        name = Path(case).name
        a, b = [read(root / f"{group}-{side}" / name / "output/eve.json")
                for side in ("reference", "rust")]
        if a != b:
            sys.exit(f"{name}: {group} records or counters differ")
        print(f"{name} matched {len(a[0])} {group} records")


def app_accounting(path, protocols):
    """Keep directional detection and transaction counts across worker order."""
    flows = []
    counters = None
    with path.open() as stream:
        for event in map(json.loads, stream):
            if event["event_type"] == "flow":
                fields = ("src_ip", "dest_ip", "src_port", "dest_port", "proto",
                          "app_proto", "app_proto_ts", "app_proto_tc")
                flow = event["flow"]
                flows.append(tuple(event.get(k) for k in fields) +
                             (flow.get("tx_cnt"), event.get("tcp", {}).get("state")))
            elif event["event_type"] == "stats":
                stats = event["stats"]
                app = stats["app_layer"]
                counters = {name: (app["flow"][name], app["tx"][name],
                                   app["error"][name]["parser"],
                                   app["error"][name].get("gap")) for name in protocols}
                if "dns_udp" not in protocols:
                    counters["asymmetric_sessions"] = stats["tcp"]["asymmetric_sessions"]
    return sorted(flows, key=repr), counters


def compare_dns(root, group):
    cases = Path(__file__).with_name(f"{group}-cases.txt").read_text().split()
    for case in cases:
        name = Path(case).name
        files = ["eve.json"]
        if name == "dns-eve-type-filtering":
            files = ["all.json", "only-a.json", "a-and-aaaa-requests-only.json", "mx-responses-only.json"]
        for filename in files:
            left, right = [records(root / f"{group}-{side}" / name / "output" / filename,
                                   False, "dns-events")[0] for side in ("reference", "rust")]
            if not left or left != right:
                sys.exit(f"{group}/{name}: {filename} DNS events differ")
            first, second = [app_accounting(root / f"{group}-{side}" / name / "output" / filename,
                                            ("dns_udp", "dns_tcp")) for side in ("reference", "rust")]
            if first != second:
                sys.exit(f"{group}/{name}: DNS flow or transaction accounting differs")
            print(f"{group}/{name} matched {len(left)} records in {filename}")


def reference_tunnel_projection(single, observed):
    """Check every carrier present in an asynchronous reference replay.

    The reference can log a carrier before the inner verdict has arrived.
    Require all children, all non-carrier events and exact ordered verdicts
    on the carriers it did log, including their flow associations.
    """
    def carrier(row):
        return (row.get("proto") == "UDP" and row.get("event_type") == "drop"
                and row.get("drop", {}).get("reason") == "tunnel packet drop")

    logged = {row["pcap_cnt"] for row in observed if carrier(row)}
    rows = []
    ids = {}
    for row in single:
        if carrier(row) and row["pcap_cnt"] not in logged:
            continue
        if "flow_id" in row:
            row = dict(row, flow_id=ids.setdefault(row["flow_id"], len(ids) + 1))
        rows.append(row)
    return rows


def compare_reject(root):
    names = Path(__file__).with_name("reject-cases.txt").read_text().split()
    for case in names:
        name = Path(case).name
        outputs = [root / ("reject-" + side) / name / "output" for side in ("reference", "rust")]
        if name.endswith("-bypass-keyword-reject"):
            for folder in outputs:
                if "keyword 'bypass' is only supported in firewall rules with 'accept:flow'" not in (
                        folder / "stderr").read_text():
                    sys.exit(f"{folder}: missing invalid bypass diagnostic")
                if (folder / "eve.json").exists() and (folder / "eve.json").stat().st_size:
                    sys.exit(f"{folder}: unexpected events after invalid firewall rule")
            continue
        firewall = case.startswith("/firewall/")
        if firewall:
            reports = [json.loads((folder / "firewall.json").read_text()) for folder in outputs]
            if not reports[0] or reports[0] != reports[1]:
                sys.exit(f"{name}: reject firewall report differs")
        mode = "firewall" if firewall else "reject"
        left, right = [records(folder / "eve.json", False, mode) for folder in outputs]
        if name == "bug-5464-verdict-03":
            synced = [records(folder.parent / "single/eve.json", False, mode) for folder in outputs]
            if not synced[0][0] or synced[0] != synced[1] or right != synced[0]:
                sys.exit(f"{name}: synchronous inner or outer verdicts differ")
            right = reference_tunnel_projection(synced[0][0], left[0]), synced[0][1]
        if not left[0] or left != right:
            sys.exit(f"{name}: reject events or counters differ")
    print(f"{len(names)} offline reject cases matched (LIBNET1.1 prerequisite overridden on Rust)")


def compare_policies(root):
    cases = Path(__file__).with_name("policies-cases.txt").read_text().split()
    for case in cases:
        name = Path(case).name
        if name.endswith(("-invalid", "-rejected")) or name == "tcp-session-syn-flood-drop-precedence":
            continue  # SV checks the diagnostic and nonzero exit.
        if name.endswith("-doh2-disabled"):
            for side in ("reference", "rust"):
                log = root / ("policies-" + side) / name / "output/stderr"
                if 'protocol "doh2" does not support hook' not in log.read_text():
                    sys.exit(f"{log}: missing disabled hook diagnostic")
        if name.startswith("ruletype-firewall-") and not name.endswith(("-http2-substate", "-http2-mixed-rule")):
            continue  # SV checks the diagnostic and nonzero exit.
        dirs = [root / ("policies-" + side) / name / "output" for side in ("reference", "rust")]
        files = ["rules.json"] if name == "tcp-session-engine-analysis" else ["firewall.json"]
        if name.endswith(("-valid", "-http2-mixed-rule")) or name == "engine-analysis-default-policy":
            files.append("rules.json")
        for filename in files:
            left, right = [[json.loads(s) for s in (d / filename).read_text().splitlines()] for d in dirs]
            if not left or left != right:
                sys.exit(f"{name}: {filename} differs")
        if name.startswith("tcp-session-") and name != "tcp-session-engine-analysis":
            left, right = [records(d / "eve.json", False, "policies")[0] for d in dirs]
            if not left or left != right:
                sys.exit(f"{name}: packet events differ")
        print(f"{name} matched policy analysis")


def proxy_capture(data):
    # The proxy replay is Ethernet. Its 40-byte bare IPv4 ACKs are
    # synthetic detect/log flushes. Repeated reference runs leave
    # different bytes in their two checksum fields.
    result = bytearray(data)
    offset = 24
    while offset < len(result):
        _, _, size, original = struct.unpack_from("<IIII", result, offset)
        offset += 16
        if offset + size > len(result):
            sys.exit("short PCAP record")
        if (size == original == 40 and result[offset:offset + 10] == bytes.fromhex("45000028000000004006")
                and result[offset + 32:offset + 36] == bytes.fromhex("50100a00")):
            for pos in (10, 36):
                result[offset + pos:offset + pos + 2] = bytes(2)
        offset += size
    return bytes(result)


def compare_pcap_logs(root):
    for name in Path(__file__).with_name("pcap-log-cases.txt").read_text().split():
        def files(side):
            directory = root / ("pcap-log-" + side) / name / "output"
            if not directory.is_dir():
                sys.exit(f"{directory}: missing output")
            if name in {"output-tcp-data", "compress_ipv6-03"}:
                return {"tcp-data.log": (directory / "tcp-data.log").read_bytes()}
            if name == "pcap-log-lz4-write":
                messages = [json.loads(line).get("engine", {}).get("message")
                            for line in (directory / "eve.json").read_text().splitlines()]
                error = "Error opening file for compressed output: Permission denied"
                if messages.count(error) != 1 or list((directory / "pcap-log").iterdir()):
                    sys.exit(f"{directory}: unexpected compressed output after write error")
                return {"diagnostic": error.encode()}
            result = {}
            thread = None
            for path in directory.glob("log.pcap.*"):
                key = path.name
                if "multi" in name and "lz4" not in name:
                    key, _, tid = key.rpartition("-")
                    if not tid.isdigit() or int(tid) == 0 or thread not in (None, tid):
                        sys.exit(f"{path}: unexpected worker identity")
                    thread = tid
                if key in result:
                    sys.exit(f"{path}: duplicate capture")
                if "lz4" in name:
                    if path.suffix != ".lz4" or path.read_bytes()[:7] != bytes.fromhex("04224d184040c0"):
                        sys.exit(f"{path}: unexpected LZ4 frame settings")
                    data = subprocess.check_output(["lz4", "-dc", str(path)])
                else:
                    data = path.read_bytes()
                if side == "reference" and name.startswith(("pcap-log-uncompressed-", "pcap-log-lz4-")):
                    data = proxy_capture(data)
                result[key] = data
            return result

        expected, actual = files("reference"), files("rust")
        if expected != actual or bool(actual) == name.endswith("-noalert"):
            sys.exit(f"{name}: unexpected capture or data log files or contents")
        print(f"{name} matched {sum(map(len, actual.values()))} output bytes")


def compare_reputation(root):
    def read(directory):
        result = []
        with (directory / "eve.json").open() as source:
            for event in map(json.loads, source):
                kind = event["event_type"]
                if kind == "alert":
                    result.append({k: event.get(k) for k in (
                        "event_type", "pcap_cnt", "timestamp", "src_ip", "dest_ip",
                        "proto", "direction", "icmp_type", "icmp_code", "alert")})
                elif kind == "ssh":
                    result.append({"ssh": event["ssh"]})
                elif kind == "flow" and event.get("app_proto") == "ssh":
                    result.append({"flow": event["flow"]})
                elif kind == "stats" and "ips" in event["stats"]:
                    stats = event["stats"]
                    result.append({"blocked": stats["ips"]["blocked"], "alerts": stats["detect"]["alert"]})
        return sorted(result, key=lambda item: json.dumps(item, sort_keys=True))

    for case in Path(__file__).with_name("reputation-cases.txt").read_text().split():
        name = Path(case).name
        a, b = [read(root / ("reputation-" + side) / name / "output") for side in ("reference", "rust")]
        if not a or a != b:
            sys.exit(f"{name}: reputation decisions or metadata differ")
        print(f"{name} matched {len(a)} reputation records")


def compare_certificates(root, name, expected_count):
    def read(side):
        directory = root / f"tls-{side}" / name / "output"
        certs = []
        files = set(directory.rglob("*.pem"))
        if len(files) != expected_count or {f.with_suffix(".meta") for f in files} != set(directory.rglob("*.meta")):
            sys.exit(f"{directory}: missing or unpaired TLS certificate files")
        for path in files:
            # Worker assignment can change the global serial number. Keep
            # the timestamp, direction, directory, chain and metadata paired.
            prefix, sep, sequence = path.stem.rpartition("-")
            if not sep or not sequence.isdigit():
                sys.exit(f"{path}: invalid TLS certificate filename")
            pem, meta = path.read_bytes(), path.with_suffix(".meta").read_bytes()
            if not pem.startswith(b"-----BEGIN CERTIFICATE-----") or not meta:
                sys.exit(f"{path}: empty TLS chain or metadata")
            certs.append((str(path.parent.relative_to(directory)), prefix, pem, meta))
        return sorted(certs)

    if read("reference") != read("rust"):
        sys.exit(f"{name}: TLS certificate storage differs")
    print(f"{name} matched {expected_count} TLS certificate chains and metadata files")


def compare_tls_actions(root):
    def read(directory):
        result = []
        with (directory / "eve.json").open() as source:
            for e in map(json.loads, source):
                kind = e["event_type"]
                if kind == "stats":
                    stats = e["stats"]
                    result.append((kind, *(stats.get(group, {}).get(key) for group, key in (
                        ("decoder", "pkts"), ("decoder", "invalid"), ("decoder", "ipv4"),
                        ("decoder", "ipv6"), ("tcp", "sessions"), ("tcp", "active_sessions"),
                        ("ips", "accepted"), ("ips", "rejected")))))
                elif kind in ("alert", "drop", "tls"):
                    tls = e.get("tls", {})
                    alert = e.get("alert", {})
                    result.append((kind, e.get("pcap_cnt"), alert.get("signature_id"),
                                   alert.get("action"), e.get("drop", {}).get("reason"),
                                   e.get("tx_id"), e.get("tx_guessed"), tls.get("sni"), tls.get("version")))
        return sorted(result, key=repr)

    for case in Path(__file__).with_name("tls-action-cases.txt").read_text().split():
        name = Path(case).name
        a, b = [read(root / ("tls-action-" + side) / name / "output") for side in ("reference", "rust")]
        if not a or a != b:
            sys.exit(f"{name}: TLS packet decisions, transaction metadata or statistics differ")
        print(f"{name} matched {len(a)} TLS action or stats records")


def compare_midstream(root):
    def read(directory):
        errors = []
        log = directory / "suricata.json"
        if log.is_file():
            with log.open() as source:
                errors = [e["engine"] for e in map(json.loads, source) if e["log_level"] == "Error"]
        if errors:
            return errors
        events = []
        ids = {}
        with (directory / "eve.json").open() as source:
            for e in map(json.loads, source):
                if e["event_type"] == "stats":
                    continue
                if "flow_id" in e:
                    e["flow_id"] = ids.setdefault(e["flow_id"], len(ids))
                if e["event_type"] == "flow":
                    events.append([e["flow_id"], {k: e["flow"].get(k) for k in
                                   ("state", "action", "exception_policy")}])
                elif e["event_type"] == "drop":
                    events.append(e)
        return events

    for case in Path(__file__).with_name("midstream-cases.txt").read_text().split():
        name = Path(case).name
        a, b = [read(root / ("midstream-" + side) / name / "output") for side in ("reference", "rust")]
        if not a or a != b:
            sys.exit(f"{name}: midstream decisions or diagnostics differ")
        print(f"{name} matched {len(a)} decisions or diagnostics")


def cursor_alerts(path):
    """Compare single-mode HTTP alerts in order within each flow."""
    rows = list(map(json.loads, path.read_text().splitlines()))
    flows = {}
    for row in rows:
        if row["event_type"] == "flow":
            if row["flow_id"] in flows:
                sys.exit(f"{path}: duplicate flow ID")
            flows[row["flow_id"]] = row
    stats = [e["stats"] for e in rows if e["event_type"] == "stats"][-1]
    final = stats["decoder"]["pkts"]
    owners = {}
    alerts = {}
    for row in rows:
        if row["event_type"] != "alert":
            continue
        owner = row.pop("flow_id")
        flow = flows[owner]
        key = tuple(flow[k] for k in ("proto", "src_ip", "src_port", "dest_ip", "dest_port")) + (flow["flow"]["start"],)
        if owners.setdefault(key, owner) != owner or row["flow"]["start"] != key[-1]:
            sys.exit(f"{path}: inconsistent HTTP flow ownership")
        if row["pkt_src"] == "stream (flow timeout)":
            if row["timestamp"] != flow["timestamp"]:
                sys.exit(f"{path}: timeout clock differs from flow")
            if flow["flow"]["reason"] == "timeout":
                if "pcap_cnt" in row:
                    sys.exit(f"{path}: idle expiry has a capture cursor")
                # The flow manager sweeps at different times on each run.
                del row["timestamp"]
            elif flow["flow"]["reason"] != "shutdown" or row.get("pcap_cnt") != final:
                sys.exit(f"{path}: incorrect shutdown capture cursor")
        elif row["pkt_src"] != "wire/pcap" or not 1 <= row["pcap_cnt"] <= final:
            sys.exit(f"{path}: unexpected alert source")
        alerts.setdefault(key, []).append(row)
    if not alerts or sum(map(len, alerts.values())) != stats["detect"]["alert"]:
        sys.exit(f"{path}: inconsistent HTTP alert count")
    return final, alerts


def compare_cursors(root):
    cases = Path(__file__).with_name("cursor-cases.txt").read_text().split()
    compare_smb(root, [case for case in cases if Path(case).name.startswith("smb")], "cursor")
    expected, actual = [cursor_alerts(root / f"cursor-{side}/http-sticky-server/output/eve.json")
                        for side in ("reference", "rust")]
    if expected != actual:
        sys.exit("http-sticky-server: alert content, order or cursor differs")
    print("http-sticky-server matched per-flow alert order and capture cursors")


def compare_smb(root, cases=None, group="smb"):
    def read(directory):
        ids = {}
        events = []
        with (directory / "eve.json").open() as source:
            for e in map(json.loads, source):
                kind = e["event_type"]
                if kind not in {"smb", "fileinfo", "alert", "frame", "anomaly"}:
                    continue
                # Transactions and file events can be flushed in different orders.
                if kind == "fileinfo":
                    info = e["fileinfo"]
                    if info.get("stored"):
                        digest = info.get("sha256", "")
                        if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                            sys.exit(f"{directory}: invalid SMB digest")
                        path = directory / "filestore" / digest[:2] / digest
                        if not path.is_file() or path.stat().st_size != info["size"]:
                            sys.exit(f"{path}: missing SMB object or incorrect size")
                        with path.open("rb") as obj:
                            sha = hashlib.sha256()
                            for block in iter(lambda: obj.read(65536), b""):
                                sha.update(block)
                        if sha.hexdigest() != digest:
                            sys.exit(f"{path}: stored bytes disagree with SMB fileinfo")
                    e.pop("timestamp", None)
                    e.pop("pcap_cnt", None)
                if "smb" in e:
                    # The status of an in-progress read at file close can differ.
                    if kind == "fileinfo":
                        for key in ("status", "status_code", "response_done"):
                            e["smb"].pop(key, None)
                events.append(e)
        events.sort(key=lambda e: (e["event_type"], e["src_ip"], e["src_port"], e["dest_ip"],
                                   e["dest_port"], e.get("smb", {}).get("id", 0),
                                   e.get("frame", {}).get("id", 0) if e["event_type"] == "frame" else 0))
        for e in events:
            e["flow_id"] = ids.setdefault(e["flow_id"], len(ids))
        return events

    if cases is None:
        cases = Path(__file__).with_name("smb-cases.txt").read_text().split()
    for case in cases:
        name = Path(case).name
        if name == "smb-version-keyword-invalid":
            continue
        a, b = [read(root / (group + "-" + side) / name / "output") for side in ("reference", "rust")]
        if not a or a != b:
            sys.exit(f"{name}: SMB events differ")
        print(f"{name} matched {len(a)} SMB records")


def compare_appproto(root):
    errors = {
        "app-layer-protocol-exact-http-invalid": "'http' with 'exact' never matches",
        "app-layer-protocol-list-prefilter-invalid": "prefilter is not supported for multi-value",
        "app-layer-protocol-negated-duplicate-invalid": "duplicate or overlapping negated entries",
    }
    reports = {"app-layer-protocol", "app-layer-protocol-engine-analysis"}
    for case in Path(__file__).with_name("appproto-cases.txt").read_text().split():
        name = Path(case).name
        results = []
        for side in ("reference", "rust"):
            path = root / ("appproto-" + side) / name / "output"
            if name in errors:
                if errors[name] not in (path / "stderr").read_text():
                    sys.exit(f"{path}: missing diagnostic")
            elif name in reports:
                results.append(list(map(json.loads, (path / "rules.json").read_text().splitlines())))
            else:
                results.append(records(path / "eve.json", False, "appproto")[0])
        if results and results[0] != results[1]:
            sys.exit(f"{name}: protocol decisions or analysis differ")
        print(f"{name} matched protocol checks")


def dataset_owners(path, alerts, flows, capture):
    # datasets-lua-01 stores the address pair and destination port,
    # irrespective of the client port. Identify the actual winner of
    # each concurrent add before comparing the keys between runs.
    from datetime import timezone
    from ipaddress import IPv4Address

    def endpoints(row):
        return row["src_ip"], row["dest_ip"], row["dest_port"], row["src_port"]

    owners = {flow["flow_id"]: flow for flow in flows}
    keys = {endpoints(flow)[:3] for flow in flows}
    if (not keys or len(owners) != len(flows) or len(keys) != len(alerts)
            or keys != {endpoints(a)[:3] for a in alerts}):
        sys.exit(f"{path}: expected one insertion alert for each TCP dataset key")
    positions = {}
    for alert in alerts:
        owner = owners.get(alert["flow_id"])
        if (owner is None or alert["proto"] != "TCP" or endpoints(owner) != endpoints(alert)
                or endpoints(owner) != endpoints(alert["flow"])
                or not owner["flow"]["start"] == alert["timestamp"] == alert["flow"]["start"]):
            sys.exit(f"{path}: dataset alert does not belong to the recorded flow")
        positions[alert["pcap_cnt"]] = alert

    if len(positions) != len(alerts):
        sys.exit(f"{path}: reused dataset insertion packet")

    # Only read the headers of the winning packets. This fixture is
    # classic little-endian PCAP with Ethernet and IPv4.
    with capture.open("rb") as stream:
        header = stream.read(24)
        if header[:4] != b"\xd4\xc3\xb2\xa1" or header[20:] != b"\x01\x00\x00\x00":
            sys.exit(f"{capture}: expected little-endian Ethernet PCAP")
        number = 0
        while positions and (header := stream.read(16)):
            number += 1
            seconds, micros, size, _ = struct.unpack("<IIII", header)
            alert = positions.pop(number, None)
            if alert is None:
                stream.seek(size, 1)
                continue
            # Ethernet, up to 60 IPv4 header bytes and both ports.
            wire = stream.read(min(size, 14 + 60 + 4))
            stream.seek(size - len(wire), 1)
            if len(wire) < 38 or wire[12:14] != b"\x08\x00" or wire[14] >> 4 != 4 or wire[23] != 6:
                sys.exit(f"{path}: packet {number} is not IPv4 TCP")
            offset = 14 + (wire[14] & 15) * 4
            if offset < 34 or offset + 4 > len(wire):
                sys.exit(f"{path}: truncated TCP ports in packet {number}")
            sport, dport = struct.unpack_from(">HH", wire, offset)
            addresses = str(IPv4Address(wire[26:30])), str(IPv4Address(wire[30:34]))
            instant = datetime.fromtimestamp(seconds, timezone.utc) + timedelta(microseconds=micros)
            if endpoints(alert) != (*addresses, dport, sport) or datetime.fromisoformat(alert["timestamp"]) != instant:
                sys.exit(f"{path}: packet {number} does not match the dataset alert")
    if positions:
        sys.exit(f"{path}: missing dataset insertion packet")


def lua_events(path, name):
    rows = map(json.loads, path.read_text().splitlines())
    if name == "datasets-lua-01":
        import shlex
        args = shlex.split(path.with_name("cmdline").read_text())
        capture = Path(args[args.index("-r") + 1])
        rows = list(rows)
        dataset_owners(path, [e for e in rows if e["event_type"] == "alert"],
                       [e for e in rows if e["event_type"] == "flow" and e["proto"] == "TCP"], capture)
    flows = {}
    counters = []
    for event in rows:
        if event["event_type"] == "stats":
            counters.append([event["stats"][part]["lua"] for part in ("detect", "transform")])
            continue
        if event["event_type"] != "alert" and not (name == "lua-scfileinfo" and event["event_type"] == "fileinfo"):
            continue
        key = event.pop("flow_id", None)
        if name in ("lua-rule-missing-msg", "lua-bytevar-stale", "lua-bytevar-writer-filter"):
            # The capture has microsecond fields above 999999. Compare the
            # actual instant, including the carry into the next second.
            base, tail = event["timestamp"].split(".")
            instant = datetime.strptime(base + tail[-5:], "%Y-%m-%dT%H:%M:%S%z")
            event["timestamp"] = str(instant + timedelta(microseconds=int(tail[:-5])))
        if name == "datasets-lua-01":
            # The script stores one key per address pair and server port.
            # Different workers can win the insertion on different flows.
            for field in ("src_port", "pcap_cnt", "timestamp"):
                del event[field]
            del event["flow"]["src_port"], event["flow"]["start"]
        flows.setdefault(key, []).append(event)
    # Compare the sequence on each flow, including its original direction.
    return sorted(json.dumps(events, sort_keys=True) for events in flows.values()), counters


def lua_diagnostics(folder, name):
    sources = {
        "lua-sbx-applayer-dns": ("stdout", "Warning: lua-log: "),
        "lua-sbx-dns-queries-fresh": ("stdout", "Warning: lua-log: "),
        "lua-packet-get-no-packet": ("suricata.log", "Notice: lua-log: "),
        "lua-packet-tuple-nonip": ("suricata.log", "Notice: lua-log: "),
        "lua-sbx-uaf-smtp-tx": ("suricata.log", "tx no longer valid: "),
        "lua-dataset-type-confusion": ("suricata.log", "bad argument #"),
        "lua-flowlib-type-confusion": ("suricata.log", "bad argument #"),
        "lua-packetlib-type-confusion": ("suricata.log", "bad argument #"),
    }
    if name not in sources:
        return None
    filename, marker = sources[name]
    lines = (folder / filename).read_text().splitlines()
    return [s.split(marker, 1)[1].split(" [Lua:", 1)[0] for s in lines if marker in s]


def compare_lua(root, cases=None):
    if cases is None:
        cases = Path(__file__).with_name("lua-cases.txt").read_text().split()
    for case in cases:
        name = Path(case).name
        paths = [root / ("lua-" + side) / name / "output" for side in ("reference", "rust")]
        if not all(folder.is_dir() for folder in paths):
            sys.exit(f"{case}: missing Lua output directory")
        if name == "lua-bytevar-type-confusion":
            for folder in paths:
                message = "first argument must be the signature passed to init"
                if (folder / "suricata.log").read_text().count(message) != 1:
                    sys.exit(f"{case}: expected one bytevar registration diagnostic")
            continue
        if name in ("lua-transform-02", "lua-transform-03"):
            errors = []
            for folder in paths:
                events = map(json.loads, (folder / "suricata.log").read_text().splitlines())
                errors.append([e["engine"]["message"].removesuffix(" (os error 2)") for e in events
                               if e.get("engine", {}).get("module") == "detect-transform-luaxform"])
            if not errors[0] or errors[0] != errors[1]:
                sys.exit(f"{case}: Lua startup diagnostics differ")
            continue
        left, right = [lua_diagnostics(folder, name) for folder in paths]
        if left is not None and (not left or left != right):
            sys.exit(f"{case}: Lua diagnostics differ or are missing")
        checked = bool(left)
        if (paths[0] / "eve.json").is_file():
            if name.startswith("ssh-lua-state-"):
                first, second = [records(folder / "eve.json", True, "ssh") for folder in paths]
                if not first[0] or first != second:
                    sys.exit(f"{case}: SSH state events or statistics differ")
            before, after = [lua_events(folder / "eve.json", name) for folder in paths]
            if before != after:
                sys.exit(f"{case}: Lua alerts or error counters differ")
            checked |= any(before)
        if name == "tls-ja3s-requires":
            for folder in paths:
                if (folder / "stdout").read_text().count("missing a required feature: feature ja3") != 4:
                    sys.exit(f"{case}: expected four skipped JA3 signatures")
                if lua_events(folder / "eve.json", name)[0]:
                    sys.exit(f"{case}: unexpected JA3 match")
            checked = True
        if name == "lua-scfileinfo" or name.startswith("lua-file-store-id-"):
            def objects(folder):
                return {p.relative_to(folder): p.read_bytes() for p in (folder / "filestore").glob("*/*") if p.is_file()}
            left, right = map(objects, paths)
            if len(left) != 2 or left != right:
                sys.exit(f"{case}: stored files differ")
        if name == "lua-output-streaming":
            def streams(folder):
                return {p.name: p.read_bytes() for p in folder.glob("*6-*") if p.is_file()}
            left, right = map(streams, paths)
            if len(left) != 2 or left != right:
                sys.exit(f"{case}: reassembled streams differ")
            checked = True
        for filename in ("deinit-alert.log", "deinit-packet.log", "scfileinfo.log", "results.log", "lua-dns.log", "lua-ntp.log", "lua-stats.log", "fast.log",
                         "flow_http_lua.log", "lua-scflowstats.log", "scflow-tuple.log",
                         "http_lua.log", "smtp_lua.log", "tlsver_lua.log", "tlslib_lua.log"):
            if not (paths[0] / filename).is_file():
                continue
            files = [(folder / filename).read_bytes() for folder in paths]
            if name == "lua-output-dns" and filename == "lua-dns.log":
                def by_flow(data):
                    records = {}
                    for line in data.splitlines(keepends=True):
                        records.setdefault(line.rsplit(b" [**] ", 1)[-1], []).append(line)
                    return records
                files = list(map(by_flow, files))
            if name == "lua-output-log-error-stack" and filename == "results.log":
                # Different Lua allocators have different retained sizes. Require
                # both runs to finish and satisfy the same 64 KiB budget as SV.
                for data in files:
                    match = re.fullmatch(rb"OK growth=(-?[0-9]+[.][0-9])KB\n", data)
                    if not match or float(match[1]) >= 64:
                        sys.exit(f"{case}: Lua output memory check failed")
                checked = True
                continue
            if name in ("lua-ntp-rules", "lua-gc-nil") and filename == "fast.log":
                files = [sorted(data.splitlines(keepends=True)) for data in files]
            if files[0] != files[1]:
                sys.exit(f"{case}: {filename} differs")
            checked |= bool(files[0])
        if not checked:
            sys.exit(f"{case}: no Lua evidence")
        print(f"{case} matched Lua checks")


def compare_datasets(root):
    saved = {"datasets-pcrexform": "uri-param-seen.csv", "datasets-01": "datasets.csv", "datasets-05-state": "state.csv",
             "datasets-06-state-long": "state.csv", "datasets-10-unset": "after.csv",
             "datasets-11-longstring": "datasets.csv"}
    saved.update({"datasets-07-state-ip": "state.csv", "datasets-08-state-ipv6": "state.csv",
                  "datasets-state-isnotset": "dns-seen.md5"})
    for case in Path(__file__).with_name("dataset-cases.txt").read_text().split():
        # Invalid definitions use the SV exit code and engine log checks.
        if case.startswith("/datasets/"):
            continue
        paths = [root / ("dataset-" + side) / case / "output" for side in ("reference", "rust")]
        if case in {"datasets-invalid-encoding", "datasets-memcap-02"}:
            for path in paths:
                if case == "datasets-invalid-encoding":
                    messages = [json.loads(line) for line in (path / "suricata.json").read_text().splitlines()]
                    if sum(e["engine"]["module"] == "debug" and "bad base64 encoding ua-seen" in e["engine"]["message"]
                           for e in messages if e["log_level"] == "Error") != 1:
                        sys.exit(f"{path}: expected one base64 diagnostic")
                elif (path / "suricata.log").read_text().count("dataset too large for set memcap") != 1:
                    sys.exit(f"{path}: expected one memcap diagnostic")
            continue
        if case.startswith(("datajson-08-", "datajson-12-", "datajson-13-", "datajson-14-", "datajson-15-")):
            diagnostic = "can't load JSON" if case.startswith("datajson-08-") else "failed to get value because it is not a string"
            for path in paths:
                if diagnostic not in (path / "suricata.log").read_text():
                    sys.exit(f"{path}: expected {diagnostic}")
                if (path / "eve.json").exists() and (path / "eve.json").stat().st_size:
                    sys.exit(f"{path}: unexpected events after invalid JSON dataset")
            continue
        if case == "datasets-set-ip":
            # The reference dumps in hash bucket order.
            for name in ("ipv4-list.lst", "ip-list.lst"):
                files = [sorted((path / name).read_bytes().splitlines(keepends=True)) for path in paths]
                if not files[0] or files[0] != files[1]:
                    sys.exit(f"{case}: saved {name} differs")
        expected, actual = [records(p / "eve.json", False, "alert")[0] for p in paths]
        if expected != actual or (not expected and case != "dataset-hash-collisions"):
            sys.exit(f"{case}: dataset alerts differ or are missing")
        if case in saved:
            files = [(p / saved[case]).read_bytes() for p in paths]
            if case == "datasets-06-state-long":
                files = [sorted(data.splitlines(keepends=True)) for data in files]
            if not files[0] or files[0] != files[1]:
                sys.exit(f"{case}: saved dataset differs")
        print(f"{case} matched {len(expected)} dataset alerts")


def compare_requires(root):
    for case in Path(__file__).with_name("requires-cases.txt").read_text().split():
        name = Path(case).name
        values = []
        for side in ("reference", "rust"):
            folder = root / ("requires-" + side) / name / "output"
            if name == "requires-fail":
                if "asdf" not in (folder / "stderr").read_text():
                    sys.exit(f"{name}: missing invalid protocol diagnostic")
                continue
            path = folder / "eve.json"
            events = records(path, False, "http-gap")[0]
            with path.open() as f:
                stats = [e["stats"]["detect"]["engines"][0] for e in map(json.loads, f)
                         if e["event_type"] == "stats"]
            if not stats:
                sys.exit(f"{path}: missing detection counters")
            counts = [stats[-1][key] for key in ("rules_loaded", "rules_failed", "rules_skipped")]
            values.append((events, counts))
        if values and values[0] != values[1]:
            sys.exit(f"{name}: rule load counters or events differ")
        print(f"{name} matched rule requirements")


def flow_records(path, name):
    ids = {}
    with path.open() as lines:
        for event in map(json.loads, lines):
            kind = event["event_type"]
            if kind == "engine":
                message = event["engine"]["message"]
                if "flowbit command combination" in message or "too many flowbits (max " in message:
                    yield event["log_level"], event["engine"]
            elif name == "flow-tx-cnt":
                if kind == "flow":
                    # Compare per-conversation accounting independently of
                    # worker shutdown order, expiry policy and TCP internals.
                    for key in ("flow_id", "timestamp", "tcp"):
                        event.pop(key, None)
                    event["flow"].pop("reason")
                    yield event
            elif name.startswith("elephant-flow-"):
                if kind in ("alert", "flow"):
                    event["flow_id"] = ids.setdefault(event["flow_id"], len(ids))
                    yield event
                elif kind == "stats":
                    yield {k: v for k, v in event["stats"]["flow"].items() if k.startswith("elephant")}


def compare_flow(root):
    from itertools import zip_longest

    def records(directory, name):
        if name == "detect-hook-dsize":
            text = (directory / "stderr").read_text()
            if "can't use packet keywords in an app hook rule." not in text:
                sys.exit(f"{directory}: missing hook keyword diagnostic")
            return [True]
        events = flow_records(directory / "eve.json", name)
        if name == "flow-tx-cnt":
            return sorted(events, key=lambda e: (e["src_ip"], e["dest_ip"], e["src_port"], e["dest_port"], e["flow"]["start"]))
        return events

    for case in Path(__file__).with_name("flow-cases.txt").read_text().split():
        name = Path(case).name
        pair = [records(root / ("flow-" + side) / name / "output", name) for side in ("reference", "rust")]
        # The high-rate capture has hundreds of thousands of alerts. Keep
        # their exact order and metadata without materializing either file.
        total = 0
        for total, (a, b) in enumerate(zip_longest(*pair), 1):
            if a != b:
                sys.exit(f"{name}: flow record {total} differs: {a} vs {b}")
        if not total:
            sys.exit(f"{name}: no flow records or diagnostics")
        print(f"{name} matched {total} flow records or diagnostics")


def compare_analysis(root):
    cases = Path(__file__).with_name("analysis-cases.txt").read_text().split()
    for case in cases:
        name = Path(case).name
        if name == "bug-3490":
            for side in ("reference", "rust"):
                output = root / ("analysis-" + side) / name / "output"
                for path in (output / "suricata.log", output / "stderr"):
                    messages = path.read_text()
                    for key in ("snmp.version", "snmp.pdu_type"):
                        diagnostic = f"invalid formatting or malformed option to {key} keyword: '{key}'"
                        if messages.count(diagnostic) != 1:
                            sys.exit(f"{path}: expected exactly one {key} diagnostic")
            continue
        if name.startswith("test-bad-dsize-"):
            def rejected(side):
                output = root / ("analysis-" + side) / name / "output"
                with (output / "eve.json").open() as stream:
                    return [(e["log_level"], e["engine"]) for e in map(json.loads, stream)
                            if e.get("engine", {}).get("module") in {"detect", "detect-content"}]

            messages = rejected("reference")
            if len(messages) != 4 or messages != rejected("rust"):
                sys.exit(f"{name}: content length rule diagnostics differ")
            continue
        if name in {"detect-pcrexform-02", "bug-3463"}:
            diagnostic = ("invalid formatting or malformed option to pcrexform keyword"
                          if name == "detect-pcrexform-02" else
                          'multiple "threshold" options are not allowed in the same rule')
            for side in ("reference", "rust"):
                path = root / ("analysis-" + side) / name / "output/suricata.log"
                if path.read_text().count(diagnostic) != 1:
                    sys.exit(f"{path}: expected exactly one {name} diagnostic")
            continue
        if name == "test-ruleparse-etopen-01":
            summaries, diagnostics = [], []
            for side in ("reference", "rust"):
                output = root / ("analysis-" + side) / name / "output"
                events = [json.loads(line) for line in (output / "suricata.json").read_text().splitlines()]
                if any(e["log_level"] == "Error" for e in events):
                    sys.exit(f"{output}: ET Open rule load errors")
                diagnostics.append([e["engine"]["message"] for e in events if e["log_level"] == "Warning"])
                messages = [e["engine"]["message"] for e in events if e["event_type"] == "engine"]
                loaded = [m for m in messages if "rules successfully loaded" in m]
                if len(loaded) != 1 or not loaded[0].endswith("loaded, 0 rules failed, 0 rules skipped"):
                    sys.exit(f"{output}: unexpected ET Open rule load summary {loaded}")
                summaries.append(loaded[0])
            if summaries[0] != summaries[1]:
                sys.exit(f"ET Open load summaries differ: {summaries}")
            if diagnostics[0] != diagnostics[1]:
                sys.exit(f"{name}: ET Open warning messages differ")
            print(f"{name} matched {summaries[0]} and {len(diagnostics[0])} warnings")
            continue
        if name in {"parenthesis", "pcre-invalid-rule-01"}:
            for side in ("reference", "rust"):
                output = root / ("analysis-" + side) / name / "output"
                if name == "parenthesis":
                    if (output / "suricata.log").read_text().count("Rule missing closing parenthesis") != 1:
                        sys.exit(f"{output}: missing closing parenthesis warning")
                else:
                    log = (output / "stderr").read_text()
                    if log.count("detect-pcre: Expression seen with a sticky buffer") != 13 or \
                            log.count("error parsing signature") != 13:
                        sys.exit(f"{output}: invalid sticky buffer diagnostics differ")
            continue
        if name == "substate-hook":
            for side in ("reference", "rust"):
                log = root / ("analysis-" + side) / name / "output/stderr"
                if "incompatible rule conditions" not in log.read_text():
                    sys.exit(f"{log}: missing incompatible hook diagnostic")
            continue
        if name == "bug-8505":
            for side in ("reference", "rust"):
                output = root / ("analysis-" + side) / name / "output"
                if list(output.glob("rules*")) or (output / "patterns.json").exists():
                    sys.exit(f"{output}: unexpected reports with analysis disabled")
            continue
        # Invalid rule and account cases check diagnostics and exits in SV.
        if name in {"rule-grouping-18", "bug-6278-1", "bug-6278-2"}:
            continue
        files = ["rules.json"]
        if name.startswith("rule-grouping-"):
            files += ["rule_group.json", "patterns.json", "rules_analysis.txt", "rules_fast_pattern.txt"]
        for filename in files:
            def report(side):
                path = root / ("analysis-" + side) / name / "output" / filename
                lines = path.read_text().splitlines()
                if filename.endswith(".json"):
                    return [json.loads(line) for line in lines]
                if len(lines) < 3 or not lines[1].startswith("Date: "):
                    sys.exit(f"{path}: missing report date")
                return lines[:1] + lines[2:]

            expected = report("reference")
            if not expected or expected != report("rust"):
                sys.exit(f"{name}: {filename} differs")
        print(f"{name} matched {len(files)} analysis reports")


def empty_ftp_outcome(path, stats):
    """Recognize the empty PASV data session in the mixed SIP replay."""
    with path.open("rb") as stream:
        events = [json.loads(line) for line in stream if b'"ftp"' in line or b'"flow"' in line]
    controls = [e for e in events if e.get("event_type") == "ftp"]
    passive = [e for e in controls if e["ftp"].get("command") == "PASV"
               and e["ftp"].get("completion_code") == ["227"]]
    if len(passive) != 1:
        return None
    command = passive[0]
    if not any(e["flow_id"] == command["flow_id"] and e["ftp"].get("command") == "RETR"
               and e["ftp"].get("completion_code") == ["550"] for e in controls):
        return None
    data = [e for e in events if e.get("event_type") == "flow" and e.get("proto") == "TCP"
            and e["src_ip"] == command["src_ip"] and e["dest_ip"] == command["dest_ip"]
            and e["dest_port"] == command["ftp"]["dynamic_port"]]
    if len(data) != 1 or data[0]["flow"].get("tx_cnt", 0) != 0:
        return None
    e = data[0]
    keys = ("pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient")
    if tuple(e["flow"][k] for k in keys) != (3, 2, 170, 122):
        return None
    if (e["tcp"]["tcp_flags_ts"], e["tcp"]["tcp_flags_tc"]) != ("13", "12"):
        return None
    outcome = (stats.get("flow.ftp_data"), stats.get("flow.failed_tcp"))
    labels = tuple(e.get(k) for k in ("app_proto", "app_proto_ts", "app_proto_tc"))
    if (outcome, labels) not in [((0, 0), (None, None, None)),
                                 ((1, 1), ("failed", "ftp-data", "ftp-data"))]:
        return None
    return (e["src_ip"], e["src_port"], e["dest_ip"], e["dest_port"],
            e["flow"]["start"], e["flow"]["end"])


def compare_application_stats(root):
    # Some protocol comparisons intentionally select only a few event
    # types. Check the complete registration and counter tree separately,
    # including logs that contain no transactions or alerts.
    from audit_events import app_layer, application_differences

    def last(path):
        result = {}
        if path.is_file():
            with path.open("rb") as stream:
                for raw in stream:
                    if b'"stats"' not in raw:
                        continue
                    event = json.loads(raw.removeprefix(b"@cee:").lstrip())
                    if event.get("event_type") == "stats":
                        result = app_layer(event)
        return result

    checked = 0
    for reference in sorted(root.glob("*reference")):
        if not reference.is_dir():
            continue
        rust = reference.with_name(reference.name.removesuffix("reference") + "rust")
        cases = {p.parent.parent.name for side in (reference, rust)
                 for p in side.glob("*/output/eve.json")}
        for case in sorted(cases):
            left, right = [last(folder / case / "output/eve.json") for folder in (reference, rust)]
            if not left and not right:
                continue
            checked += 1
            if left != right:
                changes = application_differences(left, right)
                # The same SIP input includes a failed RETR. C can expire
                # the parent before its empty data session is classified,
                # even in single mode. Require another C run of the same
                # traffic with exactly the Rust counters and flow labels.
                if reference.name == "sip-reference" and {row[0] for row in changes} == {
                        "flow.ftp_data", "flow.failed_tcp"}:
                    source = reference / case / "output/eve.json"
                    key = empty_ftp_outcome(source, left)
                    if key and key == empty_ftp_outcome(rust / case / "output/eve.json", right):
                        witness = next((p for p in reference.glob("*/output/eve.json")
                                        if last(p) == right and empty_ftp_outcome(p, right) == key), None)
                        if witness:
                            print(f"{case}: matched empty FTP session in C run {witness.parent.parent.name}")
                            continue
                sys.exit(f"{reference.name}/{case}: application counters differ: {changes[:10]}")
    if not checked:
        sys.exit("No application statistics in paired logs")
    print(f"Matched all application counters in {checked} paired logs")


if __name__ == "__main__":
    compare(Path(sys.argv[1]), set(Path(__file__).with_name("cases.txt").read_text().split()))
    if len(sys.argv) > 2 and sys.argv[2] == "--extended":
        root = Path(sys.argv[1])
        compare_flow(root)
        compare_lua(root)
        compare_xor(root)
        # Alert payload captures omit stats. Keep all event types, packet
        # bytes, frame data and ordering, including synthetic EOF packets.
        names = Path(__file__).with_name("payload-cases.txt").read_text().split()
        compare(root, set(names), "payload-", require_stats=False, protocol="link")
        names = Path(__file__).with_name("link-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in names}, "link-", protocol="link")
        names = Path(__file__).with_name("link-events-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in names}, "link-events-", require_stats=False, protocol="link")
        for group in ("h2", "h2-firewall"):
            names = Path(__file__).with_name(group + "-cases.txt").read_text().split()
            cases = {Path(case).name for case in names}
            compare(root, cases, group + "-", require_stats=False, protocol="h2")
            if group == "h2-firewall":
                compare(root, cases, group + "-", require_stats=False, protocol="firewall")
        names = Path(__file__).with_name("transport-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in names}, "transport-", protocol="transport")
        names = Path(__file__).with_name("reset-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in names}, "reset-", protocol="reset")
        for protocol in ("websocket", "telnet", "pop3", "ike"):
            names = Path(__file__).with_name(protocol + "-cases.txt").read_text().split()
            compare(root, {Path(case).name for case in names}, protocol + "-", require_stats=False, protocol=protocol)
        names = Path(__file__).with_name("krb-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in names}, "krb-", require_stats=False, protocol="krb")
        quic = {Path(n).name for n in Path(__file__).with_name("quic-cases.txt").read_text().split()}
        compare(root, quic - {"ja4-rules-disabled", "ja4-rules-invalid"}, "quic-", require_stats=False, protocol="quic")
        names = Path(__file__).with_name("magic-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in names}, "magic-", require_stats=False, protocol="magic")
        names = Path(__file__).with_name("change-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in names}, "change-", require_stats=False, protocol="change")
        compare_requires(root)
        compare_datasets(root)
        imap = set(Path(__file__).with_name("imap-cases.txt").read_text().split())
        compare(root, imap, "imap-", require_stats=False, protocol="imap")
        for name in Path(__file__).with_name("datagram-cases.txt").read_text().split():
            paths = [root / ("datagram-" + side) / name / "output/eve.json" for side in ("reference", "rust")]
            a, b = [records(path, False, "datagram")[0] for path in paths]
            if a != b or bool(a) == (name in {"snmp-disabled", "snmp-detection-only"}):
                sys.exit(f"{name}: datagram records differ or unexpected event count")
            print(f"{name} matched {len(a)} datagram records")
        compare_config(root)
        compare_event_rules(root)
        compare_tcp(root)
        compare_analysis(root)
        compare_midstream(root)
        compare_tls_actions(root)
        compare_pcap_logs(root)
        compare_reputation(root)
        compare_smb(root)
        compare_cursors(root)
        compare_appproto(root)
        compare(root, {"decode-teredo-01"}, "teredo-", require_stats=False, protocol="teredo")
        compare_policies(root)
        compare_reject(root)
        for group in ("dnsv2", "dnserr", "dnstx"):
            compare_dns(root, group)
        for name in Path(__file__).with_name("cases.txt").read_text().split():
            path = Path(name) / "output/fast.log"
            if (root / "reference" / path).read_bytes() != (root / "rust" / path).read_bytes():
                sys.exit(f"{name}: fast.log differs")
        cases = set(Path(__file__).with_name("fragment-cases.txt").read_text().split())
        compare(Path(sys.argv[1]), cases, "fragment-", require_stats=False)
        names = Path(__file__).with_name("dns-cases.txt").read_text().split()
        compare(Path(sys.argv[1]), {Path(name).name for name in names}, "dns-",
                require_stats=False, protocol="dns")
        names = Path(__file__).with_name("tls-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in names} - {"tls-store-01"}, "tls-", require_stats=False, protocol="tls")
        compare_certificates(root, "tls-store-01", 4)
        compare_certificates(root, "tls-store-02", 2)
        names = Path(__file__).with_name("firewall-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in names}, "firewall-", require_stats=False, protocol="firewall")
        decoder = Path(__file__).with_name("decoder-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in decoder if Path(n).name != "rule-type-de-only"},
                "decoder-", require_stats=False, protocol="decoder")
        reports = [[json.loads(line) for line in
                    (root / f"decoder-{side}/rule-type-de-only/output/rules.json").read_text().splitlines()]
                   for side in ("reference", "rust")]
        if not reports[0] or reports[0] != reports[1]:
            sys.exit("rule-type-de-only: rules.json differs")
        mqtt = Path(__file__).with_name("mqtt-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in mqtt if Path(n).name != "mqtt-limit-log-fail"},
                "mqtt-", require_stats=False, protocol="mqtt")
        limits = Path(__file__).with_name("limits-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in limits}, "limits-", require_stats=False, protocol="limits")
        thresholds = Path(__file__).with_name("threshold-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in thresholds if "validate-" not in n},
                "threshold-", require_stats=False, protocol="threshold")
        ftp = Path(__file__).with_name("ftp-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in ftp} - FTP_CONFIG, "ftp-", require_stats=False, protocol="ftp")
        bidir = Path(__file__).with_name("bidir-cases.txt").read_text().split()
        # The invalid rule set exits before opening the Rust EVE output.
        compare(root, {Path(n).name for n in bidir} - {"detect-bidir-impossible"},
                "bidir-", require_stats=False, protocol="uri")
        for group in ("http-frame", "urgent"):
            compare_streams(root, group)
        for group in ("http-event", "subslice", "tag"):
            names = Path(__file__).with_name(f"{group}-cases.txt").read_text().split()
            compare(root, set(names) - {"subslice-04"}, group + "-", require_stats=False, protocol=group)
        enip = Path(__file__).with_name("enip-cases.txt").read_text().split()
        compare(root, set(enip), "enip-", require_stats=False, protocol="enip")
        rdp = Path(__file__).with_name("rdp-cases.txt").read_text().split()
        compare(root, set(rdp), "rdp-", require_stats=False, protocol="rdp")
        ldap = Path(__file__).with_name("ldap-cases.txt").read_text().split()
        compare(root, set(ldap), "ldap-", require_stats=False, protocol="ldap")
        modbus = Path(__file__).with_name("modbus-cases.txt").read_text().split()
        compare(root, set(modbus), "modbus-", require_stats=False, protocol="modbus")
        depth = Path(__file__).with_name("depth-cases.txt").read_text().split()
        compare(root, set(depth), "depth-", protocol="depth")
        text = Path(__file__).with_name("text-cases.txt").read_text().split()
        compare(root, set(text) - TEXT_ERRORS.keys(), "text-", require_stats=False, protocol="text")
        dht = Path(__file__).with_name("dht-cases.txt").read_text().split()
        compare(root, set(dht), "dht-", require_stats=False, protocol="dht")
        tunnels = Path(__file__).with_name("tunnels-cases.txt").read_text().split()
        compare(root, set(tunnels) - TUNNEL_ERRORS.keys(), "tunnels-", require_stats=False, protocol="tunnels")
        dcerpc = Path(__file__).with_name("dcerpc-cases.txt").read_text().split()
        compare(root, {Path(case).name for case in dcerpc} - {"dcerpc-dce-stub-data-06"}, "dcerpc-", require_stats=False,
                protocol="dcerpc")
        byte_cases = Path(__file__).with_name("bytes-cases.txt").read_text().split()
        compare(root, set(byte_cases) - BYTE_ERRORS.keys() - BYTE_NO_ALERT, "bytes-", require_stats=False,
                protocol="encoded")
        encoded = Path(__file__).with_name("encoded-cases.txt").read_text().split()
        compare(root, {Path(n).name for n in encoded if "bug-5220" not in n},
                "encoded-", require_stats=False, protocol="encoded")
        anomalies = set(Path(__file__).with_name("anomaly-cases.txt").read_text().split())
        duplicate = "output-eve-anomaly-04"
        compare(root, anomalies - {duplicate}, "anomaly-", require_stats=False, protocol="anomaly")
        for group in ("pgsql", "rfb", "http-exchange", "ssh", "metadata", "nfs", "netflow", "dnp3", "truncated", "overlay", "gre", "filehash", "streamsize", "app", "family", "localdns", "http-gap", "uri", "smtp", "tftp", "community", "sip", "dhcp", "http-file", "decisions"):
            names = Path(__file__).with_name(f"{group}-cases.txt").read_text().split()
            compare(root, {Path(n).name for n in names}, group + "-", require_stats=False,
                    protocol=group)
        compare_application_stats(root)
