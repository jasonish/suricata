"""Compare the TCP segment pool on startup and during ordinary stream delivery."""
from concurrent.futures import ThreadPoolExecutor
from itertools import chain, product
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

from audit_counters import flatten
from audit_records import compare
from check_frames import capture_path
from check_protocol import write_stream
from replay_corpus import replay, window_config
from check_reassembly import project, setup
from check_stream_settings import sequential


def evaluate(program, root, label, config, args, startup):
    directory = root / label
    directory.mkdir()
    cmd = [program, "-c", config, "-S", root / "test.rules", "-l", directory, "--no-random",
           "-k", "none", "-r", root / "test.pcap", *args]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if startup or proc.returncode:
        assert proc.returncode in (0, 1), (label, proc.returncode, proc.stderr[-200:])
        return proc.returncode, "stream segment pool" in proc.stderr
    with (directory / "eve.json").open() as f:
        rows = list(map(json.loads, f))
    stats = [e["stats"] for e in rows if e["event_type"] == "stats"][-1]
    totals = {k: stats["tcp"].get(k) for k in
              ("reassembly_memuse", "segment_memcap_drop", "segment_from_pool", "segment_from_cache",
               "ack_unseen_data", "pseudo", "overlap", "overlap_diff_data",
               "insert_data_normal_fail", "insert_data_overlap_fail",
               "memuse", "ssn_memcap_drop", "ssn_from_pool", "ssn_from_cache", "stream_depth_reached")}
    return totals, project(rows)


def http(path, size):
    request = b"GET /index.html HTTP/1.1\r\nHost: example.org\r\n\r\n"
    response = f"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n".encode() + b"A" * size
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        write_stream(f, 0, 80, [(0, 2, b""), (1, 18, b""), (0, 16, b"")] +
                     [(0, 24, request), (1, 24, response)] * 10 +
                     [(0, 17, b""), (1, 17, b""), (0, 16, b"")])


def burst(path, segments, flows=1):
    with path.open("wb") as f:
        f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
        for i in range(flows):
            write_stream(f, i, 9001, [(0, 2, b""), (1, 18, b""), (0, 16, b"")] +
                         [(0, 24, b"AAAA")] * segments +
                         [(1, 16, b""), (0, 17, b""), (1, 17, b""), (0, 16, b"")])


def application_windows(reference, rust, root):
    # Parser progress can free a descriptor before the whole message
    # finishes. Exercise both consumers with and without detection, and
    # compare the packet logging the transaction as well as the counters.
    cases = (
        "app-layer-protocol-exact", "bug-2512", "bug-4571-05",
        "bug-9117-doh2-split-data", "detect-bidir-doh2-post-ips",
        "detect-bidir-doh2-tc-fast-pattern", "doh2-xbits-track-tx",
        "firewall/app-layer-protocol-unknown-tls-boundary",
        # With long timeouts the next handshake lands on an established tuple.
        "firewall/xbits-track-tx-after-firewall-exit", "http2-brotli-large",
        "imap", "issue-3341-tcphdr-01", "mime/mime-dec-parse-full-msg-test01",
        "nfs-size-limit-zero",
        "nfs3-inorder-partial-completion", "nfs3-ooo-fill-completion",
        "nfs3-ooo-padded-ooo-write-recovery", "nfs3-split-inside-fill-completion",
        "nfs3-straddle-fill-completion", "rdp-protocol", "rfb-partial-tx",
        "rfb-protocol-3.3", "rfb-protocol-3.8", "smtp", "smtp-attachment-md5",
        "smtp-bdat-last-next-mail", "smtp-bdat-multichunk-inspection",
        "smtp-file-data-01", "smtp-startssl", "smtp-url-base64",
        "ssh-banner-only", "ssh-bypass-flush", "ssh-eve-invalid-banner",
        "ssh-eve-invalid-record", "ssh-eve-invalid-record-ack", "ssh-frames",
        "ssh-hassh", "ssh-hassh-reassembled", "ssh-ids-drop-after-ready-failure",
        "ssh-long-banner-event", "ssh-lua-state-invalid-banner",
        "ssh-lua-state-invalid-record", "ssh-newkeys",
        "tcp-fastopen-10-syn-data-ignore",
        "threshold/detection_filter-ids-alert-tcp-stream-long", "tls-too-many-sans",
        "tls/tls-sni-renegotiation-terminality", "tls/tls13-draft14",
        "tls/tls13-draft18", "tls/tls13-draft19", "util-action-tests/util-action-03",
        "websocket-compressed", "websocket-ping",
    )
    # Hit the reassembly cap while a transaction or directional flow
    # counter is still pending. The worker can retire the session without
    # delivering an EOF packet to the parser.
    pressure = (
        "dcerpc/dce-gap-handling", "dcerpc/dcerpc-ctxids", "dcerpc-tcp-short-header",
        "enip-alert", "icmp-error-dcerpc-log", "ldap-add", "ldap-compare",
        "ldap-extended", "modbus", "modbus-read-registers-length", "mqtt-connect-rules",
        "mqtt-events-unassigned-msgtype", "mqtt5-pub-qos2", "mqtt-frames-xpdu",
        "nfs4-gss-none-read", "pgsql/pgsql-7263-max-responses-01",
        "pgsql/pgsql-5524", "pgsql/pgsql-bug-8863-copy-in", "pgsql/pgsql-cancel-request",
        "pgsql/pgsql-5000-query-results", "pgsql/pgsql-upgrade-tls",
        "pop3-02-bug-7709", "pop3-03-bug-7709", "smb1-02", "smb2-async-read",
        "smb-length-5770", "smb2-09-trunc-file-logging",
        # Compare the inner packet, any intermediate GRE header and
        # the final carrier drop. Urgent data retains its wire ACK.
        "bug-2576-01", "bug-2576-02", "bug-5437-02", "bug-5464-verdict-03",
        "bug-5633-gre-02", "bug-6402-01", "decode-erspan-typeIII-01",
        "decode-erspan-typeIII-03", "firewall/ruletype-firewall-203-bypass-keyword-gre-stats",
        "vxlan-decoder-03", "tcp-urgp-01-oob", "tcp-urgp-04-2byte-XY",
        "detect-bidir-doh2-plain-http2",
        "detect-bidir-http2-filedata-directions",
        "detect-bidir-http2-repeated-header",
        "firewall/ruletype-firewall-110-tls-nonhello-first-record",
        "http2-auth-continuation",
        "http2-continuation-priority",
        "http2-diff-host-auth",
        "http2-header-rebuild-oom",
        "http2-header-repeated",
        "http2-host-noauth",
        "http2-multi-headers",
        "http2-push-promise-padding",
        "http2-table-overflow", "detect-email-received", "nfs3-ooo-write-queue",
    )
    # A few pages let a multi-segment file transfer start. Cover
    # repeated partial delivery and recovery after acknowledged holes.
    transfers = (
        "bug-8629", "fileext-01", "http-pipeline-files-with-gap", "http-request-invalid",
        "pgsql/pgsql-5000-query-results",
        "nfs3-ooo-backward-chunk", "nfs3-ooo-read-queue", "nfs3-ooo-write-queue",
        "nfs4-ooo-read-queue", "nfs4-ooo-write-queue", "smb-length-5786",
        "smb1-ooo-read-queue", "smb1-ooo-write-queue-cnt", "smb1-ooo-write-queue-size",
        "smb1-write-queue-reject-accumulate", "tcp-rst-unacked-stream-09",
        "tcp-rst-unacked-stream-11", "tcp-rst-unacked-stream-12", "truncate-applayer-test-01",
        "imap-parser-events", "imap-pipelined-responses", "http2-header-rebuild-oom",
        "imap-command-metadata-limit", "ldap-filter-recursion", "pop3",
        "nfs4-partial-request-read-write", "firewall/ruletype-firewall-imap-count-limits",
        "firewall/ruletype-firewall-imap-fetch-streaming",
    )
    # Inline normalization and the parser both need the unacknowledged
    # payload. Check the shared buffer with and without a detection group.
    shared = (
        "bug-5392", "file-match-crossed", "ssh-hassh-long-kexinit",
        "http2-compression-bug", "smtp-bug-5989", "imap-line-budget",
        "rule-hooks/http-body-hook-01",
    )
    # The preferred growth and minimum reservation can straddle the
    # limit. Keep both detection modes and a reset during a transfer.
    growth = (
        "base64-decode-5885", "bug-4953", "community-id-ipv6", "filestore-filecontainer-smb",
        "http-sticky-location", "http-sticky-server", "ips-state-1", "lua/lua-transform-11-bug-8173",
        "flow-tx-cnt", "http-sha256-drop-02", "imap-pipelined-fetch-sets", "smb-length-5770",
        "dns/dns-truncated-rname", "stream-tcp-straddle-ips",
    )
    # The file tracker consumes partial reads and writes before the
    # complete NBSS record fits in the reassembly budget.
    smb = ("smb2-02", "smb2-05", "smb2-async-read", "smb2-ntlmssp-order")
    records = ("mqtt-connect-rules", "mqtt-connect-rules-2", "mqtt-limit-1", "sip-body-large")
    # A long server greeting or a partial RPC response fits in a
    # single reassembly window but leaves little room for a copy.
    prefixes = (
        "nfs3-ooo-gap-inside-chunk", "nfs4-partial-response-open-read", "nfs4-sequence-read-partial",
        "smtp-bug-5989", "smtp-bug-6053", "truncate-applayer-test-01",
    )
    # A negotiated data connection can lose the first segment or
    # part of an open file. Preserve the control link only if the
    # parser actually received data. Test active and passive ports.
    ftp = (
        "bug-4877", "filestore-v2.7-stream-depth", "ftp/ftp-ippair-leak-5204",
        "detect-ftp/ftp-reply-received-02", "firewall/ruletype-firewall-111-ftp-download-active",
        "firewall/ruletype-firewall-112-ftp-download-passive",
        "firewall/ruletype-firewall-113-ftp-upload-active",
        "firewall/ruletype-firewall-114-ftp-upload-passive",
    )
    # A passive close can reveal an acknowledged hole in the last
    # record. An inline drop must not complete the same record at EOF.
    terminal = (
        "tls/tls-issuer-zero", "tls/tls-subject-zero", "tls-alpn-log-detect-02",
        "pgsql/pgsql-cancel-request", "pgsql/pgsql-5000-query-results", "pgsql/pgsql-bug-8863-copy-in",
    )
    configs = []
    regular_caps = ("default", "auto", "4kb", "16kb", "64kb", "128kb", "256kb", "1mb")
    for cap in (*regular_caps, "8kb", "32kb"):
        # Avoid expiring background ICMP or UDP while exercising TCP.
        settings = window_config(cap, retain_non_tcp=True)
        path = root / f"app-{cap}.yaml"
        path.write_text(settings)
        if cap in regular_caps:
            configs.append(path)
    empty = root / "empty.rules"
    empty.write_text("")

    def counters(path):
        with path.open() as f:
            stats = next(row["stats"] for row in map(json.loads, f) if row["event_type"] == "stats")
        return {k: v for k, v in flatten(stats)
                if k.startswith(("app_layer.", "tcp.", "exception_policy.", "ips.")) or
                k in ("flow.wrk.flows_injected", "flow.end.tcp_liberal")}

    def pair(args):
        case, config, inline, rules = args
        name = f"{Path(case).name}-{config.stem}-{int(inline)}-{int(rules is not None)}"
        paths = []
        for binary, side in ((reference, "reference"), (rust, "rust")):
            out = root / f"{name}-{side}"
            status = replay(binary, config, capture_path(case), out, simulate_ips=inline, rules=rules)
            assert status == 0, (name, side, status)
            paths.append(out / "eve.json")
        a, b = map(counters, paths)
        assert a == b, (name, {k: (a.get(k), b.get(k)) for k in a.keys() | b.keys() if a.get(k) != b.get(k)})
        changes, left, right = compare(*paths)
        assert not changes and left == right, (name, left, right, changes)
        return left

    with ThreadPoolExecutor(max_workers=4) as workers:
        regular = product(cases, configs, (False, True), (None, empty))
        limited = product(pressure, (root / "app-4kb.yaml",), (False, True), (None, empty))
        files = product(transfers, (root / "app-16kb.yaml",), (False, True), (None, empty))
        inline = product(shared, (root / "app-16kb.yaml",), (True,), (None, empty))
        grow = product(growth + smb, (root / "app-16kb.yaml", root / "app-32kb.yaml"), (True,), (None, empty))
        large = product(smb + ("filestore-filecontainer-smb",),
                        (root / "app-64kb.yaml", root / "app-128kb.yaml"), (True,), (None, empty))
        split = product(records, (root / "app-64kb.yaml", root / "app-128kb.yaml"),
                        (False, True), (None, empty))
        probes = product(prefixes, (root / "app-8kb.yaml",), (True,), (None, empty))
        channels = product(ftp, (root / "app-8kb.yaml",), (False, True), (None, empty))
        commands = product(("ftp/ftp-too-long-command-buffered", "bug-4877"),
                           (root / "app-16kb.yaml", root / "app-32kb.yaml"), (False, True), (None, empty))
        replies = product(("detect-ftp/ftp-mode-02",), (root / "app-4kb.yaml",), (False, True), (None, empty))
        final = product(terminal, (root / "app-8kb.yaml",), (False, True), (None, empty))
        # CONNECT flushes both directions. An ICMP message referring
        # to the TCP flow cannot release acknowledged data on its own.
        proxy = product(("bug-2482-01",), (root / "app-8kb.yaml",), (True,), (None, empty))
        icmp = product(("filestore-5408",), (root / "app-8kb.yaml",), (False, True), (None, empty))
        # Distinguish a lost response tail, a split header block,
        # a new sparse region and a never-buffered DoH2 response.
        h2 = product(("http2-basic",), (root / "app-8kb.yaml", root / "app-64kb.yaml"),
                     (False, True), (None, empty))
        gaps = product(("http2-header-rebuild-oom",), (root / "app-32kb.yaml",), (False,), (None, empty))
        sparse = product(("http2-table-overflow",), (root / "app-16kb.yaml", root / "app-64kb.yaml"),
                         (False,), (None, empty))
        doh2 = product(("dns-over-http2-post",), (root / "app-4kb.yaml",), (False,), (None, empty))
        # Start the file transaction on a partial out-of-order
        # chunk and keep its final log pending across a lost tail.
        queued = product(("smb1-ooo-gap-queue", "smb1-ooo-read-queue"),
                         (root / "app-8kb.yaml",), (False, True), (None, empty))
        # An acknowledged hole may skip a file tail or a pipe READ.
        # A reset can be the first delivery of the remaining response.
        resume = product(("filestore-filecontainer-smb", "smb2-02", "smb2-05"),
                         (root / "app-16kb.yaml", root / "app-32kb.yaml", root / "app-64kb.yaml"),
                         (False,), (None, empty))
        pending = product(("filestore-filecontainer-smb",),
                          (root / "app-4kb.yaml", root / "app-8kb.yaml"), (False,), (None, empty))
        resets = product(("flow-tx-cnt",),
                         (root / "app-32kb.yaml", root / "app-128kb.yaml"), (False,), (None, empty))
        pipes = product(("dcerpc-smb-test-01",), (root / "app-16kb.yaml",), (False, True), (None, empty))
        # A reset can interrupt the initial RPC fragment. A longer
        # request stream must retire unanswered calls at max-tx.
        rpc = product(("truncate-applayer-test-01", "bug-5162"),
                      (root / "app-4kb.yaml", root / "app-8kb.yaml"), (False,), (None, empty))
        # Loss at the end of a response can leave either an empty
        # window or a final unacknowledged body chunk. The latter
        # reaches the parser on the worker's timeout packet.
        tails = product(("bug-4810", "bug-6617", "fileext-01", "issue-3703", "filestore-alert-log",
                         "dcerpc/dcerpc-header-only-pdu", "detect-bidir", "decode-sll2-02",
                         "http-mime-truncated", "lua/lua-transform-11-bug-8173", "lua-scfileinfo"),
                        (root / "app-8kb.yaml",), (False,), (None, empty))
        clipped = product(("bug-4810", "decode-sll2-02", "http-mime-truncated"),
                          (root / "app-16kb.yaml",), (False,), (None, empty))
        # Gaps in compressed data retain the decoded prefix. Losing
        # both stream tails can also leave a pipelined request pending.
        missing = product(("http-sticky-start", "http-protocol-nodup"),
                          (root / "app-8kb.yaml",), (False, True), (None, empty))
        # Reopened HTTP, with and without delivery of the first request.
        # The expired flow also uses a raw PCAP fraction above 999999.
        # Also keep only closed TCP sessions across the multi-year gap.
        # This prevents a recycler race on one connection while preserving
        # the other deadlines. Require full equality on both sets of inputs.
        profiles = []
        for cap in ("4kb", "8kb"):
            held = root / f"app-{cap}-closed.yaml"
            held.write_text(window_config(cap, retain_non_tcp=True, hold_closed=True))
            profiles.extend((root / f"app-{cap}.yaml", held))
        reopened = product(("transform-base64-7296",), profiles, (False, True), (None, empty))
        # A failed insert alone does not change reset validation. An
        # incomplete upload can still require inspection after a final ACK.
        losses = product(("bug-5392", "http-sticky-start", "http-sha256-drop-02",
                          "decode-sll2-02", "http-mime-truncated"),
                         (root / "app-4kb.yaml",), (False,), (None, empty))
        lost_request = product(("detect-bidir-toclient-filedata-refetch", "http-sha256-drop-02"),
                               (root / "app-8kb.yaml",), (False,), (None, empty))
        # An unanswered NFS probe can reach depth without delivering
        # a payload. Check this independently of READ file completion.
        nfs_depth = product(("bug-9342", "nfs3-ooo-gap-inside-chunk", "nfs3-ooo-gap-queue-cnt",
                             "nfs3-ooo-gap-queue-interleave", "nfs3-ooo-read-queue",
                             "nfs4-ooo-read-queue", "nfs3-toolarge-tx-accumulation"),
                            (root / "app-4kb.yaml",), (False,), (None, empty))
        nfs_gaps = product(("nfs3-ooo-gap-inside-chunk", "nfs3-ooo-gap-queue-cnt",
                            "nfs3-ooo-gap-queue-interleave", "nfs3-ooo-read-queue",
                            "nfs3-ooo-write-queue", "nfs3-ooo-write-queue-continuation-followup"),
                           (root / "app-8kb.yaml",), (False,), (None, empty))
        nfs_calls = product(("issue-9192-nfs-read-requestmap-eviction",),
                            (root / "app-16kb.yaml",), (False,), (None, empty))
        nfs_retire = product(("issue-9192-nfs-read-closed-file", "nfs3-read-toolarge"),
                             (root / "app-8kb.yaml", root / "app-64kb.yaml"), (True,), (None, empty))
        # An unconfirmed greeting is not a parser failure. Once SMTP
        # is selected, the first ACK into a gap truncates an open part.
        mail_probe = product(("file-data-depth-inspection", "protocol-change-failed-event",
                              "bug-3616-smtp", "smtp-data-rejected"),
                             (root / "app-4kb.yaml",), (False,), (None, empty))
        mail_gaps = product(("file-data-depth-inspection", "smtp-bug-5989", "issue-4220-01-ids",
                             "smtp-raw-extraction", "from_base64-04", "mime/mime-quoted-printable",
                             "lua/lua-smtp-mime-list-first", "bug-3616-smtp"),
                            (root / "app-8kb.yaml",), (False,), (None, empty))
        mail_acks = product(("file-data-depth-inspection", "smtp-data-rejected"),
                            (root / "app-16kb.yaml", root / "app-32kb.yaml", root / "app-128kb.yaml"),
                            (False,), (None, empty))
        # A passive ACK can close a partial record before its own
        # payload is inserted. Track holes even after negotiation ends.
        negotiation = product(("ldap-starttls", "tcp-empty-sack", "pop3", "pop3-auth-01"),
                              (root / "app-4kb.yaml",), (False,), (None, empty))
        framed = product(("bug-2646-02", "bug-2769", "lua/lua-tlslib-02", "bug-5464-verdict-04",
                          "tls/tls-sni-renegotiation-terminality", "tls/tls-bypass-missing-event",
                          "tls-dual-match-sni-cert", "tcp-empty-sack", "pop3-02-bug-7709",
                          "rdp-invalid-utf16", "output-eve-rdp-01", "rfb-max-8731-longname-span",
                          "rfb-protocol-3.3", "tcp-fastopen-11-reject-syn-data"),
                         (root / "app-8kb.yaml",), (False,), (None, empty))
        transition = product(("tls/tls-bypass-missing-event", "tls-dual-match-sni-cert",
                              "imap-starttls", "streamsize-fin-noack"),
                             (root / "app-16kb.yaml",), (False,), (None, empty))
        # An ACK of a lost response can release a SYN request late,
        # or leave a transaction pending until the worker drains it.
        lost_reply = product(("tcp-fastopen-07", "firewall/ruletype-firewall-imap-fetch-streaming",
                              "mqtt-events-invalid-qos", "dcerpc/dcerpc-fault-bindnak"),
                             (root / "app-4kb.yaml",), (False,), (None, empty))
        early_ack = product(("tcp-fastopen-07", "imap-compress", "ssh-hassh-long-kexinit"),
                            (root / "app-8kb.yaml", root / "app-16kb.yaml"), (False,), (None, empty))
        # Resolve an HTTP probe after the leading segment is lost.
        # A FIN ACK cannot create a new hole after the tail arrived.
        proxies = product(("bug-2482-01",),
                          (root / f"app-{kb}kb.yaml" for kb in (4, 64, 128, 256)), (False,), (None, empty))
        truncation = product(("bug-4663",), (root / "app-8kb.yaml",), (False,), (None, empty))
        close = product(("http-sticky-location", "http-sticky-server", "flowint-add-overflow"),
                        (root / "app-256kb.yaml",), (False,), (None, empty))
        # A final ACK can deliver passive TLS data instead of EOF.
        # A fatal alert can complete both inline inspection cursors.
        passive_close = product(("bug-4702-02", "bug-5758"), (root / "app-8kb.yaml",),
                                (False,), (None, empty))
        fatal_close = product(("tls-extra-alert",), (root / "app-8kb.yaml",), (True,), (None, empty))
        # A second SYN can lose Fast Open data before group selection.
        syn_loss = product(("tcp-fastopen-01", "tcp-fastopen-05", "tcp-fastopen-07"),
                           (root / "app-4kb.yaml",), (True,), (None, empty))
        # Losing the first response leaves an incomplete pipelined
        # request line. Check anomaly order relative to both HTTP logs.
        request_eof = product(("websocket",), (root / "app-4kb.yaml",), (False,), (None, empty))
        matrix = chain(regular, limited, files, inline, grow, large, split, probes, channels, commands, replies,
                       final, proxy, icmp, h2, gaps, sparse, doh2, queued, resume, pending, resets, pipes, rpc,
                       tails, clipped, missing, reopened, losses, lost_request,
                       nfs_depth, nfs_gaps, nfs_calls, nfs_retire, mail_probe, mail_gaps, mail_acks,
                       negotiation, framed, transition, lost_reply, early_ack,
                       proxies, truncation, close, passive_close, fatal_close, syn_loss, request_eof)
        totals = list(workers.map(pair, matrix))
    print(f"Matched {len(totals)} TCP application window pairs and {sum(totals)} records")


def check(reference, rust):
    with tempfile.TemporaryDirectory(dir="target", prefix="segment-pool-") as tmp:
        root = Path(tmp).resolve()
        setup(root)
        (root / "test.rules").write_text("")
        config = root / "test.yaml"
        checks = 0

        def pair(args, cfg=config, startup=False, exhausted=False):
            nonlocal checks
            a, b = [evaluate(binary, root, f"{checks}-{side}", cfg, args, startup)
                    for side, binary in enumerate((reference, rust))]
            assert a == b, (cfg.name, args, a, b)
            if not startup:
                if exhausted:
                    assert a == (1, True), a
                else:
                    assert isinstance(a[0], dict), a
            checks += 1
            return a

        key = "stream.reassembly.segment-prealloc="
        cap = "stream.reassembly.memcap="
        for value in ("0", "+8", "01", "0x10", "-1", "abc", "2k", "4294967296"):
            rc, _ = pair(["-T", "--set", key + value], startup=True)
            assert rc == int(value not in ("0", "+8", "01")), value
        # Start with a SYN only. Derive charges from the reference rather
        # than assuming the same pointer width on all release platforms.
        fixture = root / "test.pcap"
        all_data = fixture.read_bytes()
        fixture.write_bytes(all_data[:24 + 16 + int.from_bytes(all_data[32:36], "big")])
        for mode, cond in (("single", None), ("autofp", None), ("single", "alerts"), ("single", "tag")):
            cfg = config
            if cond:
                cfg = root / f"{cond}.yaml"
                cfg.write_text(config.read_text() + f"""  - pcap-log:
      enabled: yes
      filename: saved.pcap
      conditional: {cond}
""")
            args = ["--runmode", mode, "--set", "threading.detect-thread-ratio=0.2"]
            default = pair(args, cfg)[0]["reassembly_memuse"]
            unit = pair([*args, "--set", key + "1"], cfg)[0]["reassembly_memuse"]
            assert unit > 0 and default == unit * 2048
            for slots in (1, 7, 32):
                for offset in (-1, 0, 1):
                    row = pair([*args, "--set", key + str(slots), "--set", cap + str(unit * slots + offset)],
                               cfg, exhausted=offset < 0)
                    if offset >= 0:
                        assert row[0]["reassembly_memuse"] == unit * slots, row
        fixture.write_bytes(all_data)
        (root / "test.rules").write_text(
            'alert tcp any any -> any any (stream-event:reassembly_no_segment; sid:1;)\n'
            'alert tcp any any -> any any (flow:no_stream; content:"AAAA"; sid:2;)\n')
        for layout in ("reordered", "sequential"):
            if layout == "sequential":
                sequential(fixture)
            for inline in (False, True):
                for slots, limit in ((0, "1"), (0, "16kb"), (1, "16kb"), (16, "16kb"),
                                     (0, "4kb"), (4, "4kb"), (4, "512"), (10, "0")):
                    pair(["--runmode", "single", "--set", key + str(slots), "--set", cap + limit,
                          *(["--simulate-ips"] if inline else [])])
        for inline in (False, True):
            for limit in ("1", "128"):
                for policy in ("pass-packet", "pass-flow", "bypass", "drop-packet", "drop-flow", "ignore"):
                    pair(["--runmode", "single", "--set", key + "0", "--set", cap + limit,
                          "--set", "stream.reassembly.memcap-policy=" + policy,
                          *(["--simulate-ips"] if inline else [])])

        # Each response acknowledges the preceding request and vice versa.
        # An unretained payload must not prevent the peer's ACK advancing.
        (root / "test.rules").write_text("")
        for size in (1, 512, 2048):
            http(fixture, size)
            for inline in (False, True):
                for limit in ("4kb", "8kb", "16kb", "64kb"):
                    pair(["--runmode", "single", "--set", key + "0", "--set", cap + limit,
                          *(["--simulate-ips"] if inline else [])])
        # A worker has a 64-entry cache and a second 64-entry queue
        # of returns to the pool. Flushes free only the overflow.
        for count in (64, 65, 128, 129, 192, 193, 257):
            burst(fixture, count)
            for slots in (0, 16, 128):
                pair(["--runmode", "single", "--set", key + str(slots)])
            for data in (0, 1):
                burst(fixture, data, count)
                for slots in (0, 16):
                    pair(["--runmode", "single", "--set", key + "0",
                          "--set", f"stream.prealloc-sessions={slots}"])
        # Keep the peer ACK and compare a one-byte continuation
        # with a keepalive at the previous sequence number.
        for probe in (False, True):
            with fixture.open("wb") as f:
                f.write(struct.pack(">IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101))
                write_stream(f, 0, 9001, [(0, 2, b""), (1, 18, b""), (0, 16, b""),
                             (0, 24, b"data"), (1, 16, b""), (0, 16, b"a")])
                if probe:
                    # The sequence field begins four bytes into the
                    # final TCP header. The payload is one byte.
                    f.seek(-(20 - 4 + 1), 2)
                    f.write(struct.pack(">I", 104))
            for inline in (False, True):
                pair(["--runmode", "single", "--set", key + "0",
                      *(["--simulate-ips"] if inline else [])])
        burst(fixture, 260)
        for depth in (0, 1, 4, 5, 514, 1024, 1039, 1040):
            for cfg in (config, root / "alerts.yaml"):
                pair(["--runmode", "single", "--set", key + "0",
                      "--set", f"stream.reassembly.depth={depth}"], cfg)
        print(f"Matched {checks} segment pool startup, allocation and delivery comparisons")
        application_windows(reference, rust, root)


if __name__ == "__main__":
    check(*sys.argv[1:])
