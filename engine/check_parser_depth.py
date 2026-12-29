"""Check stream depth changes at protocol identification, EOF and STARTTLS."""
from itertools import product
from pathlib import Path
import sys
import tempfile

from check_frames import capture_path
from paired_limits import check_limits


# First test every combination on a regular session. Check the same
# boundaries with pipelining, incomplete replies, protocol switches,
# client-only connections and file transfers.
CAPTURES = {
    "imap": (
        "imap", "imap-client-protocol-detection", "imap-command-grammar",
        "imap-literals", "imap-pipelined-responses", "imap-pipelined-fetch-sets",
        "imap-starttls", "imap-ftp",
    ),
    "pop3": ("pop3", "pop3-02-bug-7709", "pop3-03-bug-7709"),
    "pgsql": (
        "pgsql/pgsql-query-keyword-01", "pgsql/pgsql-cancel-request",
        "pgsql/pgsql-copy-data-in", "pgsql/pgsql-copy-data-out",
        "pgsql/pgsql-query-keyword-02", "pgsql/pgsql-simple-query-rollback",
    ),
}
PORTS = {"pop3": "110", "pgsql": "5432"}
STREAM = """stream:
  reassembly:
    randomize-chunk-size: no
"""


def profiles(case, first):
    if first:
        yield from product(("0", "16", "128", "512", "4kb"), (None, "0", "1", "64", "128", "1kb"))
        if case == "imap":
            # The server greeting is 40 bytes and the first command
            # is 14. A discarded greeting can leave a client probe.
            yield from product(("12", "14", "16", "18", "32", "38", "40", "42", "64", "128"),
                               ("0", "1", "16", "32", "64", "128"))
        return
    yield from (("1mb", None), ("0", "32"), ("128", "0"), ("128", "1"),
                ("512", "256"), ("1kb", "1kb"), ("1mb", "1"))
    if case == "imap-starttls":
        # Cross the limit before the exchange, on the first client
        # record and on the first server response to the new protocol.
        yield from product(("0", "64", "128", "192", "256", "512", "1kb"),
                           (None, "0", "1", "128", "256", "1kb"))


def replays(proto):
    options = ["enabled=yes"]
    if proto in PORTS:
        options.append("detection-ports.dp=" + PORTS[proto])
    for index, case in enumerate(CAPTURES[proto]):
        trace = capture_path(case)
        for tcp, parser in dict.fromkeys(profiles(case, index == 0)):
            settings = [*options, "stream.reassembly.depth=" + tcp]
            if parser is not None:
                settings.append("stream-depth=" + parser)
            yield trace, settings


def check(programs):
    for proto, inline in product(CAPTURES, (False, True)):
        with tempfile.TemporaryDirectory(dir="target", prefix=f"{proto}-depth.") as work:
            check_limits(programs, Path(work).resolve(), proto, proto, [], list(replays(proto)),
                         extra=STREAM, inline=inline, tcp_counters=("stream_depth_reached", "reassembly_gap"))


if __name__ == "__main__":
    check(sys.argv[1:])
