# Testing the Cargo distribution

The workspace root owns the release build. Start with an empty target
directory and use Cargo.lock. Run both commands without selecting a
package or passing any flags to check the operator defaults.

```sh
cargo build
cargo test
```

CI also uses `--locked` to catch stale manifests. `sh engine/check_build.sh`
archives the working tree, including untracked, non-ignored files, into a
new directory below `target/`. It excludes the C engine and checks that
the source has no generated build inputs. It runs both bare commands,
checks compiler settings and the release executables, and checks the
component test counts. Keep Suricata-Verify separate from this unit suite.

## Job mapping

These jobs in `.github/workflows/builds.yml` replace the Autotools jobs.
The Linux matrix uses `qa/ci/cargo-deps.sh` in disposable containers.

| Previous coverage | Current job and inputs |
| --- | --- |
| AlmaLinux 8, 9 and 10, CentOS Stream 9, Fedora 44 GCC and Clang | `linux` builds, runs `--build-info`, and tests the workspace. GCC on Fedora includes all features. |
| Ubuntu 22.04 validation, minimal dependencies, Ubuntu 24.04, Debian 12 MSRV and Debian 13 | `linux` tests `debug-validate`, default and minimal features. Debian 12 pins Rust 1.89.0. Debian 13 also runs the 32-bit Linux executable and tests using multilib. |
| Ubuntu old Rust rejection | `minimum-rust` verifies the root package's Rust 1.89 diagnostic using 1.88. |
| Ubuntu distribution, release settings, template and plugin builds | `clean` checks the source archive, installation, relocation, C and C++ clients, plugin examples, Python tests, Clippy and Cargo documentation. The template protocol is part of the workspace. |
| Unprivileged replay, PCAP Unix socket and daemon | `verify` uses the SV artifact from `prepare-deps` and runs socket, daemon and strict offline checks. |
| Namespace IPS and AF_PACKET | `isolated` runs `qa/ci/isolated.sh` on Linux with a new user and network namespace per test. It checks libpcap, AF_PACKET, NIC offload settings and restoration, thread placement and NFQUEUE verdicts. The tap and IPS comparisons use two veth pairs and a second private namespace. |
| Binary RPM | `rpms` builds and inventories a system image on AlmaLinux 9 and Fedora 44 with `qa/ci/rpm.sh`. AlmaLinux uses Python 3.11. |
| Unit coverage and Rust sanitizers | `coverage` uses cargo-llvm-cov. `fedora-44-rust-asan` is a separate nightly job. |
| macOS, FreeBSD 15.1, OpenBSD 7.9, Windows MSYS2 UCRT64 | The platform jobs run build, tests and staged offline SV. Windows builds separately against Npcap and libpcap. Cross-linking on Linux only checks build compatibility. |

The old C-specific cbindgen bootstrap, template generator, NDEBUG build,
instrumented C coverage, C fuzz runners and C-specific scanner jobs do
not establish coverage for the new engine. Cargo coverage measures
workspace tests. DPDK, PF_RING, netmap, IPFW and WinDivert are outside
the current job matrix. Check the platform results and limitations in
[ACCEPTANCE.md](ACCEPTANCE.md) before replacing a service.

### Optional TLS features

The Linux jobs check JA3, JA4, debug output and debug validation against
the selected Cargo features. Cargo unifies dependencies across workspace
members, so a minimal build needs this check even when all tests pass.

Compare a C build with the same options using
`python3 -B engine/check_tls_features.py /path/to/reference /path/to/suricata`.
The default paired run includes this check. For the other combinations
build the reference with `--disable-ja3`, `--disable-ja4` or both. Use
`--no-default-features` on the Rust side, adding `--features ja4` or
`--features ja3` when that feature is enabled on C. Compare both
build labels and feature tokens. As in the inventory check, omit startup
log lines when comparing the ordered output of `--dump-features`.
Compare rule load counts, diagnostics for missing build support and exit
status with and without fatal initialization errors. Use the fixed
regression comparator for the TLS and QUIC traffic, including event
order and flow relationships.

## File identification

Run check_magic_file.py with the C and Rust binary paths in that order.
The comparison needs libmagic and the standard database. It uses a small
private definition to identify the existing PDF capture. Compare startup
status, file identification and rule diagnostics on each log channel and
full non-stats EVE records. Compare the primary errors separately from
C worker initialization details. Use only the Rust binary for the
file-store and reload probes. The C reference exited on a signal with a
custom database and file storage enabled through overrides. Do not add
that combination to the paired replay.

## Worker clocks and reassembly

check_flow_maintenance.py replays issue-9194-nfs-xdr-pad-split with
its own configuration and smb1-02 with the reference release YAML.
Use the executable in its source tree. With a fixed seed, compare
single and four-worker AutoFP for each capture. A 10,000-second
closed TCP timeout must give identical projected records and only
shutdown reasons. Keep a separate count of differences on the ordinary
10- and 60-second settings. Require identical application counters
and verify that any timeout is on a closed TCP flow old enough at
the final wire clock. Use the last flow end because a worker may emit
a summary stamped with an earlier clock. Only then omit flow.reason
for a second comparison against that build's long-timeout control.
The stock survey and fixed regressions retain their original checks.

Run `check_connect.py` and `check_nfs_delivery.py` with the reference
and candidate paths. Both run as part of `verify.sh --compare`.
The CONNECT comparison records each HTTP event against its tuple and
flow start. For the one CONNECT whose flow ends in HTTP, require the
exact timestamp of its flow summary, including microseconds and zone.
Compare the zone across runs and keep all other HTTP timestamps exact.
Check the actual worker counts in the final statistics.

In `nfs2-ooo-read-queue` the single-worker replay must agree on all
512 events. AutoFP prints the strict report and checks the same 512
events with the usual clock projection. Only a C reassembly anomaly
whose packet number fails the capture timestamp check may omit that
number from this second comparison. Count every such omission and
reject any index on the corresponding Rust records. Both stock
surveys retain the full differences.

### Lua dataset ownership

Run check_dataset_workers.py with the two binary paths. Optionally
append paths to saved datasets-lua-01 eve.json files from UTC surveys.
A control omits the Lua claim and retains the one-alert-per-flow rule.
Both serial controls must agree on every eligible packet and all alert
fields after checking the flow ID against the corresponding flow.
Single and one-worker AutoFP must choose the first packet in capture
order for each of 43 keys. With two, four or eight workers any eligible
flow can reach the shared add first. Require one winner per key and
compare its complete alert to that packet in the serial control. The
stock comparison still reports any difference in packet selection.

### CONNECT and PCAP rotation

`check_pcap_history.py` replays the 13,675 original Ethernet packets
from bug-2482-01 with the pcap-log-uncompressed-01 settings. Require
each input timestamp, length and byte in order. The same 426 raw
IPv4 ACK records must appear at the same positions with the same
triggering timestamps, sequence numbers, ports and addresses. Compare
file names, global headers and record counts at both rotation points.
On just those synthetic records the two checksum fields vary across
identical C runs under ordinary expiry. Report their nonzero counts
and require zero on Rust. The original SV comparison is unchanged.

Repeat with a separate flow and stats log and TCP timeouts beyond
the capture. Require byte equality across all three PCAP files in
this control and 117 recycled flows. Compare all 265 shutdown records
as a multiset, requiring a distinct ID for each. Exclude the generated
ID and the log emission time. Preserve the flow clocks, exception
policy, termination reason and every other field.

### Multi-year protocol captures

The enip-keywords trace contains four TCP flows spanning 2008 to 2020.
In the packet header and action suites, collect three independent C
replays of each rule and mode before testing Rust. Preserve the first
comparison and print the zero-based indices of all exact matches if
the results vary. Require the complete Rust output, including event
order and every flow reason, to equal one complete reference replay.
Combining records across runs fails this check.

Repeat the same rule and capture on both builds with new, established
and closed TCP timeouts of 410,000,000 seconds. Require exact equality
and shutdown for all four flows. Every unmodified C sample must also
match this control except for a timeout more than a year after the last
packet of that flow. For the control comparison alone, a timeout can
carry an earlier emission clock if it is an exact packet clock in the
same capture, with the same time zone and precision. Keep the original
clock in the comparison between Rust and the unmodified C replays.
The stock and fixed regression checks keep their own comparisons. See `test_protocol_packets.py` for counterexamples.

### EVE destinations

On Linux, check_eve_transport.py compares file selection, nullsink,
disabled loggers, option precedence and startup errors. Syslog requires
bubblewrap with private network, PID and mount namespaces. The check
installs its own /dev/log and compares priority, identity, prefix and
JSON for each message. If isolation is unavailable it skips the syslog
portion. The C reference exited with signal 11 with threaded EVE syslog.
Only the native binary runs that configuration, checked against its own
unthreaded output under single and AutoFP.

## Rule group profiling

check_rule_groups.py runs with -T, --engine-analysis and an ordinary
offline capture. Compare each occurrence of a JSON key within its
object, retaining array order and every transformed buffer. Include
the rule ID list and the per-buffer strength histograms independently.
The larger matrix uses 1,911 declarations. Compare all 1,517 accepted
rule descriptions and replay that set with -T. Startup checks cover
omitted paths, /dev/null, empty files, disabled output, an unavailable
profile destination and a rejected TCP window prefilter.

check_buffer_registration.py uses 196 protocol and file selectors under
67 configurations. Exercise detection-only and disabled protocols singly
and together, keeping the full JSON arrays and text reports in order.
A detector can admit a header while a keyword needs a different parser.
Compare literal patterns, transforms, explicit fast patterns and length
tests. Use static analysis only for the DoH2 combinations.

check_analysis_events.py compares 473 shipped signatures, 340 registered
event declarations, mixed DNS, TLS and HTTP rules, flow variables and
optional template registration. Repeat the two sets of mixed declarations
with -T in separate log directories. Retain ordered layout and
every non-date line of both text reports. Parse the dates before skipping
them. Compare the JSON values including every transformed group, and
compare flowbits.json byte for byte. Check file presence independently
for fast-pattern-only, warnings-only, an unwritable flowbits.json and a
ruleset that uses integers alone. Run Lua registration scripts only for
the two profiles that explicitly enable rule scripts.

## Fixed regression cases

`engine/verify.sh --compare` runs the Python comparator unit tests,
then replays the 9,985 cases in
[regressions.json](regressions.json). These small offline replays can
also run independently of the C build. The FTP cases cover an incomplete
handshake, a second connection that carries the file, inline EOF direction
and both orders of data and control flow retirement. They also cover
passive and inline file delivery before an ACK, the upload direction
and an HTTP request sent in each direction. Three FTP budget cases
compare a pending response group with request-only inspection at the
one-transaction and zero limits. Two inline firewall cases preserve
request and response hooks through an FTP upgrade, with and without
a separate acknowledgement of the server reply. Two MQTT policy
cases exercise a client transaction updated by PUBACK, one with
explicit hooks and one with only protocol defaults. The SMB case checks that frame alerts
on the last response precede the transaction log. The DCE/RPC and TLS
cases check the mismatch count and the final action on a passive
reject, a bypass at EOF and an inline reject with acknowledged stream
delivery. A mixed capture checks that 633 flows retain the correct
TCP state after pass-flow. It holds flows until shutdown to prevent
policy reuse by the reference flow pool.
Two flow rate cases cover a capture that starts at the Unix epoch and
a backwards jump immediately after the seventh one-second bucket.
Five pattern sharing cases override one registered buffer at a time in
HTTP/1, HTTP/2, TLS and QUIC. They test both the appearance and removal
of alerts in another transport group. The larger check_mpm_sharing.py
comparison covers YAML and command-line precedence in both global modes.
It compares 18 more typed frame captures against the exhaustive Rust
matcher. Both paths preserve packet and per-flow ordering and counters.
This isolates search regressions even where C frame delivery differs.
The NFS cases exercise filename eviction, a segmented CREATE at the
metadata limit, an oversized NFSv2 READ and partial responses at 4 KiB
of stream depth in passive and simulated inline modes. The larger
`check_nfs_delivery.py` sweep also compares stream events, file state,
application counters and transaction fields across delivery profiles.
Five TCP depth cases cover a client command without the IMAP greeting,
a discarded STARTTLS exchange, inline IMAP EOF, a PostgreSQL response
at the final byte of the window and a partial multiline POP3 response.
The independent check_parser_depth.py sweep compares TCP depth and gap
counts as well as full records and application counters.
Four packet variable cases compare HTTP and stream captures, inline
packet order, the first matching write for repeated names and visibility
of transaction variables during packet detection. Three more compare
alert context on a later ACK and captures on both HTTP directions under
passive and simulated inline inspection. Six EOF cases end HTTP before
the request or response ACK. They include a silent pass, both directions
and a control with an unrelated UDP rule. Four more exercise a
server-only pickup with and without asynchronous streams and a
packet variable. Preserve the protocol on the final stream alert
even when the response first identifies HTTP at EOF.
Five one-sided captures check SMB, IMAP and HTTP protocol labels
and the packets triggering directional protocol rules.
Ten packet notification cases cover TCP and UDP detection without
a parser, a TLS reset and both modes of an HTTP WebSocket upgrade.
Six more check exact and family protocol matches for DNS, SMB and
a split TCP LLMNR response in passive and inline modes.
Four one-sided SMB runs compare detection on and off in both modes.
All 45 transactions survive even when the flow counter remains zero.
Ten HTTP runs check the retiring HTTP direction during a switch to
WebSocket or HTTP/2 and an HTTP/2 preface following server SETTINGS.
The transport comparison also varies HTTP/2, DoH2 and DNS independently
across 27 combinations of enabled, disabled and detection-only modes.
Fourteen STARTTLS runs check PostgreSQL, IMAP, LDAP and SMTP. They
include detection-only TLS and a switch that ends before any TLS bytes.
Nine h2c cases retain the stock combined original and final rule,
compare it with and without prefilter, and check protocol labels on
payload packets when the upgrade ACK carries the client preface.
They enable midstream pickup for the short HTTP/2 capture.
Three DoH2 cases compare the immediate transition from HTTP through
HTTP/2 to DoH2. The request and response labels, packet alerts and
flow records must preserve the HTTP origin. Use the normal DoH2 parser
for this capture. The C comparison stopped on an unexpected signal
with DoH2 set to detection-only. Keep that configuration excluded.
Sixteen SMTP and FTP cases cover greetings, port selection, short
commands, resets and STARTTLS with and without transaction parsing.
Four more compare packet rules on connections ending with QUIT.
Two stream traces check both the last wire packet and the timeout
after a short command. Two anomaly checks make sure a saved greeting
cannot replace a failed response probe and cause a second event.
Twenty cases vary action-order on raw UDP and TCP packets, HTTP
requests and frames, and DNS requests. Four more exercise implicit
transaction scope for MQTT and Modbus. check_action_order.py runs all
24 permutations of the list and checks mixed packet and transaction
matches in both directions of precedence. Compare the complete alert
and flow records, visible and silent passes, drop records, IPS and
detection counters, and the rejection of invalid lists. No live
traffic or reject signature is involved.
Ten cases exercise VXLAN, Geneve and Teredo boolean settings,
port limits, duplicate entries and both VXLAN reserved-bit modes.
The fixed settings fixtures omit the PCAP logger because its path
depends on the output directory. check_overlays.py runs each pair
at the same path and checks capture bytes and file references.
That suite also checks port groups, interval starts, parse diagnostics
and the warning for the obsolete ERSPAN switch.
Ten cases compare IP-only and directional rules on tracked and
untracked packets including ICMP errors, SCTP and ESP. The ESP
pair checks that only flow and netflow report the SPI. The quoted
TCP connection checks the state seen by an ICMP error just after
handshake completion.
Twelve cases pin ERSPAN I to III, GRE and Teredo records with
Ethernet and packet logging, including the first blocked reply
on an inline midstream connection. check_overlays.py also checks
each capture under single and one- and four-worker AutoFP in both
modes. Compare PCAP files in single and one-worker runs. For four
workers leave off the PCAP logger since rotated paths and packet
order depend on scheduling. For the 28-second GRE sample, set the
shipped TCP timeouts explicitly under AutoFP so a closed flow
survives until shutdown. Timeout flow timestamps and four-worker
flow timestamps must come from that capture with the same precision
and time zone. Retain flow start, end, reason and all alert times.
Eight SMTP flow decisions stop either the first request or the
first response, including the synthetic transaction at STARTTLS.
Check the completed parser's counter when a policy prevents the
new TLS probe as well as the early stop before full detection.
Five further cases compare packet anomaly logging at a policy
stop and packet acceptance versus replacement in firewall and
standalone IPS modes. check_transaction_hooks.py uses the SMTP
window captures for both request and response policies. Set TCP
timeouts to 40 years in that group to hold the long capture gap
independent of manager timing.
Eight inline IMAP cases vary both TCP and parser depths at
STARTTLS. Preserve IMAP and expected TLS if the client cannot
deliver to a new parser at EOF. check_parser_depth.py runs the
matching passive and inline profiles with TCP accounting.
Eight GRE/ARP cases combine both child verdicts with IP pre-flow
and filter actions. Four IGMP cases check the alert queue and
option events when an untracked packet stops before the ordinary
filter. check_link_firewall.py compares both stages under both
packet defaults, including an IP fallback after Ethernet match.
Eight frame controls preserve the first observed DNS and LLMNR
response, including an inline TCP pickup, and DNS PDU selection with
IP, IPv4, IPv6, TCP stream and UDP headers under both pattern-sharing
settings.
Fourteen cases exercise compatible frame headers on SMB, DCE/RPC,
HTTP/1 upgrades, HTTP/2, DoH2 and DNS in IDS and simulated IPS. Two
pairs include counters with frame logging disabled to distinguish
a missing alert from a run without any output.
Eight further cases verify HTTP allocation refusal counters, flow
and file records at four memory limits during an HTTP/2 upgrade.
Fourteen cases freeze allocation failures, parser errors and transaction
counts across successful, fragmented and rejected CONNECT exchanges and
a TLS handoff. check_http_ranges.py compares all eleven upgrade and
proxy captures at twenty memory limits in both inspection modes.
Sixteen HTTP file cases cover refused opens, expiry between packets,
response gaps and truncated files. A queued segment does not prove that
the bytes ahead of it were lost. Check the peer ACK and compare the
file size, gap flag, application counters and flow exception policy.
Twenty cases preserve HTTP allocation counters before and after
transaction cleanup. Keep the timeouts above the capture duration for
the range and repeated CONNECT cases. Also replay the original capture
with the normal timeouts in check_http_ranges.py. Exercise both final
ACK directions with an inspection group on the opposite side.
Twenty-four more cases check when an unmatched response releases
memory with file logging disabled. Keep a request-only rule as the
control for a response-only rule and an empty ruleset.
Two tests also preserve a late gap anomaly and its packet number
when an HTTP response ends without any retained body bytes.
Twenty HTTP file profiles combine body, filename and size rules.
Compare alert placement and file metadata for absent files, refused
initial writes, failed appends, gaps and complete transfers.
The segment cases include acknowledged data after pass and firewall
decisions with the pool and cache counters selected explicitly. Compare
a pure third ACK to one carrying data in both IDS and simulated IPS,
including the Fast Open controls for stream.drop-invalid.
The HTTP returning-peer cases check both the transaction count and
shutdown injections. Logging a single request can still leave a
separate unmatched response when an asynchronous peer returns.
The TCP stream_size checks cover packet fallback, split content, explicit
flow modes and negation in passive and simulated inline inspection.
The mixed application-policy profiles check TCP segment retention by
server port and direction, including inactive application rules.
Forty cases cover HTTP storage at and past body depth, clipped final
chunks, request size alerts, forced output and an explicit filestore
rule. check_http_depth.py also verifies stored bytes and both file
reports across 1,632 profiles and compares 26 file-store settings.
These include 592 transfers with printable and Base64 alert metadata
and another 592 with only selective storage.
The following 48 cases cover multipart storage, connection reuse and
transaction and flow selection across successive messages. Compressed
fixtures stay in the paired test because compressors can change wire
lengths across versions.
Twenty-four cases check the multipart request bytes available to EVE
with an active request body rule, a rule on a different port or only a
file selector. Each runs in both passive and simulated inline mode.
Two bug-6617 cases check file state, bytes and hash on the same alert
as the file action. The passive capture reaches its limit before the
rule runs. The inline replay checks the earlier decision.
Another 48 check flow and transaction scope when a file closes before
the rule match. Each case checks the next file on the same connection.
Six DNS and LLMNR frame cases use shared and local searches with the
same positive literals on TCP streams, TCP PDUs and UDP PDUs. Keep
the destination port restrictions, duplicate patterns and mixed case
sensitivity. Compare the whole ordered alert set and counters.
The next ten hold connected CIP inspections both with and without
the frame logger and stop the same input at three earlier packet
boundaries. The capture spans 2008 to 2020, so the tests configure
500,000,000-second ordinary flow timeouts on both sides.
Sixteen RFB cases compare the transaction, stream previews, shutdown
work and injected packets at five stream depths, two earlier packet
boundaries and a partial server response. Keep both delivery modes.
Sixteen WebSocket and h2c upgrades hold the order of the HTTP
transaction, the two frame directions and their alerts. Reverse rule
order and check limits of one and two as well as the ordinary queue.
Twenty raw capture fixtures retain the link name and packet bytes
through classic PCAP and PCAPNG. The version inside the packet
chooses IPv4 or IPv6. Only the optional previous binary can report
that it rejected an input link type. check_raw_links.py covers
single and AutoFP replays and checks pcap-log bytes for these inputs.
For GRE_RAW only, if libpcap on the C side does not write that link
type, compare the native capture records against the input directly.
Four cases combine host and IP-pair operations on IPv4 and IPv6.
They check the signature IDs retained at packet-alert-max 1, 2, 3 and 15, plus
flow ownership and alert counters on the first and second packets with
matching payloads.
Sixteen HTTP entropy cases compare the scores on both the alert and
flow event. Keep request and response buffers separate in both IDS and
inline simulation, including whole-number scores for method and reason
phrase.
Twelve TLS cases replay the existing tls-too-many-sans capture. Compare
both directions independently and together. Move a transaction event
before and after literal, regular expression and isdataat checks. Keep
the empty closing ACK, alert order, metadata and pooled TCP segments.
Four passive and inline profiles use mixed HTTP captures to check the
segment pool and cache across split SSLv2 headers and an initial gap.
A further 96 IMAP and SMB comparisons reuse four stock captures,
four memory limits, three logging choices and both detection modes.
These freeze alert and frame previews, ordered policy targets,
TCP allocations, inline decisions and parser counters.
Another 192 profiles apply eight additional reassembly limits
from 6 KiB to 1 MiB and also compare flow.wrk.flows_injected.
At shutdown an unread reply in EVE payload history must still go
back to the worker for final inspection.
Another 96 cases compare disabled parsing, detection only and normal
parsing of two TCP captures with midstream pickup on and off. Check
both directions with and without raw stream rules at 4 and 8 KiB.
A further 156 profiles exercise detection only across eight protocols,
including HTTP upgrades to WebSocket. Check the urgent byte counter,
the last unacknowledged command, raw rule directions, protocol counts
and worker handoff. Four upgraded captures exercise 72 combinations.
The 82 values cases hold the results of combining size, transformed
entropy and dataset rules in passive and inline modes. Each includes
the score recorded on the first alert, where present. The separate
check_transaction_buffers.py comparison also replays the dataset and
entropy predicates independently of each other and of raw content.
Another 54 SIP replays mix transaction, stream and PDU alerts with and
without entropy, in both directions and with a one-alert limit. Preserve
both signature rank and descending transaction order on one delivery.
The same nine combinations and two modes run on MQTT, LDAP and SMTP
captures to check the scores on standalone frames and on frame alerts.
The comparison in check_transaction_buffers.py covers 15 captures.
The 60 HTTP/2 and NFS file checks cover empty names, upload selection,
combined file tests and short writes with explicit or generic headers.
These cases use the reference host's default magic database. Keep the
same database for comparison. check_file_buffers.py also compares
fresh paired runs and final counters with the local file type database.
Another 64 SMB outcomes cover asynchronous reads, overlapping and
out-of-order writes, file windows, type and name availability, and
raw content tests on the same stream.
The 132 HTTP/1 and FTP cases include split requests and responses,
five delivery sizes and raw stream matches that precede file data.
Compare the alerting packet, the associated file and the handling of
an empty final ACK in both passive and simulated inline modes.
Another 128 HTTP/2 outcomes check matches carried from HEADERS to
DATA and retirement on the final frame. The same bytes may be in
separate or combined TCP segments. Include small files, the 32 KiB
inspection threshold, and frame sizes between 256 and 16,384 bytes.
The 96 HTTP range cases check which file types are reported on
fragments and reassembled files. Compare scalar hits, misses, multiple
rules and fast patterns on type, payload and file data.
The 120 SMTP checks include one and two attachments on the same
delivery, scalar and prefiltered type lookup, envelope replies and the
passive stream window. Split MIME headers, and vary the epilogue
length independently of the next file's data and name.
The paired HTTP group adds 92 outcomes for request and response
selectors, raw content, file predicates and inspection order. It
checks complete records on HTTP/1 and HTTP/2. The separate
check_paired_http.py checks acceptance, fast pattern selection and all
five analysis reports for 576 declarations against both builds.
The SMTP selector group adds 48 comparisons of bare and explicitly
directed file buffers, including the case where a client selector leaves
only packet conditions. Keep the direction declarations in the paired
checks as well.
The HTTP series adds 136 replays using three exchanges on each TCP
connection. Check ordinary and split transfers, pipelining, waiting
for multiple replies and reverse-order HTTP/2 replies. Vary request
and response minima across eight values. Keep the raw signatures
and their combinations with header and body rules separately. Include
both flow worker shutdown counters, pseudo packets and suppressed and
overflowed alerts. The standalone comparison tests all six response
orders with file and transaction logging independently enabled, five
signature groups and both capture modes.
Another 72 paired HTTP checks compare a forced raw fast pattern with
a method fast pattern, a negated payload and a raw literal combined
with request data. Include the split response case.
Another 505 cases exercise HTTP frames and raw TCP inspection at
shutdown. Replay 112 combinations of actions, loggers and urgent
policies and 368 pass-order checks. Count implicit passes and later
suppressed rules separately from visible alerts. Keep the ten SV
urgent cases, including both defaults, and the fifteen other subsets
of the four rules in tcp-urgp-07-oob-exceed-limit. In addition to the
ordinary output, check queued worker deliveries, TCP segments, gaps,
out-of-band data, pseudo packets and suppression and overflow counts.
The 146 mixed HTTP gap cases check frame and raw stream inspection
independently and together on four short connections and a pipelined
download. Use default, small and large chunks. Include seven response
body limit and minimum combinations with raw, file, URI and frame
rules. Match alert placement, EVE frame bytes and missing-data markers,
repeated frame alerts, shutdown work and TCP descriptor counts.
The 267 sparse HTTP cases retain the original records of thirteen
TCP connections from http-sticky-location. Check gaps preceding a
request, out-of-order blocks, late ACKs, resets and the order of
alerts at shutdown. Vary raw and frame rules, direction, chunk size
and capture mode. Fifteen cases omit different subsets of four close
packets without changing the headers or bytes of retained packets.
A further 198 cases cover TLS gap trace flags under HTTP and TCP
rules, HTTP timeout alert ordering, descriptor reuse after an out-of-order
response, and both complete http-sticky captures. The reuse cases keep
the original order across connections and compare tcp.segment_from_cache
as well as tcp.segment_from_pool.
The 240 NFS eviction cases keep the SV limits, rules and EVE files
as one profile and vary transaction and file output independently.
Compare both modes with one or two active raw directions, a loaded
empty ruleset and disabled detection. Check the closing packet, linked
alerts, file events, anomalies and TCP segment reuse.
The 240 pass cases in check_pass_stream.py cover TCP group selection, stream
logging and shutdown, HTTP file hashes and persistent requests. These cases
preserve the packet and flow decisions even when a pass ends inspection before
the other direction has selected a rule group.
The 394 cases in check_midstream_delivery.py start at a SYN/ACK, a
request or a response. They check smaller and larger windows on the
next ACK, HTTP file opening across packet boundaries, direction changes,
CLOSE_WAIT events and inline verdicts. Each timeout packet runs its
own loggers in configuration order. Repeat the pickup and split-response
tests with the stream logger before and after alerts.
The 288 HTTP cases in check_http_eof_logs.py exercise all six orders of
the alert, stream and packet metadata loggers with and without frames.
Stop the same exchange before each ACK and after both. Compare packet
variables, alert order, stream diagnostics and the timeout counters.
A further 264 HTTP action cases place a pass or drop on the protocol
header, raw request, raw response, URI or status code. Check the same
packet variables, stream triggers, drop reasons and alert counts with
both ACKs present and with the last one or two deliveries still pending.
Repeat all 264 action combinations with plain content signatures in
place of packet captures. Signature rank determines alert order in
either case.
The 216 payload-only controls omit the protocol header rule. In
particular, a response-side pass cannot cancel a request alert.
The 12 profiles from check_response_detection.py also run against
the fixed results, including the order of the protocol detection
anomaly and the status alert when HTTP is recognized on a response.
The 16 SMB depth cases use an existing SV file transfer and raw
TCP content rules. Verify both directions, passive and inline, with
bounded and unlimited reassembly. Keep the segment-pool counters and
the real alert sequence. No file-store output is enabled.
The 48 established TCP reset comparisons check next_seq and stream_size
after a reset in each direction. The parser receives no extra byte.
The 64 combined HTTP cases include bug-28 and detect-pcre-03 in
single and AutoFP modes. Match raw TCP content and regular expressions
with URI and status fields, with and without frame logs. Two FTP cases
preserve the order of frames and anomalies on the same packet.
The 224 TCP trace comparisons hold one or three connections through
shutdown under single and AutoFP delivery. Compare synthetic packet
numbers, probe completion, raw flags and HTTP log order. Vary the
last ACK and the rule group in each direction.
The 152 SMB file delivery cases separate logging from file storage,
vary TCP and SMB depth, and retain transaction timing after a truncated
file or a response-only named pipe call. Keep file size and the packet
that delivered each event in the comparison.
The HTTP EOF group includes 112 cases for partial and complete request
headers, including the stock alert limits and verdict order. For 64
conditional PCAP runs, check every trace.pcap file by exact filename
and SHA-256, packet counters and the associated alerts. Only strip the
per-run output directory from capture_file after checking that it names
a file in that directory.
Keep the two packets that end encrypted inspection in order. The 416
TLS and SSH cases cover single and AutoFP shutdown, pass and drop rules,
the stream logger and the default, track-only, full and bypass modes.
Compare the TCP diagnostics as well as the packets and bytes bypassed.
The HTTP EOF cases include 140 protocol alerts and transaction guess limit
comparisons. A single alert logger still preserves timeout packet order.
Each visible alert consumes its own guess slot when delivered.
Repeated TLS output types have 128 comparisons across four captures. They
cover mixed custom and extended fields, session resumption, a bare type,
transaction output with and without alerts, passive and inline inspection.
The 384 TLS shutdown and frame comparisons include passive flow drops,
inline verdicts, a full frame list, repeated TLS output types and TCP
stream state around FIN and RST, with packet and timeout counters.
SSH frame delivery has 378 comparisons across six captures. Check
NEWKEYS and timeout ordering, full mode, bypass and track-only handling,
raw and packet signatures, inspection with detection disabled and FIN.
Twelve mixed CONNECT and direct TLS replays check the TCP descriptor
pool and cache counters, with frame output and optional TCP traces.
The 440 cases in check_upgrade_delivery.py compare request and response
logger order during a protocol change, shutdown work with outstanding
frames, and the three independent HTTP/2, DoH2 and file loggers. The
DoH2 cases leave both parsers enabled. WebSocket and h2c replays
also combine raw, header and transaction alerts, varying the order of
EVE types, rule priorities and per-transaction metadata limits.

Another 354 cases check which headers are ready at a switching response
and which transaction buffers are eligible before and after a forced
change to DoH2. Include HTTP/1, HTTP, HTTP/2, DoH2 and TCP signatures,
paired requests and responses, and both file.data and http.response_body
on the same traffic. The mixed logger order now includes the h2c to
DoH2 transition as well as WebSocket and ordinary h2c.
Another 114 reset cases track when an accepted TCP reset with a zero ACK
releases a pending raw stream. Include established packets and stream
size checks, both directions, positive and negative matches, stream
traces and frame output, in passive and simulated IPS mode.
The 144 one-sided cases cover handshakes first seen from either side,
midstream starts, TCP windows, frame logging and transaction delivery
through a FIN. Include a server-only IMAP session and two SMB limits.
The stream logger reports the window before the post-log cleanup.
The 152 SMB capacity checks compare passive and inline limits shared
by ordinary requests, files and named pipes. They include retransmission
of acknowledged TCP data, both inspection directions at shutdown, frame
logging and the retained raw window after an inline parser failure.
Another 240 compare WebSocket, HTTP/2 and DoH2 handoffs. They exercise
packet and flow pass and drop actions, alert counts including silent
matches, TCP traces and buffers retained by file and frame loggers.
The 74 WebSocket batch checks compare frame capacity, frame ID reuse
across batches, passive drop, alerts and complete transaction logging.
The mixed SSH profiles check the order of alerts from raw TCP and SSH
fields, frame and stream records and transaction logs. They replay five
captures on both TCP paths under each encryption handling mode.
For 120 additional comparisons the TCP chunks are 128, 512 or 1,024
bytes in both directions in track-only and full inspection modes.
The missing-field comparison in check_absent_buffers.py covers 44
captures in both modes. Check a missing list separately from a zero-byte
instance and from a list on which no values match. Repeat after conversion
to lowercase, with positive and negative content, size and PCRE tests.
Eight additional high-volume replays also raise packet-alert-max to 128.
All 184 pairs compare ordered EVE records and selected counters. Of these,
180 have fixed reference outcomes. Four PostgreSQL cases only run in the
paired test. As in check_message_hooks.py, replace the C alert password
field by the redaction marker and require Rust to supply the marker itself.
Keep the standalone PostgreSQL events strict.
The 274 generic buffer cases in check_generic_buffers.py compare
application and transport headers across TCP and UDP. Test literals,
absent fields, transformed lists and PCRE. Include a signature in
isolation and with different peer rules, ports and shared search
settings. Keep counter and per-flow event order checks enabled.

The 88 RPC and SMB checks in check_rpc_buffers.py distinguish an empty
DCE/RPC stub from a missing SMB named-pipe field. Keep the server reply
and following reset from the independent flow in smb2-named-pipe-unicode
byte for byte. Compare each packet boundary under seven parser and
reassembly configurations, including detection-only operation.

The separate check_protocol_notifications.py comparison tests
normal parsing and detection-only settings with size rules and ten
protocol selectors. Compare the packet number, signature, direction,
current and directional protocols, original and expected protocol.
Ten budget cases cover MQTT acknowledgements, template transaction
admission, HTTP/2 header tables and continuations, FTP control and
data state and allocation of an initial or larger file buffer.
Three fragment cases hold one of two fragment slots across unrelated
traffic. They check expiry before a second datagram in single mode
and the initial receiver delay in AutoFP. check_fragment_limits.py
also compares flow times, alerts and tracker counters after a rewind.
The FTP sweep also compares the shared allocation counters. The parser
limit sweep checks startup messages separately from runtime effects.
Use the pinned SV checkout for captures, configurations and rules.
Run from the repository root.

```sh
python3 -B engine/check_regressions.py target/debug/suricata
python3 -B engine/check_regressions.py target/debug/suricata --previous "$earlier_binary"
```

The second command runs *both* binaries against the same inputs. A case
regresses only if it matched the recorded reference on the previous
binary. A different result on an already failing case stays visible.
Every current difference fails the check. Changed inputs, missing cases,
a failed process and empty event streams also fail. Keep new exploratory
cases separate until their reference behavior is understood.

If reference runs disagree, the recorder reports the run number and
which event fields, relationships, ordering or counter names changed
before removing the temporary logs. A failing candidate that differs
from the previous binary also reports those details for the two live
runs. The saved hashes still decide pass or fail. The report contains
no payload values.

When the earlier binary exits 1 with an explicit fatal parse diagnostic
for `test.rules`, report `previous_rejected_rule` as the prior difference.
Any other process failure still stops the comparison. A current or reference
binary rejecting a rule always fails the check.

The file pins the reference banner and SV revision. Input hashes cover
configuration, rules, capture, case options and any additional counter names. Event hashes cover the
full non-stats record multiset, generated flow and parent ID relationships
and per-flow order using `audit_records.py`. The survey projection in
`audit_variation.py` removes the variable component of synthetic clocks
while retaining timezone and precision. The fixed suite also preserves
the exact timestamp of each forced eviction because the lookup itself
logs the victim. Two captures check the first eviction across a gap
and the following evictions within that second. Ordinary packet times, alerts,
verdicts and transaction contents remain exact. Counter hashes cover
decoder packet and byte totals, alert count, application and IPS trees
when stats are enabled. The IGMP cases additionally keep the IPv4 option
padding event counter, including zero. The tunnel fixture has no stats logger. The three sensor cases
write stats to a separate file. They check zero, a wide numeric ID
and a later override that clears the ID on packet headers. The paired
check_eve_identity.py compares prefixes, names, statistics, sidecars,
invalid settings and output creation order. The remaining four cases
check per-writer metadata, a decimal Community ID seed with a leading
space and both orders of the packet metadata and alert loggers.
The AutoFP clock test holds two bursts in separate seconds and fixes
the flow hash seed. It compares the exact set of 44 timed out flows
among 400, alongside every alert and shutdown record.

Use `--extend` to add cases. It copies the recorded outcomes unchanged
and runs the reference three times for each new case only. It rejects
changed or removed inputs, duplicate names and a different reference
version or SV revision. Inspect the diff and run all cases on Rust
before committing the additions. A full re-recording remains a separate
check on the stability of the earlier C outcomes.

```sh
python3 -B engine/check_regressions.py "$ref" --extend "$TMPDIR/extended.json"
diff -u engine/regressions.json "$TMPDIR/extended.json"
```

To review an intentional reference or fixture change, generate a **new**
file from the separately built C reference and inspect the diff. The
recorder rejects a varying result across three runs and refuses to
overwrite an existing file. Keep the earlier results for comparison.

```sh
python3 -B engine/check_regressions.py "$ref" --record "$TMPDIR/reference.json"
diff -u engine/regressions.json "$TMPDIR/reference.json"
```

The separate flow-memory comparison has three forced-admission cases
where the reference flow manager can hold a bucket lock at lookup.
For each case `check_flow_memory.py` takes five C samples before
running Rust. It requires a strict majority of identical complete
outcomes, reports variation and compares every selected field against
that majority, including victim order and the busy and rejected counts.
It keeps each replay in its own directory. No reference majority or
a different Rust outcome fails the comparison.

## Installed service and rollback on Linux

Run this separate comparison from the project root with trusted local
binaries. It uses x86-64 Linux, QEMU with software emulation, cpio, ldd,
libmagic data, the Arch systemd layout and a kernel with initramfs, proc,
devtmpfs, cgroups and serial console support built in. No host service
or interface is touched. The guest has a RAM filesystem, no disk, no
shared directories and no network adapter.

```sh
export TMPDIR="$HOME/scratch"
ref=target/reference-release-1699232e2e
python3 -B engine/check_systemd.py "$ref/src/suricata" target/debug \
    --reference-client "$ref/rust/target/release/suricatasc" \
    --kernel "/usr/lib/modules/$(uname -r)/vmlinuz"
```

The service manager starts the installed unit three times. Only
`suricata` and `suricatasc` change, from C to Rust and back. A shared
drop-in sets `OPTIONS` for single-threaded continuous replay with an
explicit log directory, deterministic flow IDs and a Unix socket.
The guest checks digests of the unit, drop-in, YAML, both rule files and
three captures before each start. It checks the PID file, control
responses, USR2 reload via systemctl, stop result and socket cleanup.
The middle capture advances the worker during reload without matching
either rule.

The script prints an evidence directory with `serial.log`,
`inputs.sha256` and `results.json`. It requires the same 16 fast alerts,
non-stats EVE fields, 24 packets, 704 bytes and two flows each time.
It compares EVE by flow ID, preserving order within each flow, the
mapping of packet numbers to rule IDs and all timestamps. PIDs and
reload times must be consistent within a stage. Only the order of
unrelated flows, JSON key order and the actual PID and reload times
between stages may differ. Add `--clock-jump` for a separate timing
diagnostic using the original two-burst fixture. It applies the same
checks even when the reference disagrees with its own rollback.
Compare the flow manager counts in `serial.log` to distinguish a
different scan cadence from a different flow deadline. The last eight
manager lines are diagnostic and can include an earlier stats interval.
The continuous replay in `check_flow_maintenance.py` compares the
individual timeout records at fixed packet times without a guest.

## Guest-only Linux packet delivery

The following optional check uses the same diskless QEMU setup as the
service exercise. It boots its own init script and runs the existing
`check_xdp.py` and `check_nfq.py` comparisons in separate network
namespaces inside the guest. Use the installed kernel matching
`/usr/lib/modules/RELEASE` and its veth, nfnetlink_queue and nft_queue
modules, Arch's Python 3 installation, kmod, ip, nft, unshare and
libxdp. The host resolves the module list with
`modprobe --show-depends`. Only the guest loads modules, sets a 128 MiB
locked-memory limit or configures packet handling. It can communicate
only with its own loopback and veth devices.

```sh
TMPDIR="$HOME/scratch" python3 -B engine/check_guest_capture.py \
    target/reference-release-1699232e2e/src/suricata target/debug/suricata \
    --kernel "/usr/lib/modules/$(uname -r)/vmlinuz"
```

To compare socket filters and fanout, add
`--socket-programs ../main/ebpf`. The directory must contain the
trusted reference filter.bpf, vlan_filter.bpf and lb.bpf. The guest
also needs the kernel 8021q module. Two workers receive the same
four markers in separate runs with kernel flow hashing or eBPF
fanout. The control and standard socket filter must deliver all
four. The VLAN filter must deliver only tags 2 and 4. Both filter
options can run together. The host only stages the objects.

To include AF_PACKET XDP filters, add
`--xdp-filter ../main/ebpf/xdp_filter.bpf` with the trusted object
from the reference build. The guest uses another private namespace.
It verifies that both builds install a program, log the same UDP
alerts and remove it on shutdown. It covers the default on loopback
and both soft and driver modes with two veth workers. For a driver
filter the test checks the actual CPUMAP workers on the two guest CPUs,
including the scalar lookup that enables the interface list, and waits
for them to exit after capture. The Rust check
also verifies that a second capture refuses to replace a running
program and a stale owner leaves a replacement intact. No host
interface is opened.

The check requires actual AF_XDP alerts in both modes and receipt of
the modified NFQUEUE datagram in both builds. A skip or incomplete
test fails the comparison. The printed evidence directory contains
the captured serial log and input digests. These tests exercise
software delivery. They do not measure physical NIC capacity.

## Live SV in private namespaces

Run from the repository root as an unprivileged Linux user. Use a
configured reference tree, including the reference suricatasc. Select
a short work path on a filesystem with space for captures and logs.

```sh
work=$HOME/scratch
ref=$PWD/target/reference-release-1699232e2e
python3 -B engine/check_sv_live.py "$ref" --work "$work"
python3 -B engine/check_sv_live.py "$ref" --work "$work" --bin-dir "$PWD/target/debug"
python3 -B engine/check_sv_live.py "$ref" --work "$work" --local-services
python3 -B engine/check_sv_live.py "$ref" --work "$work" --local-services --bin-dir "$PWD/target/debug"
```

Each invocation prints the retained directory, SV commit, executable
version and case count. Append `--exact` and one or more names for a
subset. The runner exports the committed SV tree and stages the same
configuration, rules and support files on both sides. It runs with a
private network, user, PID and mount namespace. Only loopback exists at
entry. Private directories back `/run` and `/tmp`. In the exported
runner, ping uses the sole mapped group 0. The full group range fails
before either engine starts. The first pair keeps test definitions and
their feature checks intact, excluding cases that build containers.

The second pair covers those container cases separately. It uses
installed Caddy, tshark, curl, wget and ping on the private client and
server networks. It changes service launch and file paths in temporary
copies, leaving engine arguments, rule files and expected checks intact.
Keep these results separate from unmodified container runs. A skip or
a failure on both builds still needs a recorded disposition.

## Replaying a local comparison

Use a separately built reference at the recorded source revision and
the `verify/master` checkout described in [README.md](README.md).
The paired run records source versions and build features alongside
the logs. It checks the final cumulative application counters, including
registered zero values, in each pair of default EVE logs.

```sh
SURICATA_REFERENCE=target/reference-release-1699232e2e engine/verify.sh --compare -j 4
python3 -B -m unittest discover -s engine
python3 -B engine/check_log_sockets.py target/reference-release-1699232e2e/src/suricata target/debug/suricata
```

The CLI check writes `configuration-lookups.tsv` alongside the effective
configuration. It scans direct literal getters in the reference src
directory's C sources and headers, ignoring comments and simple UNITTESTS
branches. It retains both sides of other feature guards. A node with
reviewed descendants can represent a section. A scalar getter for the
same path needs its own row in `config-coverage.tsv`. Review new keys
before extending the table. Constructed names, child lookups and Rust
callers need separate checks. A source match alone cannot establish the
runtime effect of a setting.

For a broader run, `engine/survey.py --binary target/debug/suricata --strict`
stages a standalone executable, YAML, EVE schema and SV precondition
files. POSIX strict runs require active schema validation. Run the
absolute-path fixtures with `--private-tmp` only in a disposable VM or
private mount namespace. Preserve `versions.txt`, `results.tsv`,
`batches.tsv` and the numbered batch directories from both runs.
`python3 -B engine/audit_events.py REFERENCE RUST --out report.json` compares the
surveys. Inspect exclusions as well as shared passes. Protocol field,
ordering and identity checks live in the paired tests.

Compare consecutive stock Rust surveys against one fixed C survey to
track gains and losses separately. Keep the same platform, SV revision,
case inventory, default YAML and replay options. Use a separate checkout
at each revision, including when staging a binary with `--binary`.
The survey records the staged executable's build information and hash.
If its banner cannot be verified against the checkout, the survey warns
and still collects raw results. The three-way comparison rejects that
survey before counting transitions. Its report includes all three
source revisions and executable hashes. Matching build stamps do not
establish that the source tree was clean.

```sh
python3 -B engine/audit_changes.py "$reference" "$previous" "$rust" --out "$TMPDIR/changes.json"
```

The report compares projected records including their order and flow
relationships, application counters and the combination. `lost` means the
older run matched that C result and the current one differs. `gained`
means the reverse. `changed` covers two different departures and
`different` covers an unchanged departure. A case can gain a match in
one event type or counter and lose another. Tests without three passing
runs are listed separately in reference, previous and current order.
Check a newly lost match for timing variation before calling it a
regression. This diagnostic leaves the fixed regression checks intact.

Use independent C repeats to investigate the residual cases from the
record comparison. Preserve the input report. Example from the same
working directory used to create the reports, with each argument
pointing to a survey directory.

```sh
python3 -B engine/audit_variation.py "$reference" "$rust" --out "$TMPDIR/variation.json"
python3 -B engine/audit_repeats.py "$TMPDIR/variation.json" "$repeat1" "$repeat2" --out "$TMPDIR/repeats.json"
```

Repeats can use `survey.py --focus` with a file of residual test names,
one per line. Pass --layout "$reference/batches.tsv" to keep the original
batch numbers, too. PCAP log initialization records the full output
directory. A case from batch 8 may otherwise move to batch 0 in a
smaller run and change the projected message. A layout only assigns
directories to selected runnable tests. It cannot add tests or hooks.

Keep the same reference executable, default YAML, SV
revision, platform and replay settings. The recorded compiler on PATH
can change if the binary fingerprint and build information still match.
Run single-worker and fixed-seed diagnostics separately.

Each case lists the zero-based repeat indices that passed (`checked`).
An empty list leaves the case untested. A `matched` index means one C
run reproduced both the final application counters and the Rust
projection of all non-stats EVE records. This includes multiplicity,
flow relationships, ordering within each flow, parent and reused ID,
and per-thread engine message order. See the projection in
`audit_variation.py` for path, banner, IKE list and clock handling.
Other statistics need `audit_counters.py`. The separate indices
`matching_records` and `matching_app` help diagnose splits. Among fields
flagged by the first comparison, `unseen_fields` lists those whose Rust
value distributions did not recur in any passing repeat. A field match
alone says nothing about which records held those values. Neither this
report nor a recurring outcome clears the original flags.

For installed release checks, see [INTEGRATIONS.md](INTEGRATIONS.md).
The RPM job expects `rpmbuild`, native development libraries and the
Python interpreter selected by `PYTHON`. Its outputs are below
`target/rpm.*/RPMS/`.


## Application replay control

For a survey of the individual captures without detection, start from
the C survey directory. Keep both sets of results for each mode.

```sh
for flags in '' '--simulate-ips'; do
    python3 -B engine/replay_corpus.py "$survey" "$ref" "$rust" --applications $flags
    python3 -B engine/replay_corpus.py "$survey" "$ref" "$rust" --applications $flags --hold-flows
done
```

Run audit_records.py and audit_counters.py on each output directory.
Compare default and extended timeouts separately. A match on extended
timeouts alone leaves ordinary flow retirement unverified.

## AF_PACKET copy and reconnect

Run `engine/check_packet_copy.py` through `qa/ci/isolated.sh` in a
disposable network namespace. The paired run takes the reference binary
as its argument. Two veth pairs connect the sensor to separate endpoints.
The test checks the sender, port, bytes and destination in both directions,
including withheld IPS packets. It checks fanout, ring layout, interface
attribution, flow relationships and final kernel and decoder counters.
V2 reconnects wait for a counter sample before taking a link down. V3
workers compare both builds at steady state and check a down interface at
startup and reconnect on Rust alone. See ACCEPTANCE.md for the C result.

## Multipart upload cost on Linux

Use GNU time, choose an available CPU and run the same local binaries
in one command. The first program supplies the reference output.

```sh
taskset -c 5 python3 -B engine/bench_multipart.py --runs 5 "$ref" "$build/suricata"
```

For each size, the first pass warms up each executable. Reverse the
order on successive passes. Each command handles a single HTTP/1 file
in 1 KiB deliveries with unlimited body and stream depth. Check all
decoded packets, the SID and packet of the alert, the digest of the
stored object, sidecar metadata and projected EVE. The JSON lines
contain every measured sample and the median. Wall time in seconds
includes the process lifetime and GNU time. It excludes capture
generation, digest verification and EVE comparison. Peak RSS is in
KiB. This replay does not measure live NIC capacity.
