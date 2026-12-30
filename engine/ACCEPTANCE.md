# Staged checks on 2026-12-24

Linux 7.3.9-arch1-1 x86_64, rustc 1.100.1, GCC 16.2.1.
Suricata 1699232e2e7565f30823dbc2964ce0639dc382a1 and SV
4419875ec20d86ac1291ff84addab489aa38870a. The latest paired SV and optimized comparison used
scripts/build.sh release --no-asan in a private clone of the same source.
Keep build-info alongside the measurements.

**Survey totals.** For the SV revision above the C release survey
target/survey.hv5uvf62 has 3,386 passes and 85 skips. Rust's strict
survey has 3,375 passes and 96 skips. Historical entries below which
attribute 3,375 passes and 96 skips to C refer to the shared cases.
The 11 other passes require LIBNET1.1 and are checked separately under
engine/verify.sh. See the [native dependency audit](NATIVE.md) for
the standalone release checks.

From the repository root, substitute the output paths from check_build.sh
and check_release.py for the local examples below. The live checks need
Linux user and network namespaces with a private loopback device.

```sh
ref=$PWD/target/reference-release-1699232e2e/src/suricata
build=$PWD/target/source.pcBOaVDO/source/target/debug
python3 -B engine/check_release.py "$build"
export SURICATA_BIN_DIR=$PWD/target/release.ke0j6amh/installed/bin
python3 -B engine/check_swap.py "$ref" "$build"
python3 -B engine/check_daemon.py "$SURICATA_BIN_DIR/suricatasc" "$SURICATA_BIN_DIR/suricata" "$ref"
python3 -B engine/check_socket.py target/reference-1699232e2e/rust/target/debug/suricatasc
unshare --user --map-root-user --net python3 -B engine/check_live.py "$ref"
unshare --user --map-root-user --net python3 -B engine/check_affinity.py "$ref"
ORIGINAL_NET_NS=$(readlink /proc/self/ns/net) unshare --user --map-root-user --net python3 -B engine/check_nfq.py "$ref" "$SURICATA_BIN_DIR/suricata"
```

target/swap.m_erk5o4 contains the private deployment and results.json.
The test executes the packaged unit command directly. Systemd and the
installed service are untouched. The same executable path, configuration,
rules, input and output paths serve both binaries. One warmup precedes
five measured runs per build in alternating order. Every run checks
160,000 packets in 200 flows and 20,000 alerts including signature fields,
endpoints, timestamps, packet numbers, flow relationships and counters.

| Median | Reference | Rust |
| --- | ---: | ---: |
| End to end seconds | 0.191 | 0.180 |
| Packets per second | 838,278 | 886,980 |
| Peak RSS in KiB | 50,568 | 9,380 |
| Configuration test seconds | 0.0281 | 0.0069 |

These results cover one synthetic offline UDP workload. The configuration
test is a startup proxy. Neither measure predicts sustained live throughput
or memory use under a production ruleset.

target/live.hxeijua0 covered explicit loopback pcap, BPF, failed and
successful reloads, reopen and termination. target/nfq.mycurhix recorded
allow, block, allow on both builds. target/daemon.og1dy478 covered detached
startup, PID selection and shutdown. target/socket.kg009j6_ covered queued
replay with both clients. A real service upgrade, multi-interface traffic,
production inline behavior and broader downstream acceptance remain open.

## Follow-up on 2026-12-24

The clean build target/source.C64aWG46 passed 1,338 tests.
target/release.zzvdy43f passed CLI, shared and static client checks.
target/live.k01epsu7 passed capture filters, reload including rollback,
reopen and shutdown in the private loopback namespace. Both builds
returned allowed, blocked, allowed in target/nfq.y5pi1rda.
target/socket.a5tcwtbc passed queued replay and replacement checks.
target/daemon.0xyf5_00 passed YAML and command-line PID checks.
These results precede the PCAP output and TCP checksum keyword changes.

## PCAP logging, anomaly and TCP event checks on 2026-12-24

target/source.7PcZROsW passed 1,341 tests and target/release.zh0zz6_0
passed the staged CLI, shared and static C client checks. The matched
release reference was target/reference-release-1699232e2e. The checks
used private network namespaces and temporary directories.

- target/live.ucpjne8s passed pcap, AF_PACKET, interface selection, filter,
  failed and successful reload, reopen and shutdown checks.
- target/nfq.isowc5wr returned allowed, blocked, allowed on each build.
- target/socket.bmzypo6t passed both command clients and queued replay.
- target/daemon.uauvuq65 passed PID configuration and override checks.
- target/embed.Gw7b1E8a passed the plugin and embedding checks.

These checks preceded the change to continue HTTP parsing on an SSH
response. No production binaries, services or network rules were changed.

After the HTTP parser change, target/source.HFaQ2Ar6 passed 1,341 tests
and target/release.m35578h0 passed CLI and both C linkage checks. The
same isolated checks passed in target/live.nc7g03nx, target/nfq.wt_q3lfy,
target/socket.pru_f85q and target/daemon.2dtqier8. The NFQ sequence was
allowed, blocked, allowed on both builds. target/embed.D2dlTfMn and
target/workers.iatagjo4 passed the embedding and worker checks.

### Lua and protocol detection

The clean build at target/source.nDvdsA82 passed 1,350 tests. Its
installation at target/release.yuz9bolw passed CLI, shared and static
C client checks. The static embedding archive includes vendored Lua.
target/embed.1MCIebFU exercised the C and C++ examples and plugins.
The loopback capture, inline, queue and daemon checks passed in
target/live.5x6g2u71, target/nfq.dg527jfw, target/socket.gkb3vacs and
target/daemon.0wauganp. NFQ allowed, blocked and allowed the same three
packets on both builds. target/paired225.log records the offline checks.

In target/swap.g5encnhq both binaries processed 160,000 packets and
reported 20,000 alerts per replay. The median reference and Rust rates
were 865,125 and 788,658 packets per second. Median peak RSS was
50,556 and 11,616 KiB. Median configuration test time was 31.4 and
9.5 ms. Other test runs were active on the host. These figures describe
this local comparison only.

## HTTP/2 and DoH2 on 2026-12-24

The clean source snapshot target/source.ZW2ysbNv built without configure
and passed 1,425 Rust tests. The staged CLI, shared and static C clients
passed in target/release.gu4rd1b1 and the embedding and plugin checks
passed in target/embed.GwMFrDu6. These checks preceded the final hook
validation, NFS metadata and worker accounting fixes in the 2,469-case
comparison under target/compare.ViGbSsXp.

- target/live.ng2qjy68 passed AF_PACKET, pcap, BPF, interface selection,
  successful reload, rollback, reopen and shutdown on private loopback.
- target/nfq.kty82x05 returned allowed, blocked, allowed on each build.
- target/socket.ulytnkw9 passed queued replay and both command clients.
- target/daemon.9ew7u62z passed configured and overridden PID checks.

target/swap.tw7v5atj used the same 160,000 packets and 20,000 alerts per
run. With other tests running concurrently the reference and Rust medians
were 819,634 and 732,190 packets/s, 50,452 and 12,272 KiB peak RSS and
30.9 and 11.1 ms for configuration testing. These figures describe a
shared development host and a single workload.

### Link decoder and worker recheck

target/compare.eGCtW7hn compared 2,490 SV cases per build, including
21 additional link-layer cases. EVE, counter, CLI and capability
comparisons passed. The default anomaly logger now limits output to
application events. target/workers.trimsxzv verified per-flow events,
shutdown timestamps and checksum settings for single and autofp.

### DCE/RPC and SMB metadata recheck

target/compare.GszS4NOR compared 2,519 SV cases per build with zero
case failures or skips. Both builds skipped 22 conditional checks.
DCE/RPC reset handling now waits for both FINs before a final ACK can
drain the stream. SMB session comparisons include NTLMSSP fields.

### SMB transfers and file inspection

target/compare.hUBVNYwh compared 2,558 SV cases per build with zero
case failures or skips. Both builds skipped 22 conditional checks.
The release and Rust binaries matched on the selected file content,
SMB frame, metadata and magic checks. The survey in target/survey.zqppvhxd
passes all 67 targeted SMB cases. It does not gate full EVE parity.

### TLS and deployment recheck

target/compare.CcbcPv1n compared 2,590 SV cases per build with zero
case failures or skips. Each build skipped 22 conditional checks.
The TLS tests include the byte content of six PEM chains with their
metadata, per-direction frame IDs and payloads, bypass decisions and
live handshake changes. target/source.9sAAPROd passed 1,446 tests with
one ignored doctest. target/release.zsxwggbu passed staged CLI and C
client checks. Capture, inline, queue and service results are in
target/live.1mqahjdm, target/nfq.4v5p4tvy, target/socket.bm97gjd9 and
target/daemon.7zmjlns8.

### Flow, HTTP and NFS recheck

target/compare.eHUmSqkN compared 2,644 SV cases per build with 22
conditional checks skipped on each side. All case and event comparisons
passed. The NFS group covers 95 of 123 focused cases. The other 28
are outside this group, including cases with delivery time, closure,
chunk count and metadata differences. target/nfs334frames.log records
the subsequent NFS frame comparison. target/survey.dtdkyqsl contains
the 3,014 passes, 285 failures, 95 skips and 77 deferred cases.

The earlier six alternating runs under target/swap.o82msa4w used staged
build zsxwggbu. Both binaries handled 160,000 packets and emitted
20,000 alerts per run. Median throughput was 648,864 packets/s for
the reference and 636,865 for Rust. Median peak RSS was 50,808 and
12,696 KiB, and median configuration check time was 34.8 and 12.4 ms.
The shared machine was also compiling code. Treat these as local
measurements with substantial run-to-run variance.

### 2026-12-24 · Packet detection and transforms

Linux 7.3.9-arch1-1 x86_64, rustc 1.100.1 and GCC 16.2.1. Release
1699232e2e and SV 4419875ec. See target/compare.XM0rR4XO/build-info.txt
for build flags. target/paired392.log passed 2,693 cases per binary with
30 conditional subtests omitted per binary. The broader Rust survey
target/survey.ctovtb5v recorded 3,072 passes, 227 failures, 95 skips and
77 deferred. This is still a subset of the operator contract.

The clean, unconfigured copy target/source.DWvrfK1s passed bare
`cargo build` at opt-level 3, binary inventory and bare `cargo test`
(1,517 passed, one ignored doctest). target/order391-lint and
target/py392.log passed Clippy and 28 Python tests. target/unit.oZ96rKqZ
recorded 2,834 C registrations (2,833 distinct names), 1,188 of 1,478
matching Rust harness names excluding docs and 1 of 4 matching doctest
names. Name matches require further review. The list does not count as
legacy execution. The legacy Rust check passed in target/legacy-check.PawYukMi.

target/release.sp8m57xh passed the staged CLI, shared and static C clients.
target/embed.XzF0AZhy checked embedding and plugins. Staged checks passed
in target/workers.61jgzyph, target/live.t80m7v4o, target/nfq.x635tesb,
target/socket.0e9wes4f and target/daemon.5did44sp, covering local replay,
isolated live capture, inline decisions, control, reload and shutdown.

target/swap.yaf1lsy4 replayed 160,000 packets for 20,000 alerts per run.
After warmup, five alternating runs had median throughput of 842,451
packets/s for the reference and 761,220 for Rust. Median peak RSS was
50,612 and 12,952 KiB and configuration test time was 28.4 and 10.3 ms.
This shared host also ran the tail of the paired verification. Timing
is workload specific.

### 2026-12-24 · Keyword inventory and inline changes

On the same Linux x86_64 host, target/compare.osPYfPoB/build-info.txt
records the reference 1699232e2e build and SV 4419875ec. See
target/paired414.log for 2,697 paired passes and target/survey.z6n8bbiq
for the offline survey. The clean source target/source.YaKopVmk built
the optimized release manifest, passed 1,530 tests with one ignored
doctest, staged target/release.bvl5bsrw and passed the client checks.
The isolated tests passed in target/live.4ejgnm7s, target/socket.y5ndh590
and target/daemon.ehqf2j8f. target/nfq.ilwm2ity matched five verdicts,
masked marks and IPS counters (three accepted, one blocked and one
replaced). Both builds reported the edit but neither delivered the
modified datagram. Linux nfqnl_mangle restricts this path in noninitial
user namespaces. Delivery remains unverified. Rust unit tests cover
payload, checksum and netlink serialization.

target/swap.3pxg3su3 used 160,000 packets and 20,000 matching alerts
per run. After warmup the five alternating runs had median throughput
of 664,833 packets/s for the reference and 686,034 for Rust, peak RSS
of 50,264 and 13,068 KiB and configuration test time of 35.4 and
12.7 ms. The comparison suite was active on the same host. Treat these
numbers as observations for this workload.

### 2026-12-24 · Decoder and TCP event recheck

target/paired435.log and target/compare.pWZJcI9u/build-info.txt record
2,732 paired passes, zero case skips, 34 conditional subtests skipped
per build, and 271 matched TCP records in the new group. This run
used the pinned release reference and SV revisions above. The first
comparison exposed SMB transaction accounting after a reset and the
relative order of firewall drops and TCP anomalies. Both were fixed
and checked again. target/survey.w3lvqv2p recorded 3,102 passes,
197 failures, 95 skips and 77 deferred. See its TSV for per-case status.
This is an offline checkpoint. Live replacement and sanitizer coverage
are separate.

### 2026-12-24 · Application event and HTTP output recheck

target/compare.3zkqBFXE/build-info.txt and target/paired464.log record
2,780 passing cases per build with 34 conditional subtest skips and
zero case skips. Both builds used the pinned release and SV revisions.
The 48 new pairs include 11 older rule sets, 22 HTTP event and logging
cases, six analysis reports, four TLS cases, three FTP cases, one
link case and a gapped pipeline file-store check. Comparison caught
differences in replay timestamp handling, HTTP header inspection and
event delivery. Shared dataset tests also needed deterministic worker
ordering. All 28 Python tests passed in target/py466.log. The shared
range parser checked against the legacy Rust test build in
target/legacy-check.PawYukMi/check466.log.

The preceding wider run in target/survey.i5q4_tp0 recorded 3,147 passes,
152 failures, 95 skips and 77 deferred. See the TSV for individual
reasons. The wider run uses the Rust binary alone. This checkpoint
does not repeat the live or sanitizer runs.

### 2026-12-24 · Payload, configuration and DNS comparison

target/compare.19sE9CHC/build-info.txt records Linux 7.3.9-arch1-1 x86_64,
rustc 1.100.1, reference 1699232e2e and SV 4419875ec. The release comparison
in target/paired481.log passed 2,824 cases per engine, zero failed or
skipped cases and 35 conditional subtest skips per engine. The packet,
protocol, frame, data store, hashing, CLI and inventory checks passed.
Inventory agreement includes 431/431 keyword definitions, 33/33 app
protocols, 51/51 rule protocols, 90/118 frames, 75/177 hooks and 17/61
runmodes. Matching inventory entries do not establish runtime equivalence.
All 28 Python unit tests passed. The shared DNS probe also compiled with
the legacy tests in target/legacy-check.PawYukMi/check478.log.

The Rust-only run in target/survey.ezvt8qmj recorded 3,186 passes,
113 failures, 95 skips and 77 deferred cases. Individual dispositions
are in results.tsv. The separate targeted replay in target/dev481.log
passed 45 cases including all five non-alerts file retention fixtures.
The reference passed those five in target/del481-ref.log. The fixture
with a silent pass still differs in detect.alert count. Defer sanitizer
work until after the port.

### 2026-12-24 · Encapsulation and file output comparison

The pinned release 1699232e2e and SV 4419875ec passed 2,856 cases
per executable in target/paired503.log. There were no failed or skipped
cases and 35 conditional subchecks skipped on each side. Build details
are in target/compare.OSYsk4aD/build-info.txt. The same run verified
the CLI, data files and registration inventory. Keyword descriptions
match 431/431. Frames remain at 90/118, hooks at 75/177 and runmodes
at 17/61. Protocol lists match 51/51 and 33/33. Registration counts
do not establish complete runtime behavior.

target/link503-unit recorded 1,563 passed and one ignored.
target/link503-lint passed with warnings denied. The comparator suite
passed 30 tests. The offline Rust survey in target/survey.jyf43f2x
recorded 3,291 passes, 75 failures, 95 skips and 10 deferred cases.
Individual reasons are in results.tsv. The independently reviewed
67 hook cases passed in target/hooks490-ref and target/hook499-rust.
The 426 focused cases in target/que502.log include memory accounting
and inline tunnel verdicts. Logical memory counters measure different
allocation strategies. The release swap and live checks still need a
fresh run after the next changes.

### 2026-12-24 · Full survey and compressed output

On Linux 7.3.9-arch1-1 x86_64 with rustc 1.100.1 and GCC 16.2.1, the
release reference at 1699232e2e7565f30823dbc2964ce0639dc382a1 and the
Rust worktree passed 2,989 SV pairs at
4419875ec20d86ac1291ff84addab489aa38870a. Both skipped 35 conditional
subtests and zero entire cases. See target/paired537.log and
target/compare.e72ZVihS/build-info.txt. ET Open loaded 35,606 rules with
the same two warnings. The CLI matched 431 keyword definitions, all
33 application and 51 rule protocol lines, 75/177 hook lines, 90/118
frame lines and 17/61 runmode lines. The worktree passed 1,574 Cargo
tests with one ignored in target/fw537-unit, Clippy in target/fw537-lint
and 32 Python tests in target/python537.log.

Run engine/survey.py from the worktree with the default binary and again
with --source target/reference-release-1699232e2e. Both used -j 8 and
--private-tmp inside a network-isolated namespace with a new /tmp mount.
Counts include reviewed setup, FIFO reload and absolute path cases.
Individual dispositions and build reports are in results.tsv and versions.txt.

| Full survey | Passed | Skipped | Failed | Deferred |
| --- | ---: | ---: | ---: | ---: |
| target/survey.y9ith0xd, reference | 3,387 | 84 | 0 | 0 |
| target/survey.0efwatu4, Rust | 3,376 | 95 | 0 | 0 |

Only LIBNET1.1 differs in the two sets of skipped tests. A preliminary
survey in target/survey.q3x8sn0c using a copied binary missed six source
checks and is superseded. The survey checks SV expectations. The paired
subset checks additional event contents and relationships.

Host liblz4 1.11.1 gives the same rotation as the reference on the proxy
capture. The bundled 1.10.0 library moved a boundary by 3,288 input
bytes on this host and changed the retained ring. Use the system library.
Compare the LZ4 frame settings and decompressed packet bytes. Normalize
only the already documented checksums on reference proxy pseudo packets.
The write-error fixture requires a single diagnostic and no capture files.
Profiling measures real operation counts with monotonic nanoseconds on
Rust. No timing values are compared. This checkpoint predates the next
staged deployment and does not establish full compatibility.

### 2026-12-24 · PCAP filters and reject verdicts

target/paired545.log passed 3,001 pairs and all postchecks with 42
conditional subtest skips per side. See target/compare.NIu4Ci6a/build-info.txt.
The regular offline survey in target/survey.t7ckks3d passed 3,376 with
95 skips and no failures or deferrals. For 11 PCAP reject workloads
the paired run overrides SV's LIBNET1.1 prerequisite only on Rust.
Live response transmission remains outside that evidence. The other
84 skips are shared with target/survey.y9ith0xd.

After this run the live comparisons added pcap and AF_PACKET autofp
capture in target/live.i5yq2c2u. Both builds passed BPF, failed reload
rollback, successful reload, rotation and orderly exit in a private
loopback namespace. target/workers.h54rxvzp passed worker accounting
including the PostgreSQL result set after a global pressure correction.

### 2026-12-24 · libhtp profiles

At 1699232e2e with SV 4419875ec, target/paired577.log passed all 3,001
cases per side and all postchecks. Build details are in
target/compare.2Baylse6/build-info.txt. The paired HTTP replay used
the same offline input, rules and YAML on both sides. One body rule
originally fired three packets late at the request limit. The recheck
also confirmed the differing effects of offset and depth when a body
inspection window moves. The regular Rust survey at target/survey.kx_59v47
passed 3,376 with 95 skipped and no failures or deferrals. The separate
legacy Rust build passed 670 HTP tests.

### 2026-12-24 · Multiple capture devices

Use an empty network namespace for each test. The multiple-device check
adds a temporary veth pair entirely within that namespace and sends UDP
on loopback and through the pair. It has no external route.

```sh
export SURICATA_BIN_DIR=$PWD/target/frames/debug
ref=$PWD/target/reference-release-1699232e2e/src/suricata
PARENT_NETNS=$(readlink /proc/self/ns/net) unshare --user --map-root-user --net python3 -B engine/check_multidevice.py "$ref"
unshare --user --map-root-user --net python3 -B engine/check_live.py "$ref"
unshare --user --map-root-user --net python3 -B engine/check_affinity.py "$ref"
```

target/multidev.ccnquyqw matched AF_PACKET and pcap with workers and autofp,
including bare and repeated arguments and rejection in single mode. Different
BPF filters on the two devices admitted three datagrams each. Check interface
names on alerts and flows, packet and drop counts, per-device worker or
receiver names and decoder counts. Poll frequency varies with scheduling.
Both builds must report data readiness and zero poll and send errors.
target/live.p0bupa6v and target/affinity.ndw8d7ak passed reload, rollback,
reopen, shutdown, two-reader and idle expiration checks. These used the
development binary with the same reference and platform as the paired
offline runs. They do not measure line rate or physical link recovery.

### DNS, SSH and one-sided capture on 2026-12-25

The release comparison in target/compare.SDkyCiqt passed 3,066 cases per
build, 42 version-dependent subtest skips each and all postchecks.
target/protocol.vh__d5t0 checked full and depth-limited detection plus
four UDP DNS association configurations. The comparison includes DNS
flow tuples, directional protocol names and transaction counts where
logged. One-sided HTTP and IMAP captures check application counters, TCP
state and asymmetric sessions. For SSH, compare timeout packet times to
the corresponding flow expiry before removing the worker clock. Keep
wire timestamps, packet numbers and alert associations. The release
reference remains pinned to 1699232e2e, SV to 4419875ec.

target/survey.07lmnvik passed 3,376 cases with 95 skipped, no failures
and no deferrals. target/audit632.json records remaining EVE differences
against target/survey.y9ith0xd, including 20 alert delivery differences.
The source build passed 1,612 Cargo tests, with one ignored doctest, and
41 Python tests. This is a worktree run, distinct from staged release
testing.

### HTTP exchanges and test inventory on 2026-12-25

Both target/compare.mv8zuxf8 and target/compare.i49qAiHK passed 3,070
cases per build with 42 version-dependent subtest skips each and all
postchecks. The release reference is 1699232e2e and SV is 4419875ec.
The HTTP exchange check includes CONNECT tunnels closed before the
response and before inner protocol detection. For bug-2482-01 compare
worker-dependent pseudo-packet times to the expiry of their own flow.

The corrected survey counts cases with all checks skipped as skipped.
This changes pgsql-80x-default-notice on both binaries. Earlier survey
tables counted the OK printed by the runner. Five optional debug
hooks were classified before SV ran. Every remaining batch now has
its counts verified against the runner.

| Survey | Passed | Skipped | Failed | Deferred |
| --- | ---: | ---: | ---: | ---: |
| target/survey.hv5uvf62, reference | 3,386 | 85 | 0 | 0 |
| target/survey._n3pmlh8, Rust | 3,375 | 96 | 0 | 0 |

The 11 extra skips require LIBNET. target/audit647.json records the
remaining differences across main EVE files, including 14 delivery
differences and no signature ID, action or count differences. The
later target/http649.log passed 1,047 cases. A separate inspection
matched HTTP/2 constant fields and split HTTP/1 header alerts by packet.
The long device name check in target/multidev.sxg5uq1a passed both builds
on private loopback and a virtual Ethernet pair for six capture modes.

The subsequent native worktree passed 1,681 Cargo tests with one ignored
doctest, Clippy and 46 Python tests. target/unit.efB2JR4U covers 91
Rust moves including a shifted ignored doctest. The legacy C runner
registered 2,834 tests with 2,833 unique names. The first three direct
C mappings cover UtilMiscParseSizeStringTest01, UtilMiscParseSizeStringTest02
and UtilMiscShortenStringTest01. Legacy Rust compilation with tests
passed in target/legacy-check.PawYukMi/check651.log.

### Protocol and alert comparisons on 2026-12-25

The comparison in engine/check_protocol.py checks repeated MQTT 5
topics and indexed keywords with eight limit configurations. It also
checks full TLS and VLAN alert records as multisets. The flow IDs are
local to each run. Both sides must map IDs uniquely to the same flow
keys including endpoints and start time. All other alert fields remain
in the comparison. The TLS workload spans about 94 seconds. Both
engines receive TCP new and closed timeouts of 300 seconds to keep
the reference timeout sweep from splitting connections inconsistently
at the default 60 seconds. This check does not establish parity of
expiry scheduling. target/protocol.4v5l6d6f matched 8,632 TLS and nine
VLAN alerts. The separate event-order groups in target/paired674.log
passed, including the seven groups that exposed a queue flushing
regression during development.

target/audit674.json covers main EVE logs from the 3,375 shared survey
passes. Counts, signature IDs and actions agree. Differences by case
include delivery 11, alert metadata 5, event totals 144, anomaly 77,
protocol 59, file metadata 41 and traffic 10. These groups overlap.
The 170 log presence differences include reference startup creating
empty log files. The 96 cases outside the shared passes include 11
requiring LIBNET in the reference. Replaying those offline with forced
prerequisites tests rejection decisions only.

### Library and plugin checks on 2026-12-25

target/embed.bXmoo9k4 ran engine/check_embed.sh against the Cargo build.
The custom host checked seven frames, six alerts, three blocks, two
rate changes, one edit and a masked mark. The isolated C live example
in target/live-host.tt7hrmxe delivered three alerts each on loopback
and a private veth. Its capture includes additional nonmatching traffic.
The CLI, C and C++ hosts passed logger delivery to regular and plugin
destinations and duplicate field error cleanup. Command comparisons
replace the stats publication and last_reload timestamps only after
parsing them and checking their order. Other serialized bytes, including
non-stats timestamps, must match.

engine/check_protocol_plugin.py compared the external altemplate parser
to the native template parser on the same SV input. It substitutes the
registered protocol name in JSON keys and values. The records, order,
alerts on packets 7 and 9 and all other fields agree. The port override,
split and pipelined input, two transaction IDs, exclusions and counters
passed in both single and autofp modes. See engine/INTEGRATIONS.md for
the scope of the new interfaces.

### Clean host and module staging on 2026-12-25

Same revisions and platform as above. target/source.dWdsJP3F passed
bare build, manifest, optimization, library symbol and harness checks.
Bare tests passed 1,949 with one ignored. target/release.oq0p0tzg checked
the staged command and worker libraries, C++ clients and external examples.
target/live-host.dfa_gmbj and target/live-host.cshomlco passed static
and shared live host checks in private user and network namespaces.

The staged target/release.anrc48zx passed multidev.ysplxlfx,
live.wuxzc_ar, affinity.mqt3kw53, socket.hq4vof16 and daemon.bskzy6fn.
nfq.4dwkcqm4 matched decisions, marks and counters but neither engine
delivered the modified datagram in the private namespace. The packet
host test checked the replacement bytes separately. Privileged NFQUEUE
delivery on a deployment host remains unverified.

target/swap.ygv5ebk5 ran the clean build against the release reference
with one warmup and five measured runs per build. Both processed
160,000 packets and produced 20,000 alerts. Reference medians were
848,829 packets/s, 50,568 KiB peak RSS and 30.0 ms for configuration
testing. Rust medians were 646,372 packets/s, 15,204 KiB and 12.4 ms.
This short synthetic offline workload includes startup. It does not
measure sustained live throughput or packet loss.

### Header groups and application limits on 2026-12-25

The pinned builds in target/compare.rvrDNL0z passed the paired 3,070
cases and postchecks, including engine/check_headers.py. This comparison
preserves packet number, signature ID, action, direction, both addresses,
both ports and multiplicity. The input has 35 packets including both IP
families, port zero and both unsigned maximum addresses. The 111 isolated
exit checks include invalid signatures, excessive nesting and used and
unused YAML variables. See target/audit721.json and target/survey.dah69jfw.

Later, target/native740-unit and target/native740-lint passed. The full
inventory is in target/unit.ILGQK7gw. The 280 cases in target/native726.log
include the shared DNP3 and SMB parsers and the MIME changes. The 208
cases in target/pg740.log cover SMTP, SWF, DNP3, LDAP, RDP and PostgreSQL.
The lists overlap. In target/lrun737b.log, engine/check_ldap.py compares
11 single-flow captures including split messages, open requests, timeout,
queue and response limits. It verifies one common flow ID per capture
before dropping only that ID from alert, anomaly and transaction records.
All fields and record order agree for 22 alerts, 12 anomalies and 22 LDAP
records. It separately compares the detected protocol, LDAP TCP transaction
count and parser error count.

### Legacy registrations and protocol configuration on 2026-12-25

On the same Linux x86_64 comparison host, target/compare.S9yasuET
compares 1699232e2e (release without ASAN) with the optimized Cargo
build on rust-rewrite/v1 at SV 4419875ec2. target/paired776.log has
3,070 passes and zero failures or skipped cases on each side with 42
version-specific subtest skips each. engine/check_rule_protocols.py
checks 743 registration and option results, including global and
transport overrides and detector aliases. Compare 965 DNP3 alerts by
packet, transaction, signature, protocol, direction, action and endpoints.
Check each capture has a single alert flow ID before discarding it.

target/survey.rva8x2kh has 3,375 passes, 96 skips and zero failures.
Against target/survey.hv5uvf62, target/audit776.json agrees on main
alert IDs, counts and actions for all 3,375 shared passes. Differences
overlap across delivery (11), alert metadata (5), events (144), fileinfo
metadata (41), protocol (59), traffic (10), anomalies (77) and log
presence (170). The reference ran 11 additional LIBNET cases. Keep
the offline reject checks separate from actual packet injection.

target/unit.Uw9uRrn3 maps all 1,482 Rust registrations, 1,340 by
harness and name and 142 by reviewed moves and adaptations. 419 of
2,834 C registrations have ports. target/alt776-unit has 2,271 Cargo
passes, zero ignored. Clippy passed with warnings denied and
target/python776.log recorded 49 Python passes. target/emb764.log
covers both plugin languages, C and C++ clients, IPv6 compression,
duration parsing and file hash callbacks. The isolated reference
adapter test in target/legacy-check.PawYukMi/test759.log passed 818.

### 2026-12-25 · Transport modes, IP routing and flow options

Same Linux host, release reference 1699232e2e and SV 4419875ec.
target/compare.FgV5qMPX and target/compare.XBDUb8gm each passed all
3,070 selected cases on both engines. There were no case skips and
42 version-specific subtest skips per side. The latter also matched
674 flow declarations and 313 alerts, 338 ip_proto declarations and
172 alerts, and 221 transport and protocol comparisons. See the build
information inside each directory for features and revisions.

The transport checks use 44 captures under five configurations and
an additional DNP3 port check. They compare event counts per flow,
application labels, transaction counts and associated alert details.
They exclude stats, file information, anomalies and event order.
The reference may have no logger after a parser is disabled. These
replays use normal initialization, so fatal startup parity for disabled
loggers remains a separate question. The packet rule checks and their
flow ID substitutions are described in engine/README.md.

target/survey.mkm95dd7 passed 3,375 cases with 96 skips.
target/audit816.json compared all shared passes. The single-mode
stream timeout change resolved the delivery difference for
issue-8835-pcap-log-oversize-segment. Remaining differences by case
are 10 delivery, 5 alert metadata, 59 protocol, 10 traffic, 41 file
metadata, 77 anomaly, 144 event and 170 log presence. These groups
overlap. A passing SV result alone cannot establish EVE parity.

The next flow variable comparison in target/variables823.log passed
508 declarations and 115 ordered alerts with metadata. target/var821.log
passed 100 affected SV cases. target/alt822-unit passed 2,402 Cargo
tests, none ignored. target/alt822-lint and target/python824.log passed
Clippy with warnings denied and 49 Python tests. target/unit.YRK22Z4E
lists 548 ports and 2,286 remaining C registrations, with all 1,482
Rust registrations accounted for.

### 2026-12-25 · Rule compilation and offline dispatch

The same release reference, host and SV checkout as above were used.
target/app831.log matched 951 protocol declarations and 153 alerts.
target/ct848.log matched 344 content declarations, 257 compiled
rules and 63 alerts. target/fp865.log matched 493 fast pattern
declarations, 27 text and JSON reports and 83 alerts. See the packet
rule comparison section of engine/README.md for normalizations.

target/paired867.log passed all 3,070 SV cases per engine. The
subsequent event check found late HTTP logging in four urgent data
cases. TCP windows now use the captured sequence space and the byte
queues use adjusted sequence numbers. target/urg874compare.log matched
all ten urgent replays against the same reference with packet numbers
and counters. target/auto874.log passed all 13 affected cases, including
the large NFS transfers with the shared stream budget. target/mw874.log
compared single and autofp, including Teredo and fragmented tunnels.
target/stats874.log checked stats outputs and 12 worker configurations.
Only counts and workload totals are compared in that matrix. The
per-worker traffic split depends on the flow hash.

target/alt873-unit and target/alt873-lint passed 2,595 tests, none
ignored, and Clippy with warnings denied. target/python874.log passed
49 tests. target/unit.y0XQnrk1 has 735 direct C ports, 2,099 outstanding
and all 1,482 Rust registrations accounted for.

## 2026-12-25 · Shutdown, rule loading and release checks

The Linux x86_64 run used kernel 7.3.9-arch1-1, rustc 1.100.1, GCC
16.2.1, reference 1699232e2e7565f30823dbc2964ce0639dc382a1 and
SV 4419875ec20d86ac1291ff84addab489aa38870a. The release comparison
uses target/reference-release-1699232e2e. Sanitizer follow-up is deferred.
See target/compare.e9HlTS8C and the survey versions.txt for feature data.

The clean staged build target/source.qJMcDuGZ passed bare cargo build,
cargo test and optimization checks with 2,611 tests and none ignored.
The ordering fixture is included in the clean source list. Staged
target/release.4nstidnn passed CLI, static, shared, C++ and plugin
checks. target/emb885.log rechecked the clients and protocol registration.
Private network namespaces passed multi-device capture, affinity, idle
expiry, filter, reload, reopen and shutdown under target/multidev.7c5j4p4s,
target/affinity.hgu9kqyd and target/live.sht35r1d. Static and shared live
clients passed under target/live-host.tm_u7n3o and target/live-host.y2ub28sv.
Queued replay, command clients, daemon PID handling and shutdown passed
under target/socket.1yd8820_ and target/daemon._4hkbm60. NFQUEUE decisions
matched under target/nfq.b871z7zh. Replacement delivery was unavailable
for both engines in this namespace and remains unverified.

In the private swap test the same 160,000 input packets produced 20,000
ordered alerts. One warmup preceded five measured runs per binary.
Rates include startup. Peak RSS is in KiB. These are local measurements
of this stage, with no agreed performance threshold.

| Patterns | C packets/s | Rust packets/s | C RSS | Rust RSS | Output |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 840895 | 636218 | 50900 | 15632 | target/swap.pjppyiw_ |
| 1024 | 790581 | 641748 | 53420 | 17828 | target/swap.sr9y1_uz |

The subsequent parser and TCP changes passed 2,691 Cargo tests and
Clippy with warnings denied under target/alt893-unit and target/alt893-lint.
target/python883.log passed 50 tests. target/paired887.log passed 3,073
SV cases on each build and the extended event comparison. A subsequent
protocol check exposed a premature ACK that prevented TLS inspection.
target/protocol892.log matched all 8,632 complete TLS alerts after the
TCP change. target/dir894b.log matched 333 declarations and 20 ordered
alerts. target/revision893.log matched all 24 rule loading comparisons.

## December 25 · HTTP and SMTP inspection

The Linux reference, SV revision and toolchain are unchanged from the
preceding run. target/paired895.log and target/paired904.log passed
3,073 cases per engine under target/compare.qyvcyn7O and
target/compare.b2KiRpv7. No case skipped or failed. Each engine skipped
42 version-specific subtests. target/survey.wntzvjsz processed 3,471
cases with 3,375 passes and 96 skips. In target/audit904.json the
shared passes still differ in delivery (5 cases), alert metadata (4),
anomaly (77), events (142), file metadata (39), log presence (170),
protocol (57) and traffic (10). Categories overlap.

The next worktree checks passed 505 direction declarations and 29
alerts in target/dir911.log, 160 SMTP and filestore declarations,
1,424 ordered alerts and 12 stored files in target/smcheck914.log,
and 426 SV cases in target/sv914.log. The SMTP checks bind variable
flow IDs to their owning tuples, retain packet and transaction identity
and compare attachment metadata and stored bytes separately. They
cover the file-store enabled and disabled cases on smtp-file-data-01
and bug-3616-smtp. target/http914.log covers HTTP profile, multipart
and trailer tests. target/alt914-unit passed 3,173 tests with no ignored
tests, target/alt914-lint passed with warnings denied and target/python914.log
passed all 50 checks. target/unit.bcA9hAcI maps 1,302 C registrations.
The remaining 1,532 are pending, separate from the legacy Rust tests.

### 2026-12-25 · Session, recipient and rule tests

The paired run in target/compare.SjlPwScv passed 3,073 cases per engine
with 42 version-specific subtest skips on each side. See target/paired914.log
for the postchecks and the comparison directory for build settings.
The subsequent survey target/survey.oljilv4y passed 3,375, skipped 96
and failed none. Against target/survey.hv5uvf62 the audit in target/audit921.json
still shows differences in 5 cases for delivery, 4 for alert file metadata,
77 for anomalies, 142 for event counts, 39 for fileinfo metadata, 170 for
log presence, 57 for protocol and 10 for traffic. These categories overlap.

target/rcpt917.log compares 30 SMTP recipient-limit replays. Both PCRE
loader probes agreed on all declarations in target/pccli918.log and
target/pcp918.log. target/co921.log matched 424 content declarations,
257 compiled rules and 122 alerts. Original payload fixtures cover
negative distance bounds, cursor preservation and retry counts.
target/flow934.log matched 674 flow declarations and 313 alerts, and
123 TCP session declarations and 1,078 alerts. target/sv934.log passed
993 cases. target/alt934-unit passed 3,477 tests, target/alt934-lint
passed with warnings denied and target/python934.log passed 50 tests.
target/unit.mftwzztH accounts for 1,606 of 2,834 C registrations and
all 1,482 original Rust tests, including the 142 renamed or moved tests.

### 2026-12-25 · UDP pressure, exception policies and threshold decisions

The same Linux release reference and SV checkouts as above passed
3,073 cases per build in `target/compare.aUDgg5qO` before this change.
The previous run had one extra zero-time reference shutdown alert on
ruletype-firewall-95. Ten default, ten autofp and four single-worker
replays agreed with Rust. The unchanged comparison then passed.

`target/flowmem957.log` compares six reservation settings, 18 policy
combinations and 100,001 ordered alerts. With hash-size 1, prealloc 0
and memcap 32,768 the 600 packet replay keeps 110 flows and handles
270 packets without a flow. On the full input the defaults give 99,190
flows over time, 2,433 untracked packets and 33,554,248 bytes in both
engines. `target/check957.log` checks 173 declarations, 666 alerts for
inline keywords and 1,820 for external directives including the same
400 blocked packets. See `engine/README.md` for the projections.
`target/alt953-unit` passed 3,554 tests, `target/alt953-lint` is clean,
`target/python957.log` passed 50, and `target/unit.T8SDkc74` leaves
1,154 C registrations. The pressure survey `target/survey.oys4hva5`
passed 3,375 cases with 96 skips. `target/audit946.json` has four
delivery differences, down from five. The four depend on the order of
flows sharing state. Single-worker replays in `target/probe935` matched.

### 2026-12-25 · Packet and stream unit cases

On the same Linux release reference and SV checkout, the flow and
threshold comparison `target/compare.zJmSDEqB` passed 3,073 per side.
`target/survey.wyvoicfx` passed 3,375 with 96 skips. `target/audit957.json`
recorded four delivery, four alert metadata, 77 anomaly, 142 event, 39
file metadata, 170 log presence, 57 protocol and ten traffic differences.
Groups overlap.

After the decoder and reassembly changes, `target/reasm977.log` passed
401 cases. The earlier `target/urg973.log` had three failures on
`tcp-urgp-02-drop-ips`, `tcp-urgp-07-oob-exceed-limit` and
`tcp/issue-8978-urgent-default-oob-limit-ips`. Marking a gap for
a dropped data segment restored HTTP recovery. `target/urg974.log`
passed the same 156 cases. `target/alt977-unit` passed 3,810 with no
ignored tests. `target/alt977-lint` passed with warnings denied.
`target/unit.RUeJiGTw` accounts for 1,932 C registrations and all legacy
Rust registrations. The 902 remaining C cases still need review.

### 2026-12-25 · Reassembly and per-packet diagnostics

The C release at 1699232e2e and SV 4419875ec on the same Linux host
passed the paired set in `target/compare.ZlLvki84` with 6,146 passes.
The independent `target/survey.gdlqzt1s` and `target/survey.lyhvjk3o`
runs passed 3,375 cases each with the same 96 skips. Audit 988 reports
4 delivery, 4 alert metadata, 77 anomaly, 140 event, 38 file metadata,
170 log presence, 57 protocol and 10 traffic differences. These are
overlapping categories. In particular, the packet comparison exposed
an extra failed probe on a 16-byte request after shutdown. The corrected
replay in `target/fin991b-rust` keeps that protocol unknown.

`engine/check_reassembly.py` compares 16 declarations, 18 IDS and IPS
policy runs, and 47 TCP records. It checks ordered alerts, sequence-space
sizes, reasons, verdicts, flow totals, IPS decisions and counters.
For TCP records only the allocator capacity is compared as a bound
instead of an exact value. Each allocation must cover the data and
deferred prefix. All other fields within `stream_tcp` and the packet
counts match. `target/pcap990.log` passed 21 PCAP tests. The unit count
in `target/alt990-unit` is 3,876 with none ignored. The 39 additional
streaming-buffer cases exercise Rust equivalents of the storage and
allocation contracts, without assuming a C tree or C struct layout.

### 2026-12-25 · Session handling and application detection

On Linux with release reference 1699232e2e and SV 4419875ec,
`target/compare.nd3U4a2A` passed 3,073 per side and the strict checks.
`target/survey.8wal2up1` and `target/survey.n6_dx29v` passed 3,375 each,
with 96 skips. Audit 1007 records four delivery, four alert metadata,
77 anomaly, 140 event, 38 file metadata, 170 log presence, 56 protocol
and ten traffic differences. The categories overlap.

`target/placement1011.log` matched the receiver and three worker masks,
priorities, packet and alert counts, and eight stack-size declarations
and starts. `target/stats1011.log` covers twelve worker profiles.
`target/compare.NNWViF6K` exposed a missed reassembly limit after a
change to text protocol detection. Retaining undecided data restored
the event and all 47 traces in `target/reassembly1018.log`. Prefix
retention also required skipping NetBIOS setup before checking SMB.
`target/p1019.log` passed 1,316 after the fix. The independent
`target/survey.orfqdzy6` passed 3,375 with 96 skips. Audit 1019 has
79 anomaly, 59 protocol and 36 file metadata differences. The other
counts are unchanged from audit 1007.

`target/dns1020.log` passed 698 after separating DNS probe allocation
from confirmation. `target/hh1021.log` passed eight HTTP cases after
excluding short prefixes, ACKs over missing data and discarded requests
from the one-direction failure decision. `target/appprot1021.log` matched
ten TCP sessions, 56 method probes and 128 default and reassigned port
probes. The Rust suite passed 4,061 tests in `target/alt1021-unit` with Clippy
clean in `target/alt1021-lint`. The unit inventory is `target/unit.ow4I4Mim`. For
AppLayerProtoDetectTest15 the Rust test checks the 22 actual C
registrations. The reference sets the success flag before comparing
against a stale table that includes unrelated directions and depths.
`target/python1020.log` passed 50 tests.

### 2026-12-25 · Host state, replacement and queued captures

Linux 7.3.9-arch1-1 x86_64, rustc 1.100.1, GCC 16.2.1. Compared
the optimized Cargo development profile to the release C build
`target/reference-release-1699232e2e` without ASAN at
`1699232e2e7565f30823dbc2964ce0639dc382a1` with SV
`4419875ec20d86ac1291ff84addab489aa38870a`. The earlier debug
ASAN issues remain deferred. Paired run `target/compare.kWx7GUyK`
passed 3,073 cases on each side. The comparison includes 96 reputation
rules with 189 alerts, 129 bit declarations with 680 alerts and 241
transport configurations. Host comparisons retain packet timestamps
and directions and check ownership via a unique tuple per flow.
`target/survey.dy1y1c_8` matched the C status for 3,375 passes and 96
skips. `target/audit1030.json` records overlapping case counts of
4 delivery, 4 alert metadata, 78 anomaly, 139 events, 36 file metadata,
170 log presence, 54 protocol and 10 traffic differences.

The following changes passed 1,031 HTTP and inline SV cases and 37
tenant and encapsulation cases. The replacement tests re-inspect the
actual driver verdict and check TCP or UDP checksums before delivery.
`check_tenants.py` matched 24 combinations of direct selection, VLANs,
default policy and run mode. Its six unique source ports identify flows,
and each alert must link to the right flow ID. `check_directory.py`
matched both engines in `target/directory.0ng5wp2x`. Both command
clients passed `check_socket.py` against Rust in `target/socket.9spy2agq`.

Run `python3 -B engine/check_queue.py target/reference-release-1699232e2e/src/suricata target/debug/suricata`
where Unix sockets work. `target/queue.bhvvsohx` matched two finite
jobs including tenant ownership, deletion and retention. Rust also
interrupted a continuous directory job and processed the next tenant.
The non-ASAN C engine failed with SIGSEGV during reset on the interrupted
job in `target/queue.y6it7yd0/0/log`. The interrupt sequence remains
a Rust-only regression. All file removal tests use temporary copies.
`target/alt1034-unit` passed 4,201 tests and Clippy passed with warnings
denied. `target/python1034.log` passed 50 harness tests.

### 2026-12-25 · Reassembly, configuration and transfer records

With the reference and SV revisions in PLAN.md, `target/compare.V28icJgP`
passed 3,073 cases per build. The HTTP/1 file group compared 2,329
records in 502 tests. The paired probes matched 57 metadata declarations
and 3,780 alerts, 28 tag declarations and 64 tagged packets, 32
base64_decode declarations and 46 alerts, 12 worker configurations,
96 FTP control records, 33 host policy configurations and 52 UDP
payloads. The fragment probe checks the bytes after reassembly in both
single and autofp, including a BSD tie following a trim.

`target/survey.zd06_c0l` exposed a missed dotted variable override.
After fixing this and porting the YAML reader, `target/ycli1048c.log`
matched 46 CLI statuses and 140 lines of ordered dumps. The comparison
excludes reference Info, Notice and Warning lines. `target/fch1048c.log`
matched 32 FTP data records with explicit parent and flow checks.
`target/alt1048c-unit` passed 4,443 tests, Clippy passed with warnings
denied and `target/python1048.log` passed 52 harness tests.

`target/survey.z92o_l42` passed 3,375, skipped 96 and failed zero.
Compare with the same 3,375 reference passes in `target/survey.hv5uvf62`.
`target/audit1048.json` reports case counts by overlapping category.
There are 170 log-presence, 77 event-count, 23 fileinfo metadata, 16
protocol, 16 anomaly, 11 traffic, four delivery and one alert metadata
differences. An empty FTP transfer in a shared SIP capture accounted
for 13 resolved cases in each of four categories. The audit covers more
than the paired event assertions.

### 2026-12-25 · Startup and named tables

On the same Linux x86-64 host, base 1699232e2e and SV 4419875ec,
`target/paired1055.log` and `target/compare.d1OJm7dq` show 3,073 passes
on each release comparison side, zero whole-case skips and zero failures.
The new diagnostics check omits the reference revision and date in the
banner, the reader thread name on the final capture report and separate
flow-manager and recycler thread counts. Those duties run on Rust
workers. It compares the file and inspection totals at Info level and
excludes other verbose initialization steps. Notice, Warning and Error
are checked in order. The case list includes invalid configuration and
rule failures. No sanitizer claim is made.

`target/survey.6bb_gztt` and `target/survey.hv5uvf62` each passed 3,375
and skipped 96. The overlapping differences in `target/audit1055.json`
are 11 main log presence, 77 event counts, 23 fileinfo metadata, 16
protocol, 16 anomaly, eight flow traffic, four delivery and one alert
metadata. A subsequent run in `target/boot1057-rust` matched the 11 log
presence outcomes. `target/options1057.log` passed 144 cases and
`target/meta1058.log` passed 332. `target/apps1060.log` passed 393.
The extended FTP comparison uses acknowledged data. With unacknowledged
data at EOF, repeated C runs differed on whether a transaction alerted.

### 2026-12-25 · Protocol inference, logging and header buffers

The release reference and native engine passed the paired suite in
target/compare.5P7FF8us. check_packet_buffers matched 441 declarations
and 36 alerts. check_inferred_protocol matched 189 declarations and 156
alerts. check_app_protocol matched 951 declarations and 153 alerts.
check_logging_environment matched 54 combinations. check_recipients
matched the 30 envelope replays, removing only the SMTP debug source
location. Environment comparisons omit revision stamps and native debug
locations. At Info level compare the rule and threshold totals, excluding
internal initialization traces. Lua script locations use the real script
stack. A malformed output filter aborted the non-ASAN C release in an
isolated configuration test. Only the native diagnostic is tested for
that input.

The full survey in target/survey.m1ju66gt matched the pass/skip sets of
target/survey.hv5uvf62. target/audit1069.json has no missing or extra EVE
logs, with differences on eight traffic summaries, sixteen protocol
summaries, four delivery sets, sixteen anomaly sets, 23 file metadata
sets, one alert metadata set and 77 event sets. Categories overlap.
This is not record-level parity yet.

### Resource settings and plugin tests on 2026-12-25

At the same source revisions and non-ASAN release reference,
target/compare.hxW2FRvR passed all 3,073 cases per build and follow-ups.
target/survey.qnlwb06o matched the 3,375 passes and 96 skips in
target/survey.hv5uvf62. target/audit1081.json repeated the outstanding
differences in target/audit1069.json. Passing the SV checks alone does
not establish equal output records.

Separate paired checks matched 12 core limit settings and diagnostics,
16 Ethernet history replays, 24 regular log configurations with idle
rotation and flush checks, and 37 detection settings with 248 alerts.
The migrated packet keyword module matched 1,600 ordered packet
decisions. target/kw.DqvF5Gj7 also checked a rejected and an accepted
tenant reload, VLAN selection and separate logger and destination counts
for each queued job. The keyword checks target the new API only.

## Independent Cargo build and deployment on 2026-12-25

The platform, source and SV revisions above are unchanged. The separate
optimized reference is target/reference-release-1699232e2e. The recorded
unit inventory uses that revision with DEBUG, UNITTESTS and the features
in engine/legacy/registrations.tsv. The inventory check reads the
previously generated lists without executing the sanitizer build.

engine/check_build.sh created target/source.BQa94ReD. Both bare Cargo
commands passed with no src/ application, Makefiles, configure, config.status
or legacy Rust manifest templates. The manifest check found optimized
builds of all four binaries. All 4,757 listed tests passed and the
embedding library exported the expected symbols. The 2,834 C registrations
include one duplicate name. Of the 1,482 Rust cases, 1,340 have identical
harness and case names, and 142 have explicit migrations. A separate run
of 818 original adapter tests also passed.

target/release.ib51wcqz passed staging, archival, CLI and migrated plugin
checks and shared, static and C++ clients. The private network checks
used that staged release and the optimized C engine.

| Check | Evidence |
| --- | --- |
| Multiple interfaces, pcap and AF_PACKET | target/multidev.jbg1x2iz |
| Reload, rollback, reopen and shutdown | target/live.rblwmcga |
| Worker affinity, periodic stats, expiry and control | target/affinity.3y1c3dmb |
| Inline NFQUEUE decisions | target/nfq.vu_yjg5x |
| Queued replay, both control clients and ruleset changes | target/socket.pbc2y24j |
| Detached process and PID overrides | target/daemon._5x4qjoq |
| Static and shared live host capture | target/live-host.boozb81m and target/live-host.bmkl942c |

The namespace cannot deliver NFQUEUE payload replacement with either
engine. The host service and network were left untouched. Loading a
kernel eBPF program has not been verified. The four reference objects
were opened without attaching them. These deployment checks precede
the later flow orientation, timeout and HTTP diagnostic changes.

### Protocol inventories and delivery on 2026-12-25

Same host, base and SV revisions as above. The release reference in
target/reference-release-1699232e2e used the non-ASAN build. The optimized
Cargo build in target/frames ran the focused checks.

- target/inv-1122.nvnGcoxv and target/checkinv1122.log cover 24 list
  comparisons, 401 loadable declarations and 431 keyword definitions.
  Run mode coverage is still a subset, 25 of 61 reference lines.
- target/survey.n_n42xi5 and target/audit1119.json recorded 3,375 shared
  passes and 96 skips. No traffic or signature differences remained.
  Outside the assertions the audit flagged event counts in 72 cases,
  file metadata in 23, protocol and anomaly data in 12 each, delivery
  in four and alert metadata in one.
- target/hp1124.log matched 2,712 ordered hook alerts in 58 replays.
  target/fp1124.log checked 19 frame replays, including the DCE/RPC
  transaction records interleaved with alerts and frames. The earlier
  comparison in target/compare.gZ6k3taP passed both sets of SV assertions
  but caught DCE/RPC transaction logging ahead of frame alerts.
- target/st1124.log passed 595 related SV cases. The remaining audit
  differences need independent follow-up. target/unit.4junxpkm confirmed
  4,766 registered tests passed, including all legacy migrations. Strict
  Clippy and 55 Python tests also passed.

### 2026-12-25 · Directional hooks, SMTP and packet limits

Using the same Linux release reference and SV revisions as above,
target/paired1130.log and target/compare.90Z9zQEE passed 3,073 SV
cases per build and all follow-up comparisons. The earlier run in
target/compare.6ghQMtVA caught a second transport check on HTTP
candidates selected by the shared port group. The replay now matches
all 505 direction declarations and 29 alerts. The repeated full survey
in target/survey.84i0u0gc and target/audit1130.json had the same
differences and skips as target/audit1119.json.

The subsequent target/hp1136.log passed 12,019 alerts on 183 replays
across the 36 advertised protocols. This includes 6,039 SMTP alerts in
52 replays of 48 unmodified SV captures. Check the README for timeout
ordering and timestamp handling. target/unit.fic3z47u verified all
4,773 Cargo tests, including the legacy migrations. Strict Clippy and
55 Python tests also passed. These checks use the optimized local build,
separate from the earlier clean deployment.

### 2026-12-25 · Linux startup, queue ownership and capture

The same Linux reference and SV revisions apply. target/paired1136.log
and target/compare.9Ao8JTX1 recorded 3,073 cases per build and all later
checks passed. target/compare.CErubm83 repeated the paired passes, then
found an intermittent smtp-errors timer difference. In 36 reference
replays in target/hookrepeat.mlwu9cap, all 2,340 alert bodies and the wire
sequence agreed. Eight alerts in four runs used an asynchronous timeout
without a capture index. An additional 48 runs with long timeouts in
target/hookrepeat.r2utr2_m matched the complete 65 records. See the README
for the comparison rules. target/hp1157.log matched 12,084 alerts over
184 replays. target/survey.v3tw5tn1 passed 3,375 with 96 skips and the
audit1150.json differences were unchanged from audit1136.json.

- target/checkinv1144.log matched the complete 61-line run mode list,
  per-build support labels, 401 declarations and 431 keywords.
  target/cli1150.log covers queue ranges, repeated -q, mixed -i and
  --af-packet, explicit and missing interfaces and configuration dumps.
- target/live.0cdwjsrb passed all eight live configurations per build,
  including automatic control socket activation and service readiness.
  target/install1156.log verified the relocated CLI and client with
  an installed classification, implicit YAML and two readiness addresses.
- target/nfq.9kqj4dl2 matched single and multiple queues, ordered workers,
  autofp, incomplete batches, repeat and route marks in private namespaces.
  Both builds still skipped replacement delivery. target/xdp.czugwovu
  reached UMEM creation on loopback and veth. The 16 MiB region exceeded
  the 8 MiB locked-memory limit. Both returned ENOBUFS. The libxdp ring
  unit test ran in memory. Live AF_XDP packet delivery remains unverified.
- target/land1156.log matched four process-limit and six Landlock access
  configurations and preserved an existing external dataset across save.
  target/unit.j79hsa08 reconciled all 4,785 Cargo tests. The previous
  registry check covered 4,784 before the Landlock configuration test.

### 2026-12-25 · Installation, replay and transaction decisions

The Linux x86_64 comparison used 7.3.9-arch1-1, rustc 1.100.1, GCC 16.2.1,
Suricata 1699232e2e7565f30823dbc2964ce0639dc382a1 built in release mode
without ASAN and SV 4419875ec20d86ac1291ff84addab489aa38870a. Build options
are in target/compare.EBDnnhnZ/build-info.txt. These are local run names.

- target/paired1157.log passed 3,073 cases on each build and the follow-up
  checks. target/survey.5zdlytkc passed 3,375 with 96 skips and zero
  failures. target/audit1157.json tracks extra event differences outside
  the assertions. A passing SV verdict alone cannot establish equivalence.
- target/source.mprKyD49 built four optimized binaries and ran 4,785 tests.
  The adapter suite passed 818 tests in target/legacy-check.PawYukMi.
  target/noxdp1157-check compiled all targets without libxdp.
  target/release.yoz_dv9j passed relocation, archive, plugin and static
  and shared library checks. Both linked live examples passed. Private
  capture, multiple interfaces, placement, queues, socket and daemon
  checks passed within the platform limits above.
- target/swap.5pu0jxjp replayed 160,000 packets over 200 flows with 20,000
  matching ordered alerts. Five-run median rates were 843,956 packets/s
  for C and 388,352 for Rust. Peak RSS was 50,716 and 16,472 KiB. Startup
  was 29.854 and 12.153 ms respectively. With 1,024 patterns the rates
  were 798,417 and 383,642 packets/s and peak RSS was 53,316 and 18,500
  KiB in target/swap.64tuilst. These measurements predate the datagram,
  timestamp and writer changes. They do not establish a throughput target.
- The Cargo version floor follows the locked dependencies. Rust 1.85
  rejected the graph in target/msrv1158.log. Rust 1.89 passed 4,785 tests
  in target/msrv89-test.log. Sphinx built HTML and man pages in
  target/doc1158. All 400 keyword links and 399 rule examples passed with
  the native binary after repairing seven examples that also failed in C.
- target/transaction-actions.fp0f379g compared 48 DNS and SSH cases and
  233 records. target/nfq.yuoeszcq verified two separate inline policies
  with both binaries, each accepting two datagrams and blocking one.
  target/unit.9el0r14d reconciled 4,788 tests including the timestamp cases.
  target/alt1168-lint passed strict Clippy.

### 2026-12-25 · Capture policy, host state, SMB and staged SV

Same reference, SV checkout and host as the preceding Linux run. The
implementation changes are uncommitted in rust-rewrite/v1. Recorded runs
use the release reference in target/reference-release-1699232e2e. Each
survey stores its revisions, platform and build information in versions.txt.

- target/capture-diagnostics.zvxo7msg compared 16 directory, host-mode
  and checksum cases. The sample includes valid and invalid TCP packets
  at the automatic checksum decision boundary. target/pass-logs.ktqxfvds
  covered 34 pass decisions on 15 captures. All 11 reject SV cases passed.
  The reassembly policy check also covers exception pass-flow handling.
- target/host-limits.ymmvcuhg covered 25 host and IP-pair configurations.
  The budgets charge the reference x86-64 layout and independently recycle
  old entries. target/pcap-ring.ujik1c6r checked 30 restarts including
  numeric collision suffixes, LZ4, file replacement and directory input.
- target/smb-tx.i4seu0s6 compared 14 SMB configurations including explicit
  and absent detection ports, long timeouts and RPC stub caps. It matched
  15,156 transactions, 284 file events, 269 anomalies and 57 flows. The
  default timer comparison checks event time against the corresponding
  flow, excluding the timer packet number and absolute time across builds.
  The long timeout comparison retains both. The large single-flow replay
  now matches 2,251 SMB1 records and 37 file events.
- target/compare.YD6mN9Uj passed 3,073 SV cases per build. In the additional
  hostbits checker the C reference changed two IP-pair decisions in autofp.
  target/hosts1204.log repeats that fixture against the C single-worker
  result. Both binaries matched in 15 of 15 single-worker runs. Rust
  matched in all 60 autofp runs. C matched in 58, differing on packet 5
  once and packets 2 and 6 once. Keep the strict paired check. A dedicated
  test now fixes the expected deadline at exactly 2.400000 seconds after
  a first set at 0.400000 seconds and a second set at 1.200000 seconds.
- target/survey.wo_sahwz passed 3,375 cases and skipped 96.
  target/audit1195.json records 15 cases with event differences, including
  six anomaly and nine protocol cases. Four cases differ in delivery,
  19 in file metadata and one in alert metadata. There are no remaining
  signature or traffic differences in this comparison. Groups may overlap.
  Staging the Cargo binary and the SV source probes separately in
  target/survey.lhh4xhwd gives exactly the same 3,471 case dispositions.
  Strict mode fails unaccounted, deferred and failed cases.
- target/alt1200-unit passed 4,799 tests. target/alt1200-lint passed
  strict Clippy. target/python1201.log passed 60 runner tests. The separate
  documented Lua registration test passed in target/dig1201-unit. Three
  independent loopback namespaces in target/isolated1201.log exercised
  live capture, affinity and NFQUEUE without a reference binary. Inline
  replacement delivery still needs the previously noted kernel support.
- On this Linux host the x86_64-pc-windows-gnu target linked the four
  executables and the workspace test binaries against Npcap SDK 1.06
  Lib/x64/wpcap.lib. See target/winlink1198.log and target/wintest1200.log.
  No Windows runtime result is implied. The default static musl target
  type-checked with warnings about omitted shared libraries. It does
  not establish full embedding or shared-plugin support.

### 2026-12-25 · Wire decisions, application statistics and shipped files

The comparison remains on Linux 7.3.9-arch1-1 x86_64 with Rust 1.100.1,
Suricata 1699232e2e7565f30823dbc2964ce0639dc382a1 and SV
4419875ec20d86ac1291ff84addab489aa38870a. Use the release reference in
target/reference-release-1699232e2e. See target/compare.gAXWKVUq/build-info.txt
and target/survey.ld5e7x0q/versions.txt for both feature reports. This is
the uncommitted rust-rewrite/v1 tree. ASAN checks remain deferred.

- target/compare.90Z9zQEE passed 3,073 cases per engine and the follow-up
  checks. The 510 firewall cases now compare ordered protocol, file and
  stream records, including timestamps, delivery packets and flow identity.
  Region capacity can differ but must cover consecutive and deferred data.
  Reused flow IDs require a unique packet and corresponding flow. The
  comparator rejects ambiguous associations. target/r1209.log checked
  16 reassembly declarations, 18 policies and 47 TCP traces.
- target/shipped1229.log matched the 473 active rules in all 33 distribution
  files with the optional parsers enabled, plus 36 CLI and YAML rule-loading
  cases. Both staged and installed copies are checked. target/evt1237.log
  matched 185 ordered records (including 101 file records), 23 flows,
  application statistics and five decoder threshold modes. The new tests
  include MIME bounds, SIP, malformed datagrams, FTP names and ENIP
  transaction limits. target/legacy-check.PawYukMi/test1227.log passed
  818 legacy adapter tests.
- Registration, detection-only modes and transport-specific counters now
  follow the configured parsers. TCP accounts for reversed probes,
  incomplete peer detection, failed upgrades, parser failures and stream
  gaps. A dropped transaction may still have a visible ID. An aborted
  parser delivery need not advance the cumulative transaction counter.
  SMB closes unanswered pipe calls at the server reassembly depth, including
  when a filestore match reapplies the configured TCP depth. Enabling SMB
  EVE for filestore-filecontainer-smb produced 2,183 transactions and 37
  file records on each build in target/cmds.0beNLv4k.
- All 3,375 shared passes and 96 skips matched between the C survey in
  target/survey.hv5uvf62 and the staged Rust run in target/survey.ld5e7x0q.
  target/audit1246.json compared 2,399 application counter trees without
  excluding zero counters or normalizing any values. No differences in
  those trees, signature outcomes or traffic counts. Ten cases differed
  in event counts, six in anomalies, four in protocols, 16 in file metadata,
  one in alert file metadata and four in delivery. Groups overlap.
  target/f1248.log retested 343 cases after the FTP, SMTP, SSLv2 and
  CONNECT changes. Three protocol and two anomaly differences cleared.
- target/compare.gAXWKVUq passed the 3,073 paired SV cases per build.
  The additional comparison found ten TLS connection state changes from
  tracking encrypted streams past the last inspected record. An uninspected
  wire edge must not constrain the peer's ACK. target/exchange1249.log
  retested all ten exchange cases against the same C run. All matched.
- target/ftp-workers.8_49mkjj repeated sip-request-line. The mixed SIP
  capture includes a PASV transfer immediately closed without file data
  after a 550 RETR reply. Depending on which connection is expired first,
  C may classify that flow or retire the control session's expectation.
  C counted one ftp_data and one failed_tcp in 4/6 single and 11/20
  autofp runs. The other runs counted neither. Rust consistently counted
  both. The paired comparison admits the alternate C result only for the
  same empty connection with the same endpoints, times, packet counts,
  bytes and flags, the same negotiation and failure, and matching
  directional labels and counters in a second C log. All other counters
  must match directly. target/app1250.log matched 2,208 paired logs with
  three such cross-checks. The survey audit still reports raw differences.
- target/alt1248-unit passed 4,811 Rust tests and target/alt1248-lint
  passed Clippy with warnings denied. target/python1250.log passed 64
  Python tests. Debian 13 i686 passed 4,807 tests in target/ial1247.log
  before the last three Rust tests were added. See [CI.md](CI.md) for
  the job mapping. Local container results do not certify hosted runners.

### 2026-12-25 · TCP probe boundaries, ranged files and local log consumers

The platform and source revisions are unchanged from the header. The
release reference remains the non-ASAN build. target/paired1250.log in
target/compare.75e0H1ki passed 3,073 SV tests per binary, 2,208 paired
application counter trees and the follow-up checks. These measurements
predate the range and socket work. The later comparisons use the same
references. The priority is still to finish the port before sanitizer
follow-up.

- On POSIX, survey.py --strict now stages etc/schema.json and requires
  active validation. Do not treat earlier Rust surveys missing the schema
  as schema passes. target/survey.ekd78h2k (development checks) and
  target/survey.gchanrdn (optimized build, before the unified range table)
  each passed 3,375 cases and skipped 96. Against target/survey.hv5uvf62,
  target/audit1274.json matched the 2,399 final application counter trees,
  all signature, protocol, traffic, anomaly and file metadata projections.
  The remaining event count difference was verbose engine records in
  datasets-absolute-allowed. The audit counts Config and Perf messages
  about differing worker, allocator and internal initialization details.
- target/delivery.5t22xo01 ran datasets-pcrexform, datasets-lua-01,
  subslice-01 and detection_filter-ids-by-flow-vs-by-src with the same
  inputs and configuration for both engines. The one-worker runs matched
  the alert signatures, packet, endpoints, transaction, direction and
  attached file sizes and states. Ten autofp repeats produced 2, 10, 5
  and 3 distinct C assignments respectively. Rust produced one assignment
  each. Exact C and Rust assignments overlapped except for the 43 Lua
  alerts, where all ten C runs differed from one another. The alert
  metadata difference in subslice was the association with the connection
  closing the range. Keep the raw multi-worker differences visible.
- check_detection_sessions.py adds 504 one-sided TCP captures across
  default and reassigned ports. Compare directed endpoints, packet counts,
  application labels and the full application flow counter map. A missing
  inverse probe, response-only parser and acknowledged reset prefix have
  different outcomes. target/fr1269.log passed all 20 focused cases,
  including both accepted server reset variants. The later TLS checks
  exercise both SSLv2 record lengths and repeated record diagnostics.
- target/so1273.log verified 12 local Unix output cases. Compare fast text,
  EVE order, packet numbers and flow relationships, and stats snapshots.
  Confirm one datagram per record and compare local EVE with a regular
  file from the same run. Missing and replaced receivers, and rejected
  threaded socket configurations are covered. No system listener or
  external collector is used. target/el1272.log and target/le1271.log
  passed 54 engine logging cases and 54 environment combinations.
- The Rust test YAML now sets the global stats defaults used by the C
  distribution. This keeps the legacy stats.log warning restricted to
  legacy configurations. target/et1276.log verified both ET Open warnings.
  target/paired1276.log passed 6,146 SV invocations and the 2,208 paired
  application counter checks. A later modbus cap-3 hook differed at alert
  86 in packet number and timestamp. target/hook1276re.log passed the
  complete hook suite. In target/hookmod.4r5_wazn, all 25 runs per engine
  reported 89 alerts and the same shutdown cursor at packet 99.
- target/rh1282.log passed 12 HTTP range inspection scenarios, 192 file
  and sidecar comparisons and a 90,112-byte HTTP/2 object. Single mode
  compares complete file metadata, IDs, signature IDs, delivery packets,
  directions and flow bindings. With autofp, verify the closing flow and
  packet locally, then compare the complete bytes and stable attributes.
  Ignore independently allocated storage IDs and the closing transaction
  across workers. Missing objects, sidecars or broken IDs still fail.
  target/fr1279.log passed 1,107 HTTP, file and Lua cases. target/alt1282-unit
  passed 4,819 Rust tests. Strict Clippy and 65 Python tests also passed.

### 2026-12-25 · Worker ownership and Ethernet forwarding

- target/compare.NzaEZqom and target/paired1282.log completed the paired
  run, including 3,073 cases per engine and 2,208 default counter checks.
  target/survey.1llbu405 and target/audit1282.json agreed with the
  3,375 passing cases, 96 skips and 2,399 application counters in the
  release survey. After changing TCP worker selection the same comparisons
  held in target/survey.388e7ero and target/audit1286.json. The four
  delivery differences, one alert metadata difference and verbose
  dataset startup logs were unchanged.
- target/fw1286.log checked 30 threaded FTP runs and 128 HTTP flows
  between one address pair. Compare all events per flow, preserve
  order within each flow, map IDs to endpoints and bind transfers to
  the logged parent. Check the shutdown clock against observed flow starts
  and ends. Both directions must use one writer per flow. Use single-mode
  C as the reference for complete transfers. C autofp can deliver data
  before the control ACK. Across three C autofp samples of each active and
  passive upload and download, the transfer record count ranged from
  zero to two. Single mode reported three in each case. target/st1286.log
  checked 12 reader configurations. target/hr1286.log repeated all
  multi-flow range inspections and storage checks.
- target/paired1286.log completed all paired SV and application counters.
  A subsequent Modbus hook check again differed at alert 86 in pcap_cnt
  and timestamp. target/hookmod.bqaiodj_ preserved 176 C runs and 54
  native runs with packet-alert-max=3. All 54 native and 168 reference
  runs delivered the four timeout alerts at packet 99. Eight reference
  runs expired the connection with no packet index. Only their position
  among wire alerts, timestamp and lack of a packet number changed.
  engine/check_hooks.py now requires an identical reference execution
  in that situation and also checks expiry-at-eof.
- target/packet-copy.wxhg8sm3 matched both directions for workers with
  one and two threads per interface and autofp with one reader per
  interface. Two internal veth pairs join two private network namespaces.
  Disable UDP TX offload on the disposable endpoints so completed wire
  checksums reach both receivers. Each tap run forwarded all four packets.
  Each IPS run accepted two and blocked two by signature, preserving one
  flow for the allowed request and reply. Check observed datagrams, input
  interfaces, action, flow associations, directional counts, bytes, full
  application and IPS counters, kernel counts, send errors and loss.
  The Rust worker path holds the original frame across dispatch. libpcap
  selects ring layout and provides the already bound peer descriptor.
  Pair setup requires reciprocal devices and equal thread counts.
  Mixed IPS and tap/IDS configurations are rejected, even when the
  reference falls back to IDS. Device loss and recovery, physical NIC
  offloads and line-rate behavior need separate validation.

```sh
export PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net python3 -B engine/check_packet_copy.py \
    target/reference-release-1699232e2e/src/suricata target/frames/debug/suricata
```

The optional reference can be omitted in CI. With no arguments the script
runs the native checks against SURICATA_BIN_DIR or target/debug.
target/alt1291-unit passed 4,823 tests and target/alt1291-lint passed
strict Clippy. target/python1293.log passed 66 Python tests.

### Operator options and memory budgets, December 25

Same Linux x86-64 release reference 1699232e2e and SV 4419875ec.
The reference was built without ASAN. The worktree remains uncommitted.

- target/compare.CwvE7lYr and target/paired1301.log completed 3,073 cases on
  each build and all paired helpers. The inventory records 83 option forms
  and 629 stock configuration nodes. All 789 parsing cases, 10 closed-pipe
  reports, 16 ordered dumps and seven effective file and filter selections
  passed. target/packet-copy.7yywivq9 repeated all six tap and IPS cases.
- target/clicity.HugZydl0 adds 32 rule and threshold startup cases and two
  replays that require one valid signature to fire and two rejected rules
  to be counted. The reference permits a later override of fatal validation.
  It skips threshold validation without any signature files. A missing
  threshold file produces a warning, even during configuration testing.
- target/settings1306b.log passed 65 settings and 25 ordered replays with
  threshold counters. The reference charges 64 bytes per hash row and 168
  bytes per threshold record on this build. At 256 rows and 1,000 reserved
  trackers the minimum is 184,384 bytes. A distinct-port bitmap fits at
  192,576. The checks exercise both sides of these boundaries and the
  256-entry cache limit. With a 200-source workload and space for two
  bitmaps, both engines counted 198 failed bitmap allocations.
- target/survey.5t0mdy1h and target/audit1305.json passed the same 3,375
  cases and skipped the same 96 as target/survey.hv5uvf62. The application
  trees matched in 2,399 logs. Four delivery differences, one associated
  alert metadata difference and one diagnostic log difference remain as
  described above. The workspace passed 4,832 Rust tests and strict Clippy.

The coverage table describes where to check a setting. Full equivalence
remains open for deployment-specific options, including active reject
transmission, host-specific features and unsupported output combinations.
Under heavy threshold pressure the reference may discard a tracker in a
different order. Memory charges reflect the paired 64-bit Linux layout.
The memory accounting constants on 32-bit targets need separate validation.

### 2026-12-25 · Resource limits, field coverage and flow performance

Same Linux host, release reference 1699232e2e and SV 4419875ec as above.
The local branch is rust-rewrite/v1. No ASAN run is counted here.

- target/compare.612PaoJW passed 3,073 cases on each side and all 2,208
  paired application counter checks. target/frr1309.log covers 10 startup
  cases, 72 fragment pool replays and six timed lookups. target/xff1311.log
  covers 72 EVE and stored HTTP file comparisons. The settings checks
  matched 65 startup cases and 31 replays. configuration-cases.tsv
  records 629 template nodes. Of 378 leaf paths, 311 have runtime pointers,
  59 are inactive in this build, seven are partial and one is metadata.
- The inventory covers 36 application protocols, 401 loadable frame and
  hook declarations, 431 keyword definitions and 61 runmode lines.
  target/inv1318.t9MFAFbp checked the standalone engine. Set preserve_order
  directly on its serde_json dependency. Relying on suricatasc to enable it
  changed field order in a package-only build.
- target/survey.kiekbsfr and target/audit1315.json passed 3,375 shared
  cases, skipped the same 96 and matched all 2,399 app_layer trees.
  target/records1319.json is the first whole-record diagnostic. Of 1,263,914
  reference and 1,263,826 Rust non-stats records, 339 cases had content
  differences. Seven additional cases differed in ID relationships and
  81 in order within an ID. This broader check includes diagnostic logs,
  capture times and paths. It requires follow-up even when SV passes.
- target/ptime1318.log timed nine alternating runs after warmup on CPU 10
  with the 160,000 packet service workload. The Rust baseline median was
  309.3 ms and the updated build took 246.3 ms. This isolates the flow
  admission, expiry and EVE changes. Use check_swap.py for a staged C and
  Rust comparison. It reports launch to first complete alert as observed
  by a reader polling at 0.5 ms intervals, configuration test time,
  peak RSS, throughput and offline packet loss. Compare every alert in
  order and each final flow by its ID in order of first alert. IDs are
  local to a run. Shutdown order among different flows may vary.

## Session limits, EVE delivery and native boundaries

The host, compiler, source revisions and release reference at the top of
this document apply. Local working copies include uncommitted changes.
The reference uses release optimization without ASAN. ASAN work is
deferred until after the port.

- target/paired1350.log and target/compare.ja2Uz3vQ record 3,073 passes
  per build and all 2,208 application counter trees equal. This includes
  the 11 offline rejects. The protocol checker compared 743 declarations
  and 965 DNP3 alert deliveries. Flow alert state now reflects DNP3
  transaction hits, with independent per-direction alert limits.
- target/eptest1359.log matched 259 replay pairs and 56 startup rejections.
  Added per-worker TCP stream reserves, shared cap accounting, session
  failure policy and inherited midstream actions. A disallowed pickup
  does not install TCP flags, state or reassembly regions. With pickup
  enabled the reference registers the pass-flow midstream counter even
  when the master policy supplies another action. The 32-bit slot charges
  still need a runtime reference check on corresponding C targets.
- The defrag limit checker keeps all 72 ordinary replays and six timed
  lookups. In two timed cases the reference's final tracker count can
  reflect whether the last retirement was included before shutdown.
  In 32 runs each, 28 included it and four did not. Rust consistently
  includes it. Check that exact range only in those cases.
- target/source.eFu7hPAz built without the historical engine, configure,
  Autotools or generated Rust manifests. The optimized bare build and
  4,846 tests passed. Cargo reported 412 project inputs and 149,513 Rust
  source lines. The AF_XDP adapter and header accounted for 150 lines
  and its C test 57 more. That gives 99.86% Rust with test code included.
  target/release._psq9tns passed staging, plugin cleanup and the shared,
  static and C++ client tests. Production HTP now forbids unsafe code.
- target/survey.7ak8ddpl passed the shared cases. target/audit1356.json
  matched all 2,399 final application counter trees. target/records1356.json
  reports 291 cases with record differences, one with ID associations,
  three with within-flow order, four with order on reused IDs and eight
  with linked-flow order. target/survey.ithgy575 repeated the C release.
  target/crepeat1359.json records 162 C-to-C differences including 151
  cases also flagged against Rust. Overlap alone does not establish that
  a Rust difference is benign. Keep comparing the changed fields.
- Subsequent focused runs passed 236 NFS, SMB and policy cases, 929
  HTTP/TLS and related cases, 141 mail cases and 225 HTTP/2 and firewall
  cases. These exercise transaction order, paths from HTP, TLS over
  HTTP CONNECT, URLs extracted from decoded attachments and inspection
  of request headers before response data arrives at shutdown.

## Packet delivery and event comparison on 2026-12-26

Source, SV, Linux and toolchain are as above. This comparison uses the
non-ASAN C release. Keep the sanitizer checks separate for follow-up.
Where the configured reference prefix is absent, provide the original
classification.config and reference.config at that prefix inside a private
mount namespace. This leaves the operator files and the host unchanged.

- target/survey.49vjem67 passed 3,375 cases and skipped 96. Compared
  with target/survey.hv5uvf62, target/audit1386.json matched all 2,399
  final application counter trees. target/records1386.json flagged 188
  content differences, one association, four shared-ID order differences
  and eight linked-flow order differences. No other within-flow order
  differences were isolated. Of the 201 flagged cases, 54 had no flag
  in the repeated reference run. This comparison retains every timestamp.
- Changes include request and response EOF order, HTTP/2 frame selectors,
  file closure at HTTP limits, stream alert payloads and packet metadata,
  LDAP and IMAP gap handling, TLS stream diagnostics, frame delivery and
  SMB transaction lifetime. The replay clock now accounts for untracked
  traffic assigned across worker queues. A separate SMB comparison
  (target/smb1392.log) checked 14 cases, 15,156 SMB records, 269 anomalies,
  284 file records and 57 flows.
- target/ord1394.log passed 231 focused cases after the SYN/ACK and TLS
  changes. Rechecking threshold-rule-flow-backoff removed six spurious
  encrypted handshake diagnostics. Logging packet indices and timeout
  reasons in that case still differ. Use separate output trees for SV
  cases with identical basenames. The full survey does this automatically.

### File delivery and repeat comparisons, 2026-12-26

Same reference 1699232e2e7565f30823dbc2964ce0639dc382a1, release
without ASAN, SV 4419875ec20d86ac1291ff84addab489aa38870a, Linux
7.3.9-arch1-1 x86_64, Rust 1.100.1 and GCC 16.2.1. Use the installed
reference data or mount its configuration, classification and reference
files privately for the paired checks. The absolute-path survey uses
an isolated /tmp and disabled networking.

* Against C target/survey.hv5uvf62, target/survey.bu797zs_ passed 3,375
  and skipped 96 with all 2,399 application counter trees matching.
  target/records1398.json flagged 177 cases. Of 1,263,914 C and
  1,263,826 Rust non-stats records, the count difference came from
  dataset diagnostics. Changes include TLS 1.3 early data, the first
  response file on a retransmission, HTTP EOF direction after a reset
  and escaping raw HTTP, multipart and NFS filenames.
* target/var1398.json retained all 177 flags and found 111 after the
  secondary comparison in audit_variation.py. Comparing the same C
  run to target/survey.ithgy575 flagged 162 cases and left 102
  (target/varrepeat1399.json). Single-mode runs on a focused selection
  had 215 shared passes and 136 strict flags, 128 after projection
  (target/varsingle1394.json). These counts cannot be subtracted to
  measure parity. Inspect packet sources, logger contents, reasons,
  parent and transaction associations and delivery order independently.
* Subsequently matched 18 capture diagnostics, 15 SMB comparisons
  including the five files in smb2-file-hash-vbs-attachment, 25 Lua
  configurations and 27 Lua replays. EVE pcap_filename now follows
  each input including shutdown records. SMB allocates the logged
  file ID on first inspection. HTP distinguishes rule visibility of
  request line flags from anomaly delivery at the header update.
* target/cli1409.log matched 789 argument cases, ten closed-pipe reports
  and 16 ordered configuration dumps. The MTU comparison removes the
  source location from that diagnostic and keeps interface and value.
  target/inv1409.log matched 431 keywords and 61 runmode lines.
  target/eng1409.log and target/env1409.log matched 54 configurations
  each. Errors use stderr and warnings use stdout. The CLI avoids
  duplicating an already reported rule failure. Rust retains restricted
  Lua host access. An interface MTU lookup does not enable active reject
  transmission.

### NIC settings, shutdown ordering and TCP replay, 2026-12-26

Same 1699232e2e C release without ASAN, SV 4419875ec, x86_64 Linux
7.3.9-arch1-1 and compilers as above. The first startup diagnostic
change repeated a firewall error on stderr. All 13 affected cases passed
after routing failures through the same reported-error path as packet
rules. Clean target/source.QHNwKcrb passed the release build, archive
version and dependency checks, bare tests and export audit. The native
audit recognizes only the exact development metadata inputs and checks
the format of SOURCE-REVISION. The Python suite passed 84 tests.

* target/offload.o07t0ze4 compared features before, during and after
  eight PCAP and AF_PACKET runs on isolated veth pairs. Both builds
  agreed for missing, yes, no and invalid settings. A previously
  disabled feature stayed off. Two Rust startup failures after setup
  restored the original features. Reproduce from the worktree with
  PARENT_NETNS set to the current network namespace link as shown in
  engine/README.md, adding both binaries to check_offload.py.
  target/multidev._ex_liio, target/live.dedvegx0, target/affinity.ahhiq0b0
  and target/packet-copy.8km4el9u passed multi-device, reload, affinity,
  idle expiry and six AF_PACKET tap and IPS configurations.
* target/survey.crza18re flagged 173 cases with four shared-ID ordering
  differences. target/survey.2nvlfa11 flagged 169 after lookup and
  shutdown changes. The final protocol ordering adjustment preserves
  the mixed UDP, ICMP and TCP unit case. In target/survey.gek72etj,
  3,375 cases passed and 96 skipped. All 2,399 application-layer
  counter trees agreed. target/records1415.json retained 171 flags
  across 1,263,914 C and 1,263,826 Rust non-stats records. No missing
  outputs, within-flow or shared-ID order changes. There were 163
  content differences, seven linked-flow order differences and one
  relationship difference. target/var1415.json retained 98 cases after
  projection. The four alert delivery cases and one metadata case
  remain in target/audit1415.json. The C repeats also varied at these
  shared dataset, file range and threshold decisions.
* target/frag-rep1414.log records 40 runs per binary and mode (single
  and autofp) with max-frags=2, after one paired C run sampled no
  retired trackers. All 160 repeats reported three manager timeouts,
  197040 bytes and the same two alerts. The check remains strict.
* target/raw1415.log matched 76 TCP rule replays with raw inspection
  toggled, chunk sizes 1 through 4096, and ordered or out-of-order
  data. target/reass1415.log passed 16 declarations, 18 policy replays
  and 47 traces. target/except1415b.log matched 295 replay decisions
  and 60 startup rejections, including separate stream.drop-invalid
  and stream.inline settings. The Rust tests and strict Clippy passed.

### TCP reservations and SMB lookup eviction, 2026-12-26

Reference 1699232e2e7565f30823dbc2964ce0639dc382a1, release without
ASAN, and SV 4419875ec20d86ac1291ff84addab489aa38870a on x86_64
Linux 7.3.9-arch1-1, rustc 1.100.1 and GCC 16.2.1. The preceding
optimized paired run in target/paired1415.log passed 3,073 cases per
build. For the following focused checks the Rust executable used the
target/frames development build with engine optimization disabled.

* check_segment_pool.py matched 197 startup, allocation and delivery
  comparisons. The first implementation held segments too long in
  bug-9342. After ACK pruning the replay agrees on 12,240 bytes,
  725 pool allocations and two cache hits. Survey 1rsexpnm passed
  3,375 with 96 skips. All 2,399 application counter trees matched.
  Of 1,263,914 reference records, Rust had 88 fewer engine messages
  in datasets-absolute-allowed. The strict audit flagged 165 cases,
  99 after the separate variation analysis, with no within-flow or
  shared-ID ordering flags. Repeat run ithgy575 against hv5uvf62
  flagged 162 and 102 respectively. Keep the raw and reduced results.
* check_flow_report.py matched 106 startup reports. The exception suite
  matched 351 replays and 60 startup rejections. Checksum and directory
  coverage added 22 comparisons. The two logging suites passed 54 each.
* check_smb_transactions.py matched 27 pairs in smb-tx.ffop64xe, with
  37,379 SMB, 599 anomaly, 751 file and 94 flow records. The suite
  exercises capacity one for each cache on SMB1 and SMB2 and capacity
  two for selected tables. The long trace uses extended TCP timeouts
  to compare packet numbers, timestamps, trigger and transaction ID
  through shutdown. In addition 110 unmodified SV cases passed.
  The one-entry DCE/RPC fragment setting did not change this corpus.
  Separate runs without the SV transfer settings showed differences
  on smb-length-5786 and smb1-ooo-read-queue. Keep these separate
  from the unchanged SV baseline.

### Startup reports, scheduling and shared state on 2026-12-26

The native Linux x86-64 comparison uses reference 1699232e2e and
SV 4419875ec as above, with ASAN deferred. These results use the
unmodified SV files. Run the additional Python comparisons from the
source root, passing the C release and Rust executable in that order.

* check_flow_report.py matched 137 startup reports. check_transport_modes.py
  matched 261 cases including configured ports and delayed delivery of
  compatibility hellos. check_rule_report.py matched 87 ordered reports
  covering reputation loading, settings and signature grouping. Performance
  messages count logical groups. The per-buffer comparisons cover the
  built-ins and selected HTTP, DNS and TLS buffers. Extend them before
  assuming parity for other protocols, frame buffers or transforms.
* check_scheduler.py compares 30 configurations, including invalid names
  during configuration testing. It checks the file owning each direction
  across 384 TCP handshakes. File numbers and hashes vary. Compare the
  number of owners per port and across FTP ports. check_log_rotation.py
  compares seven heartbeat intervals and 24 file settings, including idle
  rotation and flushing. check_engine_logging.py and
  check_logging_environment.py matched 54 cases each.
* check_workers.py checks four workers against ordered replay. It validates
  the time bits of every flow label and maps the process-specific hash by
  all flow records carrying that ID. It keeps parent links and per-ID
  event order. Recursive tunnels can have indistinguishable flow records
  without child or parent links. Count each occurrence. Compare the
  dynamic memory counters after checking and subtracting each worker's
  session, segment and cache reserves. Compare total acquisitions because
  only the retiring worker can reuse a local slot. check_segment_pool.py
  tests cache and pool acquisitions separately. Validate the common
  shutdown clock and wall times as described in engine/README.md.
* check_dataset_limits.py matched 55 declarations, 3,430 ordered alerts
  and two ordered saved sets. With four workers and three copies per DNS
  name, require one insertion alert per new key and a matching DNS and flow
  ID. C can flush flow records on a separate thread. Compare saved entries
  as a multiset after each restart. Both releases retained 512 entries,
  then added 64. The winning packet can vary by schedule.
* check_threshold_workers.py matched 22 comparisons eight times, plus
  three runs with the optimized binary. Check per-worker reports, summed
  cache counters and allocation gauges. When different workers compete
  for the same window or the final free bitmap, compare alerts per SID
  after validating every packet and tuple. Four 8 KiB bitmaps fit the
  limited replay. Both builds reported 196 allocation failures. At a
  three-second window, the C release alone suppressed 358 to 400 packets
  in 15 concurrent runs and exactly 400 in 15 ordered runs. At four
  seconds the concurrent cache occupancy also varied under load. Compare
  exact expiry in single mode and use windows longer than the trace
  for the worker accounting checks. The in-memory table uses FIFO
  replacement under pressure. Reference bucket-dependent eviction can
  select a different tracker.
* check_shared_hosts.py publishes one update through a FIFO before sending
  128 other DNS flows. Require all 257 alerts and 128 tagged packets, plus
  the DNS and packet links in the correct worker file, in single mode and
  on four workers. check_host_limits.py matched 25 configurations.
  check_hostbits.py matched 129 declarations and 680 alerts.
* Before scheduler and heartbeat logging, target/survey.raiq3ww7 passed
  3,375 cases, skipped 96 and failed none. target/audit1457.json had
  matching application counters for all 2,399 available logs. Against
  target/survey.hv5uvf62, the full comparison counted 1,263,914 C and
  1,263,908 Rust non-stats records. The six missing engine messages were
  in datasets-absolute-allowed. target/records1457.json flagged 172 cases,
  seven linked-flow ordering differences, one relationship difference,
  and no within-flow or shared-ID ordering differences. The projection
  in target/var1457.json retained 99 cases. These differences remain
  visible even when the test assertions pass.

### Flow maintenance and capture boundaries on 2026-12-26

Linux x86-64, rust-rewrite/v1 at 1699232e2e with local changes, same C
release, compiler versions and SV 4419875ec as above. The reference
uses the release build without ASAN. The staged runs keep the installed
reference data in a private mount namespace. No host installation changed.

* target/paired1481.log and target/compare.2eocPTkH show 3,073 passes
  per release, no whole-case skips and matching application counters in
  2,208 logs. The paired runner includes check_flow_maintenance.py.
  It tests 41 settings and file layouts with 200 bidirectional UDP flows,
  800 alerts, 200 flow summaries and 400 directional records when all
  four types are enabled. Check the set of thread names, sorted file
  counts and total work. Assignment of a particular flow to an FR thread
  can differ. Keep flow and netflow records together in their original
  order. Check all alert packet numbers and IDs before comparing records
  by client port. The FTP check now distinguishes a closed flow's FR file
  from the packet worker that owned its transactions. The log comparison
  includes FM and FR counts.
* target/aflive1478.log records 26 checks inside an isolated network
  namespace. Both binaries processed live traffic with immediate and
  delayed rule activation. The checks include failed and successful
  reloads, reopen and shutdown. target/queue.mbofwysy passed both
  finite tenant replays. Rust also drained the continuous replay after
  interrupt. The previously recorded C reset issue is still excluded.
* target/survey.7zzhbcpe passed 3,375 and skipped 96. With reference
  target/survey.hv5uvf62 all 2,399 application counter trees and all
  event counts matched. The 1,263,914 non-stats records per engine had
  166 strict differences, including one relationship and seven linked
  order differences. None changed the order within an individual or
  shared flow ID. The documented projection retained 99 cases.
  target/audit1478.json lists five delivery differences and one alert
  metadata difference. A second C replay in target/diagnostics1481cc.json
  also differed on five deliveries. The sets overlap only partly.
  Use ordered fixtures to distinguish shared-state races from a
  repeatable difference.
* After that comparison, target/cap1487.log passed 12 filter and empty
  input pairs, three Rust single-mode errors, 22 checksum and directory
  pairs and six mixed-link directory pairs. The latter check 128 flows
  across raw IP and Ethernet files in both orders and with deletion off,
  on and restricted to quiet files. The C filename at alert log time may
  be unknown or already refer to the next input. Require the actual
  packet's file on Rust and the final filename on shutdown for both.
  An explicit single-mode filtered replay exited 1 on both binaries.
  C waited for a 61-second startup timeout. Rust reports failure without
  that delay. On both, deletion was applied only when configured.
* target/alt1486-unit passed 4,881 Rust tests and target/alt1486-lint
  passed strict Clippy. Test the default SV configuration separately
  from survey.py --single. The latter changes tests that specify neither
  a custom command nor a runmode. Its failures are diagnostic results.

## Threaded flow comparison and HTTP limits on 2026-12-26

Same Linux host, revisions and uninstrumented C release as above. The
incremental Rust comparisons below use target/frames/debug/suricata.
Performance measurements use a separate optimized release.

* target/survey.1chcpy5n passed 3,375 and skipped 96 under
  --config target/reference-release-1699232e2e/suricata.yaml. This was
  after the inline TLS and ordered worker fixes, before HTTP accounting.
  All 2,399 application trees matched. target/recordsstock1502.json
  compared 1,263,914 non-stats records on each side. No missing record
  sets, within-flow or shared-ID order changes. The 168 flagged cases
  include 160 content differences, seven linked-flow order differences
  and one relationship difference. target/varstock1502.json retains
  95 after projection. The repeat C run flagged 162 and retained 102.
  Similar counts do not establish equivalence on an individual case.
* survey.py --single changed 3,283 invocations. C in target/survey.wogna9rh
  passed 3,380 and skipped 85. Rust in target/survey.abfalc8n passed 3,369
  and skipped 96. Both failed bpf-command-line, lua-output-http-03,
  nfs-tx-eviction-file-release, stream-async-6063-cli-03 and firewall
  cases 166 and 167. This diagnostic changes runmode assumptions including
  packet numbers, worker count and empty input handling. It is separate
  from the unchanged suite. target/varallsingle1486.json flagged 141
  and retained 103. target/siprepeat1487.log records 12 repeats each
  of sip-content-length, sip-user-agent and sip-request-line. Alert totals
  matched at 9, 40 and 18. C independently varied on the packet 691
  anomaly, including absent or unnumbered records. Rust reported 691.
* check_flow_maintenance.py compared 41 settings with 200 UDP flows, two
  400-flow idle and shutdown cases and ownership of 294 tunnel, CONNECT
  and direct TLS flows. target/mai1502.log and target/inline1502.log
  passed after inline EOF handling changed. The latter covers 648 SV
  cases. target/flow_memory1500.log includes 100,001 alerts, six flow
  budgets, 18 policies and 2,433 flowless packets. The stats, host,
  threshold, shared-host, segment pool and reassembly checks also passed.
* replay_corpus.py target/survey.hv5uvf62 with the two binaries and -j 6
  produced target/flows.mgil4vvu. It takes only the capture filenames
  from passing cases, deduplicates by SHA-256, disables detection, selects
  single mode and writes threaded flow and stats files. Both exited 1 on
  the 24-byte global header from content-incomplete-hex-t-version-7-init-errors-fatal.
  All 1,828 other captures succeeded. target/flowfiles1508.json compared
  106,829 flow records per build with 179 flagged inputs. The comparison
  preserves wire orientation, VLAN, start time, duplicate ordinal, ID
  partitions, parents and file roles. Only the numeric ID labels are
  replaced. target/statsflow1508.json retains missing and zero counters
  separately. No timing normalization is applied to that report.
* target/rng1507.log matched 78 memory and range cases, 12 inspection
  and storage cases, 192 files with sidecars and 90,112 HTTP/2 DATA
  bytes. The 64-bit reference charged 64 bytes per hash row and 152 per
  entry. A 20-byte delayed block required a total of 236 bytes with one
  row and one slot. An incomplete range retained a 2,096-byte HTTP
  stream in either order. The tests compare fatal malformed limits, file
  sizes, protocol labels, transaction counts, policies, allocation errors
  and memory stats. target/ord1507.log passed 1,026 focused SV cases.
  target/alt1508-unit passed 4,885, strict Clippy passed and
  target/python1509.log passed 89 comparison and helper tests.

## Stream statistics and control changes on 2026-12-26

These checks use the same Linux x86_64 release and SV revisions as the
preceding comparison. The uninstalled C data files were available in a
private mount namespace. All PCAP operations used offline inputs.
The earlier debug reference sanitizer failures remain deferred.

* target/flows.27myz3aa replayed 1,829 distinct inputs. Both programs
  returned an error for the empty capture and published its final stats.
  All other captures returned success. The full decoder subtrees matched,
  including zero-valued and absent counters. This does not test wall-clock
  equality. The Rust empty-file error is immediate. The C release waited
  about a minute. check_capture_diagnostics.py also covers filters, invalid
  inputs and multi-worker totals.
* target/paired1516.log exposed 20 missing protocol-only TLS alerts
  across five connections. target/pro1518b.log matched all 8,632 alerts
  after preserving the last to-client inspection at EOF. A later
  single/AutoFP comparison caught three missing raw link headers on
  fragmented IPv6. target/workers.4dytxt4i matched all ten inputs.
* target/survey.k7dpjkcd passed 3,375, skipped 96 and compared 2,399
  application counter trees. target/recordsstock1518.json compared
  1,263,914 non-stats records per build. There were 168 strict flags,
  100 after projection. This run exposed a PostgreSQL flow label change.
  target/pg1524-rust matched that input after separating the sender
  position of a pure ACK from the data available to the parser.
  target/tcp-stats.opmkv37m matched eight TCP fields on 18 inputs.
  target/statsflow1524.json still shows protocol flush, segment reuse
  and overlap differences among the 276 focused inputs.
* target/memcap-socket.sil5ltc4 matched 72 replies in active directory
  replay and the effect of lowering and raising HTTP admission on file
  output. target/dataset-socket.uican489 matched 79 replies including
  typed mutations, invalid keys, two state dumps and two complete EVE
  alerts. Both alerts refer to one flow on packet two. Only the generated
  numeric flow ID was replaced after checking that relationship.
  target/socket.zg2nmzhf reused the entry and changed limits across failed
  and successful rule reloads with both suricatasc clients.
* target/flow-socket.zf4e9eyq matched 15 replies per mode on both engines
  using get-flow-stats-by-id. Seven UDP IDs sampled from 200 active flows
  and one ICMP ID were taken from each build's own EVE output. Every
  lookup checked both packet totals, both byte totals and age.
* A separate C Unix queue probe exited on signal 11 during idle memcap-list
  in target/mprobe1512.log. The paired limit test uses an active replay.
  The C continuous queue interruption limitation in target/queue.y6it7yd0
  also remains. The active tests do not establish idle reference behavior.

### 2026-12-26 · Tenant changes and work remaining on closed streams

Same Linux x86-64 release reference at 1699232e2e and SV at 4419875ec.
These are uncommitted Rust changes in rust-rewrite/v1. The corpus
and socket checks used the local Rust test binary. The optimized run
uses a separate source snapshot.

* target/compare.O6xsikUR passed all 3,073 shared cases per build,
  including comparison of 2,208 application counter trees, before
  the tenant and retirement changes.
* target/tenant-socket.1a0562mp matched 71 replies per run and compared
  54 alerts for single mode with VLAN and 42 for four AutoFP workers
  with a direct tenant. The checks include failed replacement, repeated
  operations, path reuse, handler changes, statistics and fallback.
  target/tenants1525.log matched the 24 static selection checks.
* target/fmem1528.log compared six budgets, 18 IDS and IPS policies
  and 100,001 alerts, including 2,433 packets without a flow.
  target/fmaint1529.log matched the 41 configuration checks and the
  owner of 294 flows. target/stats.vaxd03n1 includes two managers and
  three recyclers. The spare batch, pressure calculation, scan counts
  and queue depths describe this implementation. Hash placement and
  scheduling still affect the counters.
* target/compare.JyLS1g5L caught a Fast Open regression in the stream
  comparator even though SV passed. A retry can leave the SYN data
  on the previous connection. The inline TLS parser already has that
  transaction, while passive reassembly waits for acknowledgment.
  After separating these paths, target/stream1542-rust matched all 33
  stream cases against their reference records. target/eof1541-rust
  passed 1,594 selected SV tests. target/tcp-stats.nktx48pi matched
  eight TCP counters on 18 captures and transaction counts and three
  retirement counters on 34 captures.
* target/flows.ot66idrd replayed all 1,829 inputs with the minimal
  flow and stats configuration. One empty capture had the expected
  nonzero status in each build. There were no unexpected exits.
  target/statsflow1542.json matched all decoder fields and both worker
  counts for flows needing work and packets injected. Differences
  remain in 893 final samples, including scan timing, pool and cache
  reuse, overlap and application counters. target/flowfiles1542.json
  found 106,829 records per build and 55 inputs with differences, down
  from 143 in target/flowfiles1530.json. The comparison retains owner,
  timestamp and expiration reason. It also reports protocol labels,
  TCP state, exception policy and transaction counts.
* The workspace check passed 4,894 Rust tests including documentation
  examples, 89 Python tests and Clippy with warnings denied.

## Passive counters and offline IPS comparison, 2026-12-26

These runs use Linux x86_64, the same 1699232e2e release reference
without ASAN and SV 4419875ec. Rust development snapshots use the
same revision with local changes. The flow directories contain each
binary's digest and build information, the input manifest, settings,
source survey and raw EVE files. These are behavioral comparisons.
Use release builds for the timing comparison.

* target/compare.HrYqZuPS reached the worker comparison. Spare batches,
  hash scans and queue depths vary with flow ownership. check_workers.py
  checks the initial spare total by adding back owner reservations,
  verifies manager samples against their components and bounds the
  queue averages by the observed maxima and retired flow counts.
  It still compares the resulting events, flow accounting and fast log.
  target/workers.tmcv8fip passed all ten captures and checksum modes.
* target/compare.GndLAgti caught a missing HTTP count on a reset with
  an outstanding raw rule. The next pass includes that inspection in
  the EOF decision. target/tcp-stats.osw6okh5 compared eight TCP counters
  in 18 captures, retirement and transaction counters in 34, plus
  application counters and ordered parser anomalies with and without
  --simulate-ips in 11. The SMB check found a duplicate anomaly after
  an interrupted file transfer. A fatal header now drains outstanding
  transactions on the packet that stopped the parser.
* target/survey.86cwqukj passed 3,375 and skipped 96. The release
  reference survey is target/survey.hv5uvf62. The final application
  trees matched in all 2,399 logs, as did all 2,400 decoder trees.
  Both have 1,263,914 non-stats records. target/recordsstock1555.json
  flagged 165 cases, with 101 remaining after the existing projection
  in target/varstock1555.json. target/auditstock1555.json retains the
  alert metadata difference and five cases with delivery differences.
* target/flows.tsb7tlq3 compared all 1,829 distinct inputs. Both
  engines returned 1 for the one empty capture and 0 elsewhere.
  target/statsflow1555.json found no decoder or application difference.
  Worker injection and pending inspection totals also matched.
  907 samples still differ in other fields, including manager work,
  cached objects and stream accounting. target/flowfiles1555.json
  compared 106,829 records per build and flagged 41 captures. These
  include 38 expiration reasons, 18 timestamps and seven owners.
  Two captures differ on exception policies, including the reference
  marking stream_midstream on UDP. The large threshold case differs
  in emergency state and the grouping of shared IDs.
* Adding --simulate-ips to the same replay command selects the inline
  profile and records it in profile.json. target/flows.ouoa58zg is
  the initial run. Both read the same inputs and produced 106,829 flow
  records. target/statsflowips1550.json flagged 24 inputs on application
  counters and nine on app-layer drop reasons. Replaying with the new
  gap and exception handling matched the app-layer drop reason across
  all inputs in target/focusi1557. Stream drops and packet results
  still need comparison. target/gap1556.log and target/err1557.log
  passed 352 and 582 selected SV cases respectively.

## Passive and inline delivery on the clean Cargo build, 2026-12-26

Linux 7.3.9-arch1-1 x86_64, rustc 1.100.1 and GCC 16.2.1.
The source and SV revisions and the non-ASAN reference are as above.
The clean build target/source.8DRbSSpy contains the uncommitted port
at 1699232e2e before the tenant changes. target/clean1583.log passed
the optimized manifest, legacy inventory, native dependency and export
checks. Bare cargo test passed all 4,897 registered tests. The workspace
also passed Clippy with warnings denied and 89 Python tests.

* The paired run in target/compare.3GzUIBBW exposed SMTP upgrade and
  stream anomaly ordering differences. target/recheck1572.log repeated
  both affected groups and compared the extended application results.
  target/compare.zsGtunJs caught an FTP line without any stored response
  raising a truncation event. The event now requires a stored line.
  A blank response still completes a transaction. Inline delivery of
  a split SMB2 pipe request keeps the RPC call and reports the truncated
  request. Other pipes still resume at the next record. An unfinished
  NFS read can wait for timeout after the last client ACK in inline mode.
* target/smbftp1578.log passed 664 SV cases. target/http1583.log passed
  1,998 including confirmed gaps, CONNECT and protocol changes.
  target/tcp-stats.etff9wcy compared 20 application inputs in both
  modes, 31 IPS inputs with drop-invalid enabled and disabled, eight
  inputs with per-flow protocol, transaction and gap checks, 18 TCP
  and 34 shutdown inputs. The drop comparison retains order, duplicates,
  wire packet numbers, packet source, direction, VLANs, ports, verdicts,
  header fields and reasons.
* The complete distinct capture runs used replay_corpus.py with detection
  disabled and the same 1,829 input manifest. Both rejected the same
  empty capture and there were no other nonzero exits. Each produced
  106,829 flow records in each mode. target/required1583.json and
  target/requiredips1583.json passed all decoder, application, TCP gap
  and simulated IPS counter checks. These checks do not compare live
  packet loss, rule decisions or inline modifications to the wire.

| Mode | Raw paired input directory | Captures with other counter differences | Captures with flow differences |
| --- | --- | ---: | ---: |
| Passive | target/flows.7l0kgwde | 912 | 43 |
| Simulated IPS | target/flows.1v5h3idz | 953 | 113 |

See target/flowfiles1583.json and target/flowfilesips1583.json. The
flow reports no longer flag transaction counts, protocol labels or
gap flags. They include worker ownership (7 and 80), expiration reason
(40 and 39), time (17 and 19) and exception annotations. A capture
may appear in several categories. The passive worker injection totals
matched. The inline totals differed on 144 inputs. Other counter
differences include pool and cache activity, scan timing, overlapping
segments, pseudo packets and process memory.

## Tenant reload, decision and file-store comparisons on 2026-12-26

The Linux machine, release reference 1699232e2e and SV 4419875ec are
unchanged. The Rust builds use uncommitted changes on rust-rewrite/v1.
The reference is built without ASAN. Stock runs use its suricata.yaml
and read-only data files in a private mount namespace.

* target/tenant1585.log matched 24 selector cases, including stacked
  VLANs, direct replay, shared datasets, host bits, conflicting definitions
  and decoder alerts. target/tenant-socket.n9zwanea matched 75 replies
  for each selector. The FIFO recorded 84 alerts with single-worker
  VLAN selection and 78 with AutoFP direct selection. Failed reloads
  retained the prior group and its shared data.
* target/compare.Dwn4nZvb stopped in check_hooks.py on smb2-01.
  A rejected retransmission can trigger inspection of already parsed
  transactions without contributing bytes or an ACK to the stream.
  target/hooks1589.log matched the sequences of 969, 454 and 875 SMB
  alerts with the default limit, one and three. The same separation
  moved all four tls-fingerprint-alert matches to packet 15.
* target/flow_memory1588.log, target/fragment_limits1588.log,
  target/exceptions1588.log and target/flow_report1588.log include
  100,001 ordered alerts, 96 fragment replays, 351 exception replays,
  60 rejected configurations and 137 startup reports. The built-in
  IPS memory policy can drop a packet before flow creation without
  charging an explicit per-packet policy counter.
* The 12 store cases in target/filestore1595-rust passed. Compared
  stored content and metadata with target/compare.Dwn4nZvb/store-reference
  in target/fscomp1595.log. target/decisions._gz4pndo covered eight
  file-store configurations and 3,130 ordered records on 20 inputs.
  Concurrent open-file counts can vary with buffering. See engine/README.md.
* target/alt1595-unit and target/alt1595-lint passed 4,900 tests and
  Clippy with warnings denied. target/python1595.log passed 89 tests.
  target/survey.4d033xqn passed 3,375 cases with 96 skips. Comparing
  target/survey.hv5uvf62, all 2,399 application trees matched.
  target/statsstock1595.json compared 2,400 final stats pairs. Another
  975 pairs had no stats. The detect.alert, alerts_suppressed, overflow,
  firewall, local bypass, file-store and pcap-log counters matched.
  The remaining IPS difference was the outer GRE verdict in
  bug-2576-02-ips. target/recordsstock1595.json compared 1,263,914
  records per side, flagged 173 cases and found no missing event files.
  target/varstock1595.json still flagged 100 cases after the documented
  projection. Delivery flags include shared datasets, distinct threshold
  ports, subslice-01 and detection_filter-ids-by-flow-vs-by-src.

The GRE replay in target/m1591.5ysinrzq compared sixteen combinations
of logging config, loaded rules, checksum mode and scheduler. Both
engines logged the inner stream error on the detailed runs. C charges
the root when it is returned to the packet pool, while a child can
still be running on another worker. On twelve reference repetitions
per setting in target/m1591.k5a37a8_, single mode and a 0.01 thread
ratio accepted 16 of 17 packets every time. At 0.25 the same reference
accepted 17 on ten runs and 16 on two. Default AutoFP accepted 17 in
all twelve. Keep Rust's deterministic dispatch of the child and root
together. Do not infer a live packet loss rate from the simulated
capture counters. check_decisions.py compares the ordered single-mode
results without removing any verdict fields.

### 2026-12-26 · TCP counters, timeout and flow accounting

On the Linux host and revisions above, target/compare.RDg8mH5e
(v1605, local changes, optimized default Cargo profile) passed 3,073
selected SV cases on each engine with zero skips. All 2,208 paired
application counter sets matched. The full strict Rust survey at
target/survey.gpwpbnog passed 3,375 with 96 skips. Across the shared
survey, target/auditstock1605.json has 2,399 matching application
counter trees. target/recordsstock1605.json records 1,263,914
non-stats entries per side with 166 flagged comparisons. The existing
projection for timestamps on synthetic events, private paths and IKE
set order leaves 102 flags. Keep the strict output. Independent C
runs also vary. The remaining comparisons include distinct threshold
timing and the tls-extra-alert flow end reason.

The threaded captures at target/flows.n_t_mosc and target/flows.h8kjdytf
each cover 1,829 unique inputs and 106,829 flow records per engine.
TCP counters other than memory, pool and cache fields agree, as do
stream, application, decoder and IPS totals per input. Inline shutdown
work still differed in v1605. Replaying both modes in target/focus1610
and target/focusi1610 matched both flows_evicted_needs_work and
flows_evicted_pkt_inject as well. Flow end times, reasons, worker
partition and recycling can differ. See the strict reports in
target/flowfiles1605.json and target/flowfilesips1605.json.

The extended check_tcp_counters.py run in target/tcp-stats.bg2xxn0k
compared 64 inputs in both modes and 1,318 ordered detect/log packets.
Its 17 shutdown cases in both modes agreed on 39 timeout packets and
54 transactions. The v1617 replay with --applications is a separate
baseline. The paired captures in target/flows.79b7e1fl and
target/flows.n70_8vhs had 1,828 comparable inputs and one empty
capture each. Counter checks include that capture. Record comparisons
report its status separately. These runs exposed differences in
sparse file logging, multiple decoder events on one transaction and
inline DNP3 after gaps that were invisible to the flow-only run.

### 2026-12-26 · File logging, detection and TLS delivery

On the same host and revisions, the v1636 --applications runs in
target/flows.xbfjdvr9 and target/flows.w3y7mcf7 compared 1,829 captures
per mode. Each includes the empty capture with exit 1 on both builds.
The output totals for 1,828 paired successes were 174,656 passive and
191,888 inline non-stats records per engine. Per-input application,
decoder, stream, non-allocation TCP, IPS and flow worker shutdown work
and packet counts agreed. The strict field reports in
target/recordsapp1636.json and target/recordsappips1636.json flagged
54 and 56 inputs respectively. These include cleanup timing, synthetic
packet indices, linked flow order, IKE payload set order and exception
metadata. Numeric flow IDs are replaced by associations in the
comparator. Repeating the reference also changes the reported policy
on some flows in the two http-sticky captures. The v1639 follow-up
retained oversized microsecond fractions on DNS wire events and
deferred incomplete inline SSH handshakes to EOF.

The v1637 optimized survey in target/survey.s99lda2d passed 3,375
cases with 96 skips. All 2,399 application counter sets matched the
release reference. target/compare.W4LuGe3I passed 3,073 SV cases per
side, then the stream comparator stopped on tcp-fastopen-10-syn-data-ignore.
target/recordsstock1637.json had one extra stream_tcp record on Rust
and 173 flagged comparisons. target/varstock1637.json had 101 flags
after the existing projection. The two threaded runs at
target/flows.swie08q7 and target/flows.mn5uil0a each had 106,829 flow
records per side with 41 differing captures. Both matched the required
counters, including shutdown work and injected packets.

In target/df-trial.fn9xtom2 each distinct port rule triggered on
packet two in all three single-worker runs per engine. With default
scheduling both engines triggered on either packet one or two across
13 runs each. The ordered check_decisions.py comparison now includes
both port directions with and without duplicate ports. It passed
3,132 ordered records across 24 cases in target/decisions.h1y3dqpb.
For tls-extra-alert both flows ended at shutdown on C in all 13
default runs and on Rust in 12 of 13. Both single-worker runs agreed
on every repeat.

The focused v1639 application check in target/applications.ab3z118_
matched 35,493 records on 118 inputs per mode with five pairs requiring
the flow end projection described in README.md. This is a different
profile from the full capture sweep. The v1652 TLS check in
target/tls-tx.lsmp63_u matched 77 shutdown packets with detection
and 94 without, across 18 captures in both modes. A separate set of
51 captures with closed TLS sessions also matched the reference
directions with detection enabled in each mode. Keep source, direction
and packet count in the stream comparison.

## 2026-12-26 · Application delivery and installed replay

Same reference, SV revision, compiler and host as above. The non-ASAN
release and Rust passed all 3,073 selected cases each in
target/compare.jaqbgbty (target/paired1660.log). They agreed on all
2,208 application counter sets. SMB chained operations retain the
parent transaction while an opposite-direction signature group still
needs it. The passive DCE/RPC completion check considers the final ACK
in either direction and separates stream.inline from simulated IPS.
The application check compared 35,536 events on 118 captures, including
12 additional pairs for depth and inline overrides. Two of 248 pairs
used the existing flow retirement projection.

The clean build at target/source.nSffNXVj passed bare Cargo builds
and 4,912 unit tests, including 4,143 in the application. The staged
CLI and shared, static and C++ clients passed in target/release.3mtos7cz
after two corrections to the tests. Client runs assign dense labels
to the low 32 bits of flow IDs and parent IDs, retaining the capture
time bits and reusing the labels across records. The protocol plugin
requires one flow across all related events. The keyword test checks
a global reload, then uses the tenant command for failed and successful
tenant replacement.

With the stock release configuration, target/survey.5mynkpcl passed
3,375 cases and skipped 96. All 2,399 application counter trees agreed.
The strict comparison found 1,263,914 records on each side. See
target/recordsstock1669.json for the 166 flagged cases and
target/varstock1669.json for the 97 cases still flagged after projection.
The 29 cases flagged outside the two C runs' differing case set were
timestamp fields. The full report retains the threshold-cache-bounded
relationship flag and ordering differences across flows. A shared case
with C variation can still have a repeatable implementation difference.

The plain transport alert path borrows packet fields when no additional
enrichment or hook is needed. A smaller flow key, boxed live entries,
and avoiding redundant lookups on cached packets improved single-core
median throughput from 600,634 to 782,700 packets/s with 200 flows,
and from 300,987 to 392,115 with 10,000 flows in the interleaved local
runs (target/pps1668.log and target/pps1668w.log). The following
service checks use the clean build and alternate C and Rust. Each row
uses one warm-up and five measurements per side. All runs delivered
160,000 packets, 20,000 alerts and the expected relationships with
zero reported loss. Times are medians in milliseconds. RSS is KiB.
The host also ran verification jobs, so these are development samples.

| Flows / rules | target directory | C / Rust packets/s | C / Rust peak RSS | C / Rust first alert | C / Rust config test |
| --- | --- | --- | --- | --- | --- |
| 200 / 1 | swap.5g4v3pij | 847,449 / 774,507 | 50,656 / 18,560 | 28.10 / 6.99 | 29.78 / 14.81 |
| 200 / 1,024 | swap.krt8e6za | 797,048 / 780,223 | 53,416 / 20,580 | 39.48 / 9.98 | 40.42 / 16.65 |
| 10,000 / 1 | swap.c82iuz18 | 663,942 / 374,174 | 53,532 / 22,976 | 30.13 / 7.56 | 29.10 / 14.37 |

### Lua and dataset control

The v1676 focused SV replay passed 186 cases with zero skips. The
30 reputation probes in target/rep.6lgydeqz matched on rule status
and alerts. The permanent check_dataset_limits.py compares plain and
scored files under both keywords and YAML, including invalid comparisons,
the bounds of the score range and exact packet associations.
target/luas1682.log covers 25 Lua settings, 27 rule replays and four
output configurations. target/dataset-socket.s0rntg9g matched 82
socket responses, persisted values, two rule alerts and the same
Lua handle before and after a failed and a successful rule replacement.
target/socket.xcfyv8ih verifies queued rollback, activation and shutdown.
The non-ASAN C build stopped with signal 11 in a separate Lua output
check on a JSON-backed set (target/lua-settings.1bc1vnr8). Leave that
reference issue separate. Rust keeps structured contexts intact and
declines the key-only insert. No sanitizer result is claimed here.

## 2026-12-26 · Compact flow ownership and inspection lists

Local versions below use the Linux release reference and SV revisions
at the top of this file. The v1686 snapshot in target/compare.rQKab2iX
passed all 3,073 selected cases per build. All 2,208 application
counter trees and 35,536 application records across 248 pairs matched
under the documented comparisons. The two retirement projections
remain in effect. target/paired1686.log includes 82 dataset socket
replies, the tenant tests in single and autofp, and both 15-reply
flow socket comparisons.

The v1691 Rust-only comparison alternated warmed optimized builds on
CPU 3. The 200-flow sample in target/pps1691.log rose from 768,264 to
784,212 packets/s across five measured runs. The 10,000-flow sample
in target/pps1691w.log rose from 387,694 to 539,634 across six. These
are medians over 160,000 packets. The revised table keeps the current
compact entry with its worker and postpones extending scheduled expiry.
The idle, memory pressure, pass logging and policy comparisons in
target/flow1691-*.log matched, including 100,001 ordered alerts and
2,433 flowless packets. target/activity1692.log checks both full and
compact expiration against a separate 960-flow timeline.

The application replays in target/flows.j3qkgjho and target/flows.auqwnb_d
covered 1,829 inputs each in passive and simulated inline modes. The
strict reports target/recordsapp1691.json and target/recordsappips1691.json
flagged 55 and 56 cases respectively. Each had nine cases with linked
flow ordering differences and zero with within-flow reordering. The
sip-method capture contributed one extra anomaly and changes to
ftp_data and failed_tcp flow counts in each mode. The same Rust
output and those C counts occurred in the earlier v1652 comparison.
Keep both results visible when comparing worker schedules.

The v1709 working tree passed 4,917 Rust tests and 96 Python tests
with clean Clippy. target/field1708sv.log records 427 passes and
zero skips. target/transforms.h6k3nng1 contains 93 HTTP, DNS and
TLS cases with complete alert comparisons and 87 accepted rule
reports. Only the random part of flow IDs is relabelled. The cases
exercise original and transformed data, multiple decoders, relative
bounds, repeated selectors, dataset and reputation tests and invalid
chains. target/inspection-reports.d1llorqu checks 540 declarations.
Both builds accepted the same 478 and emitted equal rules.json objects
for them. The two groups run separately to check list registration
order, including reuse of a transformed buffer by later signatures.

## 2026-12-26 · DNP3 probes and tenant configuration

Same Linux release reference and SV revisions as above. The v1710
snapshot in target/compare.55E2rltF passed 3,073 SV cases per build,
including the ordered transform and inspection report checks. The
2,208 comparable application counter trees and 35,536 records in
248 application comparisons agreed with the existing projections.

target/flows.8dfovlsd and target/flows.b2x3snp3 each exercised
1,829 captures with application logging enabled, including one empty
input. The strict audit flagged 53 passive and 57 simulated inline
cases in target/recordsapp1710.json and target/recordsappips1710.json.
Each had nine differences in order between related flows and zero
within flows. Rust produced 174,656 and 191,888 records respectively,
one more than C in each. The additional anomaly and the ftp_data
and failed_tcp counters occurred on the same sip-method input as
before. The Rust output matches the earlier Rust replay, and both
counter values have also appeared on C. Decoder, TCP, nonallocation
stream, simulated IPS and worker eviction counters matched.

Of 121 exploratory DNP3 replays, 42 differed when a split header
was the first data in one direction. Reassembly now precedes the
per-direction decision. A non-scalar detection port node also
registers the statistics group. target/dnp3-detection.q9q2twoe
records 170 passing comparisons with port lists, ranges, nonmatching
controls, bytewise delivery, split points through 23 bytes and
response-only traffic. The check compares DNP3 counters and all
non-stats records with flow IDs relabelled. The 79 targeted SV cases
passed in target/dn1712.log.

target/tenant-startup.3h3zw0yj contains 264 paired startup checks,
including 124 rejected configurations. The check compares exit
status, ordered warnings and errors for detection and configuration
with source locations stripped, plus tenant assignments in alerts
and flow records. Nonfatal errors can skip an invalid file. A
duplicate ID stops further loads and preserves the original tenant.
Test mode can succeed without a selector. The worker requires one.
The loader count is validated, with parallel loading still open.
target/tenant-socket.7lgsjo2u also checks runtime changes in single
and autofp modes. target/ten1717sv.log records 37 SV passes.
The v1721 worktree passed 4,921 Rust tests, Clippy and 96 Python tests.

## 2026-12-26 · Transport content and input dispatch

Reference 1699232e2e in release mode without ASAN, SV 4419875ec on
Linux 7.3.9-arch1-1 x86_64, rustc 1.100.1 and GCC 16.2.1. Test output
paths identify local runs and can be removed by a target cleanup.

The v1722 pair (compare.zGMMnFsA) passed 3,073 cases on each side with
no skips. 2,208 final application counter trees and 35,536 ordered app
records matched. The staged stock survey r7ze0qjb passed 3,375 and
skipped 96 against hv5uvf62 with 3,386 passes and 85 skips. All 2,399
shared application counter trees matched. The full stock audit compared
1,263,914 events per build. It flagged 167 cases for record differences,
one for associations and seven for order across flows. 98 remained after
the repeat-reference comparison. No within-flow order differences were
reported in the linked-order group.

On each of 1,829 inputs in qx1nc4zu and gbkv1mw5, offline decoder,
TCP gap, application and stream counters matched after excluding
allocation counters. Each profile had one expected empty-input failure.
Of 106,829 flows per build, the audit flagged differences on 43 and 42
inputs respectively. Application replay in mt1ejv3d and 3pshhztx
compared 174,656 and 191,888 events per build in passive and inline
modes. The audit flagged 53 and 55 inputs respectively. These remain
open checks beyond the passing SV assertions.

check_file_dispatch.py compared 24 replays in dispatch.t2b1vnyv.
check_stream_content.py compared 4,669 ordered alerts across 64 replays
in stream-content.agl77xy6. The detector-only flowint tests use the
payload frames without establishing a TCP session, as in the original
unit tests. The expected counters are unchanged. v1736 passed 4,922 Rust
tests and Clippy with warnings denied. The Python suite passed 96 tests
at v1724. The v1732 snapshot passed all 6,146 SV invocations. Its
subsequent auxiliary checks stopped during a target cleanup. A new
reference was built at the same revision with the local suricata-update
sources and release --no-asan settings.

### 2026-12-26 · ET Open, HTTP inspection and TCP diagnostics

Same Linux x86_64 revisions and toolchain as above. v1749 in
target/compare.5iHj3yyq passed 3,073 SV cases on each build. Its
target/et-open.e3iwrhj6 run loaded all 35,606 rules and replayed 2,299
packets from 61 captures in each mode. Passive results matched for 132
packet alerts and eight timeout alerts. Seven timeout records had
different timer positions. Repeated C runs also vary on the time,
file and packet current when the timer fires. All 263 inline alerts
matched and there were no inline timeout alerts. check_etopen.py
keeps the original log and reports this variation. The stream-content
matrix passed 94 replays with 4,816 ordered alerts.

An exploratory second selection in target/et1722 used the stock
configuration with the same ET Open ruleset. The 122-file Ethernet
group had 2,131 packets and three alerts. In the larger group, 1,093
of 1,095 files completed with 20,878 packets and 146 alerts. Two
captures ended in read errors on both sides. v1746 matched wire alerts
and linked the same timeout alerts with 14 timer position differences.
Single-run elapsed times were 2.52 s and 1.32 s on the first group,
2.42 s and 6.63 s on the second, C then Rust. These runs guided
profiling. Use repeated installed runs for a release comparison.

v1759 passed 4,924 Rust tests including 4,155 engine tests, Clippy with
warnings denied and 96 Python tests. The focused v1756 SV run passed
957 cases and skipped tls-ja3s-requires. v1757 matched the 47 reassembly
traces, 24 decision cases, 261 transport replays, 24 file dispatch
checks and both TCP content matrices. The v1759 TCP comparisons in
target/tcp-stats.19s4nyus and target/trace-test.jge03r4f cover upgraded
HTTP/2 and all six urgent policy combinations. check_tcp_counters.py
compares 96 detailed urgent records and the entire PCAP written by
each of eight upgrade replays. A rejected TCP header produces one
stream record with IP fields and an empty session when stream.all is
enabled. The synthetic packets keep a link to a real flow even when
the detect/log flush precedes its first inline wire record.

### 2026-12-26 · Full records and repeated runs

Same Linux release reference and SV revisions as above. The v1759
stock comparison in target/survey.30kvzmtb and target/survey.5mzy3gl3
had 3,375 shared passes. recordsstock1759.json counted 1,263,911 C and
1,263,914 Rust non-stats records and flagged 164 cases. varstock1759.json
retains 100 after known timing variations. Keep the strict result.
Three application trees differed among 2,399 pairs. Two repeated
single-worker comparisons of 101 cases, including bug-2576-02-ips,
passed the SV assertions. The C-only comparison csing1763.json
reproduced variable failed_tcp and ftp_data counts on sip-content-type,
sip-request-line and sip-uri. IPS counts agreed in single mode. The
GRE packet and child share a Rust worker. The asynchronous C replay
can account for the verdict before both finish.

On 1,829 inputs in target/flows.wc3rsqns and target/flows.hr0sxqm5,
the passive and simulated inline comparisons each skipped the known
empty input. All required counters in required1759.json and
requiredips1759.json matched, including TCP gaps, flow injections and
evictions needing reassembly. Keep timing and pool usage separate.
The application profiles in target/flows.flvk41rz and
target/flows.rh3iug3e counted 174,656 and 191,888 records respectively
on each side, with 54 and 55 flagged cases. Flow retirement, timestamps,
transaction packet numbers and exception metadata remain visible.
In two http-sticky cases C logged an exception policy on a different
flow after recycling. FLOW_RECYCLE in src/flow-util.h does not clear
applied_exception_policy, set by src/util-exception-policy.c. Keep the
Rust policy local to its flow.

### 2026-12-26 · Group searches and packet capture workers

The exploratory 20,878-packet replay above took 2.68 seconds under
perf on v1766. The optimized build with endpoint and DNS groups
matched all 146 alerts, including 14 timeout alerts whose positions
differed. v1767 passed 1,500 targeted SV cases after staging the Lua
documentation and registration sources used by lua-hashlib-doc-names.
The paired application check matched 35,536 records over 118 captures
and 248 replay pairs. Four pairs had variable flow retirement.

v1771 passed 4,929 Rust tests, including 4,159 engine tests and a
cross-thread LZ4 frame test. Clippy passed with warnings denied.
target/sv1771.log records 120 SV passes. The Python suite passed 96.
check_pcap_workers.py passed eight consecutive comparisons of the C
release and optimized Rust. Each uses 1,600 packets in 200 flows on
four workers. The four configurations write 1,600, 800, 600 and 300
packets respectively. The check compares ordered bytes per flow, the
number and identity of owners, profile operation counts, aggregate and
per-worker statistics, restart recovery and five startup errors. It
allows different hashes, OS thread IDs, file creation times and lock
durations. The older ring check still covers 30 restarts in single mode.

### 2026-12-26 · Tenant queues and detection reload

Same Linux x86_64 platform, SV and release reference as above.
target/tenant-startup.en7nb2wh passed 264 paired startup and replay
checks including 124 rejections. Five additional configurations check
seven tenants on one, two, three, the default four and eight loaders.
Compare every DL queue's complete sequence of module names, levels
and messages independently. Cross-thread interleaving is variable.
The Rust implementation creates threads for nonempty queues for the
duration of a batch. The reference keeps the pool running.

target/tenant-socket.c9egq3d8 matched 75 replies per run and 84, 78
and 84 alerts respectively in single VLAN, AutoFP direct and AutoFP
VLAN mode. The last run checks assignments across registration and
reload with two loaders. It checks consistent order between adjacent
stats and time replies before comparing by ID across builds, since
C inserts reports in completion order. A duplicate registration
consumes a slot. An invalid YAML registration never reaches a queue.
target/dataset-socket.04esgqg4 matched 82 replies, state files, alerts
and Lua handles across reloads.

target/reload-rule.he4djhup matched seven attempts and 36 alerts per
mode. Single mode changed directories, rule files and a port group.
AutoFP pinned the directory via --set and changed a --include file.
A malformed YAML reload kept the preceding rules and timestamp.
Removing all files activated an empty group. Both binaries kept the
original EVE destination and conf-get response. In a separate probe
target/reload-rule.yt5ces_w the C release exited during a reload with
--init-errors-fatal after a renamed rule file no longer matched.
Rust keeps the last good generation on failed reloads. Treat this
as an operational difference.

v1780 passed 320 targeted SV cases. v1784 passed 4,933 Rust tests
including 4,163 engine tests, and Clippy with warnings denied. v1785
passed 96 Python tests. The feature inventory now covers 95 focused
checks including the PCAP workers and rule reload checks.

### 2026-12-26 · EVE transaction logger registration

The v1773 comparison in target/compare.AUOWRaMR passed 3,073 cases on
both builds and completed the focused checks. The v1791 comparison in
target/eve-destinations._m29rs__ used the same C release, reference
revision 1699232e2e and SV 4419875ec. Each of 24 captures has parser
anomalies when its protocol logger is active. The test replays them
with single mode, no rules, no checksum enforcement and --no-random.
All records matched in 354 pairs. Flow IDs are numbered on first use
with one mapping shared by both files. Only flow-only files are sorted
by endpoint tuple and flow start, since independent connections can
retire in different orders. No field or transaction event is removed.

These include Lua file and transaction registrations, tls-log fallback,
disabled EVE settings with invalid subordinate values, different logger
orders and unrelated outputs. The earlier v1788 tests matched 35,536
application records in 248 pairs and 261 transport replays. The v1790
stats test covers an absent global stats section and disabled stats.log.
467 focused SV cases passed. Cargo test passed 4,934 tests including
4,164 engine tests. Clippy passed with warnings denied. The v1791 Python
suite passed 96 tests.

### 2026-12-26 · Startup logs, HTTP field alerts and analysis files

On the same pinned C release and SV revision, v1796 matched 137 startup
reports and 951 protocol declarations. The extended logging comparison
covers 54 log configurations and 28 startup sequences. It compares the
output inventory and normalizes the build revision and elapsed time.
Thread creation can interleave with EOF, so the checker compares that
notice separately. These sequences disable stacktrace-on-signal. Rust
keeps the operating system's fatal signal handling.

v1806 in target/http-fields.qdqu7t_d compared 4,192 alerts in order.
The same 11 captures ran with five groups of field tests in both modes,
with packet-alert-max 250 and single-threaded replay. Only the per-run
tuple hash in the flow ID is relabeled. Time bits, packet numbers,
direction, transaction IDs, stream IDs, metadata and event order are
compared. The HTTP/2 focused SV run passed 250 cases.

v1812 in target/analysis-files.m3mqfa_b compared all seven report sets.
Of 1,911 declarations 1,517 loaded, 261 produced warnings and 394 were
rejected. The reference writes rejection records to the fast pattern
file when both reports are enabled. JSON comparisons preserve array and
record order. The check parses and excludes only the date line in each
text report. All 109 pattern lists matched including transformed views,
depth derived from size constraints, multiplicity and pattern flags.
The wider protocol inventory still needs packet and transaction checks.
The focused v1812 SV run passed 403 cases. The incremental workspace run
passed 4,936 Rust tests, including 4,166 engine
tests. Clippy passed with warnings denied and 96 Python tests passed.

### 2026-12-26 · Protocol-qualified packet detection

The v1825 comparison in target/protocol-packets.iagckavu used the
v1824 optimized binary and pinned non-ASAN 1699232e2e reference with
SV 4419875ec. All 19,068 alert records and 118 flow records matched in
82 passive and simulated IPS replays. Single mode used --no-random,
--init-errors-fatal, -k none and packet-alert-max 250. Compare the
global order of wire and detect/log alerts and every record within a
flow. Independent flow shutdown order depends on the hash table walk.
Only the low 32 bits of flow IDs are relabeled with check_host.flow_labels
after ordering the flow inventory by start, endpoints and transport.

Cases include h2c, SMTP, PostgreSQL and LDAP upgrades, resets before
the first command is acknowledged, shared DCE/RPC and SMB matches,
and UDP transaction metadata limits of zero, one and the default four.
The separate optional TCP guessing probe in target/mproto1824g.log
showed additional missing metadata for SSH, MQTT, PostgreSQL, DNS and
HTTP upgrades. The feature inventory covers 99 focused checks.

### 2026-12-26 · Packet alert metadata, analysis and paired replay

The pinned non-ASAN 1699232e2e reference and v1825 candidate each passed
3,073 paired SV 4419875ec cases (target/paired1825.log). Extended comparison
caught a missing HTTP frame direction, decoded contents before pkt_data
and LLMNR packet and transaction ordering. target/recheck1831.log passed
on the original outputs with the affected groups rerun at v1829, v1830
and v1831 respectively. It compared 2,208 application counter trees.
A second PostgreSQL direction probe was missing in transport mode checks.
All 261 comparisons passed after the correction (mat1845-transport_modes).
The follow-up checks from DNP3 detection through the inventory passed
in paired1825more.log. This is a composite result pending a fresh run.

engine/check_protocol_packets.py matched 75,950 ordered alerts, including
1,091 guessed transactions, and 358 full flow records across 258 passive
and simulated IPS runs (target/protocol-packets.75zb8nvz). This includes
HTTP/1 sequential and pipelined requests and coalesced responses, HTTP/2,
STARTTLS, ACKs, stream shutdown, TLS logger selection and budgets of zero,
one and four. The optional PostgreSQL password probe is a known difference.
The reference may include credentials on a guessed packet even with the
password logger disabled. Rust retains the configured redaction. Do not
print credentials or normalize them away in release comparisons.

v1846 matched 1,490 inspection and 1,517 ordered JSON reports, all 109
pattern lists in seven modes, 743 rule protocol cases, 965 DNP3 cases
and 951 application protocol declarations with 153 alerts. v1848 passed
4,939 Rust tests (4,169 engine), strict Clippy and 96 Python tests.

### 2026-12-26 · Per-direction packet metadata

With the non-ASAN release at 1699232e2e7565f30823dbc2964ce0639dc382a1,
SV 4419875ec20d86ac1291ff84addab489aa38870a, and the v1858 optimized
binary, target/protocol-packets.abrfj00y matched all 610 passive and
simulated IPS pairs, including 248,452 ordered packet alerts and 1,146
flow records. 20,579 alerts named guessed transactions. The comparison
reuses the single mode command line and flow labels described above.
The IKEv1 payload list comes from a HashSet in rust/src/ike/ikev1.rs.
Its order varied in repeated C runs in mproto1843, mproto1846 and
mproto1848. Only that list is sorted. Proposals, alerts and all other
arrays remain ordered. Two Rust-only PostgreSQL runs checked four
redacted password packet alerts per mode and no password key.

The 352 additional pairs cover UDP limits, NFS, IMAP literals, COMPRESS,
STARTTLS, POP3, WebSocket upgrades, DNP3, Modbus, EtherNet/IP, Kerberos,
RDP, RFB, TCP SIP, template messages and the datagram parsers. A separate
nfs3-procedure probe combines packets dated 1999 and 2019. Two unrelated
UDP flows time out in the C manager and reach shutdown in Rust. A separate
multi-flow modbus capture has variable timeout versus shutdown reasons
in repeated C runs. Keep these differences visible in the survey.

The full strict survey in target/survey.fpgfx3l5 passed 3,375 cases and
skipped 96, with no failures. The skipped LIBNET1.1 group has separate
offline coverage. Against target/survey.30kvzmtb, recordsstock1858.json
has 152 cases differing in records, one in relationships and seven in
linked-flow order, with no within-flow or shared-ID reordering. Of 160
flagged cases, 101 remain in varstock1858.json including 46 engine
messages and 36 timeout reasons. All 2,400 decoder counter comparisons
passed. Three of 2,399 application trees differed on the SIP replays
already noted. No strict comparison ignores these differences.

## 2026-12-26 · Protocol decisions through v1883

Same revisions and release settings as above. The v1861 untracked
prefilter retained 146 ordered ET Open alert identities on 20,878
packets, with differences in timer metadata and the capture cursor.
184 selected SV tests passed. The v1859 extended comparison stopped on
NFS shutdown packet accounting. Replayed 115 NFS inputs in both modes,
with detection disabled or an NFS signature and with or without NFS/file
logging. All 920 pairs matched the worker, flow, transaction and alert
counts after the cursor changes. check_tcp_counters.py keeps a 64-pair
subset. Rechecked the full packet matrix at v1871, with 610 matches.

v1873 added 816 protocol action pairs, 4,873 alerts and 1,464 flows.
The HTTP/1 and HTTP/2 follow-up compared 400 paired runs with IP, TCP
and transaction signatures, explicit alerting, silent rules and verdict
logging. Ordered alerts, drops, flow records, detection and IPS counters
matched. Remove only the engine reload timestamp from those counters.
Normalize flow IDs with check_host.flow_labels, compare wire order
globally and timeout events within the flow. 1,430 selected SV cases
passed at v1876.

The next extended run stopped on bug-8333-iprep despite its SV assertions
passing. The implicit pass no longer consumes the whole flow. On the
encrypted transition, the parser flushes each direction with detect/log
packet semantics. The reputation case again had 42 detections and zero
blocked packets. The encrypted SSH extension matched 7,588 packet
alerts, 24 guesses and 40 flows across 12 pairs and another 1,106
alerts and 240 flows in 72 action pairs. 4,941 Rust tests and strict
Clippy passed. The build tree was cleared during the SSH work. Recreate
historical run directories from the commands, using a separate reference
build. The non-ASAN comparison remains the acceptance baseline.

### Application decisions and frame replays · 2026-12-26

Reference 1699232e2e7565f30823dbc2964ce0639dc382a1, release without
ASAN, SV 4419875ec20d86ac1291ff84addab489aa38870a, x86_64 Linux
7.3.9-arch1-1, GCC 16.2.1 and Rust 1.100.1. Rebuilt the reference
from a detached copy and restored its source files required by SV.
The four affected tests (tls-ja3s-requires and the three EVE alert
metadata tests) were also run separately after the restore.

The regular surveys in target/stockC1902.log and target/stock1907.log
passed 3,386 and 3,375 cases respectively. They skipped 85 and 96.
The paired run includes the 11 extra offline LIBNET tests. Across
3,375 shared passes, auditstock1907 reported 162 strict differences on
1,263,912 C and 1,263,914 Rust non-stats records. There were 156
content differences and six linked ordering differences. No identifier
relationship differences were reported. The diagnostic comparison
retained 99 cases, including 46 with engine messages and 35 with flow
reasons. Decoder counters matched across 2,400 cases. Application
counters differed on sip-protocol and sip-uri, where C repeats also
vary. The simulated decision difference on bug-2576-02-ips remains
sensitive to the C run mode. These results precede the SMB preview fix.

v1902 paired 622 packet replays (256,040 alerts, 20,603 guesses,
1,186 flows), 888 action replays (5,979 alerts, 1,704 flows), 48 DNS
and SSH action pairs (233 records) and 24 decision replays (3,132
records). In check_application_actions.py both signatures must load.
Keep the original multi-year EtherNet/IP capture intact and extend
its timeout on both sides. Compare ordered events and final detection
and IPS counters, excluding the reload clock. v1905 passed 1,960 pairs
with 41,159 records. Enabling the EVE frame logger on the frame subset
added 30 pairs with 2,489 records at v1909.

Both builds passed all 3,073 paired SV cases in target/compare.vDm4Nwuz
(v1910). The field comparison caught smtp-bdat-pipelined-next-mail.
Replaying the 70 SMTP cases at v1915 and using that group with the
other v1910 groups passed the extended comparator including 2,208
application counter logs. This was a focused recheck.

In target/mat1921-frames.log the five SMB frame captures matched in
both logger configurations, including segmented records, gaps and
retransmissions. The paired runs set TCP new and closed timeouts to
500 seconds to keep independent timers out of the trace. Compare
all fields in wire order and the shutdown records in order per flow,
since hash bucket traversal differs. The default timeout survey remains
separate. The SMTP matrix uses an identical command rule, the original
captures and simulated inline and passive mode. Of 102 pairs, 101
matched exactly. All 4,413 records were checked. In passive smtp-errors
the reference reports a command at offset 791 with length 2^64 − 791
when the usable stream edge is zero. Rust emits length zero. The test
checks that specific record and every other field, reporting the
difference separately. This is an observable compatibility difference.

### 2026-12-26 · HTTP/2 frames and unexpected signal diagnostics

target/paired1921.log finished on the pinned release reference and SV
revisions in PLAN.md. Both builds passed 3,073 SV cases with no failures
or skips. The extended checks passed, including 2,208 application counter
logs. Later changes below use the same release reference and platform.

The 39 HTTP/2 and DoH2 cases ran in passive and simulated inline mode with
stream rules, section rules, the two sets together, and each individual
set without frame logging. The additional comparisons cover packet limits
of three, offsets, anchored content, negation, buffer size and an incomplete
70,000-byte DATA frame. The TCP closed timeout is 500 seconds on both sides
to avoid a timer sweep between sessions in http2-diff-host-auth. Compare
all selected records in wire order and timeout records in order per flow.
A timeout-only flow has no stable first-seen index. Compare whole groups
after removing that index, preserving membership, order and multiplicity.
target/mat1936-frames.log matched 406 pairs, 407,311 records and 58,716
frame alerts. The v1931 action checks also matched the 1,990 application
pairs including IPS counters and 43,648 ordered records.

In v1938, libunwind 1.8.3 on Linux x86_64 enabled the local stack walker.
target/mat1938-engine_logging.log matched 54 configurations and 37 complete
startup sequences, including default, explicit enable and opt-out in test,
single and AutoFP mode. Tests verified formatting from a live local context,
truncation and handler restoration in a child process. They did not trigger
a fatal signal. The fatal path writes to standard error directly, so custom
log destinations and formats can differ from the reference. The independent
build in target/packet-min1938.log tested the adapter without either
libunwind or libxdp. ASAN follow-up remains deferred.

### Installed queue and stock replay follow-up (v1939–1956)

Same pinned x86_64 Linux release and SV as above. target/paired1941.log
passed 3,073 cases per build with zero failures and skips. It compared
2,208 application counter trees and 431 keyword definitions. ET Open
loaded 35,606 rules. The 2,299-packet check matched 132 passive packet
alerts plus eight timeout alerts and 263 inline alerts. Seven passive
timer positions differed. Forty catalog checks exercised missing, empty,
malformed and large entries and directory paths with both startup modes
and fatal initialization settings. Configuration test and analysis do not
handle the first invalid reference identically.

The installed Linux queue check used the shipped process limit, confirmed
zero RLIMIT_NPROC and the same maintenance thread IDs across two jobs.
It also exercised reload failure and recovery, data sets, counters and
shutdown. The tenant check matched 225 replies. The v1951 grouped TCP
shutdown check matched 55 replay pairs and 168 timeouts. The v1952 stock
survey (C a_m7153f, Rust 6t17zzk0) passed 3,386 and 3,375 respectively,
with 85 and 96 skips and no failures. All 2,400 decoder trees matched.
Two of 2,399 application trees differed on SIP inputs in fields which
also vary across C runs. Flow worker injection differences fell from 265
to 41 captures, packet injection eviction differences from 151 to 54
and recycler differences from 281 to 56.

Strict comparison of 1,263,912 C and 1,263,914 Rust non-stats records
flagged 159 record groups, one relationship and six linked groups.
A secondary diagnostic separating exact output paths, elapsed times
and same-thread order left 54 record groups, one relationship, six
linked groups and four thread-order flags. Keep the strict totals.
Four runs per build of threshold-cache-bounded each had 100,001 alerts,
811 without a flow and 99,190 distinct tracked tuples. Public identifiers
were reused by one or two pairs of distinct tuples at varying positions.
v1954 matched 54 logging configurations and 83 startup sequences including
999, 1,000 and 1,001 packets in single and AutoFP.

A local throughput check used the first 250,000 packets of each of two
operator captures, the SV ET Open rules, pinned release YAML, single mode,
disabled checksum checks, fixed chunk sizes and Unix commands off. Timing
includes startup and output. Each row is a single sample, not a release
threshold. No private inputs or output records are included.

| Build | urlhaus-no-offload (s) | fixed (s) | First sample alerts | SID 2000418 |
| --- | ---: | ---: | ---: | ---: |
| C release | 5.024 | 4.874 | 1,726 | 343 |
| Rust before TLS index | 51.448 | 35.484 | 1,729 | 346 |
| Rust with TLS index | 33.439 | 31.488 | 1,729 | 346 |

Both Rust runs produced the identical ordered sequence of signature IDs
and packet counts. Relative to C, 14 missing and 17 extra alert positions
all belonged to SID 2000418. The second sample produced no alerts on
either build. v1956 passed 4,949 Rust tests and Clippy with warnings
denied. ASAN work remains deferred.

### ET Open timing and stream delivery (v1957–1966)

The v1956 snapshot completed target/paired1956.log with 6,146 SV passes
across the pinned pair, zero failures and zero skips. For the same two
large inputs as above, indexing DNS text transforms reduced the second
replay from 31.488 to 6.126 seconds. The HTTP/1 body index reduced the
first to 17.897 seconds. Neither step changed the ordered Rust alerts.
Forcing large DFA tables in a separate experiment increased memory by
about 170 MiB with little speed benefit. The default retains bounded
per-field compilation with scalar fallback.

The SID 2000418 difference also occurred with only that rule loaded.
The mismatch came from HTTP body callbacks releasing acknowledged raw
data below the normal chunk size. The ordinary raw matcher must resume
at its last progress. A separate parser frame update must leave that
cursor alone. Eight paired HTTP body fixtures matched 44 ordered alerts
and all nine urgent-data cases passed after the latter correction. Both
builds recorded 239 matching flows for SID 2000418 on the first
sample, including all 343 alert coordinates. No alert occurred on the
second sample.

The first single-trial run of engine/bench_etopen.py on the v1965 Linux
build produced target/benchet1965.jsonl. Timing includes configuration
and rule compilation. Memory is GNU time maximum RSS for each process.

| Prefix, 250,000 packets | Bytes | C seconds | Rust seconds | C KiB | Rust KiB | Packet alerts | Timeout alerts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| urlhaus-no-offload | 282,845,846 | 3.5828 | 14.5381 | 859,040 | 265,716 | 1,724 | 2 |
| fixed | 32,630,840 | 3.4719 | 5.3405 | 859,744 | 246,088 | 0 | 0 |

All packet and timeout alerts matched after labeling generated flow IDs
and separating the two variable timeout timestamps. Cross-flow timer
interleaving changed between C runs. One C run reproduced the complete
Rust ordering. The separate full-record audit still reports flow times,
retirement reasons, policy and TCP gap fields. Seven generated response
filename comparisons and four queued-file end cases pass. The larger
sample now agrees on file names, sizes and truncation. No private traffic
is needed for these regression tests.

The v1963 workspace run passed 4,953 tests and Clippy. Paired application
replay covered 1,829 distinct inputs, including one empty input per mode.
For 1,828 nonempty inputs the passive builds each wrote 174,656 non-stats
records and the simulated IPS builds each wrote 191,888. Both modes have
56 strict flags. The v1965 strict stock survey (0yan81wq) passed 3,375,
skipped 96 and failed zero. All 2,400 decoder trees matched. The two
application tree differences were sip-protocol and sip-uri. Across
1,263,912 C and 1,263,914 Rust non-stats records, the strict check flagged
160 record groups, one relationship and six linked orders. The secondary
diagnostic left 53 record groups, one relationship and six linked orders.
Thirty-six of those 53 groups included flow retirement reason changes.
Keep the strict result visible.

### 2026-12-26 · Inline and passive ET Open comparisons

On x86_64 Linux with Rust 1.100.1, the pinned non-ASAN release
1699232e2e7565f30823dbc2964ce0639dc382a1 and SV
4419875ec20d86ac1291ff84addab489aa38870a, the v1973 optimized Cargo
build completed all twelve comparisons. Use engine/bench_etopen.py
with --packets 250000 --repeat 3 and repeat with --inline. The two
local inputs were urlhaus-no-offload.pcap and fixed.pcap, in that
order. Logs are target/benchet1973-{passive,inline}.jsonl. All runs
loaded 35,606 rules. The median includes startup, replay and exit.
The memory columns are maximum RSS in KiB from GNU time. Compilation
and tests shared the host during part of this run.

| Mode | Frame bytes | Packet alerts | Timer alerts | C seconds | Rust seconds | C KiB | Rust KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Passive | 282845846 | 1724 | 2 | 3.4334 | 5.7226 | 860324 | 276316 |
| Passive | 32630840 | 0 | 0 | 3.5400 | 4.5464 | 860172 | 249884 |
| Simulated IPS | 282845846 | 1863 | 0 | 4.1856 | 8.2483 | 859800 | 274276 |
| Simulated IPS | 32630840 | 0 | 0 | 3.3765 | 4.3382 | 860360 | 249232 |

All ordered wire alerts, normalized timer alerts, flow links, packet
and byte totals, rule loads and inline counters matched. Both timer
coordinates differed on every applicable trial. The inline SID 2015744
delay involved a negated header that had held back body inspection
until message completion. check_http_config.py adds 12 paired streaming
profiles with ten rules each. The timing comparison accepts no speed
threshold. The operator throughput requirement remains open.

v1969 passed 3,375 stock tests, skipped 96, and failed zero in
target/survey.xuk39tun. The strict audit counted 1,263,912 C and
1,263,914 Rust non-stats records and flagged 159 record groups and
six linked flow orders. No relationship or within-flow order mismatch
remained. The secondary check retained 57 flags, including 36 record
groups with flow reason differences. The two SIP counter differences
remain. Both v1970 replays matched the required worker retirement,
transport, decoder, application and IPS counters across 1,829 inputs.
Each side emitted 106,829 flows. Forty passive and 43 simulated IPS
captures differed. In the application profiles v1971 reported 53 and
54 strict flags with the same record totals as v1963. The one empty
pcap returns status 1 on both engines.

v1977 matched 49,070 records from 124 captures in 260 paired runs
under check_application_records.py. Four pairs used the existing flow
retirement comparison. For the two http-sticky captures the completed
file is logged on the first eligible server packet, even when TCP
ignores an established ACK update. A FIN rejected before transaction
logging cannot trigger this delivery. Request EOF anomalies precede
a pending response file. For smb1-write-queue-cnt-write-and-close only,
the final eight packet times are zero. TmThreadsGetMinimalTimestamp
uses the last sampled nonzero clock. Sixteen C runs observed 200,
400 and 1000 microseconds after the epoch. The focused check requires
synthetic timestamps to be one of this input's 19 nonzero packet
times and preserves the zone. Wire timestamps remain exact. The full
corpus comparison does not apply this projection.

The v1977 workspace passed 4,962 Rust tests, Clippy with -D warnings
and 102 Python tests. Repeated four-worker capture, file dispatch,
FTP, threshold sharing and the standard ET Open comparisons passed.

### 2026-12-26 · ET Open with packet-linked EVE comparison

v1991, optimized Cargo, x86_64 Linux, Rust 1.100.1, GCC 16.2.1,
release reference 1699232e2e7565f30823dbc2964ce0639dc382a1 without
ASAN, SV 4419875ec20d86ac1291ff84addab489aa38870a. The v1992
engine/bench_etopen.py comparison uses the same two local captures
and options as v1973. The logs are target/benchet1991-{passive,inline}.jsonl.
Three pairs per row alternate run order on the same host. The seconds
columns are medians including startup and shutdown. KiB is maximum
RSS across the three runs. The paired SV harness was active.

| Mode | Frame bytes | Packet records | Wire alerts | Timer alerts | C seconds | Rust seconds | C KiB | Rust KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Passive | 282845846 | 2831 | 1724 | 2 | 3.3201 | 3.3045 | 860128 | 283636 |
| Passive | 32630840 | 249700 | 0 | 0 | 3.4344 | 3.9226 | 859988 | 252996 |
| Simulated IPS | 282845846 | 2972 | 1863 | 0 | 4.1777 | 3.5775 | 860064 | 283048 |
| Simulated IPS | 32630840 | 249700 | 0 | 0 | 3.3241 | 3.9052 | 860292 | 254800 |

Every comparison matched. The packet stream contains every event with
pcap_cnt except stream timeout events. Keep the high timestamp bits of
flow_id and parent_id. Label their low 32-bit tags in first-seen order
across event types, preserving shared tags, array order and every other
JSON value. The separate timer alert comparison found two different
coordinates on each applicable run. This check does not compare flow
records without packet numbers or all stats. The independent strict
survey still covers those. The DNS replay linked 249,700 events to
1,970 flows. Before and after DNS map allocation changes the serialized
DNS events were byte-identical after renumbering the IDs. Single-mode
replay elapsed time does not bound live latency or establish an agreed
throughput target.

The scoped v1988 matrix matched 622 packet comparisons (256,040 ordered
alerts), 888 protocol action replays (5,979 alerts, 1,704 flows), 493
fast pattern declarations, 37 detection profiles, SMTP file checks,
192 HTTP range files, the ET Open sample and 32 alerts over overlapping
6 KiB HTTP windows. The unit checks include boundary-spanning literals,
directional ports, a changed transaction on one connection and rule
replacement with unchanged body bytes.

### 2026-12-26 · Destination timeouts, packet settings and log files

The v1993–1999 comparisons use release 1699232e2e and the same Linux
host and SV revision as the ET Open timings. Run the paired Python
checks with the release binary first and the Rust binary second.

- check_fragment_limits.py matched ten startup settings, 96 pool
  replays, six timed lookups and 36 destination timeouts for IPv4 and
  IPv6 across single and AutoFP. The last group covers network order,
  duplicate prefixes, host exceptions and sub-second boundaries.
  check_fragment_counts.py matched six replays and check_fragment_policy.py
  matched 52 UDP payloads across 13 policies.
- check_flow_report.py matched 147 startup reports. check_decisions.py
  matched nine TLS settings, including both no-reassemble paths and
  the encryption-handling override, plus 3,132 ordered alerts, anomalies
  and drops across 24 cases.
- check_settings.py matched 82 settings and 39 ordered replays.
  check_file_dispatch.py matched 24 short reads and directory cases.
  check_flow_maintenance.py matched thread ownership over 294 flows,
  41 settings and the 200- and 400-flow checks.
- check_log_rotation.py launches children with a known inherited
  umask. All 14 EVE and fast log creation modes matched along with 24
  log settings, seven heartbeat intervals and idle rotation and flushing.
- v1999 passed 4,194 engine unit tests, the other workspace tests,
  Clippy across all targets with warnings denied and 103 Python tests.
  These comparisons use the release reference without ASAN.

### 2026-12-26 · Passive Linux packet rings

The comparison uses the same release reference, SV revision and Linux
host listed at the top of this file. All link changes were inside
disposable user and network namespaces without outside connectivity.
Run each test in a fresh namespace. With no binary arguments the same
checks exercise the Rust build in CI.

```sh
ref=target/reference-release-1699232e2e/src/suricata
export PARENT_NETNS=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net python3 -B engine/check_packet_ring.py "$ref" target/debug/suricata
unshare --user --map-root-user --net python3 -B engine/check_packet_recovery.py "$ref"
```

- v2018 target/packet-ring.28adgiep compared 11 V2 and V3 settings.
  Each process inspected 96 UDP frames. The kernel saw 192 loopback
  frames or 96 incoming veth frames with zero drops. Ring dimensions
  matched the perf logs and the actual shared socket mappings in
  /proc. Both builds reported VmLck zero on this kernel even with
  MAP_LOCKED. These runs check the request and successful mapping.
  They do not establish physical page residency or hardware timestamps.
- Short snapshots in single-reader workers and AutoFP retained 9,216
  bytes, 96 invalid packets and 96 afpacket.trunc_pkt events, each
  alert with in_iface and no IP tuple. A malformed per-device integer
  triggered the same diagnostic and retried the default interface.
- target/packet-recovery.kwb25d2f and target/packet-recovery.28x2dora
  matched the initial and final flow ID relationship, filters and
  counters across link loss. Single and workers delivered eight frames
  each. AutoFP delivered nine on two interfaces, including one loopback
  packet while the other device was down. Starting down then opening
  on carrier recovery delivered four. The control socket remained usable.
  The first worker test exposed reverse rejoin order on Rust. Recovery
  now uses the original member positions. The Rust-only CI checks
  repeated in target/packet-ring.x_h5zd__ and target/packet-recovery.nfqp8k7u.
- target/multidev.knnw_25t matched six configurations. The v2014 live
  run target/live.8hcqcev2 matched 13 signal and delayed-detection
  checks and target/affinity.tbgoehfy covered 24 flows per case with
  periodic counts and idle expiry. The 100 ms wait replaced repeated
  5 ms sleeps on passive rings. During delayed activation, commands
  queued during poll are applied before taking the first available frame.
  Poll totals depend on wakeups and scheduling.
- An early C run with an 18-frame V2 loopback ring delivered only nine
  of the intended packets. An 8 KiB single-block V3 ring also sometimes
  missed packets during retirement. The paired wraparound checks use
  incoming veth traffic and multiple V3 blocks. Loopback duplication
  is checked independently. Neither small-ring observation establishes
  lossless operation under load. Copy mode retains the libpcap path.

### 2026-12-26 · Clean build, DNS replay and application filters

Linux 7.3.9-arch1-1 x86_64, GCC 16.2.1, rustc 1.100.1. Reference
1699232e2e7565f30823dbc2964ce0639dc382a1, release without ASAN.
SV 4419875ec20d86ac1291ff84addab489aa38870a. The clean v2020 run
in target/source.zuUBrDZT built the four optimized executables and
passed 4,976 tests including 4,197 engine tests. The native source
audit reported 99.82% Rust. Packaging and the static and shared clients
passed in target/release.blxrg41g. Both builds passed the 3,073 paired
cases in target/paired2020.log.

The separate schema-checked survey in target/survey.mdhskxft passed
3,375 and skipped 96 under Rust. The C release passed 3,386 and skipped
85. The paired harness covers the additional 11 offline LIBNET cases.
target/recordsstock2020.json flags 167 shared cases (160 record
differences, one relationship and six linked-flow order differences).
target/auditstock2020.json flags two of 2,399 application counter trees.
On 24 repeats of sip-method/sip.pcap the two corresponding C counters
were both zero in 20 runs and both one in four runs. Rust consistently
reported both as one. Retain the mismatches in strict comparisons.

v2025 uses borrowed DNS questions, answers and groupings, direct buffered
serialization for ordinary v3 output and lazy context for packet alerts.
The 67 DNS SV cases passed. Both modes preserved all 249,700 DNS events
on the DNS input relative to v1991 after replacing flow identifiers.
The following repeats use engine/bench_etopen.py, the same normalization
as v1991, 35,606 rules and two 250,000-packet prefixes. Each row gives
the median seconds from three alternating pairs and maximum RSS in KiB.
All pairs matched. See target/benchet2025-{passive,inline}.jsonl.

| Mode | Frame bytes | Packet records | Wire alerts | Timer alerts | C seconds | Rust seconds | C KiB | Rust KiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Passive | 282845846 | 2831 | 1724 | 2 | 3.4126 | 3.4171 | 860288 | 284596 |
| Passive | 32630840 | 249700 | 0 | 0 | 3.5052 | 2.6438 | 859820 | 255484 |
| Simulated IPS | 282845846 | 2972 | 1863 | 0 | 4.4097 | 3.7654 | 859940 | 283784 |
| Simulated IPS | 32630840 | 249700 | 0 | 0 | 3.5315 | 2.6479 | 860076 | 255432 |

v2033 passed 4,200 engine tests and workspace Clippy with warnings
denied. With the optimized build, check_application_thresholds.py
matched 1,184 paired replays, 19,293 ordered events and 9,327 suppressed
alerts. It uses check_application_actions.replay and the same flow-ID and
reload-time normalization. A global default, a generator default, an exact
override, suppression, in-rule filters and three rate changes exercise
74 inputs in both modes. The v2030 action checks matched 1,990 application
and 888 protocol comparisons plus 48 DNS and SSH comparisons. Scope
includes conditional actions on the same packet and synthetic packets.
Keep ordinary stream timing and further combinations under review.

### 2026-12-26 · TCP content and packet masks

v2047 uses the same Linux reference at 1699232e2e and SV 4419875ec as
the v2020 report. The optimized Cargo executable passed the following
separate comparisons against the non-ASAN release.

| Check | Pairs | Comparison |
| --- | ---: | --- |
| stream_boundaries | 454 | 22,507 ordered stream and packet alerts, 844 flows |
| stream_actions | 744 | 8,818 ordered records, 72 suppressed alerts, detection and IPS counters |
| protocol_packets | 622 | 256,040 ordered alerts, 20,603 guessed transactions, 1,186 flows |
| stream_settings | 76 | stream, packet-only and ordinary TCP rules |
| stream_content | 94 + 8 | 4,816 content alerts and 44 HTTP body-triggered alerts |
| transport_modes | 261 | transport selection, transactions and decisions |
| decisions | 24 | 3,132 ordered alerts, anomalies and drops |

See target/{act,reg,other}2047-*.log. The boundary comparison runs
208 pairs with raw literals and 208 with an established flow test, a
size test and a stream literal. Another 32 remove the raw group on
encrypted and compressed connections. Six compare packet fallback on
segments outside reassembly. The ENIP capture spans several years.
Twenty C repeats with the ordinary timeout produced five combinations
of expiry and shutdown. The boundary check uses the same 410,000,000
second timeout on both sides to isolate stream behavior. Flow reasons
remain part of the comparison. Normalization follows check_protocol_packets
for packet and flow IDs, wire order and per-flow order at shutdown.
Action checks also remove the rule reload timestamp using
check_application_actions. They keep each signature's action distinct
from the final packet verdict. Counts above overlap the same inputs.

The test build passed 4,200 engine tests, the other workspace tests,
103 Python tests and Clippy with warnings denied. check_features.py
found 56 features, 36 parsers, 94 SV lists and 104 focused checks.

### 2026-12-26 · Compact UDP, release build and deterministic IDs

The Linux release reference remains 1699232e2e, SV 4419875ec, Rust
1.100.1 on x86_64. For the compact UDP changes, target/measure2048.log
used a 320,000 packet, 10,000 flow workload from check_swap.py. It
alternated binaries for five measured rounds with the same installed
configuration and checked 40,000 ordered alerts and final flows on each
run, with no lost packets. The only command changes were the binary
and temporary workload paths. This was a development comparison.

| Binary | Median seconds | Median peak KiB |
| --- | ---: | ---: |
| C | 0.38748 | 53592 |
| Rust before slot reuse | 0.59944 | 25312 |
| Rust with slot reuse | 0.56355 | 25780 |

In the subsequent paired runs in target/measure2049.log and
target/measure2050.log, moving the pending flow into the table reduced
0.56086 to 0.54350 seconds. Passing its fields by reference reduced
0.54671 to 0.53662 seconds. These are comparisons within each run.

The clean v2054 source build in target/source.Hf4yH96X contained
451 local inputs, 167,498 Rust lines, 241 C and header lines and 57
C test lines. Rust accounted for 99.82% including test code. Root Cargo
built all release executables and passed 4,983 tests. The audit reconciled
2,834 C registrations and 142 moved Rust tests. The staged release in
target/release.ci55f0bl passed CLI, shared, static, C++ and plugin checks.
The separate parser build in target/legacy-check.LFK1U2Yc passed 818
library tests with the older workspace features. Normal compilation does
not require the historical build.

The matching release YAML surveys in target/survey.a_m7153f and
target/survey.tsyx1a6p passed 3,386 C and 3,375 Rust cases and skipped
85 and 96 respectively. target/varstock2054release.json compared
1,263,912 C and 1,263,914 Rust records in shared passes. It flagged 161
content, one relationship and six linked order cases. Its diagnostic
projection retained 61. The two differing application trees in 2,399
pairs were the variable SIP counters. Do not use target/varstock2054.json
for this comparison. Its runs used different default YAML files.

Before the row changes the v2054 application replays flagged 53 captures
per mode, including nine linked order changes, on 1,828 nonempty inputs.
The one empty input returned status 1 on both versions. The passive SIP
counter variation remained. All simulated IPS counters matched. The
threaded flow replays each counted 106,829 records per side, with
39 passive and 41 simulated IPS captures differing. Retain all strict
flags in the audit. The capture clock, final thread and flow reason are
separate from traffic counters.

v2058 replayed the same passive inputs and compared numeric IDs by
oriented tuple, VLAN and start time. All 106,829 matched under
--no-random, including the original timestamp in transform-base64-7296.
See target/flow-labels-2058.mgg3y0sg. check_flow_maintenance.py now
checks IDs on the targeted threaded replays as well. The 343 flows
matched, as did the 41 management settings, six budgets, 18 resource
and ten master policies. The output-eve-anomaly-packethdr capture
repeatedly had 15 worker expirations in C and one in the earlier Rust
build. Both now had 15. On flowbits-prefilter-14-multigroup, C had 23,
Rust had 14 and the reference manager counts varied. The packet
worker and the scheduled manager can take different entries first.
See target/expiry.i1ijifbq and target/expiry.mriaoekg.

The initial lightweight YAML gave the C DNS logger no configuration
node. Ten v2 checks failed in target/survey.whgctrja. The active
version code and test mapping were corrected together. The 24 explicit
configuration comparisons in target/dns-logging.ik18273l matched 96 DNS
records including their packet positions and the registration messages.
The alert and anomaly order fix matched the 51 decoder and seven anomaly
cases against the earlier reference and passed the extended comparison
in target/recompare2056. The standalone PCAP check covered 30 restarts
and the idle workers of shared and multi-file rings.

### 2026-12-26 · Worker order, RFB and tagged packet records

Same x86_64 Linux release comparison as v2054, C 1699232e2e and
SV 4419875ec. The v2065 threaded profiles in target/flows.m0zvhoty
and target/flows.j6tt059e checked 1,829 inputs per mode. Both engines
rejected the single empty input. All 106,829 flow IDs and parent links
matched in each mode with --no-random. Full comparisons flagged 41
passive and 40 inline captures, including 39 and 37 with a different
flow end reason, 15 and 16 with differing timestamps, and seven per
mode with a different writer. Fields overlap. The pressure tests keep
accounting for detached compact flows until their worker drains them.
The separate maintenance, scheduler and PCAP checks exercise row
collisions, numeric identifiers and file membership.

v2071 passed 4,214 engine tests, the other workspace tests and Clippy
with warnings denied. In target/flows.d04kiqsu and target/flows.rxwu7bsw
the application profile matched all 174,656 passive and 191,888 inline
record counts and relationships over 1,828 successful input pairs.
The audit found no order changes within flows, among linked flows or
within engine threads. Full records differed on 44 passive and 45
inline captures. Of those, 38 and 39 differed in flow end reason.
Other fields include timeout coordinates, IKE payload set order and
two cases per mode with an exception policy on a different flow.
All decoder, application, reassembly gap and IPS counters matched.
The entire counter tree differed on 418 and 373 inputs, including
recycler queue lengths, sweeps, segment cache use and memory counters.
Keep these visible in target/{records,stats}app{,ips}2071.json.

The RFB comparisons in check_frames.py use both detection modes, a
fixed flow seed, nonrandom stream chunks and TCP timeouts of 50,000
seconds. They compare all records in order with numeric IDs intact.
Twelve inputs and 14 rule and configuration combinations produced
78,504 matching records, including 74,710 frame alerts and 3,234
standalone frames. The HTTP/2 and DoH2 comparisons still matched
407,311 records. The one bounded SMTP length exception remains.
A separate regression in target/paired2060.log placed a tagged packet
before a queued alert. v2072 passed all 28 tag declarations, 30 replay
pairs and 64 tagged packet records after storing the packet with the
alert logger at its last position.

### LDAP stream delivery and limits (v2073–2080)

The v2080 comparison used the same Linux host and reference revisions
as v2071. The 22 inputs in engine/ldap-cases.txt each ran in both modes
against 11 configurations. engine/check_frames.py compares the full
ordered event lists without removing IDs, payloads or preview fields.
The 484 matching comparisons contained 4,242 records, 1,241 frame alerts
and 2,223 standalone frames. The limits of 16, 32 and 64 bytes cover
oversized requests and responses, the following transactions and StartTLS.
The application action replay matched 43,648 ordered events and counters
in 1,990 comparisons. The separate application record suite matched
49,070 records in 260 pairs, including four with variable flow retirement.

The archived v2071 comparison in target/paired2071.log was built before
the tagged packet fix. It stopped at check_tags.py after passing the SV
cases. target/tail2072.log covers the remainder independently on v2072.
target/wide2080-*.log includes the repeated tag check, protocol packets,
protocol actions, application actions, application records, LDAP and
the frame suites.

### TLS and MQTT frame comparisons (v2090 and v2096)

On the Linux host and reference revisions above, the v2090 run in
target/compare.B2XHM64o passed the 44-input TLS comparison in
engine/check_frames.py. It compares 24 rule, logger and alert limit
combinations in passive and simulated inline mode. All 2,112 event
lists matched, totaling 203,031 records, 75,510 frame alerts and
124,545 standalone frames. The v2096 MQTT comparison in
target/mqttframes2096.log matched 1,512 pairs across 54 inputs, 40,557
records, 14,035 frame alerts and 20,114 standalone frames. Both suites
use the LDAP and RFB frame settings and compare the complete event
order, numeric IDs, cursor, timestamp, direction, transaction references,
length, preview and action. Neither strips fields.

MQTT uses the common EVE frame writer, with a parsed inspection edge,
a received length and an acknowledged preview. Incomplete messages
can trigger inline inspection of the previously consumed prefix.
Comparisons include max-msg-length of 16 bytes, 32 bytes and 64 KiB, final ACK versus timeout, a skipped reply, empty PDUs,
position-sensitive matches and one-alert limits in both rule orders.
The independent v2095 MQTT action replay passed 60 application, 20
frame and two logger comparisons.

### SSH record delivery · 2026-12-27

target/sshframes2101.log matched 828 pairs across the 23 SSH cases
in engine/ssh-cases.txt, including 4,344 frame alerts and 5,636 standalone
frames in 11,026 records. The same paired frame settings and full event
comparison apply. The suite covers the PDU, header, data and stream
separately and together, window positions, logging on and off, one-alert
limits, HASSH and bypass. A repeated header while waiting for key
exchange data keeps its frame IDs. In bypass mode the SSH stream ends
at the parsed transition even if more bytes are already queued.
The v2100 decision replay compared 3,132 records in 24 cases. Transaction
actions matched 233 records in 48 comparisons and the hook checks passed.

### IMAP frame delivery and empty stream regions · 2026-12-27

target/paired2090.log passed all 3,073 paired SV cases on the same
pinned builds and inputs described above. target/imapframes2115.log
matched 204,616 records in 560 paired replays, including 63,133 alerts
with frames and 130,438 standalone frames. The comparison in
engine/check_frames.py covers IMAP PDU and stream rules, positions,
directions, logging, response and transaction limits in passive and
simulated inline modes. It includes split literals, gaps, COMPRESS,
upgrades and protocol detection collisions. target/imsv2113.log passed
the 25 focused SV cases.

target/smtpframes2107.log matched all 4,413 records across 102 pairs
without the earlier smtp-errors exception. IMAP and SMTP serialize the
reference unsigned length when the end of an empty stream region
precedes its frame offset. The reported length at offset 791 is
2^64 − 791. This calculation only applies to the EVE field. It never
controls memory use or the bytes available for inspection.

### HTTP/1 frame delivery and CONNECT · 2026-12-27

On the same Linux x86-64 host at reference 1699232e2e and SV 4419875ec,
v2127 matched 419,475 EVE records across 1,320 paired replays, including
44,988 frame alerts and 345,480 standalone frames (httpframes2127.log).
The 60 cases include CONNECT, multiple requests and responses on one
flow, detection collisions, partial uploads, confirmed gaps and inline
header delivery. engine/check_frames.py runs request and response
together, the stream alone, both groups, logging on and off, one-alert
limits in both rule orders, startswith, endswith and offset/depth.
Compare every field and wire record in order. For packets sourced
from stream flow timeout, group by numeric flow ID and compare each
flow in order. This allows independent hash buckets to drain in a
different order. The 69 focused SV cases passed at v2124.

The mixed proxy capture also exercises DNS preview truncation, TLS
parser progress, deferred records on a reset and an incomplete record
at reassembly depth. tlsframes2127.log matched 2,112 pairs, 203,031
records, 75,510 frame alerts and 124,545 standalone frames. Neither
the per-frame preview limit nor a truncated EVE payload changes the
wire length of a complete message. Cargo tests and Clippy were run on
the worktree. The frame comparisons used the unoptimized engine and
the release C binary restored from the pinned build after target cleanup.

### SIP frames · 2026-12-27

On Linux x86-64 with reference 1699232e2e and SV 4419875ec, v2132
matched 249,370 records, including 41,822 frame alerts and 180,444
standalone frames, over 1,216 paired replays (sipframes2132.log).
The 38 cases cover datagrams and TCP, including split messages,
multiple messages per slice, incomplete tails, header and body
offsets, logging disabled and alert limits. The comparison checks
wire order and groups independently scheduled timeout records by flow.
All 38 SV cases passed. Separate action and logging checks matched
136 application, 66 frame and 22 logger records. All 5,006 Rust
tests and all-target Clippy with warnings denied passed.

### DNS and LLMNR frames · 2026-12-27

On Linux x86-64 with reference 1699232e2e and SV 4419875ec, v2134
matched 944 DNS replays (22,962 records, 7,384 frame alerts, 6,090
standalone frames) and 112 LLMNR replays (536 records, 194 frame alerts
and 150 standalone frames). dnsframes2134.log covers 59 DNS and seven
LLMNR inputs in passive and inline modes, with PDU and stream rules,
logging on and off and both declaration orders under packet-alert-max=1.
Focused checks matched 157 frame and 32 logger records. The 70 SV cases
passed at v2133, before the EVE change to preserve first-direction
detection failures on UDP alerts. The 5,006 Rust tests and all-target
Clippy with warnings denied passed at v2134.

### WebSocket, EtherNet/IP and Telnet · 2026-12-27

Linux x86-64, reference 1699232e2e and SV 4419875ec. The frame
comparisons below retain complete records, numeric IDs, delivery order
and alert limits in passive and simulated inline runs.

| Protocol | Build | Paired replays | Records | Frame alerts | Standalone frames |
| --- | --- | ---: | ---: | ---: | ---: |
| WebSocket | v2139 | 384 | 18,003 | 2,399 | 10,600 |
| HTTP/1 recheck | v2139 | 1,320 | 419,475 | 44,988 | 345,480 |
| EtherNet/IP | v2141 | 384 | 3,850 | 1,320 | 2,002 |
| Telnet | v2143 | 40 | 6,984 | 2,584 | 4,400 |

All four WebSocket cases, eight EtherNet/IP cases and one Telnet case
passed SV. The focused action and logging checks matched 212, 11,465
and 1,020 records respectively. Details are in websocketframes2139.log,
httpframes2139.log, enipframes2141.log and telnetframes2143.log.
WebSocket payload limits from four to 32 bytes exercise skip accounting
and frames that are still open at EOF. The EtherNet/IP cases cover
multiple items in one PDU, bsize without content and truncated UDP
previews. The Telnet input includes an unterminated final line.
At v2144 all 5,009 Rust tests and Clippy with warnings denied passed.

### DCE/RPC, Kerberos and SMB frame delivery · 2026-12-27

Linux x86-64, reference release 1699232e2e, SV 4419875ec2,
same compiler and build configuration as the December 27 stream checks.
At v2150 check_frames.py compared the 50 capture-backed DCE/RPC cases
in both modes. The remaining SV case is configuration only. All 353,800
events matched, including 39,311 frame alerts and 309,241 frames.
A further 1,050 comparisons on 35 smaller captures matched 85,137
records, including 31,535 frame alerts and 43,912 frames. Compare
numeric flow identifiers, wire order and order within a flow. Independent
flows can drain in different orders at timeout. Check both the first
parser delivery and the retry, depth limits, opposing traffic and
header-only messages. The focused DCE/RPC hook, frame and logger
checks compared 212, 146 and 58 records respectively.

Kerberos matched 944 records in 64 comparisons, including 372 frame
alerts and 228 frames. The hook check matched 739 records. The
inventory check preserved the reference list. SMB passed ten frame
replays with previews bounded by acknowledgment and pending pipe
writes retained across deliveries. See dcerpcframes2150.log,
krbframes2150.log and smbframes2150.log. The three SV groups
passed all 108 cases. All 5,009 Rust tests and all-target Clippy with
warnings denied passed before adding the next frame regressions.

### RPC and NFS frames · 2026-12-27

Linux x86-64, reference release 1699232e2e, SV 4419875ec2, same
toolchain as the December 27 stream comparisons. At v2161, run
`check_frames.py` with both binaries. The NFS group matched 738
replays of all 123 NFS inputs with RPC PDU, stream and combined rules
in passive and simulated inline mode. It compared 735,647 complete
records including 131,840 alerts and 552,198 frames. In six runs
(issue-9194-nfs-xdr-pad-read), independent flows drained in a different
order on shutdown. Numeric IDs, wire order and per-flow order matched.
A further 480 runs on 16 captures exercised individual and combined
child frames, disabled logging and both rule orders with one alert
allowed per packet. All 49,066 events matched, including 7,936 frame
alerts and 35,820 frames. See nfsframes2161.log.

Regression cases include a split CREATE response that consumes two
frame IDs, an incomplete compound reply at timeout, file bytes handed
off before the entire RPC record arrives, loss inside a file, a full
259-slot frame list and fragmented UDP. The inline second READ after
a closed file now reports zero chunks in nfs3-read-toolarge. Preserve
the previous tracker through ACK-only packets. The normal SV run
passed all 123 NFS cases. The Rust run passed 5,013 tests and all-target
Clippy with warnings denied. The focused application checks compared
178 hook, 94 frame and 46 logger records per logger run.

### Implicit TCP frame inspection · 2026-12-27

Linux x86_64, v2168 against the non-ASAN reference at 1699232e2e,
SV 4419875ec. The implicit_frames section of check_frames.py runs
149 protocol and capture combinations in passive and simulated IPS
modes. Frame logging alone, stream content with and without logging,
starts-with, size and negated rules apply throughout. Both types of
application header selectors apply except for DNP3, where C requires
the TCP header. The 2,280 pairs in implicitframes2168.log match all
47,411 records, including 27,285 alerts with frames and 18,030 standalone
frames. Keep numeric IDs and packet order and compare independent
shutdown flows separately. Keep the same baseline loggers in both
engines and leave application transaction loggers off in this matrix.

The TCP stream follows parser updates, including late detection, gaps,
upgrades, long FTP lines and resets. The HTTP response-first request
and CONNECT regression run matched 419,475 events in 1,320 pairs.
All 110 selected SV cases, 5,013 Rust tests and all-target Clippy with
warnings denied passed. The 72 default selector checks and 44 checks
each with parsers enabled and in detection-only mode matched the
reference exit codes.

### SMB stream and record inspection · 2026-12-27

Linux x86_64, v2175 with reference 1699232e2e built without ASAN and
SV 4419875ec. In smbframes2175.log the existing five frame fixtures
passed with logging on and off. The new 49-case matrix in smb_frames
has 14 configurations in passive and simulated inline modes. It
matched 2,097,870 events over 1,372 pairs, including 286,577 alerts
and 1,811,293 frame logs. No pairs differed in raw order in the
separate runs of each rule group. The permanent comparator permits
independent flows to expire in different orders. It retains numeric
IDs, wire order and each flow's timeout order.

The cases cover NBSS and SMB2, both rule orders at packet-alert-max
one, active detection with no frame logging, partial PDUs, gaps and
SMB transaction pressure. Preserve the first three frame slots when
extending the dynamic list to 256. Consecutive ACKs for the same PDU
can release several inspections for one packet. Emit each matching
rule once per frame and packet. Inline inspection can match the same
offset again while it remains in the next window. Both NFS passes
matched 784,713 events. All 49 SMB SV tests passed at v2172. The v2175
unit run passed 5,014 tests and all-target Clippy with warnings denied.

### Frame sizes and raw SMTP history · 2026-12-27

Linux x86_64, reference release 1699232e2e without ASAN, SV 4419875ec.
In target/sizeframes2192.log the two engines agreed on all 942 valid
and 12 invalid declarations from 106 selectors in 19 protocols.
358 paired replays matched 71,323 records, including 12,086 frame
alerts and 59,169 frame logs. HTTP/1 parser completion, gap delivery
and frame-only alerts on partial messages need independent tests.

The v2193 paired run passed both sets of 3,073 SV cases. The separate
record comparator caught a missing preview in smtp-long-DATA-line-02-frames.
The raw matcher, file tracker and frame inspector may retain different
prefixes. Keep the bytes until all three have released them. v2204
passed all 70 SMTP cases. Replacing that group in the comparison output
and repeating --extended matched all 2,208 application counter logs.

target/smtpframes2204.log matched 102 command pairs and 4,413 records,
4,200 pairs with the full 70-case list and 382,199 records, 360 file
and depth pairs with 96,810 records and eight mixed pairs with 208
records. The larger runs compare numeric flow IDs, preserve order per
flow on independent shutdowns and set TCP timeouts to 50,000 seconds
to keep the manager from changing the packet which logs a flow. The
two long DATA line cases use the original SV rules. The minimum sizes
are 0, 1,024, 4,096 and 65,536 with a 4,096 byte window. Both sides
use identical settings. v2205 passed 5,017 Rust tests including two new
tests for frame retention, all-target Clippy and 104 Python tests.

### Trigger packets, frame windows and alert order · 2026-12-27

Same Linux host, non-ASAN C release 1699232e2e7565f30823dbc2964ce0639dc382a1
and SV 4419875ec20d86ac1291ff84addab489aa38870a. The v2226 and v2227
development builds used a local optimization override for the engine.
These runs measure correctness only. The new packet variants enable all
four alert byte fields. They use passive and simulated inline replay
and run with and without a frame logger. The catalog covers 106 selectors
in 19 protocols. Counts include overlapping cases with different rules.

| Run | Pairs | Records | Frame alerts | Frame logs |
| --- | ---: | ---: | ---: | ---: |
| target/sizeframes2227.log, packet variants | 716 | 83,449 | 24,144 | 59,169 |
| target/httpframes2227.log, packet variants | 720 | 142,369 | 12,754 | 129,555 |
| target/smtpframes2226.log, packet variants | 1,120 | 74,470 | 53,802 | 20,588 |
| target/httpframes2227.log, other variants | 1,320 | 419,475 | 44,988 | 345,480 |

All matched. Within a flow the comparison preserves delivery order
and numeric IDs. Independent flows can finish in different orders at
shutdown. TCP timeouts of 50,000 seconds isolate the frame comparisons
from background expiry. SMTP also repeated the previous 4,670 comparisons
and the size catalog repeated its 358 pairs. v2229 passed 4,243 engine
tests and 779 tests in other components. Strict Clippy and 104 Python
checks passed.

The HTTP comparison caught a problem when an expired transaction and
a live transaction both triggered the same frame rule on one packet.
Both deliveries now use its detection rank. The stable tie preserves
newest transaction first. A separate file log check found missing packet
and flow variables when the file was serialized before packet inspection
finished. The queue now collects the variables before writing the log.

### Flow management and NFS shutdown · 2026-12-27

Compared on the same Linux host against the non-ASAN release at
1699232e2e7565f30823dbc2964ce0639dc382a1, with SV at
4419875ec20d86ac1291ff84addab489aa38870a. Development binaries with
a local engine optimization override are for correctness checks only.
The v2240 single-worker audit repeated the v2193 application profile
on all 1,829 unique inputs. Each mode uses the original reference logs.

| Application records | C | Rust | Inputs differing on flow reason, before | After |
| --- | ---: | ---: | ---: | ---: |
| Passive | 174,655 | 174,656 | 39 | 26 |
| Simulated IPS | 191,888 | 191,888 | 38 | 24 |

The extra passive SIP anomaly occurs in repeated C runs too. The reason
counts use the full-record audit's field comparison. Identity checks
use oriented tuples, VLAN, start and occurrence, since public IDs can
collide. Replayed 47 passive and 46 inline inputs with differences 13
more times on C. With the original logs included, 10 passive inputs
and 9 inline inputs still have at least one flow reason outside all 14
reference runs. On flowbits-prefilter-14-multigroup alone, this affects
118 passive and 778 inline flows out of 2,001. Keep the differences in
the report. Neither a single C run nor a wall-clock Rust poll gives a
stable ordering. See target/recordsapp2240.json, recordsappips2240.json
and timeout-repeat2240.log.

v2244 used only the shared worker clock at shutdown and rechecked the
45 maintenance settings, two 400-flow replays and the TCP suite. When
NFS detection is enabled, request inspection must see a completed READ
even when the file logger has already advanced. The request-map
eviction fixture now delivers 72 alerts in simulated IPS with no file
or NFS logger. All 984 replay pairs matched on the original timeout
defaults, including alert totals, timeout direction and ports, TCP and
UDP transaction counts and the two worker eviction counters.

### HTTP byte-range budgets and lifetime · 2026-12-27

With the HTTP/1 memcap set to one byte the old Rust HTTP/2 replay
logged the two 20-byte pieces but missed the complete 40-byte file.
v2248 matched the complete transfer in either order. The expanded
check_http_ranges.py compared 78 HTTP/1 and 44 HTTP/2 budget settings
and transfer orders, four path and filename pairs, 16 idle expiry cases,
12 detection and storage cases, 192 files and sidecars and 90,112 bytes
of HTTP/2 data. With a four-second timeout, an unrelated packet just
before the exact deadline keeps a partial download. A packet just after
it releases both the delayed bytes and any HTTP/1 stream allocation.
v2248 passed 4,247 engine tests, 779 component tests and strict Clippy.

In the mixed http2-range capture the two versions share a download.
All 18 reference AutoFP runs on this host reported 2,096 bytes of
http.memuse after delivering six files. All 18 single-worker runs
reported zero. Rust releases the charge with the final consumer and
reports zero in both modes. This also affects subslice/subslice-01,
which reuses the capture. Keep this discrepancy visible. The opening
and completing parser can differ with worker scheduling.

### TCP limits, inline delivery and expiry · 2026-12-27

Same host, 1699232e2e release and SV 4419875ec as the flow timing
study above. Used development binaries for correctness. The first
policy sweep found 54 differences when every segment allocation failed
and 16 more involving pass-flow and missing sessions. A refused insert
must leave wire sequence tracking intact without advancing a protocol
probe. Applied session and midstream policies in packet order even on
a FIN or reset when no new TCP state was available. v2273 matched 776
replays, 153 invalid settings, 197 segment comparisons, 76 stream rule
pairs, 16 reassembly declarations, 18 policy pairs and 47 traces.

The expanded segment check compared 352 application replay pairs and
895,268 records. Compared all events apart from stats using the ordinary
flow-ID mapping. Packet indices, timestamps, event order within a flow
and file information remain significant. Compared all counters under
tcp, app_layer, ips and exception_policy. HTTP/2, NFS, RDP, RFB, SMTP
and TLS use unmodified inputs from SV. Caps range from 4 KiB to 1 MiB.
v2273 passed. The focused checks also found these differences.

- At 16 KiB a duplicate inline buffer stopped tls-too-many-sans after
  13 accepted packets instead of 15. A partial MIME line stopped
  smtp-file-data-01 at 73 instead of 98. Both verdict streams now match.
- Matching counters alone missed 18 extra RFB and NFS records across
  the original small-cap sweep. The inline drop ends those transactions
  without a timeout log. Passive RFB can log the error on a wire packet.
- In three TLS 1.3 draft captures the peer still needed a parser callback
  after raw inspection ended. Transferring unfinished bytes restored
  the reference timestamps and packet numbers. The original frame
  checks matched 2,112 TLS, 336 RFB and 64 implicit RDP replays.
  The SMTP checks matched 102 ordinary, 4,200 frame, 1,120 packet,
  360 depth and eight mixed pairs.

The enip-keywords input crosses several years in 776 packets. v2240
expired one flow while 14 reference runs kept all four until shutdown.
Allowing one batch for manager startup fixed this case. v2273 matched
256,040 ordered packet alerts and 1,186 flows in 622 protocol pairs.
Across the repeated C samples from the earlier study, v2264 reduced
the number of inputs with a reason outside all 14 reference runs
from 10 to seven in IDS and from nine to seven in simulated IPS. The
differences still include 43 and 628 flows on flowbits-prefilter-14-multigroup
respectively. See target/to2264.log. v2274 passed 4,254 engine tests,
779 component tests and strict Clippy.

### Conditional PCAP and stream windows · 2026-12-27

On the Linux reference above, v2280 and the non-ASAN C release matched
632 single-worker comparisons in target/pcap-history.fb3w1sp_. The check
compares all filenames and PCAP file bytes (7,021 records), EVE alert
timestamps, directions, packet sources, packet numbers, transaction IDs,
pcap_log statistics and TCP segment pool and cache counts. The cases
exercise wire, raw and URI matches, tag and alert logging, split requests
and responses, 0 to 32,768 byte HTTP minima, three stream chunk sizes,
tied timestamps, FIN and EOF with or without an ACK. Repeat with
engine/check_pcap_history.py. The 4 AutoFP replays, 30 ring restarts
and 76 stream settings cases also passed. The earlier v2279 build
matched 197 segment allocation cases, all 895,268 events in the 352
application window pairs and 776 policy runs with 153 invalid startups.
v2280 passed 4,256 engine and 779 component tests and strict Clippy.

With the v2193 reference logs and unchanged input manifests, v2280
replayed 1,829 captures per mode. Passive event totals were 174,655 C
and 174,656 Rust. Both had 191,888 in simulated IPS. The full comparison
still found fields differing on 32 and 29 captures respectively,
including flow reasons on 24 and 21. TCP statistics differed only in
session and segment pool and cache counts. Segment pool counts differed
on 66 and 29 captures (absolute sums of 101 and 90). These results
exclude detection rules. See target/recordsapp2280.json and
target/recordsappips2280.json. An additional long-timeout experiment
using 2,000,000,000 seconds logged one extra closed file in Rust on
transform-base64-7296. That experiment changes flow grouping and does
not describe the stock timeouts.

### 2026-12-27 · Spare capacity and the manager clock

Linux x86-64, reference 1699232e2e release without sanitizers, SV
4419875ec. The v2295 comparison in engine/check_flow_memory.py matched
six spare pool sizes, two forced admission cases, six budgets, 18
resource policies, ten master policies and 100,001 ordered alerts.
On threshold-cache-bounded, both single-worker builds picked a forced
victim in row 12166 and refused 2,433 flow allocations. The rotating
search evaluated 17,032 rows. In one reference IPS run a busy lock took
the place of a rejection (one busy and 11,412 rejected, versus zero
and 11,413). Partition-local state and concurrent locks remain relevant.

The v2290 manager passed 1,184 application threshold pairs, 22 worker
threshold cases, 1,990 application action pairs, 744 stream action
pairs and 260 application record pairs (two with variable retirement).
v2295 matched 632 conditional PCAP pairs and 622 protocol packet replays.
At default timeouts the C release retired two idle flows before shutdown
on 19 of 20 tls13-draft19 runs with 16 KiB of reassembly memory. A
one-day TCP timeout kept them until shutdown on all 20 runs. The segment
window test now uses this timeout for both builds and retains the
complete record and counter checks. The corpus uses the defaults.

Against the v2193 C logs on 1,829 captures per mode, v2295 had 174,656
passive events against 174,655 (variable SIP anomaly) and 191,888 each
in simulated IPS. Differences remain on 30 and 26 inputs, including
flow retirement reasons on 20 and 17. Comparing per-flow reasons on
the v2290 schedule with 14 reference samples left two passive flows
on two inputs and three inline on two. Another 24 samples per selected
input and mode reproduced three of those five. One flow per mode on
lua-transform-10-bug-8173 remained outside the observed set. This is
a sampling exercise, not a pass criterion. Changing the initial poll
by byte volume moved variation to a different capture and was discarded.
TCP allocation counts from the segment pool differed on 67 and 28
captures, with absolute differences summing to 102 and 89. Other TCP
differences were limited to session and segment cache or pool counts.
See target/recordsapp2295.json and target/recordsappips2295.json.

All 4,260 engine tests, 779 component tests, 104 Python tests and
strict Clippy passed. In target/compare.jsmsXckR both builds passed
3,073 paired SV cases and the auxiliary comparisons through inventory.
An edit to the running script changed its offsets and the shell exited
2 after inventory. This attempt does not count as a clean script run.

### 2026-12-27 · Clean source and installed survey, v2295

Linux 7.3.9-arch1-1 x86-64, rustc 1.100.1, GCC 16.2.1, C release
1699232e2e without sanitizers, SV 4419875ec. target/source.piaynsrP
passed the bare Cargo build, all four binaries, 5,039 tests, registration
reconciliation and native audits. The archive had 456 local inputs,
172,506 Rust lines, 241 C/header lines and 57 C test lines (99.83% Rust
including tests). target/release.xzf0zns2 passed staged installation,
C and C++ packet, flow, DNS and EVE consumption, static and shared
linking and plugin failure cleanup.

The installed binaries passed the private network and IPC checks.
target/multidev.hez_ryb4 exercised the two-device capture modes.
target/live.ssmpzeqe checked filtering, reload rollback, publication,
reopen and shutdown. target/affinity.fjxfxuza checked 24 bidirectional
flows, idle expiry, periodic statistics and socket shutdown.
target/nfq.7icyawco checked delivery, verdicts, marks and counters.
The existing namespace restriction on replacement still applies.
target/socket.9u4ci7m9 and target/daemon.4opl303f cover queued replay,
rule replacement, command clients and PID overrides. No system service
or host interface was changed.

Under the unmodified reference configuration the strict Rust survey
target/survey.io45pw94 passed 3,375 of 3,471 and skipped 96, compared
with 3,386 and 85 for C in target/survey.rtvrs3j9. The 11 additional
LIBNET cases are included in the paired offline suite. No case failed.
The complete survey comparisons are target/statsstock2295.json,
target/auditstock2295.json and target/varstock2295.json.

* Of 2,399 application counter trees, four differed on the previously
  variable SIP capture. Rust counted one more ftp_data and failed_tcp
  flow on sip-content-length, sip-response-line, sip-stat-msg and
  sip-via. No decoder counter changes. Of 2,400 final statistics pairs
  2,277 differed across 36 fields including last_reload, uptime,
  manager, recycler and allocation counters. The mixed-range cases
  retain the 2,096-byte reference difference described above.
* The full-record audit compared 1,263,910 C and 1,263,914 Rust events.
  There were 169 strict flags and 60 after the diagnostic projection,
  including 37 with flow retirement differences and eight with linked
  FTP flow ordering differences. Keep the strict report. The projection
  is for diagnosis only. The delivery audit flagged datasets-lua-01,
  bug-6942-6887-defrag-eth-ip-gre-ppp-ip-udp-data,
  detection_filter-distinct-srcport, subslice-01 and
  detection_filter-ids-by-flow-vs-by-src. The delivery differences
  include packet selection in multithreaded runs.

### 2026-12-27 · Endpoint and stream output, v2307

On the same Linux release pair (1699232e2e, SV 4419875ec), the optimized
port passed check_eve_addresses.py with 156 pairs and 11,856 EVE records.
Each pair compares two simultaneous EVE outputs plus the complete fast,
TCP data and HTTP body logs. Vary Ethernet headers per packet, VLAN,
IPv6 compression, DNS versions, transaction and packet alerts, and
metadata. The forwarded IPv6 address stays in its original spelling.
The fast path and the enriched path still agree byte for byte in unit
tests. Separately v2303 matched 4,796 records on all 67 DNS, local DNS,
transaction, error and v2 cases with both versions, both Ethernet
settings and both verdict modes (536 pairs).

check_stream_logging.py matched 588 pairs, 4,674 files and 65,412,900
bytes. It covers ordinary and HTTP data with and without a final ACK or
FIN, partial acknowledgements, inspection depth, raw settings, stream
rule groups and disabled detection. It checks each text log and all raw
files. Fixing the hash seed with --no-random preserves the shutdown
order of responses on different flows. With a random seed either order
occurred in C on the IPv6 test.

At byterange.timeout=0 the C single-worker release could retire an
incomplete range before the last sample. In 32 repetitions of the
second HTTP/2 block it released 20 bytes twice. In 32 repetitions of
each HTTP/1 block it released the parser allocation three times each.
check_http_ranges.py now advances the clock one second on another
connection for zero-timeout checks. All 320 additional reference
samples agreed with Rust on that sequence. The one-day timeout in the
segment test and the explicit clock step here are local to those checks.

v2307 passed all 5,039 unit tests, 104 Python tests and strict Clippy.
On 1,829 application replays per mode against the original C sample the
event totals remain 174,655 versus 174,656 passive and 191,888 each
inline. Full-record flags affect 29 passive and 26 inline captures.
TCP allocation deltas are unchanged from v2295.

### 2026-12-27 · Clean service replay and application transitions

The non-sanitized x86_64 Linux baseline remains 1699232e2e with SV
4419875ec and Rust 1.100.1. Full build identifiers and measurements
are in [COMPATIBILITY.md](COMPATIBILITY.md). target/paired2295.log
finished the full paired script with no errors. The v2308 clean archive,
staged package, stock survey and ten service swaps use target/clean2308.log,
target/release2308.log, target/stock2308rust.log and target/perf2308-*.log.
See target/survey.iydzfais/results.tsv for individual outcomes.

engine/check_connect.py uses SV bug-2482-01 with the same six TCP, HTTP,
TLS, detection and packet-size rules in each engine. Retain the wire and
detect/log sequence, then check the complete records in each flow including
timeout order. Use the stable flow labels from check_protocol_packets.py.
The TCP new and closed timeouts are 500 seconds and --no-random fixes
the inspection windows. Compare guessing off and limits 0, 1, 4, 16 and
255 in passive and simulated IPS. target/connect.jilgc26q passed all 12
pairs with 186,684 alerts, 34,558 guesses and 3,180 final flow records.

- On a successful CONNECT, data from the old exchange cannot identify the
  tunneled protocol. The response can first arrive on an EOF delivery.
  The synthetic rule checks precede the packet completing that response.
  Only keep the last parser for attribution while guessing is enabled
  and the new protocol is undecided. The request stays at header progress
  while the response cursor advances. WebSocket has the opposite behavior.
- Use the server record version even while the first server message is
  incomplete. A second FIN alone cannot advance both TLS directions to
  finished. A reset updates its own direction. In passive mode the peer's
  unacknowledged data is drained at timeout. The SMTP detection case in
  check_tcp_counters.py also needs the TLS flow count on reset. Keep the
  counter even when there is no notification on a subsequent packet.
- v2318 passed 5,041 Rust tests, 107 Python tests and strict Clippy. The
  release replay of 1,829 inputs per mode reported 174,655 C and 174,656
  Rust records in passive mode and 191,888 on each side in simulated IPS.
  The respective full-record flags cover 29 and 26 inputs, including
  20 and 17 with different flow retirement reasons. The subsequent
  reset notification change passed both application counter modes for
  smtp-tls-protodetect, bug-2482-01 and bug-7851-01.

### 2026-12-27 · Transport record preparation

- In v2321 the flow recycler can own an encoded line for a plain UDP or
  TCP record. Paths with callbacks, enrichment, policy or special fields
  retain the mutable event. The direct and general encoders are compared
  byte for byte in engine/eve/transport.rs. Application records also avoid
  constructing a flow object that would be immediately discarded.
- Both modes retained the v2318 counts and full-record flags on 1,829
  inputs in target/recordsapp2321.json and target/recordsappips2321.json.
  The IPv6 output check matched 156 pairs and 11,856 EVE records with
  three text logs. All 12 CONNECT pairs passed.
- Preliminary timing in target/timestudy.h67ydvze compared v2318 to
  v2321, pinned to core 3 for five alternating rounds after warmup.
  Median elapsed seconds fell from 0.783 to 0.728 for the mixed 10,000
  flow workload and from 0.814 to 0.779 in simulated IPS. UDP took
  0.312 vs 0.296 at 10,000 flows and 0.230 vs 0.231 at 200 flows.
  Peak resident memory increased by about 1 to 2 MiB. Compared the fast
  logs, ordered non-flow events, flow records after sorting and selected
  counters. Another suite was running on the host. Use the independent
  staged comparison for release decisions. Removed an inlining trial
  that did not give a consistent further improvement.

### 2026-12-27 · File callbacks and storage, v2335

- v2319 completed engine/verify.sh --compare in target/compare.qsSGOoMo.
  Each side passed 3,073 tests with zero failures and skips. The run
  included 108 focused checks. The file metadata comparison was added
  afterwards. The active stock YAML had 312 wired, 59 inactive, six
  partial and one metadata setting.
- The v2334 development build passed all 5,045 Rust tests and strict
  Clippy. With the v2335 checker, 235 file metadata pairs matched 1,426
  EVE records including 174 alerts, 626 file callbacks, 232 sidecars
  and 184 published objects. Compare the ordered records, every Lua
  field, the relative names and parsed sidecars, and the bytes and
  SHA256 names of published objects. Both processes use the same local
  magic database. Reproduce with the captures in verify/master and the
  synthetic inputs generated in check_file_metadata.py.
- The reference can leave a 17-byte unpublished write under filestore/tmp
  in nfs3-01. Rust has no such temporary file after shutdown. Compare
  only published objects. For short truncated shares the sidecar can
  precede forced type lookup by EVE. Compare each channel independently
  and retain the difference between channels. The three NFS inputs
  also run with --disable-detection.
- The generic file.magic replay on output-eve-ftp-data previously
  produced 46 alerts instead of 19 because 27 HTTP NOTIFY bodies were
  treated as uploads. For SMTP, the first 758 bytes could determine
  the type at packet 28 while the larger data window waited until
  packet 91. For SMB do not perform a final type lookup for a rule on
  an unfinished short transfer when inspection ends.
- Expiry verification now independently checks the native HTTP memory
  release and the 20-byte delayed range block. In 300 paired clock
  probes seven reference samples still held that block after expiry.
  When the entire reference sample equals the last pre-expiry result,
  record it and allow two more reference samples. Require exact equality
  to the one native sample. Any other difference fails immediately.
  Repeated all 16 expiry cases 15 times after this change.

### 2026-12-27 · Body limits, file selection and clean build

- v2338 in target/source.IiNCdHJS built all four programs with bare
  cargo build. Bare cargo test ran 5,047 tests including 4,268 engine
  tests. The native audit found 173,365 Rust lines and 298 local C or
  header lines, including tests. All 2,834 C registrations and 142
  moved Rust tests reconciled. In target/release.gtjfwpuc the CLI,
  companion tools, shared and static clients, C++ client, plugin
  cleanup and Lua checks passed.
- The stock YAML survey in target/survey.xfv7f9dc passed 3,375 and
  skipped 96 out of 3,471. The reference in target/survey.rtvrs3j9
  passed 3,386 and skipped 85. The 11 LIBNET feature skips are tested
  separately. The strict record comparison flagged 167 of 3,375 pairs
  and the diagnostic projection left 58, including 36 flow retirement
  reasons and seven linked FTP flow order differences. The
  threshold-rule-flow-backoff protocol label now agrees. This case
  still differed in HTTP timing and flow retirement. Retain all three
  reports in target/{stats,audit,var}stock2338.json. Four application
  counter trees still differ on a variable SIP capture. The delivery
  differences were datasets-lua-01, bug-6942-6887-defrag-eth-ip-gre-ppp-ip-udp-data,
  subslice-01 and detection_filter-ids-by-flow-vs-by-src.
- v2338 and v2341 passed the expanded file metadata comparison of
  353 pairs, 1,758 EVE records including 270 alerts, 744 Lua callbacks,
  300 sidecars and 252 objects. In the 90,112-byte HTTP/2 replay a
  16 KiB depth leaves one complete 8,192-byte DATA frame. Emit the
  truncated response on packet 10, previously reported on packet 32
  at timeout. Both directions and both modes matched on 17 depths.
- v2341 also passed 268 file selection comparisons with 462 alerts,
  496 Lua callbacks, 222 sidecars and 203 objects. The plain HTTP
  file.data selector covers POST and PUT. Multipart hashes cover
  individual file data. Size and hash checks use the same completed
  part, while the name or data can match another part. Forced file
  classification runs after alerts. Do not show a completed digest on
  an open part. Store configuration booleans use the common parser.
  All 5,047 Rust tests and strict Clippy passed.

### 2026-12-27 · Output cost and repeated application buffers

- v2343 through v2346 emit HTTP metadata and alerts directly when no
  enrichment or alternate output requires a mutable event. Reuse the
  signature and flow serializers. Borrow the DNS alert payload until
  output. Unit checks compare the complete records with the mutable
  path. Replaying 1,829 inputs in both modes at v2356 changed only the
  order of IKE payload names relative to v2345.
- The 10,000-flow DNS and HTTP measurements used the same private
  captures and alternating Rust builds on CPU 3. Median passive elapsed
  times changed from 0.706 to 0.659 seconds for v2341 to v2343, from
  0.638 to 0.575 for v2343 to v2345 and from 0.579 to 0.544 for v2345
  to v2346. Simulated IPS times changed from 0.742 to 0.697, 0.675 to
  0.605 and 0.606 to 0.559 respectively. See target/timestudy.5hq_9zpw,
  target/timestudy.lla5sfic and target/timestudy.o9pda6ns. The subsequent
  lazy flow table trial increased memory without a reliable time gain
  and was dropped. Use the installed swap for release comparisons.
- The v2338 and v2348 paired SV groups passed 3,073 cases per engine.
  Focused hook checks then stopped on a Modbus and an SMTP timer
  respectively. On Modbus cap 1, early delivery occurred on 13 of 160
  C replays and one of 40 Rust replays. On smtp-errors each engine ran
  72 times at the default alert limit and at caps 1 and 3. Early
  expirations occurred on 15, 15 and 14 C replays and on 11, 10 and 14
  Rust replays. Every sample matched its complete sequence under the
  timer checks in engine/README.md. The paired v2357 hook check passed
  including a C SMTP expiry and a Rust Modbus expiry.
- check_sticky_buffers.py matched 429 declarations and 8,912 alerts on
  168 passive and simulated IPS pairs. check_record_lists.py matched
  360 additional declarations and 4,331 alerts on 120 pairs at v2366,
  including 914 alerts on 40 TLS pairs. Preserve the DNS question,
  MQTT topic, TLS direction and multipart part boundaries in these
  checks. A single TLS transaction can alert in both directions. The
  full random and its two subfields can become available on different
  packets. Added direct Rust checks for multiple sizes, window offsets,
  list cursors and per-direction progress at v2367.

### 2026-12-27 · State, hooks and TCP shutdown

On rust-rewrite/v1, compare the optimized release C executable from
1699232e2e against the local Rust build on Linux x86_64 with SV 4419875ec.
Use the reference directory from PLAN.md and run each check from the
source root, for example

```sh
for check in application_state transaction_bits application_shutdown response_detection
do
    python3 -B "engine/check_${check}.py" "$SURICATA_REFERENCE/src/suricata" target/debug/suricata
done
```

- `target/hs2386-application_state.log` matched 18 pairs of signatures
  on 74 application cases in both modes. All 2,664 comparisons and
  38,267 ordered records matched. The threshold and action checks also
  matched 1,184 and 1,990 pairs, including 9,327 suppressed alerts.
- `target/tb2400-transaction_bits.log` matched 95,404 alerts across
  3,136 replays. Exercise 14 rule sets on 192 hooks in 36 protocols.
  Two names, a failed predicate, a silent writer and readers in later
  phases exercise transaction identity. Compare detection and IPS
  counters apart from the engine reload timestamp. The state and bit
  checks preserve wire order and per-flow order through shutdown.
  Independent timeout walks have different hash orders. Relabel flow
  IDs using the corresponding flow events. Sort the unordered IKEv1
  payload names.
- `target/s2405-application_shutdown.log` matched 246,456 values across
  504 comparisons. Replay 110 distinct captures in both modes with and
  without frame logging. Four cases also exercise four nonempty groups.
  Compare decoder, application, TCP, IPS, selected flow and alert counters.
  Exclude memory, pool and cache values, timer batch sizes and manager
  and recycler scheduling. Hold the long Modbus, SMTP errors, FTP data
  and SMB1 captures until shutdown using large TCP timeouts. The bit
  check uses those timeouts on the first three.
- `target/t2405-response_detection.log` matched 3,072 HTTP flows, 3,408
  transactions, 4,336 alerts and 5,872 frames. Generate 256 independent
  conversations, changing method, port, presence of a length header,
  ACKs and the close sequence. Run passive and simulated inline with
  and without frame logging for disabled midstream detection, default
  probes and a moved HTTP/2 port. Check all non-statistics EVE records
  by flow, retaining packet numbers, timestamps and cross-type order.
  Check global wire order for alerts, drops and frames. Compare the
  application and IPS trees, alert totals and pending worker deliveries.
- `target/recordsapp2402.json` compared 174,655 reference and 174,656
  candidate records on 1,829 inputs, flagging 30 captures. The simulated
  inline report compared 191,888 records on each side and flagged 25.
  Differences from v2385 were limited to unordered IKEv1 payload names.
  These are comparisons against stored reference output. They do not
  replace a fresh stock SV run or a clean deployment comparison.

### 2026-12-27 · Control protocols and paired transactions

Compared Linux x86_64 on rust-rewrite/v1 through v2432, C release
1699232e2e and SV 4419875ec. For build features and the two reference
paths see [COMPATIBILITY.md](COMPATIBILITY.md). Run from the source root.

```sh
for check in ftp_upgrade ftp_probes paired_transactions
do
    python3 -B "engine/check_${check}.py" "$SURICATA_REFERENCE/src/suricata" target/debug/suricata
done
```

| Check | Flows | Alerts | Frames | Additional evidence |
| --- | ---: | ---: | ---: | --- |
| ftp_upgrade | 168 | 268 | 248 | 492 FTP transactions and 208 anomalies |
| ftp_probes | 1,248 | 964 | 1,470 | 928 FTP records, 336 SMTP records and 864 anomalies |
| paired_transactions | 256 | 802 | 2,273 | 49 accepted or rejected forms across seven protocols plus shared TLS/QUIC searches |

Each comparison runs with and without simulated IPS. The tests exercise
frame logging, generic transport headers, alternative FTP ports, midstream
pickup, incomplete and pipelined messages, invalid direction combinations,
and single versus full pattern contexts. A separate run of the inferred
protocol check matched 189 declarations and 156 alerts. The rule report
and analysis comparisons matched 87 startup reports, 1,517 JSON reports,
109 pattern lists and seven file sets.

The transaction comparator uses the same flow ID grouping as
check_protocol_packets.py. It compares alerts, drops and frames in wire
order and all records within each flow. It also compares application and
IPS counters, alert totals, TCP pseudo packets, and the worker counters
for retired flows needing work and packets generated for that work.
Neither record counts alone nor the presence of a final ACK establish
that both engines completed the same inspection work.

The v2405 paired run exposed a missed DOH2 transaction-bit read. When a
response sets a new bit the earlier request hook can become eligible for
inspection. Replayed all 39 h2 cases and 3,136 transactional comparisons
after fixing the scheduling. Dedicated FTP, SMTP, LDAP and IMAP case
groups passed independently. The upgrade tests cover the control flow
and parser handoff. Data transfer lifetimes and concurrent control
connections have separate tests in check_ftp_channels.py and
check_ftp_workers.py.

### 2026-12-27 · SMTP at the end of a stream

The v2417 paired run in target/compare.cKl7PCzY passed all 3,073
cases on each build without skips or failures. The inventory covered
36 parsers, 94 SV lists and 117 focused checks. It precedes the
later protocol and signature work in d8fa9e0c4b and ec3bf32115.

For the new SMTP shutdown comparison use the same release C build
(1699232e2e, Linux x86_64) and SV revision (4419875ec) as above.

```sh
python3 -B engine/check_smtp_shutdown.py "$SURICATA_REFERENCE/src/suricata" target/debug/suricata
```

The test varies the first command, pipelining, acknowledgement,
response length, FIN order, half closes, resets and an open capture.
The 224 flows run under 16 configurations including frame logging,
midstream, passive and simulated inline modes and two rule sets.
At v2437, all 3,584 flows, 5,564 alerts, 10,800 frames, 8,368 anomalies
and the selected counter trees matched. The broader shutdown check
matched 246,456 values in 504 comparisons across 110 captures.

A passive ACK can advance the response parser while running request
inspection. The final request hooks at shutdown precede any additional
reply bytes. A server-initiated close can expose a short reply that
an open capture leaves with the detector. The trial at d8fa9e0c4b
incorrectly advanced that reply at capture shutdown. Reproduced with
smtp-rset-starttls in check_transaction_bits.py, corrected in ec3bf32115
and extended the checks to both directions. The complete transaction
bit comparison passed again with 95,404 ordered alerts.

### 2026-12-27 · Packet and application alert queue (v2442)

On the Linux and SV revisions above, run `python3 -B
engine/check_alert_queue.py REF RUST` from the source root with the
release reference. The check varies the relative order of packet and
application signatures. It uses limits of one, three and six and tests
packet passes and drops at a limit of two. All 1,664 comparisons matched
including the ordered EVE events, detection and IPS counters, 25,127
overflows and 105,585 fast alerts. Check the fast log byte for byte.
Use the same EVE relationship checks as check_protocol_packets.py and
exclude the detection engine reload clock.

The optimized Rust application replay matched the previous v2426
differences or improved on variable IKE list ordering. The 1,829 inputs
per mode produced 174,655 C and 174,656 Rust records in passive mode and
191,888 each under simulated IPS. See target/recordsapp2442.json and
target/recordsappips2442.json for the 29 and 26 remaining differences.
The queue checks do not establish parity on earlier direct callbacks or
on a group exceeding the EVE delivery byte bound.

### 2026-12-27 · Open FTP transactions (v2444)

The paired v2438 run stopped in the implicit frame checks on
ftp/ftp-too-long-command-mid-slice with simulated IPS. Both stream
frames had the correct fields but the reply preceded the request.
Reproduced in two other cases and added an open connection with an
unanswered HELP request to check_ftp_probes.py. The latter also showed
that passive inspection sent reply alerts before the request frame.
Separate the two timeout packets before the unanswered transaction.
The 41 FTP inputs matched in both modes with logging and with a stream
size signature. The extended check matched 1,280 flows, 1,016 FTP and
336 SMTP records, 1,028 alerts, 1,502 frames, 864 anomalies and the
selected counters. The upgrade, paired and SMTP shutdown checks passed.

### 2026-12-27 · Mixed application signatures (v2447)

Interleave different transaction, frame and hook rules on each shared
fixture in check_alert_queue.py. The first run on a8eb2564cf found
173 ordering or selection differences in 1,488 alert comparisons.
The initial ordering fix left 70 packet pass differences in the 1,488
action comparisons. An application pass can arrive after a different
inspection pass has already rendered records. Apply the cutoff to
those records and retain the overflow count of any independent
synthetic packets. The new run matched all 4,640 combined comparisons,
82,233 overflows and 169,083 fast alerts. A separate large SIP record
test with EVE packet data enabled still exposed premature writes above
the 1 MiB delivery buffer. Run it separately when checking that bound.

### 2026-12-27 · Large alert groups (v2450)

Run `python3 -B engine/check_alert_pressure.py REF RUST`. Generate a
single SIP OPTIONS request, attach its packet to EVE alerts and vary
initial packet action, passive or inline inspection and queue limits
1, 25 and 255. At 25 records a packet pass on 3fc3240410 wrote 17
earlier application alerts before the final decision. Keep provisional
alerts separate from the transaction flush budget. Share the repeated
encoded packet by exact byte equality and reconstruct a full line per
write. The 18 comparisons matched 1,124 fast alerts, 14,223,040 encoded
packet bytes, ordered records and detection and IPS counters.

For a memory spot check increase the SIP body to 4,300 lines with
255 slots. A local debug build with the new buffering used 55 MiB
peak RSS before sharing and 37 MiB after. Compared with the unshared
implementation, the alert, pass and drop runs on a 3,100-line body
produced byte-identical EVE records excluding final statistics. Two
optimized runs per action with EVE redirected to /dev/null used
19,212–20,092 KiB and 0.01–0.03 s with the larger body. These are
single-packet diagnostics, separate from the installed swap series.

### 2026-12-27 · IMAP COMPRESS delivery (v2451–2452)

The v2447 paired SV runs passed all 3,073 cases per engine. In
check_frames.py, imap-compress with PDU and stream rules and a limit
of one produced 88 records in C and 87 in Rust. The wire limit had
replaced separate limits on two synthetic packets. Preserve and restore
the wire queue and packet decision around protocol changes. The 560
IMAP pairs matched 204,616 records and 63,133 frame alerts. FTP
upgrades, port probing, SMTP shutdown and the paired signature suite
passed. A Rust test covers competition in both directions followed by
another match on the triggering packet.

### 2026-12-27 · Protocol registration and terminal work (v2453–2459)

The C release on 1699232e2e, SV 4419875ec and the same Linux host
were used for the following comparisons.

- 9faab82d46 separates HTTP CONNECT frame selection from later alerts
  on the original wire packet. The two HTTP groups matched 2,040
  replays and 561,844 records. Twelve proxy runs matched 186,684
  alerts, 34,558 guessed transactions and 3,180 flows.
- check_probe_ports.py matched 716 comparisons, 4,472 flows, 3,404
  frames and 8,688 records. Compare wire and per-flow order with the
  normal flow labels, plus application, IPS, detection, TCP pseudo and
  flow worker counters. Vary midstream and simulated IPS independently.
  A YAML sequence and a scalar containing a port list differ. The
  RFB detection-ports leaf is inactive in the reference, bringing
  the stock inventory to 311 wired, 60 inactive, six partial and one
  metadata. An exploratory LDAP dp=any comparison exceeded the 30 s
  reference startup limit. The recurring check uses bounded ranges.
- Closed ENIP requests and incomplete RFB version exchanges require
  worker inspection in both directions. Detection-only sessions release
  the initial probe bytes without parsing them again at shutdown.
  All 5,075 Rust tests and strict Clippy passed.

### 2026-12-27 · PostgreSQL and StartTLS (v2460–2463)

- On 1699232e2e and SV 4419875ec, target/compare.CdxAr7wA passed
  3,073 cases per engine before the separate application counter
  comparison found the missing LDAP flow count on
  ldap-starttls-client-hello. The LDAP group also missed one in
  ldap-starttls. The new TLS parser could overwrite a deferred count
  from the retiring parser. Count that protocol before handing off.
  Both groups and PostgreSQL passed 71 cases and 41 counter trees on
  the corrected build.
- check_pgsql_delivery.py matched 172 comparisons with 204 transaction
  logs, 252 frames and 1,032 flows, including configured port aliases
  and lists, startup without a reply and incomplete pipelined queries.
  PostgreSQL implicit frames matched 9,687 records in 432 replays.
  Compare all logged fields with the usual flow ID labels and per-flow
  shutdown ordering. The v2462 packet comparison matched 256,040
  alerts and 1,186 flows in 622 replays.

### 2026-12-27 · UDP and output registration (v2464–2466)

On 1699232e2e and SV 4419875ec, the revised port check matched 5,480
flows and 9,904 records in 888 comparisons. NTP, TFTP and SNMP now
use the configured UDP port groups. The firewall and transaction
paths use the same datagram selection. All 261 transport replays passed.

The 178 output registration cases include 26 expected startup failures.
Compare diagnostic severity, message, component and exit status, excluding
C file and line numbers. The 354 destination configurations for 24
protocols, 54 logging environment checks and 24 DNS version and startup
checks also passed. v2466 passed 5,077 Rust tests and strict Clippy.

### Embedded output with plugins · 2026-12-27

On Linux x86_64, v2469 and v2470 both passed engine/check_embed.sh,
including the C, C++ and Rust examples, single and autofp event bytes,
1,600 keyword decisions, failed startup cleanup, tenant reload and
rollback. The file side uses the configured recyclers even with a
plugin. Borrowed callbacks run synchronously on the owner. The
multi-output example explicitly disables ENIP to match the stock
engine/suricata.yaml used in the other runs. Retain the byte checks,
including protocol counters and flow.recycler.queue_max. The same
code passed 5,077 Rust tests and strict Clippy.

### Debug and fast alert output · 2026-12-27

On Linux x86_64 with reference 1699232e2e and SV 4419875ec,
engine/check_alert_debug.py matched 48 passive and simulated inline
pairs, 107 debug groups and 2,276,664 total bytes. Compare complete
files without normalization, including ICMP, IPv6, DNS, split HTTP,
open-flow timeout, MQTT, captures, rule actions and a non-IP decoder
event. The volume case sets packet-alert-max to 64 and checks the
1,048,575 byte record limit. The default queue fills first.

engine/check_log_rotation.py matched 21 mask and mode combinations,
36 regular settings, seven heartbeat intervals and idle maintenance.
The v2476 workspace passed 5,080 tests and strict Clippy. Separately,
running the application-action predicates with debug output matched
95 of 128 file pairs. The remaining cases involve frame location
and IDs, synthetic packet sources and payload flags.

### Frame debug records and pending HTTP/2 data · 2026-12-27

On reference 1699232e2e and SV 4419875ec, check_alert_debug.py also
compares 128 application logs byte for byte. All matched on v2478
including two empty SMB negative controls and 42,620,876 bytes. The
HTTP/2 server can send SETTINGS before the client preface selects
the parser. Keep the segment and its bytes until frame inspection.
When logging frames, use their own optional transaction references.
Use the transition packet for LDAP and SSH and reflect payload
inspection state after QUIC detection.

All 39 HTTP/2 SV cases passed with application counters matching in
30 paired logs. The frame suite matched 406 HTTP/2 and DoH2 replays,
407,311 records and 58,716 frame alerts. The workspace passed 5,080
tests and strict Clippy. The preceding logger change also matched
4,640 queue comparisons, 18 pressure cases, 156 IPv6 output pairs,
the decoder threshold checks and 178 output startup checks.

### Local alert syslog · 2026-12-27

The v2481 comparison on Linux x86_64 used a disposable Unix socket,
a private /dev and a separate network and PID namespace. Both builds
ran offline with the same settings. engine/check_alert_syslog.py
matched 70 pairs and 146 messages with reference 1699232e2e and
SV 4419875ec. This includes default and explicit identities, all
registered facilities, every level, invalid settings, both Unix
socket types, no daemon, disabled output, mixed actions and raw
Ethernet frames. Validate the timestamp and PID syntax and remove
those fields before comparing. Compare notices without source file
and line information. Report a skip on hosts without Linux and
usable bubblewrap isolation.

The alert logger uses its own socket. It does not change process
logging for an embedded client. The 176 debug comparisons, 83 engine
logging sequences, 54 environment checks, 178 registration checks
and 18 pressure comparisons passed. v2481 passed 5,082 Rust tests
and strict Clippy.

### TCP probe registration and one-sided delivery · 2026-12-27

Linux x86-64, C release 1699232e2e without ASAN, SV 4419875ec.
The v2482 and v2484 builds passed the IMAP, MQTT, SMTP, Modbus, POP3,
Telnet, SSH, SIP, DNS and local DNS groups. The expanded port suite
matched 2,056 comparisons, 12,488 flows, 9,996 frames and 26,494 ordered
records. Cases include independent and combined port lists, mixed aliases,
per-transport parser modes, normal FIN, reset and open sessions. An IMAP
tag with a digit can match CAPABILITY away from a registered port after
17 bytes. An MQTT fixed header needs a registered port. The two-byte
PINGREQ also covers retirement without a pending CONNECT.

The 622 packet and 888 action replays matched 256,040 and 5,979 ordered
alerts respectively. Also matched 261 transport replays, 3,584 SMTP
shutdown flows, 34 TCP counter cases, 256 paired transaction flows,
48 fast and debug comparisons and 24 DNS startup and output checks.
v2485 passed 5,084 Cargo tests and strict Clippy. Across 1,829 inputs
per mode the application replay reports in target/recordsapp2485.json
and target/recordsappips2485.json still flag 28 passive and 26 simulated
IPS cases. Only IKE payload ordering changed since v2442. The record
totals remain 174,655 / 174,656 and 191,888 / 191,888 respectively.

### External filters, suppression and IPS verdicts · 2026-12-27

Linux x86-64, C release 1699232e2e without ASAN, SV 4419875ec.
At 8a4e3f1a62 the fresh clone built all four binaries with bare Cargo.
target/paired2463.log records 3,073 passing SV cases per build. The
reference truncated the last two characters of the control socket path
in the memcap check. target/tail2463.log repeats the final eight checks
with the same executables from a shorter private checkout. The 72
memcap, 82 dataset and 225 tenant replies, reload, flow, affinity,
CLI and inventory checks passed, including all 431 keywords.

At v2489 the new threshold configuration suite matched 88 exit codes
including 32 expected failures, 126 replays, 84,458 alert counts
and 9,092 blocked packets. Unconditional suppression removes the
signature alert flag. Address-specific suppression can short-circuit
a rate update. Silent pass actions increment the alert counter. The
separate file grammar preserves field order, supports compact and
continued lines and accepts log and sdrop without overriding the action.
A missing file warns even with firewall rules. A direct reference to a
firewall rule is invalid, including from a rate filter.

All 33 threshold SV cases passed. The broader checks matched 1,184
application threshold pairs, 19,293 records, 9,327 suppressed alerts,
34 pass comparisons, 24 decision cases, 87 startup reports and 22
cache and memory replays. Cargo tests passed 5,086 cases.

### Survey build identity and clean Cargo checks · 2026-12-27

The independent reference `1699232e2e` and SV `4419875ec` are unchanged.
On Linux 7.3.9-arch1-1 x86_64 with rustc 1.100.1, the clean `dc0ce500ca`
checkout under `~/scratch/dist2490.cVT4Ke/s/r` passed check_build.sh
(`target/source.2MI5q614`). Bare Cargo built all four optimized executables
and ran 5,086 tests including 4,307 in the engine. check_release.py passed
the CLI, shared, static, C++, plugin and cleanup checks in
`target/release.8iitdq0d`. Logs in the working tree are
`target/clean2490.log` and `target/release2490.log`.

The same build in `target/survey.aj879jay` under that checkout passed
3,375 stock cases with 96 skips and no failures. The release reference
in `target/survey.rtvrs3j9` passed 3,386 and skipped 85. Both passed the
11 separate offline LIBNET checks. The versions.txt files retain build
features. See `target/{stats,audit}stock2490.json` for statistics.

`target/varstock2490checked.json` retains all 172 original strict flags
from `target/varstock2490.json` unchanged. The diagnostic projection
recognizes only a literal startup banner matching versions.txt, including
the source hash prefix and a valid date. The 109 residual flags fell to
61. These include 37 retirement reasons and seven linked flow orders.
The 110 Python tests cover the projection, including differing versions,
modes and unmatched stamps.

### TCP parser progress and segment reuse · 2026-12-27

Linux x86_64, C release `1699232e2e`, SV `4419875ec`, Rust v2498.
`check_segment_pool.py` passed 197 startup, allocation and delivery
comparisons plus all 1,024 application window pairs. Compare the default
configuration, no preallocation, and six memory caps from 4 KiB to 1 MiB
with disabled detection and empty rules in passive and simulated inline
mode. All 899,814 records and selected counters matched, including SMTP
replies without a transaction, SSH flow drops, NFS XDR padding and
ICMP errors on dropped traffic. The drop logger reads decoded ICMP
fields and preserves the reference byte order.

At v2498 the Rust suite passed 5,088 tests and strict Clippy. Compared
with v2485, differing segment pool or cache counters fell from 69 to 37
of 1,471 passive inputs using descriptors and from 26 to 19 of 1,460
inline inputs. Default reassembly memory matched across the two sets.
See `target/segapp{,ips}2498.json` and `target/s8-segment_pool.log`.
The broad disabled-detection run still has 29 and 27 record flags.
Keep these distinct from the focused sweep with extended timeouts.

### Repeated handshakes and SSH failure accounting · 2026-12-27

The stock release pair on Linux x86_64 with SV `4419875ec` passed all
197 segment setup comparisons and 1,248 application pairs at v2500.
The additional captures cover repeated handshakes, SSH banner errors
and partial records. See `target/s2500-segment_pool.log`. Rust passed
5,089 tests and strict Clippy. The separate repeated C survey
`survey.37po_gn_` under the v2490 checkout passed 3,386 with 85 skips.

With 86,400-second TCP timeouts the single-session replay of
`firewall/xbits-track-tx-after-firewall-exit` now records four stream
drops in simulated inline mode. Under the normal timeouts there are
three sessions and no drops on this replay. Preserve both scenarios.
The C established-state diagnostic compares the bare SYN ACK field
to the initial sequence number. Use the same test when selecting the
stream event.

### TCP reuse and worker cleanup · 2026-12-27

With C `1699232e2e` and SV `4419875ec` on Linux x86_64,
`target/sgfull2503-segment_pool.log` passed 197 setup checks, 1,408
pairs and 901,746 records on 44 captures. Rust passed 5,089 tests and
strict Clippy. At v2501, the worker change passed check_flow.py, flow
maintenance, memory and reporting, 776 exception pairs, 153 expected
startup errors and 34 TCP counter comparisons. The earlier v2500
stream boundary and action checks passed 454 and 744 pairs.

An additional local sweep used 1,469 inputs with TCP descriptors and
under 20,000 packets, 86,400-second TCP timeouts, zero segment
preallocation and detection off. Compare both modes of replay_corpus
APPLICATIONS. All 2,938 pairs matched inline counters where applicable.
The strict event comparison flagged 21 pairs across 144,726 C and
144,727 Rust records. These include one extra passive HTTP file record
on transform-base64-7296 and time or retirement differences. Residual
counter differences include PostgreSQL cancellation, segment pool,
cache and reassembly consumption. See `target/nosp2503.jsonl`.

The independent repeat in `target/varstock2490control.json` compared
1,264,274 and 1,264,255 C events on all 3,386 C passes. It had 157
strict flags and 92 after projection. Of 61 projected C/Rust flags,
55 involve cases also flagged by this control. This is case overlap
only. Keep the individual field, order and relationship checks.

### HTTP and protocol switch retention · 2026-12-27

The Linux release reference and v2507 passed 197 segment setup checks
and 1,664 window pairs on 52 captures. The new eight captures exercise
HTTP DATA_OTHER, DoH2 before the server probe, final ACK delivery without
a response, two simultaneous HTTP/2 sessions and WebSocket upgrades.
See `target/s2507-segment_pool.log`. The same change passed 5,089 Rust
tests and strict Clippy.

Expanding the zero-preallocation comparison to a 4 KiB reassembly limit
on all 1,469 captures in both modes flagged 199 event pairs, 66 passive
and 133 simulated inline. One pair differed on the number of blocked
packets and 1,350 on worker injections. Incomplete transactions after a
reassembly drop account for several groups of inline differences. Keep
`target/low2507.jsonl` as the baseline for this extended comparison.

### Low-memory shutdown and shared inline history · 2026-12-27

With the same C 1699232e2e release, SV 4419875ec and Linux host, v2516
passed 197 pool checks and 1,792 window pairs covering 922,712 records.
The window test now checks flow.wrk.flows_injected in addition to TCP,
application, exception policy and IPS counters. The 24 extra 4 KiB
captures exercise parser shutdown, both with and without detection.
The long TCP case tests all eight configurations. With reassembly limited
to 4 KiB and zero preallocation both builds first block packet 12 of 86
in that inline replay. The unit case covers a retransmission across the
shared prefix, TCP sequence wrap and partial parser consumption.

The broader Linux replay of 1,469 captures in both modes with the same
4 KiB limit and 24-hour TCP timeouts completed with all inline accept and
block totals matching. Relative to v2507 the worker injection differences
fell from 1,350 to 11. The v2516 run flagged 58 counter comparisons and
109 event comparisons, 66 passive and 43 inline. All inline differences
in that run affected flow and drop records. Scheduling can change the
flow subset between runs. See target/s2516-segment_pool.log and
target/low2516.jsonl. All 5,090 Rust tests and strict Clippy passed.

### Encapsulated reassembly drops · 2026-12-27

On Linux v2518 matched 197 pool setup checks and 1,840 window pairs
with 923,850 non-statistics events (target/s2518-segment_pool.log).
The 12 added 4 KiB captures exercise GRE, ERSPAN, Teredo, Geneve,
VXLAN and urgent-data logging. Children keep their individual reason
and packet source. Intermediate GRE carries no reason of its own.
For reassembly policy drops the IPS counter uses the root verdict.
The build passed 5,090 unit tests, strict Clippy and 776 exception
policy replays. A one-row fragment comparison initially differed in
the C tracker sweep count and final memory. A 20-run repeat per binary
on C, v2516 and v2518 matched throughout. The full fragment limit test
passed on rerun. Keep the manager and worker comparisons enabled.

With C 1699232e2e and SV 4419875ec, target/low2518.jsonl flagged 98
of 2,938 pairs at 4 KiB. The 31 inline flags now concern only flow
summaries. The parallel sweep in target/med2518.jsonl used
16 KiB and flagged 125 event comparisons including 49 differences in
inline block totals. Large NFS and SMB transfers dominate the latter.
All these sweeps used the long TCP timeouts and zero preallocation.

### TCP gaps and contiguous SMB delivery · 2026-12-27

v2522 matched 197 startup checks, 1,908 application window pairs and
952,152 events against C 1699232e2e on Linux using SV 4419875ec
(target/s2522u-segment_pool.log). The 17 additional cases exercise
16 KiB reassembly with partial NFS, SMB and HTTP delivery. The VXLAN
flow timestamp varied in one of 24 C repeats with default UDP timeouts.
Keep UDP carriers and inner TCP alive for the same 24 hours in this
test. All 40 repeats per build matched their respective initial runs.
No timestamp field was excluded.

The 4 KiB sweep still flagged 98 of 2,938 replay pairs, including 31
flow-only differences inline. At 16 KiB 105 event pairs were flagged.
Of 49 original verdict differences 23 matched and one additional SMB
replay differed by one packet. C totals on that replay also varied by
one across runs. Keep target/med2522.jsonl and target/low2522.jsonl
as baselines. All 39 SMB comparisons, 504 shutdown comparisons and
34 TCP counter cases passed. The independent dc0ce500ca paired
verification finished with all 3,073 cases passing per build and all
follow-up checks through CLI and inventory passing (target/paired2490.log).

### Directional probes and partial NFS counts · 2026-12-27

Linux x86_64, C release 1699232e2e, Rust v2526, SV 4419875ec. The
segment pool check adds 13 cases and now matches 197 startup checks,
1,960 window pairs and 952,862 ordered events (target/s2526-segment_pool.log).
The 880 focused SV cases with counter comparisons, 2,056 probe port
comparisons, 3,584 SMTP shutdown flows, 160 SMTP and filestore
declarations, 5,092 unit tests and strict Clippy passed.

With detection disabled, zero preallocation and long TCP timeouts,
target/low2526.jsonl flags 80 of 2,938 pairs for records and 46
for counters at 4 KiB. All 16 inline record differences involve flow
timestamps or reasons. All inline protocol labels, transaction counts,
drop records and IPS counters matched. The 16 KiB subset retained 27
blocked-count differences. With default allocation, 1,829 captures in
both modes produced 191,888 events on each build inline and 174,655
versus 174,656 passive. The SIP anomaly count varies on C repeats.

### Interrupted NFS files and banner retirement · 2026-12-27

Linux x86_64, C release 1699232e2e and SV 4419875ec. The v2530
segment pool check matched 197 startup comparisons and 981,682
events in 1,968 application window comparisons. The new passive
cases cover an incomplete SMTP greeting and an interrupted NFS
sparse write. The 123 NFS, 70 SMTP and 505 firewall cases passed
including the file data alert in issue-8009-nfs-filesync-extraction
and the parser error in smtp-bug-6053. The SMTP shutdown, rule and
file selection checks passed (target/s2530-*.log).

v2531 also checks an invalid five-byte greeting. All 5,094 unit tests
and strict Clippy passed. The full zero-preallocation 4 KiB sweep
flagged 45 counter pairs and 78 event pairs, including 16 inline
flow reason or timestamp differences (target/low2531.jsonl).
At 16 KiB the SMTP and NFS subset still differs on three verdict
counts (target/m2531.jsonl).

### Shared delivery of inline application records · 2026-12-27

C release 1699232e2e, SV 4419875ec, Linux x86_64. v2537 passed
197 startup and 2,016 window pairs with 985,300 ordered events
(target/s2537-segment_pool.log). Of the 15 additional 16 KiB cases,
nine cover both modes and six are inline only. The latter have
known passive differences (target/sgp2535.log). Two new unit tests
cover a shared prefix through an ACK, deferred bytes and a shorter
application depth. All 5,096 tests and strict Clippy passed.

The 16 KiB zero-preallocation sweep now flags 86 of 2,938 pairs
for events and 76 for counters (target/med2537.jsonl). Blocked
totals differ on 15 inline inputs, down from 27. Under default
allocation, both modes on 1,829 captures retained the v2526
differences except for variable IKE payload ordering. The independent
protocol action check reported three Rust events instead of four
for smtp-quit-drop-0-ids, also reproduced at v2531.

### Detect SMTP commands on closing ACKs · 2026-12-27

v2541 against release 1699232e2e and SV 4419875ec on Linux x86_64.
The closing ACK on smtp-quit-drop-0-ids now selects SMTP for the
timeout packet. The 888 action comparisons matched 5,979 alerts
and 1,704 flows. The 622 packet replays matched 256,040 ordered
alerts including 20,603 guessed transactions (target/s2541-*.log).
The incomplete server probe still matched at 4 KiB. The exploratory
32 KiB sweep flagged 73 record pairs and 66 counter pairs out of
2,938, including 19 inline verdicts (target/mid2541.jsonl).

### HTTP gap promotion and inline allocation failures · 2026-12-27

Linux x86_64, SV 4419875ec, C release 1699232e2e. All 5,098 unit
tests, strict Clippy and 2,022 application window pairs passed,
covering 988,838 ordered records (target/s2545-segment_pool.log).
The two new checks cover a peer reset with outstanding HTTP data and
a body hook spanning a TCP hole. The latter still has a passive gap
difference. Also matched 16 reassembly declarations, 18 policy
replays, 47 TCP traces and 76 stream-rule replays. v2541 passed all
1,990 application action comparisons with 43,648 ordered records.

The v2545 pressure runs each cover 1,469 inputs twice. At 16 KiB
82 pairs differed on records and 73 on counters including 13 blocked
counts. At 32 KiB the same measures were 72, 64 and 19. Compare
target/med2545.jsonl and target/mid2545.jsonl. No ASAN runs.

### TCP buffer growth under pressure · 2026-12-27

Using the pinned Linux builds and SV inputs above, v2551 passed
197 segment pool checks and 2,070 paired application comparisons,
covering 1,146,776 ordered records. The new 48 checks include a
reset on a connection sharing its budget with later transfers.
See target/s2551-segment_pool.log. Also matched 16 reassembly
declarations, 18 policy replays, 47 TCP traces and 76 stream-rule
replays. The full unit run passed 5,100 tests including 4,321 in
the engine. Strict Clippy passed.

The v2550 diagnostic run before adding the unit checks compares
1,469 captures per mode and cap. At 16 KiB 72 pairs differed on
records, 56 on counters and 3 on blocked counts. At 32 KiB these
counts were 57, 44 and 6. No new blocked-count differences since
v2545. See target/med2550.jsonl and target/mid2550.jsonl. Some
flow retirement reasons vary across repeated reference runs. No
ASAN checks.

### Inline protocol probe storage · 2026-12-27

v2553 passed 197 segment pool and 2,078 application comparisons,
including 1,146,856 ordered records (target/s2553-segment_pool.log).
The new cases cover the TCP straddle and truncated DNS RNAME
captures, both still unidentified at the point where a duplicate
prefix previously exhausted the budget. All 5,101 tests passed,
including 4,322 engine tests. Strict Clippy passed.

With 1,469 captures per mode, blocked counts differ on 0, 3, 4,
10 and 4 inputs at 4, 16, 32, 64 and 128 KiB respectively. The
numbers of pairs with record differences are 77, 74, 56, 55 and
40. Counters differ on 44, 56, 42, 49 and 32 pairs. See the low,
med, mid, k and h 2553 JSONL files under target. These diagnostic
runs include shutdown timing and file retirement differences.

### Streaming SMB file records · 2026-12-27

v2556 passed 197 segment pool checks and 2,114 application
comparisons with 1,189,348 ordered records. The new 36 pairs cover
SMB1 and SMB2 file transfers. All 53 SMB inputs at five caps have
matching blocked counts. v2557 advances through a confirmed gap
without retaining an entire tail. The six affected SMB captures
retained matching blocked counts in the 16–128 KiB rerun. In
passive mode, observed values still diverge after a failed insert.
At 32 KiB smb2-02 reports two gaps in Rust and 13 in C. Check the
first slide after a sparse insertion before comparing later files.

Both versions matched 49 SMB SV cases, 12 chained comparisons and
27 transaction comparisons (37,379 SMB, 599 anomaly, 751 fileinfo
and 94 flow records). v2557 passed all 5,103 unit tests including
4,324 engine tests and strict Clippy. See target/s2556-*.log,
target/s2557-smb_transactions.log and target/regroup2557.log.

### Sparse TCP compaction and confirmed file gaps · 2026-12-27

The v2560 diagnostic sweep over 1,469 captures in each mode
found zero blocked-count differences at 4, 16 and 32 KiB, four at
64 KiB and two at 128 KiB. See target/{low,med,mid,k,h}2560.jsonl.
v2561 matched smb2-async-read across 16–128 KiB including 96
passive gaps, 1,815 refused inserts and a 3,062,436 byte truncated
file at 32 KiB. smb2-02 now matches the file size but differs on
six versus 13 gaps at 32 KiB. The segment pool checks passed
197 startup and delivery comparisons plus 2,114 application pairs.
The unit run including the new merge and first-page tests passed
5,105 tests and strict Clippy (v2562).

check_reassembly.py isolated two missing inline trace fields on
packet 4 after v2553. Reading the descriptor count and consecutive
bytes from the backing window restored all 47 traces, 16 settings
and 18 policy replays. All 76 stream rule comparisons passed.
See target/s2564-reassembly.log and target/s2564-stream_settings.log.

### Inline MQTT messages and SIP bodies · 2026-12-27

The v2563 matrix uses the same reference, SV inputs and Linux
features. It passed all 5,105 tests and strict Clippy, plus 197
segment pool checks and 2,146 application pairs (1,189,578 records).
The 32 new checks cover both modes, two memory budgets, and empty
rules versus disabled detection. Matched 38 SIP, 54 MQTT and 49
SMB cases (target/regroup2563.log), plus 1,512 MQTT frame replays
and 1,216 SIP frame replays (target/framesub2563.log).

| Cap | Pairs | Blocked counts differing | Record flags | Counter flags |
| --- | ---: | ---: | ---: | ---: |
| 4 KiB | 2,938 | 0 | 72 | 39 |
| 8 KiB | 2,938 | 6 | 124 | 85 |
| 16 KiB | 2,938 | 0 | 64 | 51 |
| 32 KiB | 2,938 | 0 | 49 | 35 |
| 64 KiB | 2,938 | 0 | 44 | 36 |
| 128 KiB | 2,938 | 0 | 35 | 24 |
| 256 KiB | 2,938 | 0 | 28 | 24 |

See target/{low,k8,med,mid,k,h,k256}2563.jsonl. Record flags
include run-dependent timestamps and flow retirement. Matching
blocked counts does not imply matching individual packet verdicts.

### TLS alert after FTP upgrade · 2026-12-27

The fresh comparison at 85760fe79b passed the paired SV cases
and ET Open checks but check_ftp_upgrade.py observed two extra
alerts and four extra anomalies. A comparison of the same fixture
on v2522 and v2526 identified the new directional TLS alert probe.
This fixture used midstream pickup. The later v2971 checks below
distinguish alerts sent by the client with pickup disabled.
v2564 matched 168 FTP
flows, 492 transactions, 268 alerts, 248 frames, 208 anomalies and
shutdown counters. FTP probe comparisons also matched 1,280 flows,
1,016 FTP and 336 SMTP records, 1,028 alerts, 1,502 frames and
864 anomalies. See target/paired2526.log and target/fix2564-*.log.

### Inline RPC and SMTP probes · 2026-12-27

The inline NFS response probe and eviction path now use the same
visible record as the parser. Frame consumers retain the earlier
delivery order. DCE/RPC also borrows record prefixes during delivery
and drain. Text detection keeps the first prefix if the probe needs
more bytes. Six more captures exercise the 8 KiB setting with both
detection disabled and an empty signature group.

v2565 passed 5,105 unit tests, strict Clippy, 353 SV executions in six
groups and the reassembly, FTP upgrade and SMTP shutdown checks.
The per-group shortcut first counted configuration-only FTP and
DCE/RPC fixtures as missing events. Rechecking with the regular
compare.py exclusions passed. The segment pool check matched 197
startup and delivery comparisons and 2,158 application pairs with
1,196,162 ordered records. See target/s2565-*.log.

At 4, 8, 16, 32, 64, 128 and 256 KiB, each of the 1,469 captures
ran in passive and simulated IPS modes with detection disabled.
All 20,566 pairs completed without a difference in ips.accepted
or ips.blocked. Individual packet verdicts still need separate
checks. There were 288 pairs with counter differences and 414
with event differences. These include flow retirement, linked
FTP transfers and passive SMB file gaps. The ordinary application
profile flagged 29 passive and 26 inline captures. See
target/recordsapp{,ips}2565.json and target/*2565.jsonl.

### Reproducible reassembly pressure survey · 2026-12-27

Use the passive and simulated IPS application directories
target/flows.e8n2repn and target/flows.4ceyy6bw from v2193 with
the unmodified reference and v2565. The saved segment surveys
included captures where only the Rust build used a descriptor.
The union across both builds and both modes selected the same
1,469 indices, in order. One header-only PCAP failed as expected
on both executables in both source replays.

The independent 8 KiB repeat in target/windows2565base.json
completed 2,938 pairs with 79 counter and 118 record flags.
Seventeen comparisons differed from the previous run. Keep
timing, ordering and worker differences in the report so they
can be checked against independent repeats. Both accepted and
blocked totals still matched. All 116 Python tests passed.
The v2565 NFS, SMTP and DCE/RPC frame checks completed, as did
353 file metadata and 268 file selection comparisons.

### FTP control links and interrupted data channels · 2026-12-27

Keep the negotiated control ID on a data flow after the first
file bytes, including subsequent inline drops. A rejected first
segment cannot create an inline transaction. In passive mode a
missing prefix can still identify the channel, without a parent
link or a file. Retain a partially delivered file until timeout
when FIN arrives beyond the last delivered byte. Use the shutdown
time on truncation. A retransmission can complete the file normally.
Leave the previous response open when missing request data would
otherwise split a multiline reply.

Using v2570 and the reference, target/windows2570ftp{,E}.json
cover 50 captures with FTP counters, seven caps and both modes,
first without detection and then with empty rules. Each run had
zero differing counter sets and 28 record flags on two captures
involving flow retirement or timestamps. The focused matrix in
target/sgp2570.log matched 288 pairs and 20,918 records. FTP
replies, worker ownership, probes, explicit upgrade, file metadata
and selection checks passed along with 643 SV executions. See
target/etc2570-*.log and target/regroup2570.log. With the v2571
regression tests the segment checks passed 197 comparisons and
2,210 pairs with 1,200,834 records. All 5,106 unit tests and
strict Clippy passed.

### TLS gap delivery and PostgreSQL transaction selection · 2026-12-27

A queued server record can arrive after an ACK has confirmed
a hole. Check that condition on passive TLS drain as well as wire
delivery. Suppress synthetic completion on a dropped inline flow.
The 8 KiB checks now include three TLS captures. In the wider TLS
and PostgreSQL survey at v2575, the five TLS and six PostgreSQL
inline or passive differences targeted by those changes cleared.

Like the original PostgreSQL parser, select a transaction even
when a complete frontend message does not change state. Its
transaction ID can be the only logged field. Count a successful
CancelRequest without waiting for a response. Keep an incomplete
response with a discarded tail for worker EOF. At v2577 all 280
pairs in each of target/windows2577pg{,E}.json passed. The separate
delivery check matched 172 comparisons, 204 transactions, 252
frames and 1,032 flows. The four SV groups passed 109 executions.

The segment pool check passed 197 comparisons and 2,250 pairs
with 1,204,354 records. All 5,107 unit tests and strict Clippy
passed. The standard application profiles flagged 30 passive
and 27 inline inputs. The only changed comparisons from v2565
were IKEv1 payload names on two inputs in both modes. Sorting
those name sets alone removed the differences between the two
Rust runs. See target/recordsapp{,ips}2577.json.

### TCP keepalives and acknowledged prefixes · 2026-12-27

A keepalive at the previous sequence number can carry one byte.
Skip reassembly on this path while keeping packet inspection and
the TCP event. The segment pool fixtures contrast the same byte
at the next expected sequence number. An ICMP error associated
with a TCP flow cannot advance its pruning cursor. On CONNECT,
prune both sides of the synthetic flush. Release a consumed server
SETTINGS prefix once the client has selected HTTP/2.

The v2580 sweep of 1,469 inputs at seven limits in both modes
finished without errors or differences in aggregate decisions.
See target/windows2580all.json for 208 counter and 346 record
flags. The six newly flagged pairs since v2565 differ only on
flow end reason or timestamps. The eight SV groups passed 635
executions. The v2581 segment pool check matched 201 comparisons
and 2,258 window pairs with 1,230,198 records. All 5,108 unit
tests and strict Clippy passed.

### HTTP/2 stream gaps and sparse regions · 2026-12-27

Use the same gap check for TLS and HTTP/2 across borrowed and
owned streams. A confirmed HTTP/2 gap invalidates framing in
both directions. Publish transaction and incomplete file records
on the delivery packet and count the gap under the selected
protocol, including DoH2. A HEADERS frame awaiting CONTINUATION
is sufficient for a log with an empty array. Once a direction has
retained bytes, an absent tail can defer final ACK logging to
the worker drain. A wholly absent direction has no such prefix.

A new auxiliary region uses the larger of one page and the
segment length within the space before the next region. Round
later growth and consolidation to a page. An oversized initial
charge used to reject a queued segment that exposed a gap.

At v2583 the 34 captures in both modes at seven caps matched
with detection disabled and with empty rules. See
target/windows2583h2{,E}.json. The frame suite matched 407,311
records and 58,716 alerts across 406 runs. Three SV groups passed
61 cases. The segment check matched 201 comparisons and 2,272
window pairs with 1,230,512 records. Only the order of IKEv1
payload names changed since v2577 on the standard profiles.
All 5,109 unit tests and strict Clippy passed.

### Fragmented SMB file queues · 2026-12-27

An SMB read or write that starts beyond the contiguous prefix
still opens a file transaction on the first fragment. Check the
declared length against the queue bound. Keep continuations of the
same chunk in one queue entry, charging the retained bytes as
they arrive. A new unit test covers the size limit, the count
limit and release after an earlier byte arrives. A lost TCP tail
leaves the final file log to worker EOF.

At v2586 the 53 SMB captures at seven caps in both modes matched
accepted and blocked totals, with all inline counters matching.
See target/windows2586smb{,E}.json. Each profile had 26 passive
counter differences. Record differences numbered 93 with detection
disabled and 95 with empty rules, including flow timestamps and end
reasons. Both 8 KiB SMB1 queue cases now match in all four modes.
Three SV groups passed 189 executions and the segment check matched
201 pool comparisons and 2,280 pairs with 1,288,104 records. All
5,110 unit tests and strict Clippy passed. Before the final ACK
change, the SMB frame suite matched 1,372 replays, 2,097,870
records and 286,577 alerts at v2584.

### SMB recovery after missing file data · 2026-12-27

The clean local clone of 929ce799b4 built with bare Cargo and completed
`engine/verify.sh --compare -j7` against 1699232e2e and SV 4419875ec.
All 94 groups per build passed (3,073 cases each, no skips). FTP upgrade
matched 168 flows, 492 transactions, 268 alerts, 248 frames, 208 anomalies
and shutdown counters. The 35,606-rule ET Open comparison replayed 2,299
packets in each mode. Passive matched 132 packet and 8 timeout alerts with
7 timer placement differences. Inline matched 263 packet alerts and no
timeout alerts with no placement differences.

v2588–2604 separate the logical queued length from the inspectable prefix,
handle confirmed TCP gaps in file ranges and resume the next SMB message
after loss. An accepted reset can deliver the final bytes. In the 32 KiB
passive filestore-filecontainer-smb replay, both sides now report 2,219
transactions, 421 insertion failures and 43 gaps. The port previously
reported 421 transactions, 2,482 failures and 15 gaps. A non-RPC SMB2 pipe
read skips the remaining bytes of the NetBIOS message. Treating that data
as a fresh message lost a transaction at ordinary memory limits.

The 30 added passive and inline checks matched 12,982 records with detection
disabled or an empty ruleset. All 115 SMB, reset and DCE/RPC SV cases passed
at v2604. Of 742 paired window replays across 53 captures, 79 flagged record
differences and one flagged counters (bug-5162, 8 KiB passive). All decision
totals agreed. The separate v2598 SMB frame checks matched 2,097,870 records
in 1,372 replays. v2597 NFS matched 735,647 and 49,066 records in its 738
and 480 replay groups. v2604 passed 5,114 tests and strict Clippy.

### DCE/RPC limits and directional inspection · 2026-12-27

With detection disabled and 8 KiB of passive reassembly memory, bug-5162
now matches the 1,442 direct RPC calls in the reference. v2604 stopped
at 1,028 with a parser error. TCP and UDP retire an older call when the
queue already exceeds max-tx at insertion. Zero is valid for direct RPC.
SMB requires a positive transaction limit. The comparison also exercises
invalid sizes, disabled protocols and the ordering of registration logs.

The dcerpc-ctxids capture carries direct and named-pipe calls. A rule on
stub data exposed seven missing response alerts on the SMB connection.
The request ACK can already expose operation metadata. Stub inspection
waits for the corresponding direction, retaining the payload charge
until delivery. v2608 passed 1,214 passive and inline frame comparisons
with 491,375 records including 85,918 frame alerts. The 64 added pairs
accounted for 52,438 of those records.

v2604 completed 20,566 memory-limit pairs without a decision difference,
167 pairs with counter differences and 323 with record differences. v2609
matched all counters on the 1,078-pair SMB and RPC subset, with 89 record
flags. Inline HTTP flow counts also matched at 64, 128 and 256 KiB on
http-sticky-location and http-sticky-server. The 1,829-input application
replay in each mode differed from v2583 only in the IKE payload name
ordering on one input per mode. v2610 passed 173 focused SV cases, 155
startup comparisons, 39 SMB checks, the last 38 added pressure pairs
(15,942 records), 5,115 tests and strict Clippy.

### HTTP file boundaries and ACK delivery · 2026-12-27

v2612–2615 against 1699232e2e with SV 4419875ec. At 8 KiB,
decode-sll2-02 admits 4,096 bytes of gap and 2,896 bytes of body into
the response file. Its size is 6,992 bytes, with the full message length
retained for HTTP. Multipart extraction stops at the first missing byte.
A missing tail on an already delivered body leaves a truncated file.
A final stored chunk delivered at worker EOF can still close normally
(lua-scfileinfo and lua-transform-11-bug-8173). In direct RPC, a FIN
with no stored response leaves unanswered calls for the worker.

The 28 added passive replays matched all 164 records. The 476-pair
diagnostic subset still flagged counters on 21 pairs and records on 35.
All 590 focused SV cases, 5,115 unit tests and strict Clippy passed.
Separate checks on v2613 matched 192 HTTP range files and sidecars,
268 file selection and 353 file metadata pairs. The earlier clean build
of 113ff0aa58 passed the 188 paired SV groups with no failures or skips.

### HTTP parser EOF and file lengths · 2026-12-27

On the pinned Linux reference, v2618 replayed 793 HTTP inputs across
seven segment budgets in both modes. Of 11,102 pairs, none failed and
none differed in accepted or blocked totals. There were 58 pairs with
counter differences and 113 with record differences, including clock
and expiry fields. The 8 KiB compressed and pipelined cases in
check_segment_pool.py matched all 232 records on eight pairs. The
reopened TCP connection in transform-base64-7296 now matches HTTP and
file events, with a flow timestamp still differing. Capture 260 and
the mixed HTTP workloads 1123 and 1124 still have packet source
differences under pressure. The workspace passed 5,116 tests and
strict Clippy.

### PCAP fractions on timeout events · 2026-12-27

The single-thread and AutoFP clocks now carry both a normalized instant
and the PCAP fraction flag. A zero timestamp reuses the full selected
sample until the next file. Neither packet time arithmetic nor the
record comparator changes. All eight transform-base64-7296 pressure
pairs matched (264 records) with 4 and 8 KiB, both modes and both rule
profiles. check_segment_pool.py now includes 2,362 application pairs.
v2620 passed 5,118 tests and strict Clippy. The v2619 executable passed
the four-worker PCAP checks, 632 conditional PCAP pairs (7,021 records),
155 startup reports and 123 tcp.session declarations (1,078 alerts).
This check does not eliminate clock differences from flow expiration
or timing variance on repeated replays.

### TCP validation on failed buffer insertion · 2026-12-27

The v2621 survey added flow.end.tcp_liberal to the existing TCP,
application, exception and worker counters. All 20,566 pressure pairs
agreed on accepted and blocked totals. There were 136 counter and 242
record differences. v2625 matched 201 allocation and startup checks and
2,376 application pairs (1,304,782 records). v2626 additionally prevents
late FIN retransmissions from delivering data after TIME_WAIT. The
workspace passed 5,119 tests and strict Clippy.

Of 1,829 ordinary application replays per mode, 28 passive and 26 inline
still had record differences. The timestamp difference on
transform-base64-7296 was resolved in both. The only other change from
the v2609 comparison was the ordering of IKE payload names on an inline
replay. The broader pressure survey is running separately.

### NFS recovery across TCP gaps and depth limits · 2026-12-27

v2633 used the same Linux reference, configuration and SV revisions as
v2626. The NFS parser now resumes at the next identified RPC record after
a hole, retains partial probes across deliveries and discards them at a
second gap. A truncated READ file can be logged at depth while its RPC
remains in use. An orphan reply can set the server protocol without a
matching request. READ file retirement follows the active request group.

For 104 NFS TCP captures, the seven stream memory limits in passive and
inline modes produced 1,456 comparisons with detection disabled and 1,456
with an empty rule file. All decisions and counters matched. Six disabled
and two empty-rule comparisons differed only on flow expiry reason for
`nfs3-procedure`, which also has UDP traffic. All 36 additions to the
application window check matched 1,238 records. The NFS hook runs and
1,218 frame replays matched, including 784,713 frame-test records.
All 660 SV cases from the NFS, app, appproto, streamsize and firewall
groups passed. The workspace passed 5,121 tests and Clippy.

### SMTP gaps and truncated MIME attachments · 2026-12-27

v2637 ran 87 SMTP captures at seven memory limits in passive and inline
modes, with detection disabled and with an empty rule file. The only
counter differences were 13 worker injection comparisons per configuration
for `smtp-errors`. Flow expiry reasons varied on that capture in two and
four comparisons respectively. The file and SMTP records now match. For
example, `issue-4220-01-ids` at 8 KiB records one failed insertion, a gap
and a truncated 28,668-byte file on packet 81. All 36 new regression pairs
matched 148 records. The full stream matrix matched 201 allocation cases
and 2,448 application windows with 1,306,168 records.

The workspace passed 5,123 tests and strict Clippy. All 607 SV cases
in smtp, app, appproto, streamsize and firewall passed. The SMTP frame
suite matched 5,688 pairs and 553,687 records. SMTP rules, hooks, shutdown,
file selection and metadata checks passed. The 1,829 ordinary application
profiles in each mode showed no new field differences over v2626 outside
timer and IKE ordering variation. The full v2633 packet check matched
256,040 ordered alerts and 1,186 flows in 622 replays after the NFS change.

The full paired v2610 run on a clean 113ff0aa58 checkout passed 3,073 SV
cases per executable without skips and all follow-on checks. The ET Open
comparison on 35,606 rules and 2,299 packets matched 132 packet alerts
and eight timeout alerts in passive mode, with seven timer positions
differing. Inline matched 263 packet alerts with no timeout alerts or
timer differences. See `target/paired2610.log`. The reference, SV revisions,
platform and release options are unchanged from the Linux compatibility
report. The C reference was built without ASAN.

### TLS record progress and TCP cleanup · 2026-12-27

The v2644 pressure survey used both modes and seven caps from 4 to
256 KiB with detection disabled on 1,469 captures. Compared with v2626,
counter flags fell from 129 to 55 and record flags from 236 to 194.
All verdict totals agreed. After excluding flow worker injection counts,
timestamps and flow expiry reasons, 24 passive pairs still differ on
counters and 14 on records. There were no such inline differences.

The 730 focused SV cases passed, as did 72 cases covering LDAP, POP3 and
protocol changes during follow-up. TLS, IMAP, LDAP and RFB frame checks
matched 3,492 pairs and 490,393 records. v2646 matched 201 startup cases,
2,488 pressure pairs with 1,306,328 records and the TCP counter suite.
The ordinary 1,829-capture survey in each mode added no differences
outside timers and IKE ordering. v2647 matched all 560 LDAP and POP3
pairs with detection disabled or empty rules, including transaction
accounting after failed delivery. All 44 additions to the pressure
suite matched. Cargo tests passed (5,126) and Clippy passed.

### Fast Open, compression and incomplete replies · 2026-12-27

v2648 matched 98 disabled-detection Fast Open pairs. With empty rules
the same records and verdicts matched, with two inline worker injection
count differences at 4 KiB. v2650 matched all 2,408 IMAP, MQTT and SSH
comparisons (86 captures, two modes, seven caps, detection disabled or
empty rules). The missing literal tail no longer creates an additional
IMAP transaction on close. Delayed DCE/RPC logging in v2651 uses the
current association's interface table, matching the reference when a
context was replaced while a bind waited for a reply.

The v2651 frame suites for the four protocols matched 4,114 pairs,
747,574 records, 167,430 frame alerts and 540,461 frames. The selected
782 SV cases passed. The seven focused captures matched all 98 pairs
with detection disabled. All 20 new passive pressure cases matched
(152 records). v2652 passed 5,128 Cargo tests and Clippy.

### HTTP delivery, FIN boundaries and manager cleanup · 2026-12-27

- v2655 passed 1,240 SV cases plus HTTP configuration, field, range,
  353 file metadata and 268 file selection pairs. A CONNECT frame
  differed when the parser waited for a peer. v2656 tracks the entire
  stream delivery for capture while preserving partial consumption for
  other HTP callers and the exact boundary on protocol switches. All
  969,155 records matched in 2,446 HTTP/1, HTTP/2 and DoH2 frame pairs.
- On v2656 all packet decisions agreed in 20,566 pressure pairs with
  detection disabled and another 20,566 with an empty ruleset. The
  former flagged 33 worker injection counts. The latter flagged 47
  counter sets including six TLS reassembly memory differences. The
  183 and 181 record flags involved timestamps, flow expiry reasons or
  one WebSocket ordering difference in each run.
- v2659 passed 5,132 unit tests including 4,350 engine tests, Clippy
  and 116 comparison tests. Matched 155 startup reports, 45 maintenance
  settings, six flow budgets, 18 resource and ten master policies,
  100,001 alerts with 2,433 flowless packets, and 246,456 shutdown
  counters across 504 comparisons. Both application profiles ran on
  1,829 inputs. See the earlier survey for residual timing, exception
  policy, packet association and IKE payload ordering differences.
- All 201 segment allocation and delivery checks and 2,528 TCP window
  pairs matched, including 1,314,398 records. These focused checks now
  retain ICMP and default protocols for the same day as UDP and TCP.
  The wider survey keeps the original background timeouts.
- In the original 16 KiB inline pressure profile for ethernet-eve the
  reference accepted 66 of 132 packets once, compared with 63 on Rust.
  Repeated 20 times, C accepted 63 in 18 runs and 72 in two. Both v2651
  and v2659 accepted 63 every time. With ten-year timeouts all three
  agreed in five repeats. Keep the timing-sensitive result visible.

- A subsequent TCP counter comparison found 276 HTTP flows on
  http-sticky-location against 277 in C and v2651, with 577 transactions
  in all three. v2662 counts the successful first response as well as the
  gap when replaying a missing request prefix completes detection before
  that response. The three builds agreed in three default and three
  extended-timeout repeats. All 224 focused pressure pairs across eight
  captures agreed on counters and decisions. There were 42 record flags
  per detection profile.

### TLS cleanup, lost Fast Open data and expiry control · 2026-12-27

- v2660 matched packet, application and TCP counters in the original
  survey under seven caps from 4 through 256 KiB in both packet modes.
  Each 20,566-pair run flagged six flow.wrk.flows_injected differences.
  The disabled-detection run flagged 183 record changes and the empty
  ruleset flagged 187. These involved timestamps, flow retirement
  reasons and one WebSocket ordering flag per run. The worker differences involved enip-keywords, ethernet-eve,
  smtp-errors and output-pcap-log-filter. Do not normalize them.
- The dedicated TLS test with an active group found a duplicate
  inspection on bug-4702-02. v2663 computes inspection progress after
  the final passive delivery. All 18 TLS captures now match in both
  modes, including 77 timeout alerts with detection and 94 without.
  Passed the TCP counter checks including 984 NFS comparisons, 201
  segment setup and allocation checks, 2,540 window pairs (1,314,510
  records) and 504 shutdown pairs (246,456 counter values).
- Passed 5,133 Cargo tests including 4,351 engine tests, Clippy with
  warnings denied, 117 Python tests and 706 SV cases across 11 groups.
  The ad hoc runner used generic comparisons for transport and midstream.
  Rerunning the saved results with the two checks used by compare.py
  matched all 53 cases.
- v2663 adds --hold-flows to compare both engines without early expiry
  across inputs spanning up to 1,167,091,958 seconds. It extends the
  normal timeouts to 40 years. The default survey is unchanged.
  Both 20,566-pair control runs matched all checked counters including
  injections and packet decisions. Strict comparison failed on 11 and
  seven pairs respectively. Sixteen flags involved timestamps on
  smb1-write-queue-cnt-write-and-close. Each run also flagged the
  order within a flow on websocket/basic_websockets.pcap at 4 KiB in
  passive mode. All five records themselves matched.

### HTTP warnings on the request-side timeout · 2026-12-27

The reference emits the two events from the incomplete request line
before the two HTTP logs at 4 KiB on websocket/basic_websockets.pcap.
Inspecting both sides together emitted transaction zero first. The
new regression covers the two rule profiles. All 793 HTTP and WebSocket
inputs matched on every cap in both packet and rule modes, including
event order and counters. The two additional inputs above 20,000 packets
matched across all 56 comparisons using --limit 200000 and --hold-flows.

On smb1-write-queue-cnt-write-and-close, each of 28 settings produced
two reference timestamp variants in twelve runs. Rust matched 151 of
336 C replays including at least two exact matches per setting. Only
SMB, fileinfo and flow timestamps varied. No timestamp normalization
was used. See target/timerctrl2667-1626.json.

All 5,133 Rust tests, strict Clippy, 572 SV cases and 2,830 frame pairs
(987,158 records) passed. Use compare_streams for the three HTTP frame
cases, which have no application statistics. The generic counter helper
rejected their empty statistics as expected.

The v2664 standard hash map and v2665 forced inlining trials on the
synthetic installed workloads showed no consistent wall time improvement
over v2663 in six alternating rounds on CPU 3. Neither change was kept.
See target/variants2665.json.

### Shutdown recycler batches · 2026-12-27

The C shutdown walk publishes a list after a row grows it to 25 flows
or more. v2668 submits up to 25 sets of owned records and bounds the
number of queued jobs per thread. On the regular 1,829-input replays,
flow.recycler.queue_max differed on 21 passive and 19 inline inputs,
down from 233 each in v2659. The corresponding average flags were 11
and 10, down from 18 in each. The worker samples at submission. The
reference counts idle polls and may extract many batches together.
Large populations can therefore still have very different maxima. See
the queue definitions in README.md. HTTP flow counters matched across
both profiles.

On v2669, check_stats.py passed seven shutdown populations, three
recyclers, two managers and 12 worker configurations. check_workers.py,
45 flow maintenance settings, 155 startup reports and the flow memory
checks passed. The v2668 comparison also matched all 504 shutdown pairs.
5,134 Cargo tests and strict Clippy passed on v2669. The new Rust test
checks FIFO delivery, empty records, the last partial job and cleanup on
an early return. The failure test includes a partial batch.

Ten alternating rounds on logical CPU 3 with the installed synthetic
fixtures gave the following median elapsed times in milliseconds from
v2667 to v2668. UDP with 200 flows went from 230.57 to 233.72. At 10,000
flows UDP went from 295.77 to 289.76, mixed passive from 551.78 to 538.38
and mixed inline from 558.25 to 543.89. See target/variants2668.json.
These are local development comparisons, separate from the matched binary
swap and its event checks.

### Account for forced reuse outside normal flow ends · 2026-12-27

On v2670, the Linux release at 1699232e2e and Rust both ended four new
flows normally with a four-slot table. One, two and four rows produced
zero, two and three forced EVE flow records respectively. In each case
flow.active still included those reused slots at shutdown. The reference
does not route those records through the ordinary end counters. The
expanded check_flow_memory.py matched the same forced tuples and counters,
six budgets, 28 exception policy cases and 100,001 ordered alerts with
2,433 flowless packets on SV 4419875ec. check_stats.py and
check_flow_report.py passed as well.

### Allocate named variables and firewall hooks on demand · 2026-12-27

On the Linux x86-64 development profile, v2671 reduced an expanded flow
by 368 bytes including empty IndexMaps and application firewall state.
Four TCP tuples without preallocation on four rows used 7,248 logical
bytes in this build, down from 8,720. The C release used 1,440. This
measurement includes 256 bytes of bucket reservations. It shows why
flow admission needs a separate logical charge.

Against 1699232e2e and SV 4419875ec, v2671 matched 508 variable declarations
and 115 alerts, 3,136 transaction comparisons with 95,404 alerts, 48
fast and debug pairs, 797 flow and session declarations with 1,391 alerts
and the full flow memory comparison. v2672 updated three legacy assertions
to use the named variable accessors and made the shared defaults explicit.
Both passed the 522 firewall, HTTP/2 firewall, decision and TLS action
cases. 5,136 Rust tests including lazy state isolation and strict Clippy
passed on v2672.

### Charge the same flow slot across transports · 2026-12-27

On Linux x86-64, four TCP tuples, four hash rows and 1,440 bytes admitted
all four flows on both releases in v2673. Previously Rust rejected all
32 packets. Admission uses the same logical charge for compact, expanded
and queued records. Add eight bytes per slot for each optional storage
pointer. Per-flow MAC and rate buffers can fail independently. Their
charges survive until cleanup and do not inflate the retained slot pool.

On v2675 check_flow_memory.py matched 22 mixed TCP and UDP comparisons
against C 1699232e2e. They include flow variables, alternate budgets,
rate and MAC storage, EVE flow records, ordered packet events and final
IPS decisions. Generated IDs retain both directions and protocol.
Only shutdown flow order is sorted by protocol and client. The larger
threshold replay still matched 100,001 alerts and 2,433 flowless packets.
The 157 startup reports, 16 MAC replays, worker and manager suites and
check_tcp_counters.py passed. 5,137 Rust tests and strict Clippy passed.

In the v2673 survey of 1,829 SV 4419875ec inputs per mode, active and
normal end counts matched across the board. Passive flow memory differed
on flowbits-prefilter-14-multigroup. Eight of ten C repeats matched all
three Rust runs at 7,746,304 bytes and 23% pressure. The other two C
runs reserved one fewer block. The saved C run used 7,539,104 bytes.
Manager scheduling and locks can affect spare counts and row sampling.

Run taskset -c 3 python3 -B engine/bench_flow_memory.py REF RUST on
Linux with the optimized binaries. The three alternating repetitions
in target/rss2675.json admitted every flow and session. C and Rust
median peak KiB were 57,008 and 94,712 on 40,000 established TCP flows
without payload, 57,108 and 94,136 on the closed variant, 48,128 and
37,032 on 40,000 UDP flows and 152,364 and 131,192 on 10,000 HTTP
flows. Detection is disabled and only stats are written. Logical
capacity does not guarantee equal process memory.

### Compact IPv4 TCP sessions without payload · 2026-12-27

v2681 keeps one expanded TCP tuple through consecutive handshake packets
and can store the idle session in the same compact index as IPv4 UDP.
Protocol participates in the key. The first payload prevents further
compaction. Established TCP still receives worker EOF, ahead of
recycling, by stable slot index. New tests cover handshake state,
first data, reuse before shutdown, mixed worker and recycler order
and emergency expiry in new, established and closed states.

On the x86-64 Linux release and SV revisions above, v2679 passed
check_tcp_counters.py. v2680 matched all 201 segment pool checks and
2,542 application window pairs with 1,314,520 records. The recorded
differences across 1,829 regular replays in both modes changed only for
variable IKE payload list order, queue measurements and uptime between
v2673 and v2680. v2681 shared the timeout state classification, passed
5,141 Cargo tests, strict Clippy, flow memory, maintenance, worker,
stats and MAC history comparisons.

The five pinned repetitions of bench_flow_memory.py in target/rss2681.json
gave the following medians, C 1699232e2e then Rust. Every session and
flow was admitted. These are stats-only runs with detection disabled.

| Workload | Peak KiB | Elapsed ms |
| --- | ---: | ---: |
| Established TCP 40,000 | 57,124 / 54,472 | 127.4 / 204.2 |
| Closed TCP 40,000 | 56,884 / 53,892 | 127.0 / 343.3 |
| UDP 40,000 | 48,112 / 38,448 | 180.8 / 371.1 |
| HTTP 10,000 | 152,204 / 131,236 | 176.2 / 208.2 |

Eight separate alternating rounds on the mixed 10,000-flow swap fixtures
went from 529.14 to 536.91 ms passive and 534.59 to 544.25 ms inline
from v2675 to v2681. UDP changed by less than 1 ms at both sizes. See
target/variants2681.json. The reduction in TCP resident memory comes
with a cost on these mixed replays.

### Respect the HTTP file depth during range assembly · 2026-12-27

For two 20-byte ranges and a five-byte response limit the previous
build emitted two five-byte pieces plus a complete 40-byte file. v2683
and C emit only the two pieces in either order. A file logger can reach
its depth before HTP finishes the response. Wait for the decoded length
even then, and keep the retained prefix separate from the advertised span.
With the minimal configuration http-range-file now leaves 4,144 HTTP bytes
and 136,515 delayed bytes above the table baseline. At depth 10,000 both
builds produce the complete 146,515-byte file.

check_http_ranges.py matched 112 HTTP/1 and 72 HTTP/2 cases, 16 expiry
checks, 12 storage and detection cases, 192 files and sidecars and 90,112
HTTP/2 bytes. All 5,142 Cargo tests and strict Clippy passed. A separate
9,999-byte depth run still charges 10,288 bytes for the prefix in Rust
and 16,432 bytes in C. The file sizes and delayed reservations match.

### Grow the HTTP file buffer across body callbacks · 2026-12-27

For 12,100 bytes delivered in 600-byte pieces the first incomplete
range retains 16,432 bytes. One callback retains 12,336. A delayed block
is drained as a single write. v2684 matches 28 combinations of packet
size, range offset and depth including entities above 64 KiB and all 113
HTTP/1 and 72 HTTP/2 accounting cases. Strict Clippy and 5,143 tests
passed. In separate low HTTP budget checks the reference can retain an
ERROR file when the allocation for a later segment fails. Rust still
accounts for the range at completion and may miss that file.

The compact TCP storage check at v2681 finished all 20,566 held-flow
pairs without errors, counter differences or decision differences.
Twelve strict comparisons flagged only the timestamps in
smb1-write-queue-cnt-write-and-close. The v2667 repeated reference
check covers those fields and profiles. In the 1,829-input passive and
simulated inline surveys at v2683 the two remaining HTTP allocation
differences from v2681 cleared. The only other changed counter fields
were uptime and recycler queue average and maximum.

### Keep an HTTP file after an append error · 2026-12-27

The first write can exceed the HTTP memcap after the initial file
buffer succeeded. Preserve the byte count including that write. Once
the file handler has reported the error, discard its reservation without
changing the state seen by EVE and Lua. Check inspection chunk admission
before a growth attempt. Releasing a failed chunk leaves the buffer
available to later writes.

In check_http_ranges.py all 117 plain download comparisons matched
at 600, 1,400 and 5,200 bytes per packet with caps from 1,000 to
20,000 bytes. Compared application and memory counters, flow metadata,
fileinfo, packet number, timestamp, direction and transaction ID.
The earlier range suite, 5,144 tests and strict Clippy passed. Separate
PUT cases can retry a failed open at the next chunk. Range memory is
still reserved too late during a split response under pressure.

### Retry HTTP uploads at the next body chunk · 2026-12-27

A PUT split into 5,200-byte packets at a 5,000-byte HTTP cap yields
two ERROR files of 5,104 and 5,200 bytes and a CLOSED file of 1,796
bytes. Compare each record against C. Keep failed appends on an already
open file terminal. Only the upload handler retries failed opens. The
next file starts at the new callback offset. Bytes already delivered
to the file handler still contribute to its size if inspection failed
to reserve a chunk. The successful file buffer can be released before
the response arrives.

v2688 passed 129 PUT and 117 GET settings, earlier range checks,
5,145 unit tests and strict Clippy. The v2687 passive and simulated
inline 1,829-input surveys changed only queue statistics, uptime and
the order of IKE payload names compared with v2684.

### Account for live HTTP range writes · 2026-12-27

A split HTTP response now keeps the table entry alive and grows
the HTTP/1 reservation as data arrives. Delayed writes grow the prefix
only when an earlier range closes the gap. The range handler registers
the individual file after its first append succeeds. If the aggregate
stream is refused, the remaining file is truncated at stream cleanup.
A refused growth cannot supply invented bytes to the aggregate.

check_http_ranges.py compared 330 range downloads with 55 HTTP
memcaps at three packet sizes, both in order and after a gap.
All file fields, packet times and counters matched. The 246 plain
file cases and earlier HTTP/1, HTTP/2, mixed, idle and storage checks
passed. v2691 passed 5,146 tests and strict Clippy. The selected SV
groups in target/regroup2691.log passed 702 non-Lua cases. The scratch
layout omitted src/app-layer-ssl.c for a Lua feature probe and used
an older list of saved results. With that source and the v2610 runner
path for both sides, all 118 Lua cases and 50 paired counter logs
matched, including the absolute path in the Lua transform diagnostic.

The regular Modbus capture reported one cached TCP session in Rust
and zero in the initial C baseline. In 40 more C replays per mode,
10 in each matched the Rust tuple of session and segment cache hits,
manager retirements, retirements needing work and worker retirements.
The C manager can also retire the flow after all five sessions start.

### Apply actions to raw application payloads · 2026-12-27

v2696 used the Linux x86_64 nonsanitized 1699232e2e reference with
SV 4419875ec. The raw scan now queues application-qualified content
with other stream matches. Keep packet scope, silent drops and rate
changes independent of whether an alert is emitted. An FTP data
expectation can exist before the first acknowledged file byte.

check_stream_actions.py compared 1,390 passive and simulated IPS
runs including FTP control and data, SMTP, SMB, TLS and HTTP. All
15,432 ordered records, 124 suppressed alerts, detection counters and
IPS decisions matched. The optimized build passed 285 selected SV
cases including protocol and stream counter comparisons. Cargo ran
5,147 tests and Clippy passed with warnings denied. These checks use
offline decisions and do not test active responses.

### Inspect FTP filenames on the first file delivery · 2026-12-27

The v2698 FTP data checks used the same 1699232e2e release and SV
4419875ec on Linux x86_64. On active and passive uploads and downloads,
inspect an open filename on the next packet in the file direction. The
reference reports packet 36 in simulated IPS, 38 in IDS and 40 at
completion. Directory listing bytes never create a file for filesize.

The FTP_DATA matrix in check_application_actions.py matched 320
comparisons and 2,990 ordered records, including verdicts and counters.
A separate replay of threshold overrides and direct actions matched
288 comparisons and 1,626 records. All 44 FTP SV cases passed. The
paired counters in 34 logs, channels, worker ownership, replies,
upgrades and probe checks passed. Cargo passed 5,148 tests and Clippy
passed with warnings denied. The preceding v2696 stream boundary check
matched 22,507 alerts and 844 flows in 454 comparisons.

### Separate SSH content from record frames · 2026-12-27

On Linux x86_64 against 1699232e2e and SV 4419875ec, plain SSH content
covered the banners and reassembled payload. Raw rules used to run on
record callbacks only. Exclude those rules from record inspection even
in the scalar path with no prefiltered signature lists. Otherwise
ssh-newkeys emits the same alert twice on a single stream flush.

The SSH additions to check_stream_actions.py matched 228 comparisons,
3,836 ordered records, 15 suppressed alerts and verdict counters. All
23 SSH SV cases passed, as did the application counters in 22 logs.
Cargo passed 5,149 tests including a banner and frame routing check.
Clippy passed with warnings denied.

### Route raw protocol content through packet and stream inspection · 2026-12-27

On Linux x86_64 against 1699232e2e and SV 4419875ec, the optimized
v2714 replay matched 1,306 SV cases across 29 groups, with no failures
or skips (`target/regroup2714.log`). The new check_protocol_payloads.py
matched 54,886 records and 3,076 suppressed alerts in 1,872 comparisons
(`target/act2714-protocol_payloads.log`). It covers 26 inputs, passive
and simulated inline delivery, packet and stream selection, and limits
on guessed transaction metadata including a silent drop. The repeated
DCE/RPC case caught a missing association on the final timeout. Retain
one call summary for that delivery, release the payload and count only
the bytes still in use.

The preceding v2710 checks matched 622 protocol packet replays, 454
stream boundary replays, 588 stream logging comparisons and 1,184
threshold comparisons (`target/reg2710-*.log`). v2715 extracted the
retirement helper for a unit test. All 5,151 tests passed including
4,366 in the engine. Clippy passed with warnings denied.

### Match HTTP payloads on both protocol versions · 2026-12-27

On Linux x86_64 against 1699232e2e and SV 4419875ec, the generic HTTP
header and both version-specific headers matched in passive and inline
operation. With transaction guessing disabled and with limits of one and
four, check_stream_actions.py matched 41,559 records and 690 suppressed
alerts in 2,948 comparisons (`target/policy2720-stream_actions.log`).
check_protocol_packets.py matched 256,040 alerts including 20,603 guesses
in 622 replays. All 1,872 comparisons in check_protocol_payloads.py also
passed (`target/http2720-*.log`).

The full event checks on stream-async-6063-cli-03 and bug-2491-01 caught
an early TCP label on an HTTP alert. v2721 uses the protocol known to
the parser and the packet's transaction cursor. All 1,162 selected SV cases
and their group comparisons passed with no skips (`target/regroup2721.log`).
All 5,152 unit tests passed, including the check that an HTTP/2 file is
available on its closing packet and absent on the next one. Clippy passed
with warnings denied.

### Keep packet alert metadata through the inspection pass · 2026-12-27

On Linux x86_64 against 1699232e2e and SV 4419875ec, v2725 matched
62,257 records and 822 suppressed alerts in 4,620 stream action comparisons
(`target/bind2725-stream_actions.log`). Those replays include transaction
guessing with limits of one and four on FTP commands and data, SSH, SMTP,
SMB and TLS. The packet and protocol content checks matched 622 and 1,872
replays respectively (`target/proto2725-*.log`). All 907 selected SV cases
and follow-up group comparisons matched with no skips (`target/regroup2725.log`).

FTP holds the last reply through packet logging only when guessing is
enabled. v2726 restored immediate release when it is disabled after the
legacy padded request test found the difference. The new companion
test verifies that a deferred reply stays charged exactly until packet
completion. All 5,153 unit tests passed including 4,368 in the engine.
Clippy passed with warnings denied. A separate three-rule comparison
found missing flowbit updates when a pass hides a matching signature.

### Apply packet state before pass suppresses alerts · 2026-12-27

On Linux x86_64 with the same C release at 1699232e2e and SV at
4419875ec, check_payload_state.py matched 31,802 records in 2,160
comparisons on the optimized v2730 build. The three-rule cases combine
a packet pass or alert, a payload state update and a reader. The UDP
cases also combine generic packet and protocol headers with transaction
guessing. The first IP-only host check sees state before the payload
write. A packet pass can hide a second alert but leave its flowbit set.
PostgreSQL retains its last transaction until both inspection cursors
advance. FTP data uses the direction of the file transfer.

The existing checks matched 4,620 stream action comparisons, 1,872
protocol payload comparisons, 888 protocol action replays and 256,040
ordered alerts (20,603 guessed) in 622 packet replays. The host checks
matched 129 declarations, 680 alerts and 25 limit configurations. The
29 selected SV groups passed 1,306 cases with no skips. An extra local
batch entry named hostbits has no case list. Its standalone checks
ran separately. All 5,153 tests passed, including 4,368 engine tests.
Clippy passed with warnings denied. Logs are in target/st2730-*,
target/mix2730-* and target/regroup2730.log.

### Reduce repeated tuple and UDP port lookups · 2026-12-27

Linux x86_64, C 1699232e2e, SV 4419875ec. The optimized v2733 build
passed all 1,192 SV cases in 31 groups. Use the normal extended
comparator for these groups. A local generic comparison incorrectly
expected output on configuration errors and disabled parsers. Replacing
the 31 groups in the v2691 paired tree and running compare.py --extended
passed, including all 2,208 available application counter pairs. See
target/regroup2733.log for SV results and target/combined2733.log for
the complete comparison.

The focused port checks compared 12,488 flows, 9,996 frames and 26,494
records in 2,056 pairs. The HTTP probe suite matched 3,072 flows and
3,408 transactions. Session, declaration, memory, maintenance and
report checks passed (target/udp2733-*). All 5,154 tests passed,
including 4,369 engine tests. Clippy passed with warnings denied.
The additional v2730 action suite matched 2,310 pairs and 46,638
ordered records. Its pass log, queue and pressure suites passed 34,
4,640 and 18 comparisons respectively (target/app2730-*).

For tuning only, pin the replay to CPU 3 and alternate optimized
binaries after one warmup per workload. On the v2691 installed UDP
inputs, the packed key reduced median elapsed time by 1.3–2.4% over
v2730 in eight runs (target/variants2732.json). Deferring initial flow
allocation added no consistent benefit and was removed. Filtering
UDP probes on top of the packed key reduced medians by 0.3–2.4%
in a separate ten-run trial (target/variants2733.json). These local
timings include process startup. The two application controls varied
by less than 1% within each trial. The timing harness compares packet,
byte and alert counts. Keep the installed swap as the output gate.

### Finish TCP transactions in the inspected direction · 2026-12-27

On Linux x86_64 with C 1699232e2e and SV 4419875ec the optimized
v2742 build matched 420,540 counter values across 860 shutdown
comparisons on 118 captures. The check includes both sides, each
single direction, an unrelated destination port and no signatures.
Repeat with transaction loggers on nine captures. All 1,704 cases in
24 focused SV groups passed without skips. The packet check matched
256,040 alerts and 1,186 flows in 622 replays. Maintenance, startup,
worker statistics and flow pressure checks passed. The unit suite
passed 5,154 tests. Clippy passed with warnings denied. See
target/shut2742-*, target/regroup2742.log and target/txn2742-*.

For a broader diagnostic, combine the 110 captures in check_hooks.py
with the 48 stock cases with differing flows_evicted_pkt_inject.
Hold all three TCP timeouts at 315360000, vary the five shutdown
rule groups, frame logging and inline mode. Of 3,140 paired runs on
157 distinct inputs, 208 differed at v2733 and 87 at v2742, with no
new mismatches. Compare target/retireall{2733,2742}.json. Two of the
remaining cases differed in the FTP transaction count. The other
differences concerned worker shutdown statistics.

An additional diagnostic using a port filter on a single-flow input
(truncate-applayer-test-02) timed out on C in all 20 modes. The 20
unfiltered comparisons above matched. The separate filtered check
of 11 subsets in two mixed captures identified the last one-way
DCE/RPC request. Keep these diagnostics outside the acceptance count.

### Account for final TCP inspection and HTTP frame delivery · 2026-12-27

On Linux x86_64 with reference 1699232e2e and SV 4419875ec, repeat
check_application_shutdown.py against the optimized v2753 build.
It matched 725,676 counter values on 126 captures across 1,484
comparisons, including separate file and protocol outputs. The new
check_frames.py transition cases matched 579 records in 16 comparisons
including 468 frames and 107 frame alerts. Check both the wire packet
and the completeness flag. Only independent timeout flows can be
reordered. The unit tests passed 5,155 including 4,370 engine tests.
Clippy passed with warnings denied. All 1,704 SV cases in 24 focused
groups passed without skips. Maintenance, reporting, worker counters
and pressure checks also passed. See target/regroup2753.log and
target/shut2753-*.

The worker diagnostic in target/retireall{2742,2753}.json fixed 76
of 87 differences without introducing any in 3,140 comparisons. The
remaining 11 involve imap-parser-events, output-eve-ftp-data,
smtp-errors and smtp-bdat-bad-tail-next-mail. The last of these
depends on transaction logging.

Separately replay 42 HTTP/2 captures with the same five signature
groups, two frame settings and two inspection modes. Use the h2 case
list plus detect-bidir-http2-filedata-directions, http2-errorcode
and http2-range. The profiles
without file output matched 1,680 runs, with and without the HTTP/2
logger. File output differed on 32 of the other 1,680 comparisons.
These involve http2-errorcode and both detect-bidir-doh2-tc-fast-pattern
cases. See target/retireh2all*2753.json.

A separate port filter on the encapsulated connection in detect-flow-pkts
did not finish within the five-second diagnostic limit. Compare the
original capture without that filter in the permanent checks.

### Asynchronous TCP and returning HTTP peers · 2026-12-28

The v2765 root Cargo profile used the same Linux host, C 1699232e2e
and SV 4419875ec. In check_tcp_pickup.py the two TCP flags vary
independently, with and without nine packet size rules, in IDS and
simulated IPS. Extend the TCP timeouts to keep long captures on the
worker. Compare final non-memory counters as in check_application_shutdown,
ordered alert pairs (packet number and SID), HTTP transaction contents,
packet and transaction IDs and HTTP anomaly associations. All 272 pairs
matched. The counter-only trial initially differed in 75. Event comparison
also caught a reply logged on the next ACK and a diagnostic on the next
empty transaction, neither visible in the counters.

The optimized runs in target/txn2765-* matched 22,507 alerts and 844
flows across 454 boundary replays, 76 stream settings, the TCP counter
suite, 776 exception replays and 153 startup rejections. target/shut2765-*
matched 725,676 counters in 1,484 shutdown pairs, 45 maintenance settings,
157 reports, 12 reader and worker configurations and the memory policy
suite including 100,001 ordered alerts. target/regroup2765.log passed
1,729 cases across 26 groups, with no skips. Substituting those results
in the v2691 paired set passed the extended comparison including 2,208
counter logs. Offline unit and Clippy runs passed, with 4,371 engine
tests in the 5,157 total. The 3,140 broader probes retained 11 previous
differences and introduced none. The separate 90-capture mail probes
cleared 28 differences each with and without transaction logs.

### Directional SMTP and IMAP termination · 2026-12-28

On Linux with C 1699232e2e and SV 4419875ec, replayed 90 IMAP and
SMTP captures with the five rule groups from check_application_shutdown,
frames off and on, IDS and simulated IPS. The v2768 development binary
matched all 1,800 pairs without a transaction logger, 1,800 with the
IMAP and SMTP loggers and 1,800 with the file logger. Covered final
ACKs, BDAT, rejected envelopes and DATA at stream depth.

The optimized v2769 run matched 839,124 counter values in 1,716
permanent shutdown comparisons, the flow limits and memory suites and
the TCP and application counters. See target/shut2769-* and
target/txn2769-*. The two checks in target/mail2769-* matched 160
declarations, 1,424 alerts and 12 stored files, then 3,584 flows,
5,564 alerts, 10,800 frames, 8,368 anomalies and shutdown counts.
target/regroup2769.log passed 1,704 SV cases without failures or skips.
The v2769 Cargo run passed 5,157 tests and strict Clippy. Two additional
SMTP cursor tests passed in v2771 with the subsequent HTTP changes.

### Final HTTP request inspection and trailer files · 2026-12-28

The C 1699232e2e and SV 4419875ec inputs are unchanged. The passive
IMAP correction in 04a5821fe6 preserved 22 rather than 23 shutdown
packets on the paired fixture. v2776 matched all 3,140 comparisons in
target/retireall2776.json. The broader trial began with 208 differences
in v2733. Run with midstream pickup, long TCP timeouts and all five
packet rule groups, with frames on and off, in IDS and simulated IPS.
These compare deterministic final counters, excluding allocator and
scheduling fields. The fixed pickup checker reads the application name
inside the anomaly object. It detects the late response in v2760 and
matches the C records on the corrected builds.

The HTTP trial deduplicated unchanged captures by file contents from
the five HTTP case lists and four additional fixtures, leaving 553
captures. Each logger combination had 11,060 comparisons using the
same five groups and four delivery modes. v2778 matched no logger,
HTTP only and both HTTP and files. Files alone had 276 extra inspection
packets in 69 captures. Releasing the inspected request independently
of a pending response file fixed those in v2783. Repeated both the
file-only and combined sweeps with no differences, and reran the 69
captures against fresh reference processes. See target/retireh1all*.
The v2783 trial includes the compiled TCP lookup in the next checkpoint.

The HTTP/2 trial used the same matrix over 42 cases with no logger,
HTTP/2 only, files only or both. All 3,360 pairs matched in v2777,
including partial file cleanup at trailers and DoH2 transitions. See
target/retireh2all* and the connection-specific checks in target/retireh2p*.
The optimized v2779 checks in target/shut2779-* and target/txn2779-*
matched 964,308 counters across 1,972 shutdown pairs, all pickup and
paired transaction runs, 4,192 HTTP/2 alerts, 192 range files and
sidecars, 22,507 boundary alerts, 1,280 FTP probe flows and the TCP
counter suite. 1,729 focused SV cases, 5,160 Rust tests and strict
Clippy passed. The permanent shutdown check now includes HTTP file
logging with and without a corresponding transaction logger.

### Exact TCP group membership for transaction cleanup · 2026-12-28

Compiled the TCP inspection and IDS and IPS raw groups per tenant.
One test checks all 65,536 ports, both directions and both raw modes
against direct evaluation, including endpoints on either side of a
word boundary, wildcard groups and tenant isolation. The same range
operations populate the UDP probe mask from resolved endpoints.

Using the Linux C 1699232e2e and SV 4419875ec reference, v2783
matched 1,032,768 values in 2,112 shutdown comparisons on 133 inputs,
plus the 272 TCP pickup comparisons, 49 paired rule forms across eight
protocols, 76 stream settings, 94 TCP content and eight HTTP body
trigger runs and 454 boundary replays. See target/shut2783-* and
target/txn2783-*. The payload run used check_protocol_payloads.py
in target/packet2783-*, matching 54,886 records across 1,872 pairs.

The 29 SV groups in target/regroup2783.log passed 1,763 tests with
zero failures and skips. The standalone statistics check cannot run
on event-rules alone. Substituting all 29 results in the v2691 paired
set passed compare.py --extended, including event-rules output and
2,208 application counter logs. See target/combined2783.log. All
5,161 Rust tests including 4,375 in the engine and strict Clippy passed.
These results establish functional comparisons. Measure throughput
separately on a clean build.

### HTTP/2 frame storage and stream limits · 2026-12-28

- v2794 on the same Linux host, reference and SV revisions as v2783
  retains at most max-frames per direction per transaction. Later frame
  headers still affect decompression, HPACK state, anomalies and DNS.
  DATA delivery, file hashing and END_STREAM continue. Global transactions
  forced into stream completion have no matching global progress labels.
  Do not index the two global states with the terminal stream index.
- engine/check_http2_limits.py compares full EVE records at frame limits
  0, 1, 2 and 6 on the 39 h2 fixtures in passive and simulated inline mode.
  Repeat 13 cases with the DoH2 logger enabled. Cross frame limits 0 and 1
  with stream limits 1, 2, 3 and 5 and auto or ignore error handling.
  Map flow IDs by first appearance. Preserve wire order and compare
  shutdown records within each flow. Only independent shutdown order
  varies. Matched 448 runs, 290,259 records, 25,649 alerts, 432 DNS events
  and 2,116 files. The existing frame test matched 406 runs, 407,311
  records and 58,716 alerts. All 2,112 shutdown comparisons and 639
  selected SV cases passed. Root tests passed 5,165 including 4,379
  engine tests, with Clippy warnings denied.
- The wider application record check stopped on an additional HTTP/1
  INVALID_GAP on packet 8,335 of http-sticky-location in simulated IPS.
  Repeated on v2783 and v2794 with 3,606 records against 3,605 for C
  and v2691. No event or field has been excluded from that check.

### Retain unmatched HTTP responses through the last inspection · 2026-12-28

- Compared v2807 on x86_64 Linux with the same non-ASAN release
  1699232e2e and verify/master 4419875ec. The v2783 full paired run
  stopped at check_application_records.py after the extra inline
  INVALID_GAP. The earlier SV groups passed 3,073 cases per engine.
- check_http_gaps.py replays http-sticky-location and http-sticky-server
  with and without HTTP and file logging, in passive and simulated IPS
  modes. Use both directions, each side separately and detection off.
  Preserve transaction and packet identity, per-flow order, anomaly and
  alert records, and the final application and worker counters. All
  64 comparisons matched 81,256 records including 224 gap alerts and
  1,776 unmatched response alerts. The check includes partial record
  cleanup on the TLS flows in these captures.
- The application check matched 49,070 records across 124 captures and
  260 pairs. Three pairs used the existing flow retirement projection.
  The shutdown matrix matched 1,032,768 counters in 2,112 comparisons.
  The 272 pickup pairs matched 127,840 counters, 82,482 alerts and 112
  HTTP records. All 648 selected SV cases passed. The bidirectional
  group uses its dedicated invalid-rule log checks for the rejected
  configuration. Root tests passed 5,166 including 4,380 engine tests.
  Clippy passed with warnings denied.

### Stream SMTP transfer decoding and raw extraction · 2026-12-28

- Compared the v2815 Linux prototype to the non-ASAN reference
  1699232e2e with verify/master 4419875ec. check_smtp_mime.py replays
  216 generated messages in passive and simulated IPS modes with
  default and forced digests, each decoder disabled, MIME disabled,
  raw extraction with both digest profiles and early file inspection.
  Compare normalized EVE in per-flow order and final application and
  worker counters. The 16 pairs matched 15,452 records including 4,904
  alerts, 972 anomalies and 2,664 files. This covers split and incomplete
  encoded data, errors, long headers, repeated warnings and URLs that
  cross base64 lines. Stored file checks matched 160 declarations,
  1,424 ordered alerts and 12 files. A unit test checks the local file
  limit at exactly 2 MiB and across a deferred separator.
- The shutdown check matched 3,584 flows, 5,564 alerts, 10,800 frames,
  8,368 anomalies and counters. All 30 recipient limit replays passed.
  The SMTP, filehash, decisions, TLS and application protocol groups
  passed 160 cases. The CLI inventory checked 83 forms and 629 nodes.
  Root tests passed 5,171 including 4,385 engine tests. Clippy passed
  with warnings denied.
- The SMTP frame matrix matched 558,100 records in 5,790 comparisons
  including packet, depth and mixed inspection.

### Keep packet transaction IDs in the debug log · 2026-12-28

- The clean 698807240d comparison against 1699232e2e differed at
  byte 1,823 of the DNS alert-debug log. A UDP DNS payload rule has
  transaction ID 0 even when TCP transaction guessing is disabled.
  An ordinary UDP rule matched earlier has no such association.
- The v2818 Linux working tree included the ongoing rule registration
  changes. check_alert_debug.py compared passive and simulated IPS
  output, including transaction guessing on and off and limits of
  0, 1 and 4. Matched 60 debug and fast log pairs, 119 debug groups
  and 2,323,908 bytes, plus 128 application logs with 42,620,876 bytes
  and two empty results. The optimized build repeated the same result.
  All 5,171 unit tests and strict Clippy passed.

### Retire EtherNet/IP transactions after directional inspection · 2026-12-28

- Linux v2825 on the 1699232e2e reference and 4419875ec SV checkout
  used the in-progress event registration work. The optimized binaries
  matched 32,331 records and counters on 208 flows in each of 60
  profiles. Both directions, each direction alone, an unrelated TCP
  rule and disabled detection ran with and without the ENIP logger.
  Limits of 1, 2 and 3 each ran in passive and simulated IPS mode.
  The same development comparison also passed limits 4 and 1024.
- check_application_records.py matched 49,070 records in 260 pairs
  over 124 captures. Three pairs needed the existing retirement
  normalization. The working tree passed 5,173 tests and all-target
  Clippy with warnings denied. See target/enlim2825-*.log.

### Resolve application events against enabled transports · 2026-12-28

- The local Linux tree on 1699232e2e against the release reference
  and 4419875ec SV suite passed 5,173 tests including 4,387 engine
  tests and Clippy with warnings denied. See target/evr2826-*.log.
- Compared 340 registered names including reserved parser events.
  Across 3,816 declarations, 23 profiles matched exit status, summary,
  failing signature IDs and the event and strict keyword diagnostics
  after removing source locations. Warning order is immaterial.
  Ten passive and simulated IPS pairs matched 2,050 records plus the
  application, decoding, gap, worker and IPS counters.
- The 473 shipped rules in 33 files, 36 CLI and YAML loading profiles,
  743 protocol declarations and 965 DNP3 deliveries matched. v2825
  also passed 878 SV checks across 34 groups before the additional
  unknown packet event diagnostics. Use the dedicated checks for
  analysis, requires, event-rules and anomaly. See target/regroup2825.log.

### Associate SMB events with live transactions · 2026-12-28

- The optimized Linux tree v2834 on 1699232e2e paired with the C
  release reference and SV 4419875ec matched 250 checks. Forty
  synthetic SMB1 connections vary MID, batch boundaries, ACKs and
  orderly or incomplete close. Three existing SMB2 captures use
  eight independent read/write limits and five rule configurations
  in passive and simulated IPS modes. The one-day idle timeouts keep
  background traffic until shutdown. The comparator preserves flow
  reasons, timestamps, transaction IDs, anomaly order, per-direction
  alerts, file details and the application and worker counters.
- 49 SMB SV cases passed. The 27 transaction and 12 chained SMB1
  pairs matched including 37,379 SMB records and 751 file records.
  The full-record application check matched 49,070 records in 260
  pairs with two variable flow retirements. Event declarations now
  cover 3,820 cases. All 5,176 tests including 4,390 engine tests
  and all-target Clippy passed. See target/smbwide2834-*.log.

### Match packet events against decoded headers · 2026-12-28

v2838 on rust-rewrite/v1 compared the optimized Linux build with the
1699232e2e C release and verify/master 4419875ec. The new
`check_engine_events.py` reads the reference registry and compares rule
acceptance, diagnostic counts, rejection positions and strict mode for all
225 names. The 16 profiles cover 4,264 declarations. Eleven unchanged
capture and rule combinations ran in passive mode, simulated IPS and with
a packet alert limit of three. All 405 EVE records and selected application,
decoder, stream, IPS and alert counters agreed, including overflow. The
same comparisons passed in a development build.

The 306 selected SV cases passed against the optimized binary. The focused
runner also used the group-specific comparisons for decoder analysis JSON,
link events, tunnel errors and rule loading. The 5,180 unit tests included
4,394 engine tests. Clippy passed across all targets with warnings denied.
The 29-rule engine-analysis probe still classified 21 rules as decoder
only where C reported five. Runtime packet behavior is checked separately.

### Report packet events in declaration order · 2026-12-28

The v2840 optimized comparison adds all registered packet events in
both spellings to a matrix of protocol headers and combined conditions.
It enables PostgreSQL on both builds. All 579 complete rules.json
records and the verbose startup summary matched. It also reproduced the
4,264 declarations and the 405 EVE records and counters from v2838.

The independent checks matched 87 startup reports, 1,884 inspection
declarations and 1,490 rule reports, 1,517 ordered JSON reports, 109
pattern lists, seven file sets and 36 CLI and YAML rule-loading checks.
All 350 selected SV cases passed. Three metadata cases initially skipped
in the scratch directory because their prerequisite checks
`src/output-json-alert.c`. With that reference file linked, the full
14-case metadata group and paired application counters passed. All 5,180
tests and Clippy with warnings denied passed.

### Inspect local DNS and DHT messages at firewall hooks · 2026-12-28

Linux v2844 compared the optimized binary with the 1699232e2e C build.
Both rejected the same 72 of 120 firewall declarations, with matching
keyword warnings, direction conflicts and progress diagnostics. Nine
existing captures covered regular and multicast DNS, LLMNR over TCP and
UDP and BitTorrent DHT. The two builds agreed on all 160 firewall.json
reports, 1,729 EVE records, transaction and flow associations and selected
alert, decoder, application and IPS counters. The profiles include
explicit and inherited hook policies and both choices of packet action.

The ten selected SV groups passed all 594 cases and record checks. An
additional attempt to invoke alert-queue as a group found no case list.
It is a separate script in verify.sh. All 5,180 Cargo tests and Clippy
passed. A separate text comparison identified missing firewall messages
in fast.log and alert-debug.log and a packet filter ordering difference
when the filter was combined with default application policies.

### Log firewall decisions at the packet and transaction hooks · 2026-12-28

- v2851 compared the local release reference with the optimized build
  on the same nine captures. Per-policy comparisons include firewall.json,
  packet and application decisions, EVE records, counters, fast.log and
  alert-debug.log. Inherited application policies keep a packet location
  and a transaction ID. The regular output checks matched 60 debug and
  fast log pairs (2,323,908 bytes) and 70 syslog pairs (146 messages).
- 606 selected SV cases passed, no skips. An intermediate v2847 run
  passed 817 SV cases. An additional unordered audit of its packet group
  flagged 11 of 134 EVE pairs. All 11 also differed in v2840, including
  threshold selection, timeout timestamps and flow reasons. Keep these
  differences in the wider survey. The six fragment records matched.
- Added checks for the eight-byte ICMPv6 header, the shorter information
  message payload, capture padding and edits covered by the original
  checksum extent. The packet suites matched 47 ICMPv6 alerts plus 441
  header and fingerprint declarations. All 5,181 unit tests passed.
  All-target Clippy passed with warnings denied. Logs are under
  target/firelog2851-*, target/pkt2851-* and target/regroup2851.log.

### Run DHCP and TFTP transaction policies · 2026-12-28

- v2853 extended check_message_hooks.py with four DHCP captures and
  two TFTP captures. Test lease, renewal and rebinding times, option
  errors, request content, wrong directions and unsupported state tests.
  The 184 load checks matched 114 rejections including detect-flow and
  detect-parse diagnostics. Matched 319 policies, 4,011 EVE records and
  5,433,345 text log bytes. See target/txt2853-message_hooks.log.
- The selected SV run passed 573 cases with no skips. All 5,181 tests
  and Clippy passed. This stage covers offline policy simulation.

### Inspect IKE and QUIC message policies · 2026-12-28

- v2855/v2856 exercised 21 captures with generated firewall policies,
  including one IKEv1 and five QUIC examples. Compared 236 declarations
  (149 rejected) with hook directions, diagnostics, buffer progress and
  parser events. Compared 454 policies, 5,211 records, packet decisions,
  policy reports and 10,339,064 bytes of debug and fast logs.
- Eight independent C runs of the same IKEv1 replay produced seven
  differences from the first run, all in the order of the payload types.
  Both builds use the shared IKEv1 HashSet in rust/src/ike/fields.rs.
  Sort ike.payload only on version_major 1 before comparison. All seven
  C pairs then matched. Preserve order for the IKEv2 vector.
- The selected v2856 run passed 597 SV cases without skips. All 5,181
  unit tests passed including the adapted IKE transaction retirement
  test. Clippy passed with warnings denied. See target/regroup2856.log,
  target/firelog2856-message_hooks.log and target/txt2855-message_hooks.log.

### Apply SIP firewall policies on UDP and TCP · 2026-12-28

- v2859 tests SIP field directions, events, SDP metadata, partial TCP
  headers, UDP messages, and the policy defaults for HTTP traffic in a
  mixed SIP capture. Focused comparison matched 84 policies, 16,113 EVE
  records and 24,930,937 text log bytes. The complete loader check now
  covers 304 declarations and 191 rejections.
- The optimized build passed 791 selected SV cases and the separate
  policy analysis comparison, including default dispatch and HTTP/2
  state tables. All 5,181 tests and Clippy passed. See
  target/focus2859-message_hooks.log and target/regroup2859.log.
  A wider sip-method capture also exposed missing ARP default packet
  verdicts. Handle link-layer policies and tunnel counters separately.

### Inspect ARP and preserve pre-flow carrier verdicts · 2026-12-28

- v2865 against C 1699232e2e and SV 4419875ec, same Linux release
  configuration. The new paired test compares policy analysis, alerts,
  ARP and drop records, flow associations, both verdict counters and
  byte-exact fast and alert-debug logs. It includes bare, VLAN, GRE,
  VXLAN and mixed ARP/ICMP traffic plus IPv6, UDP and TCP controls.
  138 profiles matched 1,417 events and 401,374 log bytes. See
  target/firelog2865-link_firewall.log.
- Message tests matched 304 declarations including 191 errors, 538
  policies, 21,324 events and 35,270,001 log bytes. The independent
  logger tests matched 60 debug/fast pairs and 70 alert syslog pairs.
  target/regroup2865.log has 1,028 passes and no skips. For decoder,
  link, link-events, tunnels, analysis and policies use the dedicated
  comparisons in compare.py. They passed. The packet group passed all
  137 SV assertions with 97 application counter pairs. Of 134 paired
  EVE outputs 11 differed in an extra strict full-record check (128,613
  records), including flow clocks and the distinct-port alert association.
  Continue the stock scheduling and record survey for these.
- Separate clean f8d7e53bf6 comparison, target/paired2840.log, completed
  with 188 SV invocations, 3,073 cases each side, no failures or skips
  and all focused checks through the 56-row feature inventory (36
  parsers, 94 lists and 134 focused checks), 401 hook declarations,
  431 keyword definitions and 61 runmode lines.

### Distinguish generic HTTP policies and retain completed uploads · 2026-12-28

- Linux v2867 vs 1699232e2e and SV 4419875ec. 126 declarations
  including 106 rejections and diagnostics agree across generic HTTP,
  HTTP/1, invalid http_any and UDP scope controls. The HTTP/1 parser
  reads firewall.policies.app.http1. The app.http policy instead
  describes the generic registration. A completed upload remains
  loggable when a subsequent rule denies that packet.
- Matched 22 HTTP policies, analysis, 350 events, counters and 230,247
  text log bytes. The 538 message comparisons still matched, as did
  the separate hook checks. All 1,454 selected SV cases passed with
  zero skips, including 505 firewall tests. Dedicated policy and
  analysis comparisons passed. See target/firelog2867-*.log and
  target/regroup2867.log. Additional split HTTP/1 captures still
  differ when an explicit rule shares a packet with alerting defaults.

### Refresh the clean stock survey and scheduling controls · 2026-12-28

- The v2865 source build, installation and survey used 2e619556f3,
  C 1699232e2e and SV 4419875ec with the Linux features in
  COMPATIBILITY.md. See target/clean2865.log, target/release2865.log
  and target/stock2865rust.log. Build and replay temporaries are under
  ~/scratch, including the isolated absolute-path test mount.
- Compared target/survey.rtvrs3j9 against survey.k412jei0. The strict
  inventory and field-level results are in target/{audit,stats,var}stock2865.json.
  Reproduce the 62-case selection by saving the sorted residual keys
  of varstock2865.json, one per line. Supply that file to survey.py
  with --focus. Repeat with --single to request one worker on fixtures
  that allow the change. Each of five focused runs passed 62/62.
- Compare each focused pair with audit_variation.py. The two new C
  controls differed on 55 cases, the fresh C/Rust pair on 58 and the
  single-mode pair on 52 after projection. The existing C control
  covered 56 of 62 flagged cases. Repeating C added issue-9194-nfs-xdr-pad-split
  and the two pcap-log-lz4 multi-ring cases to this intersection.
  The normal pair no longer flagged smtp-errors. The single-mode
  pair agreed on detection_filter-distinct-dstport. nfs3-readdirplus
  still reversed two alert records on the final timeout packet.
  Keep target/repeat2865*.log and target/reps2865out.json for comparison.

### Resolve HTTP/1 hook order across parser updates · 2026-12-28

- Linux v2873 vs 1699232e2e and SV 4419875ec. Compared alerting and
  silent defaults, sparse candidates, request and response fragments,
  body segments, MIME parts, trailers, pipelined requests, separate
  replies and incomplete transactions at shutdown. A real packet can
  match a header rule while the timeout packet takes the packet default.
- check_http_firewall.py matched 126 declarations including 106 errors,
  750 policies, 11,154 events, counters and 8,975,819 bytes of fast and
  alert-debug logs. The defaults-only test checks absence of the rule
  report on both engines. All 1,454 selected SV cases passed without
  skips. The dedicated analysis and policy comparisons also passed.
  See target/firelog2873-http_firewall.log and target/regroup2873.log.

### Preserve NFS direction and guessed transaction IDs · 2026-12-28

- Linux v2879, reference 1699232e2e, SV 4419875ec. The stock
  nfs3-readdirplus capture now delivers the request alert before the
  response stream alert on timeout. The new check_nfs_delivery.py runs
  both directions, signature orders, hook progress, ordinary transport
  headers, guessed metadata and silent matches at limits 0, 1 and 2.
  All 144 declarations (66 errors and their diagnostics), 128 profiles,
  480 EVE records, selected counters and 974,844 text log bytes matched.
  check_protocol_packets.py matched 256,040 ordered packet alerts,
  including 20,603 guessed IDs, and 1,186 flows in 622 replays.
  check_alert_debug.py matched 76 fast/debug pairs (183 groups and
  2,442,894 bytes) and 128 application logs (42,620,876 bytes).
- v2878 passed 1,310 selected SV cases. Use compare_event_rules,
  compare_analysis and single-mode compare_cursors for those groups.
  All 97 packet application counter pairs matched. Checking the full
  128,618 records in 135 packet logs flagged 14 strict and nine
  projected differences. v2879 repeated the nine cases with two C
  controls, one Rust run and a single-worker pair. All 45 passed.
  The same eight cases differed across the new C runs and both
  normal C/Rust pairs. The single-worker pair agreed on event counts,
  delivery, alert metadata and application counters. Six record checks
  still flagged flow retirement or ID relationships. Keep those visible.
  See target/repeat2879.txt, target/reps2879out.json, target/batch2879-*
  and target/debug2879-alert_debug.log. Tests total 5,181 and strict
  Clippy passed.

### Repeat flow ID comparisons with a fixed seed · 2026-12-28

- Linux v2879, reference 1699232e2e, SV 4419875ec. After the mixed
  budgets and policy checks, check_flow_memory.py runs the entire
  threshold-cache-bounded capture with --no-random. All 100,001
  alerts matched byte values for the numeric flow IDs, including
  reuse and absence, as well as the other parsed fields. The random
  replay still compares ID relationships by tuple. The maintenance
  check passed 45 settings and idle and shutdown traffic.
- For v2880 use engine/survey.py --no-random --focus with the list
  target/repeat2880.txt. Each run stores the changed paths in
  no-random.txt. Run a separate pair with --single as well. All
  six runs passed 62 cases, 61 received --no-random and 43 received
  --runmode single in the second series. No original fixture changed.
  The two single-mode C controls and Rust agreed on event summaries,
  including delivery and alert metadata, and application counters.
  No pair flagged nfs3-readdirplus or the threshold ID grouping.
- The single-mode record projection flagged 42 C/Rust cases and 24
  C/C cases. With default modes it flagged 50 C/Rust and 29 C/C
  cases. Preserve the raw differences. The native test binary was
  built from the e4ed68e2be sources before the commit and reported
  7ff120c90d. The harness used the earlier staged tree, so four engine
  log tests retain the build banner. Repeat from a clean checkout for
  release evidence. See target/repeat2880*.log, target/reps2880out.json
  and target/flow2879-*.log. All eight survey unit tests passed.

### Inspect Kerberos messages at firewall hooks · 2026-12-28

- Linux v2883 vs 1699232e2e with SV 4419875ec. check_message_hooks.py
  matched 340 declarations, 212 rejections and diagnostics, 682
  firewall policies, 23,873 EVE records, counters, policy reports
  and 42,791,541 fast and debug log bytes. The Kerberos profiles
  cover the synthetic UDP request from check_transport_modes.py,
  three TCP captures, split messages, event and name buffers, packet
  filters, reply fields, selective policies and inherited defaults.
- The selected SV groups passed 786 cases with separate policy and
  analysis checks. check_alert_debug.py passed 76 pairs and 128
  application logs. All 5,181 Rust tests and strict Clippy passed.
  See target/early2883-*.log and target/regroup2883.log.

### Compare link, EtherNet/IP and MQTT policies · 2026-12-28

- Linux v2887 (e01f5d4191 and 0060dc04fd) vs 1699232e2e, SV 4419875ec.
  The link suite matched 155 policies, 1,471 EVE records and 422,670
  bytes of text logs. It includes two Ethernet frames with a length
  field or an experimental EtherType. The ENIP suite matched 100
  declarations, 54 rejections, 92 policies, 2,007 EVE records and
  2,725,636 text bytes. Both suites also check policy JSON and counters.
  The ENIP limit suite matched 32,331 records across 60 profiles.
  All 799 selected SV cases passed. See target/test2887-*.log,
  target/firelog2887-*.log and target/regroup2887.log.
- The non-sanitized C reference exited with signal 11 during an offline
  ENIP frame policy replay. Exclude this combination from the paired
  checks. Rust returns an explicit error on that class of application
  policy. This leaves the ordinary IDS frame path available.
- Linux v2891 (6b7a34f521) added 80 MQTT declarations, 55 rejections,
  176 policies on eight captures, 872 EVE records and 9,469,616 bytes
  of text logs. All matched, including the policy JSON, diagnostics
  and counters. The last update on a packet can close the alert
  table even when an earlier exchange supplies the drop decision.
  The sender revisits plain start hooks while waiting for the final
  acknowledgement. The other 682 message policies still matched.
  The 750 HTTP policies still matched 11,154 EVE records, counters and
  8,975,819 fast and debug log bytes.
  All 862 selected SV cases passed and the dedicated comparisons for
  policies and analysis passed. check_analysis_files.py matched 1,517
  ordered reports, 109 pattern lists and seven file sets. Both builds
  passed 5,181 tests and strict Clippy. See target/flow2891-*.log,
  target/ana2891-analysis_files.log and target/regroup2891.log.

### Inspect DCE/RPC, SMB and NFS transaction policies · 2026-12-28

- Replays used the release reference at `1699232e2e` and the local
  Cargo build through `90caa4a644`. The policy checks include exact
  fast and debug output, EVE comparison, firewall tables and counters.
  The declaration checks compare the rejected signature IDs and error
  and warning counts by diagnostic.
- DCE/RPC matched 40 declarations (24 rejected), 110 policies, 871
  EVE records and 2,073,956 text bytes. Ten detection profiles matched
  108 records and 241,036 bytes. Checks include TCP, UDP and stub data.
- SMB matched 56 declarations (36 rejected), 288 policies, 2,230 records
  and 3,767,547 bytes. Another 22 policies on the TCP port 445 subset
  of `dcerpc/dcerpc-ctxids` matched 936 records and 2,226,268 bytes.
  That session reuses the call ID of a completed bind.
- NFS matched 44 declarations (31 rejected), 245 policies, 8,971
  records and 11,354,851 bytes. The 128 delivery profiles matched
  480 records and 974,844 bytes including request EOF and response
  stream ordering.
- `check_frames.py` matched 1,218 NFS replays, 1,372 SMB replays plus
  five logging pairs and 1,214 DCE/RPC replays. The 250 SMB event
  comparisons matched 183,727 records and counters. All 285 cases in
  the NFS, SMB, DCE/RPC, MQTT and ENIP offline SV groups passed.
- Timing controls are separate. On the full mixed RPC capture and
  `nfs3-procedure`, flow expiry timestamps and reasons can vary.
  The trailing zero-epoch packets in
  `smb1-write-queue-cnt-write-and-close` also varied across reference
  runs. Four repetitions varied in 14 of 22 profiles. The strict
  checks above use stable sessions without masking those fields.

### Compare transaction hooks and upgraded TLS flows · 2026-12-28

- The release reference at `1699232e2e` and local Cargo builds on the
  Linux host above used SV `4419875ec`. The additional profiles cover
  20,065 EVE records and 38,933,329 fast and debug log bytes. They also
  compare policy tables, application counters, decisions and alert counts.
- v2940 at `48240d92c1` matched 28 template, 96 Modbus, 140 PostgreSQL
  and 12 PostgreSQL prior-hook policies. Two template and four Modbus
  detection runs matched another 132 records and 87,396 log bytes.
  A further mixed Modbus capture varied in expiry time and reason.
  The checked-in cases keep comparison of these fields enabled.
- PostgreSQL alert metadata has an intentional privacy difference.
  With the default configuration the reference may include a password
  field. The comparator discards that field on the reference side and
  sets `password_redacted` to true. It fails on any unredacted alert
  from Rust. Transaction records and other alert fields stay strict.
- Also at v2940, 52 RDP, 26 Telnet, 78 POP3, 84 RFB, 120 WebSocket
  and 112 HTTP upgrade policies matched. Telnet never invokes a
  transaction hook. The same build passed 750 HTTP/1 and 155 link
  policies and 2,310 application action comparisons.
- LDAP v2946 (`e5dfbbb431`) matched 56 declarations including 41
  rejections, 363 policies, 1,370 records and 1,178,106 text bytes
  across eleven TCP, UDP and upgrade captures. TLS v2950
  (`b725d4494a`) matched 324 policies, 5,279 records and 8,506,982 text
  bytes. The 570 firewall and TLS SV cases passed. Both builds used
  the same single-worker replay options with IPS simulation.
- The v2949 intermediate build passed 5,184 unit tests and strict
  Clippy. The 911 selected SV tests passed with dedicated RDP, policy
  and rule analysis comparators. Keep testing upgrades from protocols
  other than LDAP and packet preparation at shutdown.

### Compare protocol changes, inspection and timeout policies · 2026-12-28

- Use the Linux release reference `1699232e2e`, SV `4419875ec` and the
  toolchain listed in `COMPATIBILITY.md`. A new local clone at
  `e5dfbbb431` passed bare Cargo build and `engine/verify.sh --compare
  -j 7`. The 188 group runs passed 3,073 cases per engine with zero
  skips. The additional checks matched 5,979 ordered alerts and 1,704
  flows in 888 protocol action replays, 401 frame and hook declarations
  and all 431 keyword definitions. See `target/paired2946.log`.
- Later comparisons below used single-worker replay with simulated
  IPS and the same rules and configurations on both builds.
  `check_transaction_hooks.py` compares per-flow EVE records, counters,
  firewall tables, fast and debug log bytes. The 1,495 policies listed
  here include reruns of earlier PostgreSQL and upgrade cases.

  | Checkpoint | Policy family | Runs | EVE records | Text bytes |
  | --- | --- | ---: | ---: | ---: |
  | `76123e7fe4` | IMAP | 108 | 7,191 | 14,441,369 |
  | `76123e7fe4` | PostgreSQL | 168 | 2,344 | 2,504,019 |
  | `0eb558c9d0` | SMTP | 132 | 1,830 | 2,473,395 |
  | `0eb558c9d0` | StartTLS | 60 | 1,960 | 3,324,745 |
  | `83efc36132` | TLS and DCE/RPC errors | 66 | 925 | 2,561,259 |
  | `66b966f1d0` | FTP | 126 | 4,865 | 4,007,077 |
  | `66b966f1d0` | FTP data | 90 | 4,202 | 2,578,180 |
  | `20578cc722` | FTP and POP3 upgrade alerts | 240 | 2,472 | 1,511,412 |
  | `749081f016` | SSH | 330 | 11,902 | 21,185,037 |
  | `ccaf53147e` | DNP3 | 175 | 4,441 | 2,964,804 |
  | Total | | 1,495 | 42,132 | 57,551,297 |

- The IMAP and PostgreSQL checks include logging between the two
  synthetic delivery passes. SMTP finishes the envelope before the
  parser switches. PostgreSQL still uses the redaction projection
  above. Additional diagnostics on the SMTP errors fixture varied
  in retirement reason and timestamp across control runs. Preserve
  those fields in the comparison.
- v2964 matched 776 exception replays, 153 startup rejections and
  1,032,768 counter values from 2,112 shutdown checks. A parser
  exception and a firewall action share the wire verdict. See
  `target/firelog2964-*.log`.
- The v2971 checks vary midstream pickup, sender and ACK placement on
  FTP and POP3. A client TLS alert can establish the upgraded protocol
  with pickup enabled. With pickup disabled, the peer can still
  resolve TLS. Otherwise the unresolved change reports anomalies.
  The generated stream fixtures remain in `check_transaction_hooks.py`.
- SSH compares both synthetic deliveries at bilateral NEWKEYS, the
  subsequent wire policy and fresh packet defaults on expiry. The
  timeout logger uses the sender position after a pure ACK advances
  beyond captured data. The shared checks matched 256,040 packet
  alerts over 622 replays, shutdown counters on 34 captures and
  76 fast and debug log pairs. See `target/shlog2979-*.log`.
- DNP3 compared 32 firewall declarations with 21 rejections, 170
  detection and segmentation replays and eight additional passive
  and inline detection profiles. An uninspected default can count
  against `max-tx` after the logged body has been released. The
  event cursor records the fragment that raised the event.
  v2984 passed 5,186 unit tests and strict Clippy. The 978 selected
  SV cases passed, including the dedicated RDP comparison without
  final statistics. See `target/regroup2984.log`.

### Replay HTTP/2 policies and refresh the stock comparison · 2026-12-28

- Clean distribution v2985 used `bbd42e3967`, reference `1699232e2e`
  and SV `4419875ec` on the Linux x86-64 host in COMPATIBILITY.md.
  See target/clean2985.log, target/release2985.log and
  target/stock2985rust.log. Under ~/scratch/dist2985.Fplx2C/s/r/target
  the source, installation and stock trees are source.8CwYVEmt,
  release.x48rw_qd and survey.xlodcadf. Bare Cargo built all four tools
  without Autoconf. The 462 local inputs include 184,406 Rust lines,
  241 C/header and 57 C test lines. The suite ran 4,400 engine tests
  and 786 component and other tests. The registration inventory counts
  2,834 native registrations, 2,833 distinct names and 142 moved Rust tests.
- The stock Rust survey passed 3,375 cases with 96 skips. All 59
  projected cases passed in two more C replays, one more Rust replay
  and independent single-thread runs. Pairwise C comparisons flagged
  57, 55 and 53 cases. The new paired C/Rust replay flagged 53 and
  the single-thread comparison 48. Fifty-eight of the 59 varied in
  current C-only comparisons. The remaining http-sha256-drop-02 flow
  retirement reason matched in single mode and varied in the earlier
  reference control. Keep those flags for field-level comparison. See
  target/reps2985out.json and target/varstock2691control.json.
- The HTTP/2 runtime comparisons use the same reference and SV trees.
  v2993 matched 554 profiles for the individual parsers, connection
  and stream progress, reversed rules and a three-alert queue. Separate
  checks matched 448 HTTP/2 limits, 750 HTTP policies, 682 message
  policies and 2,112 shutdown comparisons in target/firelog2993-*.log.
  The initial ordered hook change missed one mixed DoH2 alert in SV.
  v2994 restored protocol priority and passed the 549-case rerun.
- v3000 passed the 554 profiles and 80 additional mixed and early
  policies in ~/scratch/rust-port.vNuKn9SC/check-tx3000.tj11o7la.
  Twelve SV checks caught incorrect fallback hooks on failed matches.
  v3001 restored the configured name, passed all 1,248 selected cases
  and repeated the 80 policies. v3002 passed the final 510 firewall
  cases after the iterator change. All 356 extended early, mixed and
  protocol-switch profiles matched on those last two builds. See
  target/regroup3001.log, target/regroup3002.log and the alt3002
  unit and strict Clippy logs in the scratch tree.

### Compare HTTP/2 buffers and state across firewall hooks · 2026-12-28

- The two rule loaders each evaluated 1,064 HTTP/2 and DoH2
  declarations, including rejection diagnostics. v3012 passed 1,182
  transaction policies, 170,386 EVE records and 1,962,385,803 text bytes,
  plus 48 detection profiles, 5,433 records and 33,318,830 bytes.
  See ~/scratch/rust-port.vNuKn9SC/check-tx3012.6btlvz57 and
  target/regroup3012all.log for the 1,248 selected SV cases.
- v3019 matched 195 declarations including 15 rejections, 268 packet
  and 264 transaction policies, 20,001 EVE records, counters and
  69,578,642 bytes of text logs. The fixtures cover host, pair and
  flow bits, pre-flow decisions, first packets by direction, stream
  stops and sibling defaults. See target/hosts3019-*.log and
  target/hpolicy3019-*.log, including 750 HTTP and 682 message profiles.
  The 549 selected SV cases are in target/regroup3019.log. The unit and
  strict Clippy logs are alt3019-{unit,lint} in the scratch tree.
- The release C build terminated with SIGABRT in a separate combined
  UDP host policy and detection series (scratch fw3018.kwrf8m9_).
  Excluded it from C replay. Eight IPv4 and IPv6 exchanges check shared
  state on Rust alone. Do not infer paired coverage for those exchanges.

### Restore TCP accounting through SSH and TLS transitions · 2026-12-28

- On Linux x86-64 with C 1699232e2e and SV 4419875ec, the v2994
  pair from 30311ce076 passed all 3,073 SV cases in each engine.
  In the extended checks, enip-keywords-ids-250-guess reported
  timeout in C and shutdown in Rust. Fifteen additional replays per
  binary all reported shutdown. See target/paired2994.log, the rerun
  from protocol packet checks in target/paired2994-tail.log and
  ~/scratch/rust-port.vNuKn9SC/enip-flow-reasons.wl6u5r1b. v3019
  repeated the 750 HTTP, 682 message and full transaction policy
  comparisons in target/hpolicy3019-*.log.
- v3020 built d494f1ed92 in ~/scratch/dist3020.RoJPfF/s/r/target,
  source.KukyY9yC and release.kk4zceoe. Bare Cargo built the four
  executables and ran 4,401 engine and 786 other tests. The inventory
  reconciled 2,834 native registrations and 142 moved Rust tests.
  There were 464 local inputs, 185,057 Rust lines, 241 C or header
  lines and 57 C test lines. Installation, package and library checks
  passed. See target/clean3020.log and target/release3020.log.
- The five-sample pinned v3020 series had no packet loss. All ten
  series had lower startup, first alert and peak RSS in Rust. Eight
  improved throughput, two took about 1.1% longer during concurrent
  build activity. For v3024, 13 alternating samples against v3020
  matched packet bytes and alert counts. Median elapsed time on the
  10,000 packet UDP capture dropped from 284.87 to 278.49 ms with
  one rule and 283.20 to 275.41 ms with 1,024 rules. See
  target/variants3024.json, target/regroup3024.log (1,460 passed)
  and target/frelease3024-*.log.
- v3029 matched 350 SSH profiles, 7,195 EVE records and the selected
  TCP, detection and application counters. It also passed 601 SV
  checks and 330 SSH policies, including both session and timeout
  replays. See target/enc3029-*.log, target/budget3029-*.log,
  target/regroup3029.log and the txsel3029.w8rznewl policy run
  under ~/scratch/rust-port.vNuKn9SC.
- v3034 matched 324 TLS and 300 upgrade policies in txsel3034.vzxh1yfj.
  v3035 matched the 350 SSH and 666 TLS configurations in
  target/tls3035-encryption_modes.log and passed the 858 SV checks
  in target/regroup3035.log. The unit and strict Clippy runs passed
  in alt3035-unit and alt3035-lint. Both single and default runs
  passed the 119 cases selected from v2985. Compare against the v3020
  C controls with target/fields3035scsr.json and target/fields3035cr.json.
  Pool and cache counts vary, so check the sums separately. Only
  pcap-log-uncompressed-03-multi-bpf and threshold-rule-flow-backoff
  still differ on total segment allocations. Both reference the
  same proxyCONNECT_443.pcap with normal checksum handling.

### CONNECT delivery and TCP probe boundaries · 2026-12-28

- C 1699232e2e, SV 4419875ec and the default Linux x86-64 Rust build
  at 89e88a4992. In ~/scratch/rust-port.vNuKn9SC see alt3060-unit
  (4,405 engine and 786 other tests) and alt3060-lint. The 18 groups in
  target/regroup3060.log passed 1,384 checks with no skips.
- target/tfinal3060-encryption_modes.log compared 1,016 SSH and TLS
  profiles (15,024 records), 144 TLS depth profiles (1,719 records)
  and 72 CONNECT profiles (126,239 records). The latter two batches
  enable checksum validation and hold flows until EOF. Only CONNECT
  sums pool and cache for segment allocations. EVE fields use the
  standard per-flow comparator. The separate check_connect.py with
  checksums disabled matched 186,684 alerts, 34,558 guessed transactions
  and 3,180 flows across 12 comparisons. Application shutdown matched
  1,032,768 values over 2,112 comparisons on 133 inputs.
- Repeated the 119 selected v2985 cases with single and default workers.
  Both Rust runs passed all cases and now matched v3020 C on total
  segment allocations. Keep target/fields3060scsr.json and
  target/fields3060cr.json for the separate counters and timing fields.
  The v3056 segment pool run matched 2,542 application pairs and
  1,314,520 records in target/gp3056-segment_pool.log. The v3058
  protocol checks compared 256,040 packet alerts and 5,979 action
  alerts in 622 and 888 replays in target/gy3058-protocol*.log.

### SMTP windows and TLS frame delivery · 2026-12-28

- Reference release 1699232e2e, SV 4419875ec and default Linux x86-64
  Rust snapshots v3070 and v3085. See ~/scratch/rust-port.vNuKn9SC
  alt3070-{unit,lint} and alt3085-{unit,lint}. The first passed 5,193
  tests and the second 5,194 (4,408 engine). Both passed Clippy with
  warnings denied. v3085 also included work on stream_tcp diagnostics,
  which these profiles leave off.
- target/smf3070-*.log covers 1,392 window comparisons (58 SMTP captures,
  53,826 records), shutdown (3,584 flows, 10,800 frames, 5,564 alerts),
  216 MIME messages, 160 rule declarations and 30 recipient profiles.
  check_smtp_windows.py holds flows for 1,261,440,000 seconds and runs
  with checksums off. The earlier v3067 application window and shutdown
  checks matched 1,314,520 records in 2,542 pairs and 1,032,768 counter
  values in 2,112 pairs. See target/budget3067-*.log.
- target/enc3085-encryption_modes.log matches 2,240 profiles and
  161,127 records. The new 144 TLS frame logger comparisons and two
  groups of 432 frame rule comparisons check pool and cache separately.
  These use the same 8 inputs, 9 limits, checksums, one-day timeouts and
  both inspection modes as the existing TLS depth group. CONNECT still
  sums pool and cache in its 72 profiles. Those profiles exclude frame
  logging. With frame logging enabled, the original bug-2482-01 passive
  replay matched all 20,493 records. At smaller limits in the separate
  28-profile frame experiment, v3085 differed in 22 EVE comparisons
  and 12 counter comparisons. See target/chan-confr.dir, res-3085.

### CONNECT frame bounds and HTTP depth · 2026-12-28

The paired run at 597140e624 used C 1699232e2e and SV 4419875ec
under ~/scratch/p3037.mLKzab/s/r/target/compare.VhcBI3aQ. Both builds
passed 3,073 SV cases in 94 groups. The inventory reported 36 parsers,
56 rows and 140 focused checks. See target/paired3037.log.

- The complete frame run before the new HTTP depth batch passed in
  target/fram3091-frames.log. The new batch compared 432 passive and
  inline profiles, 3,788 records, 1,964 frame alerts and 876 frames.
- v3095 passed 5,195 tests and strict Clippy. The encryption checker
  compared 2,312 profiles and 562,913 EVE records. The 72 new CONNECT
  frame profiles account for 401,786 records. Total allocations agree,
  with different pool/cache splits in 22 profiles. Separately, 2,542
  TCP application window pairs matched 1,314,520 records and 2,112
  shutdown comparisons matched 1,032,768 counter values. See
  target/enc3095-*.log and target/regroup3095.log.
- Broader frame replay caught an inline CONNECT stream preview that
  included five bytes before their ACK. cd89fb7a84 limits previews on
  parser error. The HTTP frame subset then matched 2,056 replays and
  562,423 records. v3098 also matched all CONNECT frame profiles.

### Tunneled HTTP probes and handshake accounting · 2026-12-28

v3101 passed 1,377 selected SV cases across 17 lists. v3102 used the
same engine with two additional unit tests. The optimized replay in
target/enc3102-encryption_modes.log includes 528 HTTP profiles with
protocol and packet rules and 1,056 profiles with detection disabled,
HTTP message rules, stream rules or both. This adds 29,928 records to
the 562,913 checked in v3095. Both checksum modes, passive and inline,
agree on the new records and counter fields, including each source of
TCP segment descriptors. The larger CONNECT input still compares total
allocations. The HTTP subset of check_frames.py independently matched
2,488 replays, 566,211 records and 59,813 frame alerts. See also
target/regroup3101.log and ~/scratch/rust-port.vNuKn9SC/alt3102-unit.

### TCP trace and raw inspection checkpoints · 2026-12-28

The optimized v3106 build passed 5,199 tests, strict Clippy and 1,377
selected SV cases. target/diag3106-*.log records 588 stream logging
pairs (4,674 files, 65,412,900 bytes), 272 TCP pickup pairs and 76
stream settings checks. The reassembly checks matched 16 declarations,
18 policy runs and 47 TCP traces. The 2,542 application window pairs
matched 1,314,520 EVE records. target/smtp3108-*.log adds 1,392 SMTP
window pairs and the frame and shutdown suite across 3,584 SMTP flows.

v3113 passed 1,646 selected SV cases in 25 groups. See
target/regroup3113.log and target/diag3113-*.log for the repeated
reassembly, pickup, shutdown, stream settings, segment pool and SMTP
window comparisons. v3114 uses fixed-size chunks for the SACK blocks
and passed all 5,201 tests and strict Clippy. The optional stream_tcp
logger is being tested separately at packet and timeout boundaries.

### SMTP stream logging across 58 inputs · 2026-12-28

The v3122 build passed all 5,203 tests and strict Clippy. v3123
retains the greeting through the first inline reply update. Its
optimized run matched all 58 captures under check_smtp_windows.py.
The existing 1,392 pairs cover 53,826 records. The new 928 pairs
enable stream.all without frame or SMTP logging and add 237,222
records. Test both passive and simulated IPS with detection off, an
empty rule group, nonmatching stream content, packet size and the
four SMTP frame types. The replay keeps flow timeouts above capture
duration and disables checksum validation on both builds.

The independent shutdown checker matched 3,584 flows, 5,564 alerts,
10,800 frames and 8,368 anomalies. Segment accounting matched 201
pool comparisons and 2,542 application windows, including 1,314,520
records. TCP pickup matched 127,840 counters, 82,482 alerts and 112
HTTP records. Streaming matched 4,674 files and 65,412,900 bytes.
See target/smtp3123-{smtp_windows,smtp_shutdown,segment_pool,
tcp_pickup,stream_logging}.log.

### Rust checkout without the duplicate C application · 2026-12-28

- The rewrite no longer contains the 624 C files, 576 headers or two
  support files under src/. 28b2313940 uses the immutable Git objects
  from main at 1699232e2e for the four SV probes. The default build,
  tests, archive and release require no C reference. The inventory
  and paired SV helpers require the reference history. The six direct
  cases passed in survey.wtj04ubx. The clean 4ee247d201 build in
  source.cBR3v2fH ran 4,420 engine tests and 786 others. It built all
  four executables and both embedding libraries. The audit counted
  186,447 Rust lines, 241 C/header and 57 C test lines in 465 inputs.
  The release.f6_eplud tree passed CLI and C, C++ and static integration checks.
  See target/clean3134.log and target/release3134.log.
- Against survey.rtvrs3j9, survey.lpm66_h0 matched 3,375 passes. Of
  3,471 cases, Rust skipped 96 and C skipped 85. The additional 11
  LIBNET cases ran in the paired suite. Of 1,263,910 C and 1,263,914
  Rust records, 176 cases differed strictly and 59 after projection.
  All 59 passed two more C runs, another Rust run and a single-worker
  run on each. The three C comparisons flagged 52, 54 and 54 cases,
  with a union of 56. Five more C runs of http-sha256-drop-02,
  transform-header-lowercase and datasets-pcrexform varied on all three.
  All three matched in single mode. Retain the differences for review.
  The single-worker comparison still flagged 43 of 59 cases. The four
  application counter differences on the SIP capture persist. See
  target/{audit,stats,var}stock3134.json, target/reps3134out.json and
  target/three3134.json.
- The earlier compare run at 6caaf9ee05 completed the SV cases before
  failing the passive DCE/RPC gap comparison. ed581c6154 passed 110
  DCE/RPC policies and ten detection profiles in the complete transaction
  suite. The v3139 pair in compare.TDB3JuPs on c027c5219c passed 3,073
  SV cases per executable with zero skips. Its separate focused runs
  matched 4,280 encryption profiles, 632 conditional PCAP comparisons,
  2,112 shutdown pairs, 2,320 SMTP windows and 260 application pairs.
  The 8 KiB reassembly cap on http-mime-truncated lost the last HTTP
  record, tracked separately in the next depth follow-up. See target/
  tx3133-transaction_hooks.log, paired3139.log, enc3139-*.log and
  deps3139-*.log.

### CONNECT allocation counters and TCP inspection at depth · 2026-12-28

- Linux reference and SV revisions are unchanged. v3144 reproduced
  the full application window and pool checks after fcd0fc29af. The
  configured depth is an intentional end of input, so the missing-tail
  test no longer suppresses the final HTTP log at that boundary. An
  earlier base64 pressure case with a different flow retirement reason
  matched in six repeat pairs. See target/seg3144-segment_pool.log
  and target/upgrade3144-*.log.
- v3152 (70da12d255 and ff399dcb53) passed 5,213 Cargo tests, including
  4,427 in the engine, and Clippy with warnings denied. The 25 focused
  SV group runs passed 1,646 tests in aggregate with zero skips or
  failures. The groups can overlap. See target/regroup3152.log.
- target/seg3152-segment_pool.log matched 201 pool and 2,542 application
  window pairs with 1,314,520 records. target/up3152-encryption_modes.log
  matched 4,440 profiles with 622,141 EVE records. These include 544
  stream trace profiles (29,300 records) and 144 CONNECT profiles
  (528,025 records). All 144 check separate TCP pool and cache
  counters, superseding the total-only comparison on this input.
- Enabling the optional all-packet TCP trace on seven more CONNECT
  profiles reproduced differences in probe flags, retained buffers and
  synthetic packet accounting. Their final counters matched. This
  diagnostic extension is separate from the 144 profiles above.

### NFS file delivery and sparse stream diagnostics · 2026-12-28

- Same Linux host, compiler and separate non-ASAN reference as above.
  The previous clean run stopped at `nfs3-ooo-file-sync-terminal-0`.
  The terminal header requested reply inspection before all the
  request data arrived. Notify each side once and keep the remaining
  bytes for the next delivery. On sparse slides compare physical and
  logical sizes independently. The attempted edge of a refused allocation
  does not extend the retained window.
- `target/nfs3157-*.log` matched 454 replays with 22,507 ordered alerts
  and 844 flows plus 4,620 stream action pairs with 62,257 records and
  822 suppressed alerts. `target/reass3162-*.log` and
  `target/mem3162-*.log` matched 272 pickup pairs, 47 TCP traces, 18
  policy replays, 2,542 application windows, 34 transaction counter
  captures, 34 flow resource profiles and 776 exception replays with
  153 startup rejections. The flow budgets include 2,433 flowless packets.
- `target/fgrp3166.log` matched 1,218 NFS frame comparisons with
  784,713 records. `target/trace3166-*.log` matched 588 logging pairs
  and 1,032,768 values over 2,112 application shutdown comparisons.
  `target/nfs3167-nfs_delivery.log` matched 144 declarations, 128
  file profiles (480 records and 974,844 text bytes) and 984 profiles
  with TCP logging (959,567 records). Compare ordered events and
  selected final counters. Set all four flow timeouts equally on both
  engines to 1,261,440,000 seconds in these stream tests because
  `nfs3-procedure` spans over 19 years. This does not test expiration.
- v3167 had 5,215 passing Rust tests including 4,429 engine tests.
  All-target Clippy passed with warnings denied. These are focused
  worktree results pending a clean checkout.

### Combined TCP, frame and TLS logging through CONNECT · 2026-12-28

- v3188, Linux release reference and SV revisions above. Reproduce
  with check_encryption_modes.py. The 72 CONNECT-stream profiles
  on bug-2482-01 span passive and simulated IPS, disabled detection,
  protocol and packet rules, stream content, default handling, disabled
  TLS and ten depth limits. Check complete stream records, synthetic
  delivery order per flow, frame and application records and final
  counters. Results in target/rel3188-encryption_modes.log matched
  1,590,474 combined CONNECT records, 126,239 without frames and
  401,786 with frames. The full run matched 4,512 profiles and
  2,212,615 records.
- target/rel3188-application_shutdown.log matched 2,112 comparisons
  and 1,032,768 counters. target/rel3188-stream_logging.log matched
  588 pairs, 4,674 files and 65,412,900 bytes. target/pool3188-segment_pool.log
  matched 201 startup and delivery checks plus 2,542 application
  window pairs and 1,314,520 records. target/regroup3188.log passed
  1,646 selections, including overlapping SV groups.
- Clean v3189 at 70e0af92e6 passed 5,220 tests, including 4,434
  in the engine. The source audit found 187,187 Rust lines and
  298 C and header lines including tests. The private package passed
  CLI and migrated C, C++ and static client checks. See target/clean3189.log
  and target/release3189.log.
- target/stock3189rust.log passed 3,375 and skipped 96. Compare
  survey.6aphcpm3 to survey.rtvrs3j9 with audit_records.py and
  audit_variation.py. target/varstock3189.json retains 172 strict
  flags and 62 after projection. All 62 cases also varied across
  reference runs. Repeating with --single still flagged 48 cases,
  including 32 flow retirement reasons and one SIP application
  counter difference. See target/reps3189out.json and the seven
  further four-case repeats in target/three3189.json. In the latter
  set, single mode removed the detection filter difference and
  left only retirement reasons on the other three. Keep these flags
  open independently of observed variation.
- All ten installed swaps delivered every packet. The one-rule,
  10,000-flow UDP case was 14.2% slower than C during the paired
  suite. See the table and conditions in COMPATIBILITY.md.

### SMTP configuration and transaction admission · 2026-12-28

- Linux v3196 at 55f5163ec5. target/mc3196-smtp_mime.log matched 17
  startup settings including configuration errors with detection-only
  enabled. Strip only the diagnostic's trailing code location. Compare
  exit status and warning/error text in order per output stream.
  The same checker matched 38 configuration pairs and 1,258 records
  across passive and simulated inline. Both messages use the same
  content, with the second split inside the first URL. This includes
  the malformed size case where the release warning mentions the default
  while the assigned maximum is zero. Both engines still count the
  SMTP flow. Neither engine creates the rejected transaction.
- The transfer matrix matched 216 messages, 16 comparisons, 15,452
  records and 2,664 files. target/mc3196-*.log also matched 2,320
  windows on 58 captures, 3,584 shutdown flows, 30 recipient limit
  replays and 160 rule declarations with 1,424 alerts and 12 files.
  The 124 configuration, SMTP, appproto and app selections in
  target/gconfig3196.log used the paired v3176 reference. The auxiliary
  runner uses compare_config for config, since three startup cases
  have no EVE log. v3196 passed 5,222 unit tests and strict Clippy.

### Packet delivery and transaction log policy · 2026-12-28

- On the release host, compare the Rust build before d16894563f with
  that change using the same 160,000-packet capture, 10,000 flows,
  20,000 alerts and CPU 3. In target/variants3202.json the 12 alternating
  samples per build give median elapsed times of 285.19 and 281.05 ms
  with one rule, 283.20 and 276.48 ms with 1,024 rules. This is a local
  optimization check. The paired release benchmark remains independent.
  target/gconfig3202.log covers 909 SV tests and target/cmpag3202.log
  checks the refreshed groups with the unchanged pairs. All 2,208
  application counter sets matched. target/layer3202-*.log covers six
  decoder comparisons, 52 payloads with 13 destination policies, 10
  startup cases, 96 fragment pool replays, six timed lookups and 36
  destination timeout comparisons.
- 408f455b28 adds check_transaction_logging.py to the paired run. Select
  all hooks for each protocol and the request, response and first hook
  subsets when present. Compare unmodified traffic in IDS and simulated
  IPS modes, with and without the config action or an alerting signature.
  Check full normalized records in order, including unaffected alerts,
  files, anomalies, other transactions and flow records. Compare app
  counters, alert counts, IPS totals and synthetic stream packet counts.
  target/txguard3214-transaction_logging.log matched 994 comparisons
  across 192 hooks on 36 protocols with 40,613 events and 20,535 alerts.
  The same build matched 27 SMB comparisons, 682 message policies, 2,310
  application action comparisons and 1,872 payload comparisons in
  target/txguard3214-* and target/txresp3214-*.
- During development, target/txconf3211-* matched 95,404 alerts in
  3,136 transaction bit comparisons and 1,032,768 counters in 2,112
  shutdown comparisons. The NFS logging change required retaining the
  direction of a split delivery. target/nf3212-nfs_delivery.log matched
  128 debug profiles with 974,844 bytes of text output and 984 stream
  profiles with 959,567 records.

### Packet logging, integration examples and clean source audit · 2026-12-28

- Same Arch Linux host, pinned release 1699232e2e and SV 4419875ec. The clean
  v3176 paired run at 4416408a05 passed 3,073 cases per engine, 56 feature
  rows, 36 parsers, 94 SV lists and 141 focused checks. See paired3176.log
  under target. The subsequent v3229 logging checks matched 155,258
  normalized records including 80,714 alerts on 192 application hooks
  and packet rules. See target/log3229-transaction_logging.log. Packet
  selection on FTP upgrades, 2,112 application shutdown comparisons, 272
  TCP pickups and 4,620 stream action checks passed in target/stk3229-*.
- Installed examples and compiled hosts passed after removing the old
  implementations. See target/{release,embed}3230.log. A concurrent
  checkout build overwrote dependency files during the v3230 source
  audit. Keep checkout and archive Cargo output directories independent.
  Both isolated runs passed (target/clean3232.log and target/clean3234.log).
  v3234 counts 187,911 lines of Rust, 241 C and header lines and 57 C
  test lines across 466 inputs. All 2,834 C registrations and 142 moved
  Rust tests are accounted for. Sphinx man and HTML builds with warnings
  fatal passed all 400 keyword links (target/doc3233.log).

### Application rule context and midstream drops · 2026-12-28

- Reference 1699232e2e, SV 4419875ec, Linux x86-64 release build without
  sanitizers. The v3226 clone of 9ae14a9a71 completed the paired SV
  cases but missed two stream error verdicts in the later exception
  check. Twelve repetitions on each build confirmed a regression from
  8cf7ef2f80. An explicit midstream pass-packet value without fatal
  initialization errors suppresses the header rule and leaves packets 7
  and 8 dropped. After 395637a9dd, 777 policy replays and 153 rejected
  configurations agreed, as did 157 startup reports and 272 TCP pickup
  comparisons. See target/{paired3226,ex3255-*,tr3254-*}.log.
- 46fe746911 and dc45e4714f. The paired buffer test matched 698
  declarations and 11,524 ordered alerts in 230 replays. The WebSocket
  upgrade produced a synthetic flush with the expected protocol. With
  its parser disabled the alert remained on packet 6. The application
  and stream action groups matched 2,310 and 4,620 pairs, and 2,112
  shutdown cases agreed on 1,032,768 counters. The transaction log
  check matched all 3,266 pairs again. See target/{ctx3251,ex3254}-*.log.
  The root unit run passed 5,231 tests and strict Clippy passed.
- 734b3be004. Before final cleanup, alternating optimized v3229 and
  v3239 binaries on CPU 3 produced the same 30,000 alerts for 30,000
  single-packet IPv4 UDP flows. In 13 runs per binary, median wall time
  changed from 252.66 to 248.10 ms and peak RSS from 34,004 to 33,048
  KiB. For 160,000 packets across 10,000 reused flows, eight samples
  after warmup measured 277.98 to 280.37 ms with one rule and 276.45
  to 277.48 ms with 1,024. These compare two Rust revisions only.
  See target/onepass3242.json and target/time3239.log. Exclude the last
  inline timing series, which overlapped another run on the same CPU.

### Mixed application rules and HTTP handoffs · 2026-12-28

Linux x86_64 with the release reference 1699232e2e and SV 4419875ec.
The comparison commands use the same settings on both binaries.

- 426b1969ff and fe8fdf9bc2. target/mix3292-*.log records 724 buffer
  declarations, 17,919 ordered alerts in 442 pairs, 1,517 analysis
  reports, 109 pattern lists and seven analysis file sets. The 1,872
  protocol payload comparisons matched 54,886 records and 3,076
  suppressions. The v3295 checks additionally matched application
  actions in 2,310 comparisons and 4,331 repeated-buffer alerts across
  120 replays. See target/more3295-*.log.
- 9c7e2eaae9 and 8db623b7d8. target/h3346-*.log records 724 declarations
  and 25,208 ordered alerts across 706 passive and simulated IPS pairs,
  including simultaneous HTTP/2 streams, an inherited request at h2c,
  several CONNECT handoffs and a header completed on a closing ACK.
  The HTTP field check includes 4,192 HTTP/2 alerts in 110 replays.
  The gap checks compared 81,256 records across 64 pairs. Range replay
  matched 192 files and sidecars and 90,112 bytes of HTTP/2 DATA.
  target/hh3346-*.log includes the analysis, payload and 4,640 queue
  comparisons. Cargo passed 5,234 tests and strict all-target Clippy.
- target/gconfig3346.log reran 43 Rust groups using the optimized
  executable. All 1,541 tests passed. target/cmpag3346.log overlays
  those directories on paired3176 and runs compare.py --extended.
  It matched all application counters in 2,208 pairs. Other groups
  still use the earlier Rust logs. A fresh full run remains required.

### Application tags and packets without flows · 2026-12-28

- 9e0c803eec against 1699232e2e on Linux. `check_tags.py` matched 28
  declarations, 30 metric replays with 64 tagged records, 16 host tag pairs
  under memory pressure and 426 action pairs with 3,200 ordered alerts
  and 3,736 packet records. These include 12 synthetic and 1,528 untracked
  records. Shared host checks matched 257 alerts and 128 tagged packets in
  single mode and with four workers. Flow memory checks matched 100,001
  alerts with 2,433 packets without flows.
- The 54 refreshed SV groups passed against 4419875ec. The repository
  comparator matched the extended set including 2,208 pairs of application
  counters. A separate group runner requested unavailable reference log
  types for some packet-only groups. Use the suite comparator for these.
- One single-worker IPS comparison in `check_fragment_limits.py` saw one
  C worker timeout and two Rust worker timeouts. Both reported one manager
  timeout and three reassemblies. The full rerun passed on both Rust
  snapshots. All 50 additional runs per build reported two worker and one
  manager timeout. Keep comparing this counter exactly. See local
  `target/fr3376-fragment_limits.log`, `fr3377-fragment_limits.log`,
  `ftime3378.json`, `ut3379-tags.log` and `cmpag3379.log`.

### Nested tunnel verdicts, PCAP filenames and DNS filters · 2026-12-28

The Linux x86-64 release reference and SV revisions remain 1699232e2e and
4419875ec. All replays were offline. Sanitizer checks remain deferred.

- d13c3e3fa3 retired the old setup and CI scripts and rewrote the parser
  guide. Sphinx with warnings fatal built HTML and four man pages. All
  400 links resolved. The parser plugin check covered splits, pipelined
  input, registration and worker counts. See target/doc3381.log.
- 6c92699743 passed 12 alert filename checks with EVE before and after
  PCAP. Validate each full path, then compare basenames between the two
  output directories. The history comparisons checked 632 pairs and
  7,021 records. Separate runs covered four AutoFP replays, four workers,
  30 ring restarts and 426 tag pairs. See target/pcp3395-*.log.
- ffaaa9e872 passed 5,237 tests in an independent source archive. The
  Linux inventory recorded 467 local inputs and 99.84% Rust. Installation,
  shared and static hosts, C++ embedding, plugin registration, 1,600
  ordered keyword decisions and rollback passed. See target/clean3398.log,
  target/release3398.log and target/embed3398.log. The stock survey and
  C repeat results are in engine/COMPATIBILITY.md.
- target/paired3398.log failed on bug-5464-verdict-03 after the tunnel
  refactor. All inner decisions matched. The outer 21 UDP drops were
  missing. e245120cfb restored the root reason, tracked intermediate
  carriers and kept the wire verdict separate from rule actions. Both
  Rust modes matched the 76 synchronous C records. In the asynchronous
  C replay a carrier can leave before its child verdict. Check all
  children and compare every recorded carrier with the synchronous
  result, including the order, verdict and flow association.
- target/ov3410-overlays.log compared 134 profiles, 2,082 records, PCAP
  bytes for 226 packets and decoder, flow and inspection counters.
  Single mode checks global alert and drop ordering. Both modes check
  flow relationships. The C fragment manager sampled pending retirement
  on one pair. Bound that counter between zero and completed datagrams,
  require all retirements in Rust at EOF and compare the other tracked
  fields exactly. Use distinct fragment identifiers and 16 preallocated
  trackers. A separate 15-run C replay with reused identifiers observed
  four or five worker retirements and zero or one manager retirement.
  Keep this variation separate from fragment limits and byte policy.
- 03cd5a977b passed 5,239 local tests and strict Clippy. The focused build
  matched 94 DNS and DoH2 comparisons with 243 ordered records, 10 anomaly
  settings with 192 complete decoder events, 82 configuration cases, 39
  memory and decision replays, 134 overlay pairs and 4,331 ordered alerts
  in 120 repeated buffer and TLS comparisons. The 14 refreshed SV groups
  passed 249 cases. Replacing those groups in the existing extended
  comparison matched all 2,208 application counter pairs. See
  target/dns3414-*.log, target/gconfig3414.log and target/cmpag3414.log.
  The additional verification YAML inventory covers 195 nodes and 99
  normalized settings. See target/cli3404.log.

### Fixed comparisons, worker rotation and UDP detection · 2026-12-28

- Reference 1699232e2e, SV 4419875ec, Linux x86_64. The complete paired
  run at 9e0c803eec passed 3,073 tests on each build, zero failures and
  zero skips. Its 431 keyword definitions, 61 run-mode lines and all
  focused checks matched. See target/paired3380.log.
- 13e6d6661d compared 25,600 four-worker alert paths against actual
  rotated PCAP files across both filename layouts and compression modes.
  Another 12,800 alerts exercise Rust collision handling. Repeated the
  optimized worker check three times. The 30 ring restarts, 632 logging
  pairs, 7,021 records and 12 filename checks passed. See
  target/pfr3426-*.log and target/gconfig3426.log. All 560 cases in
  31 refreshed groups passed, with application counters matching across
  the 2,208 pairs after replacing the corresponding Rust logs.
- **Known PCAP difference.** A four-writer, 1 MiB, microsecond-name
  AutoFP run with 1,600 UDP packets of 8,192 bytes each reported 1,600
  writes on both engines. With repeated timestamps the C files contained
  1,092 packets in 11 files. Rust retained 1,600 packets in 15 files.
  Preserve exclusive creation with suffixes. The shared rotation fixture
  uses 6,400 smaller packets. See ~/scratch/rust-port.vNuKn9SC/ under
  pfiles3416.o3d3ja5n and pfiles3417.xb2i1u63.
- 562ff287ae matched 2,056 port cases with 12,488 flows, 9,996 frames
  and 26,494 ordered records. See target/pp3428-*.log. At c7da194f17,
  29 refreshed groups passed 550 SV cases, and target/cmpag3431.log
  matched all 2,208 application-counter pairs. Strict Clippy and the
  full test suite passed at that checkpoint.
- 779d6e6e13 passed all 5,240 tests in a clean source distribution,
  including 4,454 engine tests. The inventory accounts for all 2,834 C
  registrations and 142 transferred Rust tests. The 467 inputs include
  188,930 Rust lines, 241 C and header lines and 57 C test lines. See
  target/clean3432.log, target/release3432.log and target/d3433.log.
  The optimized binary matched 248 UDP sessions and 4,655 full records
  in passive and simulated IPS. The staged CLI and C, C++ and static
  clients agreed on output, failure cleanup and transaction counts.
- 16f9c69116 freezes nine results from three identical C replays each.
  A second recording was byte-identical. The 122 Python tests passed,
  including input, order, linkage, counter and classification checks.
  target/rg-first-*.log follows nine snapshots. The tunnel break in
  ffaaa9e872 is visible independently of seven new UDP scenarios that
  already differed on dc45e4714f and 9e0c803eec. All nine matched at
  779d6e6e13. See target/rg3432.log and target/python3433.log.

The embedded tests at 779d6e6e13 also matched 1,600 ordered decisions
across two registered packet keywords and verified failed startup,
tenant reload and rollback. See target/embed3432.log.

### Intermediate release and stock survey · 2026-12-28

03cd5a977b passed 5,239 tests in a clean build with 4,453 engine tests.
The release and embedding checks passed. See target/clean3415.log,
target/release3415.log and target/embed3415.log. The ten five-sample
CPU 3 swaps in target/perf3415-*.log preserved decisions and input
counts. Rust median rates ranged from 2.6% to 58.7% above C in this
series. The results include other paired workloads on the same host.
Keep the separate large UDP repeat in COMPATIBILITY.md for context.

Rust survey.br0scscd recorded 3,375 passes, 96 skips and no failures.
Against survey.rtvrs3j9 the complete event audit flagged 166 pairs,
59 after the separate projection. Of these, 58 also varied between C
replays. One of eight further C replays varied on the remaining NFS
flow retirement. Overlap does not explain all individual fields.
The final statistics audit reported differences in 2,254 of 2,400 pairs
across 34 fields. Four of 2,399 application pairs differed on the SIP
capture. See target/{varstock,statsstock,auditstock}3415.json,
target/reps3415out.json and target/retrynfs3415out.json.

### Offline verdicts and a DNS frame regression · 2026-12-28

- At 779d6e6e13 each engine passed 3,073 paired SV cases, zero skipped.
  The wider run matched application counters in 2,208 log pairs before the
  passive dns/pdu replay on dns-udp-junkrequest-first diverged. See
  target/paired3432.log. The first frame alert lost app_proto_ts with
  value failed. The case matched at 9e0c803eec and 03cd5a977b. At
  b53dd3a4ab Rust selects the recognized UDP application before
  emitting the frame event, preserving subsequent packet inspection.
- The ten frozen outcomes now record three matches and seven existing
  differences at 03cd5a977b. The seven UDP cases match at 779d6e6e13,
  where the DNS frame comparison regresses. All ten match at b53dd3a4ab
  and the earlier nine expectations are unchanged. A second recording
  matched byte for byte. See target/rg-second-*.log and target/python3439.log.
- target/fs3439.log matched 944 DNS replays with 22,962 records,
  7,384 frame alerts and 6,090 frames. Another 112 LLMNR replays
  matched 536 records, 194 frame alerts and 150 frames. The focused checks matched 248 UDP sessions,
  94 logging tests and 48 transaction action cases. See target/d3439-*.log.
- b92c4aeb13 matched 1,360 offline application reject cases with
  48,901 records. At 779d6e6e13 the first 272 of these cases yielded
  164 Rust startup failures and 58 different results. fd9e47b658
  matched 320 additional packet cases with 10,464 records using the
  same application headers. Run check_application_actions.py to
  compare recorded inputs. These checks do not exercise transmission.
- Clean b53dd3a4ab passed 5,240 tests including 4,454 engine tests.
  The distribution counts 188,926 Rust lines, 241 C and header lines
  and 57 C test lines. Staged CLI, C, C++ and static clients passed.
  See target/clean3439.log and target/release3439.log.

### Stock survey and flow expiry · 2026-12-28

Rust at 779d6e6e13 passed 3,375 cases with 96 skips and no failures
in survey.gy57ma4a. The C survey.rtvrs3j9 had 3,386 passes and 85 skips.
For the common cases, the event audit compared 1,263,910 C records to
1,263,914 Rust records. It flagged 165 pairs and retained 62 under
projection. The final statistics audit flagged 2,254 of 2,400 pairs
across 34 fields. Four SIP application counter pairs of 2,399 differed.
See target/{auditstock,varstock,statsstock}3432.json.

Of the 62 pairs, 58 also varied on repeated C runs. Eight further C
replays per remaining case showed variation on datasets-pcrexform,
flowint-add-overflow and detection_filter-ids-by-flow-vs-by-src. One
flow in dnp3/issue-8980-dnp3-framing-recovery ended with timeout on
the initial Rust run. It showed shutdown on the reference, 26 C
repeats, the Rust repeat and both single-worker runs. Keep this
difference open. See target/{reps,more,dnp}3432out.json.

### CPUs, stock outputs and ordinary packet actions at b53dd3a4ab · 2026-12-28

- Clean b53dd3a4ab matched 1,600 ordered packet decisions through the
  embedded API, cleaned up failed worker starts and preserved tenant
  keywords through reload and rollback. See target/embed3439.log.
- Ten CPU 3 swaps with five samples each preserved the input counts
  and decisions. Rust median packet rates were 4.6% to 50.9% above C.
  Peak RSS was lower in all ten. See target/perf3439-*.log. The host
  also ran paired tests. Retain the large-flow variation in
  COMPATIBILITY.md and keep production performance criteria open.
- survey.gtlgh39c passed 3,375 cases, skipped 96 and failed none.
  C survey.rtvrs3j9 passed 3,386 and skipped 85. The common tests
  produced 1,263,910 C and 1,263,914 Rust events. Of 172 strict flags,
  62 remained after projection. Of 2,400 pairs with final statistics,
  2,253 differed on 34 fields. The application audit flagged four of
  2,399 on SIP. See target/{auditstock,statsstock,varstock}3439.json.
- Two C repeats varied on 59 projected cases. Eight additional runs
  of the remaining three varied on detection_filter-distinct-dstport
  and issue-9194-nfs-xdr-pad-split. The modbus-keywords flow retirement
  difference was absent in 26 C repeats, the Rust repeat and both single
  mode runs. The same field varied previously on one of sixteen further
  C replays for v3398. See target/{reps,more,modbus}3439out.json and
  target/retrymod3398out.json. Keep the strict differences open.

### Ordinary packet rules and early TCP decisions · 2026-12-28

- Both new passive drop fixtures differed at b53dd3a4ab. After
  a269415ef2 the pre-stream case matched and the ordinary rule still
  differed. After 818898c1c8 both matched. The original ten outcomes
  were identical before and after 024ab59fa9 added the two cases.
  See target/rg-12-*.log and target/rg12check3447.log.
- The ordinary drop change matched 160 packet decisions including
  eight pre-stream drops, 747 records, detection and IPS counters.
  The pre-stream work extended this to 442 decisions, 2,606 records
  and then 538 decisions and 3,596 records with offline reject
  coverage. Both the flow verdict and alert-level action matter.
  The same checks retained the 24 existing decisions with 3,132
  ordered alerts, drops and anomalies. See target/pkt344{5,6,7}-decisions.log.
- The v3446 build passed 5,240 tests and strict Clippy. The seventeen
  refreshed SV groups passed 414 cases, including the eleven separate
  LIBNET replays. Single-worker tunnel output also matched. The
  extended comparison with the other v3176 pairs retained all 2,208
  application counter checks. See target/gconfig3446.log,
  target/force3446.log and target/cmpag3446.log.

### Packet state, DoH2 regression and UDP port selection · 2026-12-28

- Reference 1699232e2e and SV 4419875ec on the Linux host described
  in COMPATIBILITY.md. The two 3,073-case runs in target/paired3415.log
  passed before the HTTP/2 limit check found a regression. At 03cd5a977b
  a DoH2 message lost its stream identifier with max-frames=0 and
  HTTP logging off. Record counts were unchanged. The same missing
  field appeared at b53dd3a4ab. An earlier 9e0c803eec replay retained it.
  The correction at 81e85d7498 removed 48 differences across 208
  filter combinations. target/dh3452x-http2_limits.log matched 604
  cases, 296,907 ordered records, 27,431 alerts, 864 DNS events and
  3,316 files. The first twelve fixed cases stayed unchanged.
- At 1ebe2286f0 the early packet table runs before flow admission.
  The final queued action can supply a pass verdict to an alert from
  an earlier stage. target/pkt3449-decisions.log matched 1,116 packet
  decisions. d8f689539b adds packet predicates and threshold behavior,
  including suppressed passes and previously blocked flows. The three
  target/pth3453-*.log checks include 1,184 application comparisons
  with 9,327 suppressed alerts. At cdcb769ac5 both early stages share
  the host and IP-pair tables with normal packet inspection. The new
  coverage includes 84 early rules previously rejected and 192 state
  controls. target/pkt3455-decisions.log matched 1,778 packet
  comparisons with 12,486 records plus 24 decision cases with 3,132
  alerts, anomalies and drops. The host and variable suites also passed.
- The policy matrix at 3a30aa3c56 adds 352 distinct cases, including
  16 expected startup failures. target/ep3454-*.log matched 1,113
  replays, 169 startup rejections, 157 startup reports and the memory
  comparison with 100,001 ordered alerts and 2,433 flowless packets.
  This leaves the documented recycled flow exception-policy difference.
- target/paired3453.log passed 3,073 SV tests per build at d8f689539b,
  zero failures or skips, and 2,208 application counter pairs. This
  count covers the SV phase separately from the longer protocol suite.
  target/clean3453.log, target/release3453.log and target/embed3453.log
  passed the bare build and 5,240 tests, installed commands, C, C++,
  static linkage, plugin cleanup and tenant rollback. The source audit
  counted 189,169 Rust lines, 241 C and header lines and 57 C test lines
  across 468 local inputs. The installed swap comparisons are in
  target/perf3453-*.log, including the earlier UDP workload that slowed
  down in a prior build.
- The 1ebe2286f0 stock run passed 3,375 and skipped 96. It flagged
  175 strict cases and 64 projected. Across two C repeats plus targeted
  reruns, 63 of the 64 also varied on C. The remaining detect-app-pkt
  difference was a flow retirement reason. At d8f689539b there were
  174 strict and 64 projected cases, of which 61 overlapped the prior
  projected set. The three new flags were detection_filter-distinct-srcport,
  modbus-keywords-enum and smtp-errors. All 64 also varied in C runs.
  See target/varstock3453.json, target/reps3453out.json,
  target/more3453out.json and target/last3453out.json. Repeated
  variation on a case does not prove equivalence of each field.
- 4c255de8bf separates the first successful UDP probe from dispatch.
  The previous build differed on 22 of 128 NTP and SNMP port cases
  and 120 of 384 shared-port cases. All 512 passed after the change,
  alongside the original 2,056 in target/pr3459-probe_ports.log.
  The NTP and SIP shared-port cases were each repeatable across three
  reference runs and distinguished the earlier Rust build. All thirteen
  earlier snapshots remained unchanged. 27972ac046 fixes DHCP port
  replacement and adds a custom-port exchange. Forty-two of the first
  156 DHCP comparisons differed before this change. All 208 now match
  including 52 custom-port cases. See target/dp3460-probe_ports.log.
- 0e26dc3229 fixes 56 differences in 224 additional source,
  destination and inverse port checks. All fifteen fixed comparisons
  passed, as did 5,240 Rust tests and strict Clippy. The 26 affected
  groups passed 1,263 SV tests. Standalone group comparisons reported
  missing reference cases in the policies, packet and decoder groups.
  Combining the updated Rust outputs with the complete paired reference
  passed the extended comparison including 2,208 application counters.
  See target/gconfig3464.log, target/cmpag3464.log and
  target/rg15check3464.log.

### Live SV, tenant loaders, fragments and UDP detection · 2026-12-28

C release 1699232e2e, SV 4419875ec, Linux x86_64. The v3465
clean source at 7586a897d0 passed the 5,240 unit tests, installation
and embedded clients. The full survey caught one regression after
the UDP port-order changes in 4c255de8bf. C and the earlier Rust
binary chose DNS on dns/dns-dcerpc-reversed. 6dadceaec8 restored
the DNS result while keeping the NTP and SIP corrections. Compare
target/rg16prior3467.log and target/rg16check3467.log. The port
matrix in target/du3464-probe_ports.log matched 3,000 cases, 16,664
flows, 11,568 frames and 33,775 records. v3467 with the readiness
change passed all 3,375 common stock tests. C passed 3,386 and
skipped 85. Rust skipped 96. The extra eleven require LIBNET1.1.

The v3467 survey compared 1,263,910 C and 1,263,914 Rust records.
Of 162 strict flags, 58 remained after projection. Further C runs
varied on 57 of those cases. Four of eight additional C repeats of
subslice-01 differed from the first C run. This is case overlap.
Retain the raw field-level differences for review. Of 2,400 final
stats pairs 2,253 differed over 34 fields. See target/stock3467rust.log,
target/{auditstock,statsstock,varstock}3467.json, target/reps3467out.json
and target/more3467out.json.

Live SV waits for the engine startup notice on the console. bd6434b855
emits the notice with worker counts after readiness. 3af85eb12a gathers
per-device packets, drops, bypass and checksum failures before the first
periodic report. dump-counters still uses published samples. The new
early-query and immediate shutdown tests pass across single, autofp and
workers. 98b3fc7264 and 18fee5a6ed bound final reads by 64 attempts and
a 100 ms window per reader. Ordinary pcap and inline packet and NFQ
readers use the window. The AF_XDP path remains separate. 5a2cac299c
distinguishes capture from local bypass on marked NFQ flows. An initial C
nfq-ips-bypass run logged four control alerts where the fixture expects
one. The paired repeat passed on both builds. See target/svliveall3465c.log,
target/svlivereplay3475*.log and target/finish3475-*.log.

The first AF_PACKET bond replay blocked packets but omitted EVE drops
for individual fragments. 7b90d6cd44 records the first blocking rule,
device name and inherited disposition. A completed ICMP datagram is
inspected before its final fragment in single mode. In autofp, the
dispatcher can already have blocked the wire packet. Never charge a
second block for the datagram. In eight repeats per build and mode,
single reported two alerts and autofp three. Both reported four drop
events on three blocked packets. A separate ICMP type-only rule can
vary on C autofp as worker completion races wire logging. Preserve the
original single-worker comparison in regressions.json. See
target/rg17check3472.log, target/frag3472-*.log, target/svlivebond3472r.log
and target/cmpag3472.log. Nine groups passed 268 tests and the combined
comparison matched all 2,208 application counter pairs.

The archived live fixtures need a ping group range of 0 through 0 in a
rootless single-GID namespace. The unmodified range failed before either
engine started. c0084d827c exports SV from Git and limits changes to the
temporary copies. The v3475 development run through 18fee5a6ed passed
14 cases on each side, with 27 DPDK skips, one default tenant skip and
one XDP skip. The C staging tree lacked ebpf/xdp_filter.bpf and the
Rust build did not advertise XDP. These tests used virtual interfaces
only. See target/livesuite3475standard{c,r}.log.

Twelve Podman fixtures ran separately with the same checks and local
Caddy, tshark and clients on the isolated networks. C passed all 12.
Rust initially passed eight. c4d965ba5d allows inline AF_PACKET firewall
startup, loads both rule sets before publication and preserves the
previous generation on failure. All 12 passed on rerun. The Rust-only
NFQ reload check also submitted an invalid policy before a valid update,
verifying delivery and the alert identifiers after both commands. See
target/svlivelocal3469{c,r}.log, target/svlivelocal3474r.log,
target/livesuite3475localr.log and target/rollback3474-nfq.log.

For the additional pcap-multi-tenant-autofp runs, remove the default
skip only in the exported fixture. The delayed variant also sets
detect.delayed-detect to yes in its include. The C runs passed.
After startup, creating DL threads for each command failed on Linux
under security.limit-noproc. e844cc2aa9 retains a pool for delayed
activation and socket operations. Immediate and delayed registration,
reload and removal passed on Rust. Delayed startup also passed with
the socket disabled. See target/svlivetenant3475c.log,
target/svlivedelaytenant3477c.log, target/svlive{tenant,delaytenant}3478r.log
and target/tenantlive3478-live.log. The v3478 socket suite matched 225
replies and 246 alerts. Another 264 tenant startup and replay checks,
including 124 rejections, 24 selections and the sandbox checks passed.

The longer v3465 comparison stopped at the four-row flow-admission
test. C counted five busy rows and three live candidates. Rust counted
four of each, with identical forced flows. In 45 repeats the C result
matched Rust 43 times, once differed on lock contention and once on
the victims as well. The flow manager can hold a bucket during
FlowGetUsedFlow. Rust gave the same result 45 times. 3bc7615efd selects
a strict majority among five complete C runs of each forced-admission
case before comparing Rust. It fails on a split without a majority or
a difference in any selected field. See target/paired3465.log and
target/admission3478-flow_memory.log. Two cases varied on one C run
out of five. The full flow-memory check passed, including the 100,001
ordered alerts.

### Measure reference variation and limit AutoFP expiry · 2026-12-29

- Linux x86_64 release reference 1699232e2e and SV 4419875ec.
  Rust 3bc7615efd was built with rustc 1.101.0, the C reference with
  rustc 1.100.1. target/clean3479.log passed 5,240 tests. The source
  inventory counted 189,597 Rust lines, 241 C or header lines and
  57 C test lines across 469 files. The installed and embedded checks
  passed in target/{release,embed}3479.log. All 3,073 paired SV
  cases on each side and all 2,208 application counter pairs passed.
  The subsequent tests in target/paired3479.log are a separate stage.
- target/stock3479rust.log passed 3,375 and skipped 96 with zero
  failures. The reference remains target/survey.rtvrs3j9. There were
  1,263,910 C and 1,263,914 Rust non-stats records. Of 170 strict
  flags, 63 survived projection. Repeating those 63 twice on C and
  repeating the unmatched 54 another six times yielded 16 cases where
  a single run matched all projected records, relationships, ordering
  and application counters. All 63 reproduced the application counters
  in some run. Twenty-nine still had at least one unseen field
  distribution, including 22 flow retirement counts and five HTTP
  timestamp distributions. See target/{varstock,fullcheck}3479.json.
  A fixed-seed single-worker diagnostic matched application counters
  and alert delivery on the 63 cases, with 35 projected differences.
  Keep this diagnostic separate from normal runs.
- target/isolate3479-*.log passed the private live, affinity, ring,
  recovery, offload, NFQ, socket, daemon, log sockets, multidevice and
  packet copy checks. AF_XDP returned 77 on kernel setup denial.
  target/livesuite3479{standardr,localr}.log repeated the previously
  described 14 passes and 29 skips plus 12 local-service passes.
  The ten staged comparisons under target/perf3479-*.log lost no
  packets. With 10,000 flows the reference and Rust delivered 673,795
  and 584,256 packets/s for one UDP rule, 532,685 and 568,932 for
  1,024 rules and 134,549 and 126,315 for the simulated inline mixed
  workload with three rules. Other suites ran concurrently.
- Two 200-flow bursts with a 1,000-second jump and no intervening
  second changes produced the same 44 timeouts on 14 C runs and
  four Rust runs after the fix. See target/mgr3482b.json. In the
  original eight-second batches, the C count varies. One work unit
  per update with per-worker startup samples left 14 flows behind in
  the longer check. A single dispatcher sample restored all 200
  required timeouts. The manager's active row checks still vary.
  target/rg18check3482.log identifies one fixed result and seventeen
  unchanged. target/mgrrel3482-*.log matched 45 worker settings,
  memory and startup reports, PCAP, FTP and threshold workers,
  1,078 tcp.session alerts and 47 reassembly traces. The development
  build passed 5,241 tests and strict Clippy. Its survey used the
  scripts in an older clone, so the mismatched banner accounts for
  52 flags in target/varstock3482.json. Retain the raw flags and use
  a clean release at the same revision for comparison.

### Bound replay polls and restore live worker expiry · 2026-12-29

- Same host and reference as the previous section. Rust 1.101.0,
  C reference from 1699232e2e with rustc 1.100.1 and SV 4419875ec.
  For d8f689539b, target/paired3453.log stopped in the C direct-1
  tenant reload comparison after the 3,073 paired cases per release
  and 2,208 counter comparisons. The remaining checks in the same
  checkout passed on retry. See target/retry3453.log for 225 tenant
  replies, 246 alerts, reload, flow query, placement, CLI, keyword
  and inventory results. This was not an uninterrupted pass.
- 5d2c5dc7e8 polls on the first packet of a file, at intervals of
  at most two dispatch queues or one packet pool, and at the last
  clock. The range trackers still see the changes in packet time.
  For the 63 residual cases from 3bc7615efd with deterministic hashing,
  two C replays expired 2,438 and 2,239 flows. The older Rust expired
  4,327 twice and d218cb41ef expired 3,489 twice. With a 512-packet
  bound Rust expired 2,218 and 2,217. The per-case absolute differences
  fell from 1,221 and 1,392 to 770 and 472. The shorter and longer
  bounds delivered 2,744 and 1,885 respectively. See target/fd3482.json
  and target/fd3485.json through target/fd3487.json. This is a scheduling
  approximation. For sip-via the count moved from 62 to 49 against 71.
- The clean build at 5d2c5dc7e8, v3489, passed 5,242 tests including
  4,456 engine tests. The audit reconciled 2,834 registered C tests
  and 142 moved Rust tests. The ownership check counted 469 inputs and 99.84% Rust.
  See target/clean3489.log, target/release3489.log and target/embed3489.log.
  The stock survey passed 3,375 and skipped 96 at survey.3r6cd_zt.
  target/varstock3489.json retained 175 strict and 62 projected flags.
  See target/auditstock3489.json and target/statsstock3489.json for
  application, delivery and counter details. The one-worker comparison
  still had 45 projected flags. See target/reps3489out.json.
- target/pooled3489.json uses identical reference binaries and inputs
  from the repeat3479c and repeat3489c logs. For 50 cases there are ten
  repeats, for seven there are four, and for five there are two. All 62
  had matching application counters in at least one repeat. Only 22
  had a full projected record and application counter match together.
  Of 40 open cases, 25 had a differing field distribution absent from
  all sampled C results. These include 17 flow end reasons and four HTTP
  timestamps. No flag was cleared by this analysis.
- All ten staged swaps in target/perf3489-*.log passed five samples per
  build without packet loss. For 10,000 flows and one UDP rule the C
  and Rust medians were 679,951 and 579,206 packets/s. With 1,024 rules
  they were 645,290 and 596,163. Mixed traffic at that scale with three
  rules delivered 124,533 and 135,131 in IDS and 135,439 and 133,391
  in simulated IPS. Other comparisons were running. On CPU 3 the eight
  alternating trials in target/side3491.json saw 260.3 and 287.9 ms
  of CPU time in the one-rule UDP case. Thin LTO saved 1 to 3 percent
  on five workloads and slowed the small UDP case. Retain the existing
  Cargo settings pending stronger evidence.
- QEMU 11.2.0 TCG, two vCPUs, 2 GiB RAM, Arch 7.3.9-arch1-1 kernel,
  systemd 262.3. target/vm3502.log and target/vm3504.log point to the
  systemd evidence directories. In both runs C, Rust and C each
  processed 24 packets, 704 bytes and 16 alerts. Two ruleset queries,
  two reload-time replies, PID continuity, socket cleanup, 18
  non-stats EVE records, all fast alerts and final packet, byte and
  alert totals matched. Options specified -l because offline USER mode
  defaults to the working directory. Service files and inputs were
  digest checked before each start.
- The separate clock-jump case target/vm3503.log failed its strict
  comparison. The C reference timed out the first flow at 1,104 s
  and the C rollback at 1,101 s. Rust recorded shutdown at 1,107 s.
  Three paired local continuous runs outside emulation recorded
  shutdown on both binaries. Keep this difference visible.
- In the separate capture guest with 128 MiB guest memlock, both
  builds delivered UDP alerts in single loopback and veth workers
  AF_XDP runs, and the modified NFQUEUE datagram on loopback.
  All seven multi-queue and firewall comparisons passed along with
  Rust firewall reload and rollback. See target/vm3507.log. Host user
  namespaces still skip AF_XDP and replacement delivery. These guests
  used no external NIC, disk, host mount or host limit change.
  The inventory now links both settings to the guest checks.
  target/cli3507.log matched 789 CLI cases and both dumps.
- target/isolate3489-affinity.log first stopped when the C single
  capture missed a final packet at immediate shutdown. On retry all
  early checks passed. In target/isolate3506-affinity.log the Rust
  workers-pcap case kept 24 idle flows active for all 15 samples.
  A queued Source::Worker looked offline even for live traffic.
  target/idle3508.log reproduces the pre-fix count of zero retirements
  instead of one after a live tick. The explicit clock mode in
  256c59dbf0 restored idle expiry in workers and AutoFP with both
  pcap and AF_PACKET. See target/isolate3509-affinity.log. All 5,243
  Cargo tests and strict Clippy passed. target/rg18check3509.log and
  target/clock3509-*.log retain all 18 frozen outcomes, 45 manager
  settings, two 400-flow replays, 100,001 alerts, 30 FTP worker cases,
  four AutoFP PCAP replays and 22 threshold worker comparisons.

- v3510 is a clean 256c59dbf0 checkout. Bare build and test,
  installation, shared and static embedding, plugin failure cleanup
  and tenant reload rollback passed. target/clean3510.log,
  target/release3510.log and target/embed3510.log show 5,243 tests,
  4,457 engine tests, 469 local inputs and 189,703 Rust lines.
  The 241 C and header lines and 57 C test lines are unchanged.
  The optimized v3509 host namespace run passed 11 checks. AF_XDP
  returned 77 on both binaries and NFQUEUE skipped replacement delivery.
  See target/isolate3509-*.log. target/livesuite3510standardr.log
  passed 14 and skipped 29, and target/livesuite3510localr.log
  passed 12 separately adapted cases. The same private ping group
  and local service substitutions described for v3479 still apply.

### Distinguish previous matches and defer FTP and SMB delivery · 2026-12-29

- Linux x86_64, kernel 7.3.9-arch1-1, release reference 1699232e2e
  without ASAN, SV 4419875ec and the toolchains and build options
  in COMPATIBILITY.md. The full 3bc7615efd run in target/paired3479.log
  passed 3,073 SV cases on each binary, all application counters in
  2,208 paired logs and the additional checks through dump-features.
- The 256c59dbf0 package passed the C to Rust to C service swap
  (target/vm3511.log) in the same diskless guest as above. Each stage
  matched 24 packets, 704 bytes, 16 alerts, 2 flows and 4 replies.
  In target/vm3512.log both binaries passed AF_XDP on loopback and
  veth and NFQUEUE replacement delivery on loopback. These tests used
  the guest kernel and its own limits. Host skips remain visible.
- In target/stock3510rust.log the same Rust build passed 3,375 and
  skipped 96. Reference survey.rtvrs3j9 passed 3,386 and skipped 85.
  The 3,375 shared passes yielded 1,263,910 C and 1,263,914 Rust
  non-stats records. The strict audit flagged 172 cases and the
  projected audit 60. In target/pooled3510.json, all 60 application
  counter results and 21 whole projected outcomes occurred in C repeats.
  Final stats differed in 2,243 of 2,400 pairs across 35 fields.
- For diagnosis, target/singles3510{c,rust}.log requested single
  mode unless a command or mode was explicit. C passed 3,380 and
  skipped 85, Rust passed 3,369 and skipped 96. Both failed the same
  six tests. bpf-command-line could not read the first packet timestamp.
  stream-async-6063-cli-03 missed three events in its fourth filter. Firewall cases 166 and 167 and
  nfs-tx-eviction-file-release saw synthetic packet numbers.
  lua-output-http-03 failed the expected output check with identical
  files on both builds. Keep these failures separate from stock SV.
  The diagnostic compared 1,261,578 and 1,261,580 records. There were
  125 strict and 90 projected flags, no delivery or alert metadata
  differences and two application counter differences on the shared
  SIP capture. Both involved an empty FTP data connection.
- d105c5e1e3 matched 96 FTP negotiation and retry cases and 24
  variations of the source port with a fixed seed. The reference
  retired the control flow first in eight cases. Keeping the pending
  entry alive unconditionally produced a false association in those
  eight. Target logs pairedfix3522{c,rust}.log cover 106 focused SV
  cases with fixed seed and single mode. Both passed all 106, with
  139,218 non-stats records per build and equal application counters.
  That diagnostic used an external candidate built from a different
  commit than the survey checkout. The audit retained its build banner.
- With the same fixed options, seven C runs agreed on final SMB
  frame alerts preceding the transaction on smb2-07-frames. Rust had
  delivered the transaction when draining the previous direction.
  dd21a486a9 fixes the order. The new fixed case checks 522 alerts,
  three anomalies and 60 SMB events. All 68 targeted SMB tests passed
  with 10,552 non-stats events per side and five projected differences
  in flow reasons or timeout packet numbers. See target/varsmborder3524.json.
- The clean d105c5e1e3 build in target/clean3523.log passed 5,244 tests,
  including 4,458 engine tests. The release and embedding checks passed
  including static and shared clients and tenant rollback. The source
  audit found 189,746 Rust lines, 241 C and header lines and 57 C test
  lines across 469 inputs. Stock survey.16_bahmk passed 3,375 and
  skipped 96 with no failures. See target/{stats,audit,var}stock3523.json.
  The two builds produced 1,263,910 and 1,263,908 non-stats records.
  There were 167 strict and 57 projected flags. Final stats differed
  in 2,241 of 2,400 pairs across 34 fields. Six application counter
  differences occurred in the SIP capture and five cases differed in
  delivery. One also differed in file metadata.
- target/pooled3523.json includes 14 repeats for 47 cases, eight for
  six, six for one, four for one and two for two. All 57 application
  counter outcomes recurred in C runs. In 16 cases the same C run
  matched all projected records and application counters. Of the other
  41, 17 had at least one field distribution absent from the repeats.
  These were flow reasons, HTTP timestamps, diagnostic messages,
  alert delivery fields or anomaly packet numbers. The two diagnostic
  differences were randomized stream sizes and flow manager counts.
- The three-way comparison in da59eabb9f holds the C result fixed.
  From v3489 to v3510 six full matches were gained and four lost.
  Three losses matched additional C results. The fourth differed on
  NFS flow retirement. From v3510 to v3523 five matches were gained
  and two lost. The latter were a flow reason and a flow manager
  count. A further 34 cases differed in both candidates with different
  outcomes. Four losses and two gains in application counter matches
  were inside that group. All six concerned the empty FTP connection.
  See target/changes3510.json and target/changes3523.json. A loss
  against one reference sample still needs investigation.

- dd21a486a9 passed the frame suite, 250 SMB event comparisons with
  183,727 records, 12 chained SMB1 cases, 27 transaction comparisons
  and 2,112 shutdown comparisons on 133 captures. See target/smb3524-*.log.
- The next 64 FTP attempts had identical application counters even
  when a passive sender had not received an ACK. Rust attributed
  the transfer to the wrong data flow in 20 comparisons and used
  the wrong timeout timestamp in 28 more. 6f00e79ca4 waits for
  acknowledged data in passive mode and uses the synthetic packet
  timestamp. Directional text patterns take priority over an offer.
  With an additional 32 text cases, target/ftp3531-ftp_channels.log
  matched all 192 combinations including records, ownership and
  counters. Four-worker, probe, reply, upgrade and 353 file metadata
  comparisons passed. The FTP action subset matched 320 comparisons
  and 2,990 records. All 29 fixed cases matched in target/rg23check3531.log.
  Three of the five new fixtures differed at dd21a486a9. Rust tests,
  Clippy with warnings denied and 139 Python tests passed.

### Preserve parser actions and check EVE event ownership · 2026-12-29

- The full comparison at d218cb41ef, v3484, finished without retry.
  Both binaries passed 3,073 SV cases with all 18 fixed replays,
  2,208 counter comparisons and the checks in target/paired3484.log.
  This predates the separate queued live expiry fix in 256c59dbf0.
- The clean 6f00e79ca4 build, v3531, passed 5,244 tests, release and
  embedding checks. The stock survey.i93f5753 passed 3,375 and skipped
  96. There were 167 strict and 58 projected differences. Of the
  latter 19 recurred in C and 21 had at least one field distribution
  absent from the sampled C runs. Relative to v3523 four full matches
  were gained and five lost. Three losses matched additional C runs.
  See target/changes3531.json and target/pooled3531.json.
- e1a1d9f478 registers DHT parser errors under bittorrent_dht. At
  52ec6ceaf0, 368 FTP limit replays compared 2,010 EVE records and
  counters, including a zero budget, a retained reply, packet and
  flow policies, and logging on and off. Both engines passed 189
  additional focused SV cases with 14 skips. See target/ftp3542-*.log
  and target/auditftpplus3542.json.
- ba185d0b35 preserves the reject policy when a DCE/RPC responder is
  HTTP and reports one protocol mismatch. A first TLS error at EOF
  sets the flow action without a new wire verdict or bypass. TCP
  acknowledges later data after pass-flow and passive drop-flow.
  The expanded checks matched 1,377 policy replays, 205 startup
  rejections, 18 reassembly policies, 4,620 stream action comparisons
  and 2,112 application shutdown comparisons. The 18 direct mixed TLS
  and QUIC policies matched on 20,983 records. Long timeouts retain
  633 connections through shutdown for each run, avoiding the separate
  C recycled policy issue. Keep that issue visible at normal timeouts.
  Logs are in target/passive3545-*.log.
- 582727c8be retains 29 unchanged reference outcomes and adds seven
  after three identical C runs each. Relative to 6f00e79ca4 there
  were six fixes and 30 unchanged matches. Relative to 52ec6ceaf0,
  four fixes and 32 unchanged matches. See target/rg23check3545.log
  and target/gate3545-3542.log.
- The clean source at 582727c8be, v3545, passed all 5,246 tests
  including 4,460 engine tests. The audit counted 469 local inputs
  and 189,842 Rust lines, 241 C and header lines and 57 C test lines.
  The release, C and C++ clients, plugins, failed startup cleanup
  and tenant rollback passed. See target/{clean,release,embed}3545.log.
  Stock survey.x4zl_wg3 passed 3,375, skipped 96 and had no failures.
  See the compatibility report for counters and comparison rules.
- Relative to v3531, 3,315 projected record sets and application
  counter trees matched in both builds. Another 17 kept the same
  difference and 38 changed without a full match. Three matches
  were gained and two lost. The passive FTP child order loss matched
  an independent C run. The NFS zero-count boundary differed in one
  flow retirement reason. In the changed group three application
  counter matches were lost and two gained. All five were empty
  FTP connections in a shared SIP capture. All five counter trees
  recurred in independent C runs. See target/changes3545.json and
  target/pooled3545.json. The 57 focused cases also passed both
  builds in single-worker mode. This does not assert record equality.
- d4957b2bef checks which CONNECT clock belongs to which flow.
  In bug-2482-01, linktype_name, threshold-rule-flow-backoff and
  datasets-lua-02 one of 123 HTTP transactions per capture shared
  the retirement timestamp of its own HTTP flow in all 72 sampled
  runs. The paired check requires this relationship with one, two,
  four and eight workers and exact clocks on the other 122 events.
  The 12 existing proxy profiles matched 186,684 alerts, 34,558
  guessed transactions and 3,180 flows.
- For nfs2-ooo-read-queue the stock C reference and 16 repeats
  attached packet counts to 369 to 380 of 510 reassembly anomalies.
  None pointed to a matching packet timestamp. PacketDefragPktSetup
  sets the child clock from the parent without assigning its PCAP
  number. Rust omits the count. Single-worker replay matched all
  512 records. AutoFP retains the strict difference and checks each
  C count against the actual capture before excluding an unrelated
  index in the focused comparison. The clock and NFS checks ran
  ten more times without failure. See target/clocks3545-*.log.
  No stock survey or fixed comparison drops these fields.

### Compare shared NFS settings and TCP stream cutoffs · 2026-12-29

The paired run at d105c5e1e3 passed all 3,073 SV cases on each engine,
including 11 forced offline LIBNET cases, and the remaining checks through
the final build and keyword inventory. See target/paired3523.log.

At 7817bc3a6f, fast and syslog format addresses directly into the log
buffer. The IPv6 comparisons covered 156 profiles and 11,856 records,
70 syslog pairs with 146 messages and 76 debug pairs with 183 groups.
The 4,640 alert queue checks counted 82,233 overflows and 169,083 fast
lines. The 18 pressure cases compared 1,124 fast lines. Instruction counts
fell on six local workloads. Wall times varied, including a lower mixed
1,000-flow median. See target/side3553.json, target/stat3553.json and
target/stat35531.json. Concurrent suites make this unsuitable as a
throughput guarantee.

At d380336343, 14 LDAP startup comparisons and 24 limit replays checked
raw byte counts, invalid limits and per-transport diagnostics. Eleven
additional flows checked message delivery. See target/ldRelease3555-*.log.
The follow-up NFS checks share the startup harness in paired_limits.py.
The NFS fixes at 2bbf0059e8, d47d1946fd and 15b0e6cc48 cover a 512-entry
default LRU name cache, a rejected first NFSv2 READ and a partial CREATE
whose size includes the RPC marker. At 336d1c5454 the engine also stops
delivery at TCP depth and retains the file transaction until both sides
finish. An intermediate build left two extra to-client stream events at
timeout in nfs3-ooo-read-queue. Release the prefix after inspecting it
to prevent the second delivery.

The optimized v3568 checks passed 5,251 Cargo tests, Clippy and 139 Python
tests. target/nfsRelease3568-nfs_delivery.log reports 18 startup checks,
78 limit comparisons with 1,789 records, 123 captures at five depths plus
12 additional read rejections per mode (37,331 passive and 37,604 inline
records), 144 declarations, 128 inspection profiles and 984 stream profiles
with 959,567 records. Compared with 15b0e6cc48, 615 depth comparisons per mode
showed 35 passive and 26 inline fixes with no lost matches. Both
sets used capture paths from SV metadata. No synthetic packet number
is ignored in those checks. The separate AutoFP defrag check still reports
its strict differences. target/nfsSegment3568-segment_pool.log reports
2,542 TCP window comparisons and 1,314,520 records.

The reference version and SV revision at the start of this file were
unchanged. Each of the 41 fixed outcomes at 4fc90caf4d repeated three times
in target/reg3568.json. target/rg23check3568.log compares the Rust binary
to d380336343. All five NFS additions improved, preserving the previous
36 outcomes. No production target or acceptable throughput difference
was selected by these comparisons.

### Check parser settings during startup and traffic replay · 2026-12-29

All comparisons here use Linux x86_64, C release 1699232e2e without
ASAN and SV 4419875ec as listed in the compatibility report. Checkpoint
6f00e79ca4 passed engine/verify.sh --compare including 3,073 SV cases
per executable in target/paired3531.log. In target/paired3545.log the
same SV set passed, then a strict hostbits comparison failed at packet
five. The C AutoFP run produced the common 340-alert result in 136 of
140 attempts. Both Rust checkpoints produced that result in 36 of 36
AutoFP runs each. All ten single-worker attempts per executable agreed.
The unchanged check and remainder through CLI inventory passed in
target/again3545.log. Retain the original failure as timing evidence.

The parser limit startup check at fa8231bf66 matches 1,530 combinations,
including disabled, detection-only and enabled protocols, fatal and
nonfatal initialization, accepted units, dependencies, exit status and
diagnostics by channel in emission order. The independent v3581 replays
at 7088f26a8f matched 556 TCP depth profiles and 7,427 non-stats records,
application counters and TCP gap and depth counters. A STARTTLS exchange
can consume the entire original window before TLS gets data. See
target/depthRelease3581-parser_depth.log, target/depthStream3581-*.log
and target/depthProto3581-*.log. All five added cases differed before
the fix and the existing 41 matched. The clean build in target/clean3581.log
ran 5,253 tests and the installed and embedded checks passed.

The stock SV runs at 4fc90caf4d and 7088f26a8f each passed 3,375 with
96 skips. Against the same C run, strict and projected differences were
164 and 52 at v3568 and 167 and 55 at v3581. Of the latter 55, 16 matched
a full projected C repeat including application counters. Four previous
matches changed and one previous difference matched. Each of the four
new differences reproduced in at least one C repeat. Keep these distinct
from the frozen outcomes. See target/{changes,pooled}3581.json and
target/{stats,audit,var}stock3581.json.

- cd412945eb passed 550 MQTT comparisons on 19 captures, including
  limits on intermediate messages and completion with no matching
  inspection group. See target/mqttVerify3583-mqtt_limits.log.
- 196cf62720 applies limits to the built-in template independently of
  migrated plugin parsers. The 60 replays compared 132 records and
  startup messages. Match the thread creation notice independently of
  parser announcements because their order varies on short inputs.
- 6538f038ca preserves the initial HTTP/2 header block and applies
  max-reassembly-size to continuation bytes. 604 existing comparisons
  passed. The extra 832 passive and simulated IPS comparisons matched
  20,776 records. Both builds used a closed connection timeout of 120
  seconds in that group to retain both sessions across a 32-second gap.
  See target/h2More3586-http2_limits.log.
- c72d2cf5aa charges a shared FTP pool for control state, transactions,
  commands, replies, transfer state and stream buffers. The 368 existing
  transaction and policy comparisons matched 2,010 records. The new
  1,430 memory and line comparisons matched 15,285 records and the FTP,
  application and verdict counters. They use --no-random for consistent
  retirement of empty data flows. A candidate regressed max-tx=0 with
  a response group. The unchanged earlier check caught it before commit.
  See target/ftpLong3593-*.log for threaded handoff, negotiation, retries,
  FTP upgrades, parser probes and ordered replies.
- The optimized test and Clippy run passed with 5,259 Cargo tests. At
  e0e2167c51 the parser suite also replays 150 runtime profiles with
  2,820 records. The Python suite passed 139 tests. All 56 reference
  cases repeated three times. Compared with 7088f26a8f there are nine
  fixes and 47 matches, with all previous 46 expectations identical.
  See target/parserFull3593-*.log, target/reference3594.json and
  target/rg23check3593.log.

### Keep transaction policies and check replay clocks · 2026-12-29

The Linux baseline, Cargo profile and SV revisions are listed in
[COMPATIBILITY.md](COMPATIBILITY.md). C stayed at 1699232e2e and SV
at 4419875ec. No comparison used ASAN.

- The complete paired run at 4fc90caf4d (target/paired3568.log)
  passed 3,073 SV tests on each engine and ran through CLI inventory.
  The 3,073 also passed at e0e2167c51 (target/paired3594.log) before
  the transaction policy failure below. Repeating that check on its
  original checkout failed with the same two missing FTP alerts.
- At e0e2167c51, stock survey.xaptxmit passed 3,375 and skipped 96.
  Of 1,263,910 C and 1,263,911 Rust non-stats records, 171 cases
  differed, 57 remained after projection and 18 matched an additional
  C run. All five matches lost since v3581 recurred in C. The records
  were in datasets-pcrexform, detection_filter-distinct-dstport and
  three FTP policies. See target/changes3594.json and target/pooled3594.json.
- 0f1a0acc3a keeps a bounded log line allocation per writer and caches
  the current thread ID on that thread. The logging checks include
  3,266 transaction pairs with 155,258 records across 192 hooks,
  4,640 alert-queue pairs with 82,233 overflows and 169,083 fast lines,
  36 rotation settings and seven heartbeat intervals. See the
  flush3596, queue3596, threads3596 and worker3596 logs in target.
  5d378a4848 stores compact IPv4 key comparisons in two words. The
  randomized table hash is unchanged. See target/lookup3597-*.log.
  Median instructions on six local workloads fell 2.6 to 4.1 percent
  after the logging change. The key change saved about 0.4 percent
  more on the two large UDP tables. Times varied during concurrent
  testing. Both comparisons use Rust builds. They establish no release target.
  See target/stat3596.json, stat3597.json, side3597.json and side35971.json.
- 542912d7b5 adds an optional control for ordinary flow retirement on
  1,829 distinct SV captures with detection disabled. At v3597 there were
  174,656 passive and 191,888 inline records on both sides. Holding flows
  reduced the 25 and 26 differing cases to three and four. A forced flow
  on threshold-cache-bounded still logged at second 1003 instead of 1000.
  At 3c37e69b26 the ordinary profiles produced 174,655 and 191,887 C
  records, one fewer than Rust in each run. The difference in counts
  was a wrong-direction anomaly on an FTP data flow in sip-method. C
  emitted it in the previous runs and both long-timeout controls.
  The ordinary profiles flagged 20 passive and 25 inline cases. With
  --hold-flows, 174,517 passive and 191,720 inline records per side
  differed only in IKE payload order and a trailing zero-time SMB clock
  (four and three cases). Both normal and control runs rejected the same
  empty input. No unexpected exits occurred. The controls had 139 and
  142 differing stats pairs across 14 fields, including defrag manager
  and worker attribution and memory. None differed in decoder, app_layer,
  ips or tcp.reassembly_gap. See target/corpus3597-*, corpus3598-*,
  corpus3606-* and corpus3607-*.
- 32e40857b5 repairs a missed UDP alert when an old datagram held one of
  two fragment slots. The offline manager now checks the capture clock
  during unrelated packets. C includes the initial receive time in
  AutoFP, even after a rewind back into the five-second interval.
  The two IP families and both IPS modes matched in 32 new replays,
  including the endpoint and log times. The fixed set grew to 59. Two
  fixed cases failed before the change. C can reuse an unrelated packet
  number for a reassembled AutoFP datagram, so the fixed set checks
  the waiting interval there and keeps the positive case in the
  separate alert, timing and counter comparison.
  One v3606 six-packet run with two rows and a 240-byte cap differed
  by one worker tracker timeout. All 144 further C runs and both Rust
  builds produced the original count. The unchanged check passed again.
- 581740a025 fixes the FTP upgrade regression in c72d2cf5aa. The response
  policy lost two alerts after the request flush retired the transaction.
  In 24 runs each the old C release logged eight and v3594 logged six.
  Both acknowledgement variants now join the fixed set. The FTP checks
  passed 1,430 memory and line cases, 168 upgrade flows and 192 retry
  and negotiation profiles. See target/ctl3605-*.log. The transaction
  policy run then exposed a separate MQTT regression.
- 3c37e69b26 logs the flow victim on the clock before packet admission.
  C repeated four short eviction scenarios 36 times each. The fixed
  comparator originally projected this timestamp as a synthetic clock,
  hiding the failure. It now checks forced times exactly. Two cases
  failed at 581740a025 and passed after the change with the previous 61
  expectations intact. The pool comparator checks both log time and
  the victim's own last packet. See target/rg23check3606.log and
  target/flow3606-flow_memory.log.
- 4269f20ae0 verifies Lua dataset alerts against their owning flow,
  Ethernet packet and timestamp before comparing insertion keys. Eight
  saved surveys each had 43 winners across 262 TCP flows. Single mode
  chose the same 43 packets. Two extra C AutoFP runs chose 11 and nine
  different packets from the first C run. The full survey keeps those
  differences. The updated check passed three saved paired runs.
- 425496d7f8 retains MQTT replies through explicit and default firewall
  policies. cd412945eb lost a request alert in each of two new cases.
  The 176 ordinary policy checks matched 872 events. Another 280 limit
  profiles matched 1,984 records, 1,423,598 text log bytes and counters,
  including pending shutdown work after an unsubscribe. All earlier
  550 profiles passed. The fixed set now has 65 cases. All matched and
  the old 63 reference outcomes were unchanged. See target/mq3612-*.log,
  target/rg23check3612.log and target/rg23check3614.log.
- 82e3e34c7e polls the replay manager while waiting for a file in an
  empty directory. Before this change single mode published no timeouts
  before shutdown and expired only 44 of 200 flows at EOF. The new
  seven-file test holds time steady for one file. Both builds and both
  modes delivered cumulative counts of 0, 44, 44, 87, 124, 165 and 200,
  with the same 201 final flow records. The 45 preceding maintenance
  checks and the 348-flow ownership comparison passed. See
  target/series3614-flow_maintenance.log.

- The earlier full paired run at 7088f26a8f passed through the
  CLI inventory (target/paired3581.log). At both 3c37e69b26 and
  425496d7f8 the paired SV stage passed all 3,073 cases per build,
  including 11 with LIBNET enabled for offline comparison. See
  target/paired3608.log and target/paired3613.log.
- At 3c37e69b26 stock survey.qvklsn2t passed 3,375 tests and skipped
  96. Of 1,263,910 C and 1,263,907 Rust non-stats events there were
  166 strict differences by case and 57 projected. Flow reasons
  differed in 33 cases and HTTP timestamps in five. Nineteen matched
  a repeat including all application counters. Of the 38 unmatched,
  16 had field distributions absent from the two to 26 C repeats.
  All seven flagged application counter results on the shared SIP
  input recurred in C. Final statistics differed in 2,239 of 2,400
  logs across 34 fields. See target/{audit,stats,var}stock3608.json
  and target/pooled3608.json. In target/changes3608.json, four cases
  gained agreement and four lost it relative to e0e2167c51. Of the
  latter, detection_filter-ids-by-flow-vs-by-src and
  transform-strip-pseudo-headers matched repeats. The two remaining
  changes on issue-8980-dnp3-framing-recovery and
  issue-9194-nfs-xdr-pad-split were flow reasons only.
- At 3c37e69b26 the isolated Linux live, ring, recovery, placement,
  socket, daemon, offload and copy checks passed. Host limits still
  excluded AF_XDP and NFQUEUE packet replacement. Both worked in the
  diskless guest, including loopback, veth, marks, reload and rollback.
  See target/isolate3608-*.log and target/vm3609.log. The normal live
  SV run passed 14 and skipped 29. The separate adapted local service
  run passed 12. See target/livesuite3608*.log and the scope and
  environment changes in the live SV section above.
- At 3c37e69b26 and 82e3e34c7e fresh archives without the C engine
  passed all 5,263 Cargo tests including 4,477 engine tests and the
  inventory of 2,834 C registrations and 142 moved tests. The audit
  counted 190,811 and 190,840 Rust lines respectively, 241 C and
  header lines and 57 C test lines for 99.84% Rust. Bare Cargo
  produced the four expected programs. The installed CLI, plugins,
  static and shared clients, C++ and rollback checks passed. See
  target/{clean,release,embed}{3608,3615}.log. Both systemd swaps
  matched all 18 non-stats EVE records, 16 fast alerts, 24 packets,
  704 bytes and four control responses at all three stages. See
  target/vm3608.log and target/vm3615.log. A separate replay with a
  large clock jump remained different at 82e3e34c7e. In the guest
  Rust published a shutdown record for a flow that the C manager
  expired while processing the last file. See target/vm3614a.log.

### Continued replay and PCAP output errors · 2026-12-29

The C release at 1699232e2e, SV 4419875ec and the same Linux host are
described in [COMPATIBILITY.md](COMPATIBILITY.md). ASAN remains separate.

- 027cfe4e30 samples the first packet after an idle wait in a PCAP
  directory. Earlier single-mode replay could skip a whole due scan.
  At 82e3e34c7e combining four clock updates into two files left 87
  published timeouts when the paced comparison required 124. The new
  build matched all 201 flow records and every timeout clock from the
  separately paced C files. Both modes still matched the original seven
  files. See target/dirP3616-flow_maintenance.log.
- The 1,000-second jump passed in the isolated systemd guest with the
  optimized CLI at 027cfe4e30 and companions from 82e3e34c7e. The normal
  installed swap passed from a280f42989, including active PID, two rule
  generations, four control responses, 24 packets, 704 bytes, 16 alerts
  and all 18 EVE records per stage. For the separate timing diagnostic
  all three stages expired the same flow. The initial C stage used
  second 1105 while Rust and rollback used 1107. Keep this strict
  failure. See target/vm3616a.log, vm3620.log and vm3621.log.
- At 82e3e34c7e the stock survey.mcmud7ym passed 3,375 and skipped 96.
  Across 1,263,910 C and 1,263,909 Rust records, 155 cases differed and
  55 remained after projection. Of these, 18 matched a C repeat. The
  one newly differing case since 3c37e69b26 was pcap-log-lz4-write.
  Its one error had a different worker name. C repeated that worker
  assignment as well as others. DNP3 and NFS flow reasons matched again
  without a parser change. See target/changes3615.json and pooled3615.json.
- a280f42989 preserves inspection when a plain PCAP open fails. The
  previous binary exited with status 1. It also left LZ4 disabled after
  permissions were restored, with zero writes on 24 packets. Both
  writers now retry the original name. Under four-way AutoFP both
  builds attributed all eight open errors to the flow's actual owner.
  On two three-file sequences, a read-only directory went missing and
  was then restored. Both builds inspected 24 packets, logged 12 alerts
  and wrote the final eight packets byte for byte. Plain output logged
  one error and LZ4 logged both distinct errors. The profile counts one
  initial selection and a lock for each shared worker at startup, even
  if idle. A Rust unit test covers a different file taking the selected
  name before a retry. See target/cap3619-*.log.
- At a280f42989 a clean archive built all four release programs with
  bare Cargo. All 5,264 tests passed, including 4,478 engine tests.
  There were 469 local build inputs, 190,912 Rust lines, 241 C and
  header lines and 57 C test lines. The installed CLI, static and shared
  clients, C++ clients, plugins and embedded tenant reload and rollback
  passed. See target/{clean,release,embed}3620.log. The paired runs at
  425496d7f8 and a280f42989 passed all 3,073 SV cases per build. The
  transaction comparison at 3c37e69b26 stopped at mqtt311-pub-qos1.
  The run from 425496d7f8 passed it, including all 176 MQTT policies
  with 872 EVE records. See target/paired{3608,3613,3620}.log.
- Stock survey.c582tpj0 at a280f42989 passed 3,375 and skipped 96.
  Across 1,263,910 C and 1,263,908 Rust records, 155 cases differed,
  57 remained after projection and 20 matched a C repeat. Of 37
  remaining cases, 13 had a field distribution absent from the ten
  to 30 C repeats. All four application counter differences on the SIP
  capture recurred in C. Of 2,400 final stats pairs, 2,244 differed,
  across 34 fields. Relative to 82e3e34c7e one case gained agreement
  and three lost it. Both FTP linked-flow orders and the NFS retirement
  reason on issue-9194-nfs-xdr-pad-split matched repeated C results.
  Another 38 changed while remaining different from the fixed C run.
  See target/{audit,stats,var}stock3620.json, changes3620.json and
  pooled3620.json.
- 02901030e5 corrects compression method case, startup policy, numeric
  logger order, zero limits and conditional BPF compilation. Across
  130 option comparisons, 46 rejections matched, along with ordered
  diagnostics, exit status and log bytes. Diagnostics exclude source
  locations and replace the two private output roots with one label.
  Across 54 filter failures and non-selected cases only preceding
  destinations retained an alert, including across indices 9 to 10.
  With limit zero and a unique timestamp per packet both retained 40
  captures. With five packets per second the C filenames held only
  the last of each five. All 40 Rust files preserved the corresponding
  original packet. See target/settings3623-pcap_settings.log.
- At 02901030e5 all 5,264 Cargo tests, all-target Clippy, 140 Python
  tests and 65 fixed cases passed. Four-way AutoFP, 30 PCAP restarts,
  632 history pairs, 178 output registrations, 588 stream logging pairs
  with 4,674 files, 54 engine log settings and 83 logging sequences
  passed. Both active YAML dumps matched. CLI comparisons included 789
  option forms and combinations and 32 rule and threshold startup
  cases. See target/settings3623-*.log, cli3623.log, py3623.log and
  rg23check3623.log.

### Flow storage, expiry and rate windows · 2026-12-29

Linux x86_64, C 1699232e2e without ASAN and SV 4419875ec. The earlier
e0e2167c51 comparison resumed after the FTP transaction hook failure
and reached the final inventory in target/tailPaired3594.log. The FTP
fix and its permanent cases are described above.

- target/paired3613.log and target/paired3613-from-actions.log at
  425496d7f8 stopped on two different IDS rules on enip-keywords.
  A TCP flow ended in 2015. The C build logged timeout where Rust
  logged shutdown. One identical C comparison repeated shutdown 32
  times. The other reported 30 shutdowns and two timeouts. Both Rust
  binaries reported shutdown in all 32 repetitions per comparison.
  Event contents otherwise agreed.
- 9017802332 changes packet and action checks for this one trace.
  Replay C three times before Rust. Compare against complete runs,
  retaining all reasons. An additional control with both timeouts
  set to 410,000,000 seconds requires shutdown. The only reason
  variation allowed relative to the control is timeout on flows
  logged more than a year after their last packet.
  Report the matching samples. This does not enable the excluded
  ENIP frame policy. The 888 checks on the earlier binary matched
  after remeasurement, including a case matching two of the three
  samples (target/proto3613-protocol_actions.log). At e1753abca0
  the same 5,979 alerts and 1,704 flows passed along with 622 packet
  replays, 256,040 alerts and 1,186 flows (target/proto3629-*.log).
- The strict hostbits comparison in target/paired3613-after-actions.log
  differed again at packet five, with SID 18 on C and 13 on Rust at
  the exact IP-pair expiry. The unchanged comparison passed all 129
  declarations and 680 alerts on retry (target/host3613-hostbits.log).
  This is the same boundary as in target/hosts1204.log.
- The clean archives at 02901030e5 and e1753abca0 passed 5,264 and
  5,266 tests respectively. The latter included 4,480 engine tests,
  471 local release inputs and 99.84% Rust. The service swap in
  target/vm3624.log and target/vm3629.log preserved 16 fast alerts,
  18 non-stats EVE records, two flows, four control replies and rollback.
  Both candidates and C passed 3,073 paired SV cases per executable.
  These are results of the SV portion of the paired run.
- Both Rust stock runs passed 3,375 and skipped 96. The C reference
  passed 3,386 and skipped 85. The 11 additional skips on the Rust
  side were offline LIBNET probes. target/varstock3624.json recorded
  1,263,906 Rust records vs 1,263,910 C, 169 strict and 60 projected
  differences. Of those, 22 matched a complete C repeat. Four previous
  matches differed. All four recurred in C. On issue-9188-nfs-zero-count-boundary
  10 of 24 C and five of 12 Rust runs expired the same flow. Other
  runs logged shutdown. See target/spotmatch3624.json.
- At e1753abca0, target/varstock3629.json recorded 1,263,912 Rust
  records, 164 strict and 59 projected differences. Of those, 21
  matched at least one whole C repeat. Of 38 outstanding, 19 included
  a field distribution absent from all 14 to 34 additional C runs.
  Of the 3,375 shared cases, 3,314 still matched, 18 differed the same
  way, 40 changed without reaching equality, two gained and one lost
  a match (target/changes3629.json). That case, issue-9194-nfs-xdr-pad-split,
  differed in two flow reasons and matched a C repeat. All six differing
  sets of application counters on the SIP capture recurred on C.
  target/statsstock3629.json had 2,242 differing pairs of final stats
  across 34 fields. See engine/COMPATIBILITY.md for the breakdown.
- At a9abd57258 HTTP limits follow the configured server. In particular,
  lzma-enabled takes a signed decimal prefix and the TCP randomization
  percentage accepts hexadecimal input. Matched 180 startup settings
  including 91 failures, with 48 additional comparisons checking the
  bounds of randomized values in each direction.
- Of 59 longer stock inputs with stats.log, eight showed extra scans and
  none showed fewer in target/mgr3624.json. 2e6711c8d5 polls AutoFP
  maintenance after a packet pool, capped at four queue rotations.
  e1753abca0 keeps the earlier whole-second row hint on refresh. An
  early check still consults the current flow deadline. A single row
  no longer counts as a full hash traversal on every tick. In the
  11-file replay, checked counts on refreshed TCP, unidirectional UDP
  and bidirectional UDP went from 1/1/1 to the expected 4/4/5. All
  three flows survived to shutdown. Seven-file idle, resume, eviction,
  CONNECT and 984 NFS stream profiles passed (target/row3629-*.log).
- For http-sticky-location and http-sticky-server the lower median
  timeout counts over ten C runs were 200 and 184. The earlier Rust
  counts over five runs were 291 and 255. At e1753abca0 eight runs
  gave 236 and 190. The four long urgent-data cases still reported
  22 to 23 full passes vs 16 to 20 on C, down from 45 to 46.
  See target/scan3626c*.log, scan3626r*.log and scan3629r*.log.
- At a3890f4be1 the worker drain returns the MAC and rate tracking
  reservations before the final flow memory sample. Five affected
  stock cases all reported 7,234,304 bytes in two C and four Rust runs
  (target/flow3631*.log). The earlier Rust totals held an extra 56 or
  240 bytes. The size and timing of spare pool refills can still
  differ by blocks of 100 slots, particularly with small preallocation.
- At fa076a7434 both binaries agreed on 69 rate settings including 44
  failures. The traffic check preserves packet number, direction,
  signature, flow ownership, ordered alerts, flow summaries and elephant
  counters. Across 554 replays it matched 36,888 alerts. Cases include
  a zero timestamp and a backwards jump after a complete seven-second
  window. The latter distinguishes 44-bit capture seconds from a 64-bit
  subtraction. Both cases repeated on C three times and failed at
  a3890f4be1. The 65 earlier snapshots remained byte-identical. All 67
  passed at fa076a7434. See target/rg23check3635.log, flow3635-*.log,
  cli3635.log and py3635.log for the fixed cases, 112 MAC comparisons,
  final memory, startup settings, CLI checks and 144 Python tests.

### Track matcher sharing and live capture selection · 2026-12-29

- At 341e5b90fe the clean source distribution passed 5,269 tests
  including 4,483 engine tests. It contained 191,274 Rust lines, 241
  C/header lines and 57 C test lines across 471 inputs. Installation,
  embedded reload and rollback and the systemd guest passed. The stock
  survey passed 3,375 and skipped 96. The 1,263,907 Rust records differed
  from 1,263,910 C records in 164 cases. After projection 59 remained
  and 20 of those matched an additional C run. See target/clean3635.log,
  stock3635rust.log, varstock3635.json, pooled3635.json and vm3635.log.
  In target/changes3635.json two cases gained a match, two lost one and
  41 changed between two differing results. The lost matches involved
  a timeout in flowint-add-overflow and the recycler count below.
- The original pcap-log-uncompressed-01 logged 117 recycled flows in
  30 of 32 C runs and 116 twice. Rust v3629 logged 117 in 15 of 16
  runs and 115 once. At v3635 it logged 117 in 14 of 16 and 116 twice.
  With flow and stats logging enabled, all 64 runs accounted for 265
  distinct flows. The diagnostic reports work on the recycler thread,
  only part of total flow processing. Holding flows until shutdown gave
  117 recycled and 265 shutdown summaries in five C, five v3629 and
  five v3635 runs. See flowproc-9t_8v940 and flowhold-x7jaxxhz under
  ~/scratch/rust-port.vNuKn9SC.
- 123d4d2184 checks the 13,675 input packets (11,414,474 bytes) unchanged
  and 426 synthetic protocol-change packets in three rotated PCAP files.
  Two C runs had 165 and 163 synthetic packets with nonzero checksums.
  Compare every original byte. For synthetic packets compare position,
  times, sizes and all bytes except the two 16-bit checksums, requiring
  Rust to zero both. The held control checks the checksums too. It
  compares all 265 shutdown summaries as a multiset, checking unique
  flow IDs and excluding only their generated values and emission
  timestamps. See target/pcap3637-pcap_history.log and
  target/pcap3637-pcap_settings.log for the rotation control, 632 history
  pairs, 7,021 records, 12 alert filenames, 130 settings and 54 filters.
- At d888bddb6f detect.mpm.<buffer>.shared takes precedence over
  detect.sgh-mpm-context for the tested buffers. The option uses the
  registered name. Dotted keys preserve underscores when a bare YAML
  parent may change them to hyphens. The same HTTP/1, HTTP/2, TLS and
  QUIC rules matched 7,906 ordered alerts and 280 flows in 228 profiles.
  The five new fixed cases fail at 341e5b90fe and pass at d888bddb6f.
  The earlier 67 remained unchanged. See target/settings3640-*.log,
  mpm3640-*.log, rg23check3641.log and reverse3641.log.
- The first C recording stopped on an inconsistent SMB result. The old
  recorder discarded field details with the temporary files. All 88
  follow-up C runs and 44 Rust runs matched the existing result.
  613fcf4206 reports the changed run, field names, order, relationships
  and counters before cleanup. All 72 cases reproduced their saved
  results in three runs each, without updating any expected hashes.
  The reverse comparison flagged all five older failures.
- The entire paired suite at a280f42989 completed through the 431-keyword
  inventory. The earlier 425496d7f8 tail also reached the inventory after
  the previously recorded stops. At e1753abca0 both binaries passed
  3,073 SV cases. The inline POP3 source-state comparison then saw 56
  alerts on C and 55 on Rust. Only C logged SID 2 on packet 374 for
  transaction 48. The next 40 C and 16 each of v3629 and v3641 matched
  the 55-alert set. The unchanged comparison passed 2,664 state pairs
  and 38,267 ordered records on retry. See target/paired3620.log,
  paired3613-after-hostbits.log, paired3629.log, paired3629-state-retry.log
  and ~/scratch/rust-port.vNuKn9SC/pop3tx-en0pzz2b.
- At 613fcf4206 the clean archive passed 5,270 tests (4,484 engine).
  Reconciled 2,834 C registrations and 142 Rust moves. Staged binaries,
  installation, embedding and tenant reload passed. Both engines passed
  3,073 paired SV cases. On the 3,375 common stock passes the 160 strict
  differences reduced to 58 projected and 37 without a matching C repeat.
  Of those, 17 had a field distribution absent from the C samples. The
  two new matches were detection_filter-distinct-srcport and
  pcap-log-uncompressed-01. The one loss was linked FTP event ordering
  in firewall/ruletype-firewall-114-ftp-upload-passive. Five C replays
  reproduced it. See target/changes3642.json, pooled3642.json and the
  compatibility report. No stock differences were removed from the
  strict audit. Both the systemd swap and isolated guest packet checks
  passed in target/vm3642.log and vm3643.log.
- 5063973283 validates a single configured interface on live startup.
  Before this, nine loopback cases silently accepted conflicting names
  which the C build rejected. The order of repeated bare and named
  capture options also mattered. The 27 selection cases and eight
  multi-device cases passed in private namespaces. The first longer
  scratch path exceeded the C control socket path limit. The full
  live run then passed from ~/scratch/ic.VmbQTT. Host AF_XDP returned
  77 for the same buffer limit on both builds. The isolated guest passed
  with and without overrides on loopback and veth, plus NFQUEUE. The
  fixed suite, 145 Python tests, Clippy, Cargo and CLI comparisons passed.
  See target/isolate3645-live.log, multi3645-*.log, vm3646.log, py3646.log,
  rg23check3645.log and cli3645.log.
- The staged five-sample swap at 613fcf4206 passed all ten series.
  See target/perf3642-*.log. Neither of two earlier experiments in
  UDP parser state lifetime was kept. One saved about 0.4% of
  instructions before a missing input stopped the prototype benchmark.
  The other saved 2.3% to 2.4% on 10,000 UDP flows but added 2.7% elapsed
  time on the smaller workload and made state ownership more complex.
  See target/bench3636.json and bench3638.json.

### EVE identities, ordered variables and HTTP payloads · 2026-12-29

Linux x86-64. C 1699232e2e release without ASAN and SV 4419875ec.
The build features and toolchains are listed in COMPATIBILITY.md.

- At 73fa284636 the last enabled sensor-id applies across EVE destinations
  and file-store sidecars. Flow, netflow and stats omit it. The local
  sensor-name overrides the global host with a deprecation notice.
  Prefixes apply to stats too. Matched 40 startup settings (nine invalid),
  68 replay pairs and 2,380 non-stats events. The secondary checks passed
  156 IPv6 pairs and 11,856 events, 178 output module checks and 12 offline
  worker configurations. See target/sensor3648-*.log. Two new cases
  distinguished the old build and the negative ID control already matched.
- At 84500ce0b3 the seed parser rejects out-of-range values even with
  Community ID disabled. Disabling common metadata preserves the explicit
  metadata event and rule metadata. The UDP fixture used to omit all 12
  standalone packet variable events. See target/eve3650-*.log and
  target/vars3650-*.log. Matched 76 seed settings (24 invalid), 70
  metadata replays and 5,250 records, 72 HTTP XFF selections, 94 DNS
  checks, 83 full logging sequences and 54 logging environment profiles.
  The CLI and stock YAML inventory passed in target/cli3650.log.
- At 9170497cea repeated packet variable names retain the value written
  by each signature. Within a match the last write to a name wins.
  Readers use the first committed write. An HTTP transaction cannot set
  a packet variable early enough to match a preceding packet rule.
  The fixture compares wire, stream and HTTP captures with both logger
  orders in passive and simulated inline modes. All 76 pairs and 498
  non-stats events matched. A packet retains at most 64 captures of
  4 KiB each. Larger workloads are outside this comparison.
- At d7a3e4b833 TCP payload captures on an HTTP header use ordinary
  detection, including direction, flowbits, pass, drop and silent rules.
  Alert-specific fields travel with the queued match on a later ACK.
  In the three-request profile C and Rust selected each request in
  passive mode and the first match in the inspection window inline.
  All 92 pairs matched including split requests and 638 records.
  The 199 focused SV cases (metadata, packet, payload, stream, cursor)
  passed with no skips. Also matched 508 variable declarations and 353
  file metadata pairs. See target/rawrel3656-*.log and sv3656-*.log.
- The fixed suite grew from 72 to 75, 79, 83 and 86 cases. Each update
  required three identical C results and unchanged earlier fingerprints.
  The new cases fixed 2, 3, 4 and 3 differences respectively, with zero
  losses in the earlier set. See target/rg23check{3648,3650,3653,3656}.log.
- The e1753abca0 paired continuation passed the POP3 case on retry.
  In target/paired3629-state-retry.log the AutoFP inline max-frags=1
  replay had zero C manager expirations and 196,608 bytes charged versus
  two and 197,040 on Rust. Both had two worker expirations, four exhausted
  fragments and no alerts. In paired3629-fragment-retry.log the passive
  single-worker hash-size=2 memcap=240 case had zero versus one manager
  expiration. Both had one worker expiration, 240 bytes and two matching
  alerts. The exact profiles ran 50 times on C, e1753abca0 and 84500ce0b3.
  All 300 results agreed with the original Rust results. The unchanged
  fragment suite passed 10 startup, 96 pool, six timed, 36 per-destination
  and 32 clock checks. The remaining checks passed through all 431 keyword
  definitions. See target/frag3653-repeats.json, frag3629-fragment_limits.log
  and paired3629-after-fragments.log. Keep both original failures open
  for reproducibility.
- At 613fcf4206 live SV had 14 passes and 29 skips on the ordinary
  selection and 12 passes in the separate adapted service run. See
  target/livesuite3642standardr.log and livesuite3642localr.log.
  In the isolated namespace checks the first C workers shutdown check
  missed the last alert. The unchanged affinity retry passed on both
  binaries. See target/isolate3642-affinity.log, isolate36421-affinity.log
  and isolate3642-*.log. Host AF_XDP still lacks the locked memory for the
  delivery test. Both engines passed in the separate guest.

### One-sided stream alerts, HTTP timeouts and EVE destinations · 2026-12-29

Same reference release 1699232e2e, SV 4419875ec and host as above.

- 0d4638b161 separates HTTP request and response inspection at EOF.
  Six new frozen cases differed on the previous binary. All passed
  with the original 86 unchanged. The EVE checks include 238 stream
  capture profiles and 1,534 records. Gap processing matched 81,256
  ordered events in 64 comparisons. The related transaction checks
  covered 3,266 logging pairs and 3,136 bit profiles across 192 hooks.
  See target/rg23check3661.log, eof3661-eve_identity.log, http3661-*
  and req3661-*. See below for a regression outside those profiles.
- The clean inventory initially failed on a moved compile-fail example.
  053cfdcc58 points HashListTableTestAdd02 at the ordered FlowStrings
  map. All 5,272 tests listed by the clean Cargo build ran, including
  4,486 engine tests. All 2,834 C registrations and 142 moved Rust
  tests were accounted for. See target/clean3664.log.
- At 43d4002f55 the destination check matched 50 settings, 14 failures
  and 12 dual-output replays. In a private network and mount namespace
  60 EVE syslog profiles matched 162 messages and the initialization
  diagnostics. Keep the C threaded EVE syslog run excluded. It exited
  with signal 11. Compare threaded and unthreaded Rust directly for
  both settings, single and AutoFP, with datagram, stream and missing
  local sockets. All 12 controls passed. The alert syslog check matched
  70 profiles and 146 messages. A separate 12 Unix socket cases covered
  threaded output, disconnect and reconnect. See target/eth3665-eve_transport.log,
  dest3665-*, writer3665-* and isolate3665-log_sockets.log.
- The installed YAML specifies regular output. The legacy plugin test
  initially read stdout from that configuration and failed. 7f554cc00c
  copies it without that explicit setting for just the legacy test.
  Module precedence and regular output still run with the installed file.
  The 9aa900a133 source archive built all executables, tested 5,273
  listed cases and reconciled both inventories. It had 471 local inputs,
  191,784 Rust lines, 241 native lines and 57 C test lines. Installed
  CLI, C, C++ and embedded examples passed. See target/clean3667.log,
  release3667.log and embed3667.log.
- The v3664 offline survey passed 3,375, skipped 96 and failed none.
  There were 161 strict flags and 56 after projection. Against v3642
  the fixed reference comparison found 3,315 retained matches, 16
  unchanged differences, 38 changed differences, four gains and two
  losses. Both losses omitted app_proto on the same server-only HTTP
  capture in eve-ip-version-4 and stream-async-6063-srv-03. The latter
  also stopped the paired comparison at 43d4002f55. Reproduced with
  both runmodes, present at 0d4638b161 and absent at d7a3e4b833.
  See target/changes3664.json, varstock3664.json and paired3665.log.
- 9aa900a133 delays the response for request inspection only if client
  bytes exist. The new plain pickup case failed at 43d4002f55. Three
  controls with asynchronous pickup or packet variables already passed.
  All 96 matched after the change. No earlier fixture or expected result
  changed. Both stock cases again include app_proto http at v3667
  (target/stock3667rust.log, survey.1cccsu17). The survey passed
  3,375 with 96 skips and zero failures. The reference and Rust
  recorded 1,263,910 and 1,263,912 events, with 167 strict flags
  and 61 after projection (target/varstock3667.json). See target/rg23check3667.log.
- c31d308388 checks datasets-lua-01 against 262 eligible first packets.
  Every one of 43 dataset keys had exactly one owner in each run.
  Five packets in the C stock run and three in v3664 differed from
  serial order. All eight were valid concurrent winners. Also checked
  430 alerts in two serial and eight AutoFP runs, including worker
  counts and complete alert fields after flow ID verification. Keep
  the strict comparison unchanged. See target/lua3667-3664.log.
- Expanding TCP pickup checks exposed 27 differences at 9aa900a133,
  21 involving alert counts. The five size-rule labelling differences
  also reproduced before the HTTP timeout changes. cd879b0ea1 uses
  the sending stream for asynchronous detection and preserves passive
  notification on the next packet. All 408 comparisons matched 103,773
  alerts, 168 HTTP records and 191,760 counters. The five new frozen
  results all differed on the prior binary. All 101 now match, with
  the original 96 unchanged. See target/protopick3667-staged.log,
  detection3668-*, rg23check3668.log and the dedicated checks in CI.md.

### Protocol notifications, upgrade timing and regression checks · 2026-12-29

- At 388e9feb8b the single and inline comparisons covered 188 parser
  and detection-only pairs and 5,937 alerts. They compare ten protocol
  selectors with ordinary size rules. The earlier candidate differed
  on 18 of 176 pairs. The first change also lost two TLS flow counters.
  The unchanged snapshots caught both before commit. See
  target/notification3671-protocol_notifications.log and
  target/rg23check3669.log and rg23check3671.log.
- The enip-keywords-ips-4-guess C run logged a 2015 connection in 2020
  at 08:35:41.559858-0600, 2.038 ms before shutdown. Rust matched
  the complete first and third C runs. b22dd8a9a0 extends 9017802332
  only for comparison with the held C control. Require a gap over one
  year, a timestamp present among the 776 packet times, strictly before
  shutdown, in the same zone with identical precision. Retain the
  original time and reason on the actual C and Rust comparisons. The
  complete candidate must match a complete sample. The packet and
  action checks passed 622 and 888 pairs respectively, including
  256,040 ordered packet alerts and 5,979 action alerts. The shared
  capture reader also passed 984 NFS stream profiles with 959,567
  records. See target/enipchecked3671-* and target/nfschecked3671-*.
- A full reference recording stopped when the third smb-frame-eof
  sample moved an SMB record and three alerts to other packet numbers.
  Keep the old expectation. d9c707bc83 checks input hashes, names,
  version and SV revision before carrying forward existing results.
  Each addition still requires three identical C runs. All 149 Python
  comparison tests passed in target/qa3676.log. The six new cases in
  a8c6fae5e5 differed on the earlier binary. See target/rg23check3675.log.
- The v3674 clean archive at b22dd8a9a0 passed 5,274 Cargo tests.
  Systemd start, reload and stop including rollback matched. Both
  builds delivered AF_XDP traffic on loopback and veth, and NFQUEUE
  replacements on loopback in a disposable guest. The v3642 paired
  suite at 613fcf4206 passed 3,073 on each side and reached the final
  CLI checks (target/paired3642.log).
- The v3674 stock run had 3,375 passes and 96 skips. Of three losses
  in target/changes3674.json relative to v3667, two matched additional
  C samples. The remaining loss was app_layer.flow.smb on
  bug-8629-async-oneside with detection off, also present under single
  mode. cd879b0ea1 had corrected the sender direction, inadvertently
  treating a completed probe as a detection pass. be38740d19 restored
  passive accounting and fixed the older inline difference. C and Rust
  report 45 transactions with either setting, one flow with detection
  and zero without. The 408 TCP pickup pairs still matched 103,773
  alerts (target/smbfix3678-*). v3680 regained the stock counter.
- At 203c0124f8 the clean build passed 5,276 tests and installed
  integration checks. The 27 added combinations of HTTP/2, DoH2 and
  DNS compared every application counter and each flow transaction
  count (target/h2mixed3680-transport_modes.log). dd433eae09 adds
  14 STARTTLS cases. The previous binary missed 12. The 280 pairs
  in target/xstart3682-protocol_notifications.log matched 10,642
  alerts. Also matched 172 PostgreSQL pairs, 168 FTP flows, 3,584
  SMTP flows, 1,377 exception pairs and 205 startup rejections
  (target/end3682-*).
- v3680 had 3,374 stock passes, 96 skips and one failure. The h2c ACK
  carrying the preface caused three matches instead of one on
  detect-app-layer-protocol-04. In the 3,374 shared passes, the
  projected comparison also found an incorrect final HTTP/2 flow
  label in http2-h2c-doh2-force-proto-change where C reported DoH2.
  The three other losses involved flow retirement reason only. See
  target/stock3680rust.log, changes3680.json and varstock3680.json.
  An additional comparison stopped with an unexpected signal at the
  DoH2 detection-only setting on that upgrade capture. Leave this
  combination out of reference tests. Do not extrapolate from the
  counter registration test on ordinary HTTP/2 traffic.
- 2cac3fb592 restores both HTTP results. The 12 new cases include
  the original rule, both preface orders, combined selectors with
  and without prefilter, packet conditions and the DoH2 flow. Six
  failed on the prior binary. All 157 passed (target/rg23check3684.log).
  All 790 runs in target/sv3684-* passed, including both stock cases.
  260 application pairs matched 49,070 EVE records on 124 captures,
  including three with variable retirement (target/dohfinal3684-*).

### Application probes, action order and decoder statistics · 2026-12-29

- C release 1699232e2e, SV 4419875ec, Linux x86_64. The clean
  archive at 2cac3fb592 ran 5,276 tests. Stock survey._cips6qd
  passed 3,375 and skipped 96, restoring detect-app-layer-protocol-04.
  There were 163 strict flags and 58 projected differences. In
  target/changes3684.json two former matches differed from the
  pinned reference. Extra C samples matched the linked FTP flow order
  in 7 of 42 replays and the NFS end reason in 8 of 30. All seven
  application counter differences had C matches. See target/pooled3684.json.
- A clean archive of 3b45eb5614 ran 5,278 tests including 4,492 in the
  engine. It passed the installation and migrated client checks. Its
  471 local inputs contained 192,064 Rust lines and 241 C and header
  lines plus 57 C test lines. See target/clean3691.log, release3691.log
  and embed3691.log. Neither test code nor the optional native adapters
  are excluded from the local language count.
- At the same checkpoint, survey.lrk6k85v passed 3,375 and skipped
  96 with no failures. Across 1,263,910 C and 1,263,911 Rust events,
  163 strict differences left 60 projected differences. The application
  audit found three SIP counter differences among 2,399 logs. C repeats
  reproduced all three. The delivery audit flagged six cases. Of 2,400
  final stats pairs, 2,243 differed across 34 fields. Use the auditstock,
  statsstock, varstock, changes and pooled 3691 JSON files in target.
  A complete projected event and application match was present in 22
  of 60 cases. Of the other 38, 15 had field distributions absent in all
  additional C runs. The two losses against v3684 were distinct source
  port alert ownership and the flow termination reason in flowint-add-overflow.
  Extra C runs reproduced them in 14 of 34 and 2 of 22 cases respectively.
- The 640 notification pairs at 3b45eb5614 matched 31,991 alerts.
  The SMTP windows check compared 291,048 EVE records across 2,320
  replays of 58 captures. It caught a missing probe completion flag and
  a duplicate anomaly while the new cases were being added. The final
  181 saved cases included 14 that differed at 2cac3fb592. The same
  binary passed 622 packet, 888 action and 1,872 payload comparisons.
  See target/ap3691-*, mail3691-*, ftp3691-* and rg23check3691.log.
- At 5bae74b489 the 456 action order replays matched 4,786 ordered
  records, detection and IPS counters. Both builds rejected the same
  five invalid lists. An intermediate version lost default transaction
  scope for MQTT and Modbus. The old threshold and application tests
  exposed this. Cases for both protocols now run at the start of
  verify.sh. Each of the 24 additions required three matching reference
  runs. All 205 matched, with 17 corrections relative to 3b45eb5614
  and 188 unchanged matches. See target/rg23check3697.log,
  target/mix3697-action_order.log and target/policy3697-*.log.
- efe3a17ea2 passed all 205 cases, 13 decoder prefix settings and
  13 combinations of decoder and stream event flags. The tests compare
  the JSON keys directly, including the empty key, separately from
  names in stats.log. An invalid decoder-events scalar disables those
  counters. Setting the prefix to decoder is checked at startup only
  for the warning about conflicting keys. The worker and reader checks
  passed across 12 configurations. See target/cfg3700-*.log.

### GRE, flow direction and blocked SMTP transactions · 2026-12-29

- The complete paired checks at 9aa900a133 and b22dd8a9a0 passed
  3,073 SV cases per build with no failures or skips. See
  target/paired3667.log and target/paired3674.log. In paired3700.log
  the SMTP response policy on smtp-rset-starttls had equal EVE events
  but app_layer.flow.smtp was 1 in C and 0 in Rust. The same check
  passed in paired3684.log. Replaying the identical inputs first
  exposed the loss in 3b45eb5614. Keep paired3700-after-hooks.log
  separate from the failed run.
- The clean archives at efe3a17ea2, 49af634c10 and 6e20472116 passed
  5,282, 5,286 and 5,287 Cargo tests. See target/clean, release and
  embed logs for v3700, v3706 and v3713. At 6e20472116, 471 local
  inputs included 192,376 Rust lines, 241 C or header lines and 57
  C test lines. The count includes tests and excludes dependencies.
- At 69ea85e6b6, 179 overlay pairs checked 2,463 records and 298
  packets, including port expression diagnostics. At 49af634c10,
  56 IP-only rule pairs matched 3,995 records and counters.
  See target/cov3703-*, ip3705-iponly.log and ipc3705-*.
- 9b7e631d47 passed 245 overlay pairs with 4,167 records and 1,468
  packets, 112 MAC history pairs, 408 pickup pairs, 1,377 exception
  replays, 205 startup rejections and 798 selected SV tests. See
  target/gre3712b-*, mid3712-* and sv3712-*. Four-worker file names
  and order depend on writer scheduling. Compare PCAP bytes in single
  and one-worker runs. In six one-worker C runs, gre-sample switched
  between timeout (four) and shutdown (two). Use explicit shipped TCP
  timeouts under AutoFP. See engine/CI.md for flow clock checks.
  The IPv6 decoder cases caught an intermediate loss of extension
  events. The final run included ipv6-dos-with-ext-headers-3.
- Logs target/rg23check3703.log through rg23check3714.log track the
  fixed suite from 205 to 250. At 6e20472116 the response policy
  counter matched and 244 cases remained equal. In the expanded SMTP
  comparison, smtp-errors missed a protocol mismatch at packet 151.
  smtp-bug-5989 recorded 13 replacements in firewall mode. Both
  differences existed at 2cac3fb592. At b5901d12e9, both matched
  and 248 remained equal. The standalone IPS test still checks
  replacement accounting. The 132 transaction and 116 flow policy
  pairs matched 1,830 and 290 events plus counters and text logs.
  All 621 tests in target/sv3714-* passed.

### Separate fixed regressions from survey variability · 2026-12-29

- The clean distributions at d31423f747, 08b6f9e076 and 7774808557
  passed 5,289, 5,290 and 5,291 tests. The installed tools,
  embedding examples and plugin rollback checks passed. See
  target/{clean,release,embed}3717.log and the corresponding v3720
  and v3723 logs. At v3723 there were 4,505 engine tests, 2,834
  reconciled C registrations and 142 reconciled Rust test moves.
- The paired SV groups passed 3,073 cases per build at efe3a17ea2.
  The later comparisons in target/paired3700.log and
  target/paired3700-after-hooks.log stopped at the SMTP policy
  and IMAP depth failures respectively. The remaining checks in
  target/paired3700-after-depth.log passed. Preserve both failures.
- The inline IMAP comparison used stream depth 128 and parser
  depth 1. The repaired version matched all 556 depth and 640
  protocol notification pairs. Five of 258 frozen outcomes
  changed from failing to passing. See target/id3717-*.log and
  target/rg23check3717.log. A separate GRE regression introduced
  at 9b7e631d47 is visible in target/paired3713.log and paired3717.log.
  A pre-flow verdict on an untracked packet also left unmatched
  counters. Of the 12 new cases at 08b6f9e076, ten failed on the
  previous binary. All 270 passed after the fix. The related link
  test passed 215 pairs and 7,200 records. See target/rg23check3720.log,
  target/carrier3720-link_firewall.log and target/slot3720-*.log.
- Stock surveys 6p66bazo, sw63tgid and tnnfprb_ used the C survey
  rtvrs3j9. Reference and SV were 1699232e2e and 4419875ec. See
  target/{varstock,statsstock,auditstock} with snapshot numbers 3713,
  3717 and 3720. Retain strict outcomes before clock projection.
  Of the projected cases, 24, 16 and 22 respectively had fields
  unseen in additional C runs. See target/pooled3713.json,
  target/pooledall3717.json and target/pooled3720.json.
- Discard target/changes3713.json for change counts. A mismatched
  build stamp in the older replay changed logged banners. Rebuilding
  49af634c10 from a pinned archive produced survey 04ok27j7.
  In target/changes3713held.json the two versions matched the same
  reference in 3,315 cases, gained three, lost three and changed
  37 already different results. Another 17 stayed different.
  At v3717 the corresponding counts were 3,313, zero, five, 41 and
  16. At v3720 they were 3,313, five, zero, 42 and 15. See
  target/changes3717.json and target/changes3720.json. Counters
  alone lost a match on sip-user-agent at v3720. Additional C
  samples reproduced the Rust counters five times. The full
  projected case still differs. Preserve the reference spread.
- target/mask3722-thread_placement.log covers 87 affinity pairs and
  eight stack checks. The number of repeated errors for an empty
  management mask can vary with the number of maintenance threads.
  target/ns3722-affinity.log checks the live assignments.
  target/vm3722sock.log and target/vm3723.log exercise the six
  filter and fanout profiles, CPU queue selection, attachment
  ownership and the ordinary guest packet delivery checks. The
  Linux guest used the filter objects built in main. Rust requires
  a free attachment point and reports attach failures at startup.
  Existing production attachment replacement is unverified.
- target/mode3723opt-erf.log covers 42 source and mode checks with
  49,156 alerts in addition to two 4,096-alert ERF runs. The
  longer fixture and a 64-packet bound avoid an early C shutdown
  on the short AutoFP input. target/ns3723-live.log covers 27
  selections plus configured defaults, reload, reopen and stop.
  At aa84ffe9c2, target/diropt3724-*.log checks directory option
  conflicts, 14 timing pairs on directories and files, continuous
  input, 24 short-read cases and multi-worker replay. Compare the
  PCAP and configuration messages. The conflicting C runs leave
  a PID file and emit extra thread diagnostics. Rust removes its
  own PID file. All 5,292 tests, Clippy, 152 Python tests and
  270 fixed cases passed. See target/rg23check3724.log.

### Track binary identity and test repeatable replay controls · 2026-12-29

- C 1699232e2e and SV 4419875ec on Linux x86-64 as in the
  compatibility report. In target/stamp3725.dir, three two-case
  controls used their intended binaries. Staging the 08b6f9e076
  binary in the 7774808557 tree deliberately produced a warning
  and no change report. The guard in 3b1e4af309 checks both survey
  metadata and executable fingerprints.
- At 540286f7bf, target/clean3727.log passed all 5,293 tests
  (4,506 engine) and the native input audit. target/release3727.log
  and target/embed3727.log cover installation and migrated clients.
  target/mgopt3727-magic_file.log matched 96 pairs with 10 rejections
  and 92 records. AutoFP had previously emitted zero of 16 expected
  alerts after a same-path database change. Both Rust modes now emit
  all 16 and retain old rules on failed reload. A separate C run with
  a custom magic file and file storage stopped on a signal. Exclude
  that pairing. Rust alone checks the stored PDF, sidecar and repair.
  The standard file selection and metadata comparisons passed 268
  and 353 pairs. target/mg3727-rule_reload.log covers 14 reloads and
  72 ordered alerts.
- At 8e6596e13d an absent logging.outputs preserves the environment
  logger. Empty lists and disabled destinations keep the warning.
  At 354d3e85ef, --list-runmodes takes precedence over a following
  -V, -h or invalid flag, even with an earlier inventory request.
  target/cli3734.log compares status, stdout and stderr on 810
  invocations. Check the advertised name and version, each build's
  own feature report and the source-location and message exceptions
  in README.md. The two help descriptions state the Rust limitations.
  target/early3734-*.log covers 216 logging environments and 83
  engine sequences. All 5,294 Cargo tests, strict Clippy, 153 Python
  tests and 270 fixed cases passed against the previous Rust build.
- Both 7774808557 and 540286f7bf passed 3,375 stock SV cases
  and skipped 96. See target/{changes,pooled,statsstock}3723.json
  and the corresponding 3727 files. Relative to 08b6f9e076 the
  first had 3,314 unchanged matches, 4 losses, 2 gains, 15 unchanged
  differences and 40 changed differences. At 540286f7bf these counts
  were 3,312, 4, 6, 12 and 41 compared to 7774808557. Application
  counters differed on 6 and 8 of 2,399 cases. Final stats differed
  on 2,236 and 2,240 of 2,400 over 34 fields. In the paired runs,
  both sides passed the 3,073 SV cases. This count excludes the
  subsequent specialized checks and any reruns.
- Two earlier losses, datasets-pcrexform and the passive FTP
  download, each matched a full projected C repeat. In the NFS and
  SMB cases the clock can advance beyond the closed TCP deadline
  before shutdown. 69289c0aa9 checks this eligibility and compares
  all fields on the extended deadline. With --no-random, 57 of 64
  ordinary pairs matched including reason, as did all four controls.
  In target/hold3735-flow_maintenance.log these were 7/8 and 4/4.
- At 540286f7bf detection_filter-distinct-srcport and the active FTP
  download with user matched 8/12 and 4/12 C repeats. The other two
  losses led to target/direct3732.log. Of 32 replays of the multi-BPF
  proxy capture, the recycler reported 116 flows in 6 C, 2 previous
  Rust and 3 current Rust runs. All others reported 117. All three
  reported 117 on eight longer-timeout runs each. 2a781be257 checks
  265 total flows, final states, 14,063 filtered packets and the 38
  selected records byte for byte in both profiles.
- In transform-header-lowercase, C credited the completed 69-byte
  file to each of five connections in 96 runs. The new stock owner
  on port 57229 occurred 10 times in C. All 288 runs retained 15
  alerts and six file events. In single-worker controls all builds
  credited packet 114. Compare the complete event sequence there.
  In AutoFP require the closing part to match the completion's packet,
  flow, transaction and HTTP fields. Compare all completed file metadata
  and the other 42 records with their relationships intact. The full
  check also matched 192 files and sidecars and 90,112 bytes of HTTP/2
  DATA. See target/hold3735-http_ranges.log.
- The v3720 segmented replay originally stopped at one closed TCP
  reason on transform-base64-7296. In target/seg3732.log C alone
  reported timeout once in 64 identical runs. Both Rust revisions
  matched the other 63 outcomes on all 64 repeats each. Both the
  original eight pressure pairs and eight with only the closed TCP
  deadline extended require complete agreement. All 2,550 window
  pairs and 1,314,784 records passed in target/hold3735-segment_pool.log.
  The 3713 comparison finished the remaining checks after the known
  ARP and IMAP failures, recorded in target/paired3713*.log.
- The datasets-absolute-allowed engine logs differ on randomized
  TCP chunk and HTTP inspection limits. In a private mount and network
  namespace with --no-random, both TCP sizes were 2,432 and all 112
  projected events matched. target/inspect3735-*.log covers 180 startup
  profiles including 91 failures, 48 randomized pairs and 76 replays.
  None of these diagnostic controls removes a survey difference.

### Frame declarations, DNS responses and the v3735 stock survey · 2026-12-29

- At 2a781be257 the clean archive passed 5,294 tests including 4,507
  in the engine. The installed and embedded client suites passed.
  See target/{clean,release,embed}3735.log. The paired SV section
  passed 3,073 per build. The stock run passed 3,375 and skipped 96.
  Against survey.rtvrs3j9 it had one more record (1,263,911), 170
  strict and 59 projected differences. Eighteen matched one or more
  of 12 additional C runs. Of the remaining 41, 18 had distributions
  unseen on C. The projected differences included 34 flow timing
  and five HTTP timestamp cases. Of 2,400 final stats trees, 2,243
  differed over 35 fields. All three application counter differences
  in 2,399 checks recurred on C. See target/stock3735rust.log,
  target/{varstock,statsstock,pooled,changes}3735.json.
- Relative to 540286f7bf, 3,312 stayed matched, 14 differed as before,
  39 differences changed, four matches were gained and six lost.
  The datasets transform, active FTP upload and SMB2 frame results
  recurred in 7, 2 and 1 of 12 focused C runs. For each remaining
  loss, replay the original command in UTC on C, 540286f7bf and
  2a781be257. The initial local time run used the wrong timezone
  and is excluded. In 64 runs per binary, active FTP download matched
  the new stock result 15, 7 and 17 times, and NFS 11, 6 and 13 times.
  DNP3 matched 0, 3 and 2 times. Each of six additional runs per
  binary and case with --no-random and flow-timeouts.tcp.closed=10000
  matched its C control. See target/repeatLoss3735UTC.log.
  The expanded retirement check at bf2cf50e39 passed six controls
  on af3d77fc68. Of 72 ordinary pairs, 64 agreed completely and
  eight differed only on expiry after the configured deadline.
- One TLS transaction policy comparison at 540286f7bf on ldap-starttls
  had an extra C alert. Forty focused runs on each of C, 7774808557,
  540286f7bf and the development build agreed. The repeated section
  passed 324 TLS and 363 LDAP pairs. Keep the isolated failure open.
  See target/paired3727.log and target/paired3727-repeat-hooks.log.
- At 4369f2b53b all 278 fixed cases passed. Relative to the previous
  executable 271 stayed matched and seven were fixed. An older build
  rejecting a now-valid test rule is recorded explicitly. The current
  binary must always load it. Six DNS and SIP groups passed 105 tests.
  Of 268 targeted DNS, LLMNR and mDNS comparisons, 11 differed before
  the changes and none afterwards. The expanded frame runs checked
  948 DNS and 120 LLMNR pairs. See target/dnsFrame373{7,8}.json.
- af3d77fc68 passed all 278 cases, 968 parser and transport settings
  (580 rejections), 707 valid and 325 rejected declarations, and 176
  header comparisons with 112,108 alerts across both sharing modes.
  See target/fh3739.log. Of 1,892 separate combinations of application
  headers with frame selectors, C accepted 30 that Rust rejected.
  See target/transports3739apps.json.

### HTTP delivery, parser frames and fixed replay controls · 2026-12-29

- Reference 1699232e2e, SV 4419875ec and the Linux setup in
  engine/COMPATIBILITY.md. At 6ac9e6e9a5 the inherited hard core size
  can prevent an unlimited request. The zero-hard-limit test passed 12
  startup comparisons. The unrestricted parent ran another 12 default
  and 12 bounded child checks. See target/coredump3744-true.log and
  target/coredump3747-false.log. This explains a failure during resumed
  checks at 08b6f9e076 and 7774808557. Both completed from the sandbox
  check onward. The latter also saw a different gre-sample retirement
  reason. Replaying all 245 overlay pairs passed. In the second set 384 default
  single C runs used timeout, as did all 96 Rust runs. Both sides used
  shutdown in 48 single runs apiece with the shipped 60 s closed TCP
  timeout. See target/greVerify3755.log and target/greVerify3756.log.
- 5323b551b3 matched 1,892 frame declarations, including 120 accepted.
  The related-parser tests compared 576 passive and inline pairs, 27,896
  records and 16,904 alerts. The other frame-header tests accepted 707
  declarations and rejected 325. Across 176 pairs they matched 112,108
  alerts. All 292 fixed cases matched, gaining 14 over af3d77fc68.
  See target/fh3747.log, target/transports3740apps.json and
  target/rg23check3747.log. The pinned distribution and 242 focused SV
  tests passed. The stock pair had 1,263,910 records each. Of 161 strict
  differences, 60 survived projection, 20 matched complete repeated C
  samples and 24 had unseen field distributions. All application
  counters recurred in C. Relative to 2a781be257 the survey gained
  five matches and lost six, including two PCAP engine messages.
- At 88c127e21f single-worker http2-range matched across 85 memory
  limits. Seven HTTP upgrade captures matched all 280 combinations.
  Eight cases gained matches in the fixed gate and 292 stayed matched.
  Repeated AutoFP runs with no memory cap included C http.memuse values
  of 2,096 and -2,096 at shutdown. Rust released the buffers. Keep
  those samples separate from the single-worker gate. See
  target/mixed3748.json, target/mixed3751.json and target/hh3751-*.
- 9a37044e9d kept the proxy parser charged through the first inner
  delivery. Of 314 fixed cases, 302 stayed matched and 12 improved.
  All 440 upgrade and CONNECT comparisons passed. Twelve larger proxy
  replays matched 186,684 alerts, 34,558 guessed transactions and 3,180
  flows. See target/proxy3757-*, target/rg23check3757.log and the
  clean3757, release3757, embed3757, vm3757-unit and vm3757-capture logs.
- Both sides passed all 3,073 paired SV tests at 9a37044e9d. The first
  packet comparison failed on app_layer.flow.failed_udp for
  threshold-cache-bounded. C admitted 99,189 UDP flows and recorded 2,434
  flowless packets, Rust 99,190 and 2,433. All 100,001 alerts were
  present. Repeating all 137 packet tests on each side gave 99,190 and
  2,433 on both builds. The extended comparison passed across the 2,208
  application logs with that repeat. See target/paired3757.log and
  target/paired3757-retry.log. The original comparison is unchanged.
- The stock release at 9a37044e9d passed 3,375 and skipped 96. All five
  changes in record count were SIP test anomalies. The C and Rust totals
  were 1,263,910 and 1,263,909. Of 168 strict differences, 57 survived
  projection and 16 matched another C run. Of the 41 remaining cases, 20
  had unseen field distributions. The eight and five application counter
  differences at the two checkpoints all had C witnesses. Of 2,400 final
  stats trees, 2,250 and 2,242 differed respectively, over 34 fields.
  See target/stock3747rust.log, target/stock3757rust.log and each
  snapshot’s changes, pooled, varstock and statsstock files.
- 483034956f passed 5,295 Cargo tests, Clippy, 154 Python checks and 799
  selected SV tests. A first attempt fixed five short replays while
  breaking two truncated file cases. Only a peer ACK reaching into a
  missing run now releases the following bytes on timeout. The gate
  preserves all 314 previous expectations, adds 16, and reports 319
  unchanged matches and 11 gains relative to 9a37044e9d. Relative to
  the interim build it reports 328 unchanged and both repairs. See
  target/rg23release3764.log, target/rg23check3764.log, target/eof3764-*
  and target/cfg3764-*. The 440 upgrade and 464 file and timeout pairs
  passed in target/more3764-http_ranges.log. The explicit fixed seed
  matched all 100,001 alerts and flow IDs with 2,433 flowless packets
  in target/alloc3764-flow_memory.log. The broader matrix at v3763 had
  364 matches in 380 pairs, up from 252 at v3751. Five http-range-file and eleven
  http1-connect-second-9201 pairs still differed. See target/multi3763con.json.

### HTTP cleanup, file inspection and alert metadata · 2026-12-29

- df20224130 (v3772), ea6bd69327 (v3778) and bc62ef4a3a (v3783) use
  1699232e2e and SV 4419875ec on the Linux host above. At v3772 all
  380 mixed HTTP budget cases and 144 CONNECT capture prefixes matched.
  The ten differences at v3771 in 672 rule and logger comparisons fell to six
  when the final ACK stopped forcing an extra EOF after opposite-side
  inspection. The remaining six involved a synthetic request when
  file logging was off. See target/multi3772{con,rc,profiles}.json.
- An early release in v3774 moved the packet number and timestamp
  of the file in eve-sensor-zero and two repeated CONNECT profiles.
  v3777 then lost INVALID_GAP on packet 10288 of http-sticky-location
  under two rule profiles. Restrict early completion to an absent
  request or failed file allocation. v3778 matched all 81,256 EVE
  records in 64 gap comparisons and 1,184 transaction and file profiles.
  See target/rg23check3774.log, target/log3777-http_gaps.log and
  target/tests3778-*.log. Retain the 86400 second fixture timeout for
  both late gap cases. The earlier CONNECT and range retirement fixtures
  use extended flow timeouts to isolate memory accounting after C
  returned different terminal reasons on one repeated capture.
- Enabling alert checks exposed retained body data after file admission
  failed and responses without a usable file name. At v3778, 214 of
  992 individual file rule checks and 397 of 864 size comparisons
  still differed. v3781 matched both sets and all 248 combined rule
  profiles for the selected fields. The full fixed comparison still
  differed for 83 passive and five inline alert records at the 8160
  byte limit. C attaches the failed file without range offsets. Keep
  this separate from logging a standalone file record. See
  target/multi37{78,81}{rich,sizes,combo}.json and target/rg23check3781.log.
- v3782 matched those two controls and 799 focused SV tests. The
  353 metadata and 268 selection pairs also passed. See
  target/test3782-*.log. At v3783 the rule checks matched 864 size
  comparisons and 248 profiles including complete file and alert
  metadata. Cargo passed 5,298 tests and clippy with warnings denied.
  The CLI comparison also passed in target/cli3783.log. The optimized
  fixed suite compared against v3764 matched 344 cases in both builds,
  gained 52 and lost none. All previous 330 inputs and expectations
  were preserved when adding 66 C controls. See target/rgstage3783.log.
  Keep the memory, event association and counter checks independent.

### Firewall flow ownership · 2026-12-29

At bc62ef4a3a, the clean source archive, clients and guest replays passed.
The clean survey left 39 projected comparisons open after 12 to 24
further reference runs per case. Twenty cases had at least one field
distribution unseen in those runs. See engine/COMPATIBILITY.md for totals
and the comparison with 9a37044e9d.

1b25c3f83f enables the worker path for firewalls with shareable outputs
and recursion tracking. The dispatcher publishes the validated rule pair
in one queue entry and saves datasets after all workers stop. Keep the
packet cursor and provisional verdict private when summing worker stats.

- Of 363 selected offline cases, 354 allowed a single-worker override.
  With their normal run modes and --no-random, flow.wrk.spare_sync differed
  in 56 of these before and 20 after. The 36 differences cleared were all
  firewall tests. tcp.segment_from_pool differences fell from 47 to 28.
  The same C log is used for both comparisons. See target/fstats3783-auto-*
  and target/fstats3783-fw3785-*.
- The first attempt had 27 IMAP detections but 26 EVE alerts in
  ruletype-firewall-imap-count-limits. A worker could drain another
  worker's pending hook into the wrong packet. The Rust test now forces
  this ordering. The rerun matched the reference signature counts on
  all 363 cases. SIP anomaly and FTP data counts still vary.
- check_firewall_workers.py compared 14,400 non-stats EVE records and
  each worker's verdict totals, IPS counters, flows and alerts for one,
  two, four and eight workers. The Rust-only directory replay checked
  both active signatures on every packet for 200 flows through failed
  and successful reloads. No C run combined the UDP policies with the
  second detection ruleset in this check.
- 5,300 Cargo tests, Clippy, 154 Python tests, 510 firewall SV tests
  and 396 frozen cases passed. See target/check3785again-firewall_workers.log,
  target/rg23check3785.log and target/sv3785-*.log.

### TCP inspection and HTTP cleanup · 2026-12-29

- In the 354 cases admitting single-worker replay from the focused 363
  AutoFP tests, tcp.segment_from_pool differences against the same C
  AutoFP sample fell from 28 at v3785 to 19 at v3788 with no new ones.
  See target/fstats3783-fw3788-counters.json. At 41ab143b10 the paired
  segment pool check matched 201 profiles, 2,550 TCP application
  window pairs and 1,314,784 records in target/check3788-segment_pool.log.
- A first change to third-ACK handling dropped six packets in
  tcp-fastopen-10-syn-data-ignore where C dropped one. Separate
  establishment for validation from packet matching. v3790 matched
  drop-invalid comparisons on 31 captures and passed 596 SV tests.
  The 33 added frozen profiles include Fast Open controls. See
  target/check3790-tcp_counters.log and target/rgstage3790.log.
- The TCP pickup comparison caught stream-async-8339-01 with both
  asynchronous and midstream handling enabled in inline mode. v3768
  matched C. An earlier cleanup in v3769 advanced the retirement cursor
  before releasing an unanswered HTTP request. v3791 restored the second
  transaction and both shutdown injections. Its 12 new frozen profiles
  fixed three cases and preserved the other 438. See target/rgstage3791.log.
- v3791 matched 408 pickup pairs, 2,112 shutdown pairs, 260 application
  record pairs and 64 HTTP gap pairs. Five application record pairs had
  variable flow retirement. The optimized range check matched 1,184 HTTP
  lifecycle checks and 248 file-rule profiles among its checks. See
  target/check3791-*.log and target/ranges3791-http_ranges.log.
- With stream_size and TCP content, v3791 could miss split matches and
  used the wrong segment pool counts in 32 of 32 synthetic comparisons.
  v3792 still differed in six passive cases. v3793 matched 128 cases
  including negation, explicit flow modes and four size comparisons.
  Of these 44 entered the fixed suite after three identical C runs.
  The optimized gate preserved 449 results and gained 36. See
  target/sgsizeX3793.jsonl and target/rgstage3793.log. The four SV groups
  passed 223 tests. 5,302 Cargo tests, Clippy and 154 Python tests passed.
- Separately the v3783 paired run stopped on SSH timeout profile 33 of
  check_transaction_hooks.py. In 40 repeats of ssh-hassh-reassembled,
  Rust emitted 134 alerts every time. C emitted 134 on 39 runs and 135
  once. Among 96 pairs of C runs, 94 matched and two differed by one
  shutdown flush alert with SID 2201000, once in each direction.
  Keep the strict comparison and the original failure. See
  target/paired3783.log and target/ssh3783-stability.log.

### Firewall hook names and raw stream groups · 2026-12-29

- At f7a8c2e619, check_firewall_state.py matched 224 hook selectors
  including 178 rejection diagnostics and retained its existing 195
  state declarations. Its 268 packet and 296 transaction profiles
  compared report tables, alerts, verdicts and logs, including both
  progress bound forms. The first build put SSH completion rules on the
  active session, which the report comparison caught. The CLI inventory
  and 215 link policies also passed. See target/check3796-*.log,
  target/inv3796.log and target/sv3796-*.log.
- The C reference aborted in a separate offline TCP packet hook and
  stream content experiment. No match is claimed for that combination.
  Keep it outside paired runs. The application hook comparisons below
  are independent. No ASAN result is implied.
- At v3797 the 363 focused AutoFP profiles passed SV. Of the 354
  supporting single-worker replay, 15 differed on tcp.segment_from_pool
  against the same AutoFP reference, down from 19 at v3788. The two
  stream_size and two mixed hook cases matched. No new differences in
  that counter. This comparison uses a checkout pinned to v3783 with a
  separate test binary. Use the archived runs for revision comparisons.
  See target/fstats3783-fw3797-counters.json. Seven SIP tests had
  application counter differences and two other tests had delivery
  differences. This is not full event parity.
- The paired checks at v3797 matched 201 segment pool profiles,
  2,550 TCP application window pairs, eight firewall worker profiles
  with 14,400 EVE records and 750 HTTP policies. All 510 firewall SV
  tests passed. See target/check3797-*.log and target/sv3797-*.log.
  v3798 at e058e5a2a6 also matched all 28 mixed application profiles
  and the 507 fixed cases, including 22 new ones. Relative to v3796
  this gained 14 and preserved 493. Cargo ran 5,304 tests. Clippy,
  154 Python tests and the CLI comparison passed. See
  target/fwrawX3798.jsonl, target/rgstage3798.log and target/cli3798.log.

### File retention, transfer limits and the archive survey · 2026-12-29

- In target/httpLarge3798.log, eight of 24 ordinary requests and
  responses did not retain the expected file above one MiB. v3799 at
  6d904b4da3 matched all 24, with 561 selected SV tests passing.
  Engine sessions account for admission against the HTTP budget.
  Unlimited limits can retain an entire decoded entity in memory.
- v3803 at 72c55eff5d matched 26 file-store settings including the
  diagnostic channels and 448 transfer profiles. The comparator
  checks stored bytes, SHA256 object names, JSON sidecars, full EVE,
  HTTP memory, alert and TCP depth counters. All 507 existing
  reference outcomes were preserved. Of 40 added cases, 34 gained
  a match relative to e058e5a2a6. See target/check3803-http_depth.log,
  target/rgstage3803.log and target/replay3803-*.log.
- 703 selected SV invocations passed across eight groups. Separate
  comparisons matched 2,550 TCP application windows, 4,620 stream
  actions, 1,430 FTP limits, 192 FTP handoffs, 72 address selections,
  27 SMB profiles, 353 file metadata pairs and the parser depth cases.
  See target/segment3803-*.log, target/files3803-*.log and
  target/sv3803-*.log. The Python suite passed all 154 tests.
- C TLS transaction hook case 126 on ruletype-firewall-157 emitted
  an extra SID 2201000 on shutdown in target/paired3791.log. One
  of 120 further C runs repeated it. In 20 runs each, v3791 and
  v3803 matched the other 119 C runs. Keep the strict check. See
  target/tls126-3791.txt and target/paired3791-retry-message.log.
  The v3785 paired run stopped at the same stream-async-8339-01
  regression as v3783. e743c75d7e fixed it. Later checks resumed in
  target/paired3785-after-pickup.log.
- The clean checkout passed 5,305 tests. The stock survey passed
  3,375 and skipped 96. The original reference returned 1,263,910
  records and Rust returned 1,263,908. Of 169 strict differences,
  59 remained after projection. Extra C runs matched 21 whole cases.
  See engine/COMPATIBILITY.md for the fixed reference comparison,
  counters and isolated guest checks.

### Decoded files, storage scope and alert bodies · 2026-12-29

- With gzip encoding and a selected file, v3803 matched 112 of
  160 ordinary upload and download profiles. A 121,000-byte entity
  carried in under 64,000 wire bytes was stored in full instead of
  truncating at the selected 64,000 bytes. A rule firing in the
  missing suffix raised an extra alert. The body and file now use
  the decoded depth. TCP still counts reassembled wire bytes.
- Repeated requests exposed a second distinction. A URI condition
  can select a file as soon as it opens. The session can keep
  storage enabled for later uploads while each file retains its
  own body limit and signature list. The next transaction does not
  inherit a new signature match. A multipart file still in the
  container can receive the same ID again when another part opens.
  Preserve alert ordering when the configured inspection minimum
  exceeds the original body limit.
- The intermediate v3808 omitted a hash in the existing multipart
  test at request-body-limit 110. v3809 omitted a requested digest
  in the metadata test at stream depth 16,384. fd52782e9d keeps
  forced hashes and distinguishes administrative TCP truncation
  from the HTTP callback closing the file. The unchanged selection
  and metadata comparisons passed all 268 and 353 profiles.
- The C reference produced 48 new stable outcomes across three runs.
  v3810 matched 595 of 595, preserving all 547 previous fixtures.
  The 1,632 paired transfers include 592 alert-body comparisons and
  592 with selective storage. The matrix checks the pruned response
  window and the stored bytes separately. Compressed captures remain
  paired to allow for different compressor versions. See
  target/rgstage3810.log, target/depth3810-*.log and
  target/store3810-*.log for storage, gap and range checks.
- Cargo ran 5,307 tests and Clippy passed. All 654 tests across
  nine SV groups passed, along with 154 Python tests, 156 IPv6
  output pairs, 11 PCAP combinations, five stream logs and both
  CLI and inventory checks. See target/sv3810-*.log and
  target/py3810.log.

### AF_PACKET tap and IPS receive rings · 2026-12-29

- v3812, main 1699232e2e, Linux. Replaced the copy-mode libpcap reader.
  Rust now defaults to V2 on paired devices, honors explicit V3 in
  workers and warns on latency or capture filters. A duplicate for the
  receiving socket is held only while the peer can use it, including
  queued shutdown verdicts. Rejoin withdraws it before dropping the
  old reader so a duplicate cannot keep a stale fanout member alive.
- `target/copy3812-packet_copy.log` covers 16 C and Rust runs per side
  on private veth pairs plus four Rust V3 startup and reconnect cases.
  The paired tests check both directions in tap and IPS, the flow of
  each alert, packet and byte counts, interface, send errors, ring
  geometry and verdicts. Workers and AutoFP reconnect with V2. AutoFP
  also selects V2 when asked for V3. With workers and V3 the comparison
  uses steady state. On two separate reconnects C did not deliver the
  return packet in the two-worker tap case (`target/sample3811-packet_copy.log`
  and `target/copyV33811-packet_copy.log`). The Rust checks still require
  both directions at startup and after a V3 reconnect. This supplies
  no C equivalence claim for V3 recovery. The traffic is sent after
  recovery, with no loss guarantee during an outage.
- Wait for a complete stats sample before taking a link down. An early
  run on C reported three kernel packets for four decoded packets when
  a socket was replaced before its first sample. A passive recovery run
  also saw nine kernel packets for eight decoded on C, then matched on
  repeat. See `target/copytest3811-packet_copy.log` and
  `target/passive{Retry,Again}3811-packet_recovery.log`. Keep the
  exact counters. This is a software test with no NIC loss benchmark.
- Cargo passed 5,309 tests including 4,516 engine tests. Clippy with
  warnings denied, 154 Python checks, the CLI and registration
  inventory and all 595 fixed reference cases passed. No changes to
  the v3810 fixed set or its expected results.

### Multipart request inspection and alert metadata · 2026-12-29

- v3814. In 120 of 144 initial small-window multipart runs only the
  alert request body differed. With a 2,048-byte minimum and 512-byte
  overlap, packet 12 logged 3,712 bytes in C and 12,676 in Rust.
  Removing the request body rule left C with 8,960 bytes at the same
  point. A request rule on an unrelated port should also leave the
  cursor unchanged. The comparison now checks the active TCP group
  and applies the cursor before the next callback.
- `target/win-http_depth.log` matched 1,872 paired transfers and 26
  configuration declarations. The additional 300-pair window sweep at
  v3813 had four differences. At a 128-byte minimum and zero overlap,
  with a body rule and 512-byte chunks, C reported one file and Rust
  both. Keep both in Rust and check their actual SHA-256 content hashes,
  sidecars and three ordered alerts in four independent runs. The paired
  script includes 240 nonzero-overlap cases. See `target/httpmpwin3813.jsonl`.
- The 24 new held results were equal on three reference runs. All 619
  matched in `target/rgstage3814.log`, including 20 gains on v3812.
  Cargo ran 5,310 tests. Strict Clippy, 154 Python tests, 1,159 SV
  group runs including firewall and HTTP file tests, registration,
  CLI and configuration checks passed. The broader paired comparison
  at 37370d1605 stopped on bug-6617. Both engines passed the original
  SV assertions. The comparison caught different truncation, hash and
  event timing. Replays through v3805 match C. Starting with v3806 the
  response file incorrectly grew after truncation. Keep the failure in
  `target/paired3812.log`.

### Protect file closure across filestore decisions · 2026-12-29

- `target/paired3812.log` caught bug-6617. The alert on packet 19
  reported UNKNOWN and no SHA-256 followed by a 167,217-byte closed file
  on packet 174. The reference reported the hash and a 4,096-byte
  truncated file on packet 19. Independent single-worker replays were
  equal at v3803 through v3805. The first difference was v3806. The
  original rule stored uploads only. The same outcome also occurred with
  a plain file selector on this download.
- A file can reach several HTP callbacks in one packet before detection.
  Leave the prefix eligible on the crossing callback. Once a later
  callback sees that limit, keep the closure. v3815 fixed the original
  comparison. Among 280 variants, 12 still stored a closed file under
  flow scope. Of 576 short transfers a further 64 stored those files.
  At v3816 both groups passed, as did 384 two-transaction cases.
  See `target/httpscope{real,short,multi}3816.jsonl` for differences
  (all empty). The committed depth test adds 96 checks of open and
  closed files, following transactions, force-filestore and both modes.
- `target/rgstage3816.log` preserved 636 matches and gained 33 over
  b283bbeee4. Initial outcomes for the 50 new cases were identical on
  three C runs. Reused the unchanged reference logs in
  `target/paired3812.dir` for a diagnostic replay of nine Rust groups,
  654 cases, in `target/quick3816-*.log`. The extended comparison
  matched all three bug-6617 events and all 2,208 application counter
  pairs. Other groups in `target/quick3816.log` retain the v3812
  results. Cargo passed 5,310 tests, Clippy with warnings denied and
  154 comparison tests passed.
- For 37370d1605 the software service swap and rollback, guest
  AF_PACKET, AF_XDP and NFQUEUE checks passed. In
  `target/finalcopy3812-affinity.log` C pcap workers processed one
  packet instead of two on immediate shutdown. The final batch check
  still requires both. The unchanged retry in
  `target/affRetry3812-affinity.log` passed all six initial and eight
  idle and shutdown cases. The two offload failure checks and eight
  setup checks passed. The C single-worker flow maintenance check at
  v3783 also counted four refreshes instead of five once. The unchanged
  repeat passed in `target/paired3783-after-poll.log` before a GRE flow
  differed in reason and time. The overlay comparison passed on repeat
  in `target/paired3783-after-overlay.log`.

### Resume MIME parsing on large HTTP uploads · 2026-12-29

- v3818. A 1 KiB packet delivery used to parse the complete upload
  again. Cache a cursor only inside a file, retain offsets into the
  contiguous prefix, and reconsider at most the longest delimiter on
  each update. Bound saved filename data separately. The tests compare
  two parts at every split and after each byte against a new parse,
  including truncated prefixes, transaction changes and a 65-part form.
- Cargo ran 5,313 tests including 4,519 engine tests. Clippy, 154 Python
  tests and 669 fixed cases passed. Nine SV groups with 654 cases
  passed against the v3812 reference output. Other groups reused
  existing results. See `target/quick3818.log`.
- An initial measurement including validation in the elapsed interval
  timed the 8 MiB upload at 2,216.4 ms on v3816, 88.4 ms on v3817
  and 159.2 ms on C. The committed benchmark excludes validation,
  reports RSS and requires the exact packet count returned by the
  fixture writer. The first draft overcounted the close by one packet.
- `target/bench-multipart-3818-all.jsonl` on logical CPU 5. One warmup
  and five measured passes per size per binary, alternating order.
  All 90 runs matched record and file checks. Other suites ran at
  the same time. Each value below is median wall time in milliseconds.

| Upload | Packets | C 1699232e2e | Rust 31a056da45 | Rust v3818 |
| --- | ---: | ---: | ---: | ---: |
| 256 KiB | 522 | 88.1 | 13.7 | 11.7 |
| 1 MiB | 2,058 | 86.4 | 30.2 | 17.6 |
| 2 MiB | 4,106 | 86.1 | 88.5 | 23.3 |
| 4 MiB | 8,202 | 83.5 | 338.1 | 35.7 |
| 8 MiB | 16,394 | 131.6 | 1,213.6 | 56.6 |

At 8 MiB, median peak RSS in KiB was 38,576 on C, 27,604 on the old
build and 27,432 on the new build. Retaining the body still scales
with its configured depth.

### Frame searches on streams and DNS messages · 2026-12-29

- The first attempt used packet masks, which keep every application
  rule as a fallback. A split-port test found that both searches
  still covered both ports. Derive membership from the frame rules in
  each buffer using the existing port sweep. Check both global context
  modes and both directions of the frame override.
- v3822 matched the reference on 24 frame profiles and 228 earlier
  profiles in target/f3822-mpm_sharing.log. The new DNS and LLMNR
  cases preserve packet order, frame identifiers, shutdown counters
  and mixed-case duplicates across transports. Six new checks matched
  three C runs each. The earlier 669 outcomes are unchanged.
- All 675 matched v3818 and v3822 on both development and optimized
  builds. All 5,315 Cargo tests passed, including 4,521 engine tests.
  Clippy, the CLI comparison and inventory passed. Other typed frame
  searches still require separate coverage.

### Search queued frames in inspection order · 2026-12-29

- v3825 derives a candidate set per inspection window. Thresholds,
  rule actions and logging still run in signature order. Compare
  local and shared settings with the exhaustive Rust matcher across
  18 captures and two inspection modes. All 72 profiles matched in
  target/f3825-mpm_sharing.log. Three frame unit tests and all 5,316
  Cargo tests passed, with Clippy warnings denied.
- At v3824, 44 of 60 added C comparisons matched. The other 16 gave
  the same records on v3822. See target/fc3824.log. The enip-frames
  capture starts midstream. With pickup enabled the reference logs
  266 more passive CIP frames. A dedicated CIP rule also alerts on
  those frames. See target/ec3824.log. The RFB worker injection count,
  SMB flow retirement and WebSocket upgrade order also differ. Four
  further HTTP/2 upgrade checks in target/hfc3825.log show the same
  ordering issue. These comparisons include the HTTP logger, flow
  records and worker counters beyond the existing frame suite.

### Connected CIP frames across TCP deliveries · 2026-12-29

- Used the same C and SV revisions as above. For enip-frames, selecting
  enip.cip with a zero byte raised matching passive alerts from 880 to
  1,145 and inline alerts from 891 to 1,425. These agree with C. The
  enabled frame logger includes 1,146 and 1,158 CIP frames respectively.
  The pdu rules retained their own alerts. See target/cgrp3829-mpm_sharing.log
  and target/cgrp3829-enip_limits.log. Both the indexed matcher and
  exhaustive matcher still passed the other 72 frame cases.
- The capture contains years 2008 through 2020. Under ordinary timeouts,
  three of 16 configurations at the intermediate build differed only in
  flow.reason (target/ec3827.log). Retain that distinction. The 16 new
  paired profiles and ten fixed cases use the same long ordinary timeouts
  on both engines. They compare the flow events, not just frame counts.
  Six early EOFs and four whole captures each agreed across three C runs.
  Both target/rg23check3829.log and target/rgstage3829.log report 675
  unchanged and ten repaired against a61bb9755f. Independently, all 54
  short comparisons with the original timeouts passed in the earlier
  target/pcipL3828.log. Unit tests cover a split after the first suffix
  byte, a gap, a queued transaction, coalesced records and UDP isolation.

### RFB shutdown and frame logging at stream depth · 2026-12-29

- Same reference and SV revisions. Enabling the frame logger on
  rfb-frames raised shutdown injections from zero to one on C and
  now also on Rust. Keep a small marker after discarding the stream
  at depth. An unlogged stream with no remaining bytes gets an empty
  region at timeout. Already logged previews do not get a second event.
  With ordinary EOF a contiguous stream larger than the EVE preview
  can still be complete.
- target/fo3834.log covers 336 comparisons with 78,504 records. See
  target/rfbd3834.log (66), target/rfbp3834.log (48), target/rfba3834.log
  (70) and target/rfbx3834.log (204) for the additional replays. The
  last group sweeps 11 through 61 bytes with and without stream rules
  on both delivery paths. The depth transition can consume an ACK
  without scheduling the newly parsed peer PDU for the next packet.
  Check both the prior update and its absence.
- Each of 16 new fixed cases repeated identically in three C runs.
  Both target/rg23check3834.log and target/rgstage3834.log passed
  with 688 unchanged and 13 repaired relative to a1f4d845b6. Keep the
  partial transaction in the gate. It exposed a change of timeout
  direction during development.

### HTTP upgrade ordering and shared packet limits · 2026-12-29

- C 1699232e2e, Rust based on d2813f6505, SV 4419875ec, Linux x86_64.
  An h2c or WebSocket change logs the final HTTP transaction with the
  first synthetic packet. The peer's frame and transaction matches
  compete separately for the next packet. The original Rust behavior
  disagreed on 72 of 84 profiles with frame logging and 60 of 84
  without it. All 168 now agree (target/upg3837.log and upn3837.log).
  The first split still gave frame and transaction rules separate
  quotas. Twenty-four cases exposed extra alerts. After merging them
  by rank, all 84 checks with limits one and two passed. Also passed
  18 more in reversed rule order. See target/upc1-3837.log,
  upc2-3837.log and upinv*-3837.log.
- target/up3837c-mpm_sharing.log verifies the 72 exhaustive Rust frame
  checks and 5,428 ordered alerts with the original timeouts. The new
  comparisons also cover the 72 settings against C, holding the NFS,
  ENIP and SMB flows through EOF. With ordinary timeouts eight differed
  in the manager-sensitive runs (target/tcur3837.log). All 72 matched
  with the longer timeouts (target/theld3837.log). Keep ordinary
  timing differences visible in the stock survey.
- All 717 cases in target/rg23check3837.log and target/rgstage3837.log
  matched, including 16 new stable repairs and no changed prior
  expectations. Passed 5,317 Cargo tests, Clippy and 97 focused Rust SV cases
  across change, http-frame, http-exchange, websocket, h2, rfb and enip.

### Raw capture links and packet metadata · 2026-12-29

- Linux x86_64 reference 1699232e2e, stock SV 4419875ec. v3840
  checks single and AutoFP, passive and simulated inline, IPv4 and
  IPv6, both capture readers and matching classic PCAP TCP filters.
  The capture link selects EVE metadata and the IP version selects
  the network decoder. Raw capture aliases share decoder.raw counting
  while IP tunnel children retain their own layer type.
- target/raw3840s-raw_links.log matched 92 sets of events and counters.
  The 76 saved C captures match byte for byte. For GRE_RAW the reference
  reported that libpcap could not save link type 778, leaving a path
  without a file. Checked each of 16 native files against link 778 and
  each original timestamp, length and packet independently. Separate
  trials of LOOP and a TCP filter with an IPv4 label on an IPv6 capture
  exceeded the reference timeout. Leave those combinations unverified.
- target/rg23check3840.log retained 727 matches and recovered ten
  rejected inputs in 737 fixed checks. The extra 20 cases use three
  matching C runs. No prior expectations changed. target/raw3840s-*
  covers 632 conditional PCAP, 54 filter dispatch and 42 ERF and PCAP
  checks. target/raw3840x-* covers 24 file dispatch and four AutoFP
  replays, rotation and restart checks. target/sv3840-* passed 158
  focused SV cases with zero skips. v3841 corrected the byte order of
  the little-endian unit fixture. All 5,318 Cargo tests and Clippy passed.

### Rule group reports during analysis and ordinary startup · 2026-12-29

- v3840 reported zeros for depth, end anchors, negation, non-MPM
  payload rules, header prefilters and SYN counts. It also treated
  every selected pattern as packet payload. Twelve of twelve new
  reports disagreed (target/diag3840.dir). The new output uses the
  startup membership plan for TCP, UDP, ICMPv4 and ICMPv6. Retain
  priorities across overlaps and merged ports. Check explicit and
  automatic keyword selection in declaration order. Group profiling
  can run independently from the analysis text and JSON listings.
- v3848 matched 71 reports comprising 454 groups, 2,012 full rule
  descriptions and six startup cases. The 1,911-rule matrix had
  1,517 accepted entries. Identically named transformed lists keep
  separate counts and strength histograms, including duplicate JSON
  keys. See target/grp3848-rule_groups.log. Also passed 87 startup
  reports, 37 detection profiles and target/group3848-*.log.
  All 5,320 Cargo tests and Clippy passed. target/rgstage3848.log
  retained 737 fixed matches. target/sv3848-* passed 143 SV cases
  across analysis, config, payload and bidir with no skips.
- The distribution run with optional parsers enabled loaded the same
  473 active rules in 33 files. Compared SID order, all pattern lists
  and every JSON field. 224 descriptions and the group statistics
  differed. See the run directory in target/distgroup3848.dir.

### Independent host and IP-pair rule ordering · 2026-12-29

The 355 variable-related rule descriptions exposed 72 displaced signatures
when host and IP-pair access shared a single sort key. An independent UDP
replay used the existing hostbits fixture and six rules. Each address family
has two matching datagrams. At packet-alert-max 1, 2 and 3 the old build
retained different signature IDs. At 15 it emitted 24 alerts instead of 20.
Three C runs agreed for each cap. The changed ordering matches all four
complete outcomes, along with 737 existing cases. The signature order
matches across the 355 rules too.

The v3854 replay also matched 129 hostbits/xbits declarations, 680 alerts,
508 variable declarations, 115 variable alerts, 257 shared-state alerts and
128 tagged packets. See target/hb3854final3854.log, target/verifyhb3854-*
and target/hbvars3854-*.

### TLS transaction events and HTTP entropy output · 2026-12-29

The v3857 loader rejected 16 of 84 DNS, HTTP and TLS event and stream
declarations at -T. All 16 were TLS rules. The existing TLS payload
matcher now handles them. A transaction can expose its event to both
directions. Treating shutdown as another packet doubled bug-1450-02
through bug-1450-05. Restrict shutdown to the reporting side when
there is no later update. Recognize a closing inline ACK as a phase
transition without a new raw payload. The current implementation also
distinguishes a previously selected literal from a regular expression
that runs after the event.

- v3865 matched 24 single-rule replays across DNS and TLS and 12 TLS
  rule sets in both orders and all three direction selections. See
  target/eventraw3865.jsonl, target/tlsmat3865.jsonl and
  target/tlscheck3865.jsonl. The last set also compares TCP segment
  allocations. All 307 focused SV cases in target/sv3865-*.log passed.
- Sixteen HTTP checks cover eight fields in passive and simulated inline
  operation. Four used to emit integer scores with a trailing .0 in the
  alert and flow metadata. Keep the JSON comparison strict.
- The 28 additions reproduced across three independent C runs. Both
  target/rgstage3868.log (runtime changes alone) and target/rgstage3867.log
  (optimized with analysis changes) report 749 matches and 20 fixes
  against v3848, including the four host and pair fixes in b3ea4a7463.
  The earlier binary rejected all twelve combined TLS rule sets.

### Event, inspection and flowbit reports · 2026-12-29

Paired with 1699232e2e, the v3848 shipped-rules check differed on 224
of 473 descriptions. v3867 matched all of them. The comparison also
caught a missing flowbits.json and 109 misleading packet-header
diagnostics in the text listing. Keep packet and transaction events
distinct even when a protocol combines several events internally.

- target/st3867-analysis_events.log covers 1,339 descriptions across 21
  runs and 12 byte-identical flowbits.json files. Compare every text
  line except its validated date, ordered JSON contents and every
  occurrence of a group key. Include fast patterns alone, warnings,
  unwritable supplemental output and a rule set without any bits.
- Preserve both registration and inspection order. The optional template
  node shifts later buffer IDs by one, including transformed lists and
  disabled parser configurations. Test absent, disabled, detection-only
  and enabled configurations.
- The first event implementation regressed bug-2917. A later attempt
  misclassified a DNS frame in rule-type-app-tx. Both were caught by
  running the entire analysis group. Compare another 96 mixed
  declarations through both -T and --engine-analysis.
- target/st3867-* also includes 1,517 ordered records from the existing
  analysis matrix, 71 rule group reports, 1,884 inspection declarations
  and 27 Lua runtime replays. The 769 fixed cases passed, along with
  the CLI and feature inventories, 5,323 Cargo tests and Clippy. See
  target/rgstage3867.log, target/cli3867.log and target/inv3867.log.

### Clean archive, timing and compatibility results · 2026-12-29

- The 6c23c18672 snapshot ran 5,323 Cargo tests, including 4,529 engine
  tests. See target/clean3867.log, target/release3867.log and
  target/embed3867.log. The first guest attempts could not find the
  replaced 7.3.9-arch1-1 modules. Both checks passed with the installed
  7.3.11-arch1-2 kernel and modules. See target/vm3867-{unit,capture}.log.
- The strict stock survey passed 3,375 with 96 skips. Compare 3,386
  and 85 on C. Of 164 strict flags, 58 survive projection and 37
  remain after 12 to 24 more C replays per case. The three former
  matches that changed all occurred in historical C runs. None
  required changing a fixed expectation. See target/stock3867rust.log,
  target/changes3867.json and target/historicalLoss3867.json.
- The initial paired comparison stopped in sip-protocol on the counts
  of failed TCP and FTP data connections. Repeat both SIP groups in new
  directories with the remaining outputs unchanged. Both passed all
  38 cases. The extended comparison then matched all 2,208 application
  statistics logs. Keep target/paired3867.log and
  target/paired3867-repeat-sip.log. The remaining checks resume at ERF
  in target/paired3867-after-sip.log.
- Ten offline series with five samples per build showed no packet
  loss. See target/perf3867-*.log. The 10,000-flow UDP case with a
  single rule again changed sign. See engine/COMPATIBILITY.md.
- The earlier complete archive comparison at a494fc00ef reached the
  CLI and feature inventory with no failure. See target/paired3818.log.

### TCP descriptors after split headers and initial gaps · 2026-12-29

- At 6c23c18672, a single worker on 14 stock capture files and four
  combinations of passive or inline and disabled or empty detection
  gave 56 event matches. Eight comparisons of http-sticky-location
  and http-sticky-server each used three more pooled descriptors and
  three fewer cached ones in Rust. See target/pools3867.jsonl.
- Isolate each of the 455 TCP tuples with payload in http-sticky-location
  and follow each with an independent unacknowledged stream. Two TLS
  connections each held one extra descriptor. SSLv2Decode consumes the
  message type in addition to its length and padding header. Returning
  it on partial input left only one HTTP difference. A delivered gap
  ends protocol detection for the affected stream in AppLayerHandleTCPData.
  The peer had identified HTTP, but the request side had no protocol
  name. Permit pruning through the consumed and acknowledged prefix.
  See target/oneflow3867.jsonl, target/checkgap3870.jsonl and
  target/oneflow3871.jsonl. All 455 comparisons then agreed.
- At v3871, target/pools3871.jsonl matches all 56 profiles. Compare
  pool and cache counters and the records in four new repeatable cases
  against three C runs. Both Rust builds gained four and retained 769
  matches. See target/rg23check3871.log and target/rgstage3871.log.
- The 201 segment checks and 2,550 application windows including
  1,314,784 records matched. See target/segA-segment_pool.log.
  Eight TCP counters across 18 captures and the transaction and
  shutdown counters across 34 captures matched. All 152 TLS, stream
  and HTTP gap and event SV cases passed. Cargo ran 5,324 tests and
  Clippy passed with warnings denied. See target/segC3871-*.log and
  target/sv3871-*.log.

### SMB and IMAP frame retention across gaps · 2026-12-29

- The four stock captures in the new 288 profiles exercise passive
  and inline delivery, alert payloads, frame logging and twelve TCP
  memory limits including the default. Generate the C additions in
  three runs per case. Check the order of exception policy targets,
  the retained frame and alert fields, parser counters and TCP pool
  use. The additional eight limits include the number of flows sent
  to workers at shutdown.
- On smb2-07-frames at 6 and 8 KiB, a 72-byte reply was still in
  payload history on close. Looking only in the parser queue let the
  recycler release a segment directly. Including the unread reply
  restored the final worker delivery and 168-byte pool total. The
  debug and optimized builds both matched all 1,061 saved C outcomes
  (target/rg23check3892.log and target/rgstage3892.log).
- For standalone file transfers, retain the declared frame coordinates,
  a bounded preview and the last 2,500 bytes for overlapping inspection.
  Mark missing ranges separately from their printable previews. Do not
  match across a hole. Keep the right edge of an inserted descriptor
  when its buffer growth fails. A refused descriptor has no such edge.
- Passed 5,329 Cargo tests including 4,535 engine tests, Clippy with
  warnings denied and 160 focused SV cases. The IMAP and SMB paired
  frame checks passed, including 1,372 SMB replays and 2,097,870
  records. Matched 201 segment pool checks and 2,550 TCP application
  window pairs with 1,314,784 records. These comparisons use existing
  offline captures and do not establish live performance.

### TCP detection-only lifetime and raw inspection · 2026-12-29

- With no parser registered, recognition in one direction completes
  detection for the flow counter. It leaves the directional protocol
  label of the peer unset. Retire the application buffers and stop
  unneeded TCP reassembly after logging. This avoids an extra 4 KiB
  exception on the second direction of ENIP and PostgreSQL exchanges,
  and avoids counting urgent data after TCP reassembly has stopped.
  A pending SMTP command may still need acknowledgement at EOF.
- With midstream pickup enabled, the reply can run request patterns
  even after a full handshake. At 14 response bytes on the disabled
  PostgreSQL capture, keep the probe open to the 17-byte limit. When
  HTTP upgrades to detection-only WebSocket, its minimum inspection
  depth stops constraining raw TCP inspection. All 72 upgrade variants
  passed, including 18 previously different TCP pool totals.
- At v3898 306 of 312 detection-only comparisons matched across 26
  protocols. Two mismatches in WebSocket pool use were corrected in
  v3899. The four remaining profiles used the multi-year enip-keywords
  input. The original 4 and 8 KiB pairs differed in flow retirement
  reason. For each profile, 2 of 12 further pairs matched exactly.
  All 12 comparisons with extended lifetimes matched, including the
  default cap controls. Keep these timing differences separate from
  the fixed cases. See target/etimer3898.jsonl and target/eheld3898.jsonl.
- All 252 new fixed cases were recorded in three C runs each. Both
  debug and optimized v3899 checks retained 1,198 matches and fixed 115
  relative to cde4a10a23, with no losses or updated expectations.
  See target/rg23check3899.log and target/rgstage3899.log. Passed
  5,331 Cargo tests including 4,537 engine tests, Clippy and 313 SV
  runs. At v3898 the 640 protocol notification pairs matched 31,991
  alerts. Also passed 288 transport modes, 170 DNP3 comparisons, 37
  detection profiles and 157 flow and exception startup reports.

### Application buffer selection and analysis · 2026-12-29

- The new `check_analysis_buffers.py` runs five complete report sets
  against 1699232e2e with PostgreSQL, ENIP, DNP3 and NTP enabled. It
  compares ordered rules, pattern lists and counts, groups retaining
  duplicate keys, both text reports except their dates, and flowbits
  bytes when present. Of 5,874 signatures, both accepted 5,665. Includes
  both orders of every distinct field pair within a protocol, explicit
  direction conflicts, repeated selectors, nocase, transformations,
  relative positions and 258 payload combinations. The v3900 prototype
  accepted 21 inappropriate directions and 12 conflicting pairs and
  selected the wrong pattern for 569 equal-strength field pairs.
- Optimized v3903 passed 570 SV cases in 19 groups and matched 49,070
  application events in 260 paired comparisons (two with variable
  retirement). Existing analysis, directions, rule protocols, SMTP,
  fast-pattern and all 1,313 fixed regressions passed alongside 5,331
  Cargo tests and Clippy. See target/an3903-*.log and rgstage3903.log.
- Additional mixed bsize, PCRE and raw content checks showed the same
  missing SSH shutdown alerts, rejected IKE and Kerberos combinations
  and FTP, SMTP and RFB counter differences on v3899 and v3903. Those
  inputs remain separate from the fixed checks.

### Mixed application and raw inspection · 2026-12-29

- Kerberos and IKE now bind raw conditions to the same transaction.
  The SSH encryption transition preserves matches before advancing the
  raw cursor. Stream candidates can recur on later records. The first
  synthetic passive delivery precedes the SSH log. A final inline raw
  match belongs to the wire packet. On ssh-frames, v3903 missed eight
  passive and thirteen inline alerts in a seven-rule batch. v3905 got
  the counts right with the wrong record order or packet source.
- Only schedule raw work at EOF on a side with a raw inspection group.
  A reset before the first FTP or SMTP command can complete detection
  when the server gets its own timeout delivery. Request-only rules
  and response-only rules give different results on both quit cases.
- On v3910 the new check_transaction_buffers.py matched 6,749 ordered
  records including 2,469 alerts, application counters and shutdown
  work in 134 comparisons. The five analysis sets now match 5,686
  accepted and 209 rejected declarations. See target/rawrel3910-*.log.
  Also passed 491 SV tests, 5,331 Cargo tests, Clippy, both runs of
  the 1,313 frozen checks and 3,584 paired SMTP shutdown flows.

### Datasets and entropy in application buffers · 2026-12-29

- Compare the same reference and SV revisions as v3910. At that snapshot
  Rust rejected all 1,488 additional transaction declarations. The v3914
  check shares logical buffer identity, direction and transforms with
  content. It tests case folding, repeated views, fast patterns, body
  length, raw matches, dataset mutation and reuse, and entropy comparisons.
  All six sets including rule_group.json matched. The event, shipped rule,
  variable and grouping checks also passed. See target/ba3914-*.log.
- The first combined trial had matching alert counts. In 38 of 74
  comparisons an early alert lacked the new score or carried an old one.
  Hold the accepted alert references through transaction inspection so
  the logger sees scores from later comparisons, including failed ones.
  Use the most recent transaction when priority walks a batch backwards.
  The SSH and RFB paths skip duplicate matches before changing a dataset.
- Four additional PostgreSQL and QUIC captures have matching values
  where two older cases have no such fields. The final 380 comparisons
  include 134 prior cases and 82 each for entropy, datasets and both
  together. On v3914, 18,635 ordered records with 8,082 alerts and the
  selected counters match C. See target/rel3914-*.log. Each new mixed
  case agreed on three C runs. The optimized build fixed all 82 earlier
  rejections and preserved 1,313 cases in target/rgvalues3914.log.
- All 5,331 Cargo tests, all-target Clippy with warnings denied, the CLI
  and inventory comparisons and 646 selected SV tests passed. The
  application comparisons matched 2,112 shutdown cases, 49,070 records
  in 260 replay pairs and 2,664 state cases. See target/prob3914-*,
  target/bt3914-* and target/sv3914-*.log. These are finite fixtures.
  They do not establish equivalence on every repeated field, file,
  frame, policy or rule combination.

### SIP frame order and transaction scores · 2026-12-29

- On a81b0f9226, record 16 of the passive SIP both-frame replay
  (sip-tcp-invalid-header-value) differed. Packet 7 logged signature 2
  before 1 in Rust. The older fcab230fec matched C on this fixture.
  Both versions also emitted two SIP method alerts in ascending
  transaction order when C used descending order. These were different
  issues. Keep rank, cap and action decisions at match time. The v3917
  frame and transaction queue preserves this order until the scores
  are known. The same queue handles WebSocket, RFB, Kerberos and ENIP.
- All 54 new passive and inline SIP outcomes stayed stable over three
  C runs. The earlier 1,395 cases still match. Of the resulting 1,449,
  1,435 matched on both revisions and 14 changed to match C. See
  target/rg23check3917.log and target/regmore3917.log. Both the 380
  mixed buffer and 260 application record comparisons passed, along
  with 228 prefilter sharing profiles, 347 SV tests, 5,331 Cargo
  tests and Clippy. Other mixed frame and score checks are separate.
- The previous checkpoint passed 2,310 action and 1,184 threshold
  comparisons. One simulated IPS sip-method application counter check
  in target/prob3914-tcp_counters.log saw zero failed TCP and FTP data
  flows on C and one of each on Rust. The next 24 C and 24 Rust runs
  had the original Rust application counters (target/repeats3914-tcp.log).
  The whole counter group also passed on repeat. Retain the first
  difference. The wider v3914 frame run failed as above.

### Frame metadata across transaction inspection · 2026-12-29

- At v3917, frame records and early frame alerts in MQTT, LDAP and
  SMTP missed scores that transaction rules produced later in the
  packet. Keep the original frame view and alert rank in the EVE
  destination until inspection supplies the final values. Use one
  queue per worker, skip sidecar writers and outputs without common
  metadata, and drain unscored records if detection ends early.
  The ordinary 4,096-record queue limit also bounds the count of these
  previews. A batch beyond that limit can flush before scoring. This
  limit and the extra staging memory are outside the measured matrix.
- check_transaction_buffers.py compared 270 single-threaded frame
  pairs across 15 captures and 74,467 ordered records, including
  14,658 frame alerts and 54,720 standalone frames. It also compared
  162 single and AutoFP pairs, 5,436 records and 1,125 scored records
  with common metadata on and off. AutoFP can interleave the two SMTP
  sessions. Require identical numeric flow IDs and complete ordering
  within each session. Single-threaded checks retain global ordering.
  See target/final3920-transaction_buffers.log.
- The 54 new MQTT, LDAP and SMTP outcomes matched three runs apiece.
  All 1,503 fixed cases passed in the optimized build including the
  36 repaired cases. The original expectations remain unchanged.
  See target/rgstage3920.log. All 5,332 Cargo tests, all-target Clippy
  with warnings denied and 361 selected SV tests passed. A new test
  checks another worker completing a packet before scoring. It uses
  an EVE destination since the empty prefix disables metadata for file
  sidecars. The earlier archive at a81b0f9226 reached the known SIP
  difference at record 16 in target/paired3914.log.

### File selectors and rule reports · 2026-12-30

- Extended check_analysis_buffers.py by 624 signatures. The four extra
  groups accepted 158, 184, 134 and 115 rules on each build. Check full
  ordered rules, fast patterns, analysis text, pattern totals and grouping
  reports, plus flowbits where present. Only report creation times and
  the existing group representation are normalized. The first v3921
  file-pair comparison still reversed two pattern entries. v3922 visits
  repeated fast-pattern lists in engine registration order.
- target/ab3922-*.log also covers 1,517 other JSON reports, 109 pattern
  lists, 1,339 event and variable descriptions and 71 group reports.
  The file metadata, dispatch and selection checks passed 353, 24 and
  268 comparisons respectively. See target/ft3922-*.log.
- All 5,332 tests and all-target Clippy with warnings denied passed.
  The optimized executable retained all 1,503 fixed outcomes against
  v3920, passed the CLI and inventory checks and passed all 868 SV
  tests selected from the ten file and HTTP groups. See
  target/rgstage3922.log and target/sv3922-*.log.
- This checkpoint covers rule setup. Exploratory file replays under
  target/fb3921.dir still show differences in alerts and metadata.
  Discard the earlier fb3915 trial that enabled two file loggers.

### HTTP/2 upload and NFS file readiness · 2026-12-30

- Reused check_file_metadata.py captures and the held-flow transaction
  configuration. Compare complete alerts and file records in packet and
  per-flow order, plus the final transaction, IPS, detection, pseudo-packet
  and eviction counters. A preliminary script picked the first stats
  record in long runs. The committed checker uses the final one.
- target/regfb3924-file_buffers.log matched 60 runs, 514 alerts and 88
  file records across passive and inline modes with explicit and generic
  TCP headers. All 60 complete outcomes repeated three times against C.
  target/rg23check3924.log shows 1,521 retained and 42 improved over v3922.
  No existing reference was replaced. These tests depend on the host
  magic database. The 353 existing metadata comparisons passed unchanged.
- All 5,332 Cargo tests, all-target Clippy with warnings denied, CLI and
  664 selected SV tests passed. The dedicated NFS suite still records
  376 C anomaly packet numbers in its 512-record AutoFP comparison.
  See target/nf3924-nfs_delivery.log. This checkpoint excludes HTTP/2
  mixed names and magic on ranges and combined raw stream tests outside
  NFS. They remain separate runtime work.

### SMB inspection windows and content bounds · 2026-12-30

- check_file_buffers.py now covers 124 pairs with 854 alerts and 152
  file records. The 64 SMB additions matched C three times per case.
  v3927 retained 1,589 results and fixed 38 over v3924. See
  target/bc3927-file_buffers.log and target/rg23check3927.log.
  target/sb3926-*.log also covers 27 SMB comparisons with 37,379 SMB
  records and 250 event comparisons with 183,727 records.
- The first small window trial used offsets above 65,535 and exposed
  a signature loading mismatch. Absolute offset and depth are unsigned
  16-bit values. Relative values use the signed prefix and a 1 MiB
  limit. A paired analysis of 152 attempts accepted 90 identical rows.
  The permanent content tests cover 552 declarations, 260 compiled
  rules and 122 alerts. All 5,332 Cargo tests, Clippy with warnings
  denied, the CLI, analysis checks and 868 selected SV cases passed.
- target/benchsmb3927.jsonl records seven runs per build pinned to CPU
  3 in rotating order. Use smb2-async-read with the basic SMB rules
  from check_file_buffers.py, single runmode, simulated IPS. Wall time
  includes startup, replay and reading EVE. Medians were 85.57 ms for
  C, 391.11 ms for v3924 and 20.96 ms for v3927. Each accepted 3,138
  packets with 15 alerts. v3924 emitted late name alerts. v3927 matched
  the C events and counters on all seven runs. These timings describe
  this one fixture on a shared host.

### Stream matches before HTTP and FTP file inspection · 2026-12-30

- v3932 matched 256 pairs including 5,080 alerts and 648 file
  records in `target/fs3932-file_buffers.log`. Split and combined
  HTTP headers used 512, 1,448, 4,096, 5,000 and 8,192 byte deliveries.
  The tests cover requests and responses in passive and inline mode.
  FTP also distinguishes data delivery from the final empty ACK.
- The 132 added outcomes agreed across three reference runs. Compared
  with v3927 the 1,759 checks showed 1,683 retained and 76 new matches
  (`target/rg23check3932.log`). All 5,332 Cargo tests, Clippy, CLI,
  inventory, FTP upgrade, FTP probe, file dispatch, transaction buffer
  and HTTP field checks passed. The 868 passes in `target/sv3932-*.log`
  count group runs, including overlaps.
- In `target/paired3920.log`, TLS policy 126 on the firewall 157
  capture produced a second shutdown flush alert for SID 2201000
  after the flow record on C. The previous C comparison and Rust both
  had one. The identical settings and pinned builds matched in all
  36 repeats (`target/repeat3920-tls.log`). Keep the original failure
  and require complete comparisons including shutdown alerts.

### HTTP/2 file and stream conditions · 2026-12-30

- v3935 paired 384 file buffer replays with 9,733 alerts and 776
  file records. The new 128 outcomes cover HTTP/2 request and response
  DATA with combined or separate headers and with explicit or generic
  TCP selectors. A pending positive stream match now survives until
  file inspection. A final inline ACK cannot repeat an upload alert.
- The 1,887 fixed cases retained 1,787 matches and gained 100
  (`target/rg23check3935.log`). None of the 1,759 existing reference
  outcomes changed. All 5,332 Cargo tests, Clippy, the 110 HTTP/2
  field replays, the HTTP/2 memory limits and the seven focused SV
  groups passed (`target/h2c3935-http_fields.log`,
  `target/h2d3935-http2_limits.log`, `target/sv3935-*.log`).
- The extended v3932 checks also passed 1,972 HTTP depth profiles,
  268 selection pairs, 353 metadata pairs, 192 FTP negotiation
  cases and 1,430 FTP memory and line limit cases in
  `target/depth3932-*.log`. The full paired comparison at cde4a10a23
  completed successfully in `target/paired3892.log`.

### File type inspection on assembled HTTP ranges · 2026-12-30

- The new HTTP/1 and HTTP/2 cases pair both fragment orders, raw
  matches, type fast patterns and scalar hits and misses. The 480
  pairs matched 10,193 alerts and 1,064 file records. In 353 metadata
  pairs all 744 Lua callbacks matched, as did 268 file selection pairs.
  See `target/mgr3936-file_buffers.log` and `target/mg3936-*.log`.
- Three reference runs agreed on 96 added outcomes. v3936 kept
  1,919 matches and gained 64 against v3935 in `target/rg23check3936.log`.
  All 5,332 Cargo tests, Clippy, CLI and inventory passed. The six
  focused groups in `target/sv3936-*.log` passed 690 tests.
- The v3920 rerun passed all 324 TLS policies. In ENIP policy 23
  on enip_cip_example.pcap one C run timed out a 2015 flow during
  the jump to 2020. The earlier C and both Rust runs emitted four
  shutdown records. A fresh run matched all 92 ENIP policies and
  176 MQTT policies with the original comparison. See
  `target/paired3920-after-tls.log` and `target/paired3920-txfinal.log`.

### SMTP attachment inspection and passive stream windows · 2026-12-30

- The 120 new fixed cases include split message headers, multiple
  attachments on a delivery and checks with distinct text per part.
  In passive mode moving the end of the message by 3, 12 or 42 bytes
  moved the last matching split by the same amount. File data can
  require the full prefix starting at parser progress minus the
  requested inspection depth. The additional history shares the TCP
  buffer. Ordinary payload matching keeps a separate starting position.
- v3942 matched 600 file buffer pairs with 16,733 alerts and 2,476
  files. The SMTP comparisons matched 2,320 window pairs on 58
  captures, 216 MIME messages, 3,584 shutdown flows and 160
  declarations. Stream logging matched 588 pairs and 65,412,900 bytes.
  See `target/smtp3942-*.log` and `target/stream3942-*.log`.
- All 5,333 Cargo tests, Clippy, CLI, inventory and 844 tests across
  ten focused SV groups passed. The 2,103 fixed comparisons gained
  72 against v3936 and retained 2,031 with no lost matches. See
  `target/rg23check3942.log`. The previous HTTP/2 checkpoint also
  passed check_frames.py and 750 HTTP firewall policies
  (`target/h2d3935-*.log`).

### Paired HTTP file and stream inspection · 2026-12-30

v3948 compared 576 declarations with 433 accepts, 143 rejections and
matching fast patterns. The 92 replays produced 634 alerts and 128
file records. The raw match bit belongs to the individual transaction.
A response-only pattern cannot reread a pruned upload. A later file
open invalidates previous filesize inspection. The HTTP/2 file and
request body buffers share the upload cursor.

The optimized build retained 2,114 complete matches and gained 81
against v3942, including 68 fixtures previously rejected at startup.
All 2,195 matched the fixed C outcomes. Each new C outcome recurred
three times. See target/tpreg3948.jsonl, target/rg23check3948.log and
target/tpa3948-paired_http.log. The 600 older file buffer comparisons
and 10 application rule report groups passed. Eleven focused SV groups
passed 775 cases without skips. See target/sv3948-*.log.
The comparison of transactional rule reports currently checks selected patterns and IDs.
Inspection ordering in those reports needs additional work.

### SMTP client selector regression · 2026-12-30

The existing direction suite exposed a regression from 1678e355e5.
The earlier rule already passed at v3914. v3922, v3936, v3942 and v3948
rejected an explicit client selector. The reference rejects a bare
file.magic combined with flow:to_client. A file.magic:to_client
selector instead leaves packet conditions and may alert regardless
of the content. v3949 preserves that distinction and warns operators.
The older quoted diagnostic counts only as a previous rule rejection
with exit code 1, fatal loading, and the exact test.rules line.
The candidate and all reference runs must still succeed.

The 649 direction declarations, 648 file selector pairs (18,413 alerts
and 2,956 file records), and 2,320 SMTP windows on 58 captures passed.
The optimized build passed 2,243 fixed cases, 12 newly matching and
2,231 retained. It passed 89 focused SV cases. Cargo passed 5,334 tests
including 4,540 engine tests. Clippy and the 19 survey and regression
unit tests passed. See target/smtp3949-*.log, target/mpreg3949.jsonl
and target/rg23check3949.log.

### Inspection order in paired HTTP reports · 2026-12-30

The paired HTTP declaration test now compares complete analysis files.
Compare JSON records including list order and duplicate groups using
the existing report and group readers. The text reports omit their
creation time. v3952 matched C 1699232e2e on both profiles, including
433 accepted rules, 634 alerts and 128 files. The other six analysis
and fast pattern suites passed, as did the CLI and inventory checks,
5,334 Cargo tests, Clippy and 2,243 unchanged regression comparisons.
See target/tpr3952-*.log for the report runs.

### Paired HTTP across persistent connections · 2026-12-30

C 1699232e2e repeated 136 cases three times. These include four cases
where the initial implementation matched every alert but injected one
shutdown packet instead of two. Include the shutdown counters in the
fixed outcomes before taking this checkpoint. v3959 matched all 2,379
outcomes. The earlier binary matched 2,329, including all 2,243 old
cases. See target/rg23check3959.log, target/seriesh3959.jsonl and
target/ord3959.txt.

The standalone test covers 228 paired replays with 5,876 alerts and
944 files, and another 240 reply order and logger combinations. The
initial 240-case comparison differed on 16 counter pairs. All matched
after honoring the log cursor. v3959 also passed 5,334 Cargo tests,
Clippy, the CLI and inventory checks, 44 HTTP/2 SV cases, 604 HTTP/2
limit comparisons and 182 passive frame limit replays. v3958 passed
775 focused SV cases and 1,972 HTTP depth checks before the shutdown
change. TCP memory limits still apply to retained HTTP bytes. A series
of full uploads can retain all admitted request bytes when a paired
rule also inspects the raw stream. Forced fast patterns and combinations
with split request bodies need separate coverage.

### Clean archive 8bda075c2f · 2026-12-30

See engine/COMPATIBILITY.md, target/clean3952.log, target/embed3952.log
and target/release3952.log for the clean distribution and the guest
logs for service and packet delivery. The repeat survey preserved
original batch numbers, even when skipping other tests. All 55 cases
were individually screened, including four additional cases. See
target/reviewed3952.txt and target/repeat3952*.log. Keep the strict
comparison unchanged, including a single flow reason in smb2-07-frames
which recurred in older C samples.

### Paired HTTP fast patterns and split bodies · 2026-12-30

v3960 matched C on 300 paired HTTP replays, 7,746 alerts, 1,376 files
and all 240 HTTP/2 order checks. Include an explicit stream fast
pattern, method fast pattern, negated raw content and request data
with split response data. Six of the 72 newly repeated outcomes
differed on 64bb3d3177. The old 2,379 stayed identical. The complete
declarations, CLI and inventory still match. See target/se3960-paired_http.log,
target/rg23check3960.log and target/sv3960-*.log.

### HTTP frame lifetime and pass ordering · 2026-12-30

- The 505 additions in check_http_shutdown.py each agreed across three
  offline release reference runs. They include 112 action/logger checks,
  368 permutations of stream, URI and frame signatures and 25 urgent-data
  captures and rule subsets. Compare IDS, simulated IPS, both default
  settings, urgent-byte counters, TCP descriptor counts, worker injections,
  suppression and overflow. The earlier 2,451 outcomes remain frozen.
- For tcp-urgp-07-oob-exceed-limit the debug build of main reported
  631 bytes of raw and application progress with or without the request
  frame. Only the combined rule group retained a frame across the gap
  at shutdown. This was a separate inspection of counters under GDB
  with leak detection off. Only the ordinary release supplies baselines.
- Intermediate checks include 2,112 shutdown comparisons on 133 captures,
  201 segment pool checks and 2,550 delivery windows, 7,783 of 8,025
  declarations accepted with 11 report sets, 456 action-order replays,
  34 pass/logging checks and 4,640 alert queue comparisons. v3967 passed
  5,335 unit tests including 4,541 engine tests, Clippy, CLI, inventory
  and 775 selected SV cases. The full fixed comparison with v3960 passed
  2,956 cases with 203 gains and no losses. This does not establish general
  equivalence for HTTP message frames around missing data.

### Clean archive f19152c0ac · 2026-12-30

- The Linux release archive passed 5,335 bare Cargo tests and the
  native audit counted 197,321 Rust lines, 241 C and header lines and
  57 C test lines. Installation, package, client, plugin registration,
  tenant rollback and worker failure checks passed. See clean3967.log,
  release3967.log and embed3967.log in target. The diskless guest matched
  24 packets, 704 bytes, 16 alerts, two flows and four control replies
  for each systemd stage, including rollback. AF_PACKET, filter ownership,
  fanout, AF_XDP and NFQUEUE checks passed in the other guest.
- Rust passed 3,375 and skipped 96 against C 3,386 and 85, with the
  same 11 LIBNET cases paired separately. Of 1,263,910 C and 1,263,909
  Rust records, 157 cases differed strictly. After projection, 55
  differed. Both new losses matched fresh C outcomes, five of 12 for
  detection_filter-distinct-srcport and three for the passive FTP upload.
  In the two most recent sets, 19 of 55 matched a full outcome, leaving
  36 open. Keep final statistics separate. See engine/COMPATIBILITY.md.
- The first paired run in target/paired3967.log found all 13 reference
  runs on the same SIP capture accounting for the empty FTP data
  connection. Six Rust runs instead left the connection unclassified.
  Repeating those 13 SV cases on C and retaining the original Rust logs
  passed the extended comparison including 2,208 application counter sets
  in target/paired3967-sip-repeat.log. Continue with the storage checks
  in target/paired3967-after-sip.log.
- In the earlier v3942 paired run and first retry, the AutoFP hostbits
  checks disagreed at the short IP-pair timer. Four single-worker
  repetitions per binary all matched. C agreed with that result on 35
  of 36 AutoFP runs. Both v3942 and v3967 matched on all 36. The strict
  retry passed 129 declarations and 680 alerts. Preserve the failures,
  target/hosts3942-rep.log and target/host3942third-hostbits.log.

### HTTP reassembly and frame previews across missing data · 2026-12-30

- The 146 additions use three identical reference runs per case.
  Include four short gap captures and http-pipeline-files-with-gap,
  with default, 128 and 2,048 byte chunks. Test both modes, raw TCP,
  frame and combined rules, seven response limits and minima and four
  rule sets on the pipelined download. Check full EVE records, markers
  for missing bytes, TCP descriptor counts and worker delivery.
- At v3977 the fixed comparison with f19152c0ac recorded 3,042 matches,
  60 gains and no losses. All 5,336 Cargo tests, Clippy, inventory,
  CLI and 775 focused SV cases passed. target/hframe3977.log covers
  16 automatic frame replays, 1,320 rule and logging combinations,
  720 packet comparisons and 432 depth checks. Intermediate v3970
  passed 1,972 HTTP depth profiles, 192 range files, 240 HTTP/2 reply
  combinations, 201 segment checks, 2,550 TCP application windows and
  588 stream logging pairs.
- The independent large capture checks in target/st463977.jsonl
  still show differences on http-sticky-location and http-sticky-server.
  Retain those for follow-up, including the issue of raw alert
  placement on a late ACK and repeated request frames after gaps.

### HTTP frames following missing requests · 2026-12-30

- The v3989 root tests passed 5,337 cases including 4,542 engine
  tests and a new HTP gap test. Clippy with warnings denied, CLI and
  inventory passed. The HTTP SV selection passed 775 with no skips.
  The direct v3988 replay passed 2,488 HTTP frame and depth checks,
  201 segment pool and 2,550 application window checks, 260 paired
  application log checks and 2,112 shutdown comparisons.
- C 1699232e2e produced the same 267 new reference results three times
  with SV 4419875ec. No prior snapshot changed. Across all 3,369 cases
  v3989 matched all 3,231 that v3977 matched and repaired 138. See
  target/rg23check3989.log and check_http_shutdown.py. The existing whole-body gap cases caught six premature deliveries
  during development. The final implementation waits for a pending
  inspection on the correct side.
- On the complete http-sticky-location and http-sticky-server inputs,
  all six inline profiles and both passive message-only profiles agreed
  at v3988. Both passive profiles using raw TCP content on each input
  overcounted segment_from_pool by 423. The server input also differed
  in the order of an alert and a gap anomaly at shutdown. All twelve
  agreed on alert counts, packet placement and HTTP flow counts.
  These complete captures are additional comparisons. They are not
  part of the 267 isolated-connection cases. The HTTP raw group can
  keep an earlier frame preview through final logging, subject to the
  reassembly budget.

### TCP buffer reuse and deferred HTTP alerts · 2026-12-30

The two http-sticky SV captures agree on all 36 profiles with separate
or combined HTTP message and TCP rules, passive or simulated inline
inspection, and default, 128 or 2,048 byte chunks. The shutdown profile
compares linked records and order plus application, alert, decoder, IPS,
worker injection, TCP gap, urgent, pseudo, pool and cache counters.
Of 485 connections in http-sticky-location, all matched on isolated
pool acquisitions in the 128 byte inline case before the fix. The
interleaved capture took 2,467 from the pool instead of 2,465. The
responses on connections starting at packets 6269 and 6289 both filled a
leading hole before the first ACK of the data. DetectRunCleanup advances
a zero raw result to the application cursor, making the first segment
available for the next connection after close. Both sides now use 2,465.

When a TLS parser rejects a gap the C call passes a side index to a
direction flag test. Both indices trigger raw inspection on the response.
Normal completions keep their own direction. The four individual TLS
flows include 24 EVE stream traces. The HTTP timeout cases preserve
signature order between raw and frame alerts ahead of the earlier
response anomaly.

At v3995, target/rg23check3995.log shows 3,496 retained and 71 gained
against f1ae91763a. All 3,369 prior inputs and outcomes are unchanged.
Each of the 198 additions matched three runs of 1699232e2e. Use
git diff --histogram on engine/regressions.json to see just additions.
The root suite passed 5,337 tests, Clippy passed with warnings denied
and 12 selected SV runs passed 833 checks including overlapping filters.
See target/sv3995-*.log and target/tr3995-*.log for focused comparisons.

### NFS file retirement and transaction limits · 2026-12-30

In issue-9192-nfs-read-requestmap-eviction the stock rules in simulated
inline mode produced 12 alerts in C and 24 in Rust. The closed READ was
kept for peer inspection, allowing the same file rule on each subsequent
delivery. Both now emit 12. In the transaction limit variant, eviction
happens on packet 30 but the truncated 152 byte file is logged on the
next server data at 63. In the boundary capture four later limit events
on transaction 537 were absent. Count closed transactions still in the
queue, excluding request associations without transaction IDs. A pure
inline ACK no longer consumes a retained RPC prefix after file eviction.
The accepted prefix continues to count toward TCP pruning.

With the stock file-only logging configuration and passive rules, the
three captures now inject 2, 2 and 7 end-of-flow packets instead of 4, 4
and 14. With NFS transaction logging the shared log cursor still applies.
The response rule group owns the passive READ when file output is off.
The separate 492 one-way checks cover 123 NFS captures, both directions
and NFS output on and off. With default clocks 483 matched, eight
differed on flow reason and one also on nfs.pcap_cnt. Keeping flows
across the capture with the existing 40-year timers matched all 492.
See target/nfdir494001.jsonl and target/nfhold494001.jsonl. Keep the
ordinary retirement differences open.

All 240 new cases in check_nfs_delivery.eviction_cases matched three
C samples at 1699232e2e. In target/rg23check4001.log, 3,731 matches
held and 76 were gained. All prior expectations are unchanged. The root
suite passed 5,338 tests and Clippy passed with warnings denied. The
five selected SV runs passed 693 checks including 123 NFS and 49 SMB
tests. See target/sv4001-*.log. The complete paired comparison at
8bda075c2f also passed in target/paired3952.log.

### TCP pass, simultaneous open and file hashes · 2026-12-30

The 240 cases in engine/check_pass_stream.py use three C runs each.
They compare stream diagnostics, shutdown work and HTTP files for both
inspection modes, including forced hashes and raw reassembly settings.
All 3,807 older expectations stayed unchanged. The v4001 comparison
matched 3,947 cases and v4006 matched all 4,047. See target/rg23check4006.log.
The focused stream, decoder, HTTP file, gap and frame SV groups passed
604 tests. Application shutdown, 588 stream logger pairs and 408 pickup
pairs passed in target/ps4006-*.log. The staged build passed Cargo tests
and Clippy.

A pass before rule group selection can leave raw inspection pending and
file hashes enabled. Retain the corresponding stream descriptors and file
data for logging. This can increase retention, especially with unlimited
stream and file limits. The packet view still includes data on a SYN.
Only negotiated Fast Open data enters reassembly at that point.

### TCP pickup direction and rejection at close · 2026-12-30

Use engine/check_midstream_delivery.py for pickup at SYN/ACK, the first
request and the first response. Include split file starts, default and
disabled raw inspection, both EVE logger orders and both inspection modes.
The SYN/ACK supplies an inferred server window before the final ACK.
Shrink it on that ACK even if the new right edge precedes the old one.
An inline file opened before group selection retains default hashes.
This can retain response data longer on server-first midstream sessions,
subject to the configured limits. CLOSE_WAIT invalid ACK and ACK outside
the window still admit TCP header and stream-event rules, but simulated
IPS drops the packet and skips HTTP protocol alerts.

v4013 through v4015 had 110 regressions in EVE order. The queue assigned
the response packet by top-level direction alone. Frames store it in a
nested field and packet metadata uses the delivery direction. v4016
restored all 110 without editing old expectations. target/rg23check4016.log
shows 4,053 retained and 388 gains over v4006, including the 394 additions
from three C runs each. Cargo tests and strict Clippy passed. See also
target/ev4016-*.log for 622 packet-logging, 3,266 transaction-logging
and 588 stream comparisons. The earlier staged pass of 45 midstream SV
tests and 604 stream, decoder and HTTP cases is in target/sv4013-*.log.

Separate mixed HTTP logger probes combine packet variables, frame logs
and both timeout directions. Across 288 variants, v4006 matched 24,
v4016 matched 75 with no lost matches. The 213 open results include
missing packet metadata and early stream diagnostics. See
target/mix524006.jsonl and target/mix524016.jsonl.

### HTTP packet variables across loggers · 2026-12-30

At v4022 all 4,441 prior cases held. The 288 additions matched three
identical reference recordings per case. v4016 matched 75 of them.
Vary the six orders of alert, metadata and stream loggers, enable and
disable frames, and deliver the same HTTP exchange in passive and
inline modes. Retain the raw and protocol matches until captures from
that direction have been published. The loggers can share packet
variables without letting one timeout packet see values from the
other. Frame output uses the existing limit of 4,096 pending views
per worker packet. Frames flushed at the limit can lack later packet
variables. A separate 240-case control omitted individual loggers.
The 2,112 application shutdown cases, 4,620 stream action comparisons,
588 streaming outputs, unit suite and strict Clippy passed. See
target/rg23check4022.log, target/less524022.jsonl and the tx4022 and
ss4022 logs. An initial build incorrectly marked a depth-limited
CONNECT side as fully detected. The depth check restored all 72
CONNECT trace comparisons at v4021. A separate 264-case mixed action
trial improved from 43 to 127 matches, with no previous match lost.
Keep the 137 remaining differences separate from these fixtures.

### HTTP timeout decisions and anomaly order · 2026-12-30

The v4029 replay matched all 5,485 snapshots. The action matrix adds
264 cases with packet captures, 264 controls using content matches
and 216 without the protocol-only rule. dd666c3e7e matched 127, 121
and 140 respectively. A trial that split the directions only for
protocol or capture rules lost two of those 140. A response-side
pass suppressed an earlier request alert. Splitting on active TCP
inspection groups too recovered both. Packet variables survive a
silent pass but a later alert cannot count or mark the flow alerted.
An inherited IPS drop releases the segment descriptors. A passive
flow drop can hold outstanding HTTP frames until EOF, subject to
existing stream limits. See target/rg23check4029.log and the
httpPass53, noVars53 and noHdr53 trials under target.

The full dd666c3e7e run stopped on the first check_response_detection.py
profile, then continued separately from check_http_config.py. The
initial sample from 6d058fcf58 matched. At 5b753db40d and dd666c3e7e
the anomaly appeared before a same-packet alert on the server timeout.
Detector anomalies have no direction key. Use the delivery direction
when sorting them. All 12 profiles now match, six recovered. They cover
3,072 flows, 3,408 transactions, 4,336 alerts and 5,872 frames.
See target/rprobe4006-response_detection.log, the rprobe4016 and
rprobe4029 logs and target/paired4022.log. Unit tests, strict Clippy,
stream actions and application shutdown checks passed. Each new
expectation was identical on three pinned C runs. No earlier result
was replaced.

### SMB reassembly depth and raw inspection · 2026-12-30

On the Linux reference pair, replayed `filestore-filecontainer-smb`
without file storage. Fixed C results cover a TCP stream content rule
in each direction under IDS and simulated IPS for TCP/SMB limits
1 MiB/unlimited, 64 KiB/unlimited, 64 KiB/2 MiB and both unlimited.
The passive 1 MiB response tally moved from 252 to 290 and the inline
tally from 2,291 to 2,798. Eight additional no-match controls agree
on segment allocations and output. The old TCP limit had pinned the
raw cursor while the parser continued. The session now updates both.
This can increase the data available to raw rules with unlimited depth.
The separate TCP reset trace and file storage tests are outside these
16 cases. See `target/rg23check4030.log` and `target/smRaw544030.jsonl`.

### TCP reset progress in established connections · 2026-12-30

Checked the C reference and Linux Rust build with 48 established resets
in each mix of direction, preceding data, payload and acknowledgment
in passive and simulated inline modes. The 24 previously different traces
and rule results agree, as do the 24 controls. All 5,501 previous cases
remain unchanged. Four SMB replays with the stream logger now agree
through the final reset and timeout. Additional paired coverage includes
408 pickup cases, 34 counter captures, 2,112 shutdown comparisons, 4,620
stream action cases, 27 SMB transaction and 250 SMB event comparisons.
See `target/rg23stage4031.log`, `target/resets544031.jsonl` and
`target/smbT544031.jsonl`.

### Mixed HTTP and raw TCP matches at shutdown · 2026-12-30

The clean archive at 12a043aae1 passed the build, client, systemd
swap, rollback and private guest capture checks, but its stock replay
had 3,373 passes, 96 skips and two failures. The paired group stopped
at `bug-28`. Both it and `detect-pcre/detect-pcre-03` combine raw TCP
searches with a request URI. The first missing alerts appeared between
local v4026 and v4027, within d3bed1e9dc. The TCP window could remain
attached to the flow after its contents had been inspected. Reuse the
per-direction saved result before looking at this consumed window.

The 64 new HTTP comparisons include the two SV inputs in single and
AutoFP modes plus a request and response matrix with five end points,
frame logging on or off, content and PCRE, IDS and simulated IPS. This
also exposed three cases where inline HTTP inspection could not see
the current segment when a frame logger was active. Stage those bytes
before HTTP inspects the transaction. Keep alert emission queued.

Added two FTP order cases from `output-eve-ftp-data`. The dd666c3e7e
passive run placed an anomaly before its frame, starting at record 315
of 419. The explicit direction fix in d3bed1e9dc already restored this
order. Checked all 419 records and retained the inline control. The
v4037 optimized candidate matched all 5,615 comparisons including 23
new matches vs 12a043aae1. All 687 SV tests in nine focused groups
passed. Paired checks include 300 mixed HTTP replays, 240 HTTP/2 orders,
3,072 response flows, 588 stream logging comparisons and 2,112 shutdown
comparisons. Unit tests and strict Clippy passed. See
`target/rg23stage4037.log`, `target/sv4037-*.log` and `target/http4037-*.log`.

### Capture cursor and per-direction TCP traces · 2026-12-30

Linux v4040 compared one and three connections, no signatures, a raw
TCP rule on either side or both, and seven request, response or bare
TCP end points in IDS and simulated IPS. In AutoFP the worker handling
a synthetic packet has no reader cursor. Only single mode supplies
`pcap_cnt` for this shutdown trace. A group on one side leaves the other
disabled for raw inspection. Its HTTP probe can still complete on a peer
ACK. Log timeout triggers after HTTP delivery even with no rules.

All 224 new cases have three identical C runs each. The optimized replay
preserved all 5,615 older checks and corrected 174 cases. Additional
evidence includes 34 TCP counter captures, 47 reassembly traces and 2,320
SMTP windows with 291,048 records, CONNECT and HTTP frame profiles, bare
unit tests and strict Clippy. See `target/rg23stage4040.log`,
`target/trace4040-*.log` and `target/fr4040-encryption_modes.log`.

### SMB file and transaction completion at depth · 2026-12-30

On filestore-filecontainer-smb, log a truncated file when its direction
reaches the limit. Its SMB transaction can still close later. At 128 KiB
the passive write ends at 35,812 bytes and inline at 55,132 bytes. Both
match the reference. At 32 KiB the read file logs at packet 422 and the
transaction at packet 452. Response-only pipe calls at 512 and 768 KiB
no longer wait for flow timeout. Do not create extra timeout work for
a partial record already retired at depth.

The fixed set adds 152 replays with storage enabled and disabled, files,
SMB and stream output, several rule groups, passive and simulated inline
operation and finite and unlimited SMB depths. All 5,991 passed. Of the
new cases, 72 differed on 5b10d27645. The separate 27 SMB transaction,
250 SMB event and 648 file buffer comparisons passed. Engine unit tests
and strict Clippy passed.

### HTTP request progress and capture history at EOF · 2026-12-30

The clean 3b1b0fe7ee archive passed stock SV, but six alert records
across three paired cases had request_headers in place of
request_complete. A fourth stock comparison had the same field change
on http-request-line. A separate conditional PCAP check saved three
records in place of one. With the request and response delivered
separately, the request inspection no longer waited for header EOF and
PCAP history no longer observed the first alert on the response.

Recorded 32 stock derivatives, 80 header progress cases and 64 PCAP
histories after three identical reference runs. Each capture_file must
resolve inside the current output directory. Only its exact directory
prefix is excluded. All 64 include names and SHA-256 of the PCAP data.
Across these 176 tests builds 4022 and 4026 each differed on 89.
Build 4027 repaired four and lost eight header and eight PCAP cases.
The same losses persisted at f04572a410. Of its 92 differences, 76
were already present on 4022. See target/since4048.jsonl.

The 6,167 fixed comparisons, all 651 focused SV cases and the engine
unit and Clippy checks passed. The extended comparison passed after
substituting just the limit group in the otherwise unchanged v4037
evidence (target/replaced4037.log). Separate comparisons covered 632
conditional PCAP pairs with 7,021 records, 588 stream logging pairs,
300 HTTP buffer pairs and 240 HTTP/2 order cases. See
target/rg23stage4048.log and target/pcr4048-*.log.

### TLS and SSH shutdown, pass and bypass · 2026-12-30

The 128 pass and log variations of feature-5976-zero-stats-01 include
single and AutoFP, passive and simulated inline, with the TLS and stream
loggers registered independently. C advances transaction inspection
for a passed flow in detect.c even when no rule group is evaluated.
Keep that separate from a passive drop. For inline streams, cap the
pruning of diagnostic segment positions by the parser's progress in
a partial TLS record. The diagnostics retain sequence positions only.

Another 288 cases vary pass, alert and no signatures across eight TLS
and four SSH captures with default, track-only, full and bypass modes.
Confirm the bypassed packet and byte totals and keep both transition
packets in order. The prior binary could repeatedly enter the
transition after passing a flow and never apply the pending bypass.

All 6,583 fixed cases passed with 68 TLS pass, 59 TLS transition and
75 SSH transition cases repaired over da11aa9cd1. The C reference gave
three identical outcomes for each addition. See target/rg23stage4053.log.
Separate decision comparisons, conditional PCAP, engine tests and Clippy
passed. The wider protocol packet run still reports HTTP timeout alert
ordering in target/pkt4053-protocol_packets.log. This is independent of
the TLS and SSH changes. Repeat the full check after fixing the HTTP
packet path.

### HTTP packet guesses and single logger delivery · 2026-12-30

A single EVE alert logger sorted a timeout pair as one packet. With
multiple loggers the direction was already part of the sort key. A
second problem was that a batch of protocol-only matches used up the
transaction guess limit before the first alert reached EVE. Keep the
packet accounting at match time and count visible HTTP transaction
guesses as they are delivered.

On the HTTP-only optimized build, target/rg23stage4059.log has 6,689
unchanged matches and 34 fixes against ef658c98d4. No fixed outcomes
were changed. The build including the independent TLS logger changes
passed check_protocol_packets.py (256,040 ordered alerts, 20,603 guessed,
1,186 flows across 622 replays) and check_connect.py including 12 proxy
replays with 186,684 alerts and 34,558 guesses. See target/pk58-*.log.

### TLS output registrations and resumed sessions · 2026-12-30

Repeated TLS registrations previously produced a single record with
shared options. Each registration now selects its own fields and runs
the output hook on a fresh record. Alert metadata stays independent.
A bare logger skips resumed sessions. A mapping with options enables
resumption unless explicitly disabled. The final client ACK can close
both sides in passive mode. Inline inspection still needs a server EOF
to finish a resumed session.

The new 128 comparisons include selected fields, resumption, identical
and distinct options, alerts and transactions, with and without inline
inspection. Against c010258f69 all 128 changed to match C, and the
existing 6,723 remained matched (target/rg23stage4058.log). Root unit
tests and Clippy with warnings denied passed on the combined build.

### TLS frame delivery after a flow verdict · 2026-12-30

flow-worker.c clears the current application flags on a dropped flow,
but a passive ACK can still schedule the next update on the sender.
Keep the prior frame edge until that packet, including during TCP
pruning. An inline drop ends wire delivery. Check the broken ACK
diagnostic before ignoring the dropped stream, as in stream-tcp.c.

A long TLS flow filled its frame list before logging the next group.
The reference reserves three static and up to 256 dynamic slots. A
stream occupies the first one. Apply this bound to the TLS and SSH
record queues. The old TLS unit assertion counted attempted allocations.
Check the last allocated ID and the next ID after freeing the queue
instead, matching the allocation behavior in app-layer-frames.c.
Delayed frame delivery can keep TCP data longer under existing caps.

Root tests and strict Clippy passed. The 384 new fixed comparisons
cover 12 captures. target/rg23stage4065.log has 84 fixes and 7,151
unchanged matches. The paired frame and SSH transition checks are
separate from this sample.

### Pinned installation and stock survey at dfb72c04a2 · 2026-12-30

Pinned source at dfb72c04a2, C 1699232e2e, SV 4419875ec2. Bare
Cargo built all four programs and ran 5,341 tests, including 4,546
in the engine. Installation and static and shared clients passed.
See target/clean4058.log, release4058.log and embed4058.log. In the
isolated systemd guest each stage (C, Rust, rollback) delivered 24
packets, 704 bytes, 16 alerts, two flows and four control replies.
The capture guest passed AF_PACKET filtering and fanout, XDP attach
and cleanup, AF_XDP delivery over loopback and veth and NFQUEUE
replacement. See target/vm4058-{unit,capture}.log.

The stock Rust run passed 3,375 and skipped 96. Of 55 projected
differences, 17 matched whole repeated C outcomes. Keep the 38 open
cases distinct from the fixed case count. The 55-case repeat list
had SHA-256 f7099c32a55212977d2c923ab2b815e20d2e3aaffa22169c1e6249596e7302d8.
The separate survey and installed measurements, including the lower
rate on one UDP sample, are in engine/COMPATIBILITY.md.

### SSH delivery on protocol change and worker shutdown · 2026-12-30

The two NEWKEYS packets have independent alert limits. Keep alerts,
frames and traces together through each delivery. In full mode with a
frame consumer, keep accepting the opaque trailing bytes for the stream
and last record after the metadata parser has stopped. Frame storage
and segment retention can therefore increase in this mode, subject to
the frame and reassembly limits. A reset can still deliver acknowledged
data on the wire. A late ACK cannot replay that record. A FIN on its
own does not slide an empty raw window past the data edge.

Checked six SSH captures, including VXLAN, framing, protocol, raw and
packet rules, 90 profiles without detection and all three handling
modes. The 378 new comparisons had 153 fixes and no regressions in
target/rg23stage4070.log, with 7,613 cases total. Root tests and strict
Clippy passed. The earlier b90d050d3d CONNECT counter discrepancy also
reproduced on this binary and is tracked separately.

### TLS frame retirement after a peer reset · 2026-12-30

The CONNECT-frames profile on bug-2482-01 used 861 segments from the
pool and 4,300 from the cache in the C build. Rust at d2c26a3618 used
852 and 4,309. A reset could release the closed side before the worker
had a pending update. Limit release to the same update path as frame
delivery. The shared configuration in paired_profiles.py supplies the
same trace and frame settings for twelve frozen checks with detection
disabled, protocol detection rules and stream content. Each has three
identical C observations. All six passive changes restored both counts.
The six inline controls and the 7,613 existing cases stayed matched.
See target/rg23stage4072.log.

### Clean installation and stock SV at 8d98a61ecf · 2026-12-30

At 8d98a61ecf the release archive passed all 5,341 tests including
4,546 engine tests, plus the installation and client checks. See
target/{clean,embed,release}4072.log. The service swap matched the
reference and rollback across 24 packets, 16 alerts, two flows and
four control replies. The isolated guest exercised AF_PACKET socket
and XDP filters, VLANs, fanout, AF_XDP and NFQUEUE. See
target/vm4072-{unit,capture}.log. The stock SV run passed 3,375
and skipped 96, with 1,263,906 non-statistics records. Keep the 40
unmatched cases in the compatibility report. The same workload
varied across C runs even when the only change concerned counters
or the assignment of alerts to packets. No allowances were added
to the fixed comparison.

### Order the HTTP upgrade packets and track DoH2 loggers · 2026-12-30

On HTTP upgrade the first detect/log packet must finish before the
response frame or alert. Reuse the packet queue for ranked stream
and packet alerts and keep the retiring HTTP state available while
serializing their transaction guesses. Store the raw inspection
cursor through the final response trace when needed. Run the same
trace independently for both halves of subsequent flushes. Limit
the change in trace behavior to h2c and WebSocket handoffs. The
CONNECT-frames controls caught a difference when both CONNECT traces
ran before stream inspection. The broader protocol comparison also
caught a delayed WebSocket guess on an earlier iteration.

A pending SETTINGS transaction may need logging after a forced
DoH2 change. Track the DoH2 logger separately from HTTP/2 and files.
Keep the probe flag unset if the peer never ran protocol detection.
In target/rg23stage4082.log all 8,065 cases passed on the optimized
build with 411 gains against 8d98a61ecf. The new 440 include 160
DoH2 logger combinations, 132 protocol changes or controls, 120
mixed signatures and 28 packet profiles. No earlier snapshot changed.
The independent comparison matched 256,040 ordered alerts including
20,603 transaction guesses over 622 replays, 640 notification pairs
and 2,112 shutdown comparisons on 133 captures. See target/hx82-*.log.
The unit and Clippy checks passed. The extra HTTP method and header
alerts on selected upgrades remain outside this result.

### HTTP switching headers and paired DNS responses · 2026-12-30

HTTP/1 switching responses expose the status line and individual
fields before the parser retires. Aggregate header inspection requires
more progress. For DoH2, distinguish generic HTTP, explicit HTTP/2,
explicit DoH2 and protocol-neutral TCP file buffers. The request of a
paired signature can be inspected before DoH2 is identified. A paired
DNS query and HTTP status must still wait for the DNS response. The
first attempt emitted the status match too early in three inline cases
in target/rg23stage4086.log. No previous expectation changed.

The optimized combined check with the reset correction matched all
8,419 cases here including 354 new cases, with 174 gains against
0d083b437a. See target/rg23stage4088.log. The other 114 cases in
that run cover TCP resets. Independent checks in target/hh88-*.log
matched 4,192 ordered HTTP/2 alerts, 240 reply orders and logger
combinations, 49 paired rule forms with 802 alerts and 94 DNS and
DoH2 filter or startup cases.

The LDAP StartTLS TLS policy at index 314 again showed a C variation.
The previous paired4058 run and target/hr85-transaction_hooks.log used
identical rules and configuration. C logged 35 and 36 alerts including
one extra packet default at shutdown in the latter. Both had one
timeout packet. Nine Rust builds from v4058 to v4088 each logged 35.
Keep the strict comparison and retain this difference. See also
the original occurrence at 540286f7bf.

### TCP inspection on an accepted reset with zero ACK · 2026-12-30

A reset carrying a zero ACK can be accepted despite a generic invalid
ACK diagnostic. The stream state handled that distinction already.
Suppressing delivery in the driver delayed the match on previously
acknowledged bytes until a spurious extra shutdown packet. Share the
decision without accepting payload on the reset itself.

All 8,533 cases in target/rg23stage4088.log matched. Of 207 gains
against 0d083b437a, 174 cover the preceding HTTP change and 33 of
114 additional cases cover resets. No previous match was lost.
Unit tests and Clippy passed. The separate target/rr87-*.log checks
matched counters across 34 captures, 408 pickup comparisons with
103,773 alerts, 588 stream logging pairs and 2,112 shutdown cases.

### One-sided handshakes and delivery on FIN · 2026-12-30

A SYN/ACK pickup can carry its first response on the segment establishing
the one-sided session. That segment supplies the window and initial
ACK. Advance the inferred ACK on later data, leaving the window edge
untouched. Keep the first response through post-log cleanup. Reflect the
timestamp and scale negotiation in stream traces.

In stream-async-6063-srv-01, a FIN carried 86 bytes beyond the last ACK.
Passive inspection matched the raw stream and logged the file early.
Use the ACK boundary for both, and skip the raw trigger for a missing
request. Inline delivery still sees the payload on the wire.
All 8,677 comparisons passed in target/rg23stage4092.log, including
144 additional cases with 98 gains over 6cfcf36406. Unit tests and
Clippy passed. The independent checks matched 408 pickup cases with
103,773 alerts, 588 stream logger pairs, transaction and shutdown
counters across 34 captures and 2,112 shutdown comparisons. See
target/at92-*.log.

### Clean release checks at 6cfcf36406 · 2026-12-30

The clean release build and embedded examples passed, including tenant
rollback and plugin worker failure handling. See target/clean4088.log,
target/release4088.log and target/embed4088.log. In the isolated
service swap, C, Rust and C each delivered 24 packets and 16 alerts.
The packet guest verified both builds on AF_PACKET, AF_XDP and NFQUEUE.
No physical interface or production service was used.

Rust passed 3,375 stock cases with 96 skips, of which 11 were extra
LIBNET feature checks. The 55 reviewed cases passed on C and Rust
with default and single threading. The projected stock comparison
retained 38 differences after comparison with 12 or 24 complete C
runs per case. The extra C alert on TLS policy 314 did not recur in
the full transaction rerun. See target/hr88-transaction_hooks.log,
target/stock4088rust.log and the evidence in COMPATIBILITY.md.

### Scoped upgrade actions, SMB cleanup and signal settings · 2026-12-30

- ad22a3a8af compares 54 startup profiles and 83 full logging
  sequences. Inspect the live process signal masks during directory
  replay for five settings, including overrides. No fatal signal was
  raised. The Rust backtrace path still writes to standard error. See
  target/signals4103-engine_logging.log.
- 9c9e3c9d2a retains completed SMB requests until both inspection
  groups advance. Closed files keep their count without retaining
  contents. Reject a further compound request when the limit is full.
  A retransmission entirely before the last ACK can still release
  previously acknowledged raw data. Keep the gap cursor on inline
  parser failure. 152 new fixed comparisons, 49 improved over v4092.
  An intermediate change moved the CONNECT reset trace and was corrected
  before commit. See target/rg23stage4105.log, target/sm4103-smb_*.log
  and target/sc4101-*.log. The v4105 binary already included the
  packet action reset committed in 5e882fbdc3.
- The full paired run at dfb72c04a2 reached the inventory check.
  The run at 6cfcf36406 stopped at WebSocket packet pass. C counted
  seven matches, Rust six and both logged five alerts. The same
  replay matched at 8d98a61ecf and differed from 0d083b437a. Resetting
  packet actions between synthetic handoff packets restored the missing
  match. Preserve flow decisions into the carrier. Capture the TCP
  trace after each action and retain the cursor independently of the
  data awaiting a streaming logger.
- At 5e882fbdc3 the 240 handoff and 74 WebSocket batches add 314
  expectations, each repeated three times on C. No change to prior
  results. The 259 frame slots include a stream per direction and up
  to 86 three-frame messages. A full list discards new frames until
  the next delivery while logging every transaction. Passive drops can
  defer file and frame output. Retain bounded WebSocket previews in
  that case. At v4114 all 9,143 checks passed against 1699232e2e,
  including 70 handoff and 51 batch gains over v4105. Cargo passed
  5,343 tests and Clippy passed with warnings denied.
- The separate comparison matched 4,620 stream actions, 62,257
  records, 822 suppressed alerts, 588 stream logging pairs and 408
  pickup pairs. HTTP range tests included 192 files and sidecars
  and 90,112 bytes of HTTP/2 DATA. The AutoFP completion was attributed
  to different eligible packets. The single worker used packet 114
  on both builds. See target/wa4114-*.log and target/rg23stage4114.log.
- The resumed 6cfcf36406 comparison stopped at one flow reason
  in transform-base64-7296-app-8kb-1-1. An unchanged repeat passed
  201 segment checks and all 2,550 application window comparisons
  covering 1,314,784 records. The prior C samples in target/seg3732.log
  also varied on that flow. Keep both outcomes in
  target/paired4088-{after-stream,segment-repeat}.log.

### Release checks at 5e882fbdc3 and optional fingerprints · 2026-12-30

- Clean application 5e882fbdc3, Linux x86_64 and default build
  features as in COMPATIBILITY.md. All 5,343 tests in the Cargo
  inventory passed including 4,548 engine tests. All 2,834 C test
  registrations were accounted for. The installation passed migrated
  plugin and library checks. The service swap used the original unit
  and delivered 24 packets, 704 bytes, 16 alerts, two flows and four
  control replies per stage. The second isolated guest passed the
  AF_PACKET, XDP, AF_XDP and NFQUEUE checks. See target/clean4114.log,
  target/release4114.log, target/embed4114.log and target/vm4114-*.log.
- The stock comparison kept 37 differences open, including 23 with
  differing flow reasons. Each of the 59 reviewed cases passed on
  both builds at default and single threading. Four cases matched
  6cfcf36406 against the original C run and differed at 5e882fbdc3.
  All matched further complete C runs. Details in COMPATIBILITY.md.
- A Debian 13 i686 build of 5e882fbdc3 compiled, then the embedded
  repeated startup test tried to write log files under the read-only
  source mount. With only the 4597a506ee test fix, all 5,340 tests
  passed. The 32-bit build omitted the optional libunwind and libxdp
  checks. The release and tests ran in a rootless container with the
  source and toolchain mounted read-only and networking disabled.
  See target/i6864114{b,c}.log.
- At 5e882fbdc3 a minimal Cargo workspace build still reported both
  JA3 and JA4. The dependency from suricata-embed requested engine
  defaults. After 45bdf2548e only explicitly selected fingerprints
  remain, with both on by default. Checked 1699232e2e in three more
  reference builds using each combination of --disable-ja3 and
  --disable-ja4, rustc 1.101.0 and release without ASAN. Keep the
  original full reference for the fourth. See target/c4114-*-info.log.
  The four comparisons covered 100 feature lists, 1,080 declarations
  and 80 ordered TLS and QUIC replays. See target/fpaired4115-*c.log.
  The optimized default run also passed 189 inferred declarations,
  156 alerts and 49 paired rule forms over eight protocols. See
  target/tf4117-*.log. Detailed checks and startup message handling
  are in CI.md.

### SSH alert ordering and parser-dependent reports · 2026-12-30

Reference `1699232e2e`, SV `4419875ec`, x86-64 Linux. The builds with
JA3 and JA4 independently enabled and disabled agreed on 5,996 JSON
reports and 420 pattern lists. Optimized builds at `8d4b4a8693` without
either feature, with all features, with validation and with the default
features passed 5,339, 5,346, 5,346 and 5,345 tests respectively. See
`target/matrix4121-*.log` and `target/fmatrix4123-both-*.log`.

The passive ssh-frames replay used to place the SSH record after alert 14.
All 15 C repetitions placed it after alert 10. Archived Rust builds through
the TLS frame changes agreed. The first differing build added full SSH
frame retention. Keep the transaction logging boundary separate from
the last inspection of encrypted stream bytes. Three reference passes
for each new case agreed. `target/rg23stage4127.log` compared the optimized
fix against `45bdf2548e` and the saved C records. 9,193 cases retained a
match, 250 gained one, none lost one. Every previous case and digest is
unchanged. The separate transaction, frame metadata, TCP pickup, stream
logging and encryption mode comparisons passed on the optimized binary.

### Missing and optional application fields · 2026-12-30

C `1699232e2e`, SV `4419875ec`, Linux x86-64. A first survey across
175 selectors accepted 173 plain absence checks in C and 62 in Rust.
At `9bcf9b6107` the combined application analysis suite agreed on 9,766
accepted rules from 10,051 declarations across 14 sets of reports.
The paired check compared 28,429 ordered records including 23,181 alerts.
Eight replays raise the alert limit from 15 to 128. On the PostgreSQL
capture only, remove the password from the C alert for comparison and
require the redaction marker on Rust output. Keep all transaction checks.
Do not put the unredacted C field into the fixed corpus.

`target/absc4139-*.log` also covers 380 transaction buffer, 270 mixed
frame, 162 metadata and 277 SMB comparisons before a lint-only change.
The optimized checkpoint passed 5,347 unit tests and strict Clippy.
`target/rg23stage4141.log` records 9,445 matches retained, 178 gained
and none lost against the earlier SSH checkpoint. The 180 additions
leave every older expectation in place.

### Parser configuration and transport header inference · 2026-12-30

C `1699232e2e`, SV `4419875ec`, x86-64 Linux. The parser configuration
matrix includes detection-only and disabled combinations. Static analysis
agreed on the 48,052 accepted declarations and their full ordered reports,
with the creation dates parsed independently. The generic matrix accepted
3,124 of 7,065 declarations. It includes independently enabled TLS and QUIC
buffers and a header with no explicit application protocol. See
`target/fmatrix4145-both-buffer_registration.log` and
`target/gen4150-generic_buffers.log`.

The same rule with an incompatible transport header can match a positive
application literal when the local group runs a shared search of that
buffer. An isolated rule, a different list or a per-group search does
not produce that alert. The implementation indexes coverage per ruleset.
The 274 paired replays at `a2f1607dd4` matched 15,076 ordered records
including 10,138 alerts. Three C passes agreed on all additions.
`target/rg23stage4150.log` compares the optimized binary with the fixed
corpus and the previous optimized build at `4eef2842f1`. Of the 144
gains, 92 had failed to load in the older version. No existing result
changed. 5,349 unit tests and strict Clippy passed.

### DCE/RPC stubs and server-first SMB flows · 2026-12-30

C `1699232e2e`, SV `4419875ec`, x86-64 Linux, release reference
without sanitizers. At `e3b12d385e`, `engine/check_rpc_buffers.py`
compared 16 captures in passive and inline modes. Another 56 checks
used the independent server-first flow in `smb2-named-pipe-unicode`.
They retain the reply alone or the reply and reset, with four rule
sets and seven stream and detector configurations. Together the 88
replays matched 9,328 ordered records including 7,797 alerts. See
`target/rpc4159-rpc_buffers.log`.

Three C runs agreed on each new case. All 9,897 previous expectations
are unchanged. The optimized comparison with `a2f1607dd4` retained
9,918 matches, gained 31 stub and 36 server-first results and lost none.
See `target/gold4159.log` and `target/rg23stage4159.log`. All 5,349
unit tests and strict Clippy passed. The same optimized CLI passed the
49 SMB, 15 reset and 51 DCE/RPC Suricata-Verify cases without skips.
See `target/sv4159-{smb,reset,dcerpc}.log`.
