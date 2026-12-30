# Suricata Rust rewrite

Deliver the [drop-in replacement defined in GOAL.md](GOAL.md). Preserve the
behavior operators, rule authors and downstream tools rely on. Use
`suricata/main` as the implementation reference and `verify/master` as the
integration test reference. This is a development build with limited coverage.

## Start here for a handoff

**Current focus — Phase 5 through Phase 7.** Use the full-record survey
audit to close gaps in flow, transaction and logging behavior. Exercise
the same changes under memory pressure and in live, embedded and installed
deployments. Keep the independent ICMP baseline and paired SV checks.
See the [compatibility report](engine/COMPATIBILITY.md) for release
evidence, reproduction commands, performance and rollback.

| Item | Last checked 2026-12-30 |
| --- | --- |
| Worktree | `~/oisf/dev/suricata/rust-rewrite` on `rust-rewrite/v1` |
| Base and reference source | `1699232e2e` |
| Reference binary | `target/reference-release-1699232e2e/src/suricata` reports `1699232e2e` |
| Suricata-Verify (SV) | `../../verify/master` at `4419875ec` |
| Working state | Offline and live sources, rules, BitTorrent DHT, DCE/RPC, DHCP, DNS, DNP3, EtherNet/IP, LDAP, Modbus, NFS, PostgreSQL, Kerberos, QUIC, RDP, RFB, FTP, TFTP, HTTP/1 and /2, IMAP, IKE, MQTT, NTP, POP3, SNMP, SMB, SMTP, SIP, Telnet, TLS, SSH, WebSocket, Lua, firewall simulation, Unix control and migrated integration examples implemented locally. The root Cargo files and `engine/` are tracked from 39e7e7d661. Preserve any newer changes in the working tree. |
| Last result | Archive 5e882fbdc3 passed 5,343 Cargo tests, installation, migrated clients, systemd swap and rollback, guest packet checks and 9,143 fixed comparisons. Rust passed 3,375 stock tests with 96 skips. Of 160 strict differences, 59 remained after projection and 22 matched a complete C repeat. See engine/COMPATIBILITY.md and engine/ACCEPTANCE.md. |
| Known gap | Production compatibility remains open. Use engine/ACCEPTANCE.md for field-level differences, target coverage and live test limits. |
| Survey totals | The C release passed 3,386 and skipped 85. Rust passed 3,375 and skipped 96. Historical references to 3,375 C passes refer to the shared set. The paired group tests the 11 offline LIBNET cases separately on both builds. |

Before changing code, check `git status -sb` and read the
[implementation notes](engine/README.md). Transfer any uncommitted work as well as the local branch for a handoff
to another machine. Local v-numbers identify comparison snapshots.

## Architecture decisions

- Target roughly 99% Rust. Rust owns `main`, clap parsing, configuration,
  lifecycle, packet and flow state, detection, transactions, output and shutdown.
  Build from the root Cargo package. Use a separate checkout of main for
  the C reference. Do not carry a second engine in this worktree.
- Prefer safe Rust. Keep `#![forbid(unsafe_code)]` in the application. Extract
  reusable Rust logic from `rust/src/` behind native Rust interfaces. Remove
  dependencies on C globals, opaque pointers and registration callbacks as
  each component moves over.
- Consider a small C library only for a demonstrated platform need such as
  AF_PACKET. Isolate FFI in an adapter crate. Rust calls into the library and
  retains control of scheduling and buffer lifetimes. Prefer pull or batch APIs.
  Document any necessary callback, ownership transfer, error contract, cleanup
  and portability constraints. See engine/INTEGRATIONS.md for the isolated C embedding and plugin boundaries.
- Keep offline replay deterministic. Share packet processing between offline
  and live sources. Borrow capture bytes for the duration of processing and
  explicitly account for any data retained by flows, streams or transactions.
- Make unsupported behavior visible. Reject unsupported rule conditions.
  Track settings that parse but have no effect. Preserve the flat Suricata
  CLI, YAML precedence, rule syntax, EVE schema and exit status as each
  feature gains coverage.

## Phases and exit criteria

Each phase contains independently testable changes. Extend CLI, configuration,
counters and output alongside each feature. The order below is a proposed
implementation sequence. Record changes in the handoff section.

### Phase 0 — Rust executable and offline ICMPv4 · complete for this subset

- [x] Build and run from Cargo with clap and a minimal YAML configuration.
- [x] Read classic Ethernet PCAP, decode unfragmented IPv4 ICMP, evaluate
  selected rules, track conversations and emit EVE alert, flow and stats.
- [x] Run the same seven unmodified SV cases against both executables.

The current limits are listed in [engine/README.md](engine/README.md).
The original ICMP subset is still the ordered comparison baseline.

### Phase 1 — Separate processing from output and strengthen comparisons · complete

1. [x] Move the replay loop, counters and EOF handling from `eve::run` into
   a Rust driver called by `engine/main.rs`. Keep `pcap::Capture` as the
   source and let the writer accept alert, flow and stats data. Use an
   in-memory sink to test event order, EOF and write-error propagation.
2. [x] In `engine/compare.py`, compare the complete set of expected test
   outputs on both sides. Map each run's flow IDs to stable local IDs so
   incorrect alert-to-flow associations are visible. Add tests for missing
   records, incorrect associations and captures without alerts.
3. [x] Compare the deterministic stats counters implemented by both builds.
   Document exclusions such as uptime. Record binary versions and test
   revisions with results. Rebuild or separately provision a reference at
   the source revision before attributing differences to the port.

**Exit** — The driver runs without JSON serialization in unit tests. The
existing seven cases still pass with schema validation. The comparator catches
a deliberately mismatched counter or association in its own test fixtures.

### Phase 2 — Packet decoding and bounded flow state · initial subset verified

- [x] Separate link, network and transport decoding. Start with Ethernet,
  VLAN, IPv4, IPv6, UDP and TCP. Extend capture formats and link types in
  response to the SV inventory. Track decoder events and checksum policies.
- [x] Generalize `engine/flow.rs` for bidirectional keys, direction, protocol
  state and counters. Use capture timestamps for offline expiry. Implement
  memory limits, eviction, timeout and shutdown reporting.
- [x] Add fragment handling, tunnel context and ICMP error correlation with
  existing transport flows. Consult main's `src/flow-hash.c`, `src/flow-manager.c`
  and the matching decoders. Include SV's `icmpv4-error-embedded-addr` and
  `icmpv4-error-embedded-ihl` when the TCP path is ready.

**Exit** — Replay mixed traffic and check direction, byte and packet counts,
decoder events, expiry and flow end reasons. Demonstrate bounded state under
a small configured limit and preserve the ICMP baseline.

The tested subset covers the mixed replay, two-slot budget, VLAN, quoted
transport and fragment cases. See engine/README.md for limits. Keep checksum
auto mode, overlap policies, extra tunnels and precise TCP states open.

### Phase 3 — Command line, configuration and packet detection · in progress

- [x] Inventory all reference command-line forms and YAML settings. Add
  comparisons for unchanged service commands, effective configuration,
  runtime effects, failures and exit codes. Track coverage as features land.
  See engine/check_arguments.py, engine/config-coverage.tsv and
  engine/check_settings.py. The inventory covers the compiled option table
  and every active node of the stock reference YAML. Remaining feature
  gaps and commented settings still require runtime checks.

- [x] Implement typed configuration, includes, variables, defaults, overrides,
  rule-file selection, validation and diagnostics. Test `-T`, `--dump-config`,
  `-s`, `-S` and `--set` against the reference.
- [x] Separate rule parsing, validation, compilation and evaluation. Cover
  protocol, address and port groups, direction, actions, metadata, packet
  fields, payload content, modifiers, flow state and thresholds.
- [x] Reuse suitable logic from `rust/src/detect/`. Compare optimized
  matching against a simple evaluator before enabling prefilters.

**Exit** — Selected positive and negative rule suites agree on load errors,
matched signatures, alert counts, actions and ordering. Unsupported keywords
cannot silently broaden a rule.

### Phase 4 — Streams and application transactions · in progress

- [x] Add TCP session state, sequence tracking, reassembly, gaps, overlap
  policies, midstream handling, depth limits, timeouts and EOF delivery.
- [x] Define Rust protocol detection, parser progress, transaction ownership,
  inspection buffers and logging. Start with DNS over UDP, then DNS over TCP
  to exercise framing and reuse the same transaction logic.
- [x] Deliver HTTP and TLS as subsequent end-to-end ports. Include stream
  rules, transaction events, file tracking and extraction where applicable.

The implementation covers these paths in the paired suites. Continue
testing protocol limits, overlap policies and delivery beyond the SV
inventory. engine/README.md records individual bounds and missing modes.

**Exit** — Compare reassembled data, parser progress, transaction IDs, alerts,
protocol EVE fields and cleanup on completion, gaps, timeout and shutdown.

### Phase 5 — Protocol, rule, output and integration coverage · in progress

- [x] Map C plugin and embedding capabilities to replacement interfaces.
  Port examples from `examples/plugins/` and `examples/lib/`, run them
  against the Rust engine and document migration and rebuild requirements.

- [x] Maintain a feature inventory against the reference build and SV.
  See [feature-coverage.tsv](engine/feature-coverage.tsv) for 36 parsers,
  20 other feature groups, source pointers, dependencies, case lists and
  focused checks. The paired inventory validates the protocol set and
  the pointers. The review column tracks further parity work.
- [ ] For each parser, identify reusable Rust code and C dependencies.
  Port registration, state, inspection and logging together. Add protocol
  events and relevant stats to the comparator. Reuse and native dependencies
  are mapped. The registration, counter and full-record checks now cover
  these paths. Keep open until parser and output differences are resolved.
- [x] Run the complete offline SV suite periodically. Classify failures,
  skips, optional dependencies and intentional differences by subsystem.

**Exit** — Every offline test has a recorded disposition. Supported features
pass their applicable suites. Every outstanding gap has a reproduction and
a follow-up or a documented scope decision.

### Phase 6 — Workers, live capture and operational controls · in progress

- [x] Add worker ownership, flow affinity, bounded queues, backpressure,
  counter aggregation, signal handling, draining and rule reload.
- [x] Add live capture behind the source interface. Evaluate a Rust AF_PACKET
  implementation first. Record the reason for any native shim.
- [x] Restore control socket operations, logging, privilege handling,
  run modes and inline verdicts. Exercise IPS in an isolated test setup.

**Exit** — Run applicable live, socket and IPS tests. Compare single-worker
and multi-worker results by flow. Verify shutdown, reload, packet accounting,
resource cleanup and verdict behavior.

### Phase 7 — Release readiness · in progress

- [x] Verify that bare `cargo build` produces every release executable with
  release-grade optimization. Check the artifact list and compiler settings.
- [x] Verify that bare `cargo test` runs the complete unit suite across all
  components. Reconcile the test inventory with the legacy suites.
- [x] Remove Autoconf and the remaining Autotools machinery. Verified
  clean builds, tests, installation and packaging without a configured
  tree in target/source.eFu7hPAz and target/release._psq9tns. Historical
  inputs stay outside the source archive.
- [ ] Run the [drop-in acceptance test](GOAL.md#acceptance-test). Check full
  CLI and YAML coverage, unchanged deployment files, downstream consumers
  and migrated C integrations.

- [ ] Compare release builds on the same host, configuration, rules and
  captures. Record throughput, latency, peak memory, startup and packet loss.
  Agree on acceptable differences before declaring readiness.
- [ ] Validate supported targets, feature combinations, installation paths,
  configuration upgrades, service integration and operator documentation.
- [x] Audit native dependencies, unsafe boundaries and references to
  the old engine. The [Linux release audit](engine/NATIVE.md) checks
  resolved inputs, native sources, shared libraries and exported symbols
  in the clean source build. Verify each additional platform separately.

**Exit** — Publish a reproducible compatibility and performance report for
the intended release scope, including limitations, C exceptions and rollback
steps. The production binary must run independently of the legacy engine.

## Reproduce the baseline

These commands describe the current prototype. The helper currently uses
`target/debug/suricata`. Update it when changing the Cargo build layout.
The release manifest and test registration inventory are checked on the
clean build. A complete operator compatibility audit remains open.

Run from the rewrite worktree. The helper stages the Rust binary, YAML and
four source probes for SV below `target/`. Use the separate reference
checkout below. Its build artifacts are disposable.

```sh
git status -sb
git rev-parse --short HEAD
git -C ../main rev-parse --short HEAD
git -C ../../verify/master rev-parse --short HEAD
export SURICATA_REFERENCE=target/reference-release-1699232e2e
"$SURICATA_REFERENCE/src/suricata" -V
cargo test --locked
python3 -B -m unittest discover -s engine
cargo clippy --locked --all-targets -- -D warnings
engine/verify.sh
engine/verify.sh --compare -j 4
engine/check_build.sh
```

Use the release reference for this run. The separate debug reference
stopped with an AddressSanitizer heap-use-after-free in the conditional
PCAP logger no-alert case. Its stderr is under
`target/compare.NNL366PR/pcap-log-reference/output-pcap-log-conditional-noalert/output/`.
Do not count a release comparison as a passing sanitizer check.
Check the runner output for skipped tests or disabled schema validation.
Inspect paired output under `target/compare.*/{reference,rust}/`. The last
complete comparison used `~/scratch/p3642.cdPdtV/s/r/target/compare.MViapxnW/`.
See `target/paired3642.log`. Build outputs and
comparison directories are disposable and may have been cleaned. See [engine/README.md](engine/README.md) for
the case lists and comparison rules.

### 2026-12-30 · DCE/RPC stubs and server-first SMB flows

At `e3b12d385e` an empty DCE/RPC stub is available for inspection.
An SMB transaction without RPC bytes has a missing field. A passive
SMB reply followed by a reset can identify a flow during EOF processing.
The 88 added comparisons cover both paths, including detection-only
operation. Against `a2f1607dd4`, 9,918 matches held and 67 were gained.
All 9,985 fixed cases passed. Numeric rule conditions in engine analysis
reports remain a separate follow-up.

### 2026-12-30 · Parser configuration and transport header inference

At `4eef2842f1` rule compilation uses registered parsers to select
transforms and fast patterns. Header reachability through a carrier does
not imply every keyword is enabled. All 52,528 declarations agreed in
67 configurations. `117163f74f` adds generic application inference.
`a2f1607dd4` shares eligible pattern searches by list, direction and
server port. The 9,897 fixed comparisons retained 9,753 matches, gained
144 and lost none. The 274 additions cover both generic headers and
the effect of another group searching the same buffer.

### 2026-12-30 · Missing and optional application fields

Checkpoint `9bcf9b6107` extends `absent` and `absent:or_else` to
application inspection lists. Match a missing field at the protocol's
inspection point. An available field whose content fails a test stays
available. This includes transformed lists and repeated fields.

The two builds agreed on all 184 replays across 44 captures. 180 cases
joined the fixed corpus after three stable C passes. All 9,623 passed,
including all earlier 9,443 cases. PostgreSQL remains a separate paired
check because of password redaction. File transfer and generic transport
rules need additional coverage.

### 2026-12-30 · SSH alert ordering and parser-dependent reports

- `f0b06ac2b9`, `8d4b4a8693`, `37bea50ac3` check validation in
  optimized builds, fingerprint-dependent pattern IDs and dynamic hook
  registration for disabled and detection-only parsers. The report tests
  cover 36 parser configurations. Runtime support still needs separate
  checks for each combination.
- `f15b7a5b3f` fixes a regression first observed with `d2c26a3618`.
  In passive mode the SSH transaction can be logged before later stream
  matches. Verify that boundary with mixed transaction and raw rules.
  9,443 fixed comparisons pass, including 300 added here.

### 2026-12-30 · Release checks at 5e882fbdc3 and optional fingerprints

- The clean release passed 5,343 Cargo tests, static and shared
  clients, plugins, a systemd swap and rollback and packet delivery
  in diskless Linux guests. 3,375 stock tests passed and 96 skipped.
  Of 59 projected differences, 22 matched a complete C repeat.
- 4597a506ee directs embedded test logs to the temporary filesystem.
  Debian 13 i686 passed 5,340 tests with read-only source.
- 45bdf2548e fixes Cargo feature unification in the embedded library,
  build labels, feature registration, rule loading and TLS output.
  Check optional fingerprints and debug settings in the Linux matrix.

### 2026-12-30 · Scoped upgrade actions, SMB cleanup and signal settings

- ad22a3a8af checks installed signal dispositions under five logging
  configurations. 9c9e3c9d2a keeps closed SMB requests and file counts
  until peer inspection and fixes raw progress at a rejected retransmit.
- 5e882fbdc3 separates request, response and carrier actions on HTTP
  upgrades, including a packet-pass regression from 0d083b437a. Preserve
  the raw cursor after a flow decision and cap pending WebSocket frames
  separately from transactions. All 9,143 fixed records passed, 121
  improved compared with v4105. The 8,829 earlier cases are unchanged.
- The full paired pass at dfb72c04a2 finished. At 6cfcf36406 the stream
  action comparison stopped at WebSocket. A flow reason in the resumed
  segment suite also differed once. The full segment group passed on
  repeat. See engine/ACCEPTANCE.md.

### 2026-12-30 · Clean release checks at 6cfcf36406

- The 6cfcf36406 archive passed all 5,341 unit and doc tests, the
  installed CLI, clients, plugins and systemd swap, and packet guests.
- Of 153 strict stock differences, 55 remained after projection. Of
  these, 17 matched entire C runs. Retain the remaining 38, including
  smb2-07, in the comparison. See engine/COMPATIBILITY.md.

### 2026-12-30 · One-sided handshakes and delivery on FIN

- Advance the ACK of a one-sided established sender while preserving
  the peer window. Keep passive FIN payload until acknowledged or at EOF.
- All 8,677 fixed comparisons matched, 98 gained against 6cfcf36406.
  See target/rg23stage4092.log and target/at92-*.log. The next low-limit
  SMB comparisons include paired file completion and passive inspection.

### 2026-12-30 · TCP inspection on an accepted reset with zero ACK

- Use the same ACK validity decision for TCP state and inspection. A
  generic diagnostic alone does not reject a reset with a zero ACK.
- All 8,533 fixed cases passed in target/rg23stage4088.log. Added 114
  reset cases, with 33 gains. Continue one-sided TCP trace comparisons
  with engine/check_tcp_pickup.py and engine/check_stream_logging.py.

### 2026-12-30 · HTTP switching headers and paired DNS responses

- Scope aggregate response headers to complete HTTP/1 header blocks.
  Preserve protocol-neutral file.data and pending pairs across a DoH2
  switch. A paired DNS condition waits for the DNS response.
- Added 354 stable comparisons. The combined optimized run with the TCP
  reset change matched all 8,419 cases here, including 174 gains over
  0d083b437a. See target/rg23stage4088.log and target/hh88-*.log.

### 2026-12-30 · Order the HTTP upgrade packets and track DoH2 loggers

- Keep packet, stream, frame and transaction loggers together during
  h2c and WebSocket upgrades. Retain each HTTP transaction through the
  corresponding packet and apply metadata limits in rule order.
- Account for the DoH2 transaction logger independently of HTTP/2.
  Record a skipped peer probe when a request forces the switch.
- All 8,065 fixed cases passed, including 440 new cases. Compared to
  8d98a61ecf there were 411 gains and no losses. HTTP rule selection
  after the protocol change is a separate follow-up.

### 2026-12-30 · Clean installation and stock SV at 8d98a61ecf

- The clean archive passed bare Cargo, package, plugin, embedding and
  isolated guest checks. Stock SV passed 3,375 cases and skipped 96.
  The 59 projected differences include 19 complete C repeat matches.
  Of the 40 open cases, 28 differ in flow end reason. See the
  [Linux comparison](engine/COMPATIBILITY.md) for the new cases.

### 2026-12-30 · TLS frame retirement after a peer reset

- Keep the frame window pinned until the worker has a parser update
  or a queued passive delivery. This restores nine TCP pool allocations
  in the proxy replay that changed in b90d050d3d.
- All 7,625 fixed cases passed. The six passive profiles improved over
  d2c26a3618 and their six inline controls stayed equal.

### 2026-12-30 · SSH delivery on protocol change and worker shutdown

- Complete each NEWKEYS delivery before starting the next direction.
  Full mode frame consumers can retain a pending record after NEWKEYS.
  A request timeout can retire the transaction before the response trace.
  Do not advance an empty raw stream over a FIN.
- The optimized SSH candidate matched all 7,613 fixed cases with 153
  gains against b90d050d3d. A separate CONNECT-frames replay exposed a
  TLS descriptor count regression present since b90d050d3d.

### 2026-12-30 · Pinned installation and stock survey at dfb72c04a2

- Clean Cargo archive, installation, migrated plugins and clients,
  service swap, live guest checks and stock SV passed. The stock
  comparison had 155 strict and 55 projected differences. Of those
  55, 17 matched full reference samples and 38 remain open.
- All 10 offline benchmark sets had zero drops. Repeat the 10,000-flow
  UDP check before drawing throughput conclusions. At one rule the
  seven-sample run was 2.9% slower and the 31-sample run 0.8% faster.
  See engine/COMPATIBILITY.md for the sample sizes and caveats.

### 2026-12-30 · TLS frame delivery after a flow verdict

- Carry the scheduled TLS update across passive drops, holding the last
  frame edge until delivery. A reset can retire a frame while the parser
  still has a partial record. Do not add inline frames after a drop.
- Match the 259-slot frame list including its optional stream slot.
  Check the broken ACK flag before short-circuiting an inline drop.
  On the optimized candidate 7,235 fixed comparisons passed including
  84 repairs against dfb72c04a2.

### 2026-12-30 · TLS output registrations and resumed sessions

- Keep every TLS logger and its selection in numeric configuration order.
  Match the bare type and options mapping defaults independently. Wait
  for the server EOF on an inline resumed connection.
- The 6,851 fixed comparisons passed. All 128 additional registrations
  expose changes against c010258f69. Stream trace checks with frame
  output and drop rules are separate work.

### 2026-12-30 · HTTP packet guesses and single logger delivery

- Restore timeout packet order for a sole alert logger. Count queued HTTP
  protocol alerts toward the transaction guess limit at delivery, after
  action filtering and before rendering each individual alert.
- All 6,723 fixed cases passed, including 34 repairs over ef658c98d4.
  The additional 140 cases cross two captures, five logger lists, two
  inspection modes and seven settings. The paired protocol and CONNECT
  replays also passed on the combined candidate.

### 2026-12-30 · TLS and SSH shutdown, pass and bypass

- Keep both selected TCP signature groups at TLS close. Advance the
  sender's inspection after a pass, including a fatal alert before TCP
  close. Apply pending TLS and SSH bypass once, even on passed flows.
  Keep the stream trace with its own direction's packet loggers.
- All 6,583 fixed cases passed. Of the 416 new cases, 202 differed on
  da11aa9cd1. The v4053 decision and conditional PCAP checks passed.
  Protocol packet testing independently found an HTTP alert ordering
  and transaction guess limit regression. Keep that check open.

### 2026-12-30 · HTTP request progress and capture history at EOF

- Before inspecting the request at passive EOF, close any pending HTTP
  headers. Preserve the inline raw trigger for both timeout traces.
  When the first alert occurs on the response timeout, omit the earlier
  request timeout and its retired segments from conditional PCAP output.
- Extend the fixed set by 176. Builds 4022 and 4026 passed 87 of those.
  Build 4027 lost 16 and gained four. The new candidate passed all 6,167
  fixed cases, including the 92 that differed on f04572a410.

### 2026-12-30 · SMB file and transaction completion at depth

- Separate directional file closure, transaction logging and final TCP
  delivery. A disabled file store no longer extends SMB inspection on a
  matching rule. Complete outstanding pipe transactions when no further
  peer data can arrive.
- The 152 new cases retained their C results on three runs. All 5,991
  fixed comparisons passed, with 72 gains over 5b10d27645. The SMB event,
  transaction and file buffer comparisons also passed.

### 2026-12-30 · Capture cursor and per-direction TCP traces

AutoFP shutdown packets now omit the reader's capture cursor. TCP traces
report raw inspection and protocol detection separately for each group,
and wait for HTTP to deliver each timeout direction. The 224 new cases
improved by 174. All 5,839 fixed comparisons passed on the optimized build.

### 2026-12-30 · Mixed HTTP and raw TCP matches at shutdown

Restored the two mixed-content alerts in `bug-28` and the PCRE alert
in `detect-pcre-03` lost in d3bed1e9dc. Retain the result of the final
raw search when HTTP still owns the peer. Inline content also needs
the arriving bytes before a frame logger emits its records. All 5,615
fixed comparisons passed. 23 of the 66 added cases improved. The paired
FTP frame ordering failure seen at dd666c3e7e is also covered.

### 2026-12-30 · TCP reset progress in established connections

Track sequence progress on an accepted reset and its acknowledgment.
The server side counts one extra position, matching the reference TCP
trace and `stream_size`. No synthetic byte goes to a parser. All 5,549
fixed cases pass. This corrects 24 of the 48 added reset cases.

### 2026-12-30 · SMB reassembly depth and raw inspection

The SMB parser now adjusts raw TCP inspection to its session depth. On
the large file-container replay this restores 38 passive and 507 inline
response matches with the default TCP limit. With unlimited SMB depth,
raw inspection can see and hold more data within the TCP memory budget.
All 5,501 fixed comparisons pass. Ten of the 16 new cases improved.

### 2026-12-30 · HTTP timeout decisions and anomaly order

v4029 passes 5,485 fixed comparisons. It keeps all 4,729 earlier
results and gains 362 of 756 additions over dd666c3e7e. Complete the
request decision before inspecting the response. Keep packet variables
on the deciding packet, and preserve outstanding raw inspection triggers
after a flow pass. Fixed a detector anomaly ordering regression from
5b753db40d in six passive HTTP response configurations.

### 2026-12-30 · HTTP packet variables across loggers

v4022 matches all 4,729 fixed cases. Added 288 comparisons of alert,
metadata, frame and TCP stream output during an incomplete exchange and
after both ACKs. Restored the depth limit on the detection-completed
trace flag after a CONNECT comparison caught an earlier trial setting
it too soon. Keep mixed pass and drop actions on the follow-up list.

### 2026-12-30 · TCP pickup direction and rejection at close

v4016 matches all 4,441 fixed cases. All 4,047 old expectations
are intact. The 394 new cases gained 388 over v4006. Preserve midstream
window ownership, response-first file hashing, CLOSE_WAIT stream error
verdicts and per-packet EVE logger order. See engine/ACCEPTANCE.md.

### 2026-12-30 · TCP pass, simultaneous open and file hashes

v4006 passes 4,047 fixed cases, including 240 new pass cases with 100
gains over v4001. Preserve raw and file flags for a peer direction whose
rule group was skipped. Keep uninspected segments through logging under
the configured stream limits. Ignore SYN data without Fast Open and keep
the first window on simultaneous opens. See engine/ACCEPTANCE.md.

### 2026-12-30 · NFS file retirement and transaction limits

- Keep completed transactions in the limit until cleanup. Logging a
  truncated READ waits for response delivery while the limit event
  stays on the request. Do not inspect the same released file again.
- Use the response rule group to retire a passive READ. File output
  alone does not pin the NFS transaction cursor. At v4001 all 3,807
  fixed profiles passed with 76 gains over 627d2e49db. The stock NFS
  run passed all 123 tests.

### 2026-12-30 · TCP buffer reuse and deferred HTTP alerts

- When inline reassembly fills a hole before the first ACK, use the
  parser cursor for a zero raw result. Retire both probes after parser
  failure and preserve the reference response trigger on TLS gap errors.
- Compare HTTP raw and frame alert order when timeout releases a pending
  gap. All 3,567 fixed cases passed at v3995, with 71 gains in 198
  additions. The 36 full-capture comparisons include small chunks and
  both directions of TCP shutdown.

### 2026-12-30 · HTTP frames following missing requests

- Preserve wire offsets for the initial hole and count missing bytes
  once in the next declared frame. Use the acknowledged TCP blocks,
  peer updates and the outstanding raw window for alerts and previews.
- The v3989 comparison fixes 138 outcomes relative to v3977. All 3,369
  fixed cases pass. The 267 new cases select thirteen connections from
  http-sticky-location. The two full captures agree on alert placement
  but still differ in passive TCP segment reuse and one shutdown order.
  See engine/ACCEPTANCE.md for the distinction.

### 2026-12-30 · HTTP reassembly and frame previews across missing data

- v3977 adds 146 fixed C outcomes and preserves all 2,956 prior cases.
  All 3,102 passed, with 60 gains over v3967. Preserve HTTP inspection
  history separately from the file cursor. Use retained TCP regions to
  report previews and completion and keep a completed frame across a
  gap until pruning reaches its end.
- Two larger captures, http-sticky-location and http-sticky-server,
  still have timing, repeated alert and TCP descriptor differences under
  additional combinations of HTTP/1 message and raw signatures.

### 2026-12-30 · Clean archive f19152c0ac

- At v3967 the installed service and isolated capture checks passed.
  The held C comparison has 157 strict and 55 projected differences
  across the 3,375 shared SV passes. Both lost matches since v3952
  matched complete new C replays. Of the 55 cases, 36 remain open.
- Keep the original mixed SIP and AutoFP hostbits results alongside
  the separate C repeats. Do not remove those cases from comparisons.

### 2026-12-30 · HTTP frame lifetime and pass ordering

- v3967 checks 2,956 fixed cases. Compared with v3960, 2,753 stayed
  equal and 203 newly covered outcomes now match. All 2,451 original
  expectations are unchanged. Cargo passed 5,335 tests and Clippy,
  the CLI and inventory passed. The 11 focused groups passed 775 SV tests.
- Preserve the inspection cursors and the logger dependency at a passive
  drop, the uninspected raw edge on a pass and retained HTTP frames across
  a TCP gap. Count only the first accepted pass and suppression decisions
  reached before it. Check full report output for HTTP frame buffers.
- Additional HTTP gap runs with simultaneous raw and frame rules show
  differences in repeated alerts, packet timing and frame previews.
  Keep those separate from the fixed urgent-data matrix.

### 2026-12-30 · Paired HTTP fast patterns and split bodies

- Gate a forced raw fast pattern on the new chunk. Retry paired response
  headers by their own inspection phase. Retire a closed HTTP/2 file
  before a later request prefilter can start a new match on it.
- v3960 passed 2,451 fixed cases including all 2,379 previous outcomes,
  775 focused SV cases, 5,334 Cargo tests and Clippy.

### 2026-12-30 · Clean archive 8bda075c2f

- v3952 passed clean Cargo, installation, client migration, systemd
  and guest capture checks. All 3,375 shared SV cases passed. Of 160
  strict differences, 55 remained after projection and 17 matched C
  in the last two sets of repeats. Retain 38 open cases.

### 2026-12-30 · Paired HTTP across persistent connections

- Keep the HTTP/1 file inspection window separate from raw packet and
  stream searches. A regular upload can leave the full request prefix
  available until the next partial request resets the inspection depth.
- Keep an inline HTTP/2 request eligible for a peer update. Account for
  a transaction logger that finished a later stream out of order.
- v3959 matched all 2,379 fixed checks. Of the 136 new cases, 50 differed
  at v3952. No existing reference result changed.

### 2026-12-30 · Inspection order in paired HTTP reports

- Order paired request and response buffers using inspection progress,
  put the selected fast pattern first and count shared file patterns by
  direction. Include generic TCP declarations in the same comparison.
- v3952 matched all five analysis reports for 433 accepted of 576 rules,
  92 paired HTTP replays and all 2,243 fixed outcomes.

### 2026-12-30 · SMTP client selector regression

- v3949 restores SMTP file.magic:to_client packet matching from
  before 1678e355e5. A bare selector with flow:to_client still fails.
  Added 48 fixed cases. The optimized candidate retained 2,231 outcomes
  and fixed 12. No earlier expectation changed. Both sets of direction
  declarations passed, including the original regression test.

### 2026-12-30 · Paired HTTP file and stream inspection

- v3948 selects the same fast pattern as C in 433 accepted HTTP
  transaction declarations. The 92 new comparisons cover HTTP/1 and
  HTTP/2 streams, request and reply files and parser inspection order.
  All 2,195 fixed checks passed. The earlier 2,103 are unchanged.
  Separate direction tests exposed an older SMTP selector regression.
  Keep the generated inspection order in rule reports under review.

### 2026-12-30 · SMTP attachment inspection and passive stream windows

- Share MIME fields across TCP and SMTP selectors. Track type
  inspection per attachment. Use the raw stream window for file
  conditions and keep earlier history out of ordinary stream searches.
- v3942 passed 5,333 tests, Clippy, 844 focused SV runs and all
  2,103 fixed comparisons. Against v3936 it gained 72 matches and
  retained 2,031. Continue with transactional HTTP rule coverage.

### 2026-12-30 · File type inspection on assembled HTTP ranges

- Report type information for the objects reached by a scalar rule.
  A file.magic fast pattern inspects the full group. Preserve the
  assembled file order for a single HTTP/2 DATA frame and keep the
  inspection result through storage and Lua delivery.
- v3936 retained all previous checks and passed all 1,983 fixed
  outcomes, gaining 64 over v3935. Six focused SV groups passed 690
  tests. Continue with SMTP attachment inspection.

### 2026-12-30 · HTTP/2 file and stream conditions

- Keep a pending payload match with the HTTP/2 stream and direction.
  A rule can finish with a later DATA frame. END_STREAM retires the
  result even when the other side has not sent its final frame.
- v3935 passed all 1,887 frozen outcomes and 384 file pairs. Against
  v3932 it retained 1,787 and gained 100. Seven focused SV groups
  passed 664 tests. Continue checking which range objects and SMTP
  attachments have actually had a type lookup.

### 2026-12-30 · Stream matches before HTTP and FTP file inspection

- Keep early HTTP/1 payload matches with their transaction and
  direction, and retire them with the file. FTP data tests wait for
  the inspection window or close. Inline ACKs cannot seed a new match.
- v3932 passed all 1,759 frozen outcomes. The 132 additions include
  76 new matches versus v3927. All original expectations are unchanged.
  The file checker matched 256 pairs. Ten focused SV groups passed
  868 tests. Continue with HTTP/2 and SMTP file delivery.

### 2026-12-30 · SMB inspection windows and content bounds

- v3927 keeps SMB filename checks independent of the first data window
  and inspects each new portion with its absolute offset. Stream content
  must match before a file rule alerts. Match the numeric ranges and
  conversion used for absolute and relative content bounds.
- All 1,627 fixed replays passed, with 38 new repairs and no lost
  matches. File buffer coverage now includes 64 SMB comparisons.
  The 3,138-packet SMB test improved from 391 to 21 ms median in Rust.

### 2026-12-30 · HTTP/2 upload and NFS file readiness

- v3924 inspects HTTP/2 uploads for unqualified file.data, handles
  unnamed files and uses the path of a reassembled HTTP/2 range. Generic
  TCP file rules also visit NFS. Inspect small NFS writes on completion
  or close, separately from filename and magic checks.
- check_file_buffers.py covers 60 paired runs. The fixed suite grew to
  1,563 outcomes. Against v3922, 42 new cases improved and none regressed.
  Further tests include mixed file rules in SMB, FTP, SMTP and HTTP.

### 2026-12-30 · File selectors and rule reports

- v3922 compares file selectors across eight header protocols, including
  transforms, repeated selectors, mixed packet and transaction tests,
  filestore and flowbits. All 7,765 accepted rules out of 8,007 attempts
  matched across ten report sets. All 1,503 fixed comparisons passed.
- Further replay exposed separate issues in file timing, empty filenames,
  metadata and generic TCP inspection, including HTTP/2 uploads.
  Keep these separate from signature acceptance.

### 2026-12-29 · Frame metadata across transaction inspection

- At v3920, MQTT, LDAP and SMTP hold EVE frame previews for scoring
  when a matching rule set uses entropy. The queue belongs to the packet
  worker. The 270 frame comparisons and 162 single and AutoFP checks
  matched C. Of the 1,503 fixed outcomes, 36 gained a match and none
  lost one. See target/rgstage3920.log.

### 2026-12-29 · SIP frame order and transaction scores

- The wider frame check caught a new SIP order regression in a81b0f9226.
  Keep accepted stream, PDU and transaction alerts in the same order
  through scoring. Fix a pre-existing transaction order difference on
  packets carrying several SIP requests.
- At v3917 all 1,449 fixed cases pass on both builds. Of 54 additional
  cases, 14 failed on the previous checkpoint. The three runs used for
  each new C snapshot agreed. No prior expectation changed.

### 2026-12-29 · Datasets and entropy in application buffers

- The v3914 ruleset accepts dataset lookups, updates and entropy
  comparisons on the 93 transaction fields in check_analysis_buffers.py.
  The first alert sees scores from later signatures in the same inspection
  batch. Preserve signature order and the last value in parser order.
- Six report sets agree on 7,174 accepted and 209 rejected declarations.
  The paired replays match 18,635 records across 380 comparisons. Added
  82 repeatable C outcomes without changing the previous 1,313.

### 2026-12-29 · Mixed application and raw inspection

- v3910 matches 134 transaction comparisons including positive and
  negated stream contents, repeated SSH candidates and directional
  shutdown. The static matrix now includes 279 mixed rules. All 1,313
  fixed checks passed with the debug and optimized binaries.
- Continue on dataset and entropy predicates. In a separate matrix,
  C accepted all 1,488 variants and v3910 accepted none.

### 2026-12-29 · Application buffer selection and analysis

- v3903 carries direction, progress, instance and prefilter selection
  from compiled transaction buffers into the operator reports. Across 93
  fields, the five report sets agree on all 5,665 accepted and 209
  rejected declarations. The earlier fixed 1,313 checks all passed.
- Follow up mixed raw content on SSH, IKE and Kerberos and buffer tests
  using datasets or entropy. Startup agreement alone cannot cover them.

### 2026-12-29 · TCP detection-only lifetime and raw inspection

- v3899 releases application probes after detection, preserves raw TCP
  directions used by stream rules and counts one-sided protocol matches.
  With midstream pickup, both pattern sets constrain a reply probe.
- Two builds pass 1,313 fixed cases. All 1,061 previously committed
  snapshots are unchanged. Compared with cde4a10a23 the additions
  expose 115 differences now resolved. See engine/ACCEPTANCE.md.

### 2026-12-29 · SMB and IMAP frame retention across gaps

- v3892 shares TCP bytes between the SMB parser, inline normalization
  and EVE payload history when their cursors agree. The worker still
  sees a reply awaiting acknowledgement at shutdown. Keep declared
  frame IDs and lengths across streamed file transfers and gaps.
- All 1,061 fixed comparisons passed on two builds. Against v3871,
  164 improved and 897 stayed green. All 773 previously committed
  expectations are unchanged. See engine/CI.md and engine/ACCEPTANCE.md.

### 2026-12-29 · TCP descriptors after split headers and initial gaps

- Return the SSLv2 message type with the record header. After a
  delivered gap, let a parser that has consumed data release the
  acknowledged prefix even when the other side identified the protocol.
- Both mixed HTTP captures now agree on the pool and cache in passive
  and inline modes. Four new fixed cases bring the total to 773.
  The original 769 expectations are unchanged.

### 2026-12-29 · Clean archive, timing and compatibility results

- Compared 6c23c18672 against 1699232e2e with SV 4419875ec.
  The clean build, tests, installation, clients and guest service swap
  passed. The stock survey passed 3,375 tests. Further C samples matched
  21 of 58 projected differences and all three lost matches.
- The one-rule 10,000-flow UDP replay trailed C by 2.7% while other
  throughput and all RSS medians favored the Rust build. See
  engine/COMPATIBILITY.md for the measurements and outstanding cases.

### 2026-12-29 · Event, inspection and flowbit reports

- Restore flowbits.json in rule analysis. Assign variable IDs at load
  time, including captures and Lua registrations. Count uses in installed
  rule order. Keep repeated references and zero-count names from replaced
  revisions.
- Share byte conditions across analysis and inspection. Preserve protocol,
  direction, packet versus transaction event type, fast-pattern priority
  and optional template registration. Compare 21 report sets, including
  all 473 shipped signatures and 340 registered event declarations.

### 2026-12-29 · TLS transaction events and HTTP entropy output

- Accept a TLS transaction event with a raw stream predicate. Match an
  earlier positive literal when the event arrives and inspect other
  predicates against the current delivery. Preserve the two alert
  directions and the final ACK without duplicating shutdown alerts.
- Use HTTP buffer directions for entropy groups and emit whole scores as
  integers in EVE. Added 16 entropy and 12 TLS reference cases, bringing
  the fixed set to 769 without modifying a prior expected result.

### 2026-12-29 · Independent host and IP-pair rule ordering

- Order host and IP-pair operations separately, with the host comparison
  first. Preserve the other signature ordering criteria. A rule reading a
  pair while writing a host now precedes a rule writing only the pair.
- Added four repeatable regression cases. Snapshot v3854 matched all
  741 cases, including the unchanged 737 earlier expectations.

### 2026-12-29 · Rule group reports during analysis and ordinary startup

- v3848 writes the configured rule_group.json in configuration tests
  and normal operation. Use shared logical port groups, individual
  transformed buffers and the selected prefilter for analysis.
- Matched 71 group reports and 2,012 per-rule JSON records, plus six
  startup profiles. In a separate distribution-wide test all 473 rule
  IDs and pattern lists agreed. 224 rule descriptions still differed.
  Review the application event engines and protocol classifications.

### 2026-12-29 · Raw capture links and packet metadata

- v3840 accepts Linux raw captures marked 12 and GRE_RAW marked 778.
  Raw, IPv4, IPv6 and GRE_RAW use the packet version for inspection and
  preserve the input type in EVE and pcap-log. Added 20 fixed fixtures.
- Compared 92 PCAP and PCAPNG replays. For link 778 the installed libpcap
  did not write files on the C side. Rust wrote 16 captures and preserved
  the input records. Keep the difference visible in output checks.

### 2026-12-29 · HTTP upgrade ordering and shared packet limits

- Separate retiring HTTP request and response delivery at a WebSocket
  or h2c switch. Merge frame and transaction matches by signature rank
  on each packet before applying the alert limit. Keep the HTTP log
  between the two directions even with the frame logger disabled.
- All 717 fixed outcomes passed, including 16 repairs relative to
  d2813f6505. Both rule orders and low alert limits were exercised.
  Keep the 72 original exhaustive comparisons and add C checks, using
  long timeouts on three captures to isolate manager scheduling.

### 2026-12-29 · RFB shutdown and frame logging at stream depth

- At the reassembly limit free the RFB stream bytes and retain the
  directional frame cursor for timeout. Keep a prior ACK update across a
  depth transition. Stop negotiation after both limits and log an error
  completed by the first timeout on that packet.
- Passed 701 fixed outcomes including 13 repairs, Clippy and 5,317 tests.
  All 336 existing paired RFB profiles and 388 depth and EOF comparisons
  passed. The fixed checks include a partial response that caught an
  earlier attempt to advance all transaction logging to the first EOF.

### 2026-12-29 · Connected CIP frames across TCP deliveries

- Preserve each connected item's declared length after the sequence
  number. Only contiguous TCP input can supply the last two bytes.
  Keep the frame ID after transaction retirement, without resurrecting
  the retired transaction. Finish the peer stream before logging an
  unanswered request. Preserve ENIP detection at an early EOF.
- All 685 fixed cases passed on both builds of the Rust candidate.
  Ten of these failed on a61bb9755f. Also passed 5,317 Cargo tests,
  Clippy, 54 packet boundaries, 16 logger and frame settings and 60
  transaction-limit profiles. The normal clock can still retire a flow
  between the years represented in the same SV capture.

### 2026-12-29 · Search queued frames in inspection order

- v3825 applies detect.mpm.frame.shared to the remaining typed frame
  families. All 72 indexed and exhaustive comparisons preserved the
  same 5,428 ordered alerts. The 675 fixed cases still pass.
- Additional C comparisons exposed pre-existing differences in
  connected CIP frames with stream.midstream enabled, RFB shutdown
  work, SMB flow timing and the order of HTTP switch logs. Preserve
  the failures and check them independently of search grouping.

### 2026-12-29 · Frame searches on streams and DNS messages

- v3822 shares literal searches per frame or splits them by transport,
  direction and port group. Stream inspection covers each parser's
  reassembled window. The DNS PDU path excludes the TCP length prefix
  and any retained history. Keep expanding typed frame coverage.
- The 24 new paired profiles matched 336 ordered alerts. Six repeated
  C cases joined the fixed set. All 675 matched both Rust builds.
  The archive results for v3818 are in engine/COMPATIBILITY.md.

### 2026-12-29 · Resume MIME parsing on large HTTP uploads

- v3818 retains one bounded cursor within an open multipart file.
  Revisit the possible split boundary and release the cursor with the
  transaction. Verify every prefix and split against a fresh parse.
- Median wall time for the 8 MiB upload fell from 1,213.6 to 56.6 ms
  on CPU 5. The same C command took 131.6 ms. See bench_multipart.py
  and the sample spread in target/bench-multipart-3818-all.jsonl.
  All 669 fixed replays and 654 focused SV cases passed.

### 2026-12-29 · Protect file closure across filestore decisions

- v3816 restored the 4,096-byte truncated file on packet 19 of
  bug-6617. Do not change depth after a later callback has closed
  a file. Apply a flow selection to later parser updates and retain
  the SID on the matching packet.
- Added two bug-6617 cases and 48 rules on consecutive transactions.
  The fixed 669 passed with 33 gains over b283bbeee4 and no losses.
  The nine affected SV groups passed against the original C output.
- Archive 37370d1605 passed the service swap and isolated Linux packet
  tests. Of its four newly differing stock cases, two matched additional
  C samples, bug-6617 was a regression and the Modbus reason stays open.

### 2026-12-29 · Multipart request inspection and alert metadata

- v3814 tracks MIME parser progress and request body inspection
  separately. A later callback can slide the alert body while file
  handling retains the full data. The 619 fixed checks kept all 595
  earlier expectations and gained 20 matches on 24 new cases.
- Keep the zero-overlap difference and the bug-6617 regression visible.
  The latter appeared at v3806 in fd52782e9d, before the AF_PACKET
  changes. A file selected after truncation must stay truncated.

### 2026-12-29 · AF_PACKET tap and IPS receive rings

- Linux tap and IPS now use the same Rust V2 and V3 receive rings,
  fanout, filter setup and reconnect path as passive capture. Publish
  each peer only after its receiver opens, withdraw on link loss and
  preserve queued verdicts through shutdown.
- v3812 passed 5,309 Cargo tests and all 595 fixed checks. Sixteen
  isolated comparisons cover both directions, flow ownership, ring
  settings and delivery. Keep the extra V3 startup and recovery checks
  on Rust. The C reference missed return traffic after two V3 rejoins.

### 2026-12-29 · Decoded files, storage scope and alert bodies

- fd52782e9d applies the selected depth to decoded HTTP/1 data. File
  storage on a later transaction does not confer another signature
  match or raise that transaction's body limit. Preserve the separate
  HTTP cursor when logging a large response.
- v3810 passed 5,307 Cargo tests, Clippy, 654 selected SV tests,
  1,632 transfer profiles and 595 fixed profiles. Compared with
  72c55eff5d, 40 gained a match and 555 retained one.

### 2026-12-29 · File retention, transfer limits and the archive survey

- 6d904b4da3 admits larger HTTP/1 files under the HTTP memory budget.
  72c55eff5d applies the configured file stream depth to selected
  transfers and checks upload and download size at the callback boundary.
- v3803 matched 448 depth profiles and 26 configuration forms. All
  547 frozen profiles passed, including 40 new ones. Keep the older
  snapshots unchanged when extending coverage.
- The new archive passed 5,305 Cargo tests and the guest checks. Its
  one lost record match and two lost application counter matches were
  observed on further C runs. There are still 38 projected cases open.

### 2026-12-29 · Firewall hook names and raw stream groups

- f7a8c2e619 separates packet hook names from application progress.
  Generic completion for SSH refers to a registered phase beyond
  session progress. Check the policy report and alert delivery.
- e058e5a2a6 uses server port and direction to retain raw TCP bytes for
  application rules. Of 22 new frozen profiles, 14 gained a match.
  The 493 already matching included all previous expectations.
- The reference aborted on an additional TCP packet hook comparison.
  Leave that combination unverified. Keep the ordinary application
  policy coverage separate.

### 2026-12-29 · TCP inspection and HTTP cleanup

- 41ab143b10 prunes TCP segments after pass and filtered decisions.
  3c8603f4a9 permits established packet rules on data in the third ACK
  without changing Fast Open window validation.
- e743c75d7e fixes an HTTP cleanup regression first seen at v3769.
  Keep the asynchronous midstream pickup and shutdown tests together.
- 59e06db47c keeps TCP stream_size packet fallback and split content.
  The fixed suite gained 44 profiles. All 485 now pass, with 36 newly
  matching the saved outcomes compared with v3791.

### 2026-12-29 · Firewall flow ownership

- 1b25c3f83f sends firewall policies through the same queues as detection
  rules. The first parallel build lost an IMAP alert in EVE while fast.log
  and detect.alert were complete. Keep pending hook data per worker.
- Check interleaved completion, the worker count, individual verdicts and
  two-rule-set reload. The 396 frozen cases, 510 firewall SV tests and
  363 selected counter workloads pass their test assertions. The last set
  still has measured differences. See engine/ACCEPTANCE.md.

### 2026-12-29 · HTTP cleanup, file inspection and alert metadata

- df20224130 releases inspected HTTP transactions at the packet cleanup
  boundary and preserves the pending side on inline final ACKs. ea6bd69327
  separates the file used by response rules from the HTTP parser body.
  bc62ef4a3a checks download size against the tracked file and keeps
  failed range metadata on alerts. The standalone file record still
  requires successful registration.
- Kept all 330 earlier reference outcomes. Added 66 cases recorded three
  times with C. The optimized v3783 passed all 396, including 52 newly
  matched compared with v3764. File rules also matched all 864 separate
  size comparisons and 248 combined profiles with full alert metadata.
  See target/rgstage3783.log and engine/ACCEPTANCE.md.
- Compare event ownership as well as totals. Earlier cleanup attempts
  moved three file records and lost a gap anomaly in two configurations.
  All five failures were reproduced and repaired before this checkpoint.

### 2026-12-29 · HTTP delivery, parser frames and fixed replay controls

- 6ac9e6e9a5 matches coredump diagnostics under low hard limits.
  5323b551b3 fixes related parser frame inspection and upgrade delivery.
  88c127e21f and 9a37044e9d retire HTTP on protocol handoff and account
  for the proxy when detecting the next protocol. 483034956f handles
  failed file opens and EOF after gaps.
- The 9a37044e9d archive passed all 5,294 Cargo tests, installed clients,
  guest packet delivery, the systemd swap and rollback. The stock suite
  passed 3,375 and skipped 96. Sixteen of the 57 projected differences
  matched additional C runs. Both sides passed 3,073 paired SV tests.
  The first C run admitted one fewer UDP flow in threshold-cache-bounded.
  A fresh pair for the entire packet group passed the strict comparison.
- The fixed gate at 483034956f passed 330 cases. The first gap change
  regressed queued, unacknowledged files. The two repairs and their
  controls now travel with the suite. Continue comparing range files
  and multi-transaction CONNECT under pressure. See engine/ACCEPTANCE.md.

### 2026-12-29 · Frame declarations, DNS responses and the v3735 stock survey

- The 2a781be257 clean build passed 5,294 tests. Across 3,375 common
  stock passes the fixed C comparison lost six matches and gained four.
  Three losses matched C repeats. Check the rest with the UTC and
  retirement controls in engine/ACCEPTANCE.md. Keep the original totals.
- 4369f2b53b binds IP frame headers, keeps transport and address
  restrictions, and inspects a first midstream DNS response. af3d77fc68
  validates the parser and enabled transports during rule loading.
  All 278 fixed cases passed. Of 1,892 separate application header
  combinations 30 compatible protocol pairs still require support.
- bf2cf50e39 includes DNP3 alongside SMB and NFS expiry checks.
  Track the intermittent LDAP transaction hook comparison separately.

### 2026-12-29 · Track binary identity and test repeatable replay controls

- 3b1e4af309 records the executable identity. A stale survey can
  still help diagnose a failure but cannot supply change counts.
  Against the same C survey, 7774808557 and 540286f7bf each lost
  four previously matching cases. See engine/ACCEPTANCE.md for
  direct repeats and controls. The strict audit remains unchanged.
- 540286f7bf validates the magic database at startup and refreshes
  it in each worker on reload. Missing files keep the previous
  generation. The C reference stopped on a signal with a custom
  database and file storage. Keep that combination Rust-only.
- 8e6596e13d and 354d3e85ef restore startup logging and help,
  argument diagnostics and early report order. Compare both streams
  on 810 invocations, including rejected arguments. Preserve the
  documented active response and PCAP directory limitations.
- 69289c0aa9 and 2a781be257 check retirement deadlines, filtered
  capture bytes and HTTP/2 file ownership independently. Default
  timeouts and single-worker controls serve different purposes.
  Keep exact comparisons on the original and extended segment pool
  profiles. Continue checking the 40 open projected differences.

### 2026-12-29 · Separate fixed regressions from survey variability

- At 55d153ac54 the reader and workers use the requested CPU masks.
  A wider inline depth check exposed the loss of IMAP on STARTTLS.
  d31423f747 restores the protocol when the depth limit prevents the
  TLS switch. Another comparison found a duplicate GRE carrier action
  after a rejected ARP child. 08b6f9e076 fixes that and the untracked
  IGMP accounting. The original 250 cases plus 20 additions pass.
- cb241b088f and f899dba052 support AF_PACKET XDP filters and CPU
  queues. 72d0650ada adds isolated tests for socket filters and
  fanout. 7774808557 validates capture modes against the list of
  registrations. aa84ffe9c2 checks directory intervals and conflicts.
- Use the v3720 stock survey for the next transition. Compare the
  38 open cases separately from the 270 fixed outcomes. Keep the
  three-way C, previous and current comparison and each raw result.
  See engine/ACCEPTANCE.md for evidence and superseded comparisons.

### 2026-12-29 · GRE, flow direction and blocked SMTP transactions

- 30f6c2eb8d audits literal configuration lookups against main.
  69ea85e6b6 handles the tunnel settings. 49af634c10 and 9b7e631d47
  cover IP-only inspection, quoted errors, GRE child and carrier
  logging and the first drop on a reply. Preserve the 237 checks
  through that point, including Ethernet and encapsulation metadata.
- The full paired run at efe3a17ea2 found a loss outside the 205
  fixed cases. The first affected checkpoint was 3b45eb5614.
  6e20472116 settles the SMTP counter if a response hook stops
  STARTTLS. The broader checks uncovered two pre-existing differences.
  b5901d12e9 restores the packet anomaly and uses firewall acceptance
  accounting. All 250 fixed outcomes and 621 selected SV tests passed.
- Compare subsequent full stock results against the same C run and
  the preceding Rust checkpoint. Preserve strict flags even if a later
  C repeat matches. See engine/COMPATIBILITY.md for the comparison.

### 2026-12-29 · Application probes, action order and decoder statistics

- 3b45eb5614 corrected SMTP probe timing, terminal failures and FTP
  accounting without a transaction parser. It passed all 181 fixed cases
  and 640 paired notification comparisons. The clean build passed 5,278
  tests, staged clients and installation checks.
- 5bae74b489 resolves action-order across packet, frame and transaction
  matches. It retains a pass cutoff even when a previous drop decides the
  packet and applies flow-wide actions only after packet inspection.
  All 205 fixed cases passed. The previous build differed in 17.
- efe3a17ea2 keeps empty and dotted decoder counter names in both log
  formats and matches decoder and stream event flag validation. Existing
  fixed outcomes stayed unchanged. Check the version-specific results in
  engine/ACCEPTANCE.md before drawing conclusions about the latest build.
- The stock survey at 3b45eb5614 passed 3,375 tests. Additional C samples
  reproduced the two lost matches against 2cac3fb592. Of 60 projected
  differences, 38 have no complete match among the extra C samples.

### 2026-12-29 · Protocol notifications, upgrade timing and regression checks

- 388e9feb8b corrected protocol notifications on TCP, UDP, WebSocket
  and resets. b22dd8a9a0 validates an early ENIP timeout against
  the capture clock in the C control only. The candidate still has to
  match a complete C sample. See engine/ACCEPTANCE.md for the rule.
- d9c707bc83 adds --extend to check_regressions.py. Keep the earlier
  inputs and outcomes fixed. The first attempt to regenerate the whole
  reference showed a varying packet number in the SMB EOF case.
- a8c6fae5e5 handles DoH2 and DCERPC family rules and split LLMNR
  replies. be38740d19 restores the SMB counter with detection disabled.
  The v3674 output comparison found this regression despite all the
  shared SV tests passing. One-sided SMB lost no transactions.
- 203c0124f8 and dd433eae09 handle HTTP and STARTTLS transitions.
  v3680 then failed detect-app-layer-protocol-04 and lost a DoH2 flow
  label outside the assertions. 2cac3fb592 fixes both. All 157 saved
  cases and 790 focused SV checks passed. The DoH2 detection-only
  reference run on the upgrade capture reported an unexpected signal.
  Exclude that pair. Keep the normal-parser checks.

### 2026-12-29 · One-sided stream alerts, HTTP timeouts and EVE destinations

- 0d4638b161 separated request and response captures at timeout. The
  fixed stock comparison then caught a regression on server-only HTTP
  alerts in two passing SV cases. 9aa900a133 restored both protocol
  labels. The same capture also stopped the v3665 paired suite.
- 43d4002f55 supports EVE syslog, nullsink and legacy type selection.
  7f554cc00c tests plugins with the installed regular filetype and a
  private legacy fixture. The C threaded EVE syslog reference exited
  with signal 11. Leave that combination excluded. The 12 Rust-only
  controls passed. c31d308388 checks concurrent Lua dataset claims.
- 053cfdcc58 fixed the legacy doctest inventory. The v3667 clean
  checkout passed all 5,273 listed tests and installed client checks.
  The stock survey passed 3,375 with 96 skips and no failures. Keep
  the 61 projected differences separate from that result.
- cd879b0ea1 fixes when one-sided streams identify SMB, IMAP and HTTP.
  All 408 pickup pairs match, including 21 cases with different alert
  counts on the previous binary. All 101 frozen comparisons pass.
  See engine/ACCEPTANCE.md for the controls and remaining gaps.

### 2026-12-29 · EVE identities, ordered variables and HTTP payloads

- EVE now carries the configured sensor ID, validates Community ID
  seeds and separates common metadata from explicit metadata records
  and rule metadata (73fa284636 and 84500ce0b3).
- At 9170497cea packet and stream captures follow signature order.
  The packet reader sees the first write. HTTP contributes its captures
  after the packet rule walk. d7a3e4b833 uses the ordinary payload
  matcher for HTTP captures and retains per-alert fields on delayed ACKs.
- Three runs of the reference agreed on 86 fixed cases. The preceding
  72 stayed matched. The two fragment accounting failures on e1753abca0
  did not recur across 50 additional replays per case and binary.
  Keep the counter comparisons exact. See engine/ACCEPTANCE.md.

### 2026-12-29 · Track matcher sharing and live capture selection

- Compare every PCAP input byte and account for synthetic CONNECT
  packets on rotation (123d4d2184). Keep the original checksum and
  recycler variations visible in engine/ACCEPTANCE.md.
- d888bddb6f honors per-buffer matcher sharing. Five more fixed cases
  bring the total to 72. At 613fcf4206 the recorder reports changed
  fields before cleanup. All 72 outcomes still match the C recordings.
- 5063973283 resolves single-device settings during live startup and
  keeps explicit and configured interface registration in order. Both
  binaries passed 27 loopback selections, eight multi-device cases
  and isolated AF_XDP delivery with and without overrides.
- See engine/COMPATIBILITY.md for the v3642 clean build and surveys.
  Keep the original POP3 and SMB reference variation in the record.

### 2026-12-29 · Flow storage, expiry and rate windows

- Inspection limits and parser startup diagnostics now match the paired
  HTTP and TCP settings in a9abd57258. Flow row checks in 2e6711c8d5 and
  e1753abca0 revisit refreshed rows, with exact expiry still based on
  the current deadline. Short replays can still differ in scan counts.
- At 9017802332, a multi-year ENIP trace compares complete outcomes
  from three C replays and a separate long-timeout control. Earlier
  single-reference failures and the strict hostbits failure are in the
  acceptance history. Continue tracking every unmatched outcome.
- a3890f4be1 releases flow extension accounting after worker shutdown.
  fa076a7434 matches rate tracking on zero and backwards capture clocks.
  The new cases failed on the preceding binary. All 67 fixed cases
  passed after the repair. 341e5b90fe links the options and tests.
- The e1753abca0 stock replay lost one exact match against the fixed C
  run. The two NFS termination reasons matched a complete C repeat.
  Keep the fixed results, paired tests and stock surveys separate.

### 2026-12-29 · Continued replay and PCAP output errors

- 027cfe4e30 checks the first clock after a directory wait. The strict
  service test at a280f42989 matched the normal swap. A separate clock
  jump matched the rollback C time and differed from the first C time.
- a280f42989 keeps inspection running through plain and compressed
  PCAP open errors and resumes on later packets. 02901030e5 checks
  invalid PCAP settings, numeric logger order, capture filter failures
  and zero limits. The six commented PCAP settings now have entries
  in engine/config-coverage.tsv. Keep the protected collision suffixes.
- All 65 fixed cases and 5,264 Cargo tests passed at 02901030e5.
  All three newly differing stock cases at a280f42989 matched a
  repeated C outcome. Keep tracking losses inside differing cases too.

### 2026-12-29 · Keep transaction policies and check replay clocks

- All 65 fixed C outcomes passed at 82e3e34c7e. The wider firewall
  replays caught FTP and MQTT regressions after earlier limit changes.
  581740a025 and 425496d7f8 repair the response and request hooks.
  Hold both explicit and default policy checks in the fixed suite.
- 32e40857b5 reclaims fragments during unrelated traffic and preserves
  the AutoFP receiver clock. 3c37e69b26 uses the preceding packet time
  for forced reuse. 82e3e34c7e restores timeouts between small files.
  Single and four-worker AutoFP now log all 200 timeouts in the
  continuous seven-file sample before shutdown.
- Keep normal and --hold-flows surveys separate. In the latter at
  3c37e69b26 the remaining non-stats differences were IKE order and
  one SMB clock. The stock run had 166 strict flags. Of 57 projected
  differences, 19 matched repeated C events and application counters.
  See engine/ACCEPTANCE.md for the two new flow-reason differences.

### 2026-12-29 · Check parser settings during startup and traffic replay

- fa8231bf66 checks registration of 48 settings in 13 protocols.
  7088f26a8f fixes TCP depth changes during POP3, IMAP and PostgreSQL
  detection and upgrades. All 46 fixed replays passed. The v3581 source
  build passed 5,253 tests and installed client and plugin checks.
- cd412945eb preserves MQTT acknowledgements. 196cf62720 handles built-in
  template registration and limits. 6538f038ca applies HTTP/2 continuation
  budgets. c72d2cf5aa accounts for FTP control, transfer and file buffers
  across workers. The optimized build passed 5,259 tests and Clippy.
- e0e2167c51 checks 150 additional runtime comparisons and brings the
  independent set to 56. Nine cases improved since 7088f26a8f and none
  regressed. See engine/ACCEPTANCE.md for the separate survey results
  and AutoFP timing differences.

### 2026-12-29 · Compare shared NFS settings and TCP stream cutoffs

- The paired suite completed at d105c5e1e3. Each engine passed
  3,073 SV cases. See target/paired3523.log, including CLI, socket
  and registration inventory results.
- 7817bc3a6f avoids endpoint string allocation in fast and syslog.
  d380336343 preserves LDAP limits and diagnostics. 2bbf0059e8,
  d47d1946fd and 15b0e6cc48 fix NFS cache sizing, READ rejection and
  partial CREATE size checks. 336d1c5454 fixes depth delivery.
- All 41 fixed cases passed at 4fc90caf4d. Five NFS cases changed from
  d380336343. The earlier 36 outcomes are identical. Continue with
  app-layer protocol registration and parser limits. The startup
  comparison at d380336343 found exit and diagnostic differences.
  Keep startup checks separate from packet delivery.

### 2026-12-29 · Preserve parser actions and check EVE event ownership

- 52ec6ceaf0 fixes FTP transaction budgets. ba185d0b35 preserves the
  DCE/RPC mismatch policy, the TLS action at EOF and TCP closure
  following an application verdict. All 36 fixed outcomes matched
  at 582727c8be, six fixes from 6f00e79ca4 with no losses.
- d4957b2bef checks the relationship of CONNECT events to the owning
  flow clock and NFS reassembly indices to capture timestamps. Keep
  the strict survey unchanged. See engine/ACCEPTANCE.md for the v3531
  and v3545 surveys and the d218cb41ef full paired run.

### 2026-12-29 · Distinguish previous matches and defer FTP and SMB delivery

- The full paired run at 3bc7615efd completed without retries. Each
  binary passed 3,073 cases and all application counters matched in
  2,208 paired logs. See target/paired3479.log.
- Compare consecutive stock surveys to a fixed C run with
  engine/audit_changes.py (da59eabb9f). Report losses as well as gains
  and retain changes within cases that already differed. Use repeat
  runs to check timing variation. See engine/CI.md.
- d105c5e1e3 defers FTP data association across empty attempts. The
  negotiated port remains available while a second connection opens.
  Keep cleanup in control-flow retirement order. dd21a486a9 finishes
  SMB request frames before parsing the final response.
- 6f00e79ca4 checks the FTP transfer direction on stream delivery,
  retains an offer through an unacknowledged passive file prefix and
  honors directional protocol signatures. Keep the 29 fixed cases,
  192 negotiation comparisons and sampled stock outcomes separate.
- Clean d105c5e1e3 passed 5,244 tests. Both stock SV runs passed all
  applicable cases. Of 57 remaining projected differences, 16 matched
  independent C outcomes. The others remain open. See the run history
  and engine/COMPATIBILITY.md for counts and scope.

### 2026-12-29 · Bound replay polls and restore live worker expiry

- 5d2c5dc7e8 bounds offline AutoFP polling by dispatch progress.
  The clean v3489 distribution and repeated C comparisons are recorded
  in engine/ACCEPTANCE.md. Preserve all 62 residual cases in the
  survey report, including the 22 whose result recurred on C.
- 28c57f3aed and c8fee7e18d add diskless Linux guests for service
  lifecycle and packet delivery checks. See engine/CI.md. The C and
  Rust builds delivered AF_XDP alerts and NFQUEUE replacement bytes.
- The isolated live run found that d218cb41ef suppressed idle expiry
  on queued live workers. 256c59dbf0 distinguishes live from replay
  ticks in the dispatcher. The new Cargo test fails without the fix.
  All 24 flows expired on both builds in each live affinity check.
  Keep the live and fixed offline checks together after clock changes.

### 2026-12-29 · Measure reference variation and limit AutoFP expiry

- f802935f92 compares projected EVE contents and application counters
  in the same C repeat. At 3bc7615efd, 16 of the 63 residual cases
  reproduced both together in up to eight additional runs. See
  engine/CI.md for separate field, ordering and counter evidence.
- d218cb41ef limits offline clock jumps to one flow manager work unit
  using shared memory pressure. The eighteenth fixed check reproduces
  the exact set of 44 expired flows out of 400. The other seventeen
  cases stayed unchanged. Continue checking manager scheduling on
  sparse captures with large changes in packet time.

### 2026-12-28 · Live SV, tenant loaders, fragments and UDP detection

- Linux x86_64, C release 1699232e2e and SV 4419875ec as above.
  6dadceaec8 corrected the DNS and DCE/RPC shared-port regression
  found by the stock survey. v3467 restored 3,375 passes with 96
  skips. The 58 projected differences also varied in repeated C
  runs. Check individual fields before claiming equivalence.
- bd6434b855 and 3af85eb12a restore the live readiness notice and
  on-demand iface-stat. 98b3fc7264 and 18fee5a6ed finish a bounded
  receive batch on shutdown. 5a2cac299c reports NFQ capture state.
  7b90d6cd44 adds missing fragment drops and the seventeenth fixed
  comparison. All seventeen match, with nine groups and 268 SV
  cases rerun. See target/rg17check3472.log and target/cmpag3472.log.
- c4d965ba5d enables inline AF_PACKET firewall policies and reloads
  the firewall with detection. Use the private Linux runner added
  in c0084d827c. Each build passed 14 live cases with 29 skips and
  the separate 12 adapted cases. See engine/CI.md for commands.
- e844cc2aa9 starts the tenant loaders before security.limit-noproc.
  The default-skipped live tenant case passed separately with
  immediate and delayed startup. The socket tests matched 225 replies.
- 3bc7615efd repeats the forced-admission C sample before comparing
  Rust. See engine/ACCEPTANCE.md for the observed lock contention.
  Clean source and extended comparisons started at this revision.
  Retain failure logs and check later results before deployment.

### 2026-12-28 · Packet state, DoH2 regression and UDP port selection

- d8f689539b passed the 3,073 paired SV cases per build, clean
  release, 5,240 unit tests, stock survey and ten binary swaps.
  The 64 projected stock differences all showed some variation on
  C repeats. Retain the field-level differences and earlier results.
- 81e85d7498 restores the DoH2 stream ID under a zero frame limit.
  This regression was visible in the extended checks after SV passed.
  The fixed set now includes it and two shared-port cases. All fifteen
  pass at 0e26dc3229. Preserve the earlier outcomes when adding cases.
- 1ebe2286f0, d8f689539b and cdcb769ac5 add ordinary pre-flow and
  pre-stream packet conditions, pass verdicts, thresholds and shared
  bit state. 3a30aa3c56 extends the exception-policy comparisons.
- 4c255de8bf tries UDP probes in registration order. 27972ac046
  uses configured DHCP ports. 0e26dc3229 checks inverse registrations
  during pickup. The 26 affected SV groups passed 1,263 tests.
  See engine/ACCEPTANCE.md for the test populations and limitations.

### 2026-12-28 · CPUs, stock outputs and ordinary packet actions at b53dd3a4ab

- Clean b53dd3a4ab passed the staged CLI, embedded clients and survey.
  The independent event comparison flagged 172 cases, 62 after
  projection. Further C runs varied on 61 of those cases.
  See engine/ACCEPTANCE.md for the Modbus expiry observation.
- a269415ef2 and 818898c1c8 fix passive flow drops. 024ab59fa9 adds
  two reference cases to distinguish early drops from ordinary packet
  inspection. The ten older outcomes are unchanged. All twelve match.
- bee9e0fa6d implements ordinary pre-stream alerts, passes, drops
  and recorded reject decisions. The next check combines this group
  with ordinary pre-flow rules on the same packets.

### 2026-12-28 · Offline verdicts and a DNS frame regression

- b92c4aeb13 and fd9e47b658 cover offline reject decisions on
  application matches and application headers with packet tests.
  Live response transmission is still missing.
- The wider run at 779d6e6e13 passed all paired SV cases but lost the
  failed request direction in the first valid DNS frame alert after
  an unrecognized UDP request. b53dd3a4ab restored the field. The
  fixed suite now covers this case and the original nine separately.
  The clean build passed 5,240 tests.
- Compare ordinary packet hooks next. Preserve the separate firewall
  checks and compare both per-packet effects and final flow state.

### 2026-12-28 · Fixed comparisons, worker rotation and UDP detection

- 16f9c69116 runs nine [fixed comparisons](engine/CI.md#fixed-regression-cases)
  before the paired suite. The C reference is 1699232e2e, SV 4419875ec.
  Earlier good runs dc45e4714f and 9e0c803eec match on TCP and Teredo.
  The same check catches the Teredo regression in ffaaa9e872. The
  seven additional UDP cases all match in 779d6e6e13. Track new coverage
  separately from changes to the behavior of these cases.
- 68529b97e6 and 562ff287ae keep UDP probes directional, retain the
  selected parser and count the first probe once. 13e6d6661d checks
  four-worker PCAP rotation. Keep Rust filename collision protection.
- b884241591, c7da194f17 and 779d6e6e13 correct CLDAP orientation, reply
  association and UDP transaction logging after a parser error. Clean
  build, release and 248 UDP session comparisons passed. Recheck the
  stock and paired surveys before updating the release assessment.

### 2026-12-28 · Nested tunnel verdicts, PCAP filenames and DNS filters

- Retired five old C setup and CI helpers and updated the parser guide in
  d13c3e3fa3. Keep main as the comparison source and test the archive
  independently of the old application.
- 6c92699743 attaches PCAP writer filenames to alerts. ffaaa9e872 unified
  IP, Teredo and overlay decoding. The v3398 paired run stopped on 21
  missing outer UDP drops in bug-5464-verdict-03. e245120cfb restored
  inherited verdicts for all-drop logging. Compare both logging modes.
- 03cd5a977b corrected DNS and DoH2 filters, answer records and diagnostics.
  All 5,239 tests and strict Clippy passed locally. The optimized binary
  matched 94 DNS and DoH2 profiles, 134 overlay pairs and 249 SV cases
  across 14 groups. The full stock survey and release checks recorded in
  engine/COMPATIBILITY.md used ffaaa9e872. Repeat on the new checkout.

### 2026-12-28 · Application tags and packets without flows

- 4d500f8ffe and 9e0c803eec share host and session tags across inspection,
  flow shutdown and untracked delivery. Keep the per-tenant key and the
  association between alerts and packet records when testing these paths.
- All 5,236 unit tests and strict Clippy passed. The extended comparison
  matched all 2,208 application counter pairs after the 54 SV group runs.
  Repeat the full paired run from the clean checkout.

### 2026-12-28 · Mixed application rules and HTTP handoffs

- 426b1969ff and fe8fdf9bc2 keep raw payload constraints on application
  signatures, including the TCP DNS length and PostgreSQL transaction
  identity. Use the current direction and stream window. Carry an
  eligible SMTP match forward when a later delivery finishes the field.
- 9c7e2eaae9 and 8db623b7d8 cover generic HTTP over HTTP/2, the h2c
  preface, normalized and raw CONNECT targets, ACK timing, and 101
  responses. The paired buffer check now compares 25,208 ordered alerts
  across 706 replay pairs. The v3346 Rust replay passed 1,541 cases in
  43 groups. The extended comparison against the v3176 reference logs
  matched application counters across 2,208 pairs. This is an incremental
  check. See engine/ACCEPTANCE.md for the exact boundaries.

### 2026-12-28 · Application rule context and midstream drops

- 734b3be004 defers indexing a new IPv4 UDP tuple until inspection.
  Single-use flows used less memory in a local comparison. Repeated
  traffic was slightly slower. See engine/ACCEPTANCE.md for the samples.
- 46fe746911 and dc45e4714f preserve the WebSocket handoff and keep
  application conditions in the transaction inspector for flow state,
  only_stream and stream_size. The paired buffer check now covers 698
  declarations and 11,524 ordered alerts, including disabled upgrades.
- The v3226 comparison stopped in check_exceptions.py after both SV
  runs passed. 395637a9dd restores drops on invalid FIN and RST with
  pass-packet. The expanded exception and pickup comparisons passed.
  A new full run is required. Track mixed raw and application matches
  separately from these results.

### 2026-12-28 · Packet logging, integration examples and clean source audit

- 8cf7ef2f80 and 296b8f96d9 correct first-packet direction, inspection on
  stream errors and RPC metadata and ordering. 9ae14a9a71 and 49792dc9b9
  apply packet and stream logging policy across protocol upgrades.
  check_transaction_logging.py matched 3,266 paired cases on 36 protocols.
- 1f59bd5da3 keeps the migrated hosts and plugins. 8ba342c3ec and
  a5356d52e0 update the guide and check included sources. 6f68554ff9
  removes unused build templates and bindings. The clean source audit
  passed 5,229 tests including every registered port. Use main for the
  older implementation. Keep the new worker header and native adapters.

### 2026-12-28 · Packet delivery and transaction log policy

- d16894563f processes the carrier before its saved packet layers. The
  optimized single-core UDP comparison held all 20,000 alerts constant.
  Median elapsed time fell from 285 to 281 ms for one rule and from 283 to
  276 ms for 1,024 rules. This compares two Rust revisions on one host.
- 408f455b28 applies logging disable at the matching application hook.
  The paired check covers all 192 hooks on 36 protocols, including silent
  actions, alerting actions, sibling transactions, file logs and flows.
  Packet rule configuration is tracked separately.

### 2026-12-28 · SMTP configuration and transaction admission

- `a3df0d5f84`, `63b4ec0a02` and `55f5163ec5` restore MIME section
  defaults, scheme order, base-zero header limits and size diagnostics.
  A zero limit defers the parser error until the first client command.
  The v3196 run passed 5,222 tests, 17 SMTP startups and 38 configuration
  comparisons. Repeat these with check_smtp_mime.py.

### 2026-12-28 · Combined TCP, frame and TLS logging through CONNECT

- `cfaa640b7a` through `70e0af92e6` cover depth retirement, partial
  gap ACKs, reset delivery, inline and passive protocol changes and
  failure diagnostics. Compare all 72 CONNECT profiles with frame
  and TCP stream logging active together. The optimized v3188 run
  matched 4,512 encryption profiles including 1,590,474 combined
  CONNECT records. Keep the separate frame-only and protocol runs.
- Clean v3189 tested `70e0af92e6` without the retired C engine. See
  engine/COMPATIBILITY.md for the package, survey and installed swaps.

### 2026-12-28 · NFS file delivery and sparse stream diagnostics

- `ce68288feb`, `fe91bce73a`, `2a33ea7356` and `0b00497b89` address
  terminal WRITE and READ notifications, sparse allocation, and the
  deferred physical prefix in TCP stream records. Compare to the pinned
  main build with `engine/check_nfs_delivery.py` (`2d1491956f`).
- v3167 matched all 984 NFS stream profiles and 959,567 records,
  plus 128 file profiles. v3166 matched all 1,218 NFS frame pairs.
  The earlier clean comparison failed on the terminal out-of-order
  WRITE. The fixed build matches the 454 focused stream replays. Rerun
  the complete paired gate on a new checkout after the CONNECT work.

### 2026-12-28 · CONNECT allocation counters and TCP inspection at depth

- `fcd0fc29af` retains the final HTTP record at the 8 KiB cap.
  `81e6dae55b` and `331184ad6a` preserve raw windows across HTTP
  upgrades and cover 160 more stream trace profiles.
- `70da12d255` schedules raw inspection from wire ACKs across gaps,
  handles a late FIN/ACK and ends forced scans with the tunnel probe.
  `ff399dcb53` checks the pool and cache separately for all 144 CONNECT
  profiles. v3152 passed 5,213 tests, Clippy, 4,440 encryption profiles,
  201 pool checks and 2,542 application windows. See the
  [comparison record](engine/ACCEPTANCE.md). Additional optional
  `stream_tcp` diagnostics on the large CONNECT input still differ.

### 2026-12-28 · Rust checkout without the duplicate C application

- 28b2313940 stages the four source probes for SV from the main revision
  in engine/legacy/registrations.tsv. The six affected tests and 119
  Python tests passed. 4ee247d201 removes all 1,202 tracked src/ files,
  identical to main. Use main or the separate reference worktree.
- The clean v3134 distribution passed bare Cargo, 5,206 unit tests,
  dependency audits, installation and embedding checks. SV passed 3,375
  with 96 skips and no failures. Repeat evidence is in engine/ACCEPTANCE.md.
- 44fa16715a, 95331b2590 and 5195e62619 cover late ACKs and encrypted
  stream diagnostics. ed581c6154 fixes passive DCE/RPC shutdown at a gap.
  c027c5219c separates the retained TCP prefix from raw work at depth.
  Both builds passed 3,073 SV cases each from a clean paired checkout.
  Track the extended pressure tests separately from the SV totals.

### 2026-12-28 · SMTP stream logging across 58 inputs

- 9d1de59a79 and bc433ddf63 preserve post-drop buffer lengths and
  SMTP directional detection state at EOF. 79083d5f20 and 49c8d053b4
  handle late ACKs, frame retention, file history and raw inspection.
  c463699b36 extends check_smtp_windows.py with 928 ordered stream
  traces. All 2,320 pairs agree on 291,048 EVE records and counters.
- Check protocol changes and raw inspection flags with the same EVE
  stream logger for other protocols. Continue the paired release run.

### 2026-12-28 · TCP trace and raw inspection checkpoints

- 6caaf9ee05 records window scaling, FIN and reassembly progress in the
  TCP packet log. bba33d54f4 sequences SMTP timeout logging with frame
  inspection. 94767bad04 and b28764f60a account for duplicate SACKs,
  FIN_WAIT1 progress and parser-triggered inspection. v3114 passes
  5,201 tests and strict Clippy. 69db3ea141 includes midstream drop
  verdicts and handshake errors in the stream trace.
- Extend the optional TCP trace comparison across the SMTP corpus
  and other application protocols. Check the retained bytes,
  detection flags, raw triggers, event order and timeout packets.

### 2026-12-28 · Tunneled HTTP probes and handshake accounting

- 8259dd991e, 434a8f845d and 16f41f5897 track valid TCP peers,
  tunneled HTTP probes and their regression cases. v3102 passed
  5,197 tests and strict Clippy. The expanded encryption and HTTP
  checker matched 3,896 profiles and 592,841 EVE records. Continue
  checking the optional stream_tcp output, particularly protocol
  completion, depth and raw inspection flags.

### 2026-12-28 · CONNECT frame bounds and HTTP depth

- The clean paired run at 597140e624 passed 3,073 SV cases on each
  build, with no failures or skips. See target/paired3037.log.
- f75dde45d2, 958b429bd3, fc3a3e46b5 and cd89fb7a84 cover acknowledged
  frame gaps and reassembly depth. Retain the inline HTTP CONNECT
  replay in addition to the 72 new CONNECT frame profiles. Continue
  checking the individual pool and cache counters and TCP diagnostics.

### 2026-12-28 · SMTP windows and TLS frame delivery

- Commits 400baa05fe and 1d292af591 cover SMTP window retirement,
  TLS depth updates and frame logging. The two focused checkers
  matched 1,392 SMTP and 2,240 encryption profiles. v3085 passed
  5,194 unit tests and strict Clippy. Continue with frame logging
  on the large CONNECT input at low depth, including stream gaps,
  and the optional stream_tcp session diagnostics.

### 2026-12-28 · CONNECT delivery and TCP probe boundaries

- Commits 3abebc6dc7, 6e7468317a and 89e88a4992 handle protocol changes,
  missing stream prefixes, late ACKs and retirement at reassembly depth.
  Version 3060 passed 5,191 Rust tests, strict Clippy, 1,384 selected SV
  cases and 1,232 encryption comparisons. All 119 focused cases matched
  total segment allocations in each of two run modes. Keep comparing
  pool and cache separately where the timing of returns still differs.

### 2026-12-28 · Restore TCP accounting through SSH and TLS transitions

- The clean v2994 pair passed all 3,073 SV cases per engine. The
  extended checks found a variable ENIP retirement reason. Both
  binaries agreed in 15 more runs each and the remaining checks passed
  when repeated from the failed check. Retain the initial difference.
- The v3020 clean release passed 5,187 tests and the install, package
  and embedding checks. v3024 restores compact flow tuples directly into
  the worker slot. Keep the throughput comparisons host-specific.
- v3029 and v3035 apply encryption handling across TCP ACK delivery,
  stream retirement, both bypass packets and the triggering wire packet.
  The permanent check matches 1,016 profiles and 15,024 EVE records.
  In the 119-case counter survey, SSH and TLS no longer disagree on
  segment totals. Two cases using the same CONNECT capture still
  disagree by two allocations when validating checksums. Compare
  failed detection, small stream depths and disabled TLS there.

### 2026-12-28 · Compare HTTP/2 buffers and state across firewall hooks

- `4525a81641`, `96f4ce7b4f` and `8c9230dac2` bind the HTTP/2 and
  DoH2 conditions to parser stages, honor inner and outer verdicts and
  coordinate the file inspection cursor with segmented request bodies.
  v3012 passed 2,128 declarations, 1,182 policies, 48 detection profiles
  and 1,248 selected SV cases.
- `d494f1ed92` shares host state and preserves packet and stream order.
  v3019 passed 195 declarations, 532 state policies, 549 selected cases,
  5,187 unit tests and strict Clippy. The eight cross-table checks are
  Rust-only. The unsanitized reference aborted during a combined UDP
  host policy and detection replay. Keep that comparison open.
- Continue with independent release comparisons and the high-flow
  throughput gap. See engine/ACCEPTANCE.md for the run locations.

### 2026-12-28 · Replay HTTP/2 policies and refresh the stock comparison

- Clean v2985 at `bbd42e3967` passed both bare Cargo commands, 5,186
  tests, packaging, client checks, native audit and the stock SV survey.
  See engine/COMPATIBILITY.md for the 59 residual cases and repeat runs.
- `30311ce076` and `369cd5b0ac` track concurrent streams, order
  global and stream alerts, enforce the alert limit and handle early
  acceptance on mixed HTTP/2 and DoH2 policies. The 634 permanent profiles
  matched 67,137 EVE records, counters and 701,854,443 text log bytes.
  Passed 1,248 selected SV cases, 5,186 unit tests and strict Clippy.
- Next compare hook declarations with protocol-specific conditions and
  test the resulting policies with positive and negative body matches.

### 2026-12-28 · Compare protocol changes, inspection and timeout policies

- The clean paired run at `e5dfbbb431` passed 3,073 cases on each
  engine and all focused checks then registered. See
  `target/paired2946.log` and the acceptance report for later work.
- `76123e7fe4` through `ccaf53147e` cover further protocol changes,
  exception policies, FTP transfers, both NEWKEYS passes and DNP3
  retirement. The last build passed 5,186 tests, strict Clippy and
  978 focused SV cases. The feature inventory links the policy checks
  to each covered parser. Keep HTTP/2 stream policies, deployment
  comparisons and portable builds in the next round.

### 2026-12-28 · Compare transaction hooks and upgraded TLS flows

- See `engine/check_transaction_hooks.py` and `engine/ACCEPTANCE.md`.
  Checkpoints `30f9cb2085` through `b725d4494a` add template, Modbus,
  PostgreSQL, RDP, Telnet, POP3, RFB, WebSocket, LDAP and further TLS
  policy checks. The additional 1,435 profiles include both directions
  on parser changes, fragmented traffic and end-of-stream defaults.
- PostgreSQL compares a redaction marker on alerts. Preserve that
  privacy difference. Further TLS transitions, protocol limits and
  installation checks remain open.

### 2026-12-28 · Inspect DCE/RPC, SMB and NFS transaction policies

- DCE/RPC now waits for peer inspection on one-way calls and revisits
  incomplete requests on reset. SMB retains named-pipe call identities
  while a signature group is absent. NFS follows the selected hook
  direction and version-specific READ timing.
- `check_transaction_hooks.py` adds 110 DCE/RPC, 310 SMB and 245 NFS
  comparisons. All matched on the selected captures. See
  `engine/ACCEPTANCE.md` for broader controls and timing limits.
- The focused offline SV groups passed all 285 cases. Ordinary NFS
  delivery, file, event and frame checks were run alongside the policies.

### 2026-12-28 · Compare link, EtherNet/IP and MQTT policies

- v2887 and v2891 extend Ethernet pre-flow policy and application
  transaction processing on TCP and UDP. See check_link_firewall.py
  and check_transaction_hooks.py. The latter now runs in verify.sh.
- The EtherNet/IP frame firewall case remains excluded. The C release
  exited on that combination. Rust rejects that rule class explicitly.
  Normal frame detection and message policy tests remain separate.

### 2026-12-28 · Inspect Kerberos messages at firewall hooks

- v2883 runs the firewall packet filter before the Kerberos request
  and response hooks and preserves the inspection cursors at shutdown.
  Log alerting completion defaults before earlier explicit accepts.
  Include mixed default policies in the DNS, DHCP and SIP checks.
- 682 profiles, 340 declarations, 786 selected SV cases, 5,181 unit
  tests and strict Clippy passed. The next parser is EtherNet/IP.

### 2026-12-28 · Repeat flow ID comparisons with a fixed seed

- Keep stock replay unchanged and use engine/survey.py --no-random
  only for a separate diagnostic. check_flow_memory.py now compares
  every numeric flow ID in 100,001 ordered alerts as a second run.
- Six runs of the 62-case list passed. With single-mode overrides,
  both builds agreed on delivery, metadata and application counters.
  The record audit still flags retirement timing, links and logs.

### 2026-12-28 · Preserve NFS direction and guessed transaction IDs

- v2879 inspects pending non-file NFS requests before the raw response
  at EOF. Generic TCP matches share the transaction logging limit with
  protocol rules. Preserve the packet or stream label in alert-debug.
- check_nfs_delivery.py matched 144 declarations and 128 profiles.
  The 622 packet replays, debug and fast log checks, 5,181 unit tests
  and strict Clippy passed. The selected 1,310 SV cases passed. See
  engine/ACCEPTANCE.md for the nine packet cases repeated under single
  and normal scheduling. Continue checking flow retirement and hooks.

### 2026-12-28 · Resolve HTTP/1 hook order across parser updates

- v2873 replays HTTP defaults from the prefilter cursor and distinguishes
  an open state from a completed candidate. Preserve the final transaction
  across pipelined requests and incomplete replies. Apply shutdown
  policy to the synthetic packet before delivering HTTP alerts.
- All 750 profiles, 126 declarations, 1,454 selected SV cases, 5,181
  tests and strict Clippy passed. Next restore request and response
  timeout ordering in the NFS stream path.

### 2026-12-28 · Refresh the clean stock survey and scheduling controls

- v2865 clean 2e619556f3 passed 5,181 tests, native and registration
  audits and release staging. The strict survey passed 3,375 with 96
  skips and no failures. Preserve all 170 strict and 62 projected
  differences, even where C repeats differ. Replayed the 62 as two
  further C controls, one Rust run and a separate single-mode pair.
- Trace nfs3-readdirplus timeout order and the distinct destination
  port alert selection. See engine/COMPATIBILITY.md and the v2865
  acceptance record for controls.

### 2026-12-28 · Distinguish generic HTTP policies and retain completed uploads

- v2867 keeps the generic http registration separate from http1 and
  validates packet scope against the configured UDP parser. Preserve
  completed POST and PUT files on a same-packet policy drop.
- Added check_http_firewall.py. The comparison matched 126 declarations
  with diagnostic text and 22 policy replays. 1,454 selected SV cases,
  5,181 tests, Clippy and 538 message replays passed. Next compare
  explicit rules with defaults across partial parser progress.

### 2026-12-28 · Inspect ARP and preserve pre-flow carrier verdicts

- v2865 applies link policies to untracked ARP and retains the inner
  source, alerts and wire verdict for GRE and VXLAN. A pre-flow drop
  precedes the worker clock update. Accepting rules can also enter the
  packet group. The counters include both evaluations.
- Added check_link_firewall.py to the paired run. All 138 profiles,
  538 message policies, 1,028 selected SV cases, 5,181 tests and Clippy
  passed. The fresh paired f8d7e53bf6 run also finished with both
  executables passing 3,073 SV cases and all focused checks.
- Follow HTTP/1 explicit and default policy ordering across partial
  messages. Keep the wider packet survey separate from link equality.

### 2026-12-28 · Apply SIP firewall policies on UDP and TCP

- v2859 hands complete SIP messages to the firewall before ordinary
  inspection and transaction logging. A TCP decision can close inspection
  after both probes have resolved. Count the protocol at that point.
  On split HTTP requests revisit inherited policies when there were no
  explicit candidates in the direction being inspected.
- Matched 304 declarations and the 84 additional SIP policy profiles.
  Passed 791 selected SV cases and the policy table comparisons.

### 2026-12-28 · Inspect IKE and QUIC message policies

- v2856 routes IKE and QUIC parser metadata through the message firewall.
  Use the transaction ID supplied by the parser and preserve the distinction
  between the first packet filter and each message on that packet.
- Matched 236 declarations, 454 policies, 5,211 EVE records and 10,339,064
  text log bytes. Passed 597 selected SV cases, all 5,181 unit tests and
  Clippy. Sort only the unordered IKEv1 payload-type set in this check.

### 2026-12-28 · Run DHCP and TFTP transaction policies

- v2853 shares message hook registration with application detection.
  DHCP and TFTP run packet and transaction policies before ordinary
  signatures. Keep parser logs and anomalies when a policy ends inspection.
  Check direction, progress and packet-keyword diagnostics while loading.
- Matched 319 policies on 15 captures and 184 declarations including
  114 rejections. Passed 573 SV cases, 5,181 tests and all-target Clippy.

### 2026-12-28 · Log firewall decisions at the packet and transaction hooks

- v2851 sends packet and transaction firewall alerts to fast, debug and
  syslog. Publish the UDP or TCP DNS probe before filtering a message.
  Preserve default-policy packet locations, transaction IDs, drop markers
  and the final wire context on early exits. Match ICMPv6 informational
  payload lengths while checksumming the complete wire message.
- Matched 187 policies, 1,997 EVE records and 1,392,459 text log bytes.
  The release build passed 606 selected SV cases, the debug and syslog
  comparisons and the existing hook checks. All 5,181 tests passed.

### 2026-12-28 · Inspect local DNS and DHT messages at firewall hooks

- v2844 adds mDNS, LLMNR and BitTorrent DHT to the firewall message
  path. Use the same protocols for rule loading, default policies,
  firewall.json and replay. Validate field progress and direction.
- Matched 120 rule declarations, 160 rule and policy combinations and
  1,729 EVE records. All 594 selected SV cases, 5,180 unit tests and
  Clippy passed. Follow up on fast and debug output for firewall alerts.

### 2026-12-28 · Report packet events in declaration order

- v2840 preserves the author’s keyword choices and repetitions for
  engine analysis. Classify signatures with the same precedence as the
  reference in the startup summary and rules.json.
- Matched 579 event reports, 87 startup reports, 1,490 inspection
  reports, 1,517 ordered JSON reports and 350 selected SV cases.
  All 5,180 unit tests and Clippy passed.

### 2026-12-28 · Match packet events against decoded headers

- v2838 resolves decode-event, stream-event and engine-event against the
  shared registry. Keep the short stream aliases and the retired UDP
  warning. Apply address, family and protocol tests to partial packets,
  enforce packet-alert-max and queue complete-packet alerts by rule rank.
- The new paired check covers all 225 names, 4,264 declarations and 33
  replays. The 306 selected SV cases, 5,180 unit tests and Clippy passed.
  Check engine-analysis classification of mixed event spellings next.

### 2026-12-28 · Associate SMB events with live transactions

- v2834 matches all required SMB events on the same transaction.
  Keep a single SMB1 negotiation across repeated offers. Evaluate
  SMB2 read and write limits independently of request offset caching.
  Carry state events through delayed inspection, READ EOF and CLOSE.
- check_smb_events.py matched 183,727 complete records and counters
  in 250 pairs, including active, unrelated and disabled rule groups.
  Keep test replay timeouts distinct from deployment settings.

### 2026-12-28 · Resolve application events against enabled transports

- v2826 selects the packet or parser registry before inferring the
  transaction header. Preserve IP family and restriction to one wire
  transport, protocol aliases, event name case, retired names, strict
  keyword diagnostics and failure levels.
- check_event_rules.py matched 3,816 declarations in 23 profiles and
  2,050 records in 10 paired replays. Follow up on multiple SMB events,
  producer coverage and decoder and stream event handling.

### 2026-12-28 · Retire EtherNet/IP transactions after directional inspection

- v2825 follows parser updates on ACKs and inline packets, keeps
  responses associated with completed requests and inspects the
  limit event on the oldest transaction. Honor the final acknowledged
  boundary when draining passive streams. Include outstanding logger
  and directional work in the timeout counters.
- check_enip_limits.py matched 32,331 records and counters across
  60 profiles. Keep the 16 MiB retention bound and gap handling open.

### 2026-12-28 · Keep packet transaction IDs in the debug log

- v2807 passed the application comparison and all 3,073 paired SV
  cases per binary. The next difference was the debug log on a DNS
  packet rule. v2818 retains the packet location and its transaction
  ID in both output paths. Matched 60 pairs and 128 application logs.
  The wider checks after the original stop are running separately.

### 2026-12-28 · Stream SMTP transfer decoding and raw extraction

- v2815 decodes attachments incrementally across DATA fragments. Track
  base64 padding, quoted-printable escapes and the last line separator.
  Keep incomplete quartets out of inspection until a multipart delimiter.
  Use the configured decoder switches, raw extraction and file threshold.
  Join decoded URL fragments within the part. Report the MIME warnings in
  line order and inspect each file range once.
- Matched 216 messages under eight configurations in both inspection
  modes, 15,452 EVE records and 2,664 files. All 160 selected SV cases
  and 5,171 unit tests passed. Keep the 2 MiB retention bound visible.
  Generic transport headers on application event rules still need work.

### 2026-12-28 · Retain unmatched HTTP responses through the last inspection

- v2807 fixes the HTTP/1 regression from the v2783 paired run. Match
  parser events once per direction, even when the response has already
  been logged. Empty inline packets defer synthetic request inspection.
  A pending file can hold the anomaly cursor. Also keep partial TLS
  records pending on a passive close. All 64 new HTTP gap comparisons,
  260 application record pairs, 2,112 shutdown pairs, 272 TCP pickup
  pairs, 648 selected SV cases and 5,166 unit tests passed.

### 2026-12-28 · HTTP/2 frame storage and stream limits

- v2794 keeps decoding DATA, files and final header blocks when
  max-frames stops retaining fields. Preserve event order, connection
  progress labels, DNS protocol changes and truncated files on max-streams.
  Added engine/check_http2_limits.py to the paired checks. All 448 limit
  cases, 406 frame replays, 639 selected SV cases, 2,112 shutdown pairs,
  5,165 unit tests and strict Clippy passed. A separate HTTP/1 replay
  reported an extra INVALID_GAP on http-sticky-location in inline mode.
  Reproduced on v2783, absent in v2691. Track independently.

### 2026-12-28 · Exact TCP group membership for transaction cleanup

- Compile the server port sets used by directional inspection and raw
  stream consumers. Avoid per-packet scans of the complete ruleset.
  Candidate masks can spill into shared fallback groups, so the
  transaction and raw lookups use exact sets.
- v2783 matched scalar results on every TCP port in both directions
  and both modes. Passed 5,161 Rust tests, strict Clippy, 1,763 selected
  SV cases in 29 groups and all 2,112 permanent shutdown comparisons.
  Next repeat clean distribution, installed, performance and stock
  comparisons. ASAN remains deferred.

### 2026-12-28 · Final HTTP request inspection and trailer files

- A request inspection pass can be outstanding after another direction
  selected HTTP. An empty inline ACK before close cannot deliver it.
  Keep the HTTP transaction cursor separate from a response file.
  On HTTP/2, track the direction of trailers without a final DATA
  callback and keep the previous logger obligation on DoH2 handoff.
- All 3,140 wider shutdown pairs matched (v2776). The expanded profiles
  matched 44,240 HTTP comparisons across 553 distinct captures and
  3,360 HTTP/2 comparisons across 42 cases. See engine/ACCEPTANCE.md
  for logger combinations, builds and test coverage. 1,729 selected SV
  cases and 5,160 unit tests passed on v2779. Keep the paired eight
  protocol test for IMAP final ACKs and the mail regression checks.

### 2026-12-28 · Directional SMTP and IMAP termination

- v2769 keeps a completed IMAP transaction live until inspection of the
  last reply. Give an inspected SMTP request its own completion cursor
  when the reply is incomplete, retaining the transaction for an active
  logger and the partial stream frame at depth.
- All 5,400 mail comparisons matched. The permanent shutdown test now
  covers 1,716 pairs on 128 captures. 1,704 selected SV cases passed.
  Remaining differences in the 3,140 wider probes fell from eleven
  to three, all in the HTTP flows of output-eve-ftp-data.

### 2026-12-28 · Asynchronous TCP and returning HTTP peers

- v2765 distinguishes SYN/ACK pickup from ordinary midstream ACKs,
  infers one-sided ACK progress and resumes window checks when both
  directions appear. Keep payload requirements on size rules for inline
  drops. Retire completed one-sided HTTP requests before a late reply.
- Added 272 paired TCP pickup comparisons on 17 unchanged SV captures.
  All 127,840 counter values, 82,482 packet and signature associations
  and 112 HTTP records matched. The optimized build passed the existing
  shutdown, TCP, stream boundary and exception policy checks. 1,729
  selected SV cases, 5,157 Rust tests and strict Clippy passed.
- The wider 3,140 shutdown comparisons still have 11 differences.
  Continue with SMTP, IMAP and HTTP inspection at termination.

### 2026-12-27 · Account for final TCP inspection and HTTP frame delivery

- v2753 distinguishes file and transaction loggers. A final TCP ACK can
  advance its own inline inspection cursor. Complete FTP data transfers
  and HTTP/2 streams may still need work in the other direction.
  Match CONNECT tunnel frame offsets, late resets and parser shutdown.
- Matched 725,676 counters in 1,484 shutdown comparisons and 579
  records in 16 frame replays. The wider shutdown diagnostic improved
  from 87 differences to 11 across 3,140 comparisons. Keep the new
  file logging, SMTP and IMAP cases in the follow-up.

### 2026-12-27 · Finish TCP transactions in the inspected direction

- v2742 accounts for directional HTTP, SMB, named pipe and DCE/RPC
  progress at shutdown and checks logger ownership. All 1,704 selected
  SV cases passed. The permanent check matches 860 shutdown comparisons.
  In a broader 3,140-case trial, 87 still differed, down from 208 with
  no new differences. Keep investigating transaction and frame work.

### 2026-12-27 · Reduce repeated tuple and UDP port lookups

- v2733 passes compact keys to the randomized table hasher in two
  writes and checks a per-worker bitmap before UDP port probes. All
  5,154 unit tests, 1,192 selected SV cases and 2,056 port comparisons
  passed. The two timing trials show small improvements. Retest the
  installed workloads on the final release before drawing conclusions.

### 2026-12-27 · Apply packet state before pass suppresses alerts

- v2730 evaluates first-packet host checks before payload updates and
  preserves flowbit writes even when a pass hides an alert. Generic
  UDP payload matches can consume transaction metadata slots. The new
  2,160 comparisons, 1,306 selected SV cases and 5,153 unit tests passed.
  See engine/check_payload_state.py and engine/ACCEPTANCE.md.

### 2026-12-27 · Keep packet alert metadata through the inspection pass

- v2725 compares ordinary FTP, FTP data, SSH, SMTP, SMB and TLS matches
  with packet and rate actions. Track transaction positions across
  silent rules and packet passes. All 4,620 stream action comparisons
  and 907 selected SV cases passed. v2726 releases FTP replies immediately
  when guessing is off. All 5,153 tests and Clippy passed. Next check
  flow variables on matches hidden by packet passes.

### 2026-12-27 · Match HTTP payloads on both protocol versions

- v2721 selects generic and version-specific HTTP payloads after
  identification. Wire alerts share the metadata budget. HTTP/2
  inspection respects the sender of connection frames and keeps a
  completed file visible on its closing packet. All 1,162 selected SV
  cases, 5,152 unit tests and Clippy passed. The expanded action suite
  compared 2,948 replays. See engine/ACCEPTANCE.md.

### 2026-12-27 · Route raw protocol content through packet and stream inspection

- v2714 applies packet and flow actions, rate overrides and transaction
  metadata limits to ordinary content on identified protocols. A DCE/RPC
  timeout can use a logged call summary after its buffers are released.
  The new 1,872 comparisons passed, as did 1,306 selected SV cases.
  v2715 adds a retirement unit test. All 5,151 unit tests and Clippy passed.

### 2026-12-27 · Separate SSH content from record frames

- v2701 selects packet or raw stream inspection for ordinary SSH payload
  rules. Keep record frames in the parser and exclude raw matches from
  transaction inspection. All 23 SSH SV cases and 228 additional action
  and banner comparisons passed.

### 2026-12-27 · Inspect FTP filenames on the first file delivery

- v2698 applies FTP data actions to commands and file tests. Directory
  listings cannot match file sizes. The new 320 action and verdict
  checks and the 44 FTP SV cases passed.

### 2026-12-27 · Apply actions to raw application payloads

- v2696 shares stream and packet verdicts, thresholds and alert ordering
  for raw application content. FTP expectations no longer identify
  packets before protocol detection. The 1,390 stream action checks
  matched C. FTP file and command actions are checked separately.

### 2026-12-27 · Account for live HTTP range writes

- v2691 reserves a range while a response is in flight. The body and
  file handlers contend for the same budget as in C. The 330 new
  pressure cases compare packet identity and file contents in EVE.
  All 820 selected integration cases passed after correcting the
  temporary Lua test layout.

### 2026-12-27 · Retry HTTP uploads at the next body chunk

- v2688 separates the inspected length from the current file and
  releases upload reservations after logging. The PUT matrix matches
  at 129 settings including two failed opens in the same transaction.

### 2026-12-27 · Keep an HTTP file after an append error

- v2686 distinguishes a refused file stream from a failed append. Log
  ERROR on the packet that sees the file and release its buffer. The
  117 plain download comparisons include packet identity, file state
  and memory counters. PUT retries and concurrent range reservations
  are separate checks.

### 2026-12-27 · Grow the HTTP file buffer across body callbacks

- v2684 accounts for dense streaming buffer growth and exact page
  retries. The retained prefix at a 9,999-byte response limit now matches
  C at 16,432 bytes. Check partially admitted files when later callbacks
  exhaust the budget.

### 2026-12-27 · Respect the HTTP file depth during range assembly

- v2683 tracks the decoded length separately from the response bytes
  the file handler received. A delayed block reserves the entire span
  until the prefix catches up. The 4 KiB and full-depth replays of
  http-range-file match the reference. The next check is growth of an
  incomplete stream across several callbacks.

### 2026-12-27 · Compact IPv4 TCP sessions without payload

- v2681 preserves session, sequence and timeout state across compact
  storage. Use the original full path for payload, outstanding segments,
  gaps and application work. 5,141 tests and Clippy passed. The 40,000
  session peak fell from 94,712 to 54,472 KiB on established TCP.
  Throughput remains below C on the stats-only loads.

### 2026-12-27 · Charge the same flow slot across transports

- v2675 uses one reference slot per flow through promotion, reuse and
  expiry. Optional MAC history and rate buffers are separately charged.
  The memory checks now include 22 mixed IDS/IPS comparisons. 5,137
  tests, Clippy, flow reports, maintenance, worker, MAC history and TCP
  counter comparisons passed. See bench_flow_memory.py for the gap in
  resident memory with many TCP sessions and no payload.

### 2026-12-27 · Allocate named variables and firewall hooks on demand

- v2672 reduced the expanded flow from 1,808 to 1,440 bytes on x86-64.
  Packet flags stay with the flow. Rule variable maps and application
  firewall hook cursors are private on first write. 5,136 Cargo tests,
  Clippy, 522 SV cases and the focused comparisons passed.

### 2026-12-27 · Account for forced reuse outside normal flow ends

- v2670 keeps the forced EVE records and follows FlowGetUsedFlow for
  flow.end and flow.active. check_flow_memory.py now compares those
  counters across three row counts and against the full bounded
  threshold capture. A small TCP replay still charges expanded records
  above the reference base flow size.

### 2026-12-27 · Shutdown recycler batches

- v2669 groups up to 25 flows for the same recycler. During capture
  expirations still dispatch immediately. Borrowed plugins stay on the
  owner thread. Check queue bounds, totals, short final batches and errors.
- All 5,134 tests, Clippy, worker and stats comparisons passed. Regular
  queue maximum differences fell from 233 per mode to 21 passive and 19
  inline on v2668. Review the forced admission counters next.

### 2026-12-27 · HTTP warnings on the request-side timeout

- v2667 closes a pending request line on its own EOF packet when no
  response was delivered. Emit parser anomalies before releasing the
  earlier transactions on the response-side EOF.
- All 22,204 HTTP and WebSocket pressure pairs passed with --hold-flows.
  All 56 pairs above the default packet limit matched too. The remaining
  SMB timestamp variants were reproduced on the reference. Next review
  flow recycler batches and final statistics on the regular profiles.

### 2026-12-27 · TLS cleanup, lost Fast Open data and expiry control

- Defer TLS cleanup until the closing ACK has delivered any remaining
  data. Check completed packet inspections by direction. Inline Fast
  Open data lost before group selection can still need worker delivery.
- v2663 passed 5,133 Rust tests, 117 comparison tests, strict Clippy and
  706 SV cases. All 2,540 focused application windows matched. Keep the
  original pressure survey and the separate --hold-flows control when
  comparing worker handoff, expiry and packet decisions.

### 2026-12-27 · HTTP delivery, FIN boundaries and manager cleanup

- v2659 accounts for gaps after protocol detection, consumes the full
  HTTP delivery when waiting for a peer, and closes truncated files at
  the body limit. Validate FIN before releasing queued bytes. ICMPv6
  follows the default flow timeouts. Manager and shutdown workers now
  treat dropped IPS flows separately.
- All 5,132 unit tests, 116 comparison tests and Clippy passed. The
  HTTP checks covered 2,446 frame comparisons and 1,240 SV cases.
  Follow up the TLS and Fast Open worker counts under reassembly pressure.

### 2026-12-27 · Fast Open, compression and incomplete replies

- Deliver the Fast Open request on a retained response or reset and
  let an acknowledged IMAP COMPRESS stop segment insertion. Keep
  incomplete MQTT and SSH records for the worker after lost data.
- v2651 matched the seven focused captures in all 98 disabled-detection
  comparisons and passed 782 SV cases. Check the remaining HTTP and
  TLS flows with small TCP windows, particularly bug-2482-01.

### 2026-12-27 · TLS record progress and TCP cleanup

- Deliver passive ACKs before discarding encrypted data. Preserve the
  parser cursor across partial TLS, RDP, RFB and mail records. Count
  successful requests separately from incomplete POP3 transaction IDs.
- v2644 matched verdict totals on all 20,566 pressure pairs. The 55
  counter flags include 24 passive pairs outside flow worker injection
  totals. Follow-up v2647 matched 560 LDAP and POP3 pairs. Investigate
  Fast Open and IMAP compression next.

### 2026-12-27 · SMTP gaps and truncated MIME attachments

- v2637 stops SMTP delivery on the first ACK into a confirmed gap.
  Truncated files keep the decoded prefix on the correct packet or EOF.
  A lost initial command does not turn an unconfirmed greeting into a
  parser error. Retire leading gaps at stream depth.
- All application, TCP and IPS counts match in 2,436 SMTP comparisons.
  The remaining differences are worker counts and flow expiry reasons on
  smtp-errors. All 5,123 unit tests, Clippy, 607 SV cases, 5,688 frame
  pairs and 2,448 application window pairs passed.
- The clean v2610 comparison on 113ff0aa58 completed all 3,073 SV cases
  on both builds and the full paired checks. ASAN remains deferred.

### 2026-12-27 · NFS recovery across TCP gaps and depth limits

- v2633 shares the legacy RPC request probe, waits for split headers after
  lost data and keeps sparse READ transactions across a depth flush.
  Inline cleanup now checks for a matching request group.
- Both detection modes matched counters and decisions for all 2,912 NFS
  pressure pairs. The only record differences were flow expiry reasons
  on the mixed transport capture. All 660 selected SV cases, 1,218 frame
  pairs, 36 new stream comparisons, 5,121 unit tests and Clippy passed.

### 2026-12-27 · TCP validation on failed buffer insertion

- v2621–2626. Separate segment allocation loss from the exception
  action on a buffer insertion failure. Include flow.end.tcp_liberal
  in both pressure checks. Keep repeated FIN payloads out of parsers.
  Preserve missing HTTP request inspection on a final response ACK
  and suppress the EOF probe counter at response depth.
- Passed 5,119 tests and strict Clippy. v2625 matched 2,376 paired
  application windows. v2626 matched the additional repeated FIN
  case. Ordinary profiles now show 28 passive and 26 inline record
  differences on 1,829 inputs. Follow up on passive NFS transfers
  split by missing records.

### 2026-12-27 · PCAP fractions on timeout events

- v2619–2620. Keep the original microsecond carry with the minimum
  packet time across the single and AutoFP replay clocks. Flow records
  and synthetic application events format the selected fraction. Eight
  more pressure pairs cover both reset paths in transform-base64-7296.
- Passed 5,118 tests and strict Clippy. Matched 264 records on those
  pairs, four AutoFP replays, 632 conditional PCAP pairs and 155 flow
  configuration reports. Check TCP reset state on lost tails next.

### 2026-12-27 · HTTP parser EOF and file lengths

- v2616–2618. Keep response EOF separate from TCP closure on reset.
  A resumed connection cannot reopen a retired file. If both streams
  lose their tails, leave incomplete headers pending at worker timeout.
  Count decoded bytes plus admitted gaps for compressed files.
- Passed 5,116 unit tests, strict Clippy and eight additional paired
  pressure checks. Decisions agreed on all 11,102 HTTP pressure pairs.
  Recheck flow timestamps, reset handling and the delivery source for
  capture 260. Keep the detailed difference totals in engine/ACCEPTANCE.md.

### 2026-12-27 · HTTP file boundaries and ACK delivery

- v2612–2615. Separate HTTP message and file lengths when a missing
  range exceeds the file callback depth. Preserve multipart prefixes.
  On loss past the final stored byte, defer HTTP and RPC completion to
  the worker EOF. A last unacknowledged HTTP chunk can still close the
  file on delivery.
- Passed 5,115 tests, strict Clippy, 590 focused SV cases and 28 added
  pressure pairs (2,346 in check_segment_pool.py). The 113ff0aa58
  clean run passed all 3,073 cases per build. The remaining acceptance
  scripts are running in the separate clone. Check long-timeout HTTP
  files, NFS and SMTP under passive pressure next.

### 2026-12-27 · DCE/RPC limits and directional inspection

- v2605–2610. Honor the TCP and UDP transaction and stub limits, log
  registration diagnostics in order and retain a named-pipe reply until
  inspection in the server direction. Preserve the separate SMB limit.
  A reset mid-fragment and an inline HTTP drop no longer count a protocol
  with an unresolved peer.
- v2604 matched decisions in all 20,566 window pairs with 167 counter and
  323 record flags. v2609 matched all 1,078 SMB and RPC counter pairs and
  fixed the six inline HTTP counter differences. Passive TCP windows and
  record timing still need work.
- 5,115 tests, strict Clippy, 155 startup comparisons, 173 SV cases and
  38 added pressure pairs passed. The 64 new limit replays matched all
  52,438 records, including seven response alerts missed by v2607.

### 2026-12-27 · SMB recovery after missing file data

- v2588–2604. Keep logical file offsets across queued holes without
  allocating the missing bytes. Resume at a NetBIOS header after loss,
  retire older requests and pipe calls on post-gap progress, honor the
  configured transaction ceiling and release untracked READ responses.
- Matched the 30 added window pairs (12,982 records) and passed 115
  SMB, reset and DCE/RPC SV cases, 5,114 unit tests and strict Clippy.
  Only bug-5162 at 8 KiB passive still differed in counters across 742
  pairs. Check direct DCE/RPC retirement at the transaction limit next.
- The clean 929ce799b4 paired run completed both builds, including
  the FTP upgrade check, with 3,073 SV passes each. See the acceptance
  report for the rule and timer comparisons.

### 2026-12-27 · Fragmented SMB file queues

- v2586 matched the two 8 KiB SMB1 transfers across both modes
  and both rule profiles. Keep one queue entry per declared chunk
  across fragments and wait for worker EOF on a lost tail.
- Across 742 SMB pairs per rule profile, 26 passive counter flags
  remain in each. The segment checks matched 201 comparisons and
  2,280 window pairs. All 5,110 unit tests and strict Clippy passed.

### 2026-12-27 · HTTP/2 stream gaps and sparse regions

- v2583 matched 952 HTTP/2 and DNS-over-HTTP/2 pressure pairs,
  406 frame replays and 61 SV executions. The TCP regression suite
  matched 201 pool checks and 2,272 window pairs. All 5,109 unit
  tests and strict Clippy passed.
- End HTTP/2 streams on a confirmed gap. Preserve the partial header
  record, report the protocol gap and delay final ACK completion
  when a retained prefix lacks its tail. Charge the first auxiliary
  buffer at the exact requested size above a page.

### 2026-12-27 · TCP keepalives and acknowledged prefixes

- At v2580 all 20,566 reassembly pressure runs agreed on accepted
  and blocked totals. Counter flags fell from 288 to 208 and record
  flags from 414 to 346 since v2565. The remaining differences
  include HTTP and SMB accounting and passive transaction delivery.
- Preserve packet inspection on a one-byte TCP keepalive without
  queueing it. Align pruning on CONNECT, early HTTP/2 SETTINGS and
  ICMP feedback. The v2581 regression suite matched 201 comparisons
  and 2,258 application pairs. All 5,108 unit tests and Clippy passed.

### 2026-12-27 · TLS gap delivery and PostgreSQL transaction selection

- v2577 handles the last acknowledged TLS hole at shutdown, skips
  synthetic TLS completion after a reassembly drop and records
  PostgreSQL cancellation and request progress. Matched 280 pairs
  per detection mode on all 20 PostgreSQL captures at seven limits.
- Passed 5,107 unit tests, strict Clippy, 197 segment checks and
  2,250 application window comparisons.

### 2026-12-27 · FTP control links and interrupted data channels

- v2571 distinguishes a reserved data port from file delivery.
  Do not finish a blocked conversation on a timeout packet. A
  missing passive file tail can still be repaired before shutdown.
- Passed 5,106 unit tests, strict Clippy, 643 SV executions, 197
  segment checks and 2,210 paired window replays. In each detection
  mode all 700 FTP pressure pairs matched the selected counters.

### 2026-12-27 · Reproducible reassembly pressure survey

- Run engine/audit_windows.py on both saved application replays.
  The same inventory selected 1,469 captures from 1,829 inputs.
  See engine/README.md for the selection rule and focused repeats.

### 2026-12-27 · Inline RPC and SMTP probes

- v2565 borrows inline NFS replies and DCE/RPC input from the raw
  stream. Give an in-order text probe to the selected parser before
  allocating a second stream. Retain unresolved prefixes.
- Matched 2,158 application window pairs, 197 segment pool checks
  and accepted and blocked counts on 20,566 pressure pairs. Continue
  with FTP transfer ownership and passive SMB file gaps.

### 2026-12-27 · TLS alert after FTP upgrade

- v2564 accepts the first TLS alert from either peer after a
  negotiated switch. Preserve directional detection on unclassified
  flows. This repairs the FTP upgrade comparison that interrupted
  the v2526 paired run. Repeat the full paired suite from this point.

### 2026-12-27 · Inline MQTT messages and SIP bodies

- v2563 keeps split messages in the normalized TCP window. Stop
  buffering a second MQTT probe after parser selection. Frame users
  retain their existing data. All 5,105 tests, strict Clippy, 141
  SIP, MQTT and SMB SV cases and 2,146 window pairs passed.
- Block counts matched at 4, 16, 32, 64, 128 and 256 KiB over
  1,469 inputs per limit. At 8 KiB compare three NFS cases, two
  SMTP banners and one DCE/RPC request. Passive and full-record
  differences are still tracked separately.

### 2026-12-27 · Sparse TCP compaction and confirmed file gaps

- v2560 tracks the reference reservation for each disjoint run,
  including transient blocks, deferred compaction and the first
  page left after a refusal. v2561 advances SMB reads and writes
  across a partially acknowledged gap. v2564 reports the actual
  inline storage for a borrowed protocol probe in TCP traces.
- Passed 5,105 unit tests, strict Clippy and 2,114 paired TCP checks.
  The SMB asynchronous read matches all 96 gaps at 32 KiB. Keep
  comparing the remaining passive partial file cases.

### 2026-12-27 · Streaming SMB file records

- v2557 moves accepted standalone SMB2 reads and writes and SMB1
  WRITE_ANDX payloads into the file tracker as they arrive. Preserve
  the message boundary, chunk limits and early CLOSE behavior. Frame
  inspection, compound commands and queued writes retain their headers.
- 5,103 tests, strict Clippy, 49 SV cases and SMB transaction checks
  passed. v2556 matched 2,114 window pairs. The SMB subset now has
  matching blocked counts at all five caps. Passive streams still
  differ after allocation failure. Compare sparse slides and gaps.

### 2026-12-27 · Inline protocol probe storage

- v2553 reads unidentified prefixes from the normalization window
  until a parser needs them or detection finishes. The selected
  parser can inspect both directions on its first call.
- 5,101 tests, strict Clippy and 2,078 window pairs passed. The two
  outstanding non-SMB blocked counts at 32 KiB now match. Larger
  caps exercise further SMB transfers, MQTT records and SIP bodies.

### 2026-12-27 · TCP buffer growth under pressure

- v2551 doubles dense reservations up to 1 MiB and adds 1 MiB
  thereafter. Retry the minimum allocation on refusal. Account for
  out-of-order growth separately and shrink large drained buffers.
  Rejected TCP state transitions leave the stream window intact.
- Passed 5,100 tests, strict Clippy and 2,070 paired application
  window checks. Across 1,469 inputs the blocked-count differences
  fell from 13 to 3 at 16 KiB and from 19 to 6 at 32 KiB. Next
  compare inline probe prefixes and partial SMB file delivery.

### 2026-12-27 · HTTP gap promotion and inline allocation failures

- v2545 keeps out-of-order HTTP runs in the normalization window
  until an ACK releases them. A failed inline insertion no longer
  delivers a gap to the parser. Passive ACK handling is unchanged.
- All 5,098 tests, strict Clippy, 197 startup and 2,022 window checks
  passed. At 16 KiB the blocked-count difference fell from 15 inputs
  to 13. Compare numeric allocation and progress counters next.

### 2026-12-27 · Detect SMTP commands on closing ACKs

- v2541 restores the missing SMTP timeout alert. A client command can
  identify SMTP before the line parser consumes it. Keep the FTP
  exception for QUIT and retain the separate server probe limit.
- All 888 action and 622 packet-rule replays passed. The 4 KiB sweep
  retained identical verdict totals. Investigate the 19 verdict
  differences in the first 32 KiB sweep alongside the 16 KiB set.

### 2026-12-27 · Shared delivery of inline application records

- v2537 keeps unconsumed records in the normalization window when
  there is no raw detection or frame reader. HTTP, SSH and SMTP take
  ownership of a deferred suffix. NFS READ keeps incremental delivery.
  The EOF path keeps the shared bytes alive for the last parser call.
- 5,096 unit tests, strict Clippy and all 2,016 segment pool pairs pass.
  At 16 KiB, 15 of 1,469 inline verdict counts still differ. The
  protocol action check exposed a missing passive SMTP QUIT timeout
  alert dating to the previous probe change. Fix that independently
  before continuing with out-of-order HTTP and large SMB records.

### 2026-12-27 · Interrupted NFS files and banner retirement

- v2531 opens a sparse file with the first partial WRITE, retains
  the transaction for timeout logging and defers ordinary request
  inspection until the record completes or truncates. An exhausted
  server SMTP probe now waits for the client.
- The 4 KiB comparison is down to 78 record differences across
  2,938 replays with matching inline verdicts. Continue with duplicate
  storage during inline parser delivery at 16 KiB.

### 2026-12-27 · Directional probes and partial NFS counts

- v2526 recognizes server-first TLS alerts, holds incomplete SMTP
  greetings, preserves HTTP/2 before its first transaction and counts
  NFS file writes that begin before a stream interruption.
- All 1,469 inline replays agreed on IPS counters and drop records with
  a 4 KiB reassembly limit. Investigate passive NFS file closure and
  probe retirement next. At 16 KiB 27 verdict differences remain.
  See engine/ACCEPTANCE.md for the tests and survey boundaries.

### 2026-12-27 · TCP gaps and contiguous SMB delivery

- Release acknowledged inline data after the parser has advanced,
  including across confirmed gaps. Borrow contiguous SMB data directly
  from the inline queue. Keep the owned queue for gaps and frame logging.
- v2522 passed 5,091 unit tests and strict Clippy. The pool suite now
  covers 1,908 window pairs. At 16 KiB, 27 of 1,469 inline captures
  differ on verdict totals. All five large NFS differences are resolved.
  See engine/ACCEPTANCE.md for the 4 KiB and scheduling controls.

### 2026-12-27 · Encapsulated reassembly drops

- Apply the inner stream drop to the wire carrier. Keep the drop
  metadata of nested GRE, UDP overlays and urgent-data ACKs distinct.
- v2518 passed 1,840 application window pairs and 5,090 Rust tests.
  Across the 4 KiB inline sweep all verdicts and drop records matched.
  At 16 KiB, 49 inline verdict totals differed. Inspect duplicate
  queues and incomplete messages before reassessing that limit.

### 2026-12-27 · Low-memory shutdown and shared inline history

- Keep the worker queue separate from timeout delivery to a dropped
  parser. Defer four TCP protocol counters until directional detection
  or EOF. Preserve TLS logger work after a partial server exchange.
- Share the acknowledged prefix of an incomplete message when inline
  detection needs only retransmission normalization. Retain the parser
  copy and account for every remaining queue.
- v2516 passed 5,090 unit tests, strict Clippy, 197 pool checks and
  1,792 application window pairs. All 1,469 low-memory inline replays
  matched accepted and blocked counts. See engine/ACCEPTANCE.md.

### 2026-12-27 · HTTP and protocol switch retention

- Keep parser-owned HTTP bytes across a wait for the peer without
  retaining their acknowledged segments. Track outstanding DNS-over-HTTP/2
  probe state separately from the forced protocol label. Release HTTP
  upgrade segments on the paired WebSocket flush. A flow dropped on
  reassembly still owns its streaming buffer until cleanup. At v2507
  all 1,664 pressure pairs and 903,730 events matched.

### 2026-12-27 · TCP reuse and worker cleanup

- Queue a replaced tuple for post-packet cleanup and keep its reservations
  during admission. Do not allocate descriptors for a TCP session that
  never started, remains in SYN_SENT without Fast Open or stayed closed.
  The v2503 window suite passed 1,408 pairs. See the latest C control
  and broader zero-preallocation comparison in engine/ACCEPTANCE.md.

### 2026-12-27 · Repeated handshakes and SSH failure accounting

- A longer flow lifetime can keep an earlier connection active during a
  handshake on the same tuple. Preserve the original stream and apply the
  reference inline stream decision. Count SSH when the second banner probe
  fails before an inline verdict. The 39-case application window matrix
  passed 1,248 pairs and 901,248 records at v2500.

### 2026-12-27 · TCP parser progress and segment reuse

- Separate NFS record and file offsets, retain the SSH body required by
  HASSH, and release acknowledged SMTP segments across protocol changes.
  Delay counting SSH until both probes or EOF and avoid creating an SMTP
  transaction for a reply before any request. Return outstanding recycled
  descriptors to the pool. The 32-capture memory sweep passed 1,024
  pairs and 899,814 records at v2498. The 1,829-input application
  replays still differ on segment allocation counts in 37 passive and
  19 simulated inline cases.

### 2026-12-27 · Survey build identity and clean Cargo checks

- Verified a fresh checkout of `dc0ce500ca` with bare Cargo commands and
  installed clients. Preserve build stamps in the strict survey. Compare
  the public version and mode separately for exact recorded banners.
  The projection removes 48 build-only flags and retains 61 differences.
  See [the compatibility report](engine/COMPATIBILITY.md).

### 2026-12-27 · External filters, suppression and IPS verdicts

Match the external threshold file grammar separately from inline
keywords. Check rule and firewall references. Preserve rate decisions
when removing an alert and count silent passes. The new paired check
covers 88 startup cases and 126 replays. All 33 threshold SV cases pass.
The full comparison at 8a4e3f1a62 passed 3,073 SV cases per build. The
final eight checks passed when repeated with shorter Unix socket paths.

### 2026-12-27 · TCP probe registration and one-sided delivery

Use configured TCP ports for IMAP and MQTT. Keep the separate IMAP
banner and CAPABILITY patterns. Release probe storage in detection-only
mode. Resolve one-sided TCP counts at the peer probe or EOF and preserve
wire versus timeout delivery on SMTP, MQTT and SSH. DNS query direction
wins over the source port on UDP pickup. The expanded port check matched
2,056 pairs. Replaying 1,829 inputs in both modes introduced no new
record differences apart from IKE payload order.

### 2026-12-27 · Local alert syslog

- Restore the legacy Unix alert destination with its deprecation
  notice, identity, severity, facility, per-packet actions and local
  socket behavior. The private receiver matched 70 startup and replay
  pairs. The host syslog service is never part of the test.

### 2026-12-27 · Frame debug records and pending HTTP/2 data

- All 128 application debug logs now match. Keep pending HTTP/2 frames
  until inspection, preserve optional frame IDs and report protocol
  changes separately from flow expiration. Verified the HTTP/2 SV group
  and the paired HTTP/2 and DoH2 frame checks.

### 2026-12-27 · Debug and fast alert output

- Wire alert-debug through the normal file lifecycle. Reuse the ranked
  packet queue and original TCP segment boundaries. Include non-IP
  decoder alerts in fast logs. The dedicated 48 comparisons passed.
- In a broader byte comparison 33 of 128 pairs still differ, mostly
  on application frames. Check optional transaction references and
  protocol transitions separately.

### 2026-12-27 · Embedded file output and recycling

- Keep borrowed plugin callbacks on the owning thread and submit file
  output to the recycler pool even when a plugin is active. Both runs
  of engine/check_embed.sh matched host and CLI event bytes. See
  engine/ACCEPTANCE.md for the configuration and checks.

### 2026-12-27 · UDP ports and output registration

- A clean local checkout of 8a4e3f1a62 passed 3,073 SV cases per engine
  without skips and compared 2,208 application counter logs successfully.
- 012a846073 adds UDP port groups for SNMP, NTP and TFTP. All 888
  comparisons in check_probe_ports.py and 261 transport replays passed.
- v2466 passed 5,077 Rust tests, strict Clippy and 178 output module
  comparisons. Check YAML sequence types before initializing EVE
  loggers and preserve the startup distinction between warnings and
  fatal unknown modules. The inventory covers 125 focused checks.

### 2026-12-27 · PostgreSQL and StartTLS

- v2459 (ab6a46bdad) passed 3,073 SV cases per engine. The subsequent
  comparison found two missing LDAP counters on StartTLS. Commit the
  original protocol count before the TLS parser takes over. All 71
  cases in change, LDAP and PostgreSQL passed, including counters in
  41 logs. Keep the full paired check.
- v2463 adds a PostgreSQL port and shutdown check to the inventory
  (124 scripts). Incomplete transactions wait for the peer EOF and
  stream frames. The 172 comparisons passed along with 432 PostgreSQL
  stream replays.

### 2026-12-27 · Application ports and transport counters

- v2459 passed 5,075 Rust tests, strict Clippy and 716 new comparisons
  of LDAP, ENIP, NFS, RDP and RFB registration, events and counters.
  The stock RFB port setting is inactive in the C release. When only
  one transport has a detector, keep unsuffixed counters. The feature
  inventory now checks 123 focused scripts.
- 9faab82d46 extends the transition queue fix from 6ca8216f8e to
  HTTP CONNECT. Both HTTP frame groups and 12 proxy comparisons passed.

### 2026-12-27 · Directional protocol transitions

Both v2447 builds passed 3,073 SV cases before an IMAP COMPRESS frame
check exposed a missing alert. Keep the two synthetic deliveries and
their triggering wire packet independent. The IMAP frame comparisons,
SMTP shutdown, FTP upgrades and paired signatures passed again. The
large-record check from a92109e950 brings the inventory to 122.

### 2026-12-27 · Large EVE alert groups

- After 3fc3240410, a packet pass could still leak alerts when the
  attached packet bytes exceeded the normal output queue budget.
  Preserve provisional records until the final verdict. Share repeated
  packet bytes to limit memory consumption. The 18 new comparisons
  passed, as did 5,073 Rust tests and strict Clippy on v2450.
- Check parser-specific port list handling against the general probe parser.

### 2026-12-27 · Frame and transaction alert priority

- FTP timeout correction ebde67b4d7 passed 5,786 frame replays from
  implicit frames through the size checks, covering 1,427,183 records.
- Allow later application matches to replace lower priority records.
  Keep the selected ranks bounded by packet-alert-max and account for
  passes within the current packet. The expanded test matched 4,640
  comparisons and 82,233 overflows. All 5,071 Rust tests and strict
  Clippy passed. Address early delivery of large EVE groups next.

### 2026-12-27 · FTP timeout frame order

The v2438 comparison passed the two 3,073-case SV runs then stopped
in check_frames.py. On an open FTP connection, emit the request frame
on its timeout packet before the reply frame and unanswered transaction.
Reproduced on three SV inputs and an additional synthetic exchange.
The 41-case FTP subset passed on v2444, including both modes and stream
size rules. The alert queue check brings the inventory to 121.

### 2026-12-27 · Packet and transaction alert limits

- Merge the signature ranks of rendered application alerts with the
  packet queue. Preserve transaction ties and packet actions at overflow.
  Reuse the same selection for EVE and fast output. The focused check
  matched 1,664 comparisons, 25,127 overflows and 105,585 fast log lines.
- Snapshot v2442 passed 5,069 Rust tests, strict Clippy and 109 Python
  tests. The two 1,829-input application comparisons introduced no new
  record differences. Check output buffer limits and mixed application
  priorities next.

### 2026-12-27 · SMTP transaction completion and shutdown

- Local checkpoints on rust-rewrite/v1 include d8fa9e0c4b for parser
  and rule work and ec3bf32115 for the initial passive SMTP correction.
  The release C reference remains 1699232e2e with SV 4419875ec.
- The v2417 paired run passed all 3,073 cases per side with no skips
  or failures and 117 focused checks. See target/paired2417.log.
  The later FTP, paired rule and SMTP tests bring the inventory to 120.
- Send the final SMTP request hooks before an unacknowledged response
  changes transaction progress. Preserve the server close order, the
  outstanding peer inspection and the difference between an open stream
  and a completed connection. All 3,584 synthetic SMTP flows matched.
  The 70 SMTP SV cases, 622 protocol replays and 3,136 transaction bit
  comparisons passed. The workspace now has 5,067 passing Rust tests.

### 2026-12-27 · FTP upgrades, paired rules and inspection groups

- The local checkpoint 39e7e7d661 captures the tested v2338 port, along
  with the HTP feature declaration. Keep the comparison source pinned to
  1699232e2e and SV 4419875ec. Use the release C build. ASAN work is deferred.
- Recheck pending transaction bit readers on the opposite HTTP/2 hook
  when the writer first sets a bit. The 39 HTTP/2 cases including
  doh2-xbits-track-tx and all 3,136 hook comparisons passed.
- Reproduce the FTP control parser's AUTH_TLS upgrade, including the
  reply boundary, parser handoff, frame completion and new TLS transaction.
  Reconcile command-first probing, TCP shutdown and delayed replies with
  SMTP. Added 168 upgrade and 1,248 FTP/SMTP flow comparisons.
- Extend paired application rules to FTP, IMAP, LDAP, SIP, DNS, SSH and
  QUIC. Keep the original transport group when inferring a parser.
  Compared 49 rule forms, 802 alerts and 2,273 frames on 256 flows,
  including mixed TLS and QUIC rule groups.
- See engine/ACCEPTANCE.md for reproduction and the remaining limits.
  Continue queue and output comparisons, including under resource pressure.

### 2026-12-27 · Application state and response-first HTTP

- On rust-rewrite/v1 with the uncommitted root Cargo and engine files,
  use the Linux release reference from 1699232e2e and SV 4419875ec.
  Keep using the non-ASAN release for the paired comparisons.
- The v2379 comparison passed 3,073 SV cases per engine with no
  paired skips or failures. See target/paired2379.log. The three new
  transaction bit, HTTP and shutdown tests were run separately.
- Implemented rule state across application frames, transaction hooks,
  parser updates and output. Preserve host expiration, rule order and
  the lifetime of a transaction bit even when logging is disabled.
  check_application_state.py passed 2,664 comparisons and
  check_transaction_bits.py passed 3,136 across 192 hooks.
- Retain open stream frames after logging the prefix. Keep directional
  inspection cursors when a TCP reset or an ACK completes a message for
  the other side. check_application_shutdown.py matched 246,456 counter
  values in 504 replays, including groups in just one direction.
- check_response_detection.py matched 3,072 flows and 3,408 transactions
  across 12 configurations. Include a moved HTTP/2 probe, late protocol
  selection, both close orders, partial sessions and server resets.
  See engine/ACCEPTANCE.md for the exact comparison and output paths.
- The 1,829-input survey at v2402 retained the previous differences.
  Only unordered IKEv1 names changed in the field report since v2385.
  Keep checking data retention and the traffic clock under pressure
  against the release reference before claiming deployment parity.

### 2026-12-27 · Repeated application buffers and output cost

- Added check_file_selection.py to compare rule-driven stores and
  multipart uploads. The file metadata and selection checks passed
  353 and 268 pairs. HTTP and DNS alerts share serializers with the
  ordinary output path. See engine/ACCEPTANCE.md for timings.
- Preserve per-record cursors, multiple bsize predicates and file
  selection across inspection windows. Compare per-direction TLS
  delivery through shutdown. The two application buffer checks cover
  789 declarations and 13,243 ordered alerts in 288 pairs.
- Either flow manager can expire a connection early on long traces.
  check_hooks.py validates every early sequence against its engine's
  shutdown replay and then compares both complete sequences. The
  v2357 hook comparison passed after reproducing both interleavings.

### 2026-12-27 · File inspection, Lua and flow output

- v2319 completed all 94 paired groups in target/compare.qsSGOoMo.
  Each build passed 3,073 tests with no failures or skips. The 108
  focused checks include address, stream and CONNECT delivery.
- v2321 sends prepared plain TCP and UDP flow lines to the recycler
  and avoids unused flow data in application records. Both modes of
  the 1,829-input replay retained the v2318 full-record results.
- File type selection now follows the applicable rules and enabled
  outputs. The v2335 focused comparison matched 235 replay pairs
  across HTTP/1 and HTTP/2, SMTP, FTP data, NFS and SMB. Added
  check_file_metadata.py to the paired suite. Continue checking
  delivery at body limits, file rule timing and output ordering.

### 2026-12-27 · Service swap and CONNECT

- v2295 completed the full paired run in target/compare.NpBtSO0z.
  Added the stream logger, address and CONNECT comparisons for the
  next run. The feature inventory now links 108 focused checks.
- The clean v2308 Cargo build and survey, unchanged service commands,
  performance series and rollback are in engine/COMPATIBILITY.md.
  At 10,000 concurrent flows Rust trails C on throughput. No release
  performance criterion has been agreed.
- v2319 matched the 12 proxy replays. Keep the last CONNECT transaction
  available during protocol change. The packet rule that sees TLS
  depends on the delivery direction, and an EOF can still finalize
  a response. Track TLS progress separately for the two directions.
  The broad replay still shows timing, ordering and retirement differences.

### 2026-12-27 · Endpoint and streaming output

- The v2295 clean build, staged integration, isolated live tests and
  stock survey are recorded in engine/ACCEPTANCE.md. There were four
  variable SIP counter trees and 169 strict full-record flags.
- v2307 formats wire addresses before deriving nested records. Handle
  XFF overwrite, current Ethernet headers, DNS direction, rule metadata
  and fast-log timeout timestamps. TCP and HTTP output now distinguish
  inspection, ACK delivery and shutdown. Added 156 IPv6 output pairs
  and 588 stream logging pairs. All 5,039 Rust and 104 Python tests and
  strict Clippy passed. The default application replay still has field
  differences on 29 passive and 26 simulated IPS inputs.

### 2026-12-27 · Flow slots, recovery and expiry

- The manager now balances the global spare pool against the requested
  preallocation. Recovery needs 30 successive passes above the recovery
  threshold. Forced recycling tries six row heads from a rotating cursor
  and skips the held row. engine/check_flow_memory.py adds six pool sizes
  and two admission checks. On threshold-cache-bounded the first forced
  victim, 17,032 row evaluations and 2,433 refusals match C.
- File replay spreads the initial manager scan over a short packet
  interval. See engine/ACCEPTANCE.md for the repeated reference runs
  and remaining clock and allocation differences. The segment test
  holds idle TCP connections until shutdown with a one-day timeout.
  Default timeouts stay enabled for the corpus and SV.
- v2295 passed 5,039 unit tests, 104 Python tests and strict Clippy.
  The v2274 comparison passed the paired SV and ancillary checks but
  exited with a shell error after an in-place script edit. Use the
  subsequent full run for acceptance.

### 2026-12-27 · Conditional PCAP and stream history

- Conditional logging now follows the lifetime of the TCP segments
  retained in each direction. Preserve packet headers, trim the data
  at the reassembly left edge and select the file on the first alert.
  A response alert at EOF can follow a request timeout without logging
  the earlier packet. engine/check_pcap_history.py compares filenames,
  bytes, EVE alert metadata and counters in 632 replay pairs.
- v2280 passed 5,035 unit tests and strict Clippy. Replayed all 1,829
  application inputs in both modes. Counts and residual TCP allocation
  differences are in engine/ACCEPTANCE.md. Keep the separate full
  comparison and installation checks.

### 2026-12-27 · Reassembly budgets and parser progress

- Exception-policy checks now cover inherited policies and per-resource
  overrides when stream session or segment allocation fails. Matched
  776 replay pairs and 153 startup rejections.
- Added 352 application window comparisons in check_segment_pool.py.
  The small-cap controls found differences in probe completion, segment
  reuse, inline verdicts and the packet that logs a transaction. All
  895,268 event records and all selected counter trees matched.
- Fixed the manager poll timing that expired enip-keywords before EOF.
  Full protocol packet checks again matched 622 pairs. Keep recording
  shutdown timing differences in the larger survey.
- v2274 passed 5,033 Cargo tests and strict Clippy. Continue with the
  release reference. The ASAN follow-up is deferred until after the port.

### 2026-12-27 · Flow clocks, NFS inspection and HTTP range files

- The single replay worker expires the configured fraction of each
  manager's rows. AutoFP uses the dispatcher's minimum clock. Repeated
  C runs still differ on expiry, particularly with large time jumps.
- Restored the last two missing request alerts on
  issue-9192-nfs-read-requestmap-eviction. All 123 NFS captures
  match on logging, inspection and shutdown in eight configurations.
- HTTP/2 range files use the shared range cap without consuming the
  HTTP/1 parser budget. Both versions now use their own file names
  and release inactive ranges on a clock tick. v2248 passed 5,026 Rust
  tests and strict Clippy. See engine/ACCEPTANCE.md for the remaining
  mixed-version accounting difference.

### 2026-12-27 · Frame alerts and EVE packet fields

- Packet bytes come from the triggering packet. A stream alert can
  report a different interval bounded by the peer ACK and retained
  frame data. The logger sees the prefix before the packet releases it.
- v2226 and v2227 matched 2,556 paired packet and payload replays across
  the registered frame catalog, HTTP/1 and SMTP. Keep both frame logger
  settings. Each changes how long reassembly keeps the prefix.
- v2229 passed 5,022 Rust tests, all-target Clippy with warnings denied
  and 104 Python checks. The full HTTP and SMTP frame tests preserve
  numeric flow IDs and compare all EVE records within each flow.

### 2026-12-27 · Frame sizes, SMTP file inspection and platform builds

- The frame catalog test covers 106 selectors across 19 protocols,
  942 valid and 12 invalid declarations, plus 358 paired size checks.
  v2204 matched 4,670 SMTP pairs, including raw detection, file.data,
  four minimum sizes, combined rules and packet alert limits.
- The v2193 clean build and installation passed 5,015 Rust tests,
  the stock surveys and the six isolated deployment checks. The
  strict comparator subsequently caught a raw SMTP frame preview.
  The updated SMTP group passed all 70 cases and a repeat of the
  extended comparison. v2205 passed 5,017 Rust tests, all-target
  Clippy and 104 Python tests. Recheck with the full paired runner.
- Fixed the integer error path on Rust 1.89 and gated platform fields.
  Windows GNU executables and tests linked with Npcap SDK 1.06.
  Runtime behavior on Windows still requires a Windows host.

### 2026-12-27 · SMB inspection windows

- v2175 matched 2,097,870 events in 1,372 paired replays over the
  49 SMB cases, including 286,577 alerts. The five existing frame
  fixtures also matched with logging on and off. The expanded suite
  keeps numeric flow IDs and separates the two timeout directions.
- Share the TCP stream matcher. Preserve inspection across partial
  files, short NBSS segments and gaps. Honor 259 frame slots and
  check transaction capacity before assigning the next frame IDs.
  The NFS rerun passed all 1,218 pairs. All 5,014 Rust tests passed.

### 2026-12-27 · Implicit TCP streams

- v2168 matched all 47,411 events in 2,280 passive and inline
  comparisons for RDP, Modbus, POP3, the template parser, DNP3,
  PostgreSQL, FTP and FTP-DATA. The matrix includes qualified and
  bare stream selectors, bsize, startswith and negated content.
- Preserve the first request when an HTTP response identifies the
  protocol, and defer its frames until their inspection packet. All
  1,320 HTTP comparisons and 110 SV application cases passed.

### 2026-12-27 · NFS stream and nested frames

- v2161 matched all 784,713 events in 1,218 replay comparisons,
  including 139,776 frame alerts. The suite checks all 123 NFS
  captures in both modes and adds 480 focused runs. Six runs
  differed only in the shutdown order of independent flows.
- Fixed partial RPC retry IDs, previews after a TCP gap, one-sided
  parser errors, fragment metadata and when a closed READ releases
  its file tracker. All 123 SV cases and 5,013 Rust tests passed.
  Clippy passed for all targets with warnings denied.

### 2026-12-27 · DCE/RPC, Kerberos and SMB frames

- v2150 matched 1,150 DCE/RPC and 64 Kerberos frame comparisons.
  Checked parser retry timing, depth limits and direction changes.
  The implicit Kerberos TCP stream accepts rules even though it
  has no named parser frames in the CLI inventory.
- SMB holds pending NetBIOS previews across a partial pipe write.
  The ten frame comparisons, all 49 SMB, 51 DCE/RPC and 8 Kerberos
  SV cases, all 5,009 Rust tests and Clippy passed.

### 2026-12-27 · WebSocket, EtherNet/IP and Telnet frames

- WebSocket v2139 matched 18,003 records and the HTTP/1 recheck
  matched 419,475. EtherNet/IP v2141 matched 3,850 records and
  Telnet v2143 matched 6,984, including alert limits in both modes.
- v2144 shares the direction, protocol and alert and logging paths
  for stream inspections. All 5,009 Rust tests and Clippy passed.

### 2026-12-27 · DNS and LLMNR frames

- v2134 matched all 23,498 records in 1,056 paired DNS and LLMNR
  replays. This includes pipelined PDUs, partial streams, response-first
  flows and limits on the number of alerts per packet.
- The 70 DNS-related SV cases passed at v2133. The 5,006 Rust tests
  and all-target Clippy with warnings denied passed at v2134.

### 2026-12-27 · SIP frame delivery

- v2132 matched 249,370 EVE records over 1,216 paired SIP replays,
  including pipelined messages, split bodies and incomplete PDUs.
- All 38 SIP SV cases passed. The focused action and logger tests,
  5,006 Rust tests and all-target Clippy with warnings denied passed.

### 2026-12-27 · HTTP/1 frames, CONNECT and record boundaries

- v2127 passed 1,320 HTTP frame comparisons with 419,475 records.
  Preserve separate frame and transaction IDs, TCP offsets across
  CONNECT, parser completion and ACK-limited EVE previews.
- TLS matched 203,031 records in 2,112 pairs including resets, partial
  handshakes and application data. A truncated DNS preview preserves
  the completion flag for a complete datagram.
- The 5,006 Rust tests and all-target Clippy with warnings denied passed.

### 2026-12-27 · IMAP and SMTP frame delivery

- v2115 matched all 560 IMAP frame comparisons and 204,616 records.
  Separate the lifetime of an IMAP frame from its associated transaction
  to preserve split literals, gap handling and unassigned lines.
- All 102 SMTP pairs now match. The empty stream edge at a nonzero
  offset uses the reference length representation in EVE only.
- The v2090 paired SV repeat passed all 3,073 cases on both engines.
  v2115 passed 5,005 Rust tests and all-target Clippy with warnings denied.

### 2026-12-27 · SSH record delivery

- v2101 passed 828 SSH frame replays with 11,026 matching records.
  TLS and SSH share the bounded record preview and inspection window.
  SSH assigns frame IDs on header delivery and distinguishes an
  incomplete key exchange from the final encrypted stream boundary.
- The 5,002 Rust tests and all-target Clippy with warnings denied passed.

### 2026-12-27 · MQTT delivery and limits

- v2090 passed the TLS frame suite with 203,031 matching records.
  v2096 passed 1,512 MQTT frame pairs with 40,557 matching records.
  MQTT now shares stream capture and EVE delivery with other TCP parsers.
  Deliver the first parsed prefix during a long message, then advance
  as the parser consumes it. An oversized message still reserves a PDU.
- The v2096 test inventory contains 4,999 Rust tests. Both the unit
  suite and all-target Clippy with warnings denied passed.

### 2026-12-27 · TLS records and stream inspection

- v2090 separates TLS record delivery from handshake reassembly, retains
  TCP offsets on STARTTLS and distinguishes the final ACK from an earlier
  FIN. A peer reset can still release parsed records and matching alerts
  without acknowledging more data.
- engine/check_frames.py covers 44 TLS captures and 24 combinations of
  rule order, alert limits, window positions and frame logging in both
  modes. The v2090 unit run passed 4,998 Rust and 104 Python tests.
  Clippy passed for all targets with warnings denied.

### 2026-12-26 · LDAP frames and stream handoff

- v2080 passes 484 ordered LDAP replays with frame logging, selective
  inspection, alert limits and three message size limits. Match only the
  contiguous prefix. Missing-byte labels are confined to EVE. Retire
  LDAP stream frames before handing subsequent bytes to TLS.
- v2071 completed the SV cases but reproduced the earlier tag ordering
  failure. The v2072 replay from check_tags through check_thread_placement
  and all seven v2080 focused suites passed. Rerun the entire paired
  sequence after the TLS changes.

### 2026-12-26 · Flow retirement, file ownership and RFB delivery

- v2062–2065 assign threaded output files in queue order, expire the
  scanned part of a flow row in one pass and drain pending work before
  ordinary shutdown flows. Both replay modes matched all 106,829 flow
  IDs and their parent links. Keep the per-file and per-worker checks.
- v2071 delivers RFB stream and PDU matches on the inspected packet.
  The frame check matched 78,504 records in 336 passive and inline
  comparisons. The application profile reproduced 174,656 passive
  and 191,888 inline records with no mismatched relationships or order.
  See engine/ACCEPTANCE.md for the 44 and 45 field-level exceptions.
- The v2060 paired run exposed an ordering regression for tagged
  packets. v2072 queues them at the end of the alert logger. All
  30 tag replays now pass. Continue checking typed frame and stream
  delivery, including retirement of a parser during protocol changes.

### 2026-12-26 · Flow identity, queued logs and DNS settings

- v2054 built all four release programs with bare Cargo and passed
  4,983 tests, including 4,204 engine tests. The C, C++ and plugin
  installation checks passed. A compatibility build with the historical
  parser manifest passed all 818 library tests. Use non-sanitized release
  comparisons for the port. Sanitizer follow-up is deferred.
- v2055–2060 restored packet logger order without stream tracing, flushed
  standalone firewall alerts, preserved quoted transport metadata, and
  added initialization reports for idle PCAP writers. The staged YAML
  now supplies a DNS options block so the v2 environment setting applies
  in both engines. The survey auditors reject mismatched YAML fingerprints.
- A deterministic replay now uses the reference tuple layout for worker
  assignment, row lookup and EVE flow IDs. All 106,829 IDs, including
  repeated values and a carried timestamp, matched on the passive corpus.
  Local lookup retires expired row entries before a live match. Test
  retirement under pressure and keep checking asynchronous expiry and
  final ordering independently. See engine/ACCEPTANCE.md.

### 2026-12-26 · Stream delivery, actions and protocol transitions

- v2034–2047 aligned passive stream inspection with parser message
  boundaries and protocol changes. TCP content decisions cover explicit
  stream rules, ordinary TCP rules, silent actions and rate overrides.
- The optimized release matched 22,507 ordered packet and stream alerts
  and 844 flows across 454 comparisons. Another 744 action comparisons
  matched 8,818 records, 72 suppressed alerts and the decision counters.
  All 622 protocol packet comparisons passed. Reproduce with
  engine/check_{stream_boundaries,stream_actions,protocol_packets}.py.
- See engine/ACCEPTANCE.md for the ENIP timeout and stream comparison
  details. Continue checking flow pressure and installed replay times.

### 2026-12-26 · Application thresholds and DNS delivery

- v2020 completed the 3,073 paired SV cases and the clean build, package
  and embedding checks. See engine/ACCEPTANCE.md for the separate stock
  survey, including the 11 LIBNET cases and variable SIP counters.
- v2025 serializes DNS v3 fields from the parsed message and builds
  packet context on demand. All 12 ET Open comparisons matched. Median
  DNS replay on the same host fell from 3.92 to 2.64 seconds passive
  and from 3.91 to 2.65 seconds in simulated IPS.
- v2026–2033 support application filters and rate changes, including
  HTTP/2 transaction order, FTP data command direction and per-packet
  verdicts. The new check_application_thresholds.py matched 1,184
  comparisons. Stream boundary comparisons are in progress.

### 2026-12-26 · Passive AF_PACKET receive rings and recovery

- v2000–2020 use a Rust-owned TPACKET_V2 or TPACKET_V3 ring for passive
  Linux Ethernet and loopback capture. The packet crate owns the mapping
  and socket. The engine schedules readers, reconnects and reports stats.
  Copy mode still uses libpcap.
- Added isolated ring and recovery comparisons to qa/ci/isolated.sh.
  Matched 11 layouts and capture replays, four recovery scenarios, six
  multi-device configurations and all 13 live reload and shutdown cases.
  A 96-byte capture limit also exposed duplicate truncation counters
  and missing interface metadata before flow admission. Both are fixed.
  Scope and reference differences are in engine/ACCEPTANCE.md.

### 2026-12-26 · Fragment expiry, legacy settings and log permissions

- v1993–1999 apply per-destination fragment deadlines, older TLS and
  stream settings, packet reservation and queue limits, and the log
  creation mask for standalone processes. The library leaves the host
  process mask alone.
- Matched 36 address-based expiry replays, 147 startup reports, nine
  TLS configurations and 14 file permission comparisons. The release
  comparison uses the non-ASAN reference. ASAN work is deferred at
  the user's request.

### 2026-12-26 · Stream and packet groups, DNS output and ET Open

- v1979 through v1991 compile per-mode stream bounds, avoid restarting
  HTTP header checks on ordinary body updates, reuse literal hits from
  overlapping HTTP windows and select packet and stream searches by
  transport. File, parser and event handling stay with the full matcher.
- The paired 3,073 SV cases passed on both v1977 and the reference.
  v1988 matched 256,040 packet alerts and 5,979 protocol action alerts.
  Twelve v1991 comparisons of the 250,000-packet prefixes with the same
  35,606 ET Open rules matched packet-linked EVE, counters and alerts.
  Median end-to-end times on the large input were 3.32 s C and 3.30 s
  Rust passive, 4.18 s C and 3.58 s Rust inline. The DNS input remains
  slower. See engine/ACCEPTANCE.md for memory, repeat and timer details.

### 2026-12-26 · Large rule groups and HTTP file delivery

- v1967 applies the same signature group cleanup rule to HTTP, SMTP,
  PostgreSQL and TCP DNS. Worker injection counters matched across
  1,829 inputs in both modes. v1969 passed the 3,375 applicable stock
  tests with 96 skips. The strict check flagged 165 cases, or 57 after
  the secondary projection. No flow relationship differences remained.
- HTTP/1 searches intersect header and body candidates. Body negation,
  end anchors and buffer sizes follow each inspection window. This
  resolved the inline packet delay seen for SID 2015744. Stream literal
  searches use the inline window presented to the rule.
- v1973 added bounded two-byte probes for large literal groups in auto
  mode. Both 250k samples passed engine/bench_etopen.py three times
  in each mode. See engine/ACCEPTANCE.md for the remaining speed gap.
- v1977 matched 49,070 application records in 260 comparisons. New
  cases cover completed HTTP files on ignored TCP updates, passive
  drain order and the remembered offline clock. The workspace passed
  4,962 Rust and 102 Python tests, plus Clippy with warnings denied.

### 2026-12-26 · HTTP body delivery, file completion and ET Open timing

- v1956 passed engine/verify.sh --compare, including all 3,073 paired
  cases per binary. v1965 passed 3,375 stock tests with 96 skips and no
  failures. The strict record check flags 167 cases, or 60 under the
  secondary diagnostic. The two SIP application differences remain.
- v1957 shares pure text transforms and searches DNS frames separately
  from inline history. v1959 restricts HTTP/1 searches to actual body
  windows and upload parts, including decoded and assembled objects.
  v1964 narrows packet dispatch after a stream pass and on empty input.
- The SID 2000418 discrepancy is resolved. HTTP body callbacks can trigger
  raw inspection before a full chunk. A partial frame alone cannot consume
  raw progress. The top-level Cargo run at v1963 passed 4,953 Rust tests.
- Use engine/bench_etopen.py for paired operator captures. All 1,724
  packet and two timeout alerts matched on the large sample, including
  their relationships. Timer coordinates and aggregate throughput remain
  separate measures. Compare medians on an otherwise idle host. The
  release performance criterion is still open.

### 2026-12-26 · Installed queue, stream ends and large rule sets

- The v1941 paired suite passed on both builds. The installed control
  service now starts its maintenance threads before applying resource
  limits. The two-job check verifies the same threads serve both jobs.
- v1951 matched 55 grouped shutdown pairs. The v1952 survey again passed
  all 3,375 applicable cases. Differences in flow-worker injection counts
  fell from 265 captures to 41. Keep timing, record order, relationship
  and recycling differences visible. See engine/ACCEPTANCE.md.
- v1954 checks reader-side checksum sampling at the 1,000-packet boundary.
  v1955 confines rejected TCP segment inspection to TCP packets. v1956
  indexes TLS fields and raw payload rules separately. The larger ET Open
  replay still shows a throughput gap and different SID 2000418 positions.
  Compare ordered alerts as well as aggregate counts before enabling
  additional shortcuts. Keep local capture files and EVE output private.

### 2026-12-26 · HTTP/2 delivery and Linux diagnostics

- target/paired1921.log finished with 3,073 passes per build, no skips
  and all extended checks passing. It predates the following changes.
- v1935 ranks HTTP/2 stream, header, data, PDU and transaction alerts
  together. Stream previews follow ACKs. Match offsets follow the parser
  and frame inspection progress. The extended frame checks at v1936
  matched 406 HTTP/2 and DoH2 replay pairs and 407,311 records.
- v1938 uses an optional Linux libunwind adapter for standalone fatal
  signal diagnostics. The startup harness matched 37 logging sequences.
  See engine/NATIVE.md for boundaries and engine/ACCEPTANCE.md for the
  output limitation. Cargo passed 4,947 tests including 4,175 engine
  tests. Clippy and 96 Python tests passed.

### 2026-12-26 · Application actions and frame delivery

- v1910 passed 3,073 SV cases per build without skips. The subsequent
  record comparison caught a delayed SMTP DATA frame. With the SMTP
  group rerun at v1915, engine/compare.py --extended passed, including
  the application counters in 2,208 paired logs. Keep the full rerun
  separate from that mixed snapshot.
- engine/check_application_actions.py exercises application and frame
  signatures alongside packet and transaction rules. The checks include
  flow and packet scope, silent decisions, alert ordering and counters.
- engine/check_frames.py now also pairs the five SMB frame cases with
  and without the frame logger and the SMTP cases in both modes. v1921
  compared 7,936 SMB test records and 4,413 SMTP records, with one
  documented SMTP length difference. See engine/ACCEPTANCE.md.

### 2026-12-26 · Protocol decisions and stream ends

- v1883 resolved two differences from the paired run after v1858.
  The NFS shutdown inspection must keep a transaction while either
  direction or the logger still needs it. A reputation predicate on a
  protocol pass has implicit packet scope. NEWKEYS flushes both
  directions, including the packet signatures. Mask payload rules on
  subsequent packets.
- engine/check_protocol_actions.py covers pass and drop scopes and
  engine/check_protocol_packets.py covers guesses and inspection limits.
  The encrypted SSH additions passed 84 pairs in isolation. v1883 passed
  4,941 Rust tests and strict Clippy. Resume at engine/ACCEPTANCE.md for
  the full comparison, action checks and remaining differences.
- The build directory was cleared during comparisons. Older target paths
  are run identifiers. Recreate outputs with the scripts in engine/.

### 2026-12-26 · Packet, file and protocol transition metadata

- v1858 matched 248,452 ordered alerts (20,579 guessed) and 1,146 flow
  records on 610 reference and Rust replay pairs. Earlier runs of the
  same set are grouped in target/sub1859-*.log. Include the disabled
  PostgreSQL password logger in the separate Rust redaction test.
- v1858 passed 4,939 Rust tests, strict Clippy and 577 focused SV cases.
  The strict SV survey in target/survey.fpgfx3l5 passed 3,375 cases,
  skipped 96 and failed none. Of 1,263,911 C and 1,263,914 Rust non-stats
  records, 160 cases differed (101 after the diagnostic projection).
  See engine/ACCEPTANCE.md for the outstanding comparisons.
- Keep a pure ACK eligible for packet rules without advancing transaction
  inspection when no new bytes were parsed or queued. IMAP COMPRESS
  and STARTTLS flush both directions before changing inspection modes.
  Keep the protocol before a WebSocket upgrade available until the
  first message arrives. NFS file cursors can outlive later RPCs.

### 2026-12-26 · Packet metadata and transaction inspection

- v1825 passed all 3,073 paired SV cases per binary. The extended check
  caught frame direction, decoded buffer reporting and LLMNR alert order
  differences. Replaying the affected groups and comparing the combined
  corpus passed the extended check, including 2,208 application logs.
- v1845 matched 75,950 alerts and 358 flows in 258 replays, including
  detect.guess-applayer-tx and stream-tx-log-limit. v1848 passed 4,939 Rust
  tests, strict Clippy, 96 Python tests and a 476-case SV selection.
  Extend this check to the remaining protocols, including WebSocket
  switches and NFS file transactions. Preserve password redaction.
- Defer ASAN follow-up until the port is complete.

### 2026-12-26 · Protocol headers on packet rules

- v1825 compares 19,068 ordered alerts and 118 complete flow records on
  82 passive and simulated IPS runs. See engine/check_protocol_packets.py.
  Keep protocol predicates in the packet matcher when only direction,
  connection state and wire fields are inspected. Explicit firewall
  hooks still run in their application phases.
- Compare both directions of upgrade flushes and TCP timeout inspection.
  Keep CLDAP alert metadata counts on the original transaction. v1823
  passed 1,002 focused SV tests, 4,936 Rust tests and strict Clippy.
  The v1824 SMTP, PostgreSQL and transition group passed 641 cases.
  Continue with detect.guess-applayer-tx and directional stream ends.

### 2026-12-26 · Startup output, HTTP field inspection and rule reports

- Compare full startup logs and inventories with check_engine_logging.py.
  The reference is still the pinned non-ASAN release. The user deferred
  sanitizer work until after the port.
- HTTP/2 field inspection now accounts for direction, protocol progress,
  the h2c handoff, absent fields and empty continuation arrays. The new
  check_http_fields.py matches all 4,192 ordered alerts in 110 replays.
- Both text reports follow declaration order. JSON uses installed rule
  order. check_analysis_files.py checks rejected rules, multiline input,
  revisions, transform registrations and pattern counts. It matches
  seven output sets, including 1,517 rules and 109 pattern lists.
- v1812 passed 4,936 Rust tests, Clippy, 96 Python tests and 403 focused
  SV cases. The analysis checks cover selected HTTP, TLS, DNS and TCP
  rules. Keep testing other protocols and packet tests under application
  headers. The feature inventory lists 98 focused checks.

### 2026-12-26 · EVE transaction logger registration

- Anomaly logging now observes the combined application registrations
  of all active outputs. Test split and reordered EVE types, disabled
  settings, file metadata and storage, old TLS configuration and Lua
  callbacks with engine/check_eve_destinations.py.
- v1790 passed 4,934 Rust tests, Clippy and 467 focused SV cases.
  v1791 matched the complete EVE records for 354 configurations on
  24 protocols. The Python suite passed 96 tests. The feature inventory
  now includes 96 focused checks.
- The earlier v1773 comparison passed all 3,073 cases per engine and
  the follow-up checks including PCAP output workers.

### 2026-12-26 · Concurrent tenant loading and default rule reload

- Startup, registration and reload run on named DL queues. Keep the
  queue assignment with each tenant report and synchronize shared
  dataset declarations in request order.
- Default rule reload rereads detection settings and includes, with
  rollback on malformed YAML. Existing output and socket configuration
  stay in place. See check_rule_reload.py for both run modes.
- v1784 passed 4,933 Rust tests and Clippy. v1785 passed 96 Python tests
  and the inventory verifies 95 focused checks. Both socket replays
  matched seven reload attempts and 36 alerts each. Check the C exit
  on a missing rule file separately in engine/ACCEPTANCE.md.

### 2026-12-26 · DNS candidates and PCAP logging on flow workers

- Reuse endpoint and DNS literal searches across candidates. Keep
  exhaustive inspection available for comparison. v1767 passed 1,500
  SV cases, all 35,536 records in the paired application check and
  the paired ET Open replays.
- PCAP output now runs with AutoFP and live workers. A normal output
  shares one writer. Multi output keeps per-worker files and rings.
  The new check compares packet bytes, compression, BPF, retention,
  profiles and invalid options. v1771 passed 4,929 Rust tests, Clippy
  and 120 focused SV cases. The Python suite passed 96 tests.
- The v1759 corpus matched all required decoder, stream, nonallocation
  application and simulated inline counters. The stock SV survey
  still has record differences. See engine/ACCEPTANCE.md.

### 2026-12-26 · HTTP inspection and TCP diagnostics

- HTTP/1 and HTTP/2 share mandatory literal searches by field. Keep
  original ranks for state changes and use the full matcher for every
  candidate. Protocol groups avoid scanning unrelated rules. The paired
  suite now replays the unchanged SV ET Open ruleset in both modes.
- HTTP/2 upgrades release the pending protocol change after the preface.
  Inline urgent drops leave ACK and receive-window state untouched.
  The detailed stream log retains the segment boundaries seen before
  pruning. The new checks cover 96 urgent records and eight upgrade
  replays, including the complete logged PCAP in each case.
- v1759 passed 4,924 Rust tests, Clippy with warnings denied and 96
  Python tests. v1749 passed 3,073 paired SV cases per binary.
  See engine/ACCEPTANCE.md for the larger rule and capture checks.

### 2026-12-26 · Directory replay and TCP content

- Read failures after a valid PCAP header no longer stop later files.
  Compiled rule groups preserve packet, stream and transaction ranks.
  Passive TCP inspects compound content across segments, captures matched
  values and applies flow state updates. FTP data can finish on a peer ACK.
- The v1722 reference and port passed 3,073 paired SV cases each. The
  v1732 run passed all SV cases and stopped during auxiliary checks when
  the target binaries disappeared. Rebuild and repeat the complete run.
  v1736 passed 4,922 Rust tests and Clippy. See engine/ACCEPTANCE.md.
- Check a large unmodified ET Open ruleset on the same captures. Compare
  timing and file metadata as well as alert counts. Continue to use
  the pinned non-ASAN release during the port.

### 2026-12-26 · Probe fragments and tenant startup

The v1710 paired snapshot passed 3,073 SV cases per build and the
ordered transform and analysis checks. The v1721 tree passed 4,921
Rust tests and 96 Python tests with clean Clippy. Keep the 170 DNP3
replays and 264 tenant startup cases in engine/verify.sh. The latter
check both configuration tests and worker initialization, which
disagree on a missing selector. See engine/ACCEPTANCE.md for the
application profile results, including variable sip-method output.

### 2026-12-26 · Flow indexing and ordered transforms

The v1686 paired snapshot passed 3,073 cases per build, including
dataset socket and Lua reload checks. The v1691 compact UDP path
raised throughput on the pinned 10,000-flow sample from 387,694 to
539,634 packets/s. Repeat the installed service comparison separately.
Keep the two application-mode audits and the independent expiry tests
when changing ownership. See engine/ACCEPTANCE.md for variable fields.

The v1709 tree passed 4,917 Rust tests, 96 Python tests, Clippy and
427 targeted SV cases. Two new paired checks cover 93 transform
replays and 540 inspection declarations. Include the bidirectional
JA3 case when changing pattern selection. Check transformed lists
both alone and across multiple rules in a single load.

### 2026-12-26 · Shared datasets and service replay

On rust-rewrite/v1 the v1660 paired run passed 3,073 SV cases per
build including the SMB ownership test. The expanded application check
matched 35,536 records across 248 pairs. The clean v1669 build and
installation passed the Cargo and client checks. Its stock YAML survey
matched application counters on all 2,399 applicable cases. Keep the
strict record comparison alongside the repeat analysis. Review the
10,000-flow service workload in engine/check_swap.py when changing
flow storage or alert serialization. See engine/ACCEPTANCE.md.

Output Lua scripts now resolve the active named sets. Test case folding,
scored records, socket lookup and both successful and failed rule
reloads with check_lua_settings.py, check_dataset_limits.py and
check_dataset_socket.py. The socket acknowledges an attempted rule
load with done. Check ruleset-reload-time and subsequent traffic for
activation. The v1686 working tree passed 4,914 Rust tests, 96 Python
tests and Clippy. Continue comparing the full paired suite after
updates. Keep ASAN follow-up separate until the port is complete.

### 2026-12-26 · Application record and TLS shutdown checks

Run engine/check_application_records.py with the two binaries. It
compares file, protocol, anomaly, drop and flow records on 118 inputs
in both modes. It uses long idle timeouts to retain the packet index
on EOF delivery. Keep replay_corpus.py --applications as an independent
check with default timeouts, including its strict field report. The
v1636 run matched the application counter sets and total record counts.
The v1637 paired suite passed both sets of 3,073 SV cases but its
strict stream comparator found an extra TLS timeout packet. The
follow-up distinguishes the closing direction with detection enabled,
including reset handling and unacknowledged data. The extended TLS
check in check_tcp_counters.py covers 18 captures with and without
detection, in passive and inline modes. See engine/ACCEPTANCE.md.

### 2026-12-26 · TCP shutdown and application output

The optimized v1605 comparison passed all 3,073 selected cases per
engine and compared all 2,208 paired application counter sets. The
v1610 follow-up matched the two flow worker shutdown counters as well
as the stream, non-allocation TCP, decoder, application and IPS checks
in both modes across 1,829 unique inputs. Run check_tcp_counters.py
to check synthetic packet delivery and transaction lifetime. Enable
--applications in replay_corpus.py to compare file tracking, anomalies
and application output on the same inputs. This is an additional
profile. Enabling file loggers can change transaction cleanup. See
engine/ACCEPTANCE.md for the baselines and outstanding comparisons.

### 2026-12-26 · Tenant and decision checks

The optimized target/staged1595 build at 1699232e2e with local changes
passed 3,375 schema-checked SV cases with 96 skips. Against release
1699232e2e and SV 4419875ec both sides produced 1,263,914 non-stats
records. Counts alone do not establish equivalence. Use
target/recordsstock1595.json and target/varstock1595.json to inspect
the flagged cases. The tenant socket suite compares shared datasets
and reloads. Run engine/check_decisions.py with the two binaries for
the ordered decision and file-store checks. The remaining work includes
stream and flow lifecycle counters and full deployment checks.

### 2026-12-26 · Matched IPS counters and tenant rules

The clean source under target/source.8DRbSSpy passed bare Cargo build
and test, including 4,897 tests. It precedes the tenant changes below.
Run audit_counters.py on target/flows.7l0kgwde (passive) and
target/flows.1v5h3idz (simulated IPS) with --require decoder
--require app_layer --require tcp.reassembly_gap --require ips.
All four checks passed on the same manifest. Keep the other fields
in the report. Flow retirement, timestamps, assignment to EVE files,
stream diagnostics, memory and exception annotations still differ.

The subsequent tenant loader accepts decoder, host and dataset rules.
Both tenant and default reloads can refer to named datasets in other
active rule groups. Validate with check_tenants.py and
check_tenant_socket.py. Continue comparing unchanged settings, EVE
records, flow work and staged execution. See engine/ACCEPTANCE.md.

### 2026-12-26 · Passive application counts and simulated IPS replay

On rust-rewrite/v1, still uncommitted at 1699232e2e against SV
4419875ec, the release configuration survey passed 3,375 and skipped
96. All 2,399 final application trees matched. The passive run on
the distinct captures now matches application counters, decoder
counters and worker timeout injection totals. The flow audit flags
41 inputs including 38 with different expiration reasons. Keep
the other fields visible. In particular, some reference UDP records
carry a stream_midstream annotation that differs across runs.

Use replay_corpus.py --simulate-ips for a second pass on the same
inputs. Work through both ips.drop_reason and the application trees
with audit_counters.py. Check protocol recovery across confirmed gaps,
parser error policy and pending protocol changes. check_tcp_counters.py
compares parser anomalies with packet numbers and directions. See
engine/ACCEPTANCE.md for artifacts and the earlier paired failures.

### 2026-12-26 · Tenant control, flow retirement and application progress

Runtime tenant updates publish rules and routes together. Check
register, reload and removal with check_tenant_socket.py for direct
and VLAN selection. Threshold slots of unchanged groups stay live.
The manager now accounts for occupied rows, spare batches and actual
recycler queue depths. Expiration still follows the deadline index.

Use replay_corpus.py with the release reference and audit both numbered
flow files and stats. The 1,829-input run in target/flows.ot66idrd
matched the complete decoder tree, flows_evicted_needs_work and
flows_evicted_pkt_inject. It recorded 106,829 flows on each side.
55 inputs still have differences in flow records. Distinguish time
and owner changes from parser errors, gap flags and transaction IDs.
The paired stream check also covers inline Fast Open reuse, where the
number of timeout packets alone cannot identify a wrong flow owner.

### 2026-12-26 · Live limits, datasets and flow queries

Use the control socket to resize the nine reported limits, operate on
the active dataset registry and query flows by their emitted EVE ID.
The flow query runs on each owner after the frames already queued.
There is no per-packet mirror of the flow table. Check both full flows
and compact UDP entries. Dataset reload reuses compatible mutable sets
within a tenant. A failed replacement leaves the current generation
available. See the paired checks in engine/verify.sh.

The corpus audit now includes a zero-packet stats record for an empty
capture and compares the complete decoder tree. Use check_tcp_counters.py
to test the acknowledged sequence position, protocol changes, stream
depth and overlap accounting. check_workers.py also compares the link
headers of fragmented input in single and AutoFP modes. Keep comparing
raw counters and records outside those checks. The survey can pass even
when protocol metadata, counters or packet ownership still differ.

### 2026-12-26 · HTTP memory, flow ownership and stock configuration

The HTTP admission path shares connection, transaction, header, body and
file reservations among workers. The range index has its own hash, spare
slots, delayed bytes and expiry. See engine/check_http_ranges.py. The
paired tests include incomplete objects, memory failures and their flow
labels, counters and exception policies.

Use survey.py --config to repeat the survey under the release YAML.
audit_counters.py compares final stats. replay_corpus.py and
audit_flow_files.py compare single-mode flow logs by owner, identity,
parent relationships and content. Preserve raw reports, including the
empty capture exit. Compare against a second C run before attributing
scheduling differences. See engine/ACCEPTANCE.md.

### 2026-12-26 · Flow maintenance, capture files and single-mode EOF

The optimized pair in target/compare.2eocPTkH passed 3,073 SV cases per
build and 2,208 application counter comparisons. The full surveys at
target/survey.7zzhbcpe and target/survey.hv5uvf62 each produced 1,263,914
non-stats records on their shared passes. Inspect target/records1478.json
for field and ID differences. The independent live and queue checks cover
delayed detection, reload, shutdown, deletion and interruption.

Subsequent changes added AutoFP directory replay, explicit handling of
empty filter results and the single-mode EOF cursor for application logs.
Keep the changed-mode diagnostics separate from unchanged SV. See
engine/ACCEPTANCE.md for the command lines, comparison scope and remaining
differences.

### 2026-12-26 · Shared worker state, scheduler and startup reports

Host and IP-pair operations, thresholds, datasets and tags now work
across detection workers. Recheck single-worker and AutoFP results
separately. Only the first worker to insert a key gets a dataset alert.
The worker comparison also checks cache memory, the shared bitmap cap
and packet numbering. The scheduler supports hash, ippair, ftp-hash and
both legacy aliases. See engine/ACCEPTANCE.md for the comparison limits.
Startup reports now cover stream and application settings, rule grouping,
dataset loading and IP reputation. The survey at target/survey.raiq3ww7
passed 3,375 cases with 96 skips and six missing engine messages before
the scheduler and heartbeat updates.

### 2026-12-26 · TCP memory pressure, diagnostics and SMB state

The Rust engine accounts for preallocated segments, per-worker cache
returns, packet headers and growth of reassembly windows. Failed segment
allocation and buffer growth take distinct reporting paths. Startup now
reports effective stream, flow, fragment and exception settings.
Per-session SMB caches track lookup order and evict by capacity. SMB1
RPC calls can outlive the pipe and file reads share their offset budget
with pipe reads. See engine/ACCEPTANCE.md for the comparisons and limits.

### 2026-12-26 · Live interface settings and TCP inspection

Restored Linux NIC offload handling with shutdown and startup-error
cleanup. Fixed duplicate firewall errors and taught the release audit
to verify the archive revision metadata. Packet lookup now queues
timeout delivery after the current packet's loggers. Pending TCP work
precedes ordinary shutdown recycling. Inline rules scan the configured
window and the stream.reassembly.raw and stream.drop-invalid switches
affect inspection and verdicts. The latest survey passed 3,375, skipped
96, and found no within-flow or shared-ID ordering differences.
See engine/ACCEPTANCE.md for remaining differences and control runs.

### 2026-12-26 · Files, transaction delivery and startup diagnostics

Preserve non-UTF-8 filenames, file IDs in SMB inspection order and
per-input EVE filenames. Deliver HTTP reset and EOF events, HTP request
line anomalies, TCP gap diagnostics and TLS early data at the corresponding
inspection stage. Added paired Lua settings, CLI MTU checks, revision
stamping for source archives and a secondary full-record comparison for
survey paths, synthetic clocks and IKE set order. The latter retains every
strict difference. See engine/ACCEPTANCE.md for the C repeat and results.

### 2026-12-26 · Packet delivery and full-record comparison

The staged survey in target/survey.49vjem67 passed 3,375 and skipped 96.
All 2,399 application counter trees matched. The full-record comparison
flagged 201 cases, down from 427. See engine/ACCEPTANCE.md for the
breakdown and the separate repeated reference run. Preserve the strict
comparison when investigating scheduling, paths and unordered collections.

Follow-up work covers replay clocks, HTTP EOF and file callbacks,
SMB response status and pipe inspection, SYN/ACK handling, gap reporting,
TLS versions over CONNECT and encrypted records. Keep ASAN work for
after the port. Use the uninstrumented C release for paired comparisons.

### 2026-12-25 · Flow expiry, settings and complete event comparison

- target/compare.612PaoJW passed 3,073 paired cases per build plus
  fragment capacity, proxy addresses, settings, registry and CLI checks.
- Run engine/audit_records.py alongside engine/audit_events.py after
  a paired survey. The complete event check also compares ID associations
  and per-flow order. The initial target/records1319.json findings are in
  [ACCEPTANCE.md](engine/ACCEPTANCE.md). Skips and differences beyond the
  SV assertions still count against the drop-in goal.
- Preserve JSON object order when building the engine independently.
  check_inventory.py compares the command-line keyword reports as bytes.
  check_swap.py measures launch to the first complete alert, compares
  all alert and final flow fields and checks packet accounting.

### 2026-12-25 · Threaded FTP and paired Ethernet interfaces

- Keep TCP ports in the worker hash. engine/check_ftp_workers.py verifies
  control and transfer relationships using the ordered C reader as its
  baseline. The staged survey in target/survey.388e7ero passed 3,375 cases
  and skipped 96. All 2,399 application counter trees still agree.
- For AF_PACKET tap and IPS delivery use engine/check_packet_copy.py in
  a disposable network namespace. The commands and trace directories are
  in engine/ACCEPTANCE.md. The IPS pair shares flow state in both directions.
- Modbus hook timers can fire during the reference replay. Keep complete
  event comparisons with a matching reference run, plus a separate
  long-timeout run that holds the connections until EOF.

### 2026-12-25 · File ranges, stream shutdown and Unix log receivers

- The POSIX strict survey stages the event schema and rejects a missing
  or disabled validator. Compare target/survey.hv5uvf62 on the release
  reference with target/survey.ekd78h2k using engine/audit_events.py.
- Run engine/check_detection_sessions.py for TCP probes and resets,
  engine/check_http_ranges.py for HTTP/1 and HTTP/2 files, and
  engine/check_log_sockets.py for local stream and datagram consumers.
  Pass the two binaries in reference, native order. The socket tests
  require permission to bind local Unix sockets.
- Keep EVE output and file storage independent. Reconstruct ranges
  across workers before emitting the completed file and its digests.
  Count a request identified on the reset ACK without closing the
  parser on an empty response. A midstream probe registered only for
  the opposite direction leaves detection pending.

### 2026-12-25 · Protocol counters, distribution rules and CI

- Follow the [Cargo job mapping](engine/CI.md) for native, MSRV, clean
  release, 32-bit, packaging, offline and private live tests. The bare
  build runs from a source archive without src or Autotools inputs.
- Run engine/check_shipped_rules.py for distribution rules and rule
  loading. engine/check_protocol_events.py checks ordered parser events,
  file records, flows, counters and decoder thresholds. The paired
  helper runs both and compares every final application counter.
- The staged survey in target/survey.ld5e7x0q has the same dispositions
  as target/survey.hv5uvf62. See target/audit1246.json for outstanding
  event, file and delivery differences. The TCP state retest and the
  cross-run FTP comparison are described in the acceptance log.

### 2026-12-25 · SMB, host state and Cargo staging

Rechecked TCP checksum policy, host and IP-pair quotas, PCAP ring restarts,
pass logging, rejection actions, FTP replies, SMB file close and RPC pipe
handling. The 14 paired SMB replays match 15,156 transactions and 284
files. See engine/ACCEPTANCE.md for timer handling and the remaining
full-survey event differences.

The staged survey in target/survey.lhh4xhwd matches every disposition in
the source-tree run. Three SV preconditions and one source inspection use
the historical files under src/. They are test fixtures only. The clean
Cargo build excludes them. A native Lua unit test checks the documented
hashlib exports. The Windows GNU target links all four binaries and test
harnesses with the Npcap import library. Execution on Windows remains open.

### 2026-12-25 · Shipped binaries, transaction actions and inline policy

The independent build passed bare Cargo and relocation tests including
both linked C and C++ clients and plugin examples. The four optimized
executables ran the same replay workload as the release reference. Peak
memory and startup time were lower, but throughput still needs work.
See [the acceptance record](engine/ACCEPTANCE.md) for numbers and caveats.

Use Rust 1.89 or newer with the locked dependency set. Sphinx obtains
the version from Cargo and the rule examples run against the selected
binary. Recheck both after editing the manual. DNS and SSH now share
packet and transaction action bookkeeping. The private NFQUEUE test
covers a packet filter and an application policy on a DNS request. Both
checks verify actual datagram delivery and the matching EVE flow IDs.

### 2026-12-25 · Installed services, NFQUEUE and AF_XDP

The Linux capture source uses Rust-owned pcap and AF_PACKET readers,
direct netlink NFQUEUE queues and optional libxdp receive rings. A small
libxdp shim isolates its inline ring operations. Read engine/README.md
and engine/ACCEPTANCE.md for the exact startup, service, queue, Landlock
and inventory checks. Both builds reached the same UMEM allocation error
in the private namespace. AF_XDP packet delivery and NFQUEUE replacement
remain unverified. All 61 run mode lines match. Use --build-info to
distinguish available backends. The SMTP comparison now includes an
explicit long-timeout replay and checks 12,084 alerts across 184 replays.

### 2026-12-25 · Parser registration, hooks and frames

The Rust engine now lists hooks and frames according to the selected
transport and parser modes. The CLI check compares 24 inventories and
loads 401 frame and hook rules. Stream frames follow the acknowledged
offset, including end-of-stream packets. Transaction hooks preserve
direction, progress, packet limits and FTP parent relationships. SMTP
keeps the last reply across a pipelined command and distinguishes
parser completion from closing the TCP session. HTTP transport
selection keeps its shared pattern group exception.

The paired run in `target/compare.90Z9zQEE` passed 3,073 SV cases on
each build and all subsequent checks. `target/survey.84i0u0gc` passed
3,375 with 96 skips. The additional SMTP and timestamp changes passed
12,019 ordered alerts in 183 hook replays, 4,773 Cargo tests and strict
Clippy. See engine/ACCEPTANCE.md for the inventory and audit. Remaining
work includes runtime configuration, live capture and mixed rule order.

### 2026-12-25 · Clean build, test inventory and flow comparisons

The clean tree in `target/source.BQa94ReD` built all four optimized binaries,
both embedding libraries and passed 4,757 tests. It excludes the legacy
C application and the old Cargo templates. Removed 37 Autotools build
inputs. At this checkpoint src/ was retained for review. The baseline in
a separate checkout is still required to build a C reference. The historical
CI and documentation references to configure need review.

`engine/legacy/registrations.tsv` records 2,834 C and 1,482 Rust registrations.
The comparison checks the Git revision for 142 moved or adapted tests,
including doctests. Missing cases, filtered tests and skipped tests fail
the clean build check. All 4,764 tests passed after the protocol changes.
The clean staging run and live checks are in [engine/ACCEPTANCE.md](engine/ACCEPTANCE.md).

`target/compare.OMB6F2zf` passed 3,073 SV cases per engine after port
group selection. The subsequent strict TLS comparison caught an EOF
transition on an aborted parser. Preserving the last phase restored the
reference alert. Worker clock barriers, ICMPv4 quote association,
bypassed handshakes, MQTT pickup, TCP retries and EVE type selection
now match directional counts in the eight outliers from the event audit.
HTTP detection at EOF and per-chunk request diagnostics passed 968 SV
cases and 13 controlled exchanges. Rerun the survey and event audit
after changes to the worker clock or application delivery.

### 2026-12-25 · Resource accounting, logger lifetimes and rule modules

`target/compare.hxW2FRvR` passed 3,073 SV cases per engine and all
follow-up comparisons. `target/survey.qnlwb06o` repeated the 3,375 passes
and 96 skips. The record audit still has differences. Changes include
libmagic, core limits, flow MAC histories, worker buffer reuse, tenant
configuration, log rotation and idle flushes, stream SACK accounting
and typed plugin storage.

Since that run, packet keyword plugins can participate in rules, listings
and tenant reloads. Queued jobs get independent output contexts.
Detection profiles feed group analysis and inspection recursion limits
apply to packet and transaction searches. Cargo and strict Clippy passed
before the queued plugin changes. The registration check in
`target/unit.RzwqL2Rf` counted 2,808 ported C tests, 26 remaining C
registrations and all 142 moved Rust tests.

### 2026-12-25 · Header buffers, parser constraints and engine diagnostics

`target/compare.5P7FF8us` passed 3,073 SV cases per engine and the
follow-up comparisons. Protocol selection now respects keyword order.
JA3, JA3S and JA4 can inspect either TLS or QUIC. Header buffers retain
their protocol on generic IP rules. Engine logging handles console, file,
local syslog, environment overrides, text filters and Lua locations.
Initialization keeps the operator YAML visible through conf-get.

`target/survey.m1ju66gt` matched the C release's 3,375 passes and 96
skips, including EVE creation in the invalid tunnel configurations. See
`target/audit1069.json` for remaining record differences. Cargo and
Clippy passed in `target/frames`. The registration check in
`target/unit.wccRn2OJ` matched 2,705 C registrations and 142 moved Rust
tests. There were 129 C registrations left at this checkpoint.

### 2026-12-25 · Dataset limits, nested fragments and startup logs

`target/compare.d1OJm7dq` passed 3,073 SV cases per engine. New
comparisons cover dataset table recycling and saved order, the startup
directories for each run mode, nested fragments and 45 engine log
configurations. The literal matcher now reuses memchr for binary and
case-insensitive searches, including overlapping retries. See
`target/alt1054-unit`, `target/alt1054-lint`, `target/python1054.log`
and `target/unit.9yJTwakA` for the preceding Cargo, Clippy, Python and
registration checks. That inventory mapped 2,607 C registrations and all
142 Rust moves. 227 C cases were pending.

`target/survey.6bb_gztt` passed the same 3,375 cases as the C release
reference and skipped 96. `target/audit1055.json` reports 11 differences
in main EVE file presence and eight in flow traffic. Moving stream and
HTTP configuration before output startup and EVE option validation after
opening the destination resolved the 11 file differences in a focused
rerun. Recheck on the full survey. Defer the separate sanitizer run
until after the port.

### 2026-12-25 · Configuration, fragment policies and application events

`target/compare.V28icJgP` passed 3,073 cases per engine. The paired
checks now cover revision and generator fields, tag lifetimes, standalone
and relative base64_decode, worker clocks, preliminary FTP replies and
52 reassembled UDP payloads under 13 OS names. The HTTP/1 file group
checks ordered HTTP, alert, fileinfo and anomaly events in 502 cases.

The broader survey found a regression in config-includes. Dotted names
now update literal paths in the existing tree. The event-based YAML
reader preserves spelling, nulls, duplicate fields and overrides.
`check_yaml.py` matched 46 invocations. The FTP data parser waits for
actual payload before starting a transfer. `check_ftp_channels.py`
matched 32 records, including empty and wrong-direction connections.

`target/alt1048c-unit` passed 4,443 Cargo tests and Clippy was clean.
`target/unit.BAUSByBj` maps 2,545 C registrations and all 142 legacy
Rust registrations. 289 C cases remain. `target/survey.z92o_l42`
passed 3,375 cases with 96 skips. `target/audit1048.json` still finds
16 protocol, 16 anomaly, 11 traffic and four alert delivery differences.
The traffic count includes ipv6-malformed-fragments-29, added since
audit1043. Check packet and flow accounting before closing reassembly.

### 2026-12-25 · Address matching, host state and capture jobs

The port uses a compressed binary tree for IPv4 and IPv6 network
selection in HTTP, stream host policies and reputation files. The
first occurrence of a prefix wins. An exact host record owns all its
reputation categories. Modbus now uses the shared per-direction probe
ports and waits for complete responses. Host and pair bits retain the
first deadline in microseconds. Raw HTTP replacement rules run in
packet inspection after identification, once per matching packet.

`target/compare.kWx7GUyK` passed 3,073 cases per side including new
reputation and bit comparisons. `target/survey.dy1y1c_8` passed 3,375
with 96 skips. The detailed comparison still has differences, including
54 protocol cases. Follow-up work covered raw edits and checksums,
capture cleanup, tenant selection and Unix queue settings. See
`target/queue.bhvvsohx` for paired finite jobs and the additional
Rust directory interrupt test. The C release failed while resetting
after an interrupt in `target/queue.y6it7yd0`.

`target/alt1034-unit` passed 4,201 tests with Clippy clean. The
inventory in `target/unit.LMXgg7LE` maps 2,309 C cases with 525
registrations left, plus 142 Rust moves with none pending.

### 2026-12-25 · TCP sessions, HTTP files, CPU placement and detection

The native unit inventory now accounts for the TCP session cases from
`src/tests/stream-tcp.c`. The state machine handles alternate SYN/ACKs,
midstream pickup without an observed SYN, closing FIN validation and
the initial ACK base for two active directions. A FIN consumes sequence
space without increasing the bytes examined by protocol detection.
Conditional PCAP queues contribute to the sampled reassembly peak.

`target/compare.nd3U4a2A` passed 3,073 cases per side including the
corrected TCP comparison. Subsequent changes cover HTP parser and file
tests, worker CPU masks, scheduling priorities and the application
protocol registry. Session tests compare protocol selection for each
packet. The new binary check covers the same sessions, all 28 HTTP
methods with space and tab, and port-specific detection thresholds.

`target/survey.orfqdzy6` passed 3,375 with 96 skips. Comparing EVE found
five new directional protocol differences. Rechecking the acknowledged
client prefix corrected all five in `target/hh1021-rust`. The fresh
registration inventory `target/unit.ow4I4Mim` maps 2,175 C cases and
leaves 659. Continue with parser and detection tests. The reference
release runs without ASAN pending the end of the port.

### 2026-12-25 · Sparse reassembly and TCP traces

Reassembly keeps sequence-ordered segments after a gap, charges their
descriptors and payload to the shared budget, and promotes them without
reserving the same bytes again. A failed reservation leaves previous
blocks readable until the caller applies the exception policy. Conditional
PCAP history now shares this budget. The detailed stream logger reports
wire sequence progress separately from the consecutive parser cursor.

The complete paired run `target/compare.ZlLvki84` passed 3,073 per side.
After the queue changes `target/survey.lyhvjk3o` passed 3,375 with 96
skips. The stricter run `target/compare.rDWKckCq` found an extra failed
application protocol on `firewall/tcp-session-equivalence`. An ACK of a
FIN counts in sequence space only. The corrected `target/fin991b-rust`
flow agrees with C and `target/regions991.log` matched 47 detailed traces.
`target/alt990-unit` passed 3,876 and Clippy passed. The registration
inventory `target/unit.ea8TWOCH` links 1,996 C cases, leaving 838.
Continue with the TCP state machine and parser tests. ASAN is deferred
until the port is complete.

### 2026-12-25 · Packet decoding, receive windows and reassembly

The decoder shares IPv4 option validation with `ipopts`, PPP session
dispatch with discovery diagnostics, and the fixed IPv6 header parser
with quoted ICMP data. The IPv4 fragment join preserves the original
checksum error. The receive window accounts for outstanding SACK ranges.
Urgent pointers follow receiver policy and move with the stream on a
direction swap. Inline edits preserve the out-of-band octets on the wire.
Resolving a queued overlap now preserves the selected bytes when a gap
closes. Inline inspection can use data on both sides of the gap.

`target/alt977-unit` passed 3,810 tests and Clippy passed with warnings
denied. `target/unit.RUeJiGTw` maps 1,932 of 2,834 C registrations, with
902 remaining. `target/reasm977.log` passed 401 focused SV cases. The
preceding full comparison `target/compare.zJmSDEqB` passed 3,073 cases
per engine. `target/survey.wyvoicfx` passed 3,375 with 96 skips. The
paired output audit still shows four scheduling-dependent delivery
differences. Continue with the streaming buffer, session and parser tests.
Keep ASAN follow-up separate until after the port.

### 2026-12-25 · Flow admission and threshold actions

Plain IPv4 UDP flows now use small records between deliveries. Protect
recently active flows at the memory cap. When admission fails, retain
packet inspection and address tracking subject to the configured policy.
The new paired checks exercise six budgets, 18 IDS and IPS combinations,
173 declarations, 666 inline threshold alerts and 1,820 external filter
alerts. The original 300,001 packet replay matches all 100,001 alerts,
including 811 with no flow id. See `engine/check_flow_memory.py` and
`engine/check_threshold.py`. Expanded sessions and concurrent workers can
still reach pressure at different packet numbers.

The preceding full comparison in `target/compare.aUDgg5qO` passed 3,073
cases per build. A single extra reference shutdown alert in the prior
comparison did not recur in 24 focused replays. The pressure changes
passed 3,375 cases with 96 skips in `target/survey.oys4hva5`. The
supplementary audit still finds four alert delivery differences under
automatic scheduling. The single-worker replays agree. Cargo passed
3,554 tests, Clippy passed, and Python passed 50 tests. The inventory
in `target/unit.T8SDkc74` maps 1,680 C registrations, leaving 1,154 open.

### 2026-12-25 · Session rules, SSH delivery and SMTP limits

Match `tcp.session` against the phase at the packet and preserve the
closing bit separately. On application headers, the current protocol
restricts the packet test. Passive SSH identification needs an acknowledged
prefix. Progress on parser failure stays at the failing phase. A complete
NEWKEYS header moves one side to session. Both sides have to reach that
point for encryption bypass. The paired checks now include partial
banners in both directions and compare alert placement and protocol labels.

SMTP now accounts for recipient count and storage across live envelopes.
See `engine/check_recipients.py` for paired warning and event checks.
The content and PCRE paths implement the original relative cursor and
backtracking cases. A missing closing parenthesis is diagnosed separately
from a missing option terminator.

`target/paired914.log` passed 3,073 cases per engine and the postchecks.
`target/surv921.log` passed 3,375 and skipped 96. After the SSH changes,
`target/sv934.log` passed 993 cases and `target/flow934.log` matched
123 session declarations and 1,078 alerts in addition to the flow rules.
`target/unit.mftwzztH` maps 1,606 direct C test ports. Continue with
the remaining 1,228 registrations and the event differences identified
by `engine/audit_events.py`. See `engine/ACCEPTANCE.md` for the evidence.

### 2026-12-25 · HTTP and SMTP file inspection, legacy HTTP tests

The HTTP/1 tests now deliver original request and response fragments to
the parser. They cover repeated header inspection after trailers, raw
host precedence, file data, compressed SWF prefixes, relative searches
and transport selection. Multipart inspection tracks open and closed
parts separately. The file-size check can advance before the buffered
data is retired. See `check_http_config.py` for split-delivery comparisons.

The SMTP rule path distinguishes packet conditions, firewall hooks and
MIME transaction inspection. Track SIDs and selection separately for
open and closed attachments. Explicit client-bound file selectors on
their own have no SMTP file matcher in the reference. They can alert on
every client-bound packet. Emit a diagnostic when using this behavior.
The differential checks exercise file, transaction and flow scopes and
verify the bytes written by both engines. The previous TLS date tests
now cover signed epoch inputs and the calendar rollover rules too.

`target/paired904.log` and `target/surv904.log` cover the pre-SMTP
checkpoint. After the additional file changes `target/alt914-unit` passed
3,173 tests, `target/alt914-lint` passed and `target/sv914.log` passed 426
cases. `target/unit.bcA9hAcI` accounts for 1,302 direct C test ports and
1,532 outstanding registrations. Continue converting tests by behavior.
The broad survey still has EVE differences. See `engine/ACCEPTANCE.md`.

### 2026-12-25 · Signature loading, TCP shutdown and frame inspection

Keep duplicate detection per tenant across files. A strictly newer
revision replaces the previous rule. Count both successful loads and
retain only the newest rule for inspection. Equal or older revisions
are parse failures. Sorting preserves reference order for ties.
Directional buffers and filesize share validation. The TLS tests feed
the same three records as the original certificate tests.

An early server ACK must not initialize sequence or window state before
the SYN/ACK. Ignore invalid acknowledgements for state transitions.
Maintain window accounting across packet filtering. At shutdown HTTP
drains retained bytes after a confirmed gap unless a peer reset cut off
the remaining run. Single mode associates EOF alerts with the capture
cursor and idle alerts with the flow clock. SMB transfer frames can
match before the record completes. Keep the frame identity and suppress
repeat alerts.

target/alt893-unit passed 2,691 tests with none ignored. Clippy and
50 Python tests passed. target/unit.X3AhXuTF recorded 823 direct C
ports, 2,011 outstanding C registrations and no pending Rust registrations.
See engine/ACCEPTANCE.md for clean build, live and comparison results.

### 2026-12-25 · Application rules, payload search and offline workers

Application protocol rules use the detected carrier and direction.
Content parsing, search windows, pattern selection and the corresponding
analysis reports share the compiled rule state. The per-tenant payload
index preserves signature order and full match verification. Raw TCP
inspection tracks acknowledged data through shutdown and retains state
across rejected handshakes.

Offline PCAP defaults to autofp. Configured affinity worker counts and
ratio selection have twelve paired checks. Workers share a reassembly
limit and keep tunnel datagrams together. See engine/README.md for
ordered fallbacks. target/alt873-unit passed 2,595 tests, none ignored.
Clippy and 49 Python tests passed. target/unit.y0XQnrk1 records 735
direct C test ports and 2,099 remaining registrations. See
engine/ACCEPTANCE.md for the replay results and remaining differences.

### 2026-12-25 · Transport selection, IP matching and flow state

Transport, detection-port and detection-only settings now affect parser
selection and protocol alerts independently. IP protocol names, aliases
and numeric filters are compiled into the header. A non-transport IP
packet can match network conditions without acquiring a flow. Flow
tests distinguish wire fragments from reassembly. Raw stream alerts
inherit the capture cursor at single-mode EOF.

target/paired816.log passed 3,070 cases per side and the additional
comparisons. target/survey.mkm95dd7 had 3,375 passes, 96 skips and
zero failures. target/audit816.json has 10 delivery differences.
See engine/ACCEPTANCE.md for comparison scope and further gaps.

The subsequent flow variable changes add named integer operands,
separate bit and integer ordering, anonymous OR-list writes and
packet-by-packet unsets. target/var821.log passed 100 SV cases.
target/variables823.log matched 508 declarations and 115 alerts.
target/alt822-unit passed 2,402 tests with zero ignores. Clippy and
49 Python tests passed. target/unit.YRK22Z4E has 548 direct C ports
with 2,286 C registrations left. Rust registration coverage is unchanged.

### 2026-12-25 · Legacy Rust tests and protocol registration

target/unit.Uw9uRrn3 accounts for all 1,482 reference Rust registrations
by harness and name or by 142 explicit moves and adaptations. This is
registration coverage. It does not guarantee identical runtime behavior.
419 C tests have direct ports and 2,415 C registrations remain. The
alt776 run passed all 2,271 Cargo tests with no ignores, Clippy and 49
Python tests. The C and C++ utility, plugin and embedding checks are in
target/emb764.log. See engine/INTEGRATIONS.md for the API mapping.

target/paired776.log passed 3,070 cases per side plus postchecks,
including 743 protocol and rule option checks and 965 DNP3 alert
deliveries. target/survey.rva8x2kh passed 3,375 with 96 skips.
target/audit776.json still shows delivery, protocol, file, traffic
and event discrepancies. See engine/ACCEPTANCE.md for the breakdown.

DCE/RPC tracks pending bind results by call and context ID. SMB and
NFS share a bounded file queue that keeps the new tail of an overlap.
Recognize DNP3 base-zero object numbers. Some invalid DNP3 object
filters are accepted but omitted by the reference. Emit a warning when
reproducing that behavior. Protocol header validation now checks enabled
transports and carriers. Check the packet path separately for each mode.

### 2026-12-25 · Compiled rule headers and transaction limits

Address groups and ports compile into inclusive sorted intervals. Apply
exclusions per address family and validate variable definitions even
when unused. engine/check_headers.py covers 111 exit checks and 1,148
alerts from 80 headers. target/paired721.log passed 3,070 cases per side
with 42 version-specific subtest skips on each side and all postchecks.
target/survey.dah69jfw passed 3,375 with 96 skips. target/audit721.json
still shows 11 delivery differences but the main log alert counts,
signature IDs and actions agree throughout the 3,375 shared passes.

The subsequent native740 build passed 2,202 Cargo tests with one ignored,
47 Python tests and Clippy. target/unit.ILGQK7gw accounts for 416 C
registrations and 96 Rust test moves. Remaining are 2,418 C and 57 Rust
registrations. See engine/check_legacy_tests.py for verified registration
names and reviewed native adaptations. The migrated packet cases use the
original wire data. The RDP state cases feed complete messages and check
the lifetime of records owned by the Rust queue.

DNP3 and SMB use the reference Rust field parsers. TLS shares certificate
time formatting. MIME reports truncation only at the processing limit.
LDAP now records exchange and parser events, bounds event-only transactions
separately, and absorbs gaps within skipped messages. PostgreSQL resumes
after a gap on a complete message. target/pg740.log passed 208 focused
cases. See [ACCEPTANCE.md](engine/ACCEPTANCE.md) for coverage details.

### 2026-12-25 · Migrated plugins and embedded applications

See [INTEGRATIONS.md](engine/INTEGRATIONS.md) for the capability map.
The host API runs the packet engine behind a synchronous per-frame call.
It returns inline decisions, masked marks and accepted packet edits. C
modules can receive typed records, add EVE fields and register TCP
parsers. Rust owns the packet worker, transaction pairing and output.
All nine migrated examples passed locally. These interfaces require
recompilation and cover a subset of the extension points.

target/paired699.log and target/compare.hZuVKFLb passed 3,070 cases on
each side with 42 version-specific subtest skips each and all postchecks.
target/survey.if20yw2a passed 3,375 cases with 96 skips and no failures.
See target/audit699.json for the same event differences as audit674.
target/source.dWdsJP3F passed bare build and 1,949 Cargo tests with
one ignored. target/release.oq0p0tzg tested the packaged examples,
including shared and static two-device live hosts. See
[ACCEPTANCE.md](engine/ACCEPTANCE.md) for timing and inline limitations.

### 2026-12-25 · Detection, TLS and packet tests

On the same rust-rewrite/v1 worktree and revisions above, target/paired674.log
passed 3,070 cases per build, with 42 version-specific subtest skips on each
side and all postchecks. target/compare.a5XMMD3i contains the paired results.
The complete survey target/survey.p1rr39ow passed 3,375 with 96 skips and
no failures. target/audit674.json against target/survey.hv5uvf62 found no
differences in main log alert counts, signature IDs or actions among the
3,375 shared passes. Eleven cases still differ in delivery, five in alert
metadata and 41 in file metadata. See engine/ACCEPTANCE.md for details.

Rust now shares HTTP/2 header and frame processing, NTP, RFB, MQTT,
integer, VLAN, transform and byte extraction logic with the reference
adapters. A per-packet queue applies alert order and limits across TLS,
HTTP, stream and packet rules. Recheck flowint-isnotset, the TLS pass
cases and event order when changing engine/driver.rs or engine/tls.rs.
engine/check_protocol.py tests MQTT topic limits and TLS and VLAN
alert contents against both builds.

After the survey, target/bt677.log passed 847 focused SV cases. All 18
additional rule-load checks agreed on exit status. cargo test --locked
passed 1,941 with one ignored, Clippy with warnings denied was clean
and 46 Python tests passed. engine/legacy exercises the original byte
and length fixtures through decoding, reassembly, detection and output.
target/unit.m76fIV0e reconciles 207 C registrations and 55 relocated
Rust tests. 2,627 C and 100 Rust registrations still need work. Next
compare native transaction and file tracking tests with rust/src and
extend the differential checks to the outstanding log differences.

### 2026-12-25 · HTTP exchanges, configuration and legacy test coverage

target/paired639.log and target/paired647.log passed 3,070 cases per
build, 42 version-specific subtest skips on each side and all postchecks.
The HTTP exchange group checks the order of alerts, file and anomaly
records on each connection, protocol transitions, TCP states and counters.
All 265 flows in bug-2482-01 agree on TCP state. See engine/ACCEPTANCE.md
for the synthetic expiry time comparison.

The survey now checks each batch against SV's totals. SV prints OK for
pgsql-80x-default-notice even though its only check is skipped on 9.0.
Earlier 3,376/95 and 3,387/84 totals include this case as passed.
target/survey._n3pmlh8 passed 3,375 with 96 skipped, target/survey.hv5uvf62
passed 3,386 with 85 skipped. Neither had failures or deferred cases.
target/audit647.json compared the main EVE files for all 3,375 shared
passes. Signature IDs, actions and alert counts agreed. Fourteen cases
differed in alert packet, direction or transaction association. Repeated
reference runs also vary in some cross-flow cases. The subsequent
target/http649.log passed 1,047 cases including corrections to HTTP/2
stream constants and HTTP/1 individual header timing. Both now match
the reference packet numbers in http2-keywords2 and prefilter-multibuf-multipkts.

Core sizes follow ParseSizeString. Protocol limits reuse get_memval.
The DNS keyword path shares enum and indexed comparisons. The native
event derive retains the ID and name mappings without the FFI callbacks.
POP3 resumes incomplete multiline, authentication and RETR input and
re-probes after gaps. TLS versions and FTP response lines use shared
helpers. target/multidev.sxg5uq1a passed six private live comparisons,
including worker names for a long interface and full names in logs.

target/tpl651-unit passed 1,681 tests with one ignored doctest. Clippy,
46 Python tests and the legacy cargo check with tests passed. See
target/unit.efB2JR4U for the test inventory. The moved test report
checks source against the pinned revision. 149 Rust registrations and
2,831 C registrations remain unmapped. These are reconciliation counts,
not estimates of missing engine behavior. Keep ASAN follow-up separate
until after the port.

### 2026-12-25 · DNS, raw stream alerts, SSH and one-sided capture

target/paired621.log passed 3,051 cases per build including postchecks.
target/paired632.log passed 3,066 on each side, with 42 version-dependent
subtest skips each. All postchecks passed using the release reference.
target/compare.SDkyCiqt/build-info.txt records versions and features.
target/fix632-unit passed 1,612 tests with one ignored doctest. Clippy
with warnings denied and all 41 Python tests passed.

Packet and raw stream alerts share the ranked packet limit. A stale
reset cannot close an established default-policy connection. An accepted
reset releases the preceding stream data. SSH banner detection now
tracks the first recognized side, parser failure and inline policy. The
paired check requires each SSH timeout to share its flow's expiry time.
UDP DNS packet alerts attach transaction metadata independently of TCP
guessing. DNS preserves a failed first probe when the peer succeeds.
One-sided IMAP now delivers transactions during capture. The initial
client ACK window limits a FIN in a session without a SYN/ACK.

target/survey.07lmnvik passed 3,376 with 95 skips and no failures.
Against target/survey.y9ith0xd, target/audit632.json matched the main
EVE alert counts, IDs and actions in all shared passes. Delivery differed
in 20 cases, down from 29 in target/audit621.json. Protocol attribution
differed in 68, event counts in 153 and traffic counters in 13. Continue
with HTTP protocol changes, stream inspection and full output coverage.
Keep ASAN work deferred until the port is complete.

### 2026-12-24 · NFS, replay and multiple live interfaces

target/paired615.log passed 3,051 cases per side with 42 version-specific
subtest skips per side. target/compare.q4WUeE2D/build-info.txt records
both builds and revisions. The extended EVE check passed on the saved
outputs in target/post619.log after accounting for asynchronous NFS
timeout delivery. The C flow manager sometimes expires the same flow at
a different capture timestamp without an index. Keep the packet source,
tuple, flow relationships, XIDs, transaction IDs, file bytes, fields and
all wire timestamps and packet numbers. Normalize a seven-digit PCAP
microsecond field by carrying into the next second. All 123 NFS cases
are in the paired group, including a negative test for unimplemented
compound operations. Single-thread offline replay checks active flows at
lookup and sweeps idle deadlines at packet-pool intervals or under pressure.

target/survey.4enxiv1r passed 3,376 cases with 95 skips and no failures.
target/audit615.json compares these primary EVE logs to the same cases in
target/survey.y9ith0xd. Signatures, actions and counts matched. Delivery
differed in 29 cases, down from 39. There were 157 cases with event count
differences, 73 with protocol metadata differences and 78 with anomaly
differences. These groups overlap. Keep comparing event content as well
as SV results. See engine/README.md for audit scope and normalizations.

target/multi621-unit passed 1,608 tests with one ignored doctest.
Clippy and 41 Python tests passed. See engine/ACCEPTANCE.md for live
comparisons on two devices. Check native packet rings, interface recovery,
pressure and inline traffic separately before making deployment claims.

### 2026-12-24 · SMTP comparison and TCP close handling

rust-rewrite/v1 at 1699232e2e with local changes, SV 4419875ec and
the optimized reference. target/paired608.log passed 3,023 cases on each
build with 42 version-specific subtest skips per side. The EVE postcheck
found two close-state differences (http2-deflate-case and websocket-ping).
See target/compare.56GEhGFX/build-info.txt and target/report-56GEhGFX.
After accounting for the peer ACK of the client FIN in CLOSE_WAIT, all
39 HTTP/2 and four WebSocket cases matched using target/nfs611-rust.
The 70 SMTP cases matched, including all anomalies, BDAT frames, long
DATA lines and stored attachments. See engine/README.md for the rules
on timeout timestamps and capture order across independent flows.

The legacy and native builds share rust/src/utils/domain.rs. MIME field
inspection waits for completed headers. File inspection uses the configured
minimum, content limit and overlap, including the acknowledged base64
prefix while a message is open. Frame logging uses the acknowledged
prefix independently of inline detection. Record a truncated file when
depth is reached, then log the envelope at stream completion.

target/sm608-unit passed 1,600 tests with one ignored doctest. Clippy
and 39 Python tests passed. target/survey.3_n8nhtq kept the previous
3,376 passes and 95 skips. Comparing it with target/survey.y9ith0xd
using engine/audit_events.py produced target/audit608.json. The shared
primary EVE logs had matching signature IDs, actions and counts, with
39 cases differing in alert delivery, down from 48. Event totals
differed in 163 cases. This audit predates the NFS and TCP follow-up.

### 2026-12-24 · Alert and file comparisons

On rust-rewrite/v1 at 1699232e2e with local changes, target/paired598.log
passed 3,022 SV 4419875ec cases per build and all postchecks against the
optimized reference. See target/compare.GELP9JEk/build-info.txt for
features and exact revisions. Each side skipped 42 version-specific
subtests. The root tests passed 1,595 with one ignored doctest, Clippy
was clean and 38 Python tests passed. Run the commands above and see
engine/README.md for the paired and survey runners.

Updated HTTP body and multipart file lifetimes, file storage decisions,
SMTP greetings, flowbit writes and Lua memory accounting. The paired
HTTP profile checks include multiple files in a single packet and in
separate packets. See target/http-profile.2d2b8e1o. The 505 strict
firewall cases now compare entire alerts, including TLS, HTTP, progress
and files. Stream EOF is directional and a shutdown flush requires
pending work. Include stateless IGMP in packet policy. GRE inspection
checks each layer and accounts for one verdict per wire packet.

target/survey.jkc_jgmg passed 3,376 cases with 95 skips and no failures.
The release reference in target/survey.y9ith0xd passed 3,387 with 84
skips. The 11 LIBNET cases still run separately on offline input.
engine/audit_events.py produced target/audit598.json. No signature ID,
action or multiplicity differences remain across the shared primary EVE
logs, but 48 cases differ on delivery, 170 on event counts and 13 on
directional traffic counts. The audit uses the SV case path and batch
index so duplicate basenames stay separate. Continue with SMTP streaming,
NFS file transaction association and HTTP detection timing. ASAN is deferred.

### 2026-12-24 · HTTP configuration and inspection

target/paired577.log passed 3,001 SV cases on each build, with 42
version-specific subtest skips per side. All postchecks passed, including
the new HTTP configuration replay. See target/compare.2Baylse6/build-info.txt
and target/http-profile.0vj7xi7a. The offline survey in
target/survey.kx_59v47 passed 3,376 cases with 95 skips and no failures
or deferrals. All 645 focused HTTP cases passed. The isolated legacy
Rust crate check and all 670 legacy HTP unit tests passed after the
configuration lifetime change. ASAN follow-up stays deferred.

The HTTP profiles own shared parser configurations and per-direction
inspection policies. Exercise both config locations, server-specific
networks, body limits, inspection windows and inline delivery. Raw
HTTP message frame inspection follows stream inline mode separately.
The next comparison should include the additional alert and SMTP cases.

### 2026-12-24 · Verified worker, stats and tunnel checkpoint

target/paired568.log passed all 3,001 SV cases on both builds and all
postchecks. See target/compare.vcyUxyCz/build-info.txt. No whole cases
were skipped. Each side skipped 42 version-specific subtests. The
survey in target/survey.zv66iad_ has 3,376 passes, 95 skips, no failures
or deferred cases. Cargo test passed 1,588 tests, with one ignored
doctest. Clippy passed with warnings denied after a boolean cleanup.
The HTTP configuration changes follow this checkpoint.

### 2026-12-24 · Statistics, control clients and tunnel decisions

- stats.log and EVE share the same counter projection. Schedule periodic
  snapshots with the elapsed clock and bounded worker queues. An idle
  reference reader may lag until shutdown. Verify the last synchronized
  socket sample against published snapshots, then verify the final
  counts including kernel captures. In target/affinity.m3yz7c7e both
  builds passed two-reader tests for pcap and AF_PACKET in both modes.
  target/live.kjvizhd1 includes stats.log rotation. Both clients passed
  queued replay and failed and successful reloads in target/socket.mqz_c6iu.
- target/stats.s25uijjw passed the two-build text and EVE stats checks.
  target/workers.rg2do073 checked per-flow state, numbering and counters.
  The full survey in target/survey.q7i4n3f9 passed 3,376 cases with 95
  skips, no failures and no deferred cases before later socket and tunnel
  changes. The next checkpoint includes both reruns.
- target/paired560.log passed all SV cases but the comparison found
  missing Teredo carrier drops on bug-5464-verdict-03. Fix early flow
  drop propagation. The 36 reference repeats in target/reject-replay._5ye_df9
  all matched the new projection. The deterministic single-worker comparison
  in target/teredo.b8mhp5o8 matched all 76 events. See engine/README.md.
  All 34 Python comparison tests passed in target/python566.log.

### 2026-12-24 · Live workers and socket distribution

Both builds passed check_live.py in target/live.4wprs_a2 for pcap
and AF_PACKET with single, autofp and workers, including BPF, reload
rollback, log rotation and shutdown. check_affinity.py used two
readers and 24 request/reply UDP conversations on private loopback
in target/affinity.zq3rvwxn. Both modes preserved bidirectional flow
ownership, idle expiry and control shutdown. Each pcap handle saw each
packet. AF_PACKET flow fanout delivered each packet once. Other fanout
algorithms can split a tuple. Multiple devices remain open.

The offline worker checks passed in target/workers.7bxaq3u0. CLI
runmodes match 25 of 61 reference lines in target/inventory.v0LKg2Nw.
Cargo test passed 1,583 tests with one ignored doctest. Clippy passed
with warnings denied. Rerun packaged and survey checks after stats work.

### 2026-12-24 · Reject verdicts, capture flags and live dispatch

The full paired run passed 3,001 SV cases on each build and all postchecks
in target/paired545.log. See target/compare.NIu4Ci6a/build-info.txt.
Each side skipped 42 conditional subtests. All 33 Python tests passed.
The regular survey in target/survey.t7ckks3d passed 3,376 cases with 95
skips, no failures and no deferred tests. Of these skips, 84 also apply
to the release reference in target/survey.y9ith0xd.

- The 11 remaining skips have a dedicated PCAP-only comparison group.
  The Rust run uses SV --force for this list alone because SV requires
  LIBNET1.1. The reference runs normally. Live response transmission
  is still open. Keep the feature inventory and regular survey accurate.
- Protocol-only HTTP rules see eligible synthetic end packets. Size
  and connection-state predicates remain wire-only. Explicit reject
  targets survive the remaining firewall hooks on the same packet.
  Pair Teredo request and reply flows across outer address changes.
- check_data.py covers PCAP depth, exception pass and bypass behavior
  with 11 additional comparisons. An ordinary pass rule leaves the
  reference logging flag clear even when honor-pass-rules is enabled.
- After the paired run, target/live.i5yq2c2u passed the expanded pcap and
  AF_PACKET checks on isolated loopback, including live autofp. The
  dispatch worker comparison passed in target/workers.h54rxvzp after
  switching reported memory pressure to the configured global limits.

### 2026-12-24 · Files, Lua, firewall and capture compression

Both builds passed 2,989 paired SV cases and all comparison programs in
target/paired537.log. The 35 conditional subtest skips per side are separate
from case counts. The version and feature report is in
target/compare.e72ZVihS/build-info.txt. The worktree passed 1,574 Cargo
tests with one ignored, Clippy with warnings denied and 32 Python tests.

The isolated full surveys found no failures or deferred hooks. Rust
passed 3,376 with 95 skips in target/survey.0efwatu4. The reference
passed 3,387 with 84 skips in target/survey.y9ith0xd. All eleven
extra skips require LIBNET1.1. Use the full source worktree. Six SV
checks inspect source files as well as the executable.

- File-size comparisons, multipart inspection, directed storage and raw
  SMTP extraction now share the same file predicates across protocols.
  Repaired SWF inspection, transaction guesses, DNP3 recovery and SMB
  transaction limits. Added the template protocol behind its YAML flag.
- Added scoped Lua packet handles, dataset methods, output diagnostics
  and script-local state. The offline survey includes two FIFO reloads.
- Added transaction xbits, SSH frames, pre-flow tracking controls,
  DNP3 hooks and EOF decisions. Incomplete TLS records revisit pending
  hooks. The urgent data case tcp-urgp-06-oob-within-limit passes.
- Compressed captures use the host liblz4 through engine/lz4. Both
  builds retain the same packets after rotation, including ring mode.
- Continue reject handling, live operation, the CLI and settings
  inventory, legacy unit coverage, packaging and release acceptance.
  Defer the reference sanitizer failures until after the port.

### 2026-12-24 · Packet output, rule diagnostics and encapsulation

Release 1699232e2e and SV 4419875ec passed 2,856 paired cases with
35 conditional subtests skipped per side in target/paired503.log.
The build reports are in target/compare.OSYsk4aD/build-info.txt.
target/survey.jyf43f2x recorded 3,291 passes, 75 failures, 95 skips
and 10 deferred cases. The separate reviewed hook run passed all 67
in target/hook499.log. See engine/ACCEPTANCE.md for the scope.

- Added TCP data and HTTP body logs, threaded EVE output, PCAP rotation,
  BPF filtering and conditional capture drain. Compare the five data
  files and eleven logger fixtures against the optimized reference.
- Added load diagnostics for malformed metadata, content boundaries,
  byte extractions, retired decoder events and strict rule settings.
  Record errors for missing explicit dataset paths. In an uninstalled
  build a missing implicit data directory leaves the set in memory.
- IP encapsulation and reassembly share the decoder layer budget. Inner
  packets are inspected first. Added default BSD overlap handling, PPPoE
  protocol compression, multiple MACs and logical memory usage.
- Continue file conditions, SMTP and FTP extraction, application timing,
  Lua and firewall decisions. Defer sanitizer work until after the port.

### 2026-12-24 · TCP payloads, configuration and DNS frames

Release 1699232e2e and SV 4419875ec passed 2,824 paired cases with
35 conditional subtests skipped per side in target/paired481.log.
See target/compare.19sE9CHC/build-info.txt for both build manifests.
target/survey.ezvt8qmj recorded 3,186 passes, 113 failures, 95 skips
and 77 deferred custom hooks. The survey has a wider, Rust-only scope.

- Bounded EVE payload history shares reassembly accounting. Added
  destination host policy lookup, inline overlap normalization and
  TCP timeout and protocol change headers for packet logging.
- The configuration group covers CLI diagnostics, parser modes,
  rule size errors and settings that affect decoder and EVE output.
- DNS over TCP resumes parsing after a gap. The new DNS and LLMNR
  frame comparisons check 24 frame events and alerts. Frame inventory
  reached 90/118. Verify the rest of the hook and runmode inventory.
- Final file retention waits for flow drain and excludes silent pass
  matches from the alert count. Extend PCAP logging and data outputs
  next, then continue through the outstanding survey cases.

### 2026-12-24 · Application events and HTTP logging

target/paired464.log and target/compare.3zkqBFXE/build-info.txt record
2,780 paired passes, zero failed or skipped cases and 34 conditional
subtest skips per build on release 1699232e2e and SV 4419875ec.
target/survey.i5q4_tp0 reached 3,147 passes, 152 failures, 95 skips
and 77 deferred on the preceding parser iteration. Keep the survey
and paired results separate.

- Added parser diagnostics, compatible retired event handling, HTTP/1
  custom headers, XFF, body logging, per-field inspection and interim
  response handling. Application timestamps follow the current packet
  even when capture time rewinds. Flow expiry tracks the latest time.
- The 48 added pairs include older event rules, analysis, HTTP, FTP,
  TLS, decoder and stored file coverage. Range and dataset checks
  serialize connections to make first insertion and completion stable.
- Continue with EVE packet and stream payloads, reassembly policies,
  remaining survey failures and the open deployment criteria below.
  Sanitizer work remains deferred by request.

### 2026-12-24 · TCP events and packet decoding

target/compare.pWZJcI9u/build-info.txt and target/paired435.log cover
release 1699232e2e and SV 4419875ec. Both passed 2,732 paired cases
with 34 conditional subtests skipped per build. The 33 new TCP cases
matched 271 records. Two analysis cases cover stream-event reporting.
target/survey.w3lvqv2p reached 3,102 passes, 197 failures, 95 skips and
77 deferred. The survey includes cases outside paired coverage.

- Registered the 152 reference decoder event names and 73 stream
  events. Ported more link, GRE, option, extension and tunnel checks.
  Several retired names exist only for rule compatibility. More stream
  emission paths, OS policies and reassembly limits remain open.
- Added bounded handshake alternatives, timestamp and overlap checking,
  passive Fast Open delivery, one-sided streams, reset recovery and
  stream_tcp output. See engine/README.md for normalization details.
- Continue with parser event behavior and transaction logging. Keep
  sanitizer follow-up separate until the port is complete.

### 2026-12-24 · Keyword inventory, transaction logging and inline decisions

target/compare.osPYfPoB/build-info.txt and target/paired414.log pin the
release comparison to 1699232e2e and SV 4419875ec. Both passed 2,697
cases with no case skips or failures and 30 conditional subtests
skipped per build. target/survey.z6n8bbiq recorded 3,075 passes, 224
failures, 95 skips and 77 deferred. Keep ASAN follow-up separate.

- Matched all 431 keyword descriptions and aggregate text, CSV and JSON.
  This measures CLI output. Runtime coverage still needs independent tests.
  target/port414.inv covers 87/118 frames, 75/177 hooks, 17/61 run modes
  and all 33 application and 51 rule protocol entries.
- Added certificate validity, file hash lists, packet RPC, MQTT session
  presence, flow and packet variables, Lua lengths, transaction log
  suppression, HTTP/2 timing and engine events. Added masked NFQUEUE
  marks, equal-length content replacement and checksum updates.
- target/source.YaKopVmk passed a clean optimized build and 1,530 tests
  with one ignored doctest. Clippy with warnings denied and 28 Python
  tests passed. target/legacy414.log still has 1,188 exact legacy Rust
  test names out of 1,478 non-doc tests. The C registrations remain open.
- Staged target/release.bvl5bsrw passed client and isolated live checks.
  Both builds reported replacement but the namespace did not deliver
  either edited datagram. Keep that delivery check explicitly skipped.
  See [acceptance measurements](engine/ACCEPTANCE.md).

### 2026-12-24 · Packet detection, PCRE2 and transforms

target/compare.XM0rR4XO/build-info.txt and target/paired392.log record
release 1699232e2e against SV 4419875ec. Both builds passed 2,693 cases
with 30 conditional subtests skipped per build, no case failures or skips.
target/survey.ctovtb5v had 3,072 passes, 227 failures, 95 skips and
77 deferred. The ET Open parse check loaded 35,606 rules with the same
two warnings. Metadata matched 415/431 keyword definitions, 87/118 frames,
75/177 hooks, 17/61 runmodes, 51/51 rule protocols and 33/33 app protocols.
Clean build, tests, staged checks and timings are in engine/ACCEPTANCE.md.

- Added IP fragment and header inspection, wire checksums, TCP options,
  packet and stream windows, tag events and rule analysis. Keep capture
  checksum policy separate from stream checksum decisions. The paired
  run includes ordered alert probes and the NFS frame comparisons.
- Isolated PCRE2 in engine/pcre. The rule owns compiled code, each search
  owns its scratch space. Added capture metadata, extraction, byte operands,
  bounded HTTP header access, file and TLS payload inspection, threshold
  state and entropy, JSON and domain transforms. Static users need pcre2-8.
- Kept the engine on the release reference. The ASAN issues remain deferred.
  TCP out-of-band handling, event rules, remaining conditions, operational
  settings, worker behavior and legacy test migration still need work.

### 2026-12-24 · Flow tracking, HTTP hooks, SMB1 and NFS

target/compare.eHUmSqkN/build-info.txt and target/paired332.log record
release 1699232e2e against SV 4419875ec. Both builds passed 2,644 cases
with 22 conditional checks skipped per build, no case skips or failures.
target/survey.dtdkyqsl had 3,014 passes, 285 failures, 95 skips and
77 deferred. Added 51 passes across the last two surveys. The separate
frame work followed that comparison. target/nfs334.log passed 123 NFS
and two control cases, target/nfs334frames.log matched 1,099 events
across five captures. target/nfs335-unit and target/nfs335-lint passed
1,452 tests with one ignored doctest and Clippy. target/py325.log
passed 28 Python tests. Continue with remaining rule, protocol, frame,
stream, firewall and operator coverage. Retain the release reference.
The user deferred ASAN follow-up until after the port.

### 2026-12-24 · TLS transaction state and certificate storage

The release and Rust builds passed 2,590 cases each with no failures
or case skips, 22 conditional checks skipped on each build. See
target/compare.CcbcPv1n/build-info.txt and target/paired317.log for
release 1699232e2e and SV 4419875ec. Checked 390/431 keyword definitions
and 66/118 frame entries. The survey in target/survey.3myzwlh2 recorded
2,963 passes, 336 failures, 95 skips and 77 deferred. The 20 additional
passes included TLS bypass, bidirectional JA3 and SNI with certificate
rules, frames, version and state keywords and storage.

target/clean317.log and target/source.9sAAPROd record 1,446 clean Cargo
tests and one ignored doctest. target/tls317-lint passed Clippy and
target/py317.log passed 28 Python tests. Staged CLI, shared and static
clients passed in target/release.zsxwggbu. Isolated capture and NFQUEUE
checks passed in target/live.1mqahjdm and target/nfq.4v5p4tvy. Queued
replay, reload, PID and shutdown passed in target/socket.bm97gjd9 and
target/daemon.7zmjlns8. Continue with flow validation, tracking and hooks.
Defer ASAN until after the port.

### 2026-12-24 · SMB transfers, frames and file inspection

target/compare.hUBVNYwh and target/paired305.log record 2,558 passes per
build with release 1699232e2e and SV 4419875ec. Both builds had zero
case failures or skips and skipped 22 conditional checks. The comparison
includes 388 of 431 keyword definitions and 58 of 118 frame entries.
See build-info.txt in the comparison directory. target/smb305-unit passed
1,441 tests with one ignored doctest. Clippy passed in target/smb305-lint.
target/py301.log records 26 Python tests. target/survey.zqppvhxd recorded
2,943 passes, 356 failures, 95 skips and 77 deferred.

All 67 targeted SMB cases pass SV assertions. The stricter comparisons
cover a subset. Full EVE gaps include the time of file completion, frame
delivery on partial messages, late handle updates and file status across
holes. Do not treat gapped data as a complete file. File magic supports
selected HTTP, SMTP, FTP data, NFS and SMB rules. HTTP fixes cover
multipart filenames, per-file sizes and decompressed body boundaries.
Continue with TLS paired rules, state and logging. Defer ASAN until
after the port.

### 2026-12-24 · DCE/RPC and SMB metadata

target/compare.GszS4NOR and target/paired290.log record 2,519 passes
per build with release 1699232e2e and SV 4419875ec, zero failures
or skips and 22 conditional subchecks skipped per build. See the
comparison build-info.txt for platform and features. This includes
rule references, DCE/RPC stub and payload inspection, SMB pipes and
share names, session metadata, SET_INFO and rule analysis. Compare
the full session metadata. An earlier comparison found that resetting
one side of TCP could trigger a premature DCE/RPC flush.

The comparison covered 386 of 431 reference keyword definitions.
target/survey.vll0n3uu recorded 2,882 passes, 417 failures, 95 skips
and 77 deferred. Advertising MAGIC when the database opens activated
14 more tests. File inspection and storage are being extended.
target/magic293-unit passed 1,436 tests with one ignored doctest.
target/magic293-lint passed Clippy. Sanitizer work is deferred until
after the port.

### 2026-12-24 · Link decoding and worker shutdown

target/compare.eGCtW7hn and target/paired282.log record 2,490 SV
passes per build against release 1699232e2e and SV 4419875ec. No
cases failed or skipped. Each side skipped 21 conditional subchecks.
The build features and platform are in build-info.txt. The first run
passed SV but emitted extra EtherNet/IP decode anomalies. The default
anomaly logger now selects application events only. Both EVE and
counter comparisons passed on the rerun. The inventory is unchanged.

target/survey.03xkfaq3 counted 2,861 passes, 424 failures, 109 skips
and 77 deferred before that default change. This includes recovery of
eight HTTP logging cases on flows that stop inspection after a pass.
target/workers.trimsxzv checked single and autofp, including shutdown
clocks, mixed flows and three checksum settings. The subsequent DCE/RPC
work passed 1,435 Rust tests with one ignored derive doctest, Clippy
and 24 Python tests in target/dce285-unit, dce285-lint and py285.log.

### 2026-12-24 · HTTP/2, DoH2 and TCP shutdown

target/compare.ViGbSsXp and target/paired274.log record 2,469 SV
passes per build, zero failures or skipped cases and 21 version-specific
subchecks skipped per build. The reference is the release build of
1699232e2e on Linux x86_64 with SV 4419875ec. See build-info.txt
for details. The CLI inventory now matches all 33 application and 51
rule protocol lines, 75 of 177 hooks, 45 of 118 frames, 382 of 431
keywords and 17 of 61 run modes. target/nfs274-unit has 1,426 passes,
one ignored derive doctest and target/nfs274-lint passed. A separate
check of the shared Rust code in its old build is recorded in
target/legacy-check.PawYukMi/check269.log. The Python comparator suite
passed 24 tests. See engine/ACCEPTANCE.md for the clean and staged runs.

target/survey.6gss_vpz counted 2,836 passes, 449 failures, 109 skipped
and 77 deferred before the disabled DoH2 and global HTTP/2 hook
validation fixes. Both regressions now have paired checks. In the
earlier 2,464-case run both SV sides passed but NFS alert metadata
included file magic too soon. The file logger now identifies the
file after alert emission. The recheck compares the complete record.

HTTP/2 supports stream and global hook selection, phase and limit
settings, mixed DNS and HTTP inspection and per-stream file digests.
HPACK repetition and incremental decompression are shared with the
legacy parser. The connection limit stops both decoders. Flow close
and TCP LAST_ACK or TIME_WAIT are distinct until the final ACK.
More HTTP/2 event ordering, frame and range semantics remain open.
ASAN stays deferred until the port is complete.

### 2026-12-24 · XOR inspection, SCTP, IGMP and IMAP firewall hooks

target/compare.4ndoDMfa and target/paired265.log record 2,441 passes
per build on x86_64 Linux with reference 1699232e2e and SV 4419875ec.
The build-info.txt file records the build features and versions.
No cases failed or skipped. Both builds skipped 17 version-specific
subchecks. Inventory matched 382 of 431 keyword definitions, 49 of
51 rule protocol lines, 32 of 33 application protocol lines, 45 of
118 frame lines, 59 of 177 hook lines and 17 of 61 run mode lines.
target/imap260-unit has 1,417 tests passed and target/imap260-lint
passed before the last pipelined hook fix. target/py265.log has 22
passing Python tests. target/survey.ubgxiz0h has 2,817 passes, 468
failures, 109 skips and 77 deferred with no regressions versus
target/survey.ps970t2r. The user deferred ASAN follow-up until after
the port.

XOR rules share the legacy transform logic and retain per-match byte
variables. HTTP path case follows libhtp configuration. SCTP decoding
uses shared chunk logic with bounded indexing. IGMP covers queries,
reports and decoder events. IMAP firewall hooks run before ordinary
detection, preserve frame alerts without transactions and apply the
last pipelined hook accept to the packet. The separate legacy Cargo
test compilation passed in target/legacy-check.PawYukMi/check260.log.

### 2026-12-24 · WebSocket, Telnet, POP3, IKE and TCP reset handling

target/compare.3Pi7biBq and target/paired254.log record 2,384 passes
per build, zero case skips or failures and 17 version-specific skipped
subchecks per build. The reference release is 1699232e2e with SV
4419875ec on x86_64 Linux. See build-info.txt in the comparison for
versions and features. The event, CLI, stored-file and integration checks
passed. target/rst254-unit records 1,370 passing Cargo tests, and
target/rst254-lint and target/py253.log record clean Clippy and 22
passing Python tests. Inventory reached 373 of 431 keyword definitions,
45 of 118 frame lines and 47 of 51 rule protocol lines.
target/survey.31ql9kc6 has 2,773 passes, 512 failures, 109 skips and 77
deferred. No pass was lost relative to target/survey.rcld5kxk.

Native parsers handle WebSocket after a successful HTTP upgrade, Telnet
frames, POP3 transactions and IKEv1/v2 on UDP. Raw TCP inspection visits
out-of-order runs on receipt inline or at EOF in passive mode. Only
acknowledged gaps count toward HTTP file lengths. Compare actual stored
bytes and sidecars in addition to EVE. The previously missing initial
server bytes in tcp-rst-unacked-stream-12 required seeding the response
stream from SYN/ACK. Keep the Redmine #7238 reference flow overcount
separate from the HTTP transaction count.

### 2026-12-24 · Protocol changes, QUIC and Kerberos

target/compare.Hy8XMc05 and target/paired239.log record 2,356 passes
per build, zero case skips and 15 version-specific skipped subchecks per
side. Event and file comparisons passed. The reference RX thread exited
during the autofp startup check in target/erf.m_hurzyr. An unchanged
repeat in target/erf.uju92fil matched 1,024 alerts in each run mode.
target/tail239.log records the remaining successful ERF, TCP, IP-only,
hashing, CLI and inventory checks. 359 of 431 keyword definitions match.
target/survey.2b4ota6y has 2,743 passes, 542 failures, 109 skips and 77
deferred cases. All passes from target/survey.2bogfshv were retained.

The new groups cover SMTP STARTTLS and failed upgrades, h2c, stale
Lua handles, TLS and QUIC JA4, QUIC fragmentation and retry handling,
bypass, Kerberos requests, replies and errors. HTTP/2 file state follows
the completed direction even if the other side is still open. This
restored detect-bidir-http2 after the initial upgrade work. See
engine/README.md for the comparison rules. Keep debug-reference ASan
work deferred until after the port.

### 2026-12-24 · Lua, protocol detection and file output

target/paired225.log and target/compare.CiEZdQ5P record 2,314 passes per
build and 15 skipped subchecks for older versions on each side. The
release reference and SV revisions above are unchanged. The selected
event, file, CLI and inventory comparisons passed. target/survey.2bogfshv
has 2,703 passes, 574 failures, 117 skips and 77 deferred custom hooks.
All 2,572 passes in target/survey.l232en2l were retained. The 99 Lua
cases cover rule callbacks, transforms, scoped protocol and packet
objects, datasets, variable lifetimes, counters, file logs and streaming.
See engine/README.md for the comparison rules and scope. The inventory
includes 348 of 431 keyword definitions. The debug ASan reference issues
remain deferred until after the port.

Both issue-8991 TCP reorder cases match. engine/check_protocol.py covers
the failure boundary on acknowledged and depth-limited TCP prefixes.
Neither ordinary pattern exhaustion nor the long-flow fallback should
report failure based on bytes beyond the inspection depth. File output
without a matching filestore rule respects HTTP body limits even when
the store forces writing. Only rule-selected files switch to file depth.

target/source.nDvdsA82 passed a bare Cargo build and 1,350 tests with
one ignored derive example. The vendored Lua 5.4 archive is explicitly
bundled by engine/embed/build.rs because lua-src defers linkage by
default. The staged C clients passed with both static and shared linkage.
See engine/ACCEPTANCE.md for operator and performance results.

### 2026-12-24 · SSH, metadata, packet logs and anomalies

target/refresh197.log records 2,213 Rust passes compared with 2,213
release reference passes. The fresh Rust output in target/compare.quRhB1xn
links to reference directories in target/compare.67ILqFLV. Keep both.
There were 15 version-gated subchecks skipped on each side. Selected EVE,
file, CLI and inventory comparisons passed. Coverage includes 346 of 431
keyword definitions and 37 of 118 frame lines. See build-info.txt for
the feature sets and platform. target/source.HFaQ2Ar6 passed bare Cargo
build and 1,341 tests with one ignored derive documentation example.
Clippy, 17 Python tests, target/workers.iatagjo4 and target/embed.D2dlTfMn
passed. The staged checks used target/release.m35578h0.

target/survey.l232en2l/results.tsv records 2,572 passes, 668 failures,
154 skips, 77 deferred custom hooks and no unresolved cases. All passes
from target/survey.io0lg37r were retained. This is an offline survey.
Production readiness and full legacy unit coverage remain open.

The release comparison uses Suricata 1699232e2e and SV 4419875ec.
The debug reference failed under ASan as described above. Four earlier
debug runs with scratch file hash list overrides also exited with SIGSEGV.
Keep the YAML configuration for those lists. The release SMB logger omits
two completion flags that the debug logger includes. Rust keeps the state
for detection and includes those EVE fields only with the debug feature.

Added SSH banner and record inspection, HTTP capture variables, conditional
PCAP logging, checksum and absent buffer tests, ICMP and TCP anomalies
and protocol mismatch handling. See engine/README.md for limits on PCAP
history, parser callbacks, protocol detection and EVE normalization.
Staged operator checks and artifact paths are in engine/ACCEPTANCE.md.

target/ts195.log passed 22 focused tests. The two issue-8991 TCP reorder
tests pass SV. To-server raw alerts omit app_proto failed compared with
target/ts193-ref. Keep those outside the paired list until failed protocol
detection is represented in engine/app_proto.rs and engine/eve.rs.
tcp-urgp-06-oob-within-limit also remains open. See the urgent data entry.

### 2026-12-24 · NFS reassembly, reputation and HTTP start buffers

target/compare.2q3ySdHY passed 2,169 cases per build with 15 older-version
subchecks skipped per build. target/paired167.log includes the CLI and
inventory checks. All 61 paired NFS cases passed, including out-of-order
READ and WRITE, queue limits and a 17.5 MiB transfer with 561 chunks.
The reference assigned different capture numbers to 387 of 510 synthetic
defragmented packets between two nfs2-ooo-read-queue runs. Compare the
timestamp, endpoints and anomaly fields instead for these packets.

The comparison also covers IP reputation, HTTP start buffers, TLS actions
and zero counter filtering. target/source.DY4I7dp4 passed 1,335 clean tests.
Clippy and 14 Python tests passed. target/workers.1qfv5zjl and
target/embed.2Ve3YMCz passed. target/unit.o0p7mu8s lists 2,834 C
registrations with 2,833 unique names. target/survey.002zc261 reached 2,524
passes and 716 failures with 154 skips and 77 deferred cases. No earlier
passes were lost relative to target/survey.nc03gum6.

### 2026-12-24 · TCP urgent data and HTTP/1 frames

target/compare.ksXYBv5W passed 2,109 cases per build with 15 older-version
subchecks skipped per build. target/paired135.log includes the paired
comparison, CLI and inventory checks. The three HTTP frame cases matched
22 selected events. Nine urgent cases passed. See engine/README.md for
the extra raw alert in tcp-urgp-06-oob-within-limit.

target/source.z5NaXxPX passed 1,329 clean tests. Clippy and 14 Python
tests passed. target/survey._0al5465 recorded 2,470 passes, 770 failures,
154 skips and 77 deferred cases, up 12 passes without losses.

### 2026-12-24 · NFS and firewall state handling

target/compare.g2gqGPCC passed 2,097 cases per build with 15 older-version
subchecks skipped per build. target/paired125.log includes the CLI and
inventory checks. Keywords reached 340 of 431 definitions. The added cases
cover NFS v2 and v4, SNMP, NTP, SSH and TLS state transitions, policy
diagnostics and threshold exclusions. Use the paired comparator for rule
reports. SV alone missed empty SNMP and NTP tables in an earlier run.

target/source.2YsDZxrM passed 1,326 clean Cargo tests. Clippy and 14 Python
tests passed. target/unit.07npwkx4 still lists 2,834 C registrations.
target/survey.3jchxtia recorded 2,458 passes, 782 failures, 154 skips and
77 deferred cases, up 59 passes without losses from target/survey.p4xvfk37.

### 2026-12-24 · HTTP events, subslice, tags and datasets

target/compare.SSMv32vp passed 2,041 cases per build, with 13 version
subchecks skipped per build. Keyword inventory is 338 of 431. The
subslice group uses one worker on each side. In multi-worker reference
runs the completing range varied by worker order. Keep checking exact
packet numbers and flow assignments in single mode. See engine/README.md
for rule scope, quotas and comparison details.

target/source.83iCpqzs passed 1,325 tests with one ignored doctest.
target/unit.mpc08axc matched 1,134 of 1,478 regular Rust test names.
target/survey.p4xvfk37 recorded 2,399 passes, 841 failures, 154 skips
and 77 deferred hook cases. That adds 30 passes since EtherNet/IP with
no lost passes. The next group expands NFS and datagram firewall hooks.

### 2026-12-24 · RDP, datasets, byte operations and EtherNet/IP

On the same reference and SV revisions, target/compare.EzpyE5Uq passed
2,014 cases on each build. Eleven version-specific subchecks were skipped
on each. The inventory matched 334 of 431 keyword definitions, 52 of 83
CLI option forms and 17 of 63 run mode lines. The clean Cargo snapshot
target/source.uAs1fix6 passed 1,292 tests with one ignored doctest.
Clippy and 14 Python tests passed. The configured parser crate checked
with tests enabled. In target/unit.blk713fa, 1,107 of 1,478 regular Rust
test names matched. The C inventory still has 2,834 registrations.

The survey at target/survey.t72x8wi5 gained 72 passes and lost none since
target/survey.obe4r0fy. It recorded 2,369 passes, 871 failures, 154 skips
and 77 deferred hook cases. The staged release target/release.gbmwhtm2
matched the CLI and shared and static C clients. Its loopback tests in
target/live.ggw1rbe2 passed for pcap, AF_PACKET and -i including filters,
reload rollback, reload, reopening logs and shutdown. No service was
replaced. HTTP events and subslice are the next comparison.

### 2026-12-24 · Depth, Modbus and LDAP

On rust-rewrite/v1 with the same reference and SV revisions, engine/verify.sh
--compare -j 4 passed 1,953 cases per build in target/compare.3e9Fur3z.
Eleven version-specific subchecks were skipped per build. The comparison
includes three stream depth cases, five Modbus cases and 22 LDAP cases.
The inventory covers 308 of 431 keyword definitions. See engine/README.md
for limits and ordering. target/source.RJgo77eL passed 1,227 tests and
one doctest was ignored. Clippy and 14 Python tests passed. The legacy
crate still checks with tests enabled. In target/unit.znfln95o, 1,053
of 1,478 Rust test names matched. The separate C inventory remains open.

The offline survey in target/survey.obe4r0fy recorded 2,297 passes,
943 failures, 154 skips and 77 deferred hook cases. No previous pass
regressed. The next comparison adds RDP, typed dataset state files and
JSON alert context. Keep the legacy build available until its remaining
tests and behavior are accounted for.

### 2026-12-24 · RPC, tunnel selection and unit inventory

The unchanged reference and SV revisions passed 1,909 cases per build
in target/compare.SwSzDtGi. The 32 DCE/RPC cases compare 417 EVE
records and one diagnostic. Five tunnel cases compare 14 records and two
startup errors. Passing the second --init-errors-fatal flag previously
caused one negative case to pass for the wrong reason. Repeated flags now
work and the comparator checks the actual configuration diagnostics.
The reference RX startup check failed twice in the four-alert autofp ERF
replay after emitting all four alerts. With a longer fixture the remaining
checks passed in target/tail68.log, including 1,024 matched ERF alerts per
mode. See engine/README.md for scope and comparison rules.

target/unit.ggnz6t7t lists 2,834 C registrations and 1,478 reference Rust
unit tests excluding doctests. At that point 977 Rust names matched and
501 needed reconciliation. The newer snapshot target/source.GgU4Wjby
passed 1,186 tests with one ignored doctest, including BitTorrent DHT and
text transforms. target/survey.viqh5fnc recorded 2,267 passes, 973 failures,
154 skips and 77 deferred cases. No regression from target/survey.nmkg99h8.

### 2026-12-24 · Linux packet capture and byte operations

target/paired60.log and target/compare.hq40rQ6d recorded 1,872 SV passes
per build. The seven byte cases include 84 matched alerts and an unknown
variable diagnostic. The inventory includes 52 of 83 CLI forms, 275 of
431 keywords and 17 of 63 run mode lines. The separate 200-flow replay
matched 3,400 UDP alerts including IP-only rules in both directions.
target/source.71X9P47k passed 1,137 tests with one ignored derive example.
target/survey.6owisb43 recorded 2,215 passes, 1,025 failures, 154 skips
and 77 deferred hooks. No previously passing case failed in this run.

target/live.3d7v46nv passed explicit pcap, Linux AF_PACKET by name and
YAML, and automatic -i on disposable loopback for both builds. This used
the development binary after the packaged checks. Capture is limited to
a single passive interface. See engine/README.md for the byte operation
limits and engine/ACCEPTANCE.md for the staged service tests.

### 2026-12-24 · PostgreSQL, daemon startup and staged service checks

target/paired57.log and target/compare.YnWQPo0R cover 1,865 SV cases
per build including 19 transforms and 27 PostgreSQL cases. The same
revisions apply. Hashing and CLI probes run separately within the suite.
target/survey.3iy4wevz/results.tsv accounts for 3,471 offline cases with
2,194 passes, 1,046 failures, 154 skips and 77 deferred hooks. A survey
pass can include a negative test that failed for a different reason.

Clean Cargo in target/source.pcBOaVDO passed 1,133 tests with one ignored
derive example. target/release.ke0j6amh passed packaged CLI, shared and
static linking. See [staged acceptance](engine/ACCEPTANCE.md) for results
and limits. Keep the reference build until the remaining gaps are closed.

### 2026-12-24 · Capture modules, packaging and transforms

target/paired54.log and target/compare.uOXeaGwi recorded 1,819 passes
and 11 version-gated subchecks skipped per build. The pinned source and
SV revisions above are unchanged. This includes RFB and separate ERF
checks in single and autofp modes. The help inventory shows 49 of 83
reference forms. The offline survey in target/survey.iwjdsllf recorded
2,143 passes, 1,097 failures, 154 skips and 77 deferred tests.

The C, C++ and CLI hosts passed the multi-output and capture module
tests in target/embed.s5ib4oBh. check_release.py against the clean build
in target/source.K174PRxx passed shared and static linking and CLI replay
in target/release.1bl33ykd. The manifest check covers the four current
executables and all workspace test harnesses. The subsequent clean build
in target/source.mbtpz8HG passed 1,108 tests with one ignored derive
documentation example. Legacy unit-test migration remains incomplete.

The focused encoded-cases.txt run passed 19 cases per build, including
36 matching alerts, four diagnostics and three pattern reports. See
engine/README.md for run mode differences and normalization.

### 2026-12-24 · DNP3, NFS and directional flow output

target/paired52.log and target/compare.TpUxLmCr recorded 1,807 passes
per build against 1699232e2e using SV 4419875ec. No whole cases skipped.
Eleven version-dependent subchecks skipped on each build. The comparison
includes 618 DNP3-related records, 352 NFS-related records, two NFS
stored objects and 32 netflow records. Fixed the two path-qualified
firewall lookups that broke the earlier paired51 comparison after SV
had passed. The CLI checks now cover 265 of 431 keyword definitions.
target/source.O1LKccDX passed bare build and 1,094 tests. One derive
documentation example is marked ignored. The legacy Rust crate still
builds after sharing the enum trait and RFB logger.

The RFB follow-up passed 12 focused cases. See engine/README.md for
normalizations and remaining gaps. Recheck mixed-direction delivery,
partial transactions, NFS file offsets, queue limits and stream gaps.

### 2026-12-24 · File inspection, link layers and inventory

On rust-rewrite/v1, target/paired48.log and target/compare.VtSK6h2G
recorded 1,750 passing cases per build against 1699232e2e using SV
4419875ec. No whole cases skipped. Eleven individual checks skipped
on each build. Added FTP firewall state, stream_size, HTTP file digests,
GRE reassembly, ARP, VXLAN and Geneve. A full Content-Range still
appears in HTTP metadata and omits range offsets from fileinfo.

Follow-up multipart, body limits and keyword inventory work passed 961
clean tests in target/source.xhPMfZBV, 10 comparator tests, the legacy
Rust check, target/embed.5yGvAgzK and target/workers.kc7h35e3. The offline
survey target/survey.op_jzj09 recorded 2,046 passes, 1,194 failures,
154 skips and 77 deferred cases. The subsequent inline file.data fix
passed all 17 bidirectional cases. See engine/README.md for normalization.

### 2026-12-24 · IMAP, datagrams and rule selection

target/paired45.log recorded 1,701 passing SV cases per build and 11
version-dependent subchecks skipped per build. The paired checks cover
named string datasets, 139 SNMP and NTP records and 466 IMAP-related
records. Of 83 reference CLI option forms, 44 appear in Rust help.
The CLI tests compare firewall reports and alert IDs for ordered YAML
files and exclusive mode. Explicit firewall disable takes precedence.
With an exclusive firewall file, only -S restores ordinary rule loading.
The isolated checks passed in target/live._fyc1p4w, target/nfq.x0hgee4s
and target/socket.bkk4kahi. The preceding clean build passed 954 tests
in target/source.TR06xjRh. The offline inventory in
target/survey.5hv3ljne/results.tsv recorded 1,984 passes, 1,256 failures,
154 skips and 77 deferred cases before the YAML firewall work.

### 2026-12-24 · Packet hooks and HTTP host state

target/paired41.log and target/compare.Eze3grkl passed 1,651 cases on
each side with 11 version-gated subchecks skipped and no cases skipped.
Pre-stream hooks precede TCP state changes. Hostbit tests distinguish an
early IP-only side effect, bypassed transaction and earlier request on
the same packet. Related ICMP errors must keep the original TCP flow
active. The clean build in target/source.BYvbiMwA passed 243 engine tests,
670 HTP tests and two adapter and tool tests. Eight replay checks in
target/workers.a7s7no2z passed, as did target/live.ay8hrkgd,
target/nfq.d79109gp and target/socket.59hvni8s.

The full offline survey in target/survey._6yvt2z6/results.tsv recorded
1,938 passes, 1,302 failures, 154 skips and 77 deferred cases. The survey
predates dataset support. Negative cases still need separate evaluation.

### 2026-12-24 · Rule dependencies and firewall transactions

Both builds passed 1,639 cases in target/paired40.log with zero whole-case
skips and 11 version-gated checks skipped per build. The source revisions,
platform and features are in target/compare.2U6J2tIV/build-info.txt.
The shared requires parser accounts for seven of the 913 unit tests.
The inventory still reports 43 of 177 application hooks and 11 of 63
runmodes. See engine/README.md for comparison boundaries.

The firewall can accept a transaction across request and response hooks.
HTTP inspection waits for the firewall verdict. DNS hooks, bypass counters
and HTTP/2 ordering now have paired coverage. Remaining work includes
secondary pass actions, full pre-flow policies, timeout alerts, multipart
uploads and packet detection ordering. Compare changes to driver.rs,
firewall.rs and http.rs with engine/verify.sh --compare.

### 2026-12-24 · Transaction pairs, local DNS and Linux inline decisions

target/paired38.log and target/compare.TJtPnDIH/build-info.txt cover
1,566 cases per build. Both passed with no whole-case skips and nine
version-gated subchecks skipped. Includes 39 ordered alerts for paired
HTTP rules, file storage and errors, and 50 LLMNR and mDNS records.
The first paired run exposed spurious GET request files, fixed by
using the same POST and PUT checks as file logging.

target/source.QrdfjyjF passed bare build and test with 234 engine tests,
670 HTP tests, one embedding test and one suricatactl test. The broad
offline survey in target/survey.bz1schvw/results.tsv recorded 1,842 passes,
1,398 failures, 154 skips and 77 deferred scripts. The comparison and
survey predate the live packet number correction and shared requires parser.

The isolated NFQUEUE test in target/nfq.5r56pxbs matched delivery, three
alerts and IPS counters after removing offline packet numbers from live
output. The commands are in engine/README.md. Only single-queue UDP
loopback has been compared. Multiple queues, overload, offload handling
and full inline policy parity remain open.

### 2026-12-24 · Directional detection, flow analysis and Teredo

target/paired34.log and target/compare.Gdf5LcEq/build-info.txt cover
1,520 successful cases per build. No whole-case skips. Nine version-gated
subchecks were skipped on each side. The EVE comparisons and CLI checks
passed. Includes flow.age, flowint analysis and 15 Teredo events.

target/survey.shnjnswj/results.tsv records 3,471 offline cases with 1,792
passes, 1,448 failures, 154 skips and 77 deferred hooks. This survey predates
IP-pair xbits, the CLI inventories, HTTP gap handling and file storage.
target/source.TIQ0e5tS passed a clean root build and 901 unit tests before the storage changes. The legacy tests remain incomplete.

### 2026-12-24 · Packet alert limits, stream policies and SMB

target/compare.s6wXZOSQ passed 1,446 cases per build including 12 alert
queue and pass cases. target/compare.Af8a7nPw passed all 1,500 SV cases
but the SMB comparison found a tree ID and partial negotiation mismatch.
After correction, eight captures matched 285 events independently. All
45 midstream cases including 15 invalid configurations passed. See
engine/README.md for exclusions. target/source.pvF9QIJB passed the bare
build and 896 tests. The legacy crate passed a check with ja4. Isolated
live, socket and directory checks also passed.

Seventeen app-layer-protocol cases passed in target/appproto-rust and
target/appproto-ref, including protocol upgrades and unknown directions.
The first comparison exposed missing original and directional fields.
The corrected build matched full alerts, drops and both analysis reports.

### 2026-12-24 · FTP, TFTP, Community ID and threshold files

target/paired28.log and target/compare.TJtPnDIH/build-info.txt cover 1,399
paired cases. FTP matched 558 events across 36 captures, including parent
flow relationships. Four more tests check rule and configuration diagnostics.
Three TFTP cases, three Community ID cases and a DHCP case also passed.
The configured legacy crate still passes cargo check with ja4 after moving
safe parsers into shared modules.

External thresholds, suppressions and rate filters passed 33 tests, with
621 ordered alert and drop events. Added an IP-only analysis warning and
a 100,000-source test. The port performs direct window lookups and has no
per-thread decision cache. target/source.g2cckbUq passed the bare Cargo
build and 875 unit tests. C, C++ and plugin checks and the eight worker
replays passed. See engine/README.md for limits.

### 2026-12-24 · SMTP envelope, frames and attachment storage

Branch and revisions above. target/compare.CZhxUl9R/build-info.txt and
target/paired27.log record 1,352 cases per build, zero failures and no
skipped cases. Added 17 SMTP firewall cases and 14 SMTP parser and frame
cases. The first broader run caught an extra transaction on TCP reset.
Requiring a bidirectional FIN close before completing the envelope fixed it.
The worker tests also cover checksum sampling. FTP work follows this run.

### 2026-12-24 · Directory replay, decoder events and checksum sampling

The revisions above passed 1,321 cases per build in target/compare.Xjw51DM6
with engine/verify.sh --compare -j 4 (target/paired24.log). Added 50
decoder cases with 197,733 compared alerts, drops and anomalies plus a
rules.json check. The clean tree target/source.3SMmepln passed 860 tests.
Directory replay and pidfile checks passed in target/directory.w15gumye.
Single and autofp match on a 1,600 packet TCP sample with 999, zero and
1,600 invalid checksums for automatic, disabled and forced checking.

### 2026-12-24 · MQTT and offline workers

Branch and revisions above. The eight DHCP cases joined the paired suite in
target/compare.uwPgacs1 (1,217 passed per build). Added 54 MQTT cases,
including 321 compared events from 53 captures and a bad size setting.
Both sides passed all 1,271 SV cases in target/compare.WwqDqOxq. The initial
comparison found two independent flows completing in different orders in
mqtt-events-missing-connect. Sorting by capture number preserved order
within the packet and all record comparisons passed in target/comp22.log.
The clean tree target/source.1VGija0f passed 858 tests. The legacy crate
passed cargo check with ja4 after extracting the shared JSON and MQTT code.

Added explicit autofp offline processing with per-worker flow tables,
bounded channels, shared rule snapshots and aggregate stats. The five
replays in target/workers.8m8lmon6 matched single processing per flow,
including all 1,600 mixed UDP alerts. The wider survey in
target/survey.9gdgjcxr/results.tsv recorded 1,529 passed, 1,711 failed,
154 skipped and 77 deferred before directory handling. See engine/README.md
for the remaining limits and reproduction commands.

### 2026-12-24 · Firewall policies, DNS v2 and DHCP

Branch and revisions above. target/compare.CwvhlKMn/build-info.txt and
target/paired20.log record 1,209 passed per build, no failed or skipped
cases with engine/verify.sh --compare -j 4 and the dedicated reference.
Added 19 policy cases, 40 DNS cases and comparisons of firewall.json.
The clean build in target/source.jsl8BT9k, embedding in target/embed.EFR0nPP2,
loopback in target/live.7e8klxa9 and control in target/socket.0al6rvp9 passed.
The eight additional DHCP cases matched 10,085 records in target/dhcp-ref
and target/dhcp-rust. DHCP uses the existing stateless parser and exposes
seven additional parser tests. See engine/README.md for restrictions.

### 2026-12-24 · SMTP, engine analysis and SIP

Local changes on rust-rewrite/v1, revisions in the opening table. Ran
engine/verify.sh --compare -j 4 with the separate ASan reference as above.
target/paired16.log and target/compare.Da8B6UnQ cover 1,112 cases including
39 SMTP and 24 rule analysis and startup cases. Added pipeline tracking,
MIME decoding, file hashes, TCP depth, selected account validation and
port interval grouping. Actual privilege changes remain untested.

target/paired17.log and target/compare.yCbGmZVI cover 1,150 cases per build
with no failed or skipped cases and seven version-gated subchecks per side.
The 38 SIP tests matched 1,581 SIP and alert records. Clean Cargo staging
in target/source.pn6TocBF passed 804 tests. The survey in
target/survey.7evgi9ux/results.tsv recorded 1,397 passes, 1,843 failures,
154 skips and 77 deferred cases before the firewall analysis changes.
See engine/README.md for limits and normalization.

### 2026-12-24 · HTTP/1 file metadata and URI inspection

Branch rust-rewrite/v1 and revisions above, all port changes local.
On Linux 7.3.9-arch1-1 x86_64 with rustc 1.100.1, ran engine/verify.sh
--compare -j 4 with SURICATA_REFERENCE=target/reference-1699232e2e
and ASAN_OPTIONS=detect_leaks=0. See target/compare.qZcXs2Mc/build-info.txt
and target/paired14.log. Both builds passed 1,034 cases, zero failed or
skipped cases. Seven subchecks per build target older versions.
Compared 502 complete file records, all 48 alerts in 62 URI cases and
ordered SMTP, HTTP and alert records in 17 additional cases. Stock CLI
checks passed. The configured legacy Rust package still passed cargo check
with ja4. The separate survey in target/survey.kvi1_tpp preceded the URI
work and found 1,217 passes, 2,023 failures, 154 skips and 77 deferred cases.

The HTP adapter now exposes wire and decoded lengths, per-session layer
limits and selected response headers. File metadata follows response
inspection or close. The request line is ready before the headers finish.
Relative matching, decimal extraction, URI regexes and packet diagnostics
are partial. See engine/rules/sequence.rs. Payload chains still need TCP
window handling. Continue SMTP reply and file handling in engine/smtp.rs.

### 2026-12-23 · Thresholds, HTTP/2 and SMTP

On rust-rewrite/v1, uncommitted at the base above. Paired results under
target/compare.Kul9ggpv matched 426 cases per build, including 251 paired
firewall projections. Four version-gated subchecks skipped on each side,
no case failures or skips. See target/paired12.log and build-info.txt.
This includes 23 threshold cases and five HTTP CONNECT cases from the
earlier 297-case run. ACK gaps now require buffered data beyond the hole.
HTTP/2 accepts on the same packet use rule order then descending tx ID.
The SSLv2-compatible hello test passes its SV checks, but the reference
adds a teardown alert, verdict and app_proto_tc metadata. Keep it in
packet-cases.txt. The legacy package passed cargo check with ja4 after
extracting shared HPACK and MIME parsing. Add h2c upgrades and extend
SMTP header comparison next. All limitations under Phase 3 still apply.

### 2026-12-23 · Live capture, firewall simulation, SSH and Unix commands

Still uncommitted on rust-rewrite/v1, base and reference 1699232e2e,
SV 4419875ec. Compare directory target/compare.DUaN1xDa records build
details. All 266 cases passed per build, zero skips. Compared 1,011 full
events, 35 counters and seven fast logs. Added 1,255 firewall records
(including flow and alert projections) and the final firewall stats objects
where present. See engine/README.md for fields. Clean snapshot
target/source.1DwSEuMw passed bare build and 734 tests. Legacy Rust check
with ja4 passed in target/legacy-check. The inventory at
target/survey.ctx7j4d4/results.tsv recorded 498 passes, 2,742 failures,
154 skips and 77 deferred before hostbit and socket changes.

Isolated loopback test target/live.__pv9zh5 passed with BPF, signals, reload
rollback, rotation and shutdown. Later hostbit and Unix command changes
passed 735 Cargo tests, Clippy and three Rust hostbit cases. SV socket
test hostbit-add-ip6 passed separately on both builds. Two queued captures
and rule reloads passed with the Cargo and reference suricatasc binaries
in target/socket.24jklks2. C, C++ and plugin check target/embed.RUy6ABfs
passed. Extend rule conditions and rerun paired comparisons. Service
installation, privilege management, live inline verdicts and worker affinity
remain unverified. Do not remove the old build yet.

### 2026-12-23 · TLS and first C integrations

The 97 paired cases include 23 TLS cases with 90 fully compared alert and
TLS records and five further TLS assertion cases. See engine/README.md
for known field differences. The pre-TLS offline survey in
target/survey.9clni8h2/results.tsv accounted for 3,471 cases with 184
passes, 3,040 failures, 170 skips and 77 deferred custom scripts. Rerun
after expanding coverage. The C and C++ hosts and EVE plugin reproduced
three records byte for byte in target/embed.GsdQhEHT. See
[the integration map](engine/INTEGRATIONS.md). The legacy Rust package
passed cargo check with the shared handshake and JA4 code, including
--features ja4. Only sc_run_v1 is exported by the new Linux shared library.

### 2026-12-23 · Phase 2 and partial Phases 3, 4, 5 and 7

The paired reference is a local clone of main under target, built using
`../../../scripts/build.sh` from its directory and the existing updater
bundle from main. Its source revision matches the base. Linux x86_64,
rustc 1.100.1, DEBUG UNITTESTS ASAN on the reference. See build-info.txt.
The older executable in ../main remains untouched.

The comparison includes 836 baseline records, six full reassembled alerts,
79 DNS transactions and 42 additional SV assertion cases. The stock
dump matched 629 lines, and options.tsv inventories 83 reference forms.
CLI tests cover -T, --dump-config, -s, -S, --disable-detection, includes,
overrides and three error exits. Clean snapshot target/source.oqJrm6eA
built all three native commands with opt-level 3. Cargo ran 35 engine tests,
including 14 reused DNS parser tests, 670 HTP tests, one suricatactl test and zero
suricatasc tests. The legacy Rust package passed cargo check with the
extracted types under target/legacy-check. Neither the C unit suite nor
all the Rust modules have been migrated. Autotools is still present.

### 2026-12-23 · Phase 1

The driver owns replay, state, counters and shutdown. A recording sink tests
EOF and failures at each output step without serializing JSON. All seven
Rust EVE files in `target/compare.8AeWE57M/` matched the pre-extraction
`target/compare.Q3kzpZZo/` byte for byte. The strengthened paired run above
passed schema validation on both sides with no failures or skips. Fixtures
also detected a changed flow association and packet count.

Linux 7.3.9-arch1-1 x86_64, rustc 1.100.1, Rust dev profile, offline Ethernet
ICMPv4. Reference 9.0.0-dev 5feeb9a441 with DEBUG, UNITTESTS and ASAN.
See the comparison directory's `build-info.txt` for all features and full
source revisions. The existing reference sufficed for this regression check.
No differences needed investigation. Source HEAD parity remains unverified.

## Before handing off

Update the opening summary and check off only verified tasks. Keep the
phase descriptions current. Link longer investigations from the project
notes. Use this template for the next checkpoint.

```markdown
### YYYY-MM-DD · phase and task
- Branch, revision and uncommitted files
- Reference source, executable version and SV revision
- What changed and why
- Commands run, pass/fail/skip counts and comparison output location
- Remaining differences, reproduction and any blocked decisions
- Next concrete change, entry files and the test that proves it works
```
