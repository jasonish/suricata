# Rust application port

See the [compatibility report](COMPATIBILITY.md) for the Linux build,
paired tests, binary swap measurements and rollback procedure.

The root Cargo workspace builds suricata, suricatactl, suricatasc and libsuricata-config.
Use Rust 1.89 or newer with a C toolchain, pkg-config, libpcap and PCRE2.
On Linux, pkg-config detects optional libxdp 1.2+ and libunwind 1.4+ at
build time. The release staging scripts require Python 3.11 or newer.
Development builds include the current Git revision and commit date in
`-V` and startup logs. The source archive carries SOURCE-REVISION for
builds without Git. An unversioned source copy falls back to the Cargo
package version. Use `--build-info` to identify the Rust application.
The dev profile uses opt-level 3. Tests use an unoptimized profile.
See [CI.md](CI.md) for the build matrix, test environments and job mapping.

Cargo enables `ja3` and `ja4` by default for the engine and the embedded
library. Use `--no-default-features` to omit both, or add `--features ja3`
or `--features ja4` to select just one. Check compile-time support with
`--build-info`. The `--dump-features` command lists features available to
`requires:feature` rules with the current TLS parser and hashing settings.
An explicit false value removes a feature from this list. The default
`auto` still lets a signature request it. The separate QUIC logger and
TLS handshake metadata can still include fingerprints when the rule
feature is disabled in configuration. Omit the Cargo feature to remove
support from the binary.

The engine currently supports a subset of offline replay, queued PCAPs and live capture. Use a dedicated worktree for the reference build.

```sh
cargo build --locked
cargo test --locked
python3 -B -m unittest discover -s engine
cargo clippy --locked --all-targets -- -D warnings
engine/verify.sh
SURICATA_REFERENCE=target/reference-release-1699232e2e engine/verify.sh --compare -j 4
engine/check_build.sh
python3 -B engine/check_legacy_tests.py
engine/check_embed.sh
python3 -B engine/check_socket.py target/reference-1699232e2e/rust/target/debug/suricatasc
python3 -B engine/check_log_sockets.py target/reference-release-1699232e2e/src/suricata target/debug/suricata
SURICATASC=$PWD/target/debug/suricatasc ../../verify/master/run.py --exact hostbit-add-ip6 --outdir "$PWD/target/sock-rust"
unshare --user --map-root-user --net python3 -B engine/check_live.py
PARENT_NETNS=$(readlink /proc/self/ns/net) unshare --user --map-root-user --net python3 -B engine/check_packet_ring.py
PARENT_NETNS=$(readlink /proc/self/ns/net) unshare --user --map-root-user --net python3 -B engine/check_packet_recovery.py
PARENT_NETNS=$(readlink /proc/self/ns/net) unshare --user --map-root-user --net python3 -B engine/check_offload.py
ORIGINAL_NET_NS=$(readlink /proc/self/ns/net) unshare --user --map-root-user --net python3 -B engine/check_nfq.py target/reference-release-1699232e2e/src/suricata
unshare --user --map-root-user --net --mount --propagation private python3 -B engine/check_xdp.py target/reference-release-1699232e2e/src/suricata target/debug/suricata
```

The helper uses `../../verify/master` and a built reference source tree.
The default is `../main`. Override it with SURICATA_REFERENCE for a separate
build as above. Both `verify.sh` and `survey.py` stage the Rust binary,
configuration, and four source files read by SV under `target/`. Git supplies
those files from the exact main revision in `legacy/registrations.tsv`.
For a shallow clone or source archive, set `SURICATA_REFERENCE` to a Git
checkout containing that revision. Building and testing with Cargo needs
no reference checkout or Git history. Each paired run under `target/`
records build versions and features, option forms from suricata.c and the
reference YAML dump. The option inventory tracks help visibility and the
argument matrix in `argument-cases.tsv` exercises each form, including
GNU prefixes, repeated switches, early reports, platform-specific rejection
and optional arguments. Compare both output streams and exit status.
Use each executable's own invocation path, `-V` version and full
`--build-info` report. Allow source locations in startup diagnostics and
omit the obsolete Autoconf instructions for disabled backends. Help retains
the reference order and spells out the MTU-only behavior of `--reject-dev`
and the top-level directory limit of `--pcap-file-recursive`.
`check_arguments.py` also runs ordered configuration
dumps, file selection, filter precedence, rule load errors and live rules in
mixed files. The last assignment to `engine.init-failure-fatal` wins,
including `--set` after `-T`. A rejected signature never becomes a partial
match. Reload retains the last usable rule generation on an error. The
standalone binary follows the reference SIGPIPE behavior for early reports.
The library returns write errors to its caller.

`config-coverage.tsv` maps normalized leaf names in the shipped Linux
configuration and the smaller `engine/suricata.yaml` used by verification
to source files and related checks. A `#` component denotes a list index.
`check_settings.py` rejects an unclassified leaf and writes
`configuration-cases.tsv` for every concrete node, preserving its default
and order. The verification dump has its own `verification/` directory.
The same CLI check scans the reference src directory for direct, literal
top-level SCConfGet calls, including settings absent from the active
dump. See [CI.md](CI.md#replaying-a-local-comparison) for scope.
A wired row identifies the implementation and a related test.
A partial row has known limits. An inactive row depends on unavailable
features in the reference profile. Open rows require implementation.
An empty mapping in the template can be a leaf in the dump. The mapping
does not cover every commented example or prove the full input domain.
The extra replay checks compare startup status, ordered decisions and the
complete threshold memory counters at the preallocation and bitmap limits.

`mpm-algo` accepts auto, ac and little-endian ac-ks. The latter uses a
compact contiguous Aho-Corasick automaton. The obsolete ac-bs setting warns
and selects the default. Full MPM context builds per-port packet indexes
with a shared fallback. `detect.mpm.<buffer>.shared` overrides the global
context independently for tcp-packet, tcp-stream and udp-packet. HTTP,
TLS and QUIC rules with a positive literal can be candidates in another
transport group when that group searches the same shared buffer.
Use the registered name, such as `http_uri`, `file_data`, `ja3.string`
or `quic_version`. Both YAML loaders convert underscores in a bare key
to hyphens. Under `detect.mpm`, use the dotted key `http_uri.shared`
to preserve the underscore. The override also works with
`--set detect.mpm.http_uri.shared=no`. The paired checks compare alerts
and packet counters. They do not establish identical matcher memory
layouts or every registered buffer override.

`detect.mpm.frame.shared` selects a common search per protocol and
frame type or one per transport, direction and port group. This covers
TCP streams, DNS-family PDUs and named application frames. A batch
can contain several frames on the same packet. Keep hit masks by frame
ID and byte window while visiting the signatures in rank order. A new
window invalidates the previous mask. After 1,024 entries or 32,768
allocated mask words, further lookups use the scalar path. No hits
survive the delivery. Gaps in SMB and HTTP/1 messages retain the
separate region checks. An untransformed
required literal can select a candidate. Groups with fewer than eight
eligible patterns, unsupported views and searches with too many
overlapping hits use scalar matching. Every surviving signature still
checks the complete header, window offset and frame conditions. The
search uses the inspection bytes even when EVE shows a shorter preview.
HTTP frame candidate selection also honors the buffer setting.

`spm-algo` selects memory search or
Boyer-Moore-Horspool, both with overlapping matches. Hyperscan is unavailable
in the paired builds. `--qa-skip-prefilter` retains exhaustive matching
across reload. The release accepts `--reject-dev` and warns that active
transmission is unavailable. Reject actions still participate in verdicts.
`check_inventory.py` compares the complete ordered protocol, rule protocol,
frame and hook lists under six configurations. It loads the union of the
frame and hook declarations and compares all keyword definitions. It also
checks the entire registered run mode table, feature lines and data paths.
Some registered modes are unavailable in either build. See --build-info
for platform and library support. PCRE2 JIT is enabled when available.
If a pattern cannot be compiled for JIT, it uses the interpreter. Zero
limits retain interpreter behavior.
`--no-random` needs no switch in the deterministic replay path.

- `cases.txt` compares ordered non-stats records and the last cumulative
  decoder.pkts, decoder.bytes, decoder.icmpv4, detect.alert and flow.total.
  Sampling times, uptime and resource use vary.
- `tunnels-cases.txt` sorts by event type, tunnel ID and nested capture
  index. Ignore only the flow expiry clock, retaining start, end and age.
  Check both missing-tunnel and empty-mapping diagnostics and absence of
  events on startup failure.
- `link-cases.txt` checks EVE events in capture order including tunnel
  packet indices and flow relationships. Sort expiry records by tuple
  and omit the expiry timestamp, retaining start, end and age. Compare
  decoder packet, byte, encapsulation and event counters, alert totals
  and flow totals. The link-events group requires nonempty EVE output
  without stats. For captures containing only flows and stats, also sort
  by ICMP type and distinguish separate ICMP types when equal timestamps
  and endpoints produce a reference flow ID collision. Keep shared IDs
  intact when there are packet or application records.
- `dcerpc-cases.txt` compares DCE/RPC, alerts and SMB records containing
  DCE/RPC by capture index and endpoints. Preserve order within each group.
  Omit the stream timeout clock. Check the no-capture-mode diagnostic.
- `dnp3-cases.txt` compares transactions, anomalies and alerts in packet
  order, retaining order within a packet. The midstream to-client start
  runs through SV in the packet group.
- `flow-cases.txt` checks rule diagnostics, per-direction byte rate
  tracking, the ordered high-rate alert stream, flow associations and
  elephant counters. The SMB transaction-count fixture compares complete
  conversation accounting sorted by tuple and start, omitting the
  expiry clock, termination reason and TCP internals.
- `nfs-cases.txt` compares transactions, alerts, anomalies and fileinfo
  by packet index, type, RPC XID and SID across all 123 cases. Compare
  the detected flow for an unsupported operation with no transactions.
  Ignore the database-dependent libmagic description. Check stored bytes.
  For stream timeouts only, omit timestamp and synthetic packet index.
  The reference may flush during replay without an index or at shutdown
  with the final index. For oversized PCAP microseconds, carry into the
  next second and retain microsecond precision.
- `netflow-cases.txt` orders directional records by protocol, endpoints
  and SPI. Ignore the worker expiry timestamp. Keep start, end and age.
- `encoded-cases.txt` compares alerts sorted by packet, SID and frame ID.
  Omit worker timestamps only for stream timeout alerts. Keep pcap_cnt,
  which is present for HTTP/1 shutdown alerts in single mode. Idle
  sweeps and the default autofp drain have no capture cursor. One negative replay expects no alerts.
  The seven analysis cases check four fast_pattern rejections and three
  patterns.json files. The matcher supports relative base64_decode,
  from_base64, URL decoding and bounded gzip and zlib expansion on HTTP.
  Transform order, buffer coverage and pattern analysis remain partial.
- `rfb-cases.txt` orders RFB, alerts and anomalies by packet, ports
  and SID. Ignore the worker clock on stream timeout. rfb-partial-tx
  runs through SV only. Rust logs at timeout, while the reference logs
  the incomplete handshake during replay.
- `overlay-cases.txt` compares ARP and alert events by timestamp, capture
  index (including tunnel.pcap_cnt) and SID. This allows different worker
  and same-packet signature order. Cases without either type still run
  all SV checks. `gre-cases.txt` compares alerts and SSH, ignoring the
  synthetic defrag index while keeping the original tunnel capture index.
- `filehash-cases.txt` compares ordered alerts, drops, fileinfo and stored
  bytes. `truncated-cases.txt` compares fileinfo including hashes and
  size. ACK-driven chunk timing differs, so this group excludes timestamp,
  pcap_cnt and the HTTP message length reached at the logging packet.
- `fragment-cases.txt` compares complete non-stats records including packet
  bytes. These configurations emit alerts only.
- `dns-cases.txt` uses exact paths to distinguish DNS v3 and v2. Compare
  DNS events sorted by capture index to handle ordering across workers.
- The dnsv2, dnstx and dnserr groups compare DNS, alerts and DNS anomalies
  by capture index, including all four files in the type filtering case.
- `dhcp-cases.txt` compares DHCP, alerts and DHCP anomalies by capture index.
- `ftp-cases.txt` compares FTP, ftp_data, alerts, FTP anomalies and
  transfer fileinfo by packet, retaining order within packets. Parent
  IDs use the same mapping as control and data flow IDs. Four cases
  exercise diagnostics only. TFTP compares ordered request and alert events.
  `check_ftp_replies.py` compares preliminary replies and command buffers.
  `check_ftp_channels.py` checks both closing directions for RETR and
  STOR, including an empty connection, a file and data sent only by the
  opposite peer. It verifies control and data flow IDs and the presence
  or absence of the transfer parent, file and transaction count.
- bytes-cases.txt compares full alerts by capture index and SID. Flow
  IDs use first appearance and stream timeout timestamps are excluded.
  The invalid variable case checks one diagnostic and no EVE records.
- `community-cases.txt` compares Community ID v1, tuple, event type and
  flow association on TLS and flow events. Other fields can differ,
  including logging time. The DHCP group checks the complete DHCP event.
- `teredo-cases.txt` compares alerts, DNS and fileinfo by capture index.
  Decoding supports one nested IPv6 packet with an optional origin
  indication. A configured list accepts up to four literal ports. The
  bundled configuration selects port 3544. Full tunnel metadata, nested
  fragmentation and worker affinity across different tunnels remain open.
- `family-cases.txt` compares IPv4 and IPv6 flowbit and IP-pair alerts.
- `http-gap-cases.txt` compares ordered HTTP, alert and file records.
- `store-cases.txt` checks ordered file records and alerts, SHA-256 paths,
  bytes, HTTP metadata sidecars and selected counters. The duplicate store
  configuration checks diagnostics. Two additional cases use SV assertions
  only. On storage failure Rust reports stored=false where the reference
  reports true. In bug-5392 both builds report a single truncated
  59,466-byte upload with gaps. The invalid FIN cannot supply an ACK or
  a response body. Shutdown drains the captured run after the hole.
- `h2-cases.txt` and `h2-firewall-cases.txt` compare all HTTP/2 and DoH2
  EVE records, including nested DNS messages, file details and identifiers.
  Sort by packet number with intra-packet order intact. Expiry events
  follow in flow tuple order, with each flow summary last. Omit only
  worker expiry timestamps for timeout events and summaries. Retain start,
  end and age. When stats are enabled compare packet, byte, TCP, flow,
  detection, overflow and HTTP/2 and DoH2 flow, transaction and parser
  totals. With detection disabled the reference omits zero alert counts.
  The firewall set also checks its policy reports and decision counters.
- `bidir-cases.txt` checks ordered HTTP/1 and HTTP/2 alerts, including file
  state and progress, plus invalid paired rules and empty output.
- `localdns-cases.txt` compares LLMNR, mDNS, alerts and anomalies by packet
  number with timeout alerts last, retaining order within each packet.
- `limits-cases.txt` checks complete ordered alerts and drops.
- `midstream-cases.txt` checks engine errors or drop events and flow state,
  action and exception policy with consistent flow IDs.
- `magic-cases.txt` checks non-statistics records and stored files.
- `smb-cases.txt` compares SMB, fileinfo, alerts, anomalies and frames
  sorted by event type, tuple and ID. Include NTLMSSP and check stored
  file content against size and digest. File records omit
  timestamp, packet number, SMB status, status code and response completion.
  The invalid rule case uses SV assertions.
- `cursor-cases.txt` repeats two SMB cases and http-sticky-server in
  single mode. Apply the same SMB comparison, including frame offsets.
  For HTTP, check alert order per flow, packet numbers, shutdown time
  and the capture cursor. Only omit the idle expiry time after verifying
  that the event uses the clock of its owning flow.
- `appproto-cases.txt` compares complete alerts and drops by capture index,
  preserving order within each packet, plus rules.json and diagnostics.
- `threshold-cases.txt` compares ordered alerts and drops. Two cases
  check loading diagnostics under -T and replay with -v.
  `check_threshold.py` also compares external filters and repeated actions.
  `check_threshold_config.py` exercises ordered file syntax, firewall rule
  references, wildcard precedence and the effect of unconditional and
  address-specific suppression on rate filters and IPS verdicts.
  `check_application_thresholds.py` runs pairs of matching rules against
  transactions, hooks, frames, packet and stream buffers. It checks
  signature filters, grouped and global defaults, explicit overrides,
  suppression and alert, pass and drop rate changes. Both modes compare
  full wire order, per-flow event order and detection and IPS counters.
  A signature action on an earlier frame can differ from the packet
  verdict after a later frame exceeds a threshold.
  `check_flow_memory.py` compares ordered alerts and drops under pressure,
  including complete tuples, direction, verdict, nested flow data and a
  separate projection of flow, pressure, detection and IPS counters.
  It renumbers ids per tuple in first-observation order. A missing id
  stays absent. The last stats event excludes wall time, asynchronous
  manager passes and spare refill timing.
- `tls-cases.txt` compares TLS, alert, anomaly, frame and drop records
  sorted by capture index. Preserve wire order. Compare stream flushes
  by tuple and TLS certificate files by timestamp, direction, chain and
  metadata. Worker assignment can change the file serial number.
  Five more cases in packet-cases.txt have differences in timeout timestamps
  (tls-random-6989 and tls-subjectaltname), logging packet (tls13-draft19
  and tls-alpn-client-log-01) and alert packet fields (tls-fingerprint-alert).
- `app-cases.txt` compares ordered SMTP, HTTP and alert records together.
- `check_smtp_rules.py` compares ordered packet and transaction alerts,
  open and closed file metadata and the bytes on disk. Client-bound
  SMTP file selectors without any registered inspection engine have
  packet semantics. The loader warns when this occurs.
- `smtp-cases.txt` compares complete SMTP, alert, anomaly and fileinfo
  records, plus stored attachments byte for byte. The two offset cases
  and smtp-bdat-pipelined-next-mail include standalone frames. The two
  smtp-long-DATA-line frame cases check the acknowledged EVE payload and
  the alert transaction ID. The negative issue-4220-02-ips case compares
  the flow and checks the absence of alerts. Independent flows in
  smtp-errors are sorted by packet number. For file-data-depth-inspection,
  file-data-depth-inspection-alert and file-data-prefilter, order by capture
  index then endpoints before numbering flow IDs. Omit only the timestamp
  on flow timeout events in those three cases. Concurrent worker clocks
  differ at expiration. Preserve wire timestamps and within-packet order.
- `sip-cases.txt` compares SIP and alert records by capture index, preserving
  order within a packet and placing timeout events last. Three negative
  cases must produce no SIP or alert records.
- The MQTT group compares all MQTT, alert, anomaly and frame records by
  packet number, keeping within-packet order and placing timeouts last.
  The bad log limit case checks the diagnostic and that no data was logged.
- `transport-cases.txt` compares SCTP and IGMP events, tuples, flow
  relationships and decoder counters. SCTP stores the first 16 chunk
  types and DATA regions and counts all chunks.
- `xor-cases.txt` compares inspection results, invalid load diagnostics
  and engine analysis for the supplied transform parameters.
- `firewall-cases.txt` includes IMAP progress, pipelined commands,
  streaming FETCH, frame alerts, response limits and default drops.
- `imap-cases.txt` compares IMAP, FTP, TLS, alerts, frames and anomalies.
  `streamsize-cases.txt` compares alerts by capture number. Both groups
  omit only timestamps on stream timeout events because worker clocks
  differ. The stream size rule report is in the analysis group.
- `dht-cases.txt` compares BitTorrent DHT transactions, anomalies and
  flows by packet and sender. Ignore the flow expiry clock. The parser
  preserves partial requests on malformed datagrams. The EVE type uses
  bittorrent_dht and the protocol name uses bittorrent-dht.
- `text-cases.txt` checks alerts by packet and sender, preserving order for
  each packet. Validate incompatible content diagnostics and their counts.
  A sticky selector can supply the original data and then a transformed
  view. Up to 16 transforms run in declaration order before matching.
  These include one-capture extraction, subslice, from_base64, gunzip,
  zlib_deflate and text operations. The older base64_decode operation
  uses the match cursor and base64_data selects the result. Use
  check_transform_chains.py for HTTP, DNS and TLS replays. Run
  check_inspection_reports.py for accepted IDs, directions, pattern
  selection and complete rules.json records across five protocols.
- `datagram-cases.txt` compares SNMP, NTP and alert records, including
  disabled and detection-only configurations with no protocol events.
- `analysis-cases.txt` checks rule loading and account errors. Valid cases
  compare rules.json. The port grouping tests also compare rule_group.json,
  patterns.json and both text reports, excluding only their date line.
  check_analysis_files.py also exercises the individual switches, combined
  and warnings-only modes, duplicates, replacements and skipped rules.
  check_analysis_events.py compares the distribution, event registry,
  variable names and Lua registrations. With rule analysis enabled,
  flowbits.json lists registered flowbits in declaration order. IDs
  include other variable types and replaced revisions. Counts and SID
  arrays use installed rules in detection order, preserving repeated
  uses. There is no such file for a ruleset without flowbits or for
  fast-pattern analysis alone. The optional template configuration
  registers template.buffer even with detection disabled, shifting
  subsequent inspection list IDs and the start of transformed lists.
  check_rule_groups.py compares complete TCP, UDP and ICMP groups for
  ordinary replay, -T and --engine-analysis. Profiling follows rule
  ordering and is independent of engine-analysis.rules. When enabled,
  it writes an empty group table for an empty rules file. An absent
  rule list or /dev/null suppresses the file. A failure to write the
  optional profile does not prevent detection from starting.
  Transformed lists sharing a buffer name produce repeated JSON keys.
  Preserve all occurrences in registration order when reading the
  profile. A reader that keeps only the last value can miss patterns.
  check_inspection_reports.py compares the accepted SID set and all JSON
  fields for 1,884 declarations. check_http_fields.py checks the ordered
  alert stream from 11 HTTP/2 captures in passive and simulated IPS modes.
  It preserves the upper bits and relationships of flow IDs, replacing
  just the per-process tuple hash in order of first appearance.
- `policies-cases.txt` checks firewall validation messages and compares
  firewall.json and selected rules.json reports. Six TCP captures compare
  all alerts, anomalies and drops, including packet and flow associations.
- `uri-cases.txt` compares every alert in order, including no-match cases.
- `http-file-cases.txt` compares HTTP, fileinfo, alert and anomaly
  records in order. This includes the file state visible to a rule at
  delivery and parser warnings emitted before connection cleanup.
- `dataset-cases.txt` compares alerts by capture number and saved files
  byte for byte. The 1,200-entry state test sorts whole lines on both
  sides because the original table iterates in hash order. Invalid set
  definitions rely on SV diagnostics and exit status checks.
- `requires-cases.txt` checks ordered HTTP, file and alert records, loaded,
  failed and skipped rule counts, and the invalid protocol diagnostic.
  Both engines use the same version expression parser. The native feature
  and keyword lists still cover only part of the legacy registry.
- `packet-cases.txt` relies on Verify checks and schema validation only.
- `decisions-cases.txt` compares ordered alerts, including directional
  flowbit writes, HTTP headers and Lua memory limits. The retention test
  checks the actual sandbox error count on each side.
- `firewall-cases.txt` compares firewall.json, drops, full alerts, FTP
  transactions, flow ID/action/alerted and final firewall counters.
  Compare IPS accepted, blocked and rejected counts when present. Packet
  records retain their order within each capture index. Flow records sort
  by endpoints and time. When a final flow ID occurs with multiple start
  times, key its records by ID and start together. FlowGetId in src/flow.h
  retains only three seconds bits. The repeated tuple in
  xbits-track-tx-after-firewall-exit has three starts exactly two hours apart.
  Default-only cases can omit both rule reports.
  This covers packet and transaction relationships in the selected traces.
- All direct event comparisons number flow IDs by first appearance per capture.
  Missing records, extra cases and incorrect associations fail comparison.
- `check_cli.py` checks the stock dump, overrides, includes, rule selection
  and selected exit codes. It strips debug include notices from dump output.
- `check_build.sh` uses a fresh tree of tracked and nonignored untracked
  sources, including new files under development. It verifies compiler flags, tool
  help and tests without generated Autotools input.
- `python3 -B engine/survey.py` copies the SV fixtures to target, records
  per-test results in results.tsv and runs the reviewed offline hooks
  for the pinned suite. Inspect hook changes before updating SV.
  Use --source PATH to compare a reference source tree and -j N to
  control concurrency. Use --private-tmp only after mounting a private
  /tmp for the absolute dataset fixture. Two Lua FIFO reload hooks check
  the script digests from the pinned SV revision. The survey never runs
  debugger injection or the disabled legacy unit harness.
  It requires PyYAML. Survey results include negative tests that may succeed
  for an unrelated reason. Confirm support with targeted comparisons.
- `python3 -B engine/audit_events.py REF_DIR RUST_DIR --out target/audit.json`
  checks two surveys of the same SV revision. The report records each
  exclusion, log presence and differences in event counts, signatures,
  actions, alert packet and transaction associations, file metadata,
  protocols, directional traffic and anomalies. It uses batches.tsv to
  resolve repeated basenames. For earlier surveys it reconstructs the
  runner's grouping from results.tsv. This diagnostic reads the primary
  eve.json, compares the last complete app_layer tree including zero
  counters and counts other events independently of ordering.
- `python3 -B engine/audit_records.py REF_DIR RUST_DIR --out target/records.json`
  checks every non-stats record in the same primary logs. It canonicalizes
  JSON object key order, retaining arrays, field types, timestamps, file IDs,
  paths and packet indices. Each record contributes a SHA-256 digest with
  generated flow and parent numbers replaced by null. A second comparison
  groups the digests by the original IDs and compares parent associations.
  It also checks the order within each group, allowing independent workers
  to interleave flows. It reports relationship and order differences in
  isolation when the contents match. A reused reference ID can join several
  flows. Investigate these cases against tuples and start times. Field lists
  show where individual distributions differ. A swap between records can
  produce differing records with an empty field list. Use --no-fields to
  skip this diagnostic pass. Focused pairs separately check order across
  packets and files, stats and alternative log destinations.
- [feature-coverage.tsv](feature-coverage.tsv) identifies implementation
  files under engine, reuse from the repository root or Cargo dependencies,
  native components, named SV lists, checks and further review topics.
  A dash in the native column means no additional native parser or feature
  library beyond the shared engine dependencies. These are entry points,
  not exhaustive dependency graphs. `baseline` refers to cases.txt,
  other groups to NAME-cases.txt and checks to check_NAME.py. Each parser
  also uses the shared registration, flow, detection and output paths.
  `check_features.py` checks the references locally. `check_inventory.py`
  also checks the union of protocols from all reference configurations.
  Use the paired run and the survey audits for evidence of behavior.
  Additional live and client tests run separately.

To inspect a capture from the root of this worktree, try

```sh
testdir=../../verify/master/tests/detect-icmp-id-01
out=$(mktemp -d)
target/debug/suricata -r "$testdir/input.pcap" -S "$testdir/test.rules" -l "$out"
cat "$out/eve.json"
```

## Ownership and scope

Rust owns command line parsing, configuration, capture lifetime, detection,
flow state and output. The root build does not link the historical C engine
or the FFI-dependent package under `rust/`. Both remain available as porting
references. Keep new logic in safe Rust. When a platform genuinely requires
C, isolate it in a small library behind a Rust adapter. Prefer a pull interface
with caller-owned buffers and explicit error returns. Avoid callbacks into Rust.

- `source.rs` uses libpcap for live capture, BPF and PCAPNG. Run
  check_live.py and check_affinity.py only in a disposable network
  namespace with just loopback.
  Linux -i and --af-packet use a Rust packet-mmap receiver on Ethernet
  and loopback, including AF_PACKET tap and IPS pairs. Explicit --pcap
  uses libpcap. Repeated -i, --af-packet=name and --pcap=name
  register devices in argument order. A bare first --af-packet or
  --af-xdp appends the configured list after explicit names. Pcap uses
  the last option to decide whether to append the list. A bare --pcap
  following another --pcap also registers an empty name and fails on
  live startup. The default entry supplies missing interface settings
  and stays out of the device list.
  With one registered device, pcap.single-pcap-dev,
  af-packet.live-interface or af-xdp.live-interface must resolve to
  that device for live capture. A named first AF_PACKET or AF_XDP
  option sets the corresponding override. Configuration testing checks
  the list without opening the device. check_live.py checks both option
  orders in single, workers and AutoFP modes. check_multidevice.py and
  check_xdp.py repeat capture with and without overrides.
  Linux live capture honors capture.disable-offloading, enabled by
  default. The main thread saves successfully disabled NIC features
  once per device, then restores them after capture or a startup error.
  Libpcap includes RX and TX checksum offloading. AF_PACKET on Ethernet
  and AF_XDP leave those checksums alone. All three request GRO, TSO,
  GSO, scatter-gather and LRO changes. Setting the option to false
  checks and logs active features without changing them. Kernel permission
  or device errors are nonfatal. A removed NIC, lost privileges or
  SIGKILL can prevent restoration. Test only in an isolated namespace.
  Global BPF wins over a per-device filter. Each handle retains its own link type,
  capture counters and checksum setting. Single mode requires one device. AF_PACKET defaults to workers. Each worker owns its
  socket and the Linux kernel distributes packets using PACKET_FANOUT.
  engine/packet isolates the socket options and supports kernel-assigned
  and explicit cluster IDs. Each AF_PACKET reader drains buffered
  packets between polls. Capture supports V2 frames and V3 blocks.
  When tpacket-v3 is absent, a configured passive interface defaults to
  V3 and copy modes default to V2 for immediate delivery. Explicit V3
  outside workers falls back to V2. block-size
  and v2-block-size are page multiples. block-timeout is in milliseconds.
  ring-size is a frame target per reader, increased when needed to hold
  max-pending-packets over the fanout group. mmap-locked requests
  MAP_LOCKED. The process needs a sufficient locked memory allowance.
  use-emergency-flush returns a V2 backlog after a loss indication.
  enable-hwtimestamp requests raw hardware timestamps on the socket.
  A supporting NIC and driver are still required. buffer-size is a socket
  byte count. A classic BPF filter compiles for the interface snap length,
  including a default-packet-size override.
  The kernel transfers one slot at a time to a worker. The worker
  returns the slot on its next pull after the last packet. Offloaded
  VLAN tags use scratch storage. Checksum-offload indications and
  truncation follow the packet through AutoFP. Rings share a 100 ms
  maintenance timeout and keep the control loop available during link
  loss. A disconnected reader keeps its settings, filters and cumulative
  counts, then tries to reopen every 500 ms. Fanout rejoins in worker
  order to preserve flow ownership. Starting with a down link is
  supported. A missing interface at startup is an error.
  Configure reciprocal copy-iface entries with
  equal thread counts for AF_PACKET tap or inline capture. Each socket
  reads inbound traffic only. The transmitter uses an owned descriptor
  for the paired socket. The worker verdict releases the original frame
  once. Tap forwards both actions, IPS only accepted frames. Truncated
  frames stay local and send_errors counts failures on the transmitting
  interface. IPS disables per-device flow tracking. Copy mode shares
  the ring settings and retry behavior above. The receiver withdraws
  the duplicate descriptor before leaving its fanout group. It publishes
  the replacement only after successfully opening the new ring. A peer
  that is down cannot forward traffic. Selecting V3 in workers can add
  block latency. A capture filter excludes unmatched frames from copying.
  Live alerts and flows include in_iface. Device
  identity partitions flows and fragment queues unless disabled by
  livedev.use-for-tracking. With shared flow keys, a dispatcher keeps
  traffic from all devices for a tuple on the same worker. The socket
  reports each configured device and separate iface-stat totals.
  SIGUSR2 replaces packet rules on successful compilation, SIGHUP reopens
  logs, SIGINT and SIGTERM stop capture and drain flows.
- For offline input, default-packet-size controls initial packet
  storage. A larger frame gets its own storage without shortening it.
  max-pending-packets controls the pool and queue sizes. Parsing accepts
  1 through 2147483648. Starting the packet pool needs at least ten.
  The standalone command applies the configured octal umask before
  opening packet and event outputs. An explicit log filemode takes
  precedence. Library callers retain their own process mask.
- fragment/timeouts.rs selects the longest destination prefix under
  defrag.host-config when a tracker starts. Put timeout before the
  addresses in each group. Zero inherits the global defrag.timeout.
  With duplicate prefixes the first definition wins. Expiry compares
  whole capture seconds.
- input_files.rs orders directory captures by modification time and supports
  continuous polling, buffer sizing and deletion after EOF. Like the pinned
  reference, recursive mode checks for a conflict with continuous mode but
  does not descend. Directory timing accepts signed, octal and hexadecimal
  integers. Invalid intervals report the error and retain the defaults
  of 30 seconds for new files and 5 seconds for polling. A single file
  ignores these settings. On conflicting options the Rust reader reports
  the PCAP error and removes its PID file. The C build also prints worker
  initialization details and leaves the stale PID file.
  Deletion checks file identity and modification time.
  In AutoFP a file boundary waits for all queues before checking alerts,
  flushing logs or publishing the next filename. Jobs carry link changes
  in capture order. The same flow can span captures and link types.
  A file with no readable first packet is skipped. A trailing read
  failure preserves the packets already submitted and advances to
  the next file. Only successful EOFs increment the completed file count.
  check_file_dispatch.py compares filtered and unfiltered short reads.
  A later timeout may alert after an earlier file was finalized. pidfile.rs
  handles explicit --pidfile in the foreground. daemon.rs re-executes
  detached with a readiness channel and selects --pidfile, YAML pid-file
  or the installation default. See [deployment checks](ACCEPTANCE.md). Run python3 -B
  engine/check_directory.py with the reference and Rust binary paths.
- decoder_events.rs handles selected wildcard pkthdr decode events. The
  decoder suite compares alerts, drops and anomalies in capture order plus
  rules.json for analysis. Fast logging and malformed packet handling remain
  partial. Offline checksum sampling uses capture order before dispatch.
- workers.rs dispatches offline and live --runmode autofp on bounded queues.
  The dispatcher reassembles fragments and routes the bidirectional key,
  including quoted traffic. Each worker owns parser and flow state. Thread
  counts use threading.cpu-affinity.worker-cpu-set.threads with
  threading.set-cpu-affinity enabled and a positive thread count.
  Otherwise the engine multiplies available CPUs by
  threading.detect-thread-ratio. Counts are bounded by 1,024 and
  the flow slot count. On Linux the receiver and workers apply the
  configured masks and priorities. Workers partition flow slots and share one atomic
  reservation counter for stream.reassembly.memcap. Queued bytes count
  against that cap and consuming or dropping a stream releases space.
  Rules reload in queue order. Detection workers share host bits,
  IP pairs, tag entries, datasets and threshold windows. Each replay
  saves its datasets after all workers have drained. Firewall workers
  receive detection and policy changes together. Each owns the hook
  records awaiting a final verdict, including on shared EVE outputs.
  Disabled recursion tracking and unshareable output destinations use
  the single path. The receiver inspects decoder events on fragments
  that finish processing before dispatch.
  Live pcap defaults to autofp. Multiple pcap handles on one device
  can each receive the same packets. The coordinator routes copies
  to one owner per tuple even with --runmode workers. Flow and stream
  pressure use the sum of worker usage and the configured global limits.
  Offline PCAP also defaults to autofp. The default autofp-scheduler
  is hash. The older round-robin and active-packets names select hash
  and issue a notice. The ippair scheduler adds raw address words
  modulo 2^32. ftp-hash groups TCP ports 20 and 21, and TCP connections
  between two ports of 1024 or higher, by peer addresses and protocol.
  The scheduler never replaces the key in the flow table. For hash
  and ftp-hash, Teredo data, service and
  control packets share a worker across UDP relay tuples. IP-in-IP
  fragments stay with their owner
  throughout recursive decoding. Output order across flows can vary. Run
  python3 -B engine/check_workers.py for per-flow and stats comparisons.
  Verify one common shutdown timestamp. Single mode uses the last packet
  and autofp uses the earliest active worker clock, which depends on the
  flow hash. The comparison removes that timestamp after checking it.
- stats.rs publishes cumulative samples to stats.log, EVE and the Unix
  control socket. Interval and uptime use elapsed wall time. Packet and
  shutdown flow timestamps retain their capture clock. The worker check
  verifies the reload and publication timestamps fall within the command
  and in that order before excluding them and uptime. It checks the final
  packet time separately. In autofp, receiver stats include decoder
  counters and workers own flow and alert counts. Kernel counters are
  extended per handle before aggregation. No full mapping yet for
  allocator, queue and poll counters specific to the older engine.
  Single and multiple reader checks cover text headers and row widths,
  totals, threads, null-values, EVE deltas, config precedence, disabled
  stats, log reopen, shutdown and control requests. Run check_stats.py
  with both binaries for offline checks and use the namespace commands
  in [ACCEPTANCE.md](ACCEPTANCE.md) for live tests.
- `socket.rs` supports Unix version 0.2 clients over a local socket with
  mode 0600. Use --unix-socket=/path/to/socket for the single worker PCAP
  queue or unix-command.enabled and unix-command.filename during capture.
  dump-counters uses the last synchronized sample. ruleset-stats,
  ruleset-reload-time and ruleset-failed-rules use the active generation
  and include per-tenant information. Live devices support iface-list
  and iface-stat. The latter queries current capture and worker totals
  even before the first periodic report. Live capture announces the
  worker counts and Engine started after the readiness gates.
  The private [live runner](CI.md#live-sv-in-private-namespaces)
  exercises the relevant SV fixtures and accounts for separate
  environment adaptations.
  Inline AF_PACKET and NFQUEUE support firewall policy reloads.
  Both detection and firewall replacements must load successfully
  before the coordinator publishes either one.
  memcap-list, memcap-show and memcap-set use the live flow, host,
  IP pair, fragment, stream, reassembly, HTTP, byterange and FTP state.
  An accepted override also applies to later jobs in the queue. Where
  the reference reports FTP refusals through its control entry, that
  counter remains separate from the configured allocation limit.
  dataset-add, dataset-add-json, dataset-lookup, dataset-remove,
  dataset-clear and dataset-dump use the same registry as detection.
  The three rule reload commands reject a ruleset supplied by -s or -S.
  For YAML rule files, the blocking form acknowledges completion of the
  attempt. The nonblocking form acknowledges scheduling. A failed load
  keeps the prior rules, datasets and reload time. Check the timestamp
  and the engine log to distinguish a failed attempt from activation.
  Rule group zero and tenant reloads have separate commands. A default
  detection reload rereads the main YAML, nested includes and --include
  files. The new rule list and variables replace the previous ones.
  A command-line default-rule-path stays fixed. Classification, reference
  and threshold paths fall back to the original settings when omitted.
  Existing log destinations, capture parameters and conf-get replies
  remain tied to startup. See check_rule_reload.py for a live directory
  replay with these settings and a failed YAML load. Rust also retains
  the active rules if a replacement names a missing rules file. The C
  reference exited on that input with --init-errors-fatal.
  String keys on the wire use base64. Type ip accepts both IP versions.
  Duplicate insertion retains the first context. A compatible mutable
  set survives a rule reload. YAML sets remain available during a
  signature reload. Rule-defined load-only files are read again.
  get-flow-stats-by-id accepts a numeric EVE flow_id and returns packet
  and byte totals by direction plus age in seconds for a current flow.
  The control thread consults each owner on demand. Large tables can
  therefore take longer to query. An idle queue has no active flows.
  Queued jobs accept files or directories, direct tenant IDs, continuous
  polling, delay, poll interval and explicit deletion on completion.
  These options are scoped to a job. The queue checks identity before
  starting a deletion job and files are checked again on completion.
  With multi-detect.enabled, register-tenant loads a YAML file for
  a new ID. reload-tenant can replace it or reuse the previous path.
  reload-tenants reloads all tenant files. unregister-tenant removes
  one tenant group. register-tenant-handler and unregister-tenant-handler
  update direct PCAP or VLAN assignments. Workers see the updated
  selection and rules together. A rejected update leaves the previous
  group available. The selector must be direct, vlan, device or
  tunnel. A missing selector can pass the configuration test but fails at worker startup.
  multi-detect.loaders accepts 1 through 1,024 and defaults to four.
  Startup reads each YAML in order. Active DL queues compile signatures
  concurrently, assigning tenants round-robin. Reloads reuse the loader
  number. Delayed detection and the control socket share a loader pool
  started before security.limit-noproc takes effect. The pool persists
  until shutdown. With neither feature active, only nonempty queues
  start threads and those threads exit after the initial batch.
  Within a batch, a dataset user waits for
  preceding declarations before resolving a name. The coordinator
  publishes the new groups together after every load succeeds.
  A control socket can supply mappings later. See check_tenant_startup.py
  for the startup and strict-mode comparisons, check_tenant_socket.py for
  live updates and check_keyword_plugin.py for plugins in queued jobs.
- `pcap.rs` reads classic PCAP 2.0 through 2.4, either byte order and both timestamp
  resolutions, with a reusable frame buffer and a 256 KiB record cap.
  Linux DLT_RAW (12) and LINKTYPE_RAW (101) resolve to the same input.
  Raw IP, IPv4, IPv6 and GRE_RAW (778) captures select the decoder from
  the packet version while alerts preserve the capture link type. This
  also applies to PCAPNG. The native PCAP writer can save link 778 even
  when the system libpcap refuses that type for output.
- `decode.rs` handles Ethernet, up to three VLAN tags, raw IP, loopback,
  PPP and Linux cooked frames, IPv4, IPv6, one IP tunnel, TCP, UDP and ICMP.
  Invalid checksums still allow packet inspection. TCP stream delivery skips
  checksum failures unless validation is disabled. Auto sampling makes a
  single capture-wide decision at packet 1,000. decode/link.rs bounds
  nested link decoders with decoder.max-layers (default 16), including
  Cisco HDLC, DCE Ethernet, VN-Tag, E-Tag, NSH, MPLS and ERSPAN.
- `dnp3/` adapts the native parser from rust/dnp3/v1 at f14b72fa94.
  TCP parsing is disabled by default. The port handles link CRC, transport
  fragments, objects, application events, data and function rules.
  Each side waits for enough reassembled data for its own probe.
  check_dnp3_detection.py compares split headers, multiple
  detection ports, port ranges and detection-only operation. Lua gets tables
  for up to 32 points. Larger arrays borrow the transaction for indexed
  access and iteration. Retained handles return nil after the callback.
- `nfs.rs` reuses the RPC and NFS record parsers under rust/src/nfs
  and the enum macros from rust/derive. It associates calls and replies
  by XID, caches file names and inspects v2 READ and selected v3 and v4
  file data. Version 2 writes produce metadata only. Pending
  file bodies share a 16 MiB per-flow cap, raised to 64 MiB for larger
  or unlimited transfers. Per-handle offset queues enforce read and write
  count and size limits. Queued writes reserve file IDs in arrival order.
  At EOF, inspect pending non-file requests before raw response
  matches. Check rule directions, hook progress, packet and stream
  alerts and their guessed transaction IDs with `check_nfs_delivery.py`.
  The NFS comparison ignores the synthetic capture index of defragmented
  packets, which varies between reference runs, and checks their timestamps
  and endpoints. UDP probes use configured port groups. Multi-fragment
  RPC and complete compound coverage need more work. NFSv3 COMMIT
  closes the matching write by handle. File data can finish before XDR
  padding or other record tail bytes. Account for late READ responses
  without reopening a closed file. Passive detection can inspect the
  transaction on the ACK and log the file on the next server packet.
  TCP registration loads `max-names` and `max-requests`, both defaulting
  to 512. UDP loads `max-tx`, which defaults to 1,024. Both parsers use
  these settings. File names follow least-recently-used handle order.
  Bound partial metadata by `max-metadata-size` plus the RPC allowance,
  counting the record marker. When one TCP direction reaches depth,
  release its buffer after inspecting the accepted prefix. Further calls
  on the other stream can still belong to the same file. Each mode is
  checked at five depths on the full NFS capture list. NFSv4 uses the shared compound and RPCSEC_GSS envelope
  parsers. Encrypted application data remains opaque. RPC and NFS frames
  are tracked by transport and direction. The frame list has three
  fixed slots and up to 256 dynamic slots, including the TCP stream.
  Pending message bytes are bounded to 1 MiB per direction. UDP previews
  retain up to 256 bytes, TCP previews up to 4,095. File reassembly can
  retain a record after the parser consumed its prefix. Frame progress
  tracks the handoff and skips that prefix on retry. A TCP gap keeps
  inspection blocks separate. Only EVE renders missing-byte markers.
  `check_frames.py` covers the NFS case list and 16 focused captures,
  comparing numeric flow IDs, packet order and order within each flow
  on shutdown. It also retains the original five normalized replays.
  `check_nfs_delivery.py` tests file inspection on split records and
  includes the TCP stream log on all 123 NFS cases. It checks each
  capture with detection off, empty rules, a stream signature and a
  packet-only signature in both passive and inline modes. Its stream
  profiles use a 40-year timeout to retain even the longest capture.
  Physical buffer data can include a prefix already released by the
  parser until TCP compacts a sparse region.
- `reputation.rs` loads categories and scores on first use of `iprep` in a
  ruleset. An exact host entry provides all 60 slots, including zero
  for categories left unset. Otherwise each category uses longest-prefix
  lookup for IPv4 and IPv6. A zero is present for `isset` and also matches
  a single endpoint `isnotset` test. The two-endpoint forms distinguish
  absence from an explicit zero. See `check_reputation.py`.
- HTTP/1 `http.start` and `http_start` inspect the start line and normalized
  headers in the selected direction. A client reset following FIN can leave
  a pending response for flow-end delivery.
- `rfb.rs` reuses the RFB record parser and JSON logger. Each flow
  keeps one handshake and PDU offsets in both directions. The name,
  security-type and result rules support a subset of the rule language.
  Frame logging and rules share the stream inspection window with
  HTTP/2. A long server name can finish the transaction while the PDU
  still awaits bytes. Preserve the on-wire length and inspect an inline
  prefix immediately. check_frames.py checks stream and PDU rules with
  logging on and off, alert limits, name truncation and stream depth.
- EVE uses the last enabled writer's numeric sensor-id for packet
  headers across writers, including file-store sidecars. Flow, netflow
  and stats records omit it. A local sensor-name overrides the global
  host name with a deprecation warning. Each EVE writer keeps its own
  prefix, including on stats records. Community ID seeds are decimal
  16-bit values checked even when the field is off. Top-level EVE
  metadata controls variables on ordinary events. The explicit
  metadata logger still includes packet variables, even if metadata
  is disabled elsewhere. Alert rule metadata has separate controls.
  Stream captures enter the packet rule walk in signature order.
  Repeated packet variable names preserve each rule's write and pktvar
  reads the first one. An HTTP transaction appends its own captures
  after packet inspection. All queued alerts and a single metadata
  record receive that ordered set. A timeout has one packet per direction.
  When a response is pending, request inspection precedes its delivery,
  including for a rule set with no packet variables. Retention is bounded to 64
  packet captures of at most 4 KiB each. See check_eve_identity.py for
  the dual-writer, sidecar and variable comparisons.
- Flow output tracks directional TTL extrema, TCP flags and the first
  Ethernet address pair. NetFlow emits one record per active direction.
  ESP flow keys include the SPI and preserve endpoint order. IPv6
  compression applies to packet, flow, alert source and target, tunnel
  and DNS endpoints independently for each writer. HTTP XFF overwrite
  preserves the header spelling, including in alert endpoints and the
  flow tuple. File details on alerts follow rule metadata independently
  of application metadata. Flow and netflow output preserve up to ten
  distinct MAC addresses per endpoint in observation order. Wire records
  use the current header and EtherType. Timeout packets fall back to the
  first pair in flow order. See check_eve_addresses.py.
- `arp.rs` handles Ethernet/IPv4 requests and replies and link-layer
  alerts. `overlay.rs` supports VXLAN and Geneve, configured UDP ports
  and VXLAN reserved-bit policy. Inner flows retain the VNI. Autofp
  sends these ports to one worker so changed UDP source ports do not
  split the conversation. GRE v0 supports IP, Ethernet and PPP including
  inner fragment reassembly. The iterative decoder shares one
  `decoder.max-layers` budget across IP and UDP encapsulation, including
  Teredo. Inspect a child before each carrier. Keep the original wire
  tuple, the immediate packet source and the first configured VXLAN
  mapping through further encapsulation and fragment completion.
  `check_overlays.py` compares the per-flow event sequence and captured
  bytes, including repeated drops. With `drop.flows: all`, log the child
  decision on each carrier. Only the outermost header gets the tunnel
  drop reason. General link-layer rules and other combinations of
  encapsulation and fragmentation need separate comparisons.
- `fragment.rs` and `fragment/trackers.rs` maintain a sparse tracker table
  and a separate fragment pool. With no defrag section, the hash has
  4,096 logical rows, a 16 MiB cap and no preallocated trackers. The
  distributed configuration specifies 65,536 rows, 32 MiB and 65,535
  preallocated trackers. The default fragment limit is 65,535 and the
  timeout is 60 seconds. The 64-bit Linux accounting charges 48 bytes
  per row and 144 per tracker. Retired trackers become reusable on row
  lookup or pruning. `check_fragment_limits.py` exercises both budgets,
  admission policy, counters and timed reclamation. During replay the
  manager samples capture seconds after at most 512 packets, bounded
  by max-pending-packets. A same-row lookup checks expiry immediately.
  Replaying a short burst can finish before C schedules a manager pass.
  If the sampled second has not advanced by EOF, keep its memory report.
  Live mode keeps the wall timer. Under the default BSD
  policy the lower original offset wins. Ordinary ties keep earlier
  data. A predecessor can move a new range to the right of an older
  entry whose left edge was clipped. BSD can trim several later parts.
  Destination host policies select the overlap algorithm using the
  longest matching network prefix. `check_fragment_policy.py` compares
  the reassembled bytes under 13 OS names in single and autofp.
  Reassembly and IP-in-IP use a single
  decoder.max-layers budget. The driver inspects the child before the
  carrier, preserving one capture verdict. Flow tracking honors
  decoder.recursion-level.use-for-tracking. Fragment pool preallocation
  and cross-worker nested reassembly remain open.
- `flow/memory.rs` accounts for `flow.hash-size` at 64 bytes per bucket
  and `flow.prealloc` at 296 bytes per base flow, as measured on the
  x86-64 reference release. MAC history and rate tracking each add
  an eight-byte storage pointer to every slot. New flows try the
  optional allocations in that order using the remaining capacity.
  MAC history costs 56 bytes and up to two 60-byte extensions. Rate
  tracking costs 80 bytes plus two eight-byte counters per second of
  the configured interval. A failed extension leaves the flow usable.
  At shutdown `flow.memuse` retains allocated slots and spares and
  excludes per-flow storage released during cleanup. `memcap.pressure`
  samples live charges, taking the larger percentage of flow and stream
  usage across workers. Workers acquire spares in batches of up to 100.
  Preallocation is limited to the capacity left after the hash.
  When a lookup forces reuse during single-threaded replay, the log
  timestamp comes from the preceding packet. The victim's flow end
  still records its own last packet. The admission tests compare both
  fields, including microseconds on either side of a capture gap.
- `flow/compact.rs` keeps plain IPv4 UDP records and IPv4 TCP sessions
  without payload in a separate hash table. The two IPv4 addresses,
  ports and protocol occupy two words for the table's randomized hash.
  A TCP record preserves the
  session, window and sequence state. The first payload restores the
  full record. One expanded tuple can stay with its worker between
  packets. At shutdown, pending sessions are queued by stable index
  and delivered before ordinary recycler work.
  A later deadline can wait until the scheduled check. An earlier one
  must move immediately. The manager considers actual deadlines across
  both tables and shutdown uses stable tuple order. Parser, variable,
  device and firewall state can require the full Rust record. Each
  compact, full or queued flow occupies one logical slot. Check resident
  memory separately when sizing a deployment. Rust record and index
  sizes, allocator overhead and native pools affect actual memory use.
  Worker partitions can change when pressure starts. The manager refills
  spares below 90% of requested preallocation in blocks of 100 up to
  the cap. Above 110% it can release a tenth of the excess in whole
  blocks. Emergency mode uses shorter deadlines. Managed recovery
  requires 30 successive passes above the configured recovery threshold.
  Forced recycling advances a shared cursor by five rows and checks up
  to six row heads, skipping the held row and protecting recent flows.
  Partitioning and concurrent locks can still change victim selection.
  `flow.memcap-policy`
  applies to packets for which a flow cannot be created. ICMPv4 errors
  can still update existing TCP/UDP flows. TCP flags approximate state.
- `config.rs` supports YAML includes relative to the primary file,
  !include, --include, --set, rule-files, -s and -S. `yaml.rs` reads
  granit-parser events to preserve scalar spelling, quoting of nulls,
  ordered keys and the 1.1 document directive. Dotted keys update
  existing paths. Mapping keys use the legacy underscore conversion
  except for variable names, dotted paths and literal --set keys.
  `check_yaml.py` compares status and ordered dumps, excluding reference
  diagnostics on stdout. A matching dump verifies the loaded tree.
  Unimplemented settings may still have no effect.
- `header.rs` and `rules.rs` implement a subset of alert rules including
  CIDR and port groups, variables, direction, packet fields and content.
  Flowbits and flowint use per-flow state. Hostbits and xbits use a
  table shared with the control socket, keyed by host or unordered
  address pair. Separate host and ippair budgets control admission.
  Repeated sets preserve the original deadline, including its microsecond
  component. Packet rules and selected HTTP/1 and TLS rules use this table.
  check_iponly.py compares counts, flow relationships, packet numbers,
  directions and SIDs across 200 interleaved UDP conversations.
  `rules/sequence.rs` and `rules/bytes.rs` handle distance, within,
  absolute and relative isdataat, byte_extract, byte_test and byte_jump.
  Each chain uses up to 16 byte variable slots. HTTP/1 can carry an
  extracted value across inspection buffers and packets in the same
  transaction direction. Each buffer has its own cursor. Coverage includes
  signed byte offsets, string reads, byte_test bitmasks and negation,
  byte_math and selected legacy Base64 transitions. Remaining work includes
  arbitrary jump modifiers and offsets beyond the retained stream window.
  Limits are 64 relative conditions and 4096 attempts per inspection.
  The PCRE2 adapter in `pcre/` uses byte strings and bounds match work and
  depth independently. Unsupported keywords fail compilation. Prefilter is
  a hint.
- `driver.rs` owns packet and flow lifetime and sends borrowed data to a
  fallible sink. `eve.rs` and `dns_eve.rs` serialize selected EVE types.
- `stream.rs` buffers application data and single literals over TCP using sequence numbers and ACK delivery.
  Inline mode delivers immediately. The limits are 256 KiB per direction
  and 64 MiB of retained data overall. Gaps, incomplete messages, full
  overlap policies and EOF delivery still need reference coverage.
- `dns.rs` shares the original DNS wire parser and types. DNS defaults to port
  53. LLMNR uses UDP or TCP on 5355 and mDNS uses UDP on 5353. Local
  protocols have independent sticky buffers, flags and record layouts.
  Each parsed message increments the flow's transaction ID. TCP stream
  frames include the length prefix. PDU frames exclude it and use
  one-based transaction IDs. Alerts for one rule visit the newest
  frame first, while standalone frames retain parser order. DNS v3
  logging supports selected type and format filters.

- `dns_detect.rs` handles selected DNS name and record conditions.
- `http.rs` uses the Rust HTP session adapter for HTTP/1 request and
  response inspection and EVE. Detection uses a short method list. File
  events distinguish decoded file size from HTTP message length and
  use Content-Disposition filenames. Byte ranges may be joined across
  responses from the same origin. The default timeout is 60 seconds.
  The range table stores a contiguous prefix and sparse delayed blocks.
  Body inspection uses
  the configured depth up to the first hole. The short body view for
  other consumers remains limited to 64 KiB.
  Acknowledged holes with later bytes are signaled to HTP. Forced version
  2 file storage respects the body limit unless a filestore rule selects
  the file. HTTP/1 sessions retain the additional bytes admitted by
  the HTTP memory budget. Missing bytes contribute to logical size
  only. HTTP filename, extension and file.name rules can
  select files for storage. File IDs and metadata are per store instance.
  HTTP/1 and HTTP/2 range output uses a shared bounded table across
  workers. Versions, hashes, IDs and sidecars are tested with EVE both
  enabled and disabled by check_http_ranges.py.
  Multipart requests use the shared Rust HTTP MIME parser within the
  retained prefix and the configured request limit. MD5, SHA1, SHA256
  and size conditions must hold on the same completed file. A file.name
  or file.data selector can match another visible part. See the file
  selection comparison below. The stock example sets both body limits
  to 100 KiB. With the settings omitted, the parser defaults to 4 KiB.
  Zero removes the configured limit. A session can keep an entire entity
  in memory when body depth, stream depth and HTTP memcap are all
  unlimited. Standalone HTP sessions without attached accounting retain
  the 1 MiB storage cap. check_http_ranges.py verifies stored bytes,
  hashes and both file reports for PUT and GET around that boundary.
- `http/policy.rs` builds a fallback libhtp configuration and independent
  per-server profiles for the current or legacy configuration section.
  The most specific IPv4 or IPv6 prefix selects the server. Each session
  owns its parser configuration through an Arc. YAML order determines
  when personality defaults and individual URI decoder flags apply.
  Inspection considers the body limit, direction, minimum size, overlap
  window, completion and HTTP inline setting. The configured randomness
  is applied once per profile unless `--no-random` is used.
  `check_http_config.py` compares URI and body alert identities, capture
  numbers, transaction links and directions on three destinations. It
  checks both spellings of the request body limit, legacy configuration,
  narrow and wide windows, immediate inspection, an override and ten
  invalid values.
- HTTP `=>` rules inspect both sides of one transaction. Fields such as
  http.connection and file.data require a direction. An inline body may
  match before completion. HTTP/1 inspection retains a bounded prefix and
  suppresses repeated matches. See the paired signatures section for
  additional protocols. Mixed HTTP stream and file conditions are
  covered there. Other protocols need separate checks for raw payload
  conditions.
- Packet and transaction matches compete for `packet-alert-max`. Some
  parsers release the transaction before inspection of the packet ends.
  Save the signature rank with its rendered records so the EVE and fast
  loggers can apply the same ordering and cutoff. Truncating the queue
  preserves rule side effects and inline verdicts. A packet pass stops
  subsequent alerts. Synthetic shutdown packets have separate limits.
  `check_alert_queue.py` compares small queues, repeated matches, passes
  and drops with packet, transaction, hook and frame signatures in both
  modes. Competing parser passes can displace earlier records. Keep
  provisional alerts through the final packet decision even when other
  records reach the 1 MiB or 4,096-record flush boundary. On the same
  worker, share exact repeated packet data of at least 4 KiB and restore
  it before writing each complete line. See `check_alert_pressure.py`.
  Cross-group ordering of oversized transaction data and callbacks
  invoked before the final packet decision still need separate testing.
- `midstream.rs` implements initial pickup and policy selection, including
  simulated drops and rejects. TCP reassembly exceptions distinguish
  failure to obtain a segment from failure to extend the buffer.
- `smb.rs` uses shared SMB wire parsers for selected NBSS sessions on TCP
  ports 139 and 445. The default per-flow transaction limit is 1,024.
  Some pending request paths also have a separate limit of 128. SMB1 dialect names retain 64 bytes and native OS and
  LAN manager strings retain 1 KiB each. Session logs include passive
  NTLMSSP identity metadata. Tree connections populate share names and
  distinguish pipes from files. SMB1 named pipes share the DCE/RPC
  correlation logic with SMB2. Preserve secondary transactions with
  reused multiplex IDs. SMB1 and SMB2 read and write operations
  retain data per handle and direction. SMB2 defaults to 16 MiB per
  operation. The default queue allows 64 MiB per transfer. The SMB
  max-guid-cache-size, max-read-offset-cache-size, max-tree-cache-size,
  max-session-cache-size and max-dcerpc-frag-cache-size settings bound
  separate least-recently-used tables on each connection. File and pipe
  READs share the offset cache. SMB1 TRANS and CREATE requests share
  session capacity. A missing RPC request can still produce a reply
  record. Closing a pipe leaves unanswered calls pending. Each
  worker has a shared 128 MiB payload budget. File storage and selected
  file.data and file.magic rules consume contiguous bytes. NBSS and SMB
  frames retain up to 4,095 preview bytes and 256 pending frames. Frame
  scheduling, gapped transfers, late handle updates, full RPC and EOF
  behavior need further comparisons.
- `app_proto.rs` tracks directional detection and selected protocol changes.
  Signaling on TCP acknowledgements is approximate. DoH2 supports GET
  and POST messages up to 65,535 bytes, including split DATA frames,
  selected mixed HTTP and DNS conditions and inner DNS EVE metadata.
  The inner DNS message has its own transaction index.
- `threshold.rs` tracks detection filters, distinct ports, limits, thresholds
  and backoff per rule. Window ends are inclusive. External files support
  selected suppressions, `event_filter`, thresholds and packet rate actions.
  Count and action windows expire independently. Distinct port tracking
  charges 8 KiB per bitmap against the shared threshold budget, including
  the hash table and tracker reserve. Allocation failure switches that
  tracker to ordinary counting. The reported bytes use reference accounting
  units. Rust storage grows on demand. IPv4 source and destination decisions
  for limit and both filters share an expiry-ordered cache per worker.
  Each cache defaults to 256 entries. The memory counter sums their
  reservations and current occupancy. The tracker reserve and bitmap
  charge are shared, so another worker can reuse released bytes. Host, pair and rule windows share a
  table with FIFO replacement under pressure. By-flow windows retain the
  separate 65,536-key bound. Simulated rate filter reject records a drop
  only. Reload replaces windows. In threshold.config, wildcards install
  defaults. An explicit event filter can replace a signature filter, while
  a rate action leaves it in place. Unconditional suppression clears the
  alert bit and retains the action. Address-specific suppression skips the
  rate check on a match. As in the reference, log and sdrop rate actions
  leave the rule action in effect.
- `ftp.rs` handles selected commands and replies, with a 2 MiB accounting
  limit, up to 4,096 transactions and 16 preliminary replies. Active and
  passive data expectations use the newest match, remove expired
  nonmatches after 30 seconds and are cleared on control-flow cleanup.
  A pair retains at most ten entries with 1,024 total per capture job.
  TCP affinity includes ports. In dispatched modes, a handoff between
  workers after a possible FTP command waits for the preceding worker.
  The scheduling table holds up to 1,024 address pairs for 60 seconds
  after the latest candidate. Only the control parser can create a transfer.
  Direct capture sockets share pending transfers but have independent
  receive clocks.
  Transfers retain a 2 MiB prefix. See the command and TLS transition
  checks below. Concurrent transfers and full memory accounting remain
  open. `tftp.rs` covers UDP port 69 read
  and write requests. Both share safe parsers with the legacy crate.
- `http2.rs` shares HPACK, repeated field handling and incremental gzip,
  deflate, Brotli and Zstandard decoding with the legacy Rust parser.
  Per-flow settings include maximum streams (default 256), frames,
  header count, reassembly and table size, Brotli memory and decompressed
  size limits. Inspection retains a 64 KiB body prefix per side. Digests
  cover the full decoded body. Flow accounting distinguishes parser
  errors and successful deliveries. With frame rules enabled, stream
  and section matches compete with transaction alerts for the same
  packet slots. The per-direction max-frames setting bounds retained
  fields. It still allows header decoding, decompression and file delivery.
  On max-streams the parser terminates open transactions, truncates
  unfinished files and applies app-layer.error-policy. The paired
  check_http2_limits.py covers these limits with and without DoH2 logging.
  Broader upgrade, range and file handling need comparison.
- `magic/` loads libmagic on demand when file identification is enabled.
  The native handle and database are per thread. Set magic-file to choose
  a database. Rules that use file.magic or filemagic and active file
  loggers check the configured path before processing packets. A failed
  ruleset load retains active rules. Workers drop cached definitions at
  the ordered reload boundary. HTTP, SMTP, FTP and NFS use the bounded
  data available at logging time. See check_magic_file.py for startup,
  reload and file logging coverage.
- `smtp.rs` pairs pipelined commands with replies and tracks DATA, BDAT and
  selected email headers. STARTTLS stops plaintext inspection. `mail_part.rs`
  streams base64 and quoted-printable attachments across DATA fragments,
  including partial quartets, escaped bytes and deferred line endings.
  Decoded file data and raw message extraction each have a 2 MiB budget.
  Disabling a transfer decoder retains the attachment name with an empty
  file. Disabling MIME omits email metadata and permits raw extraction.
  With both modes enabled the parser diagnoses the conflict and uses MIME.
  URL extraction joins decoded fragments until a newline or the 8 KiB
  processing limit. Omitting the MIME section installs no URL schemes.
  An empty section defaults to HTTP and an empty scheme list disables
  extraction. A scheme ending in a slash is preserved. Other entries
  receive the `://` suffix. Configuration order controls the search.
  A zero transaction limit still allows the greeting and probe. The
  first client command then invokes the parser error policy. A failed
  size conversion of max-tx warns and leaves that limit at zero.
  Run check_smtp_mime.py for settings, packet effects and diagnostics.
  Transfer decoding beyond base64 and quoted-printable remains unverified.
  Generic TCP and SMTP file selectors use the same MIME attachment
  windows. Name, type and data can become available on different
  deliveries. A scalar type check stops on its first matching file.
  A fast pattern on file.magic checks all the eligible attachments.
  Passive rules combining stream and file data retain the parser's
  requested history in the TCP buffer. This can increase memory use
  up to the active request window and configured stream limits. A
  pruned prefix cannot be replaced with a shorter suffix. Check these
  results with check_file_buffers.py and check_smtp_windows.py.
  SMTP supports selected envelope buffers, transaction xbits set and
  isset, and command, reply, stream and DATA frames.
  Each frame retains up to 64 KiB with a 2500-byte sliding inspection window.
  Version 2 file storage publishes complete attachments by SHA-256.
  Track the matched rule IDs separately from storage eligibility and
  carry selection into later files for transaction and flow scopes.
  File names, extensions and decoded data are visible while a MIME part
  is open. File content checks honor the minimum size and start after
  bytes already inspected. Size and digest matching require completion.
  The SMTP file logger writes metadata sidecars for published attachments.
  The SMTP `max-tx` setting defaults to 256 live envelopes.
  The default `max-rcpt` is 1,000 and `max-rcpt-size` is 64 KiB. A zero
  recipient limit disables the respective check. Retained addresses cost
  their wire length plus four pointer widths across live envelopes.
  After either cap is exceeded, report the corresponding SMTP event
  and ignore additional recipients in that envelope. `check_recipients.py`
  compares warnings and EVE records with flow IDs bound to their tuples.
- mqtt.rs reuses the message, property, JSON and wire code. TCP port 1883
  and recognizable CONNECT requests enable inspection. QoS reply matching,
  selected rule buffers, frame and anomaly output are implemented. Pending
  transactions have a 1,024 entry and 2 MiB wire budget per flow. Frame
  bytes are limited separately. TCP window limits can stop a large PDU
  before the MQTT limit. MQTT rules and logs use the shared TCP stream
  window. A stream event reports the received length, limits its preview
  to acknowledged bytes and searches the parsed prefix. Oversized messages
  consume one zero-length PDU ID before their remaining bytes are skipped.
- `dhcp.rs` shares the wire parser. Each UDP datagram on ports 67 and 68
  is a transaction. EVE defaults to ACKs, and extended mode includes other
  messages. Timer and option error rules support alerts. No lease tracking.
- DNS TCP rule inspection can wait for the next packet in the message
  direction after acknowledgement. Pending data is bounded to 256 messages
  and 256 KiB per direction. Shutdown handles pending name and record tests.
  Frame and raw payload inspection at EOF, malformed data rules and
  lists of detection ports still need work.
- `sip.rs` shares the SIP and SDP parsers. UDP messages are inspected
  immediately. Passive TCP waits for the peer ACK. PDU boundaries
  follow parser consumption. Request and response line, header and
  body frames use the parser's input slice, shared across pipelined
  messages. A partial PDU can reach frame inspection without a
  transaction. Up to 64 messages and 256 KiB of wire bytes per direction
  can await inspection. Parsed fields have additional allocation costs.
- `imap.rs` shares the parser, transaction state and redaction logic
  with the legacy Rust implementation. It supports literals, STARTTLS,
  PDU frames, partial lines and gap recovery. COMPRESS ends inspection.
  Frame delivery keeps its own IDs and up to 1 MiB of bytes per
  direction. The 259 slots include the stream when enabled. A literal
  can span deliveries and a frame can outlive a released transaction.
  Gap markers in EVE describe the preview. They do not supply bytes
  to the rule matcher.
- `krb.rs` parses KDC requests, replies and errors over UDP and
  length-prefixed TCP. Kerberos name buffers inspect reply principal
  components. The last request type is available for error logging.
  AP exchanges do not produce full transaction metadata.
  A TCP rule can select `frame:krb5.stream` even though the parser
  does not publish frame names in the CLI inventory.
- `websocket.rs` switches from HTTP on a successful upgrade, retains
  directional offsets, handles masking and per-message compression and
  supplies frame, payload and flag inspection. The parser applies a
  pending payload skip at the beginning of the next input slice.
  `telnet.rs` tracks the login exchange and splits commands, data and
  PDUs. A line left unterminated at close is delivered at EOF. `pop3.rs` correlates
  pipelined commands and replies, handles multiline bodies, STLS, QUIT
  and the configured transaction bound.
- `ike.rs` uses shared Rust IKEv1 and IKEv2 parsing, field, event and
  logging code. UDP transactions are inspected and emitted before release.
  The SA state persists across messages in the same flow.
- `quic.rs` reuses the QUIC header, frame and Initial packet parsers.
  It handles legacy CYU, fragmented ClientHello data, retries, TLS
  fingerprints and the configured bypass policy. Inspection is limited
  to the handshake information available to a passive observer.
- `app_proto/udp.rs` tests DCE/RPC, BitTorrent DHT and SIP patterns
  before port probes. Overlapping registrations follow the order in
  `AppLayerParserRegisterProtocolParsers`. The first successful probe
  selects the parser. Failed port probes leave the next one eligible.
  Midstream lookup includes the inverse tuple. An established protocol
  remains selected in both directions. `datagram.rs` handles NTP and
  SNMP transactions. The SNMP envelope check precedes PDU decoding.
  Logging options and keyword coverage still need independent review.
- `keywords.rs` shares keyword names and aliases between rule loading,
  requires and --list-keywords. Compare the exact bytes for JSON, CSV,
  plain and detailed forms, including the final line ending. All 431
  keyword definitions match release 1699232e2e. This inventory is not a
  measure of complete runtime support. The reference hides template
  from text and CSV listings. It rejects GeoIP and two obsolete SSH
  selectors at rule load. Regenerate the metadata with
  `python3 engine/refresh_keywords.py /path/to/reference/suricata`.
- Packet tests include ONC RPC call program, version and procedure,
  template TTL and engine-event conditions. Flow and packet variable
  reads use the literal byte syntax and run in capture dependency order.
  The Lua flow variable setter supports an optional byte length.
- TLS validity compares certificate times in UTC with inclusive bounds.
  Expiration uses the flow clock. MQTT session-present matches server
  transactions. File list rules support MD5, SHA-1 and SHA-256 and
  optional negation. Incomplete data cannot satisfy a negated list.
- Application hook rules can disable logging on the matched transaction
  with `config: logging disable, type tx, scope tx;`. Alerting, file
  output and logging of sibling transactions remain independent. DNS
  carries a request setting to its response by wire ID with a 500-entry
  history. A packet rule targets transaction zero of the active parser.
  A later transaction keeps its own policy. Raw and reassembled input can
  arrive on different deliveries, including across protocol upgrades.
  The engine can check a side-effect-free packet condition before an
  immediate transaction log. Scripts, host state changes, stream events
  and mutable datasets are excluded from this early check. A delayed
  decision cannot retract a record that has already been written.
  Other configuration scopes are partial.
  HTTP/2 frame, priority, error and window tests use the transaction
  completion hook. The reference registers http2.size_update on a header
  name content list that does not invoke numeric callbacks. The matcher
  is unit tested separately and the paired check exercises this release
  behavior on five captures.
- `rules/catalog.rs` loads classification and reference tables per load.
  Strict parsing covers reference, classtype, app-layer-event and
  decode-event. Use check_event_rules.py and check_engine_events.py to
  compare keyword selection and diagnostics with the reference.
- `stream_size.rs` shares the Rust keyword parser. It tracks contiguous
  sequence progress independently of payload retention. Out-of-order
  recovery and matching across multiple segments remain partial.
- `lua.rs` uses the vendored Lua 5.4 interpreter through mlua. A rule
  set owns source text and each inspecting thread owns its Lua states.
  Rule scripts require security.lua.allow-rules. The rule API supports
  selected packet, rule, flow, variable, dataset, logging, Base64 and
  hashing functions. DNS, HTTP, NTP, SSH, TLS, QUIC, DNP3 and SMTP expose
  transaction data. The file API covers HTTP/1, HTTP/2, SMTP, FTP data,
  NFS and SMB. It exposes the selected file type, digests, state and
  storage metadata. TCP streaming emits reassembled data once per direction.
  HTTP streams use the retained contiguous decoded prefix. Byte extraction and arithmetic slots belong to one
  match attempt. Unwritten slots read as nil. The luaxform keyword
  supports selected address, DNS and HTTP buffers. Scripts start with
  a restricted environment and limits of 500,000 instructions and
  500,000 bytes. These limits cover Lua allocations and bytecode, not
  all host work. Use trusted scripts. Package loading, unrestricted
  host access and arbitrary file paths are unavailable. Output scripts
  have a separate state and a write-only file interface for direct
  children of the log directory. Some application callbacks supply a
  packet tuple and time without the original frame or payload.
- `rules/dataset.rs` supports named sets on DNS, HTTP and TLS buffers, with
  base64 file records, numeric reputation, set, unset and membership.
  String subdomain tests try the exact value first, then up to 126
  suffixes starting after a dot. Typed keys include IPv4, IPv6 (with
  mapped IPv4), MD5 and SHA256. Read-only JSON loads accept up to 64 MiB
  and can include structured context on alerts. A text file has either
  plain keys or keys with an unsigned 16-bit score, one format per file.
  Both dataset and datarep can reference the same name, ignoring ASCII
  case. The comparison operators are <, > and ==. A plain key has
  score zero. A missing key fails all three comparisons. The datarep
  keyword reads type, load, hashsize and memcap, and has no save path.
  Lua rules and output loggers can add binary keys to string sets.
  Duplicate keys retain the original score. JSON-backed entries need
  context and cannot be inserted through the Lua key-only method.
  Output setup runs before publication. Resolve the set in a logging
  callback. Each subsequent add resolves the currently active name.
  Loads are relative to the rule file. Saves and state files use the data
  directory. Mutable definitions can retain values across reloads. The
  default quota is the larger of 32 MiB and the initial load. Explicit
  quotas include the 64-bit reference row sizes and 1,000 preallocated
  entries. This approximates the reference accounting independently of
  Rust allocation sizes. Register YAML definitions during catalog loading
  and check both individual and combined hash sizes. Under memory pressure,
  recycle a row tail from another bucket in round-robin order. A successful
  lookup moves an entry to the front of its row. The comparison uses
  --no-random to reproduce row order. Randomized persistence can differ.
- `rules/groups/report` and `rules/analysis.rs` describe logical signature groups. Profiles,
  application engines and report fields remain partial. Text listings
  are produced at load time. JSON and pattern counts use the installed
  signatures in detection order. The list numbers and descriptions in
  rules/analysis/buffers.rs reflect the pinned registration order.
  Recheck them when adding buffers or building against a new baseline.
  `firewall/analysis.rs` describes the reference hook inventory. A protocol
  appearing in this report does not imply support in the packet driver.
  A secondary pass action can apply to a packet or a flow.
- `firewall.rs` implements selected packet, DNS, mDNS, LLMNR, NTP,
  SNMP, BitTorrent DHT, DHCP, TFTP, IKE, QUIC, SIP, Kerberos, ENIP, MQTT,
  DCE/RPC, SMB, NFS, DNP3, SSH, FTP control and data, HTTP/1, HTTP/2,
  DoH2, IMAP, SMTP, TLS, template, Modbus, PostgreSQL, RDP, RFB, POP3,
  WebSocket and LDAP hooks. Telnet exposes frames without generating
  application transactions. Offline replay
  supports --firewall or firewall.enabled with firewall.rule-path and
  firewall.rule-files. --firewall-rules-exclusive overrides that list.
  Hook policies load at startup. DNS-family and datagram hooks share the
  parser registry with the policy loader. Their event tests run at the
  initial hook and decoded fields at completion. Check both the hook and
  its direction with `check_message_hooks.py`. ENIP and MQTT fields use
  start hooks. The transaction keeps an acceptance through its reply.
  An MQTT reply can leave an update for the next message from the
  original sender. DCE/RPC calls can wait for inspection from the
  other direction even when no response is expected. SMB policies
  use the same delivery window as detection, including pending file
  operations and RPC calls on named pipes. NFSv2 READ creates the file
  transaction on the reply. NFSv3 can start it on the request. Compare
  declarations, directions, fields and defaults with
  `check_transaction_hooks.py`. That check also covers template and
  Modbus, the unnamed intermediate PostgreSQL stage and pending
  inspection on RDP, RFB and POP3. A PostgreSQL alert always uses
  `password_redacted` with the default logger settings, including
  when the reference would expose the field.
  ENIP application policy rules using frames are rejected. See the
  reference limitation in `ACCEPTANCE.md`.
  The HTTP/1 selector and
  policy section use `http1`. The generic `http` selector has a distinct
  registration with one progress value per direction. Compare startup
  diagnostics, policy analysis and file records with
  `check_http_firewall.py`. A partial HTTP/1 message revisits the most
  recent available candidate. The prefilter advances past completed
  candidates only. In a pipeline the last transaction controls whether
  a hook can end packet inspection. Resolve actions in parser order,
  then order alerts by signature and descending transaction ID.
  HTTP/2 has independent global and stream hooks. Each direction
  tracks its inspected prefix and any partial auto-accept matches.
  A completed stream can retire ahead of an earlier open stream.
  Inspect DoH2 rules before outer HTTP/2 rules on the same transaction.
  A DNS condition sees the message in its own direction. Register
  HTTP/2 and DoH2 fields against their directional parser stages.
  The global and stream lists share progress numbers. An early accept
  can still leave the packet default pending on a later candidate.
  Request bodies and file data share the file inspection cursor.
  A request prefilter takes priority over a file prefilter. For scalar
  rules the first compiled match list gets the available data. Check
  startup diagnostics, multiplexing, duplicate hooks, queue limits,
  GET, POST and segmented bodies in `check_transaction_hooks.py`.
  DNP3 transactions can receive a default verdict without completing
  inspection. Count them against `max-tx` after releasing the logged
  bodies. Report parser events on the fragment where they occurred.
  HTTP upgrades to WebSocket and transitions from LDAP, IMAP, SMTP,
  PostgreSQL, FTP and POP3 to TLS can flush both directions before
  the wire packet reaches the filter. A flow verdict
  survives the transition. A packet verdict on a synthetic delivery
  applies to that delivery alone. A parser exception and a packet
  policy can both produce logs for a single wire decision. FTP and
  POP3 can carry the first TLS record with the last cleartext ACK.
  A client alert can identify TLS here with `stream.midstream` enabled.
  Otherwise the server must establish TLS before the client alert
  becomes conclusive. A TLS direction retains its current
  hook until a matching prefilter advances. Unmatched defaults can
  run again on the next record. Inspect packet defaults independently
  for each direction at EOF. The debug and EVE outputs reproduce the
  synthetic IPv6 header after decoding.
  Pre-flow decisions precede flow lookup and the worker clock update.
  The Ethernet filter includes ARP on VLAN and VXLAN. A GRE child
  carrying a bare ARP message has no inner Ethernet header. Compare the
  child and carrier alerts, drop reasons, IPS and firewall counts with
  `check_link_firewall.py`.
  The pre-flow decision survives changes to host state during dispatch.
  Firewall and detection rules share host and IP-pair bits across workers.
  Flow-bit predicates require a flow. Visit flow_start in each direction.
  Pre-stream drops leave TCP state untouched. HTTP/1 detection can apply
  hostbit operations up to a bypassed transaction in a pipeline.
  `check_firewall_state.py` compares declarations, packet hooks and
  transaction policies. Its eight combined firewall and detection
  exchanges run on Rust only. The C reference aborted on the UDP case.
  Packet detection order, policy inheritance and multi-transaction
  scheduling remain incomplete.
- `ssh.rs` reuses the SSH wire parser for banners and handshake metadata.
  It supports selected SSH buffers, HASSH, error fields and pending logging
  at drop. SSH firewall simulation visits banner, key exchange and
  session hooks. A stored software match can cover key exchange
  while earlier defaults repeat on new records. The transition to
  encrypted traffic delivers two synthetic packets with no capture
  number. Timeout packets use the final sender positions and resume
  from the last completed prefilter. In full mode delivery continues
  through directional EOF. Track-only keeps TCP segment accounting
  after NEWKEYS. Bypass stops reassembly when the ACK delivers the
  transition, before allocating a descriptor for its own data.
  Protocol detection is partial.
- `survey.py` inventories offline Verify results in a temporary copy of the
  fixtures. Unreviewed hooks, external harnesses and unavailable build
  features have distinct dispositions in the TSV.

- `tls.rs` handles selected plaintext handshake fields, certificates,
  SNI, ALPN, JA3/JA4 and bidirectional TLS buffers. Keep the latest
  `ssl_state` distinct from transaction progress. Compare version lists
  only against known SSL/TLS versions. Limit certificate names to 4,096.
  The `tls-store` output pairs PEM chains and metadata, skipping occupied
  paths to preserve existing files on replay. Completed records can
  release the acknowledged raw window. Bypass flushes both directions
  with packet rules, then finishes inspection of the triggering wire
  packet before counting subsequent packets as bypassed. Compare
  disabled detection, empty and active rule sets for each encryption
  mode with `check_encryption_modes.py`. The state keyword uses a minimum progress
  for a bare TLS state and strict comparisons for angle brackets.
  Reassembly retains incomplete records in the
  stream budget. Certificate and fingerprint allocations need a separate
  budget. Progress and logging are approximate, especially at EOF.
- See the [native dependency audit](NATIVE.md) for the build checks, runtime
  dependencies and ownership of native resources.
- See [C integrations](INTEGRATIONS.md) for the embedding library, plugin
  examples, packet submission, verdicts, typed logging, EVE additions,
  TCP transaction parsers, trusted module contract and open migration work.

### Rule groups and transaction checks

Each tenant generation compiles packet and reassembly candidates in the
original rule order. Passive TCP can inspect a sequence of literals or
PCRE matches after an ACK delivers them, including matches that cross
segments. Packet offsets, packet-only tests, inline inspection and EOF
flushes can select different packets. A stream hit can update flowbits
and flowints before later rules inspect the same bytes. Run
check_stream_content.py with the reference and Rust binaries to compare
ordered alert records, including the triggering packet, flowbit and
flowint writes from silent rules, and captured values.

For larger groups, the engine searches required positive literals in
HTTP/1, HTTP/2 and DNS fields once per inspection. DNS searches include
later names in a multi-question message, with distinct request and
response fields. Groups can index common endpoint constraints. The
full matcher still checks each candidate, including the association
between address and port, in its original order. Paired, transformed,
negative and file tests can fall back to scalar inspection. See
rules/prefilter/{endpoints,http,dns}.rs.
check_etopen.py replays 61 SV captures in sequence under the complete
ET Open test ruleset in passive and simulated inline modes. It compares
rule and packet counts, IPS counters, ordered packet alerts and the
contents of timeout alerts by flow. The flow manager can run between
different input files even on the reference. For timer-driven alerts
the check reports differences in time, file and packet number separately.
The EVE logs retain these values for inspection.

check_file_dispatch.py also exercises an empty capture and invalid
trailing records with and without filters. An input read error ends that
file and permits directory replay to advance. Only normal EOF contributes
to the completed-file count.

Run engine/check_headers.py and engine/check_ldap.py with the reference
and Rust executable paths. Both are included in the paired comparison.
Header intervals are compiled at rule load. Address-only negation spans
the specified family. A negated bracketed address group resolves its own
exclusions before subtraction. Port groups follow the port grammar.
LDAP event-only transactions have a separate limit from parsed requests.
A gap inside a skipped message consumes the remaining declared length
before starting resynchronization.

## Roadmap and handoff

See [PLAN.md](../PLAN.md) for the current checkpoint, phase exit criteria,
reference revisions and next task.

## Linux inline capture

-q accepts a queue number or an inclusive range such as 8:9 and
can be repeated. The operator supplies the queue rules. Each Linux
NFQUEUE socket belongs to one reader. The default autofp mode
dispatches by flow, with a bounded queue and a reference to the
originating netlink socket for each packet. Workers mode gives each
reader a flow worker. Rules that require global ordering use the
ordered path. The verdict covers the complete frame including tunnel
children. An abandoned packet receives a drop verdict.

nfq.mode can accept, repeat with a masked mark or route to another queue.
A packet returning with the repeat mark is accepted before decoding.
It contributes to ips.accepted without a second decoder count or alert.
nfq.bypass-mark and nfq.bypass-mask apply on bypass. The bind request
uses four times max-pending-packets and honors nfq.fail-open. Workers
can batch equal decisions and marks with nfq.batchcount. Incompatible
marks, edits, drops, idle polls and shutdown flush outstanding verdicts.
Masked marks preserve unrelated bits.
The replace keyword is active for NFQUEUE packet payloads. It requires a
positive raw literal and an equal-length replacement. Accepted edits use
the successful match offsets, preserve rule priority on overlaps and
recompute transport checksums. Reassembled data, transformed buffers
and tunnel payloads are excluded. Test in a disposable namespace only.

`check_nfq.py` runs both binaries on loopback. It checks actual UDP
delivery, masked marks, ordered alerts and accepted, blocked, replaced
and rule drop counters. If neither binary can deliver modified bytes,
the check reports a separate skip for replacement delivery. Linux
[nfqnl_mangle](https://raw.githubusercontent.com/torvalds/linux/master/net/netfilter/nfnetlink_queue.c)
can reject such writes in a new user namespace. The unit tests check
the packet bytes, checksum and netlink verdict encoding independently.
It uses fixed ports, maps flow IDs by appearance and checks that each
alert timestamp equals the flow start before removing both timestamps.
Live EVE records omit offline packet numbers. The script requires Linux
user and network namespaces, nft, ip and the kernel queue modules.

The multi-queue runs cover autofp, workers, partial batches, repeat and
route. Sort alerts on independent flows by source and destination ports,
signature and action. Check unique flow IDs, decoder counts, IPS counters
and datagrams delivered to the application after mark filtering. Keep
reject responses, live firewall hooks, offload metadata,
overload behavior and performance under traffic separate from these checks.

### Linux AF_PACKET programs

Set ebpf-filter-file for the socket filter section and ebpf-lb-file
with cluster_ebpf for packet fanout. The independent xdp-filter-file
selects the xdp section of a trusted operator object with libbpf 1.x.
The default xdp-mode is soft. The driver and hw options request device
support. Only soft and virtual driver-mode operation have been tested.

The reference checks for a scalar xdp-cpu-redirect value before reading
the list on the selected interface. A list on its own leaves the count
at zero. With a scalar value on the default interface and a CPU list
on the named interface, both engines use the named list. Ranges expand
in place. Repeated CPUs occupy separate slots. An invalid range disables
the redirect table. The guest exercise in CI.md checks the kernel
workers for a range and a single CPU.

The Rust loader requires an available interface and fails startup if
the program cannot be attached. The reference can continue without
the filter or replace a running program. Rust shares the installed
program among readers and only detaches its own descriptor during
normal shutdown. It rejects pinned maps and kernel flow bypass.

### Linux AF_XDP

The optional packet adapter uses pkg-config and libxdp 1.2 or newer.
The XSK ring operations are inline functions in the system headers.
packet/xdp.c wraps those operations and holds the UMEM and socket.
Rust owns queue selection, polling, filtering, counters, worker lifetime
and restoration of interface tuning. Each receive copies one frame into
a bounded Rust buffer before returning its address to the fill ring.
A queue can be moved to one reader and is never shared. The adapter
returns negative errno on failure. The test archive exercises the same
ring implementation in memory without opening a live socket.

With no libxdp development package, AF_XDP is disabled and other capture
modes remain available. A static client may need -lxdp, which is included
by libsuricata-config. check_xdp.py uses private interfaces and reports
exit 77 when both builds lack the same kernel resource. An initialization
failure cannot verify packet delivery. AF_PACKET XDP filter attachment
and the separate AF_XDP receive backend have distinct support labels.

[The guest delivery test](CI.md#guest-only-linux-packet-delivery) runs
both checks in a diskless guest, with a sufficient guest memlock limit
and no host user namespace restrictions on guest NFQUEUE replacements.
It fails if either build skips AF_XDP or replacement delivery.

## Linux installation checks

Installed bin and sbin programs resolve the prefix from their executable.
Without -c the standalone engine reads etc/suricata/suricata.yaml under
that prefix. An uninstalled Cargo program uses the embedded YAML. A
missing installed configuration fails startup. Explicit files and
directory overrides still win. On a split /usr system the fallback
directories are /etc/suricata and /var. The control client uses the same
local state directory as the server. Relative control socket names are
under var/run/suricata. An auto socket opens for live capture.

Linux service startup connects to NOTIFY_SOCKET before applying
security.landlock and sends READY=1 once initialization succeeds.
The service probe covers both filesystem and abstract addresses.
security.limit-noproc lowers both process limits after worker creation.
These restrictions and service notifications belong to standalone
invocations. An embedding process controls its own resource limits.

The Landlock ruleset covers the supported filesystem rights through
ABI 9 and TCP connect and bind ports. Older kernels can enforce fewer
rights. The library reports unavailable enforcement. Default grants
cover output, data, rule and PCAP directories plus PID and control
socket locations. YAML datasets receive file-specific permissions.
If a state file is individually writable and a sibling temporary file
cannot be created, the writer updates that regular file in place.
This fallback lacks atomic rename on failure. File access and process
limits are compared by check_sandbox.py.

After `cargo build`, use Python 3.11 or later and fresh destinations.

```sh
python3 -B engine/package.py --destdir target/stage --prefix /usr/local --archive target/suricata.tar.gz
python3 -B engine/check_release.py
```

The manifest in release.toml covers the four executables, libraries,
header, stock configuration, rules and service files. The external Python
suricata-update is distributed separately. The release check unpacks a
private archive, validates the generated YAML and compares CLI output to
clients linked with libsuricata-config flags for static and shared builds.
It compiles the external examples and checks packet processing, logging,
field additions and the template parser against the packaged engine.
For isolated two-device checks, run engine/check_host.py with --live
and the path to the staged live-static or live-shared client in a private
user and network namespace.
engine/check_build.sh checks optimization and test harness coverage from a
clean source copy. Production service replacement remains unverified.

Use `--erf-in PATH` for Ethernet ERF recordings. check_erf.py compares
single and autofp replay, extension headers, timestamp conversion and
absence of pcap_cnt. Other link types are skipped. The runmode list also
drives capture mode validation. A configured `runmode: auto` chooses the
backend default, while an explicit `--runmode` names a registered mode.
The paired offline and live checks cover these defaults, the legacy
`worker` warning, input precedence and incompatible modes. See
[the module API](INTEGRATIONS.md) for capture and EVE plugins.

### Parser registration and TCP depth

check_parser_limits.py compares 1,530 startup combinations across 13
protocols. It checks exit status, diagnostic channel, order and message
with and without fatal initialization errors. It includes settings that
only register with a port, a second protocol or an enabled parser.
Passing a registration check covers how the option is read. Use a
traffic replay to check what the parser does with the value.
The same script also runs 150 baseline, invalid and low-limit profiles
with 11 protocols. Its independent template sweep includes 60 replays
under six error policies. It checks records, transaction counts, flows
and startup messages. Plugin parsers have separate registration paths.

check_ftp_limits.py checks when requests and replies count towards
max-tx and how an error affects inspection. A second group uses a
shared FTP memory limit. It compares command and reply storage, transfer
handoff, file sizes and the FTP allocation counters. A failed first
file allocation emits no file. A later failed append reports ERROR and
includes the attempted bytes in the size. A smaller growth retry can
succeed after a failed allocation. Keep that failure in the counters.
The memory charges model the reference on 64-bit Linux. They describe
admission decisions and do not measure Rust heap use.

check_http2_limits.py checks frame and stream limits separately from
the header table and continuation buffer. The initial header block can
exceed the continuation limit. Extra bytes in CONTINUATION frames are
bounded. At the limit, keep the available prefix and the associated
error events through END_HEADERS.

check_parser_depth.py compares 556 passive and simulated inline replays
of 17 captures. It checks non-stats EVE records, application counters,
reassembly gaps and TCP depth events. A parser can raise a finite depth
or request zero after identifying the protocol. An absent POP3 depth
keeps the TCP setting. IMAP and PostgreSQL default to zero. The segment
that identified the protocol was admitted using the earlier setting.
At depth, one direction can no longer supply bytes to finish a pending
transaction. The other direction still needs to reach its terminal state.
STARTTLS can reapply the TCP limit when the TLS parser takes over.

check_mqtt_limits.py exercises max-tx, max-msg-length and max-messages
with MQTT 3.1, 3.1.1 and 5. Its 550 comparisons include passive and
simulated inline delivery with and without a detection group. PUBREC
and PUBREL can each trigger too_many_messages. A final acknowledgement
still belongs to the existing transaction. A completed transaction does
not need to wait for another packet when there is no inspection group.
A firewall default can still inspect an update on the next message
from the original sender. The 280 additional inline profiles combine
explicit and default hooks with max-tx and max-messages, including
independent updates in both directions. They compare the transaction
events, verdicts, debug and fast logs and flow retirement counters.

### PostgreSQL and hashing checks

PostgreSQL is off by default. The engine shares parsers, progress and
logging code with the legacy Rust crate. pgsql-cases.txt compares ordered
PostgreSQL, TLS, alert and anomaly records including transactions, ports
and signature IDs. Worker scheduling can change the timestamp on stream
events at flow timeout. See compare.py for the exact projection.

check_pgsql_delivery.py compares 172 offline replays of simple queries,
split messages, replies, terminal commands and pipelining. It checks
registration on the default and configured ports and the relationship
between stream frames and incomplete transaction logs. Passive close can
deliver a final response on the wire after the last stream frame. An
unanswered query stays pending until the timeout packet.

check_hashing.py replays TLS, SMTP and files with and without
--disable-hashing. It compares EVE excluding stats and maps flow IDs in
order of appearance. Optional file hashes, JA3 and email hashes disappear.
A filemd5 rule can still require MD5. The tested JA4 event remains even
when feature reporting disables both fingerprints. Strict initialization
rejects a rule requiring disabled JA3. Use the generated YAML for file
hash lists. Four earlier scratch runs with synthetic list overrides ended
in SIGSEGV on the debug reference and are outside the passing comparison.

### Legacy test inventory

The inventory command lists tests without executing them. By default it uses
the test names, counts, features and Git revision recorded in
`engine/legacy/registrations.tsv`. The named commit must be available locally
for source comparisons. Pass `--repository PATH` to read it from another
checkout. To refresh the baseline, pass a configured UNITTESTS reference
root as the positional argument and review the resulting registrations.tsv
in the output directory. The reference test inventory uses the
ja3, ja4 and debug features. The output under target/unit.*/ includes the source
revision, features, raw lists and inventory.tsv. Preserve duplicate C
registrations and distinguish doctests from ordinary tests. Identical
harness and test names are candidates for review. moved.tsv checks the
old and new test source for reviewed module moves. Shifted doctests must retain their full
fenced block, including the ignore marker. Migrated plugin doctests
check both source fences explicitly, including the move from ignored
examples to executable tests. Protocol and embedding adaptations require
source functions in both harnesses. The two TFTP request tests allow
only the documented extraction of wire data from transaction ownership.
pending-rust.tsv lists registrations left after these checks. c-ports.tsv records reviewed direct C test ports with
unique native test identifiers. pending-c.tsv retains all other C
registrations, including duplicates. Any missing registration fails the
check. The clean build also checks that the number of passing tests matches
the list and that no cases were filtered or ignored. A registration match
still needs a behavioral check.

### Tunnel selection and RPC

The offline decoder handles ERSPAN II and III over GRE. Directed IPv4
address pairs, tunnel protocol and session select configured tunnel IDs
for ERSPAN and VXLAN. Multi-detect builds groups in tenant ID order
on startup and reload. Select by tunnel, outer VLAN, live device name
or direct PCAP tenant. `multi-detect.default` enables the base group.
Flow expiry uses the original tenant ID. Decoder and ARP rules also
select the group before flow creation. A decoder alert on a partial
datagram can have alert.tenant_id without a top-level tenant_id.

Host bits and named datasets can carry state between rule groups.
Use different names when the data should be separate. The registry
checks type and source compatibility before a new group can take
over. Rules, scripts and socket operations use the same values for
a shared definition. New sets belong to the proposed group until
registration or reload succeeds. The control socket updates individual
groups, threshold state and mappings. Per-tenant runtime settings still
need broader checks. See check_tenants.py and check_tenant_socket.py.

DCE/RPC shares the wire parser between the legacy crate and Rust engine.
The new path covers UDP, TCP bind contexts and acknowledgments, stub
fragments and selected SMB pipe operations. The TCP registration loads
`app-layer.protocols.dcerpc.max-tx` (default 1,024) and `max-stub-size`
(default 1 MiB) for both direct transports. Before adding a new call, a
queue already over the transaction limit completes the oldest unfinished
call for inspection and logging. The stub cap applies per direction across
fragments. SMB configures its own cap under `smb.dcerpc.max-stub-size`.
Raw PDU inspection retains up to 1 MiB per direction on demand.
The 4 MiB flow limit includes stubs
and queued frame data. A truncated prefix cannot match a terminal anchor.
Parser retries reserve PDU identifiers. Header-only PDUs have no child
frames. At stream depth a prefix can still trigger a stream alert.
SMB1 pipe decoding, arbitrary split pipe PDUs,
complete association tracking and recovery after stream gaps remain open.

### Stream limits, Modbus and LDAP

The depth checks exercise truncated HTTP bodies, directional stream byte
counts, reassembly depth events and bypass. They compare nine events and
16 counters. Window accounting records diagnostics. Full TCP window
enforcement remains open. The worker comparison checks aggregation for
several application protocols and encapsulated packets.

Modbus/TCP uses the shared sawp-modbus parser, transaction association,
rule predicates and EVE fields. Enable app-layer.protocols.modbus.enabled
to exercise it. A scalar detection port or range can be common to the
protocol or specific to TCP. The generic setting takes precedence.
The five paired cases compare 315 events. Flood settings,
parser anomalies, recovery after gaps and inline rule actions need more work.

LDAP and CLDAP share the BER parser, operation and result codes and EVE
fields. The Rust adapter associates replies by message ID, tracks which
signatures have already fired on partial results, handles acknowledged
stream gaps and hands successful StartTLS exchanges to the TLS parser.
The adapter limits retained wire data to 16 MiB per flow in addition to
the configured message, transaction and response limits. This can drop
data earlier than the reference. TCP stream and PDU frame inspection
preserves message IDs across partial responses and limits EVE previews
to acknowledged bytes. Missing ranges never become match input. StartTLS
retires the LDAP frames before the first TLS record. Complete limit
diagnostics and inline transaction actions remain open.

For both protocols compare application events, alerts and anomalies.
Include TLS and frame events in the LDAP cases. Sort by packet number,
source address and port to allow worker interleaving, preserving order
within each group. Ignore the timestamp on stream timeout events because
shutdown scheduling varies. Keep flow ID relationships, transaction IDs,
directions and metadata. These groups omit full flow and stats comparison.

### RDP, datasets, byte operations and EtherNet/IP

The RDP adapter shares the negotiation parser, client blocks and certificate
metadata with the configured build. For the four cases compare application,
alert and anomaly events in packet, source address and source port order.
This covers initial negotiation and logging, leaving encrypted sessions
and full stream recovery open.

`check_protocol.py` compares 84 synthetic TCP flows at default and
limited reassembly depth. The failed protocol state depends on contiguous
acknowledged data in both directions. Truncation alone cannot trigger it.

The reset group checks packet and gap counts, HTTP transactions, parser
errors and alerts, complete EVE records and each stored file against its
digest and JSON sidecar. The logical size of a gapped file includes holes.
The stored bytes omit them. The HTTP flow counter is excluded only in
`tcp-rst-unacked-stream-12` due to the reference overcount in
[Redmine #7238](https://redmine.openinfosecfoundation.org/issues/7238).
The group keeps the individual INVALID_GAP packet numbers.

The WebSocket, Telnet, POP3 and IKE groups preserve wire event order
and compare available application and alert counters. POP3 events are
grouped by packet number. Flow expiry order and the worker clock on
expiry vary. Retain flow start and end times. Ignore the clock on
timeout Telnet frames and POP3 transactions. Sort only IKEv1 payload
names emitted from a set. Proposal and transform order must agree.

The QUIC and Kerberos groups compare EVE events in packet order. Keep
the order of events on each packet and sort timeout events by endpoint
tuple. Drop the flow expiry timestamp while retaining the start, end
and age. Check protocol flow, transaction and parser counters wherever
stats are enabled, plus QUIC bypass and Lua error counters. Invalid JA4
rules use the reference diagnostics. The protocol change group compares
non-stats events in order including protocol history, anomalies and
transaction associations.

`lua-cases.txt` compares complete EVE alerts in order within each flow
and the detection and transform Lua counters. Flow IDs are local to each
run. The DNS flood capture encodes some microsecond values above 999999.
Carry these into the following second before comparing instants. For
datasets-lua-01 any worker can insert the first key for an address pair
and server port. Require one alert for every key in the TCP flow log.
Verify its flow ID, endpoints, packet number and time against the
owning flow and the Ethernet packet at that index in the input PCAP.
Compare keys across runs after excluding the winning client port,
packet number, timestamp and flow start. Keep all fields in the
separate stock survey.
Compare the stored objects, SCFileInfo metadata, TCP and HTTP stream
files, and script logs byte for byte except for the order of separate flows
in lua-output-dns and the order of lines in lua-ntp-rules fast.log.
Check the startup errors for missing transforms and invalid bytevar
registration, and the skipped signatures for the JA3 prerequisite.
Ignore the Rust OS error number suffix on missing-file messages.

The typed dataset tests cover IPv4, mapped addresses, binary hash keys,
state files and JSON or newline-delimited JSON input. DNS and HTTP/1 alerts can
include the first matching JSON object. Nested lookup follows dotted
paths, while remove_key treats the key as a literal top-level name.
Lua can add string keys, including new keys with score zero in a scored
set. It cannot update a score or insert typed or JSON records. Compare
the saved IP lists as sorted lines because hash bucket order varies.
For invalid JSON inputs check the diagnostic and absence of EVE data.

The 36 byte cases include IPv4 and IPv6 header buffers, relative cursors,
signed jump adjustments and byte_math variables. The owned parser is
shared with the legacy ABI. Seven invalid rules check diagnostics and
five cases without alerts check flow disposition.

EtherNet/IP follows app-layer.protocols.enip.enabled on port 44818.
The packaged configuration disables it. Omitting the key enables it. The adapter shares PDU parsing, transaction pairing and CIP
service selection. Only enabled frame kinds consume IDs. An incomplete
CIP frame still reserves an ID. Rules inspect the available PDU and
each contained item in wire order. UDP previews use at most 256 bytes.
Compare alerts, transactions and anomalies in
packet, port and signature order. Ignore stream timeout timestamps and
check the protocol totals separately for enip-stats-udp. The default
transaction limit is 1024. An over-limit PDU completes the queue and
raises the event on its oldest entry. A reply can still pair with a
completed request until the worker retires it. In passive TCP the ACK
delivers peer data. Work on the next packet in either direction can
retire earlier transactions. Inline parsing updates only the packet
direction. A silent peer can leave work for the closing ACK or timeout.

check_enip_limits.py compares the complete EVE stream and application
and worker counters across 208 client-first and server-first flows. It
varies ACK placement, segmentation, close, rule groups, detection,
logging, limits of 1 to 3 and passive or simulated IPS mode. Gap
recovery and the separate 16 MiB wire buffer limit still need review.

### HTTP warnings, file ranges and packet tags

The HTTP/1 session drains the connection warning queue after each feed
and retains distinct codes on the active request or response. Host and
authorization flags are read from the request. The HTTP event cases
compare parser and detection anomalies, alerts and transactions. The
mapping covers selected codes. Separate unmatched replies and repeated
stream gap events retain their occurrence counts. The packet event
limit still applies.

The subslice parser and signed slice calculation are shared with the
legacy build. A single subslice can precede HTTP content, regex and
buffer size tests. The comparison runs these fixtures with one worker
on each side. With multiple workers, the reference associated the same
completed ranged file with different connections on repeated runs.
Keep the exact packet number and flow association in the comparison.
HTTP/1 and HTTP/2 share one range table across workers, inspection and
logging. The configured byterange memcap limits the hash, spare slots
and out-of-order payload. A second bound covers native data and metadata
including delayed block keys and completed files through their last
consumer. That bound uses the table budget with an 8 MiB minimum. Inspect the body of the range and the complete
download with separate cursors. File properties such as size and SHA-256
must all match the same file. The body conditions can match the other
file. check_http_ranges.py exercises both arrival orders, mixed protocols,
EOF, file and alert metadata, digests, storage selection and sidecars.

The HTTP/1 range key uses the Content-Disposition filename or the
parsed, decoded path. HTTP/2 uses the final path component without
the query. Keys also isolate origins and tenants. Only streams opened
by HTTP/1 reserve parser memory. Both versions charge the declared
span of a delayed block to the byte-range budget. Admission and file
completion depend on the available data. The capture clock checks incomplete entries
once per second, even without another range request. A deadline uses
the full microsecond timestamp. Completed data stays charged until
the last consumer releases it.

Host and session tags count the triggering packet and emit each later
packet once even if both endpoints and the session match. Packet, stream,
frame and transaction matches install tags at alert processing time.
Flow shutdown can emit a tagged synthetic packet. Workers and the capture
dispatcher share a table partitioned by tenant. Packets without a flow
can install and consume host tags, including when flow allocation fails.
The table holds up to 65,536 active host or session keys per replay with a
periodic expiry sweep. See `check_tags.py` for alert ordering, packet bytes,
link types and flow associations. `check_shared_hosts.py` covers sharing
between workers. Full eviction and lifecycle parity remain open.

TCP MSS and window checks reuse the unsigned integer parser and the
analysis output includes comparisons, ranges and bit masks.

### HTTP/1 frames and TCP urgent data

Native HTP records message boundaries before dispatching completion
callbacks. This keeps consecutive requests in the same TCP segment
separate. Raw capture is optional. A connection can retain 1 MiB shared
across raw streams and message frames. Gap positions refer to the retained
bytes. Frame previews include missing-byte markers, and plain content
searches cannot join bytes across a hole. Delivery tracks request
and response frame IDs independently of HTP transaction numbers.
A CONNECT tunnel starts a new set of IDs and keeps TCP offsets.
Detection can still inspect a frame when its transaction has been
released. Such alerts keep the frame ID without borrowing metadata
from a newer transaction. HTTP/1 stream rules support alert actions.
Full-message searches beyond the capture limit and combinations of
multiple buffers across holes need further coverage.

The stream path interprets positive urgent pointers within a segment and
supports inline, gap, drop and out-of-band handling. Out-of-band tracking
removes a given sequence position once, also translating acknowledgments
in the other direction. Packet rules still inspect wire bytes. The counter
limit is 65,535 per direction. OS-specific handling of zero pointers and
pointers past the payload remains open. Raw inspection rolls the window
when an acknowledged out-of-band byte is removed. The paired case
tcp-urgp-06-oob-within-limit covers raw, URI and frame behavior.

### TLS actions and counters

TLS signatures can pass or drop traffic. A secondary pass on a firewall
accept suppresses threat detection for its specified scope while later
firewall hooks still run. When a stateless packet rule drops TLS traffic,
the packet alert can own the drop record even when a firewall default
also drops the flow. Previewing the packet action does not cover dynamic
thresholds or variable updates. Transaction guessing on packet alerts
uses detect.guess-applayer-tx and detect.stream-tx-log-limit. The paired
checks cover selected alert, drop, TLS and stats fields and full firewall
reports for the new firewall cases.

Without flow-timeouts.tcp settings, new, established and closed TCP flows
expire after 30, 300 and 10 seconds. The distributed example config sets
60, 600 and 60 seconds respectively. Preserve both configurations when
checking late retransmissions. EVE stats supports omitting zero counters
with null-values disabled. Session totals are derived from finalized flows.

### SSH records and HTTP capture variables

The SSH parser publishes an overlong identification line once at 256
bytes and waits for its terminator. Both server and client frame sequences
start at one. The header includes the message code. Data begins at byte
six. The parser recognizes the acknowledged SSH prefix in passive mode.
A complete NEWKEYS header advances that direction even if its padding
arrives later. Only a transition in both directions can enable bypass.
Failures retain their banner or key exchange state. The parser delivers
pending records at stream end. A six-byte record header opens the PDU,
header and data frames. Further deliveries extend those frames at their
original offsets, even if HASSH needs the parser to revisit the header.
Frame rules inspect each eligible frame. Stream rules also see data
that spans records. The raw SSH rule path uses a complete record.
SSH bypass is independent of stream depth. An ordinary TCP pre-stream
flow drop stops subsequent stream updates. In passive mode the parser
can still drain bytes accepted before the drop. The separate firewall
table has its own policy evaluation and alert accounting.

The engine uses PCRE2 for regular expressions and one-group pcrexform
extraction. A transform may feed a content match or dataset lookup.
Flow and packet values are visible to the other alerts on the same
packet. Alert context belongs to the matching rule, including its
drop copy. Captures are limited to eight groups, 4 KiB per value and
64 stored names per flow or captures per packet. HTTP payload captures
use the application payload matcher, including its reassembly window,
direction checks, actions and alert queue. A stream alert retains its
own captured fields when a later ACK triggers logging. Relative HTTP
header capture uses a preceding literal and
the first matching anchor. Full multi-buffer capture sequencing,
backtracking across captures and unbounded stream regex inspection
remain open. The metadata
comparison checks raw rules, flow variables, traffic labels, alert context
and packet variables. It separates HTTP and alert logger order, retaining
the per-type capture index. Timeout and flow expiry clocks may differ.

### PCAP logging

In normal mode, workers share one classic PCAP writer and take its
lock across each selected packet and its saved history. Single mode
keeps capture order. In AutoFP and live worker mode, each flow stays
in order and different flows can interleave. Multi mode gives each
worker a separate writer, compressor, BPF program and restart ring.
The filename needs an expansion. Use %n for the worker number starting
at one, %t for time and %i for the operating system thread ID. Ring
mode rejects %i. Choose both %n and %t for rotating multi files.

An EVE alert can carry `capture_file` when the PCAP logger has opened
a file. With PCAP before EVE in the output list, the alert sees the
file selected for this packet. With EVE first, it sees the previous
active filename, if any. Each worker follows its own writer in multi
mode. Keep the actual rotation suffix, including collision handling.
This field differs from `pcap_filename`, which identifies the input.
`check_pcap_history.py` compares both output orders and checks paths.

The BPF filter runs after filename selection. PCAP profiles include
filter attempts. Use pcap_log.written and pcap_log.filtered_bpf to
distinguish writes and exclusions. The coordinator closes all files
and combines profiles after the workers drain. The writer uses microsecond
timestamps and assumes wire length equals captured length.

For conditional logging, retained TCP segments own their saved headers
and payload. Each worker holds at most 16 MiB or 16,384 frames. Each
frame and its descriptor reserve reassembly memory until the segment
leaves the window, the logger consumes or evicts it, or the link changes.
When the left edge advances into a segment the output contains the
original headers and the remaining payload. A stream rule can require
extra history in just one direction. HTTP adds its body inspection
minimum while waiting for the first inspection of a message.

The first selected alert determines the filename and rotation. Write
both segment trees in sequence order, merging by timestamp with the
response first on a tie. Then write the triggering wire packet even
if the segment dump already included it. An alert on a synthetic EOF
packet writes the history in place of that packet. Subsequent synthetic
ACKs can be logged on TCP shutdown or protocol transitions. Compare
the actual PCAP files with check_pcap_history.py. Payload changes after
a segment was saved and history beyond the worker cap can still differ.
Compression uses the system liblz4 through the isolated engine/lz4 crate.
Read --build-info to check availability. The reference starts compression
with null preferences, so lz4-level and lz4-checksum have no effect in
this build pair. Linked 64 KiB blocks, the compressed bytes emitted and
the estimated size of the pending records determine the next rotation.
The profile uses nanoseconds per tick on Rust. The use-stream-depth and
honor-pass-rules options follow the worker's depth and inspection flags.
Run check_data.py for packet selection and validation.

PCAP compression names are case sensitive. An unsupported method
disables that output and reports a setup error. A fatal initialization
policy, including the usual -T setting, stops startup. The first packet
selected for logging triggers BPF compilation. A bad filter stops
dispatch at the PCAP logger. Earlier loggers keep that packet's alerts.
Use numeric output list order even across entries 9 and 10. At limit
zero rotate on every packet. check_pcap_settings.py compares startup
and replay diagnostics, alert counts, file bytes and conditional logging
with fast and EVE on either side of PCAP. It strips source locations
and replaces each private log directory with the same marker.

An open failure leaves inspection running. Retain the selected filename
for the alert's capture_file field and retry the same path on the next
selected packet. A filename alone does not guarantee a saved capture.
Report the first failure for plain PCAP and each change of errno for
LZ4. Count only successful writes. The profile counts the initial file
selection once and the shared startup lock on every worker, including
workers that receive no packets. check_pcap_workers.py compares errors
to their owning worker and restores directory access during replay.
These permission checks need a non-root account.

Files are created exclusively and use a numeric suffix on collisions.
With max-files enabled, restart recovery matches generated file names,
checks the capture or LZ4 header and retains the reference ordering by
the first run of digits. The oldest entries are pruned only after a new
capture opens. On Unix, recovery skips links, active input files and
the replay directory itself. It rechecks file identity and saved size
and modification time before removal. This protects unrelated files
but can leave more files on disk than a prefix-only ring. Keep replay
inputs separate from the capture destination. The 30 restart replays in
check_pcap_ring.py cover plain and compressed files, second and microsecond
names, and both positions of a worker number. check_pcap_workers.py
checks four-way AutoFP, per-flow packet bytes, worker ownership, BPF
on raw IP, LZ4, conditional logging, merged profiles and three starts
with two files retained per worker. Hashes and thread IDs can differ
across processes. The check validates their relationships and compares
the ordered records within each flow.

The rotation tests also resolve the path on each alert to the PCAP file
that contains that packet. File and thread numbering can differ. Compare
the first packet of the file and validate all its packet bytes. The Rust
writer creates a new file on a name collision. This matters when multiple
rotations see the same timestamp. Keep the suffix even when the reference
reuses the name and loses earlier packets.

The paired capture and data fixtures include a no-match case which must
leave no output. The
proxy fixtures compare the full capture except for the checksums on
identified synthetic bare IPv4 ACKs. Those fields varied between
reference runs. The Rust fields must be zero. Thread IDs in multi-mode
filenames must be numeric and stable within the run. Compressed cases
also require the lz4 CLI and check frame settings, filenames and full
decompressed bytes, including the last capture in a ring.

The data logger supports per-flow files and combined logs for TCP data
and HTTP bodies. Passive TCP logging follows the direction acknowledged
by the packet. Inline logging follows the packet itself, up to the last
peer ACK. Inspection can advance before the logger. Keep the unlogged
window until delivery or reassembly shutdown. A missing stream rule group
can retire one half after protocol detection fails. During passive HTTP
shutdown the last response can log a pending upload. Unacknowledged
response bytes lack a subsequent request to log them. check_data.py
compares the five original output files. check_stream_logging.py compares
text and per-flow files with two connections, partial bodies, different
depths and independent overrides of stream.inline.
Threaded EVE files open lazily on the emitting thread. The outputs honor
rotation, prefix and sensor name settings.

### Reference profiles and anomaly checks

Use the optimized reference for the paired suite. The debug reference
stopped under AddressSanitizer in output-pcap-log-conditional-noalert.
Keep that failure separate from release results. The debug reference also
emits request_done and response_done in SMB records. The Rust feature
`debug` includes these two fields for focused debug comparisons. Both
profiles keep the completion state for internal transaction handling.

The anomaly group checks ICMP decoder events with optional packet headers,
TCP timestamps, HTTP/SSH protocol mismatch, flow variables on alerts and
the duplicate logger diagnostic. The comparison covers anomaly and alert
records. It does not establish transaction or file equivalence after a
protocol mismatch. Detection tracks HTTP/SSH mismatch and selected parser
failures once per flow. Direction and detection size checks cover only
a subset of TLS and unknown TCP flows. Per-parser probe completion,
OS-specific timestamp handling and PAWS expiry are incomplete.

TCP timestamp checks require both SYN options. A segment must cover the
peer's current acknowledgement and carry a non-regressing ACK to advance
TS.Recent. Timestamp, window, ACK, depth and urgent events can be required
together by packet rules. Decoder statistics include TCP option errors
even when no rule selects them.

For anomaly comparisons, sort on capture index while preserving event
order on the same packet. In the ICMP fixture two distinct flows at
seconds 0 and 8 have the same reference ID. FlowGetId in src/flow.h keeps
three bits of whole seconds, a partial microsecond field and the flow
hash. The comparison disambiguates ICMP types and still requires the
same ID associations for repeated events of one type. The rule and
anomaly comparisons exclude HTTP logger order, transaction metadata
and file events in the protocol mismatch case. check_eve_destinations.py separately
compares all records in 354 output configurations for 24 protocols.

An EVE destination selects its own event types. Parser anomalies also
require an active transaction logger for the protocol anywhere in the
engine. This includes Lua transaction callbacks, TLS certificate storage
and file metadata or storage for file-capable protocols. Packet and
detection events do not require that registration. Outputs opt in with
enabled. Their EVE types default to enabled. A disabled type is skipped
before validating its options. The first legacy stats.log definition can
still set global stats. An explicit tls-store, even if disabled, prevents
fallback to tls-log.


TLS records keep independent directional IDs and TCP offsets. A partial
handshake can deliver its header while the parser waits for the body.
A large application record can span several inspection windows. Each
continuation keeps the original body length. Upgrades from IMAP, LDAP
and SMTP start at the consumed TCP offset. There are at most 256 pending
record frames and 1 MiB of retained record data per direction, separate
from the shared TCP stream budget. EVE previews hold up to 4,095 bytes.
Missing-byte labels never become match data. Confirmed gaps and alert
timing during firewall transitions need more tests. Explicit TCP stream rules with
several independent positive patterns retain a 64 KiB window. A match
must use newly delivered data and cannot cross a confirmed gap.


### Flow rates and hook timing

When enabled, flow.rate-tracking retains one-second byte buckets per
direction and latches the elephant flags as each direction exceeds the
configured rate threshold. Flow allocation accounts for the configured
window. EVE reports the directions and aggregated flow counts. Check
flowbits combinations in rule order and enforce detect.flowbits.max-per-signature.
Engine analysis includes transaction rules that can set tested flowbits.

A flow_start packet hook runs for the first packet of each direction.
HTTP/1 body hooks run on new data. At stream depth, finish the remaining
hooks with the acknowledged body length. Missing bytes count toward the
logical body length, while the file inspection limit counts captured
bytes. Emit the closing file record after a matching alert and omit the
closed file on subsequent body alerts.

### Packet and application rule comparisons

The paired verifier also runs the following focused comparisons.

* check_output_modules.py checks enabled EVE types, active top-level
  outputs, missing registrations, disabled entries and deprecated aliases.
  It preserves status, severity, component and diagnostic text, excluding
  source locations. YAML sequences are distinct from mappings even when
  empty. The NTP and SNMP loggers require a detector, while pgsql and
  bittorrent-dht register when the corresponding YAML node exists.
* check_transport_modes.py exercises protocol enablement, detection-only
  mode, transport overrides and detection ports. It checks the protocol
  and transaction count of each flow and the ownership and packet
  position of protocol alerts.
* check_probe_ports.py compares LDAP, ENIP, NFS, RDP, RFB, NTP, SNMP,
  TFTP, IMAP, MQTT, SMTP, POP3, Telnet, Modbus, SSH, SIP, DNS, LLMNR
  and DHCP. Shared ports include mDNS and QUIC probes. DHCP registers
  67 and 68 by default. An explicit list replaces both defaults.
  It checks events and worker counters with explicit lists, variables,
  ranges, source and destination aliases, transport overrides and shutdown.
  The one-sided TCP cases distinguish EOF from the last wire packet.
  IMAP also has a port-independent 17-byte CAPABILITY probe. A common
  detection-ports node wins over the whole transport-specific node.
  Each worker builds an 8 KiB bitmap covering registered UDP probe
  ports. A miss at both ends skips port-based probes. A hit still
  checks direction and parser settings. Payload detection, established
  protocols and TCP probes retain their usual paths.
  TCP NFS uses 2049 unless midstream pickup is enabled. RFB matches
  its banner in either direction regardless of the configured ports.
  When only one transport registers a detector the counters omit the
  transport suffix. An empty node can keep parser counters enabled
  without installing a detector.
* check_ip_protocol.py checks rule load status, IP protocol aliases,
  transportless IP traffic and unsplit and split TCP content.
* check_flow.py checks conflicting options, case and direction aliases,
  stream selection, TCP state and both transport packets and IP
  fragments. It compares raw TCP timeout alerts in single and autofp.
  Session tests cover the setup, established and closing flags on
  transport and application headers. Match packet identity and protocol
  labels across both complete and split SSH identification lines.
* check_variables.py checks both flowbits and flowint. Tests and writes
  run in separate phases. A missing integer operand on the right is
  zero, while comparisons require the integer on the left to exist.
  A flowbit OR list names alternatives for tests. Suricata 9 accepts
  list writes but applies them to an unnamed slot. They do not set
  or clear the named alternatives. Use individual writes to change
  those bits. The variable check preserves alert order and metadata.

* check_app_protocol.py covers declaration order, direction, configured
  parsers and the protocol visible during detection on TCP and UDP.
* check_revisions.py compares generator and signature IDs across rule
  files. It checks strict and permissive replay, test mode, load counts,
  diagnostics, analysis output and ordered alerts with flow associations.
  Equal or older revisions fail. A replacement still counts as a successful
  load even when a later revision supersedes it.
* check_directions.py compares explicit directions for selected HTTP,
  file and TLS buffers. It checks contradictory directions, certificate
  literals, raw header validation and a two-sided POST exchange in
  single and autofp modes.
* check_content.py compares rule acceptance, compiled rules.json
  records and ordered packet and stream matches.
* check_fast_pattern.py additionally compares rules_fast_pattern.txt
  (excluding the report date), explicit subranges, sticky buffers and
  multi-pattern searches with duplicate and overlapping literals.

The packet rule checks share check_packet_rules.py. They generate raw IP
captures and compare the rule load exit status with fatal initialization
errors enabled. Each directed tuple identifies one flow in these fixtures.
Check ID uniqueness and resolve IDs to those tuples before comparing
packet number, source, timestamp, addresses, ports, direction, signature
and action. The IP and flow checks compare multisets of alerts.

Payload prefiltering in rules/prefilter.rs builds case-sensitive and
ASCII-insensitive Aho-Corasick searches for each qualifying group of
rules at load and reload. A match selects candidates in the original
rule order. Even an explicitly chopped pattern requires a complete
match. Negative, transformed or otherwise ineligible rules retain
scalar checks. Small groups, construction failures and excessive
overlapping hits also use scalar matching. A worker owns its hit
bitmap and shares the compiled search with peers.

With `mpm-algo: auto`, rules/prefilter/pairs.rs can check two-byte
fragments before verifying the full literals. A 128 KiB bucket table
is limited to shared groups with 128 to 8,192 distinct literals, at
most 512 KiB of text and at most 16 single-byte patterns. Collisions
are checked against the original bytes and case policy. Exhausting the
probe budget retries the input through Aho-Corasick. Explicit ac, ac-ks
and per-port indexes use their normal searches directly.

HTTP/1 signatures can require both a header and a body literal. Both
must occur in the corresponding buffers before the signature is
selected. HTTP/2, multipart, decoded and assembled files retain their
own buffer and instance semantics. TCP inline prefiltering uses the
same window as the full match, even when reassembly retains more bytes.

`check_packets.py` uses the same captures and rules in single mode on
both engines. It checks every field of ordered alert records and, for
tag rules, the associated packet events. Flow IDs become ordinals in
order of first appearance in the alert, packet, frame and anomaly stream.
Only the dedicated frame check compares frame records. Both checks run
with a fixed reassembly chunk size and UTC timestamps.

* Header tests include IPv4 options, IPv4 and IPv6 offsets, fragment
  flags, TTL, TCP sequence and acknowledgment numbers, ICMP fields and
  checksum keywords. Original fragments can match network fields before
  reassembly. They do not expose transport fields. Capture checksum
  suppression and stream admission checks have separate effects.
* TCP rules with depth or offset inspect both the reassembled block
  and the packet. A stream match suppresses the packet fallback. TLS
  record completion requests raw inspection on a later packet in that
  direction. In bypass mode the transition drains the pending data.
  Stream, TLS and packet alerts can install session or host tags.
  A worker publishes newly installed tags together with the charge
  for their triggering packet. Further matching traffic on other
  workers consumes the same host tag budget.
* The raw application tests check protocol gating on FTP, SMB, SMTP
  and TLS flows. The record tests cover DNS names, TLS certificate
  selection, SNI, SSH banners and threshold tracking. HTTP raw headers
  retain wire spacing, line endings and trailers through parser callbacks
  enabled only when requested. The limit is 1 MiB per direction and
  transaction. Gaps discard incomplete header data.
* The ET Open case compares the rule-load summary and all warning
  messages in the engine JSON log. It checks parsing and diagnostics.
  It does not establish detection parity for this ruleset. The separate
  analysis checks compare the reported engine lists, actions and matches.
* Entropy is computed from a checked byte window. Flow metadata records
  the last measurement per buffer even when the comparison fails.
  Domain and suffix transforms use the same public suffix list as the
  reference. JSON normalization reuses the parser in the legacy Rust tree.
  With --no-random, dataset persistence uses the reference table walk
  for the saved rows. The live lookup table remains independently seeded.

### Decoder and TCP event handling

The packet event table covers the reference link, PPP, IP, transport,
GRE, tunnel and capture-truncation names. The decoder inspects IPv4
options, IPv6 extension chains and encapsulated lengths before selecting
inner traffic. Some historical names have no active producer in the
reference. Registration alone does not verify every malformed input.

`rules/engine_events.rs` handles the short `decode-event` and
`stream-event` forms and the qualified `engine-event` names. A rule
can require several events on the same packet. Before transport decode
the decoder checks the available IP tuple and applies `packet-alert-max`.
On a complete packet the event tests run alongside other conditions in
the packet inspection queue. Analysis records retain the original
keyword order and distinguish decoder-only signatures from packet rules.
Run `check_engine_events.py` with the reference and replacement binaries
to compare the registry, strict diagnostics, analysis JSON and replays.

`stream_events.rs` uses one packet-local bit set for stream-event rules,
engine events, counters and stream logging. The two legacy
`different_ack` spellings select the canonical `diff_ack` events.
The queue sizes come from `stream.max-syn-queued` (10) and
`stream.max-synack-queued` (5). Timing and overlap checks use
`stream.liberal-timestamps` and
`stream.reassembly.check-overlap-different-data`. A stream alert can
borrow its triggering frame while it is current. Synthetic EOF alerts
have no captured frame. Fast Open retains SYN data for passive
inspection and distinguishes a peer which ignored it from a new SYN.

EVE `stream_tcp` responds to `all`, `event-set`, `state-update`,
`spurious-retransmission` and `tcp-session-reuse`. The stream comparison
sorts whole records to allow worker interleaving. It identifies each
connection by endpoint tuple and start time, falling back to first
appearance when flow logging is disabled. It compares alert, anomaly,
drop and flow records and all stream packet fields, reasons, states,
events and per-side ISN, next sequence and window scale. Only synthetic
timeout packet timestamps are removed. Session flags and other endpoint
internals, including buffer sizes, segment counts, window edges and
reassembly offsets, remain outside this comparison. The group checks
packet, byte, alert, selected TCP and configured stream event counters.
It does not compare other application logs, allocation counters or
intermediate state for every receiver OS. Separate analysis cases
check stream-event reports and suppression with analysis disabled.

### Application events and HTTP/1 output

The native HTP adapter translates parser warnings and tracks message
and multipart diagnostics. HTTP/1 logging accepts per-type XFF
overrides, overwrite and extra-data modes, selected and complete
ordered headers, printable and base64 bodies, and extended fields.
The bundled YAML enables extended output explicitly. Header rules can
inspect each field separately. An interim 100 response keeps the
transaction open for its final reply. The native range handler and
the legacy HTTP/2 adapter use the same Content-Range parser.

TLS records retain complete handshake messages ahead of a split tail.
TLS diagnostics distinguish record, hello, extension and certificate
errors. SSH, QUIC, RFB, MQTT, FTP, SMTP, SMB, NFS, NTP and Kerberos
also gained event or transaction handling. Event registration includes
compatibility names. Some names have no producer even in the reference.
Older rules can trigger warnings for retired events. Strict checks
and fatal rule loading have separate rejection paths.

check_event_rules.py checks 340 transaction event registrations against
the packaged rules and additional names from the reference tables. It
compares rejection locations, counts, keyword diagnostics, case handling,
retired names and packet events. Header inference keeps the IP family
and wire transport. A generic IP header uses the TCP registry for lookup.
A missing event on a recognized parser can skip a rule with a warning,
while an unknown protocol is a load error. Replay the mixed protocol
fixture in passive and simulated IPS modes for the runtime comparison.

The event-rules comparison checks diagnostic and load counts from
older rule sets. The http-event group compares alerts, HTTP and anomaly
records. Events with the same packet position use endpoint fields to
break ties across flows. Subslice and dataset runs use one worker on
each build because different connections can update the same state.
Use the ordinary parallel groups to check independent flows.

### TCP payloads, DNS and startup diagnostics

TCP payload history is allocated on demand for EVE. It shares the
reassembly budget and uses acknowledged bytes in passive mode. Inline
inspection also sees queued bytes. A queued segment retained for overlap
checks alone does not require an additional timeout event. Host policies
use the longest matching destination network. The inline path applies
overlap replacements to packet bytes and recalculates checksums.
The payload and link groups preserve packet bytes and decoded fields
while ignoring variable flow expiry timestamps. Flow IDs use the
comparison's local identity mapping.

The final non-continuous capture stays open through flow drain and
output flush. With deletion set to non-alerts, an EOF match retains it.
Silent pass decisions can contribute to detection statistics without
retaining the input. Completed files still undergo identity and last
modification checks. Earlier files in a directory are finalized at
their boundaries.

DNS framing shares the protocol probe with the legacy parser. After a
TCP gap the framer scans for the next complete message. The frame check
compares normalized flow relationships, ordered alerts, frames and
anomalies for DNS over TCP and for LLMNR over UDP, TCP and split TCP.
The configuration group compares diagnostics without process-specific
log prefixes, and selects counters, alerts or parser behavior according
to the option being exercised. See compare_config in compare.py.

### Offline reject comparisons and capture selection

The separate reject-cases.txt list exercises verdicts on recorded
traffic and invalid firewall policy diagnostics. Only this Rust group
uses the runner's --force option for the LIBNET1.1 prerequisite.
check_application_actions.py also checks reject, rejectsrc, rejectdst
and rejectboth on application matches, silent rules and packet tests
with application headers. Compare alert and drop ordering, verdict
fields, subsequent flow decisions and final counters on recorded traffic.
No response packets are sent. Live reject transmission remains open.
Keep this exception out of the general SV survey. Compare alerts and
drops in order within each bidirectional tuple, preserving flow ID
relationships. Exclude the expiry timestamp on flow records and
synthetic flow timeout packets. The firewall cases also compare
policy reports, decisions and counters.

bug-5464-verdict-03 gets an additional --runmode single replay with
the SV configuration, rules and input. Require exact equality between
the two single-mode runs and the default Rust replay. The reference
autofp run can log the carrier before the tunnel child finishes. For
this run check every child and every observed carrier against the
single-mode records, preserving flow identity and verdict order. Only
outer UDP drops missing from this asynchronous reference log are
excluded. 12 single-mode reference repeats produced 69 drops each.
The default and autofp repeats produced 48 to 69 drops.

PCAP use-stream-depth excludes the crossing packet and later packets
on either direction. honor-pass-rules follows packet inspection
suppression by exception policies. A plain pass rule does not set
that flag. check_data.py compares files for both options, TLS bypass
and invalid values. The existing pseudo-ACK checksum normalization
applies to the TLS protocol flush.

### Directional detection and raw inspection

A UDP flow counts the first probe result once. A failed probe closes
that direction. A later reply can identify the parser and contribute
transactions while the flow remains charged to failed_udp. After the
parser is selected, subsequent datagrams stay with it. CLDAP can reverse
the tuple when the first recognized message establishes the direction.
A repeated reply can refer to a completed request until the opposite
signature group has inspected it. See check_detection_sessions.py for
directional rules and the [fixed comparison](CI.md#fixed-regression-cases)
for replay against an earlier binary.

DNS header-only messages keep their transaction IDs,
and only messages with an enabled question get a standalone DNS log.
The protocol checker compares packet associations at limits 0, 2 and 7.
A filtered packet can still contribute to DNS flow and transaction stats.

Passive raw stream hits with a wire trigger enter the ranked packet
queue. Emit the queue before releasing IMAP transactions or HTTP files
on that packet. Use the sending stream's contiguous sequence as the
acknowledged edge in one-sided capture. The IMAP parser requests a raw
flush after a command or tagged reply. The initial client ACK provides
the unscaled receive window for FIN validation when the SYN/ACK is absent.

### HTTP exchange checks and settings

The http-exchange group compares per-flow order across HTTP, alert,
file, anomaly and flow records. Only synthetic event times that agree
with the same flow's expiry are normalized. Keep the captured packet
numbers, direction, transaction associations, flow interval and TCP state.
Test HTTP/2 stream constants on stream creation and inspect complete
individual HTTP/1 headers as they are committed. Absent fields and
whole-block tests require the end of headers.

The core size grammar accepts fractional values and case-insensitive
kb, mb and gb. KiB, MiB and GiB require the indicated capitalization.
The Rust protocol settings use the shared get_memval parser, which
also accepts mixed-case binary prefixes and a B suffix. Preserve the
field's integer width and fallback behavior at each caller.

### Typed inspection and packet fixtures

Rules use the shared Rust integer parser and typed comparison modes.
Byte operations keep the reference widths, bases, endianness, optional
signs, cursor movement, checked arithmetic and named slots. The first
definition of a repeated name wins. The native byte extraction parser
borrows the name. Only the C adapter creates an owned C string.
The legacy packet tests in engine/legacy run DLT_RAW captures through
the driver and collect packet, stream and HTTP alerts. For a focused
run use cargo test --lib legacy:: and cargo test --lib rules::byte.

HTTP/2 frame fields retain repeated values in wire order within the
frame cap. MQTT topic limits apply independently to subscriptions and
unsubscriptions. The default is 100 and nonpositive values allow all
topics. The limits affect inspection independently of event logging.
TLS protocol-only rules can match on successive packets of one flow.
The queue sorts eligible rules before applying the packet alert limit
including on deferred stream inspection.

### Receive windows, urgent data and overlap selection

`stream_size/sack.rs` coalesces outstanding ranges in TCP serial order.
The advertised right edge includes covered bytes until a cumulative ACK
removes them. The per-direction range limit is currently 4,096.
`urgent.rs` stores wire positions by direction. Linux and old Linux
honor zero and future pointers, including future bytes on an empty ACK.
Other receiver policies require an octet in the segment. The latest
pending pointer wins. Bytes already delivered or behind queued data
cannot be removed retroactively. Inline normalization maps the edited
stream bytes back around holes before recalculating packet checksums.
`stream.memcap` covers the shared TCP session budget and dynamic urgent
state. Each worker reserves `stream.prealloc-sessions` logical slots and
reuses retired sessions locally. A new session beyond that reserve draws
from the same cap. The logical charge uses the reference release layout,
independent of the compiler's layout of the Rust flow. Compare reservation,
allocation failure, midstream pickup, reassembly and parser actions with
`check_exceptions.py`. The check includes explicit application and
midstream policy overrides with a global reject policy. Without fatal
initialization errors, compare fallback decisions and counters with
pickup on and off. Validate the 32-bit size assumptions on each ABI.

`stream/overlap.rs` checks retained data after every insertion across
six receiver policies and four starting sequence numbers. The inline
window balances leading and trailing bytes when a new segment fills a
hole. An ACK below a queued block limits raw progress through the gap.
Packet vectors in `decode/`, `decoder_events/`, `fragment/`, `overlay/`
and `sctp/` exercise the production decoders, including PPPoE, link
encapsulation and the incremental checksum adjustment on reassembly.

### TCP segment reservations

Per worker, `stream.reassembly.segment-prealloc` defaults to 2,048 slots.
At startup the global reassembly cap must cover these reservations.
A slot costs 56 bytes on x86_64, with another 88 when packet header
retention is required. The logical slot charge models the reference
layout. Each worker caches 64 reusable slots and batches excess returns
in groups of 64. Descriptors still held by a flow handed to the recycler
go back to the pool outside the worker cache. A parser can release a
segment while retaining a copy of an incomplete message. NFS WRITE tracks
the accepted RPC prefix separately from file offsets. SSH retains the
key exchange body for HASSH. SMTP can release the plaintext at STARTTLS
even while the TLS probes are pending. The window budget counts at least the rounded primary
windows and covers larger actual queues. The 256 MiB default cap is
shared between workers. Failure to get a segment produces
`stream.reassembly_no_segment`. A denied buffer extension can invoke
the same policy without that event. See `check_segment_pool.py` and
`check_flow_report.py` for threshold and startup comparisons.

### Sparse queues and stream diagnostics

`stream/storage.rs` orders segments by distance to the consecutive edge
in TCP serial space. Payloads stay in separate allocations until the gap
closes. Sliding the window consumes confirmed holes without a proportional
allocation. A queued descriptor counts against `stream.reassembly.memcap`.
Exact repeats do not need a second reservation. Application, raw, history
and logging storage all share that limit. The streaming-buffer tests
exercise the actual queues and a fallible insertion path. Allocation
granularity, sparse relocation and pooling differ from C.

`stream.reassembly.max-regions` defaults to eight. Zero or values over 256
select 256. The main run and each sparse region count against the limit.
`stream.reassembly.max-region-size` defaults to 4 MiB beyond consecutive
data. Zero disables this limit within the 1 GiB hard bound. The full
range of accepted declarations and policy decisions for the test sequence
is exercised by `check_reassembly.py`. In passive mode a reject stops
stream processing while allowing packet content rules to run.

The detailed TCP logger retains segment boundaries only while enabled.
`segs_right_edge` is a wire position. `sb_region_data` counts consecutive
bytes. `sb_tracked` excludes overlapping copies. `sb_region_defer` counts
the consumed prefix that has not been compacted. `sb_region_size` reports
actual byte storage capacity, which can be much smaller for sparse data
than the dense allocation in the reference.

### CPU placement and stack size

`affinity.rs` reads legacy CPU lists and maps, interface overrides, CPU
ranges, the worker thread count, mode and priority lists. Exclusive
assignments cycle through enabled CPUs. Balanced assignments use the
selected mask. Linux applies affinity through nix and adjusts per-thread
niceness via the packet adapter. The CLI receiver or single worker and
the workers created for a PCAP or socket queue apply their own bindings.
An embedded caller retains control of its own thread. The stack size in
bytes applies to spawned workers. A positive size below the Linux thread
minimum fails at run time after configuration testing. Verify placement
and priorities using
`engine/check_thread_placement.py`. The live flow distribution test is
`engine/check_affinity.py`.

### HTTP files and application identification

The HTP transaction view exposes parsed method and version numbers,
response status and per-direction file length. For a plain filestore
rule, reaching the first matching body bytes selects the extended file
depth for later data. Keep the initial prefix clipped to the inspection
limit and count the later bytes only once. The HTTP config comparison
checks single and split uploads and downloads including stored bytes.

`app_proto/patterns.rs` registers case-insensitive HTTP/1 methods and
response versions alongside SIP methods and URI checks. The port registry
distinguishes a zero wildcard probe from a literal zero in a signature.
An incomplete TCP probe keeps its prefix in the reassembly budget. Match
the acknowledged prefix against active detection ports before deciding
that a direction failed. HTTP/2 has a 24-byte probe maximum and TCP DNS
has a 14-byte maximum. The port probe may remain undecided through the
maximum itself. A NetBIOS session request or reply can precede SMB.
`check_detection_sessions.py` verifies the packet numbers, alert order,
directions, transaction and flow links, anomalies and HTTP fields for
these HTTP sessions. It normalizes flow IDs by the unique port pair and
orders separate flows by that pair, preserving per-flow order.

Protocol-qualified packet rules can match ACKs and other packets on
a detected connection even when no parser transaction changed. A
transaction buffer, frame or explicit application hook keeps its own
inspection point. During h2c and STARTTLS, flush both directions under
the previous protocol before selecting the new one. A stream timeout
has no TCP header and does not satisfy packet flag or size tests.

Run `check_protocol_packets.py` against the two executables to compare
all wire and detect/log alerts in order, then all alerts and flow
records within each connection. The UDP alert metadata limit follows
the transaction across both directions of a CLDAP exchange.

With `detect.guess-applayer-tx`, packet alerts may name a TCP transaction
when the inspection cursor for that direction leaves a single eligible
transaction. An ACK can deliver bytes from the other stream before this
decision. `packet_tx.rs` tracks the two cursors and the shared per-transaction
alert count. HTTP/1 keeps a sparse count per active transaction for pipelining.
UDP packet alerts can include transaction details without `tx_guessed`.
`detect.stream-tx-log-limit` applies in both modes, including when set to zero.
PostgreSQL password redaction also applies to guessed transactions.

For one-sided message protocols (WebSocket, Kerberos, RDP, SIP and DNP3),
a second message delivered on an ACK can leave the previous message as
the only candidate in the packet direction. A two-sided parser can expose
a transaction to a pure ACK without advancing its inspection cursor.
NFS anchors the cursor to the first unfinished file in that direction,
including when unrelated requests arrive later. An open sparse file
can have zero contiguous bytes. Only the closing packet still sees a file
after the file logger completes.

An HTTP upgrade to WebSocket retains the former parser for the two
detect/log directions when guessing is enabled. A final unacknowledged
IMAP reply becomes visible to the to-client timeout. A switch to
compression ends payload inspection on the following packet.
`engine/check_protocol_packets.py` exercises these boundaries in single
mode, including the upper test limit of 250 alerts per transaction.
Only the IKEv1 payload type set is sorted. The fixture contains nested
proposal arrays which retain their original order.

### Startup, datasets and diagnostic logging

`check_user_dirs.py` checks dedicated options in CLI order with --set.
Offline and analysis runs use the working directory unless the operator
passes -l or --data-dir. Test mode uses the system defaults and YAML.
Both validation modes initialize outputs and save named sets. The
startup order matters when a rule fails to load. On regular input files
the replay source provides a file identity before EVE and fast logs open.

`check_engine_logging.py` compares startup, configuration errors, level
filtering, rule counts and shutdown messages. Per-destination thresholds
override the default level, with -v supplying a lower bound on verbosity.
The shipped file logger requests Info. With no level specified for
configured logging outputs the default is Notice. Text output supports
timestamp, thread, process, module, priority and message substitutions.
C source locations, internal function names, debug output and thread
topology can differ. Check the effective engine configuration separately
from the per-output settings exposed through conf-get.

`check_dataset_limits.py` exercises 55 declarations, 3,430 ordered
alerts and two saved files. `check_fragment_counts.py` checks nested
fragment packet accounting in single and autofp runs. A second fragment
layer remains with the dispatcher and shares its decoder memory budget.
A covered final IPv6 fragment cannot close an incomplete queue.

### Engine log destinations and application buffers

With no logging.outputs node the initial environment logger stays
active. An empty list applies the configured verbosity, level, filter
and format to the fallback destination. A fifth -v prints a single
notice through the initial logger before configuration is read.
SC_LOG_LEVEL and SC_LOG_FORMAT can replace the console defaults. Explicit
file outputs retain their format and verbosity ceiling. SC_LOG_OP_IFACE,
SC_LOG_FILE and SC_LOG_FACILITY apply to environment destinations.
SC_LOG_OP_FILTER or logging.default-output-filter selects formatted plain
text with PCRE. JSON engine records bypass this filter. A malformed filter
returns a startup error. The logger reports Lua source locations from the
script stack. For embedded callers, logging::ModuleFilter::scope applies
an include/exclude set to the calling thread. Local syslog datagrams use
the system log socket and are best effort.

EVE selects filetype before the legacy type setting. On Unix, syslog
delivers one JSON record per local message, including any prefix and
omitting the trailing newline. Set facility, identity and level on the
EVE instance. The default facility is local0. A missing or unknown
level gives EVE severity 0, so configure it explicitly. Each instance
owns its own socket and identity. An unavailable service does not stop
packet processing. The nullsink destination discards its records and
leaves sibling outputs active. Use filetype to select unix_stream or
unix_dgram. The old type key alone leaves these on a regular file.
Redis output is unavailable in this build.

The deprecated outputs.syslog alert destination has its own identity,
facility and level. Unix builds support local datagram and stream sockets.
The Linux comparison uses a private /dev/log under bubblewrap. Other
platforms and the complete C debug trace remain outside this comparison.
The separate alert-debug file logger groups selected alerts by packet
with the flow snapshot, packet variables, hex data and available stream
segments. Packet matches retain a directly associated datagram transaction
ID within the same per-transaction logging limit as EVE. This file can
contain full packet contents. Apply log permissions and retention
appropriate to the capture.

The compiler intersects the protocols required by JA3, JA3S, JA4 and
parser-specific buffers before registering a signature. An earlier
app-layer-protocol test still runs as a packet constraint. The active
QUIC parser can satisfy it while the first transaction is inspected.
Link and transport buffers also retain the selected header type, so an
IP rule testing tcp.hdr cannot read a UDP header.

### Replay resources, file rotation and configuration checks

Flow MAC history is optional. With Ethernet output enabled the flow pool
pays for up to ten unique addresses per side and preserves first-seen
order across compact UDP records. SACK records reserve stream memory
on insertion and release it on coalescing, pruning and flow cleanup.
Frame buffers can return to the originating worker pool from another
thread. The standalone Unix command applies coredump.max-dump before
processing traffic. Embedders keep their own resource limits.

Regular EVE files support filename time patterns, fixed and calendar
rotation intervals, filemode, append and buffer-size. The heartbeat
flushes idle files, including lazy per-thread writers. Reopen checks the
input file identity before truncation. See check_mac_history.py,
check_coredump.py and check_log_rotation.py.

On Unix, EVE, fast, statistics and streaming data outputs also accept
`unix_stream` and `unix_dgram`. The filename names the receiver relative
to the log directory or by absolute path. EVE includes the trailing
newline on each socket record. Each datagram holds one alert, EVE record,
statistics snapshot or data chunk. Live senders use nonblocking writes.
Offline senders wait for capacity. Missing receivers do not prevent
startup. The logger retries after disconnect and throttles unsuccessful
reconnects to one per 500 ms. EVE reports dropped records at shutdown.
Threaded EVE files cannot use these sockets. The `file` alias selects
regular output. See check_log_sockets.py.

The inspection recursion limit counts matching attempts within a list.
Zero is unlimited. The current detect mapping overrides legacy entries.
check_detection_limits.py covers profile names, custom groups, priority
ports, invalid values and repeated searches.

[Packet keywords](INTEGRATIONS.md#packet-keywords) support registration,
argument checks, negation, inspection, listings and reloads. The queued
replay server keeps module registrations for its lifetime and closes
destination and logger contexts after each job. check_keyword_plugin.py
uses the installed header and command client during release verification.

### Grouped rules, session lifetime and live plugins

Each tenant builds port groups for each TCP and UDP direction. Packet
inspection intersects its conservative selection with the payload
prefilter. Merging groups to respect the configured profile can introduce
extra candidates. Final header and content checks still apply. Rules
that depend on a transaction, application or script stay eligible. Group
membership and analysis use the same ranges. The rule tests compare
grouped selection with full evaluation across tenants and protocols.

Ordered worker queues receive clock updates. Look up an individual
expired flow on every packet, but use a shared time for sweeping unrelated
flows. This prevents timestamps on one queue from prematurely evicting
another connection on a different timeline. ICMPv4 destination unreachable
can update a quoted flow. Other error messages keep their decoder
diagnostics without changing the original tuple's accounting.

For inline TLS, stream logging retains up to 4,096 segment ends per
direction through the sender's logging step. The trace estimates capacity
for a contiguous region from a minimum of 2 KiB. Sparse streams and
streams beyond the trace limit use the underlying reassembly diagnostics.
It stores no additional payload. The TLS version follows the first usable
client offer until the server version arrives. In a CONNECT tunnel, alerts
retain HTTP as the original protocol after the upgrade. An unrecognized
handshake type after a cipher change suppresses the diagnostic only for
the sender that changed ciphers.

TLS records advance each side independently. A parser failure keeps the
last reported phases on timeout. A partial certificate list remains
unavailable for length checks even when the peer sends application data.
HTTP/1 request EOF precedes delivery of a queued first response.
A synthetic packet can identify HTTP and report one-direction detection
without a new capture number. Single-mode shutdown retains its capture
cursor. HTTP request flag diagnostics follow line, header and completion
callbacks, including repeated flags on distinct chunks. The application
detection comparison checks wire and timeout delivery.

Packet keyword modules can open and close per-worker state. Workers
acknowledge initialization before capture starts. If one fails, the
others close their state on their own threads. AF_PACKET can load a
socket filter and cluster load balancer using optional libbpf on Linux.
The file and role checks are independent of attaching a kernel program.
XDP and pinned or bypass maps still have separate validation limits.
See [INTEGRATIONS.md](INTEGRATIONS.md) for the plugin contract.

### Parser hooks, reassembly and transaction delivery

Use the same reference and native binary arguments for check_hooks.py and
check_frames.py. Both run unmodified SV captures in single mode, with
checksum checks disabled and fixed reassembly chunks. The hook test enables
the optional industrial, template and PostgreSQL parsers and uses midstream
pickup. It builds rules in reference registration order and compares entire
alert dictionaries in delivery order. An empty comparison is only accepted
for explicitly listed negative cases. The DCE/RPC over SMB capture must
match SMB hooks while leaving standalone DCE/RPC hooks silent.

Flow IDs and FTP parent IDs share a single numbering table, populated in
alert order. Look up each ID in the same run's flow log and require the
control connection of each FTP data transfer. Sort IKE payload names since
the underlying set is unordered. Preserve duplicates and keep all packet,
direction, transaction, progress, file and timestamp fields. For the
trailing shutdown records with the same capture index, group independent
flows by start time and endpoints. Preserve all ordering within each
connection. The reference walks a hash table and the order between
connections can change between runs.

The checker also runs with packet-alert-max of one and three, and 64
for WebSocket. Directional stream-end packets each get their own budget.
Rules apply their actions before accounting for overflow. SMTP checks
repeat smtp-rset-starttls without midstream pickup and smtp-max-tx in
autofp mode. A short server reply can wait for detection even after the
request selected SMTP. Final TCP closure can log a transaction without
advancing its parser progress. MIME names become visible on the next
header or blank line after the last continuation.

Classic PCAP stores fractional seconds separately. For a microsecond
field outside its usual range the reference masks it to 20 bits and can
print seven digits. The reader normalizes the instant for chrono and
passes the carry through the worker queue to preserve the original EVE
timestamp. This is exercised by smtp-max-tx.

The passive parser can advance on the peer's ACK. engine/hooks.rs tracks
the next inspection separately for each direction. Some parsers keep one
transaction for the session. Others expose independent updates, such as a
preliminary FTP reply or the next part of an NFS write. SMB keeps the
metadata of the pending hooks under the parser transaction limit.

The frame checker enables EVE frame logging and exercises both protocol
and transport qualifiers. Stream previews retain up to 4 KiB with stream
memory accounting. A stream rule can retain more within the stream budget.
Use the acknowledged edge when constructing a timeout preview. A FIN or
SSH handoff can emit a preview before the frame is complete. Dedicated
protocol frames retain their own IDs, lengths and stream offsets. More
work is needed on mixed packet, frame and transaction rule ordering.

### Asynchronous Modbus and SMTP expiry

The Modbus trace spans 24 minutes. smtp-errors contains four TCP flows
from February 2014 to April 2020. Either flow manager may expire one
or more connections during replay. For SMTP, group timeout records by
connection after checking the wire order and ensuring that no later
wire alert uses a closed connection. For each unindexed timeout group,
check the full original sequence against the same engine with identical
settings, allowing up to seven more samples to observe shutdown. All
indexed records must agree exactly. Only the timestamp and missing
capture index on an unindexed timeout can differ. Require one clock
per connection within its start and shutdown interval. Fail if no
complete sequence was observed. Then compare both shutdown sequences
without dropping any fields.

The expiry-at-eof variant uses 315360000 seconds for new, established
and closed TCP timeouts on both sides. It compares every packet index
and timestamp directly, including all 65 SMTP alerts.

### Transaction actions and live policy

Run engine/check_transaction_actions.py with the reference and Rust binary
paths. The checker uses unchanged rules in passive and simulated IPS modes.
It compares DNS and SSH records for the target connection, normalizes the
flow ID after checking its links, and compares alert and IPS totals for
the whole input. SSH setup traffic can include other conversations. The
test covers packet and flow scope, suppressed alerts, pass, reject, drop,
bypass, host bits, transforms, datasets and both request and response data.

The packet queue applies host updates after candidates have tested the
existing state. A failed host test leaves SSH inspection eligible on the
next packet. The capture verdict includes a denial at the initial packet
hook or a later application hook. In engine/check_nfq.py each of three
datagrams starts a separate flow. Require delivery of the first and last
and a kernel drop for the middle flow. Compare independent flows by source
port and require each alert to reference its corresponding flow.

### Build and replay checks

The locked workspace requires Rust 1.89. Check the manual with
`python3 -B scripts/check-doc-rules.py --suricata-bin target/debug/suricata`.
The explicit executable wins over installed and build-tree candidates.
The documentation version comes from the root Cargo package.

For frequent datagram flows the table can keep a bounded set of expanded
entries in the hash reservation. A new state allocation still pays its full
charge and small budgets retain the compact form. Event timestamps reuse
the current and preceding seconds per worker, including each UTC offset.
The writer serializes a complete record to a reusable byte buffer and
discards an oversized allocation. It retains the configured flush behavior.
Compare the six flow budgets, expiry and emergency policies as well as
short and long traces when changing this path.

### Stream policy, address state and SMB

A pass rule suppresses further detection on the flow while continuing
protocol parsing and logging. A pass-flow exception from a failed stream
insertion or parser stops that operation. Compare check_pass_logging.py
and check_reassembly.py together. The former checks complete per-flow
record sequences, including linked flow IDs. Interleaving across independent
connections may differ. Reject verdicts use the actual inline mode even
when an allowed signature and a blocking signature share a packet.

The host and IP-pair pools have independent hash-size, prealloc and
memcap settings. Accounting uses the reference Linux x86-64 costs of
64 bytes per row, 120 per host and 136 per pair. Rust allocates the
maps lazily. These quotas describe admission and recycling. They do
not measure allocator overhead or enforce a process RSS limit. Compare
the seeded single-bucket and multiple-bucket tests in check_host_limits.py.

SMB signature detection works independently of TCP ports. A NetBIOS
session exchange before the signature uses the configured port probes.
The distributed YAML sets 139 and 445. An absent port list defaults to
445. A pending compound read can outlive its close request. SMB1 read
and write handles close in opposite halves of the exchange. The parser
shares named-pipe service recognition with the original Rust SMB module
and associates continuation reads with the pipe handle. RPC payloads
exclude each fragment's fixed headers and respect smb.dcerpc.max-stub-size
within the per-pipe memory budget. A passive ACK can complete and log
a call before the server next sends a packet. Retain the completed call
and its memory charge for that direction's stub inspection.

Run check_smb_transactions.py for comparative replays. Normalize generated
flow IDs to the connection tuple, directional application classifications,
start and end times and packet counts. Compare event multiplicity and all
transaction IDs, including the link to file and anomaly records. Independent
record flush order may vary. Two default expiry runs validate the timer
against its flow and exclude the manager timestamp and packet cursor only
on synthetic timeout records. Replays with the TCP timeout set to one day
compare both fields exactly. The existing SMB comparator also reads stored
object bytes and checks their digests.

SMB event conditions on one rule all refer to the same transaction.
Repeated SMB1 negotiations update the live negotiation even if the
multiplex ID changes. SMB2 READ requests that exceed a size limit leave
no offset entry. A later response is checked against the limit before
offset lookup. A state event belongs to the newest live transaction
and can reach inspection on a later update or in the peer direction.
File details accompany the alert only in the transfer direction.

check_smb_events.py exercises duplicate negotiations in 40 flows and
eight read/write limit combinations on three SV captures. Compare
complete records, including per-flow order and file and transaction
associations, and the same counters as check_application_records.py.
Use one-day idle timeouts for the focused runs. Background ICMP traffic
in the SMB2 capture can otherwise expire during replay.

### Flow scheduling, packet candidates and EVE allocation

On the usual path a flow with sufficient spare capacity needs only the
lookup in track_filtered. The admission path still checks exact costs
when a full record may exceed the limit. The full-flow deadline tree
holds one lower bound per tuple. A later expiry can wait until the old
deadline reaches the head. Shorter deadlines move immediately. A sweep
restores the true minimum before merging with compact UDP entries. In
emergency mode the index always uses actual deadlines for eviction.

Automatic prefiltering can index TTL, TCP flags and ICMP type and code
with up to 4 MiB of candidate masks. Keep original signature order and
run full checks on survivors. check_settings.py compares the optimized
path with --qa-skip-prefilter. EVE maps reserve room for common fields
and retain insertion order even with cargo build -p suricata. HTTP file
loggers select X-Forwarded-For settings for EVE and stored file metadata
independently. check_file_xff.py compares both consumers.

### EVE association and delivery

Run `python3 -B engine/audit_variation.py C_SURVEY RUST_SURVEY --out report.json`
to retain the strict audit and classify potential run variation. In a
second pass over flagged cases, it removes the specific absolute survey
directory up to and including `tests/` in pcap_filename, sorts the IKE
payload type list (a set in the parser, duplicates retained in the audit)
and compares the timezone of valid microsecond log timestamps on flow,
netflow, engine and stream timeout records. In engine messages it
also identifies the exact temporary run directory in catalog open
diagnostics and the elapsed runtime reported to millisecond precision.
For a startup message it projects out the build stamp only if it matches
that survey's version banner and the short hash agrees with its source
revision in versions.txt. The public version and running mode still have
to match. It keeps the path below that directory, error text, ordinary packet
timestamps, start/end, packet numbers and all other fields. Use two C
surveys as a control and compare specific fields and associations before
attributing any difference to scheduling.

The public `flow_id` uses three low bits of the start second, 16 low
bits of the start microsecond and a process-seeded 32-bit tuple hash.
Addresses and ports are sorted independently. Tracking settings select
the VLAN, device and encapsulation inputs. EVE, Lua, DNS, observer and
FTP parent records use this ID. Session tags, the threshold table, PCAP
storage and FTP expectation cleanup keep the distinct internal handle.
A public ID may repeat, including after eight seconds at the same
microsecond for the same tuple.

The EVE writer buffers serialized lines per worker and destination.
On reaching 4,096 pending lines or 1 MiB it releases that group. An
oversized line is written directly after flushing earlier records.
Packet rules precede transaction logging. When a packet lookup encounters
an expired tuple, the old flow is detached immediately and processed
after that packet's loggers. At shutdown the engine delivers pending
TCP work before ordinary recycling. Full entries of the same protocol
drain newest first within each phase. Compact UDP records expand on demand. A frame logger registered before
alerts delivers frames first. HTTP pipelines, SMB compound records and
NFS replies retain transaction order. A stream-end delivery can be a
separate packet in each direction. At shutdown the EVE timestamp comes
from the replay clock. The start and end fields retain the flow's own
packet times.

Run both audit scripts on staged surveys. The complete record audit
compares normalized ID relationships, contents and ordering separately.
It includes parent references in its labels and compares parent edges.
It reports separate categories for order changes among IDs mentioned
by child records and IDs with multiple flow summaries. Neither case is
discarded. A grouping difference takes precedence over an ordering
difference when record contents match. For content differences inspect
the field list, then rerun with the same defaults and in single mode to
distinguish scheduling effects. Do not replace the normal run with a
single-mode result.

### Flow maintenance and offline input

During live capture, detect.delayed-detect starts the signature loader
after capture readiness. Rule compilation and publication use the same
boundary as reload. Packets received before publication can pass without
signature inspection. An offline replay, analysis or configuration check
does its initial rule load synchronously.

flow.managers and flow.recyclers each default to one thread. The valid
range is 1 through 1,024. Capture startup checks the values. The FM threads
select batches of up to 256 expired entries from the full and compact
indexes during pressure or a global sweep. In file replay they select
the occupied rows in the scheduled fraction of the hash. Each manager
has its own cursor. The worker checks both indexes in row order and
retains ownership of streams and parser data. In single mode the first
scan is spread over up to 64 packets, or 1,024 for a table of compact
datagrams. After startup the polling intervals are 256 and 1,024 packets
respectively, limited by max-pending-packets. The walk accelerates under
pressure and finishes outstanding startup work at EOF.
During continuous replay, single mode can enter an idle directory
before processing a full packet batch. Finish any initial work and
run a due manager pass on the latest packet clock then. Repeated
polls without a new packet timestamp cannot advance the clock.
After a wait, sample the clock after processing the first packet so
the manager sees the refreshed deadline. A short file may span several
capture seconds before the next idle poll. Each non-empty row remembers
the earliest deadline in whole seconds from its previous check.
Extending a deadline leaves the scheduled check in place. New entries
and state changes force a fresh check. Release still uses the full
deadline. A normal work unit counts a complete pass when its final
cursor is below the initial one. A one-row table never meets this
condition. Emergency scans always count a pass.
check_flow_maintenance.py compares the records published before
shutdown across seven files including two at the same time. The
single-mode check also requires the same retirement clocks when the
last four packets arrive in two files instead of four.

In offline AutoFP the receive thread retains the first packet time.
It contributes to the minimum, even with just one worker, until the
newest active packet is more than five seconds ahead. A rewind can
bring the receiver back into the minimum. Zero timestamps are unset.
The dispatcher sends the clock to each queue at
capture-second changes. It polls the manager on the first update in
each file, then after one packet pool (max-pending-packets), capped
at four queue rotations (1,024 packets). The final clock always
polls. Each poll shares one memory pressure sample across the workers,
including the preallocated flow table at startup. Managers run one work
unit per due poll even after a large jump in packet time.
Other rows remain eligible for packet lookup or a later manager pass.
Live clock updates continue to sweep deadlines directly. The reference polls on a wall-clock timer. Even with --no-random, a
different poll can change the timeout reason or the packet logging a flow.

During shutdown the worker handles pending TCP inspections first.
A closed TCP connection can still need one or two timeout packets for
an outstanding stream or an incomplete transaction. Reset payload alone
does not count as an uninspected application segment. A file released
at TCP shutdown may still lack a protocol CLOSE. check_tcp_counters.py
exercises this distinction with detection disabled and compares parser
counts, worker injections and recycler totals. In this mode a completed
HTTP/2 stream or NFS READ can be released on the ACK when neither file
logging nor storage needs it. An outstanding NFS request keeps its RPC
association and gets a new transaction ID on delivery of the response.
When detection is active a completed READ can still need request
inspection. check_tcp_counters.py checks both directions across the
NFS catalog with logging, detection and simulated inline mode varied
independently.

The passive stream starts at the negotiated sequence even when the
first data seen after the handshake follows a hole. An ACK confirms
missing bytes. A reset in a lossy stream can close the session even
when unseen data preceded it. A pending raw rule can still force
another inspection at shutdown. In inline mode the parser receives
the sending stream immediately. After an ACK confirms a hole, the
parser can consume the next contiguous run through its last captured
byte. IMAP cleanup checks the signature group in each direction
before retiring completed commands. A rejected MQTT delivery retains
the anomaly for the logger and stops both streams. The SMB file
tracker continues a split file transfer for the remaining declared
file length, including when the enclosing frame advertises more.

For connections left in the hash the worker prepares owned flow and
netflow records. FR threads serialize and deliver those records over
bounded queues. Stream storage and parser state stay on the worker.
Borrowed plugins run synchronously. At shutdown each group of up to 25
flows goes to one recycler, including flows without an enabled logger.
A final partial group drains before the final statistics. During capture
an expired flow goes to its recycler immediately. The counters writer,
packet workers and recyclers can own different numbered EVE files.
Associate records by flow ID and tuple.

The maximum recycler queue depth includes staged flows and previously
submitted work still waiting on that thread. The average samples the
published backlog at each submission and counts each new flow once.
C samples when extracting a list, including idle polls, and can append
more than 25 entries at a hash row boundary. Scheduling and queue bounds
affect both metrics. Compare the recycled totals and per-thread sums
separately. check_stats.py tests 1, 2, 24, 25, 26, 50 and 51 flows.

A regular capture must contain an accepted packet to initialize its
reader. The BPF path retains the first matching frame until delivery.
With an empty result AutoFP reports zero packets and single mode returns
an error. Both log the failed timestamp lookup. A directory skips that
entry and proceeds to the next. Explicit delete-when-done settings apply
to a valid but empty capture, including one filtered down to zero packets.
Finalization checks the file identity and last modification time. Single
mode gives shutdown timeout events the last capture number. Protocol
switches and idle timeouts have different packet sources.

### HTTP memory and range accounting

The default app-layer.protocols.http.memcap is unlimited. The Rust HTP
adapter charges logical reservations in Suricata's units for connection
state, transaction data, raw headers, body chunks and file buffers. A
refused connection and a refused transaction have distinct application
error counters. The limit excludes libhtp's parser allocations, Rust
allocator overhead and frame capture. Body pruning and file storage
can retain different amounts at intermediate delivery points.
An HTTP 101 or CONNECT handoff retires HTTP/1 without a synthetic
end of stream. During CONNECT, keep the retiring parser charged through
the first delivery to the protocol inside the tunnel. A response with
no filename or request path can use the body buffer without opening a
file. A transaction started by a failed delivery can be visible in the
flow summary even though the application counter only includes earlier
deliveries. The HTTP range comparison checks HTTP/2, WebSocket and
CONNECT at 20 memory limits in both passive and inline modes.

Only an admitted inspection chunk consumes body depth. The memory
budget includes chunks delivered after a response gap even when the
inspection buffer must stop at the gap. At timeout a peer ACK reaching
into the hole releases the following run. A queued segment by itself
leaves the file truncated at the last contiguous byte.

A file can still accept the write when inspection runs out of memory.
With file logging enabled, a failed ordinary open leaves the transaction
outstanding because the logger cannot report that file. A range charges
an open only when it succeeds. A refused file
stream is unavailable for inspection and storage. An append error after
opening preserves the attempted length for the ERROR file record. PUT
and POST can start a new file after a failed open. Ranged downloads
register the file once its first append succeeds. If the separate range
stream cannot open, the file stays open until stream cleanup.

The byterange subtree under the same HTTP configuration accepts
hash-size, prealloc, memcap and timeout. The defaults are 256 rows,
1,000 entries, 100 MiB and 60 seconds. Delayed ranges reserve their
declared span but advance the prefix only by retained bytes. HTTP/1
accounts for an active range during delivery, before validating the
decoded length at completion. In-order writes grow in pages and retry
with the minimum page count under pressure. Range expiry runs on
further deliveries using capture timestamps. Background cleanup in
the reference may occur at different times. EVE http.memcap counts
refusals. http.byterange.memcap reports the configured table size in
bytes. Both memuse counters describe current charged bytes.

### Parser delivery and IPS comparisons

check_tcp_counters.py runs real SV inputs in passive mode and with
--simulate-ips. An unrecognized prefix can leave one direction pending
while the other direction identifies the protocol. An ACK reaching
a hole can report a gap more than once until the parser advances.
The HTTP transaction count includes a request delivered before the
response that triggered detection. A rejected retransmission cannot
fill the hole. CONNECT restarts probing inside the tunnel.

For a larger comparison run replay_corpus.py on the completed reference
survey twice, adding --simulate-ips for the second run. The profile
disables detection to isolate protocol handling, stream errors and
exception policies. The paired SV tests exercise the rule sets.
Use audit_counters.py with repeated --require options for decoder,
app_layer, tcp.reassembly_gap and ips. Keep the complete JSON reports
and audit_flow_files.py results to review the other differences.

### Alert accounting, file-store and early packet rules

Run check_decisions.py with the reference and Rust binaries. It uses
the local SV inputs and rules in single-worker mode. It checks the
sequence of alert, drop and anomaly events and final IPS, firewall,
local bypass and alert counters. A silent pass can count in detect.alert
without producing an alert record. A noalert rule can add to
detect.alerts_suppressed, including when it sets variables. A threshold
and a noalert action on the same match count only once.

Ordinary `pre_flow` rules run before flow admission. `pre_stream`
rules run after admission and before TCP updates. A host or IP-pair
bit uses the wire addresses in both tables. Flow variables require
a tracked flow. The normal inspection pass can see bit changes and
inspect the same rule again. TCP content alone selects stream inspection.
A packet condition such as `dsize` keeps content in packet inspection.
The last queued alert determines a pass verdict, including a silent
pass. A suppressed drop can still identify the matching rule on a
packet already blocked by the flow. The separate firewall tables use
their own policies. Script and bypass combinations at early hooks
remain outside this comparison.

File-store validates the version and max-open-files at startup. Version
1 is obsolete. Version 2 initializes the storage root, tmp and 256 hash
directories before replay. In Rust each writer publishes a complete
buffer. The retained descriptor budget is shared by workers. With a
zero limit or a busy budget, the writer closes the descriptor immediately
after writing. The latter case counts against open_files_max_hit.
The C writer can retain a descriptor between chunks, so concurrent
transfers can give different occupancy and limit-hit counts. Use
check_store.py on the paired store directories for the objects, SHA-256
paths, metadata, error and final open file counters.

### TCP and application replay profiles

check_tcp_counters.py takes a reference executable and a Rust executable.
It checks TCP and stream counters in passive and simulated IPS runs,
including retransmissions, overlap, gaps, urgent data, connection
teardown and reassembly after a protocol switch. It also compares the
ordered detect/log packets and the number of timeout packets and
transactions. Allocator and pool fields are reported separately by
audit_counters.py.

The protocol-change cases also compare the logged PCAP byte for byte.
A midstream pickup can change the parser direction. Synthetic detect/log
packets retain the original addresses and ports, with sequence numbers
from the oriented streams. When an inline flush precedes the first wire
log, the test resolves its flow ID at the end of the capture. A TCP
decode that stops at the IP header has no session or direction.

The urgent policy check crosses auto, yes and no for stream.inline with
both run modes. Inline reassembly rejects urgent packets under policy
drop before updating TCP state. Only IPS blocks the packet on the wire.
The application reports a hole after the peer acknowledges missing
bytes and the next run arrives. The detailed logger keeps a bounded
list of segment ends until pruning, even when the parser consumed the
data earlier. The test preserves flow relationships and compares all
stream fields except the validated allocation capacity.

Use replay_corpus.py with --applications to exercise the application
loggers, anomalies and file records. The generated configuration also
enables the DNP3, ENIP and Modbus probes. The two modes use the same
capture manifest. Supply --simulate-ips to repeat in inline mode.
Use audit_records.py and audit_counters.py on the result directory.
The default threaded profile writes separate EVE files for each worker
and uses audit_flow_files.py. The two profiles have different output
and file inspection settings. Always compare runs of the same profile.

To isolate ordinary flow expiry, repeat both application runs with
`--hold-flows`. This sets the normal TCP, UDP, ICMP and default flow
timeouts to 40 years, longer than the spans of the current captures.
It leaves emergency timeouts, forced evictions and fragment expiry
unchanged. The profile records the extra option. Keep the original
runs alongside this control when assessing compatibility.

### Application delivery checks

Run check_application_records.py with the reference binary followed by
the Rust binary. It loads the same application profile in single mode on
each engine and repeats the comparison under --simulate-ips. The focused
check sets one-day TCP and UDP idle timeouts so that a background sweep
does not change the packet index for transactions pending at shutdown.
When only flow records differ it also checks them without the outer
timestamp and the timeout versus shutdown distinction. The test compares
flow start, end, state, packet counts and transaction relationships. All
application payloads, wire timestamps and packet numbers are retained.
The full --applications sweep uses the default timeouts and no such
projection.

check_http_gaps.py uses the same two HTTP sticky-buffer captures with
HTTP and file logging independently enabled or disabled. It compares
both TCP modes with detection disabled, bidirectional event rules and
each direction alone. A gap can still match a rule after the HTTP
logger has advanced past an unmatched response. A pending response file
can also keep the anomaly logger on that transaction. The check retains
packet numbers, per-flow order, inspection directions and final worker
counters, including the other protocols in each capture.

File tracking begins as soon as the parser creates an NFS or SMB file,
even if out-of-order data has not supplied its first byte. A zero-length
truncated file can therefore have an EVE record. MIME line endings are
processed per delivery at a split quoted-printable soft break. HTTP
truncation at a depth boundary depends on whether another body callback
arrived. File, anomaly and protocol output is interleaved by transaction
on a pipelined packet.

check_tcp_counters.py also compares the final stream directions and
worker counters with an active rule set and with detection disabled.
On a closed TLS flow a pending logger can require both directions.
Otherwise inspection of the closing packet can retire one direction,
and an unacknowledged segment or outstanding parser work still requires
a final pass. Keep both profiles when changing these decisions.

### Packet scope during protocol transitions

A bare protocol header participates in packet detection on the wire
and on eligible stream ends. The implicit scope of pass and drop depends
on the predicates. Reputation, packet and state predicates can narrow
that scope. When SSH switches to encrypted traffic, both detect/log
packets run before detection on the triggering wire packet. The next
wire packet retains its decoder length with payload inspection disabled.
Use check_protocol_actions.py alongside check_protocol_packets.py for
the scope, order and guessed transaction checks. NFS cleanup at EOF also
depends on inspection progress and which loggers consume transactions.

### Application actions and frame delivery

Run check_application_actions.py and check_frames.py with the reference
binary followed by the Rust binary. The first checks rule combinations,
alert and drop attribution, packet or flow scope and decision counters.
The second compares frame contents, IDs and ordering with independent
wire and reassembly boundaries. Parsers without a named frame list
can still expose a TCP stream, including RDP, Modbus, POP3, DNP3,
PostgreSQL and both FTP channels. The stream is implicit and does
not add entries to --list-app-layer-frames. Use a TCP header for
frame:dnp3.stream. In SMB, the 259 frame slots include the stream.
The parser can wait for more input after looking at the NBSS header.
Partial file records use the same IDs as they grow. Passive inspection
advances through acknowledged windows. Inline inspection retains 2,500
bytes of overlap. A logged prefix can still match an end anchor later.
The SMTP DATA frame starts at the command even if the server refuses it.
The body reader closes a data frame at the terminating line. When the
MIME header reader handles that line, the frame retains an unknown
length. Keep frame preview, parser progress and detection state separate.
When a raw rule also inspects the stream, retain the prefix needed by
both inspectors. An open attachment extends the raw inspection depth
until file inspection advances. The MIME tracker counts decoded bytes,
including padding in split base64 units. The new depth applies after
the current frame pass.

In check_frames.py, size_frames checks bsize with and without a content
test on the registered selectors. Use the qualified nfs.nfs.pdu and
nfs.nfs.status spellings when the frame name itself starts with nfs.
smtp_frames also checks file.data and raw stream rules, both orders of
combined frame rules, packet-alert-max, and passive and inline delivery
with frame logging enabled and disabled.

For compatible application headers, the selector names the parser
that enables the frame and nominates literal patterns. A scalar test
such as bsize can also inspect an already enabled frame with the same
numeric type on a compatible flow. This includes DCE/RPC on SMB and
DNS on DoH2. Logging frames can enable those additional buffers.
The related_frames comparison exercises both settings and both
inspection modes. A 101 upgrade inspects each retiring HTTP direction
before switching parsers. The alert preview uses the acknowledged
bytes even when inline inspection has reached the receive edge.

### Linux signal diagnostics

The standalone binary enables `logging.stacktrace-on-signal` by default
when built with libunwind. Set it to `no` to keep the existing fatal
signal dispositions. The guard spans the worker lifetime. Embedded
sessions leave handlers to the host. A trace for SIGABRT or SIGSEGV
uses standard error directly, with a maximum of 4,096 bytes including
the newline. Configure the service to retain standard error if needed.
Normal logger filtering, file rotation and JSON formatting do not run
in a signal handler. On Linux with libunwind, check_engine_logging.py
compares caught signals on active directory replays using procfs. It
tests the default, both YAML values and both command-line overrides.
It never raises a fatal signal. The static client flags from libsuricata-config
include `-lunwind` when enabled.

### Installed Unix queue and inspection groups

The queue starts its maintenance workers before applying the installed
process limit. Each job gets fresh flow tables, file counters, pool state
and clocks. A failed job also drains its maintenance work. Reload reads
the rule filenames from YAML, so change the default rule path to exercise
an installed configuration in a scratch directory.

At TCP shutdown the selected direction and signature group determine
whether a transaction needs another inspection. A packet associated with
a TCP flow can itself have a different transport protocol. Only TCP
packets carry the flags used by rejected segment inspection. The capture
reader publishes its automatic checksum decision at packet 1,000 before
the packet reaches a flow worker.

TLS field literals select possible signatures across all field instances.
The original rule rank and the full matcher still determine evaluation
order and results. Raw payload, fingerprint and frame scopes are tracked
separately. Compare with the scalar path when extending field selection.

### Large ET Open replay

From the source root, use the pinned release reference and local captures.
For example, this checks the first 250,000 packets of each recording.

```sh
python3 -B engine/bench_etopen.py target/reference-release-1699232e2e/src/suricata \
    target/debug/suricata --repeat 3 --packets 250000 first.pcap second.pcap
```

GNU time reports per-process peak RSS in KiB and CPU seconds on Linux.
The timer includes startup, rule loading, replay, output and shutdown.
Capture conversion and EVE comparison are outside the timed interval.
The packet limit uses editcap. Omit it for a full file. Use --inline
for offline IPS simulation. Each JSON output line covers one capture,
in argument order. Trials alternate which binary runs first. Use an
otherwise idle host for comparisons. Keep operator captures outside the
source tree. A temporary directory under target holds each sample and
its logs and is removed at the end of the comparison.

The checker reuses check_etopen.py. It requires equal packet, byte and
rule counts, IPS counters, packet alert order and full alert fields,
including relationships between generated IDs. Timeout alerts are grouped
by flow and retain order within that flow. Timestamp and capture position
of those alerts are checked separately. The script reports changed
coordinates even when the alerts agree. Zero-alert inputs still require
stats from both builds.

HTTP response filenames follow the HTTP/1 Content-Disposition parser.
A final semicolon can be part of the reported name. The parser uses
the first literal filename parameter and otherwise falls back to the URI
path. At EOF a file cut off by data queued beyond an unconfirmed hole is
truncated. The transaction can complete without a gap event on the file.

The HTTP/1 body index shares the scalar window start and depth, the SWF
cache, multipart instances and complete ranged files. It leaves earlier
hooks and paired selectors to normal dispatch. The raw TCP matcher
consumes newly eligible bytes on HTTP body triggers. A partial HTTP
frame inspection does not advance that cursor. DNS uses separate views
for the PDU and inline history. Field indexes share one text transform
on the same buffer. Dynamic and chained transforms stay scalar.

### Shared transport searches and HTTP overlap

In automatic mode an index with two-byte probes and at least 1,024
rules in a tenant can also build separate TCP searches in each
direction, and one for UDP. TCP uses the union of all applicable
port groups in that direction. Packet inspection after a stream
delivery has a different set of eligible ranks than the stream.
Both use the union of passive and inline ranks, then apply the exact
mode and port masks. Full-context configurations keep the per-port
indexes. The scalar matcher still checks every surviving predicate.

HTTP/1 can reuse the last body search on a connection. Only unchanged,
contiguous prefixes of at least 4 KiB qualify. An overlapping window
searches again from one byte less than the longest literal before the
end of the previous search. Keep up to 64 nonempty words of candidate
bits before intersection with the header results. Extra candidates
from earlier bytes are checked over the actual window. Moving by a
window width, changing transaction or direction, or reloading the rule
group starts a fresh search. Multipart, transformed, ranged, selected
file and SWF inspection use independent searches. An event or trailer
can reopen header inspection.

The ET Open benchmark compares packet-linked EVE records incrementally
after each timed pair. It checks record order, fields and flow links,
including workloads without alerts. The timer alert comparison still
runs separately. The private replay and output directories are removed
at the end of each run.

### Directional work at TCP shutdown

Run `engine/check_application_shutdown.py` with the C and Rust binaries.
It holds longer flows until shutdown, compares packet, application,
inspection and worker counters in passive and simulated IPS modes, and
varies frame logging and directional TCP signature groups. It also
repeats selected cases with HTTP/1, HTTP/2, FTP, SMB and DCE/RPC
transaction logging enabled. A separate profile registers the file
logger without those protocol loggers. On inline shutdown a bare ACK
can finish a transfer without starting inspection on the peer. Only
a registered transaction logger can advance the shared log cursor.

An ACK can complete a transaction on the opposite stream without
inspecting that side. This includes DCE/RPC one-way requests and SMB
replies. An unanswered request can have a completed inspection cursor
while the reply still waits for EOF. A shared transaction logger can
keep both directions active. Deciding this before the worker drains
the flow preserves both its dispatch and its timeout packet count.

### Raw TCP inspection and application transitions

Run `engine/check_stream_boundaries.py` and `engine/check_stream_actions.py`
with the C release and Rust executable as their two arguments. The first
compares stream-only alerts, mixed packet and stream signatures, and the
same size predicate without a raw stream group. The second checks both
implicit and explicit stream rules with a matching companion rule or
an independent packet rule, including pass, drop, suppression, rate
overrides and packet scope. It includes raw FTP, FTP data, SMTP, SMB,
SSH, TLS, HTTP/1 and HTTP/2 payloads as well as packet size tests.
HTTP uses both generic and version-specific headers. Repeat all
application cases with transaction guessing enabled and limits of one
and four. Packet rules hidden by a pass can still spend a transaction
metadata slot. FTP keeps the last reply until packet logging completes. A bare ACK
in inline mode can see an HTTP/2 connection frame without advancing
the inspection cursor past that frame. A guessed alert can include a
file on the packet that logged it. An FTP expectation alone does not
authorize a match. In passive mode a later
ACK can be the first packet to establish the application protocol.
Both scripts run passive and simulated IPS replays.

Run `engine/check_payload_state.py` to check state shared by several
packet or stream signatures. An IP-only host bit check runs before
a payload signature changes that bit. A pass can hide a matching
signature's alert while a later signature still sees its flowbit.
A generic UDP payload match can name the packet's transaction when
guessing is enabled. An IP-only rule does not take a metadata slot.

Run `engine/check_protocol_payloads.py` with the same two arguments.
It checks 26 application fixtures with stream and packet content,
rate overrides, packet and flow actions, and a companion rule. The
comparison includes ordered EVE alerts, drops, transaction ownership
and detection and IPS counters. Repeat with transaction guessing on
and limits of 0, 1 and 4. The limit follows the transaction. A silent
match can consume a metadata slot without displacing a visible alert
from the packet queue. A drop record uses the slot of the rule which
selected the verdict.

ACKs advance the opposite stream in passive mode. Parsers notify raw
inspection after a complete message, subject to protocol-specific rules
for partial records, frame type and upgrades. A protocol transition can
emit a synthetic packet per direction before wire detection. Each has
its own alert budget, signature order and verdict. The packet payload
mask can still admit a wire length test when a stream group supplies
data after application inspection stops. Payload searches stay disabled
on those packets. See stream.rs, driver.rs and rules.rs.

### Deterministic flow and logger comparisons

A flow has a full internal key and a separate public identifier.
The low 32 bits of the identifier use the flow hash. The input uses
native word order, sorts the two addresses and the two ports separately,
and includes the tracked VLANs, device, tunnel and recursion level.
ESP uses its SPI. ICMPv4 types and IDs can distinguish live entries
in the same row. With --no-random the flow seed is zero. Otherwise the
policy chooses one seed for the worker set. The upper 19 bits use the
original capture seconds and microseconds, before timestamp carry.
IDs can wrap and are never a unique key for a connection.

The packet worker walks its row from the newest entry up to the first
live match. It detaches expired entries along that path, including
unrelated ones. A worker services up to two queued expirations per
packet. Pending work at shutdown is drained before the remaining rows.
The time index continues to drive the background sweep. When threaded
EVE is configured, the dispatcher opens worker files in queue order
before releasing the workers. Startup scheduling cannot reassign the
first file to another worker.
On replay_corpus.py threaded profiles with no_random recorded, the flow
file audit compares the actual flow and parent IDs in addition to their
relationships. Old profiles and independently seeded surveys still
compare relationships. A different default YAML fingerprint invalidates
a paired survey. Use the same --config on both survey.py invocations.

Packet logger order is taken from the EVE types list even when the
stream trace is off. A tagged packet follows the final alert in that
logger even when other packet loggers are enabled. A pending firewall hook requires a packet flush
even if a bypass suppresses all subsequent threat alerts. The DNS
version environment variable SURICATA_EVE_DNS_VERSION applies only to
an options mapping, including an empty mapping. An explicit version
takes precedence. A scalar DNS type uses the default format.
Use `requests` and `responses` to select directions. Either omitted
setting defaults to enabled. Only a true scalar enables an explicit
setting. The `types` sequence selects questions. An empty sequence
suppresses standalone DNS logs. Keep the entire answer chain for an
enabled question. Version 2 stops at the first excluded question and
version 3 checks each question independently. The `formats` list selects
detailed or grouped answers. An invalid or empty list without any
recognized format logs warnings and enables both.

For DoH2, preserve the HTTP metadata and DNS event type if a filter
excludes the nested DNS object. The connection and stream loggers
both validate the settings. Alert metadata has its own detailed format
and can include a header without a question. `check_dns_logging.py`
compares full records, transaction order and registration diagnostics.

### Packet and payload fields on frame alerts

Use check_frames.py with both the reference and Rust binary. The size
catalog and the HTTP/1 and SMTP packet variants request packet, payload,
payload-length and payload-printable on EVE alerts. The packet is the
trigger, including a possible stream timeout or protocol change. TCP
stream data can come from earlier packets. Reassembly keeps acknowledged
regions, marks holes and falls back to the packet payload when no stream
data is available. Each writer applies its own output limit.

The frame logger opens a stream even when the rule selects only a
message. A rule on its own can release completed messages immediately.
For open frames the normal window is 2,500 bytes. Partial TLS records,
SMB file transfers, SMTP files and raw inspection can advance on
different deliveries. Frame registration uses the protocol active at
the start of the frame, including a DoH switch inside an HTTP/2 delivery.
Keep the flow timeout packet representation used by EVE separate from
the valid IPv6 packet passed to the decoder and library clients.

### TCP application buffers under pressure

The session owns one segment reservation per stored span regardless of
how many consumers inspect its payload. An ACK can release only data
the session retained. The primary allocation advances with the cursor.
Separate regions behind large gaps have their own page and header
charges. A refused expansion preserves the old reservation. A subsequent
drop returns segment descriptors even when the buffers remain charged
until session recycling.

TLS consumes complete records immediately. Each direction accumulates
at most one incomplete handshake using the received bytes and the
24-bit message length. With inline normalization and raw rules disabled,
the parser can borrow the normalization window at an aligned cursor.
The raw stream keeps the oldest unfinished record through ACKs. If
normalization ends first, the parser takes over outstanding data and
queued segments. An independent frame consumer keeps its own cursor.
SMTP can hold a partial MIME body line up to 64 KiB. The TCP stream
retains unresolved commands and possible multipart delimiters.

SMTP has file inspection on uploads. A bare file.magic with a
flow:to_client restriction is contradictory. An explicit
file.magic:to_client selector, like file.name and file.data on that
side, leaves only packet conditions. C accepts it and can alert on
reply packets regardless of the file literal. Rust warns about that
behavior at load time. Use the server direction to inspect the file.

check_segment_pool.py combines startup and descriptor tests with the
application replay profile. The main matrix covers the defaults, zero
preallocation, and six reassembly caps with zero preallocation. Each
setting exercises IDS and simulated IPS with detection disabled and
with an empty rules file. Smaller matrices cover additional transfers,
probes and cap boundaries. Compare event contents and relationships with
audit_records.py and the tcp, app_layer, ips and exception_policy counter
subtrees with audit_counters.py. To keep the last ACK and the shutdown
drain in the same trace, this check uses day-long TCP, UDP, ICMP and
default flow timeouts.

For a wider survey, save the directories printed by the two application
replays. Use the same original survey and unmodified input files.

```sh
python3 -B engine/replay_corpus.py "$survey" "$ref" "$rust" --applications
python3 -B engine/replay_corpus.py "$survey" "$ref" "$rust" --applications --simulate-ips
python3 -B engine/audit_windows.py "$passive" "$inline" "$ref" "$rust" --out target/windows.json
```

The last command checks both saved inventories, skips known empty inputs
and uses the union of captures with tcp.segment_from_pool on either build
and fewer than 20,000 reference decoder.pkts in the same profile. It
verifies input digests, sets only the TCP timeouts to a day and replays
both modes at 4, 8, 16, 32, 64, 128 and 256 KiB with zero preallocation.
The historical survey extends TCP timeouts to one day, retaining the
other protocol defaults. Some inputs contain clock jumps of decades.
Run an additional control with --hold-flows to set normal new, established,
closed and bypassed timeouts to 40 years on both engines. This separates
expiry and worker timing from allocation effects on those inputs. The
control uses the same record and counter comparison. Save its report
under a separate name and keep the results from the original profile.
Use --limit to change the exclusive packet bound, --cap to select a limit
in KiB and --index to select an input. The last two options may repeat.
Detection is disabled unless --empty-rules is supplied. Set TMPDIR for
temporary replay logs. The report preserves build digests, the selected
inventory, event counts, changed fields, counter values and replay errors.
The flow.wrk.flows_injected prefix includes its maximum. Values and
counts are ordered reference then Rust. Errors fail the run. Add --strict
to also fail on differences. Check the event comparison for individual
drop packets even when the aggregate verdict counters agree.

### HTTP CONNECT and packet transaction guesses

Run engine/check_connect.py with the release reference and the Rust
executable. The response packet and both detect/log directions can still
see the HTTP transaction before the next protocol is identified. With
guessing enabled the pending CONNECT parser lives on the packet cursor
until the transition ends. A successful response first delivered at EOF
needs the same rule dispatch. The packet count on a passive reset includes
the protocol flow even if no later segment receives its detection flag.

TLS packet EVE metadata follows the directional EOF delivery. A partial
record can live in the raw window when inline inspection shares bytes.
The timeout logger uses the parser's consumption as well as the window
before declaring a direction finished. A responder's partial record
header can already supply the version, ahead of the client's offer.

Run check_encryption_modes.py for packet, stream and disabled detection
comparisons. The stream trace batch compares ordered TCP packet and
session fields on twelve SSH and TLS captures in default, track-only,
full and bypass modes. It disables transaction logging and checksum
validation and keeps flows alive for one day.
The 72 CONNECT-stream profiles combine packet, frame, TLS and TCP
stream logging. Keep the tests with these loggers disabled individually
as well. Worker timeouts follow pending frames, transaction inspection
and raw progress independently. A dropped sparse stream reports the
contiguous prefix, even when its descriptors have been returned.

The TLS depth and CONNECT batches retain original checksums
and set the TCP, UDP, ICMP and default flow timeouts to one day. They
retain the normal EVE comparison, including flow ownership, packet
association, order within a flow and alert counts. The CONNECT, TLS and
SSH batches check segment allocations from the worker cache and the pool
separately, including the runs with frame logging. TLS depth
coverage also runs with frame logging and with stream and record rules,
individually and together. An inline segment at depth can trigger one
final inspection of the buffered record. A passive ACK on that packet
can parse peer records whose log waits for the next application update.
An unlogged open stream has no retained bytes after pruning. As in the
reference, its reported length is the unsigned difference between the
empty buffer edge and the stream offset. This field is metadata and
never determines how much data to allocate or inspect. Missing bytes
between acknowledged runs can appear as markers in the EVE preview.
These markers are never delivered to the parser. Parser errors alone
do not release unacknowledged bytes for logging.

The HTTP depth batches replay twelve short captures with original and
disabled checksum validation. They also compare disabled detection,
message frames, stream frames and both rule groups together. A second
HTTP connection inside CONNECT starts new directional probes even if
the application label stays the same. Depth can truncate the first
tunnel prefix before a new parser takes over. In that case the flow
retains the completed HTTP transaction.

Run check_smtp_windows.py for SMTP descriptor retention across ACKs,
parser errors, frames and STARTTLS. It replays both modes without
checksum validation and holds flows through shutdown so the result is
independent of capture duration. A separate profile enables the EVE
stream logger with all packets and disables transaction and frame
logging. This compares session state, both buffer windows, TCP events,
raw inspection requests and final delivery with each rule group.

On a protocol switch, the new probe gets a limit of 4,096 bytes in
each direction beyond the HTTP exchange. Passive detection advances
on the peer's ACK. If depth discards the first request, the response
can identify its direction without creating a request-first parser.
The pending HTTP exchange can still require synthetic packets through
shutdown. Count the parser and its completed transactions independently
from the final flow record.

### File type and digest selection

Enabled EVE files loggers and the active file store contribute forced
hashes and type detection. Lua file callbacks and simultaneous EVE sinks
observe the same tracked file. Type selection by rule also depends on
the transport, server port group, HTTP version and direction. Keep the
first successful classification when more bytes arrive. A rule that
only needs the type can inspect before a file.data window is ready.
The alert and the final file callback may run on different packets.

The HTTP file view shares the retained length, completion state and gap
information with Lua. HTTP/1 assembled ranges can share the closing
partial file's tracking ID. HTTP/2 uses distinct IDs. A truncated file
can have a storage SHA256 without a completed MD5 or SHA1. An SMB
inspection flush by itself does not signal a close. For UDP NFS the
default digest decision also depends on whether detection was disabled
or the first packet opened the file. An empty ruleset leaves detection
enabled. check_file_metadata.py compares two EVE sinks, Lua callbacks,
published sidecars and stored bytes on the same capture.

### File selection and multipart requests

Run check_file_selection.py with the same reference and native arguments
as check_file_metadata.py. The checker generates uploads spanning one or
more deliveries, distinct and repeated contents, and limits both inside
a part and between two parts. It compares the packet carrying each
alert, visible files, selected SIDs, both EVE sinks, Lua callbacks, the
stored bytes and sidecars. A second file opening can cause another
selection of a still-visible part. Keep each matching SID occurrence.
The enabled file store can also request a SHA256 digest for a completed
file that was never selected for publication.

In HTTP/1 a request body rule can run as soon as the configured limit is
reached. A file rule may have to wait for the next body callback to
close the truncated file. Completion on the same callback can still
produce a closed file with a shorter captured prefix. In HTTP/2 reaching
TCP depth publishes a pending truncated file on the current packet,
without advancing the transaction to END_STREAM.

### Application buffer lists and file progress

Each selected list has its own cursor, transforms and length checks.
A repeated selector on a multi-instance buffer may start a new list.
For example, two contents on one dns.query must both occur on one
name. Repeating dns.query lets each condition use a different question.
The same rule applies to MQTT topics and to separate file.data and
file.name lists. A size-only list still binds its tests to one record.
For a sliding window, bsize adds the retired prefix to the transformed
length. A leading byte_extract can read the original buffer before the
next operation starts on the transformed data with a new cursor.

For multipart requests, keep partial list progress under the transaction
and signature alongside the completed file cursor. The filename list
selected by the fast pattern runs first. Only a newly available window
can start another file data prefilter search. Dispose of the cursor
with the transaction. Preserve the shared file requirement for size and
hash tests and keep file publication independent of the inspection
window.

TLS buffer rules can alert once per direction. Suricata 9 registers
tls.random at initial progress and uses the opposite hello to decide
when the buffer exists. The slices require local hello progress or
an EOF on that side. An empty inline ACK alone cannot deliver an
update. A passive ACK may release peer data. Keep the recorded progress
of an inactive peer on timeout.

Run check_sticky_buffers.py and check_record_lists.py with the release
reference and native binary. The first covers cursor movement, negative
tests, relative PCRE, transforms, sizes, byte operations and growing
DNP3 fragments. It also exercises mixed packet and transaction tests.
A raw content paired with a selector uses data from the same direction.
On TCP, honor the ACK boundary or inline window, including the last
delivery at EOF. Raw DNS over TCP includes the length prefix. Generic
HTTP rules keep the raw tests when dispatched to HTTP/2. A CONNECT
request has a raw target even if HTP supplies no normalized URI.
When a paired HTTP/1 rule combines TCP content with a file or request
body, a parser flush can include bytes of an earlier transaction. A
completed non-multipart POST or PUT can retain the entire request stream
under the TCP depth and memory limits until the next partial request or
flow cleanup. This may increase memory use on busy persistent connections.
Ordinary raw rules continue to use the last inspection cursor.
During a WebSocket or h2c transition, distinguish an inline match on
the response packet from HTTP/1 alerts on the synthetic flush.

The second adds multi-question DNS, split multipart
uploads, fingerprint validation and 20 TLS captures. Both check flow
ownership, wire order and the complete alert sequence within each flow.
The separate record audit compares retirement reasons and clocks.

### Application state, hooks and shutdown

Transaction bits live with the parser transaction. An unset name cannot
satisfy an `xbits:isset,...,track tx` test. Evaluate all guards before
publishing writes. Readers keep their signature identity through later
updates to the same transaction. A later transaction starts with empty
state. Silent rules can establish state for another signature at the
same parser update. Detection order and alert output order can differ,
especially with several replies in one delivery.

The frame path has its own matching rules. The reference checks for
flow variables on a frame signature requiring them. That gate does not
compare each named packet variable. The regular transaction path checks
the named variables. Keep frame writes in ranked order, including silent
ones. Host state is shared through the same table as packet rules. An
expired host bit is removed by a read. A repeated set before removal
retains the original deadline. Host state must survive the rule and
tenant reload paths that retain this table.

TCP reassembly keeps a window for an open stream frame even when its
first 2,500 bytes have already been logged. A closed TCP session can
still require an EOF delivery. An inspection group on one side can
advance before a group on the other side. A parser waiting on an
incomplete message and a fully inspected transaction have different
cleanup requirements. See `rules/prefilter.rs`, `flow.rs`, and the
protocol-specific `unfinished` and `needs_eof` methods.

For HTTP, a response can select the parser after a method missed the
request patterns. The reference retries probes on the original tuple
when midstream detection is enabled, including connections with a full
handshake. Consult the configured ports. An unresolved request may reach
HTP after an unmatched response, or remain unparsed after the last EOF
delivery. A server reset can release buffered response data, whereas a
reset acknowledging a request without a response cannot. Keep frame
lengths bounded by the acknowledgment before reset. Separate the
request alert pass from the later response timeout pass.

### Control protocol detection and paired signatures

For FTP, the command that arms the TLS change is the case-insensitive
token `AUTH_TLS`. The two words `AUTH TLS` are parsed as AUTH plus data.
Only a successful 234 reply to the upgrade command changes the protocol.
Finish and log the FTP transaction before handing later bytes to the TLS
parser. Keep unacknowledged stream bytes available for the next delivery.
The two parsers have independent transaction numbering. A preliminary
reply can satisfy `ftp.reply_received:no` before a final reply arrives.

The FTP port probe is selected by `app-layer.protocols.ftp.detection-ports.dp`.
A port alone does not identify the protocol. A client command and a delayed
server banner can arrive in separate deliveries. FTP and SMTP share the
response probe window. Short replies at EOF and an unacknowledged peer
FIN can still need a final parser or detection pass.

Paired (`=>`) signatures inspect one parser transaction and use the
initiator's endpoints. Both request and response conditions are required.
They can be written in either order. FTP, IMAP and LDAP associate the
reply with its request. DNS and SIP keep separate message transactions.
SSH keeps both directions in one exchange. On QUIC, each record has its
own transaction. A paired test can inspect the current response through
both JA3 selectors. A matching request pattern from an earlier record
cannot select that response.

An HTTP transaction can match a stream condition on the request and
retain the result until the response. Look up the state by transaction
and rule, and also by stream for HTTP/2. A response fast pattern cannot
recover an already consumed request body or a retired request file.
A request streaming buffer excludes a response-only fast pattern.
For a bidirectional file list use an explicit selector such as
`file.data:to_client`. The `http.response_body` alias does not itself
give a paired signature a response-only list. Repeated filesize tests
use the first selected direction. A later file opening can invalidate
an earlier filesize result on the transaction. Run check_paired_http.py
to exercise the declaration, packet order and delivery checks.

Generic headers infer the parser from the rule options. For TLS and QUIC
preserve the original TCP or UDP signature group separately from the
parser that can supply the requested field. A shared fast pattern search
can admit a positive literal from another transport group when an active
rule searches the same buffer and transforms on this server port. With
`detect.sgh-mpm-context: full` the searches are independent. At flow
shutdown the original group determines which side still needs inspection.

Use check_ftp_upgrade.py, check_ftp_probes.py and check_paired_transactions.py
with the two binaries. They compare packet order and per-flow delivery,
including the final packets generated by the engine at shutdown.

### Protocol notification timing

In detection-only mode an identified UDP flow can have zero parsed
transactions. Report the probe result on ordinary packet alerts. A
TCP DNS or LLMNR probe can exist before the first acknowledgement
delivers its bytes. Do not expose that protocol early. A passive reset
can account for a TLS flow while the unacknowledged peer remains
unknown to directional rules. A WebSocket upgrade retains the HTTP
notification for the response. Each stream identifies WebSocket on
its own first delivery. Check these transitions with
`check_protocol_notifications.py`.

### One-sided TCP capture

Use `check_tcp_pickup.py` with a C reference binary and a Rust binary.
It runs the same captures with all four combinations of
`stream.midstream` and `stream.async-oneside` in IDS and simulated IPS.
It checks the shutdown counters, ordered packet-to-signature links
for nine `dsize` comparisons, protocol fields, directional
`app-layer-protocol` matches, HTTP fields, transaction IDs, packet
numbers and HTTP anomalies. Flow timeouts are extended through EOF
so that each worker still owns its sessions at shutdown.

Asynchronous pickup can follow a SYN/ACK even when midstream pickup
of an ordinary ACK is disabled. A one-sided stream acknowledges its
own contiguous bytes for segment retention. For passive detection,
the sender can identify a protocol without an ACK from its peer.
Packet alerts carry the protocol as soon as it is identified, and
the next packet in that direction receives the protocol notification.
A midstream start and the first segment after a picked-up SYN/ACK
wait for a further update. A returning peer resumes ordinary window
validation. In inline mode a completed request can be
logged before its response arrives. The later response cannot rewrite
the logged transaction or transfer its warnings to an empty slot.

### HTTP/1 storage and reassembly limits

An upload or download can cross the configured body limit during a
callback. The callback clips that chunk. The next callback truncates
the file if it is still open. A normal close in the same callback is
observable in filesize comparisons and fileinfo records.

Forcing storage alone uses the configured TCP and HTTP limits. A
matching storage rule switches the current message side to file
inspection depth. The file-store.stream-depth override takes effect
only when it exceeds stream.reassembly.depth. The default or zero
override leaves the TCP depth in effect. A zero TCP depth with a
positive store override can acquire a finite limit.

An engine session can retain more than one MiB of decoded data when
the HTTP budget admits it. The short parser view still exposes at most
64 KiB. With unlimited body, stream and memory settings, storage can
retain a complete entity in memory. These limits do not bound process
RSS. The standalone parser without a memory budget retains its one
MiB storage cap. See check_http_depth.py and check_http_ranges.py.

A matching rule switches inspection for the current side, including
decoded gzip data and multipart uploads. A flow selection can save
later files without attaching the original signature ID or switching
their body depth. The configured request limit still participates in
the decision to start inspection. The first response can reapply an
unlimited parser depth to TCP after a finite upload override.

An HTTP/1 response file and its alert body may expose different
bytes. Before the next callback a large uninspected response retains
one inspection window plus overlap in the alert log. The stored file
can include older bytes. check_http_depth.py compares both versions
of the alert body and checks the stored object independently.

Multipart requests enable the same pruning logic once the MIME parser
has consumed bytes. HTTP request body inspection in the active TCP
port group advances a separate cursor. The next callback applies the
configured overlap. File and URI predicates alone leave pruning to
the uninspected limit. Neither path truncates the file that the logger
can save. The two 12,000 and 81,000 byte parts in the zero-overlap
check remain visible in Rust. C logged only the first part with a
128-byte minimum and 512-byte chunks. The paired window cases and the
four separate Rust checks are in check_http_depth.py.

A single ACK can release several chunks to HTTP before detection.
The callback crossing the inspection limit can still select a longer
file depth. A following callback at that limit closes the file. A
filestore action on the same packet cannot reopen it. A transaction
selection can save a closed file on that packet. Flow selection applies
at the next parser update and retains the signature for the current
match. Force-filestore still acts independently of those selections.
See the bug-6617 and http-closed cases in check_regressions.py.

During multipart inspection Rust keeps one cursor per HTTP/1 connection
for the open file. Only offsets and MIME parser state survive across
callbacks. Revisit up to 259 bytes for CRLF, two dashes and a boundary
of up to 255 bytes. A partial header must be parsed again. A different
transaction, gap, file error or shortened prefix invalidates the cursor.
Keep fewer than 64 earlier parts and at most 64 KiB of filename bytes
in the saved state. If either bound is exceeded, parse the whole prefix.
These cache bounds never limit the number or size of files logged. They
do not cap the retained body. See bench_multipart.py for a comparison.
