# Rust release compatibility on Linux

**2026-12-30 · Development build.** The staged binary swap passes the
workloads below. Production replacement remains open. In particular,
the large UDP run needs review, some EVE records differ, and
some live deployments require additional capabilities.

## Compared installations

| Input | Value |
| --- | --- |
| Suricata 9 reference | `1699232e2e7565f30823dbc2964ce0639dc382a1` on `suricata/main` |
| Suricata-Verify | `4419875ec20d86ac1291ff84addab489aa38870a` on `verify/master` |
| Rust | Local `rust-rewrite/v1` on that Suricata revision. Keep the source archive with each build. |
| Host | Linux 7.3.9-arch1-1 x86_64, Intel Core i7-12700KF, GCC 16.2.1, rustc 1.100.1 for the C reference and rustc 1.101.0 for the current Cargo build |
| Reference build | `scripts/build.sh release --no-asan` in a separate checkout. No sanitizer result is implied. |
| Cargo build | Bare `cargo build`, default JA3 and JA4, optimization level 3, 16 codegen units, debug assertions, overflow checks and incremental compilation off |

Both build reports list NFQ, PCAP_SET_BUFF, AF_PACKET, HAVE_PACKET_FANOUT,
PCRE_JIT, HTTP2_DECOMPRESSION, HAVE_LUA, HAVE_JA3, HAVE_JA4, EBPF,
UNIX_SOCKET, MAGIC and RUST. The C build additionally lists LIBCAP_NG,
LIBNET1.1, HAVE_HTP_URI_NORMALIZE_HOOK, HAVE_NSS, HAVE_LIBJANSSON, TLS,
TLS_C11 and POPCNT64. These tokens include implementation details.
Consult the [feature inventory](feature-coverage.tsv) and
[native dependency audit](NATIVE.md) for runtime support. The Rust
Linux executable links libpcap, libpcre2-8, libunwind, libxdp, zlib and
system runtime libraries. It has no dependency on the old executable.

The local numbers in [the run history](ACCEPTANCE.md) identify source
snapshots of the development worktree. The first Git checkpoint
`39e7e7d661` records the v2338 baseline and the HTP feature declaration.
The clean distribution at `5e882fbdc3` (v4114) builds without the retired C engine,
configure and generated inputs. Root Cargo built `suricata`, `suricatactl`,
`suricatasc` and `libsuricata-config`. All 5,343 tests ran, including
4,548 engine tests, component and adapter tests, tools and doctests.
The inventory reconciled 2,834 C registrations and 142 moved Rust tests.
The source audit counted 198,706 Rust lines, 241 C and header lines and
57 C test lines, or 99.85% Rust. This count excludes dependencies.
See `target/clean4114.log`, `target/release4114.log` and `target/embed4114.log`
for the source distribution, installation, C, C++ and static client checks,
plugin registration, worker failure cleanup and tenant rollback.

## Reproduction

Run from the port root with the separate reference already built. Retain
the directories printed by each command. Set `source_dir` to the first
line printed by `check_build.sh`. Run in a fresh checkout under
`~/scratch` to keep generated files there. The paired checks create local test links
and need working Unix sockets and IPC.

```sh
export SURICATA_REFERENCE=target/reference-release-1699232e2e
ref=$PWD/$SURICATA_REFERENCE/src/suricata
TMPDIR=$(mktemp -d "$HOME/scratch/release.XXXXXXXX")
export TMPDIR TMP="$TMPDIR" TEMP="$TMPDIR"
sh engine/check_build.sh > "$TMPDIR/clean.log" || exit 1
source_dir=$(head -n 1 "$TMPDIR/clean.log")
build=$source_dir/source/target/debug
python3 -B engine/check_release.py "$build"
python3 -B -m unittest discover -s engine
engine/verify.sh --compare -j 7
```

Keep the working configuration from the reference installation for the
stock survey. This example uses the local SV validator and a private
temporary filesystem for tests with absolute paths. Run once for each
binary. The survey reports the disposition of each test.

```sh
validator=$(realpath ../../verify/master/eve-validator/target)
for exe in "$ref" "$build/suricata"; do
    absolute=$(mktemp -d "$TMPDIR/absolute.XXXXXXXX")
    bwrap --ro-bind / / --dev /dev --proc /proc --unshare-net --unshare-pid \
        --bind "$absolute" /tmp --bind "$TMPDIR" "$TMPDIR" \
        --bind "$PWD/target" "$PWD/target" \
        --bind "$validator" "$validator" --chdir "$PWD" \
        python3 -B engine/survey.py --strict --private-tmp -j 4 \
        --config "$SURICATA_REFERENCE/suricata.yaml" --binary "$exe"
done
```

## Results and comparison rules

- `target/paired3650.log` (`84500ce0b3`), `target/paired3620.log` (`a280f42989`), `target/paired3581.log` (`7088f26a8f`), `target/paired3523.log`
  (`d105c5e1e3`) and `target/paired3484.log`
  (`d218cb41ef`) passed 3,073 paired SV cases on each engine, including the 11 separate offline LIBNET checks. CLI
  checks inventoried 83 option forms and compared 789 option, prefix,
  repetition and early-report cases. They also checked broken pipes,
  conflicting options, configuration loading, ordered reports and invalid
  input exits. All 431 keyword definitions and 61 run-mode lines matched.
  At 354d3e85ef, `target/cli3734.log` checks both output streams and
  the status on 810 invocations. See [the output checks](README.md)
  for revision, source location and feature-specific text differences.
  At 540286f7bf the installation, magic database startup and reload
  checks passed. The C build stopped on a signal with a custom magic
  file and file storage. Only Rust checks that combination.
- The [fixed regression cases](CI.md#fixed-regression-cases) in
  `16f9c69116` caught the Teredo verdict regression in `ffaaa9e872`.
  All nine matched at `779d6e6e13`, including seven additional UDP cases
  outside the older suite. The wider DNS frame replay exposed a regression
  there even though all paired SV tests passed. The tenth case covers
  the missing failed direction field. All ten matched at `b53dd3a4ab`.
  Two more cases exercise passive flow drops before and after TCP
  processing. All twelve matched at `bee9e0fa6d`. The HTTP/2 limit
  test caught a missing DoH2 stream ID at `03cd5a977b`. The fix in
  `81e85d7498` added case 13. Two more cases at `4c255de8bf` cover NTP
  and SIP when other UDP parsers use the same port. The stock survey
  then caught a false DCE/RPC classification on a DNS reply. The fix
  in `6dadceaec8` added case 16. The bond test led to the seventeenth
  case for untracked fragment drops in `7b90d6cd44`. The eighteenth
  checks which 44 flows expire when the replay clock jumps. All 18
  matched at `256c59dbf0`. This revision also restored idle expiry
  for queued live workers, which the offline tests cannot cover.
  Five FTP cases in `d105c5e1e3` preserve transfer ownership across
  empty attempts and both orders of flow retirement. The SMB test at
  `dd21a486a9` preserves final frame alert order. Five more cover FTP
  stream delivery and parser selection. All 29 matched at `6f00e79ca4`.
  At `582727c8be` all 36 matched. The new cases cover FTP inspection
  budgets and DCE/RPC and TLS error policy. Six differed at
  `6f00e79ca4` and none of the earlier matches were lost.
  Five NFS cases added in `4fc90caf4d` distinguish `d380336343` from
  `336d1c5454`. All 41 passed with the original outcomes intact.
  Five TCP depth cases at `7088f26a8f` cover IMAP, POP3 and PostgreSQL.
  All 56 cases at `e0e2167c51` matched. Nine of ten new parser budget
  cases differ at `7088f26a8f`, with no lost matches in the other 47.
  Nine new cases cover defragmentation, forced retirement, FTP and
  MQTT. The transaction hooks exposed regressions in both FTP and
  MQTT after all paired SV tests passed. The repairs in `581740a025`
  and `425496d7f8` also passed the wider protocol checks. All 65
  fixed cases passed again at `02901030e5`. At `fa076a7434`, all 67
  passed with two additional flow rate cases. Both new cases failed
  on the previous binary. Five more cases check shared and private
  matcher settings in HTTP/1, HTTP/2, TLS and QUIC. They distinguish
  `d888bddb6f` from `341e5b90fe`. All 72 matched at `5063973283`.
  Subsequent checkpoints added EVE identity, common metadata switches,
  packet variables, rule ordering and alert-scoped captures. The last
  14 cases include two controls that already matched and 12 new fixes.
  All 86 matched at `d7a3e4b833`, including the original 72.
  Six HTTP timeout cases first matched at `0d4638b161`. That change
  also lost two previously matching HTTP labels outside the fixed
  cases. The stock audit and paired TCP comparison exposed this.
  Four server-only controls cover the correction in `9aa900a133`.
  Five one-sided protocol rule cases first matched at `cd879b0ea1`.
  All 101 matched on that build, including the previous 96.
  The SMTP and FTP comparisons in `3b45eb5614` preserved 157 earlier
  outcomes and added 24 cases. Fourteen of these differed at `2cac3fb592`.
  At `5bae74b489` all 205 matched, including 24 checks on action order
  and flow scope. Seventeen of those differed at `3b45eb5614`. The
  separate comparison checks 456 action order pairs across packet,
  frame, transaction and flow decisions.
  At 9b7e631d47 the 237 checks included tunnel configuration, IP-only
  inspection, GRE and ERSPAN packet records and inline drop direction.
  A separate transaction policy check caught a lost SMTP flow counter
  outside the original set. At 6e20472116 all 245 passed including
  that case. At b5901d12e9 all 250 passed including two additional
  differences in packet anomaly and acceptance reporting.
  The broader comparisons then exposed two regressions outside
  those cases. The fixes at d31423f747 and 08b6f9e076 preserved
  all earlier outcomes. The 270 checks at aa84ffe9c2 include the
  IMAP depth, GRE carrier and untracked IGMP cases. At af3d77fc68
  all 278 agreed, including eight IP and DNS frame checks. Related
  protocols and HTTP upgrades took the gate to 300 cases. At 483034956f
  all 330 passed, including proxy handoff, failed file opens and
  acknowledgement of gaps at timeout. The 396 cases at bc62ef4a3a
  also verify HTTP transaction cleanup and file inspection. Of those,
  344 matched at both 483034956f and bc62ef4a3a. All 52 changes were
  gains among the new cases. See
  [the acceptance log](ACCEPTANCE.md) for the checkpoints.
  Keep these results separate from newly added tests and from the
  variable stock survey.
  A reference PCAP run reused a timestamp while
  rotating files. Rust preserved all 1,600 packets. See the rotation
  comparison in [the history](ACCEPTANCE.md). The PCAP writer now
  retries plain and compressed opens. At `02901030e5` the comparison
  covered 130 option combinations and 54 filter dispatch cases.
  At limit zero C overwrote earlier packets on timestamp collisions.
  Rust kept them all, including the last packet saved in each C file.
- Unix EVE supports syslog and nullsink. The local syslog comparisons
  use a private /dev/log. The threaded case stopped the C reference
  with signal 11 and is excluded from C runs. Both Rust runmodes
  passed the internal controls described in [CI.md](CI.md#eve-destinations).
- The active stock YAML has 629 nodes and 378 distinct settings. Of
  these, 313 are wired, 60 inactive, four partial and one metadata. The
  [setting inventory](config-coverage.tsv) also lists settings beyond
  the active tree. The literal source check at 1699232e2e found 232
  keys at 273 sites. Of those keys, 186 are wired, 30 sections, eight
  inactive, six partial and two metadata. This count overlaps the
  active tree. The four partial entries cover exception policy,
  host mode, plugins and Lua permissions. A path inventory
  is insufficient to establish every option's runtime effect.
  The smaller SV configuration has 195 nodes and 99 distinct settings.
  Both dumps matched in `target/cli3701.log`. Separate checks compared decoder
  anomaly settings and DNS and DoH2 directions, answer formats and
  question filters, including suppressed output and invalid values.
- The reference `target/survey.rtvrs3j9` passed 3,386 and skipped 85.
  Rust `survey.lrk6k85v` (`3b45eb5614`, v3691) passed 3,375 and skipped 96.
  Neither had failures among 3,471 tests. The 11 extra skips follow
  the LIBNET feature probe. Keep the survey output for per-test reasons.
- `audit_records.py` compares parsed events, generated ID ownership,
  parent links, event multiplicity and emitter order per flow. It ignores
  JSON key order and interleaving of unrelated flows. Across 3,375 common
  cases, 1,263,910 reference and 1,263,911 Rust records produced 163
  strict flags. `audit_variation.py` retains those flags. Its separate
  projection accounts for generated paths, unordered IKE payload names,
  selected engine diagnostics, verified build stamps and synthetic clocks.
  Of the 60 remaining cases, 34 had flow retirement reason differences
  and five had HTTP timestamp differences. See `target/varstock3691.json`.
  In `target/pooled3691.json`, 22 cases matched the complete projected
  record set and application counters of at least one additional C
  replay. The other 38 remain open, including 15 with field distributions
  absent from all sampled C outcomes. There were 22 to 48 C
  repeats per case. Keep the [worker clock and NFS comparisons](CI.md#worker-clocks-and-reassembly)
  separate from those strict and projected counts.
- `target/statsstock3691.json` compares 2,400 final statistics trees.
  There were 2,243 differing pairs across 34 fields, including reload
  times, scheduling and allocation counters. The application audit in
  `target/auditstock3691.json` flagged three of 2,399 logs. All were
  SIP cases where empty FTP data flows may outlive the control flow.
  Additional C runs reproduced their application counters. Six cases
  differed in delivery including `subslice-01` file metadata.
- In `target/changes3691.json`, 3,315 cases matched the fixed C run
  in both v3684 and v3691. Two lost a match. Of the 58 pairs that
  differed in both builds, 42 changed. Additional C runs reproduced
  both losses, with 14 of 34 matches for distinct source port alerts
  and two of 22 for the flow retirement reason in `flowint-add-overflow`.
  An earlier lost counter match in `bug-8629-async-oneside` at v3674
  persisted in single mode. The fix in `be38740d19` held in both
  v3684 and v3691.
  Keep all pass, skip and fail results separate from event differences.
- The v3700 and v3706 clean surveys also passed 3,375 and skipped 96.
  See `survey.9uhh4a6h` at efe3a17ea2 and `survey.dsmtg25v` at
  49af634c10. Relative to the same 1,263,910 reference records,
  Rust produced 1,263,912 and 1,263,908. See the varstock, auditstock,
  statsstock, changes and pooled files in target for each number.
  At v3700, 164 strict cases left 57 projected differences. Of these,
  19 matched extra C runs and 15 had unseen field distributions.
  At v3706, 160 strict cases left 59 projected differences. Of these,
  22 matched extra C runs and 16 had unseen field distributions.
  The final statistics comparison flagged 2,241 and 2,249 of 2,400
  logs over 34 fields. All four and six application counter flags
  respectively occurred in C repeats. That does not establish parity
  of the full events. The four losses at v3706 relative to v3700
  matched other C runs for datasets-pcrexform (5/10), active FTP
  download (6/44) and upload (7/46), and smb2-07 (26/50).
  Full comparisons at 9aa900a133 and b22dd8a9a0 passed 3,073 paired
  tests per build. See `target/paired3667.log` and `target/paired3674.log`.

- Subsequent stock comparisons used the same C survey and
  SV revision. All passed 3,375 and skipped 96. The following
  counts refer to cases, except for the column of Rust record totals.
  C emitted 1,263,910 non-stats records. A repeat match requires a
  complete projected event set and application counters from one C run.

| Revision | Snapshot | Rust records | Strict differences | Projected differences | Repeat matches | Open |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 6e20472116 | v3713 | 1,263,909 | 161 | 57 | 18 | 39 |
| d31423f747 | v3717 | 1,263,909 | 170 | 62 | 20 | 42 |
| 08b6f9e076 | v3720 | 1,263,910 | 164 | 57 | 19 | 38 |
| 7774808557 | v3723 | 1,263,908 | 169 | 59 | 19 | 40 |
| 540286f7bf | v3727 | 1,263,910 | 163 | 57 | 17 | 40 |
| 2a781be257 | v3735 | 1,263,911 | 170 | 59 | 18 | 41 |
| 5323b551b3 | v3747 | 1,263,910 | 161 | 60 | 20 | 40 |
| 9a37044e9d | v3757 | 1,263,909 | 168 | 57 | 16 | 41 |
| bc62ef4a3a | v3783 | 1,263,908 | 163 | 60 | 21 | 39 |
| 1b25c3f83f | v3785 | 1,263,909 | 160 | 58 | 19 | 39 |
| e743c75d7e | v3791 | 1,263,913 | 162 | 60 | 20 | 40 |
| 72c55eff5d | v3803 | 1,263,908 | 169 | 59 | 21 | 38 |
| 37370d1605 | v3812 | 1,263,910 | 168 | 61 | 20 | 41 |
| a494fc00ef | v3818 | 1,263,911 | 165 | 58 | 20 | 38 |
| 6348c1fc1d | v3837 | 1,263,912 | 160 | 57 | 18 | 39 |
| 6c23c18672 | v3867 | 1,263,911 | 164 | 58 | 21 | 37 |
| cde4a10a23 | v3892 | 1,263,914 | 169 | 58 | 20 | 38 |
| a81b0f9226 | v3914 | 1,263,911 | 162 | 59 | 19 | 40 |
| 733845580b | v3927 | 1,263,908 | 163 | 56 | 16 | 40 |
| ed3b80d869 | v3942 | 1,263,907 | 165 | 57 | 18 | 39 |
| 8bda075c2f | v3952 | 1,263,911 | 160 | 55 | 17 | 38 |
| f19152c0ac | v3967 | 1,263,909 | 157 | 55 | 19 | 36 |
| f1ae91763a | v3989 | 1,263,910 | 163 | 56 | 20 | 36 |
| 7b720179dd | v4001 | 1,263,910 | 165 | 60 | 21 | 39 |
| 5b753db40d | v4016 | 1,263,907 | 163 | 57 | 19 | 38 |
| 3b1b0fe7ee | v4037 | 1,263,910 | 172 | 62 | 22 | 40 |
| dfb72c04a2 | v4058 | 1,263,908 | 155 | 55 | 17 | 38 |
| 8d98a61ecf | v4072 | 1,263,906 | 156 | 59 | 19 | 40 |
| 6cfcf36406 | v4088 | 1,263,907 | 153 | 55 | 17 | 38 |
| 5e882fbdc3 | v4114 | 1,263,911 | 160 | 59 | 22 | 37 |

At v3720, 30 projected differences involved flow retirement and five
involved HTTP timestamps. Additional C samples did not reproduce 22
field distributions at the case level. Of 2,400 final statistics trees,
2,246 differed over 35 fields. Four of 2,399 application counter
checks differed. C repeats reproduced all four. The comparisons
against the previous Rust version distinguish unchanged differences
from gains, losses and changes within a case. See
[the survey history](ACCEPTANCE.md) and `target/changes3720.json`.

At v3727, 22 of the 40 open cases contained field distributions
unseen in focused C runs. Four cases lost an earlier match and six
gained one. The file completion owner and recycler count from two
losses recurred on C in separate targeted runs. The controls in
2a781be257 check ownership, PCAP bytes and timeout behavior. These
checks leave the stock results above intact. See
`target/changes3727.json` and the [repeat results](ACCEPTANCE.md).

At v3735 the fixed comparison gained four matches and lost six.
Three of the six results recurred in the focused C surveys. Separate
UTC replays reproduced two more. The remaining DNP3 flow reason
also occurred in the previous Rust build. All three programs agreed
with long TCP deadlines. The survey still counts all six losses.
See `target/changes3735.json` and [the controls](ACCEPTANCE.md).

From v3747 to v3757, 3,312 cases kept a match, six gained one and
three lost one. The smb2-07 outcome matched six of twelve new C runs.
DNP3 retirement time and FTP linked-flow order remained open. Five
SIP cases accounted for the net difference of one record. Rust emitted
two extra anomalies and omitted three. All five sets of application
counters recurred in C. That does not establish full record equivalence.
See `target/changes3757.json` and `target/pooled3757.json`.

At v3783, 3,313 cases kept a match, two gained one and five lost
one. Four losses recurred on C, including both FTP upload orders.
The Modbus flow retirement reason remained open. Ten SIP cases
produced four additional and six missing anomalies. Each of the ten
associated FTP data flow counters occurred in additional C runs.
Of 2,400 final statistics trees, 2,237 differed across 35 fields.
See `target/changes3783.json`, `target/pooled3783.json` and
`target/statsstock3783.json`. The service swap with rollback and
guest capture checks passed again in `target/vm3783-unit.log`
and `target/vm3783-capture.log`.

At v3785, 3,314 cases kept a match, three gained one and one lost
one. The FTP active download order which no longer matched the
fixed run occurred in 22 of 96 other C samples. Five SIP cases added
two anomalies and omitted three. All five associated FTP data flow
counter values recurred in C. Of 2,400 final statistics trees, 2,239
differed across 34 fields. See `target/changes3785.json`,
`target/historicalLoss3785.json`, `target/pooled3785.json` and
`target/statsstock3785.json`. The offline and live firewall worker
checks include per-worker alert delivery and rule replacement.
The clean archive passed the service rollback and packet delivery checks.

At v3791, 3,314 cases kept a match, one gained one and three lost
one. The destination port threshold alert, flowint retirement reason
and SMB frame test retirement reason each matched additional C runs
(30 of 72, 3 of 48 and 9 of 36). Five SIP tests added four anomalies
and omitted one. All five sets of application counters recurred in C.
Of 2,400 final statistics trees, 2,247 differed across 34 fields.
See `target/changes3791.json`, `target/historicalLoss3791.json`,
`target/pooled3791.json` and `target/statsstock3791.json`.
The archive passed both isolated VM checks including the service swap
and rollback, AF_PACKET fanout, XDP filter ownership, AF_XDP and
NFQUEUE delivery. See `target/vm3791-{unit,capture}.log`.

The v3803 survey kept 3,314 joint matches and gained two. Its single
loss, detection_filter-distinct-srcport, matched eight of twelve
additional C runs. The sip-from and sip-request-line application
counters lost agreement with the fixed reference but matched four
and eight of 24 additional C runs. Full records still differed on
both SIP cases. The expanded sample reproduced 21 of 59 projected
differences as complete cases. Of 2,400 final statistics trees,
2,245 differed across 34 fields. See `target/changes3803.json`,
`target/pooled3803.json` and `target/statsstock3803.json`. The archive
passed systemd swap and rollback and both guest delivery paths.
See `target/vm3803-{unit,capture}.log`.

At v3812 the strict survey recorded the same total number of events
on both binaries. The 61 projected differences include 32 cases with
flow retirement reasons and five with HTTP times. Twelve to 24
additional C runs per case reproduced 20 complete Rust results.
There were 2,240 differing final statistics trees across 34 fields
among 2,400 pairs. See `target/pooled3812.json`, `target/changes3812.json`
and `target/statsstock3812.json`.

Of the 3,375 shared passes, 3,312 joint matches remained and two were
gained. Four matches were lost. Independent C repeats reproduced
the flowint and NFS results. The Modbus flow retirement reason and
bug-6617 were still different after 12 repeats. Five SIP application
counter changes all occurred in the additional C runs. Their complete
records still differed. The full paired comparison at `37370d1605`
also flagged bug-6617. An upload rule matched after the download had
already truncated. Replaying earlier binaries traced the first
difference to v3806 in `fd52782e9d`. Preserve the failed comparison
in `target/paired3812.log`.

The archive passed guest service replacement with rollback, AF_PACKET
filters, XDP ownership, AF_XDP and NFQUEUE delivery. See
`target/vm3812-{unit,capture}.log`. The v3812 AF_PACKET copy comparisons
include startup and reconnect. The C two-worker V3 tap reconnect
missed a return packet twice. That case still runs separately on Rust.

The v3818 survey retained 3,313 joint matches and gained four, including
bug-6617. The only lost match was the linked flow order in passive FTP
download (firewall 112). One of 12 fresh C replays gave the Rust order.
The larger retained sample contains 28 matches in 144 reference runs.
The three SIP anomaly differences account for the net extra event.
All application counter differences occurred in additional C runs.

Among 58 projected differences, 32 involved flow retirement and four
involved HTTP event times. Twelve to 24 independent C runs per case
matched 20 full results. Of 2,400 statistics trees, 2,237 differed
across 34 fields. See `target/changes3818.json`, `target/pooled3818.json`,
`target/historicalLoss3818.json` and `target/statsstock3818.json`.
The archive passed both guest service replacement with rollback and the
capture and inline tests in `target/vm3818-{unit,capture}.log`.

The v3837 survey retained 3,315 joint matches and gained three.
Two lost matches involved the reason for flow retirement. The same
Rust results occurred in nine of 72 independent C runs of
flowint-add-overflow and five of 132 runs of issue-9194-nfs-xdr-pad-split.
All six application counter differences were seen in further reference
runs of the SIP captures, which include FTP data connections.

Of 57 projected differences, 34 involved flow retirement and four
involved HTTP times. Twelve to 24 C repeats per case matched 18 full
results. The separate historical check above uses up to 180 survey
directories. Of 2,400 final statistics trees, 2,240 differed across
34 fields. See target/changes3837.json, target/pooled3837.json,
target/historicalLoss3837.json and target/statsstock3837.json.
Both guest suites passed, including systemd replacement and rollback,
AF_PACKET filters and fanout, AF_XDP and NFQUEUE. See
target/vm3837-{unit,capture}.log.

The v3867 survey retained 3,315 joint matches, gained two and lost
three relative to v3837. Further C runs matched all three losses.
The archived dataset case matched 18 of 36 C runs, the active FTP
download 29 of 156, and smb2-07 89 of 168. The 58 projected differences
include 21 matches from 12 to 24 repeats per case. Seven application
counter differences concern FTP data in SIP captures. Of 2,400 final
statistics trees, 2,240 differed across 35 fields. See
target/changes3867.json, target/pooled3867.json,
target/historicalLoss3867.json and target/statsstock3867.json.

The diskless guests used Linux 7.3.11-arch1-2 on the same host.
Both builds passed service start, reload, stop and rollback, AF_PACKET
socket filtering, fanout, XDP attachment and cleanup, AF_XDP delivery
and NFQUEUE replacement. See target/vm3867-{unit,capture}.log.

At cde4a10a23, the service swap and rollback passed in a diskless Linux
guest. The same guest image verified AF_PACKET fanout, filtering, XDP
ownership, AF_XDP and NFQUEUE with the installed kernel. See
`target/vm3892-unit.log` and `target/vm3892-capture.log`. Both Rust builds
passed all 1,061 fixed cases, including 288 new SMB and IMAP profiles.

The unmodified Rust survey passed 3,375 cases with 96 skips. Against the
same single C baseline, 3,313 cases retained their joint event and
application counter match, four gained one, four lost one, 15 kept the
same difference and 39 changed a previous difference. All four apparent
losses matched complete additional C outcomes. Those matches occurred in
2 of 12 runs each for detection_filter-distinct-dstport and
issue-9188-nfs-zero-count-boundary, 4 of 12 for smb2-07-frames and 6 of 12
for threshold/detection_filter-ids-by-flow-vs-by-src. Two involved the
packet crossing an alert threshold and two involved flow retirement.
No application counter match was lost. The 58 projected differences
were checked against 24 additional C runs for 54 cases and 12 for
the other four. The 38 unresolved cases remain in scope. Across 2,400
final stats pairs, 2,241 differed in at least one of 34 fields. On all
four SIP cases with a differing application counter, the Rust value
matched 18 to 20 of the additional 24 C runs. See
`target/changes3892.json`, `target/pooled3892.json` and
`target/statsstock3892.json`.

At a81b0f9226 the clean build passed 5,331 tests, installation and the
migration examples. Both diskless guest checks passed, including the
service swap and rollback. See target/vm3914-{unit,capture}.log.
The existing 1,395 fixed cases passed. A wider replay caught a SIP
frame order regression in this build. See 8ad8c7833e for the repair
and the expanded gate.

The survey retained 3,312 joint matches, gained four and lost five.
In the pool of 12 to 24 additional C results per case, 19 of 59
projected differences matched a full additional result. Keep the
other 40 in the table. The larger history reproduced four of the
five lost matches, including the active FTP download in 38 of 180
earlier runs. See target/changes3914.json, target/pooled3914.json
and target/historicalLoss3914.json. Of 2,400 statistics trees,
2,244 differed across 34 fields.

The remaining lost match in pcap-log-uncompressed-02-multi reported
116 recycled flows instead of 117. Three of 24 additional C runs with
the original settings reported 116. On 24 more runs per build with
detailed logging, every run accounted for 265 distinct flows including
two C runs with 116 recycled. Four held runs per build reported 117
recycled and 265 shutdown summaries. All 104 runs matched all 13,675
original packets and the positions and contents of the 426 synthetic
packets with the checksum exception described in ACCEPTANCE.md.
The filename comparison excludes the thread identifier. See
target/flows3914.log.

The 733845580b distribution passed the build, install, client and
embedded checks. Both guests passed, including systemd startup, reload,
stop and rollback, AF_PACKET filters and fanout, AF_XDP delivery and
NFQUEUE replacement (target/vm3927-{unit,capture}.log). The optimized
candidate passed 1,627 fixed comparisons. Stock SV passed 3,375 and
skipped 96 with the supplied reference configuration.

Against v3914, 3,314 joint matches held, five were gained and two lost.
The other 54 still differed, including 40 that changed. A full C result
reproduced the passive FTP upload order in 3 of 12 recent runs and 33
of 180 across the retained history. The NFS case issue-9194-nfs-xdr-pad-split
differed on one flow reason in the recent 12 but matched 28 of 168 C runs
in that history. The new application counter differences in sip-method,
sip-stat-msg and sip-to reproduced in 4, 19 and 3 of 24 C runs respectively.
None of those three found a complete match in the same 24. The table
uses the 12 to 24 recent results and retains 40 unresolved cases. See
target/changes3927.json, target/pooled3927.json and
target/historicalLoss3927.json. Across 2,400 final statistics trees,
2,241 differed on 35 fields.

For ed3b80d869, the clean Cargo distribution, installation, migrated
clients and guest checks passed. The systemd guest started, reloaded
and stopped both binaries, then rolled back to C. The capture guest
checked AF_PACKET filters and fanout, XDP ownership, AF_XDP delivery
and NFQUEUE replacement. See target/vm3942-{unit,capture}.log.
All 2,103 fixed reference comparisons passed on the optimized build.

Stock SV retained 3,316 joint matches and gained two. Three cases
lost a match against the original C survey. The distinct source-port
filter matched two of twelve C repeats and the passive FTP download
matched three. PCAP multi-file BPF logged 116 flows instead of 117.
The smaller repeat suite moved its output path from batch 8 to batch
0. Preserving the original batch number using the survey option from
8545ca8799 yielded one complete match in six C repeats. Across the
57 projected differences, 17 matched the two most recent sets of
12 C repeats where available. The extra batch 8 match brings that to
18 and leaves 39 open. The original comparison stays unchanged. Of
2,400 final statistics trees, 2,240 differed across 34 fields.
See target/changes3942.json, target/pooled3942.json and
target/layoutaudit3942.json.

For 8bda075c2f, 3,314 kept a match, six gained one and four lost
one against the same C survey. Twelve C repeats matched both new
FTP results (four and three repeats) and the HTTP/2 header transform
(six). The SMB frame case differed on a flow shutdown reason. None
of the 12 fresh runs reproduced it, though 12 of 72 pooled C runs
did. Keep the fresh survey open on that case. In the last two sets
of repeats, 17 of 55 projected differences matched C. All 55 matched
application counters at least once. Of 2,400 final statistics trees,
2,247 differed across 35 fields. See target/changes3952.json,
target/pooled3952.json and target/statsstock3952.json. The clean
distribution also passed installation, migrated clients, systemd
swap and rollback, AF_PACKET, AF_XDP and NFQUEUE delivery in the
isolated guests (target/vm3952-unit.log and target/vm3952-capture.log).

At f19152c0ac the same 3,375 cases passed with 96 skips. Against
the same C run, 3,318 matches held, two were gained and two were lost.
Of 12 new C repeats, five matched detection_filter-distinct-srcport and
three matched ruletype-firewall-114-ftp-upload-passive, the two losses.
Of 55 projected differences, 19 matched an entire reference outcome.
Twelve C runs were available on the two new cases and 24 on the other
53. All 55 matched the application counters at least once. In the
separate final statistics comparison, 2,244 of 2,400 trees differed
across 34 fields. See target/changes3967.json, target/pooled3967.json
and target/statsstock3967.json. The clean archive passed the guest
service swap, rollback, packet filter, AF_XDP and NFQUEUE comparisons
in target/vm3967-unit.log and target/vm3967-capture.log.

At f1ae91763a the same 3,375 cases passed with 96 skips. Of the
previous whole-record matches, 3,316 held and four were lost. Three
others were gained. The four losses all matched a complete earlier C
outcome. In 12 new C repeats, detection_filter-distinct-dstport and
ruletype-firewall-111 / 115 matched three, four and four times
respectively. For flowint-add-overflow the match occurred seven times
in 120 archived C repeats including these 12. Keep the latter open in
the table, which uses just the latest two sets of repeats. Of the 56
projected differences, 52 had 24 samples and four had 12. All 56 matched
the application counters at least once. Of 2,400 final statistics trees,
2,235 differed across 34 fields, including 2,113 reload timestamps.
See target/changes3989.json, target/pooled3989.json,
target/historicalLoss3989.json and target/statsstock3989.json. The
archive passed the service swap and rollback, packet filters, AF_XDP
and NFQUEUE in target/vm3989-unit.log and target/vm3989-capture.log.

At 7b720179dd the clean installation, migrated clients, service swap,
rollback and guest delivery checks passed. Of the 60 projected
differences, 56 had 24 C comparisons across the two latest sets and
four had 12. A complete C replay reproduced 21 of the Rust results.
Keep the remaining 39 open. Four cases lost
agreement since f1ae91763a in the initial survey. In the repeats,
detection_filter-distinct-srcport and issue-9190-nfs-partial-reply-error
matched six and three of the latest 12 C runs respectively. Earlier
samples also reproduced smb2-07-frames. For modbus-keywords the first
flow ended at timeout on Rust and at shutdown on C. The extra Rust
batch ended it at shutdown. Both isolated replays reported timeout.
No repeat replaces the original result. See target/changes4001.json,
target/pooled4001.json, target/repeat4001*.log, target/vm4001-unit.log
and target/vm4001-capture.log.

The 5b753db40d survey gained five projected matches over 7b720179dd
and lost two. The Rust order of linked flows in
firewall/ruletype-firewall-113-ftp-upload-active appeared in five of
12 new C repetitions. The Rust retirement reason in
issue-9194-nfs-xdr-pad-split appeared in one of 12. Both remain in the
first-run count. The previous 55 cases have 24 C samples each across
the latest two sets. Overall, 19 of 57 matched a complete C sample.
For SIP content-type and method, the application counters lost their
initial match but agreed with three of 24 samples each. Every case has
at least one matching set of application counters. That does not imply
agreement on the complete event stream. The two runs produced 1,263,910
C and 1,263,907 Rust non-statistics events. See target/changes4016.json,
target/pooled4016.json, target/statsstock4016.json and target/repeat4016*.log.
The service swap and rollback, AF_PACKET filter and fanout checks,
AF_XDP and NFQUEUE guest tests passed in target/vm4016-unit.log and
target/vm4016-capture.log.

Both 3b1b0fe7ee and C produced 1,263,910 non-statistics records.
The Rust run passed 3,375 SV tests and skipped 96. Over 5b753db40d
it gained two matches and lost seven. Each of the three new ordering
or logging differences (pcap-log-uncompressed-01, subslice-02 and
transform-strip-pseudo-headers) matched at least one complete C repeat.
The four other losses all reported request_headers on alerts for which
C reported request_complete. None matched in 12 C repeats. They are
regressions in the HTTP request timeout path. The other 55 cases each
have 24 samples. Of the 62 cases, 22 matched a complete sample and
all had application counters seen on C. The statistics comparison found
34 differing fields across 2,242 of 2,400 tests, including clock,
worker and allocation counters. See target/changes4037.json,
target/pooled4037.json, target/statsstock4037.json and
target/repeat4037*.log. The installed service swap and rollback and
guest packet checks passed in target/vm4037-{unit,capture}.log.

At dfb72c04a2 Rust wrote 1,263,908 non-statistics records and C
wrote 1,263,910. Six SIP cases included an FTP data flow. Relative to
the original C run, four cases lacked one anomaly and two added one.
Across 3,375 shared passes, 155 differed strictly and 55 after
projection. The repeat comparison reproduced 17 complete projected
results. Of 38 remaining cases, 28 had differences in flow end reason.
Final counters differed in 2,245 of 2,400 pairs across 34 fields.
Those include clock, scheduling and allocation differences.

Relative to 3b1b0fe7ee, eight cases gained a projected match, including
both alert-max cases, bug-5464-verdict-05 and http-request-line.
The sole lost match was firewall case 115. One of the 12 new C repeats
agreed with Rust. In the historical sample 48 of 252 C runs agreed.
The changed application counters for sip-from and sip-to each matched
some C samples. Their complete projected records still differed.
The pinned 55-case repeat list passed 12 C replays, one Rust replay
and one forced single-worker run of each implementation. The pooled
comparison checks the current sample against 24 C outcomes for 54
cases and 12 for the new FTP case. See target/stock4058rust.log,
target/changes4058.json, target/pooled4058.json and
target/historicalLoss4058.json.

For vxlan-decoder-03 the stock 20-worker run used 12 fresh TCP
descriptors and 16 cached on C, 3 fresh and 25 cached on Rust.
Single-worker replay with the same capture and detection disabled
used three fresh descriptors on both. The Rust hash scheduler currently
keeps configured UDP tunnel envelopes and children on one worker. This
avoids splitting replies across owners when a relay or UDP source port
changes, but limits parallelism on tunnel-heavy deployments.

The clean build at 8d98a61ecf passed 3,375 stock SV cases and
skipped 96. Across the shared passes Rust produced 1,263,906 non-stats
records and the reference produced 1,263,910. With identical projections
19 of 59 differences matched a complete C repeat. Of 40 open cases,
28 differed on flow end reason. The final counter comparison differed
on 34 fields in 2,244 of 2,400 pairs. See target/varstock4072.json,
target/statsstock4072.json and target/pooled4072.json.

Four projected matches at dfb72c04a2 changed. The two distinct port
detection filters matched 3 and 9 of 12 C repeats, respectively, and
firewall-114 matched 2 of 12. The changed Modbus flow end reason in
modbus-keywords-enum did not recur in 24 retained C samples. Keep
that case open. All four still had application counters observed on C.
The 55 previously reviewed cases each have 24 samples in this comparison.
See target/changes4072.json, target/historicalLoss4072.json and
target/repeat4072*.log. The installed C to Rust to C service swap
and guest capture checks passed in target/vm4072-{unit,capture}.log.

At 6cfcf36406, 3,375 stock SV tests passed and 96 skipped. The
3,375 shared passes contained 1,263,907 Rust records and 1,263,910 C
records excluding stats. Of the 55 projected differences, 17 matched
an entire C repeat. Keep the other 38 open. Of these, 25 differed
on flow end reason. In 2,400 final counter pairs, 2,243 differed across
34 fields. See target/varstock4088.json, target/statsstock4088.json
and target/pooled4088.json.

Six cases gained a projected match against 8d98a61ecf. Two lost one,
both on SMB. Of 12 fresh C runs, smb2-07 matched none and smb2-07-frames
matched one. The broader archive includes 23 matches in 276 C runs and
17 in 96, respectively. All 12 fresh runs matched the application
counters. The changed sip-content-length application counters matched
19 of 24 C runs. See target/changes4088.json and
target/historicalLoss4088.json. The independent transaction hook
comparison passed 324 TLS and 363 LDAP profiles including ldap-starttls.
An earlier pass on that policy had a different C alert count. See
target/hr88-transaction_hooks.log and the notes in ACCEPTANCE.md.
The packet and service swap guests passed in target/vm4088-{unit,capture}.log.

At 5e882fbdc3 the same 3,375 stock tests passed with 96 skips.
The Rust run produced 1,263,911 non-stats records against 1,263,910
on C. Of 160 strict differences, 59 remained after projection. Of
these, 22 matched an entire C result and 37 remain open. Of the
open cases 23 differed on flow end reason. The final stats audit
flagged 2,243 of 2,400 pairs across 35 fields. See
target/{audit,stats,var}stock4114.json and target/pooled4114.json.

Four previously matching cases differed from the stock C run.
All four matched fresh C repeats. Out of 12 runs, datasets-pcrexform
matched four, detection_filter-distinct-dstport seven,
detection_filter-distinct-srcport eight and FTP rule type 112 one.
The other 55 cases had 24 C samples. Each of the 59 matched the
application counters in at least one run. That alone cannot clear
a record difference. The filter list in target/reviewed4114.txt has
SHA-256 dcbd178ce5ab0a605ed46b9d87ea5c676c4f6e4b855d46bdef4230449fcfe7da.
See target/changes4114.json and target/historicalLoss4114.json.
The packet guest and systemd rollback checks both passed in
target/vm4114-{capture,unit}.log.

## Installed binary swap

`check_swap.py` stages the Cargo package privately. It expands the
packaged unit's `ExecStart` command with offline options and atomically
replaces the executable at the same path. It leaves the host service and
its configuration untouched. Both engines use single-thread replay,
checksum checking off, the same isolated log directory, and unchanged
YAML, capture, rule and PID paths. Each series runs a warmup and five
measured samples per binary, alternating execution order and pinned to
logical CPU 3. The two modes below are passive and simulated IPS.

```sh
swap() {
    taskset -c 3 python3 -B engine/check_swap.py "$ref" "$build" --runs 5 "$@"
}
for rules in 1 1024; do
    swap --patterns "$rules" --flows 200 --batches 100
    swap --patterns "$rules" --flows 10000 --batches 2
done
for rules in 3 1024; do
    swap --applications --patterns "$rules" --flows 1000 --batches 8
    swap --applications --patterns "$rules" --flows 1000 --batches 8 --simulate-ips
done
swap --applications --patterns 3 --flows 10000 --batches 2
swap --applications --patterns 3 --flows 10000 --batches 2 --simulate-ips
```

UDP interleaves 160,000 packets and 20,000 alerts. The mixed series uses
half IPv6 DNS flows and half persistent IPv4 HTTP connections. At 1,000
flows it has 23,000 packets, 12,000 alerts, 8,000 DNS records and 4,000
each of HTTP transactions and file records. At 10,000 flows the
corresponding counts are 80,000, 30,000, 20,000 and 10,000 each. Each
file must close at 1,024 bytes. The mixed command uses `--no-random`.

Each cell is the **C / Rust median** for v3189. The last column identifies
`target/swap.<id>` with `build-info`, `command`, `results.json`, console
output and the logs for each run. All ten series delivered every input
packet. Timing includes startup and shutdown. First alert is wall time
from launch until a polling reader sees a complete EVE line from packet
one, including output buffering. The separate configuration test times
`-T`. Peak RSS is GNU time's maximum resident set size in KiB.

| Input | Flows | Rules | Packets/s | First alert ms | Config ms | Peak KiB | ID |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| UDP | 200 | 1 | 561,174 / 702,604 | 29.48 / 5.85 | 30.70 / 19.26 | 51,184 / 20,176 | l6w_zrko |
| UDP | 10,000 | 1 | 662,863 / 568,640 | 28.81 / 5.86 | 31.42 / 19.10 | 54,200 / 24,808 | a0insj8l |
| UDP | 200 | 1,024 | 535,384 / 715,212 | 41.57 / 10.39 | 43.14 / 22.31 | 54,104 / 23,092 | cnvy5sdu |
| UDP | 10,000 | 1,024 | 538,080 / 569,605 | 39.65 / 9.74 | 42.88 / 22.89 | 57,104 / 27,676 | s2lkihh9 |
| Mixed | 1,000 | 3 | 80,127 / 124,213 | 30.33 / 5.87 | 31.89 / 20.16 | 65,168 / 33,264 | v9pzf_mg |
| Mixed IPS | 1,000 | 3 | 97,592 / 128,166 | 30.45 / 5.89 | 32.85 / 19.68 | 61,960 / 30,364 | z1blcz74 |
| Mixed | 1,000 | 1,024 | 92,467 / 123,700 | 41.37 / 9.24 | 44.99 / 22.76 | 69,428 / 35,756 | 3qpql9ge |
| Mixed IPS | 1,000 | 1,024 | 92,361 / 127,245 | 40.67 / 9.75 | 44.72 / 22.34 | 66,012 / 32,556 | lnlzort2 |
| Mixed | 10,000 | 3 | 123,813 / 134,119 | 29.50 / 5.86 | 34.72 / 27.21 | 188,132 / 159,564 | rw00qn83 |
| Mixed IPS | 10,000 | 3 | 135,808 / 142,747 | 26.26 / 5.85 | 32.86 / 23.84 | 159,668 / 122,224 | eqip8qfb |

The comparator preserves alert order, all alert fields and flow ownership.
It maps generated flow IDs by first alert in UDP and by the known client
port and transport in the mixed replay. Final flow records are keyed by
that mapping since shutdown can visit different hash buckets first.
Mixed runs also compare ordered DNS, HTTP and file events, validate
transaction IDs, query and response IDs, packet and transaction counts
per flow and compare final decoder, application and IPS counters. UDP
checks final decoder packets and bytes, alert count and flow population.

Rust used less peak memory and had lower first-alert and configuration
times in all ten series. Rust had higher median throughput in nine.
With one UDP rule and 10,000 flows Rust processed 14.2% fewer packets
per second. A separate paired suite was running during the measurements.
See `target/perf3189-*.log` for each run and its local directory.
A separate 13-sample run on the same v3189 build kept all packets.
At 10,000 UDP flows, one rule yielded 557,606 / 552,979 packets/s
and 1,024 rules yielded 535,992 / 557,887. The throughput gap with
one rule fell to 0.8%. Keep both series. The C elapsed times ranged
from 233 to 297 ms in the first five samples and from 284 to 295 ms
in the repeat. See target/perf3200-udp10k.log and target/perf3200-udp10kk.log.

A five-sample repeat on `d8f689539b` matched the checked decisions
in all ten workloads. Rust median throughput was 1.2% to 54.3% higher,
with lower peak RSS in each series. The 10,000-flow UDP medians were
554,846 / 561,360 packets/s with one rule and 538,333 / 592,505
with 1,024 rules. See `target/perf3453-*.log`. Two paired suites
were running on the host. Keep the earlier series, including the
slowdown, when evaluating variability.

In the five-sample repeat on `613fcf4206`, all ten workloads matched
their checked decisions and had zero missing packets. Rust throughput
medians were 3.7% to 58.1% higher. Peak RSS medians were 15.0% to
60.4% lower. Median first-alert and configuration times were lower
in every series. At 10,000 UDP flows, C and Rust reached 552,847 and
580,630 packets/s with one rule, 534,426 and 589,477 with 1,024.
Three paired comparisons were also active. See `target/perf3642-*.log`.

At 08b6f9e076 the ten five-sample repeats also had zero missing
packets. Throughput medians improved by 2.4% to 63.6% in nine
workloads. With 10,000 UDP flows and one rule, C and Rust reached
536,563 and 532,354 packets/s (0.8% lower). With 1,024 rules they
reached 508,725 and 548,062 (7.7% higher). Median peak RSS fell
14.7% to 60.0%. First-alert and configuration times were lower
for every series. Four paired comparisons ran concurrently.
See `target/perf3720-*.log`.

The installed 6348c1fc1d comparison repeated all ten series with
five measured samples per binary alongside three paired verification
runs. Median throughput was 2.5% to 58.6% higher on Rust and peak
RSS medians were 13.9% to 60.3% lower. First-alert medians ranged
from 28.17 to 44.36 ms on C and 5.86 to 10.70 ms on Rust. Configuration
test medians ranged from 32.66 to 49.12 ms and 18.04 to 23.66 ms
respectively. With 10,000 UDP flows, the one-rule pair measured
554,387 and 568,039 packets/s. The 1,024-rule pair measured 533,381
and 574,033. The one-rule difference has changed sign between runs.
No packets were lost in the offline checks. See target/perf3837-*.log.

For 6c23c18672, five samples per build in all ten series showed
3.2% to 52.6% higher median throughput in nine. The remaining
10,000-flow UDP case with one rule measured 335,733 packets/s
on C and 326,743 on Rust, a 2.7% deficit. With 1,024 rules it measured
428,770 and 471,365 packets/s. Peak RSS medians were 13.9% to 59.4%
lower on Rust. First-alert medians ranged from 32.27 to 65.40 ms on
C and 6.49 to 20.92 ms on Rust. Configuration test medians ranged
from 35.45 to 76.80 ms and 18.09 to 44.08 ms respectively. Both
builds accounted for all packets. Concurrent verification and builds
shared this host. See target/perf3867-*.log.

For ed3b80d869, seven alternating samples per build after a warmup
on CPU 3 showed 2.9% to 52.4% higher median throughput and 13.9% to
59.3% lower median peak RSS on Rust across the ten series. Neither
build lost packets. The 10,000-flow UDP case with one rule reached
556,424 packets/s on C and 572,828 on Rust. With 1,024 rules those
figures were 532,789 and 577,445. The one-rule result has changed sign
between checkpoints. First-alert medians ranged from 30.60 to 43.68 ms
on C and 5.88 to 10.41 ms on Rust. Configuration checks took 32.24 to
47.38 ms and 16.89 to 20.25 ms respectively. Other verification and
builds were running. See target/perf3942-*.log.

At f1ae91763a another seven alternating samples on CPU 3 after warmup
showed 4.2% to 60.1% higher median throughput and 13.6% to 59.4%
lower median peak RSS for Rust across the ten offline workloads.
Both builds lost zero packets. Rust had a lower first-alert median
in all ten series. At 10,000 UDP flows the one-rule medians were
553,155 packets/s on C and 576,308 on Rust. With 1,024 rules the
medians were 533,029 and 584,221 respectively. These trials ran
alongside other verification. See target/perf3989-*.log.

At 3b1b0fe7ee, seven alternating samples on CPU 3 in each of ten
offline workloads reported zero lost packets on both builds. Rust
median packet rate was 5.6% to 57.2% higher and median peak RSS
13.7% to 59.6% lower. Each median time to first alert and to check
configuration was lower on Rust. For 10,000 UDP flows with one rule,
C processed 460,522 packets/s and Rust 491,156. With 1,024 rules
the medians were 442,014 and 496,789 respectively. Other verification
was running on the same machine. See target/perf4037-*.log.

At dfb72c04a2, seven alternating samples per workload on CPU 3
again showed zero drops. Median peak RSS was 13.6% to 59.6% lower
on Rust. All ten medians for configuration checks and first alerts
were lower. Median throughput ranged from 2.9% lower to 52.0% higher.
The one lower result was UDP with 10,000 flows and one rule (C 546,746,
Rust 530,903 packets/s). A separate 31-sample repeat measured C
549,150 and Rust 553,325 packets/s. At 1,024 rules the same repeat
measured C 527,075 and Rust 558,549. Other checks ran on the same
machine. Keep both series, as these timings vary under load. See
target/perf4058-*.log and target/repperf4058-*.log.

These short offline measurements do not bound NIC drops,
sustained capacity, tail latency or the cost of a deployment's own rules.
No performance tolerance has been agreed.

## Deployment and recovery

- The staged package in `target/release.mbf7ggph` exercised companion
  commands, EVE output, plugin failure cleanup and C, C++ and static
  clients. Existing native extensions require migration and recompilation.
  See [the API examples and lifecycle](INTEGRATIONS.md).
- The [systemd guest](CI.md#installed-service-and-rollback-on-linux)
  ran the installed Suricata unit under systemd 262.3 on Linux
  7.3.9-arch1-1. The C to Rust to C swap used the same unit, drop-in,
  packet captures, rules and YAML. Each stage verified the live PID,
  USR2 rule change, four control responses and clean stop. All 16 fast
  alerts and all 18 non-stats EVE records matched across the three
  stages. The swap and guest packet delivery checks also passed at
  `3c37e69b26` in `target/vm3608.log` and `target/vm3609.log`.
  The swap also passed at `a280f42989`, `02901030e5` and `e1753abca0`
  in `target/vm3620.log`, `target/vm3624.log` and `target/vm3629.log`.
  See `target/vm3635.log`, `target/vm3642.log` and `target/vm3674.log`
  for three passing swaps. At efe3a17ea2 the swap and guest packet
  delivery checks passed in `target/vm3700.log` and `target/vm3701.log`.
  The live Rust runs at that build passed 14 tests with 29 skips
  and a further 12 with the [local service adaptations](ACCEPTANCE.md).
  A separate 1,000-second jump used to differ on one flow's final
  reason. After `027cfe4e30` all three stages expired it. In
  `target/vm3621.log` Rust and the rollback C build stamped that record
  two seconds later than the first C build. The comparison retains
  this failure even though the two C stages disagreed.
- The 9a37044e9d archive also passed the service swap and packet
  delivery checks, including socket fanout and XDP filter ownership.
  See `target/vm3757-unit.log` and `target/vm3757-capture.log`.
- A [second guest](CI.md#guest-only-linux-packet-delivery) checked
  AF_XDP delivery on loopback and veth, NFQUEUE payload replacement,
  marks, firewall policies and verdicts. Both builds passed. The host
  namespace still lacks the resources for these delivery checks.
  The guest had its own 128 MiB memlock limit and no external network.
  See `target/vm3643.log`. At `5063973283` the same guest also verified
  AF_XDP selection with and without live-interface overrides
  (`target/vm3646.log`). The private host namespaces compared 27 live
  startup paths and eight multi-device cases. See `target/isolate3645-live.log`
  and `target/multi3645-multidevice.log`. The [live SV runs](ACCEPTANCE.md) distinguish
  ordinary and adapted service cases. Hardware timestamps, physical
  NIC load, other operating systems and real deployment cutovers
  remain untested. No host interface, service or kernel limit changed.
- At 7774808557, `target/vm3723.log` covers the same isolated AF_XDP
  and NFQUEUE checks plus AF_PACKET filters, fanout, XDP ownership
  and CPU map setup. `target/ns3723-live.log` covers runmode defaults,
  reload and shutdown. Rust refuses to replace an existing XDP
  program or proceed after attachment fails. Existing pinned maps,
  kernel flow bypass and physical NIC offload remain outside this
  evidence.
- Active transmission for reject actions remains unavailable. The
  offline LIBNET verdict checks do not demonstrate live transmission.
- Keep the reference binaries, native libraries, plugins, configuration,
  rule files and persistent datasets together as one recoverable version.
  Verify path ownership, service options and output consumers in staging.
  For rollback, drain the staged service, retain its logs, restore the
  reference set and any saved mutable data, run its original configuration
  test, then start it with the original service definition. Check the
  PID, control replies, packet counters, alert path and shutdown. A
  restart loses in-memory flow state. Coordinate inline cutover separately
  according to the site's existing availability procedure.

Outstanding operator-visible differences and their reproductions are
tracked in [ACCEPTANCE.md](ACCEPTANCE.md) and the
[implementation notes](README.md). The next release decision needs a
target platform, representative production workloads, agreement on
performance differences and disposition of the remaining correctness and
deployment gaps.
