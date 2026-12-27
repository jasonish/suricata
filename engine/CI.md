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

For a broader run, `engine/survey.py --binary target/debug/suricata --strict`
stages a standalone executable, YAML, EVE schema and SV precondition
files. POSIX strict runs require active schema validation. Run the
absolute-path fixtures with `--private-tmp` only in a disposable VM or
private mount namespace. Preserve `versions.txt`, `results.tsv`,
`batches.tsv` and the numbered batch directories from both runs.
`python3 -B engine/audit_events.py REFERENCE RUST --out report.json` compares the
surveys. Inspect exclusions as well as shared passes. Protocol field,
ordering and identity checks live in the paired tests.

For installed release checks, see [INTEGRATIONS.md](INTEGRATIONS.md).
The RPM job expects `rpmbuild`, native development libraries and the
Python interpreter selected by `PYTHON`. Its outputs are below
`target/rpm.*/RPMS/`.
