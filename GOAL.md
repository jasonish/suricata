# A drop-in replacement for Suricata

An operator should be able to replace the installed Suricata binaries with
the Rust release and keep the same service definition, command line,
`suricata.yaml`, rules, inputs and downstream consumers. The replacement
must do the same work and produce equivalent results.

Use Suricata 9 on `suricata/main` as the behavioral reference and
`verify/master` as the integration test suite. Record the exact revisions,
build features and platform used for each comparison. This document defines
the destination. [PLAN.md](PLAN.md) tracks progress and handoffs.

## Build and test from the repository root

- **`cargo build` builds all release binaries.** A clean checkout must produce
  the complete set of executables shipped in the release, including Suricata
  and its companion tools, with release-grade optimization by default.
  No additional flag, package selection or wrapper should be necessary.
- **`cargo test` runs every unit test.** Include the engine, protocol parsers,
  tools, adapters and ported legacy unit tests. A passing run that silently
  omits a component is incomplete. Keep Suricata-Verify as an independent
  integration check.
- **Remove Autoconf.** Retire the Autotools build, generated configure scripts
  and dependencies on a previously configured source tree. Build, test,
  install and package the release without running Autoconf or configure.

Verify both bare Cargo commands in a clean checkout. Compare the executables
against the release manifest, check the effective compiler settings and
account for each component's unit tests. Cargo normally selects the dev
profile for a bare build, so verify optimization independently of path names.

## Operator compatibility

| Surface | Required behavior |
| --- | --- |
| Command line | Full compatibility through clap. Preserve short and long options, aliases, argument forms, repeated options, trailing filters, precedence, defaults, validation, exit codes and script-consumed output. |
| `suricata.yaml` | Full compatibility with existing files. Preserve includes, variables, defaults, types, units, paths, list handling, overrides and validation. Every supported setting must have its intended runtime effect. |
| Rules and inspection | Load existing rule sets unchanged. Preserve matching, actions, alerting, protocol handling and IDS/IPS decisions for the same traffic and configuration. |
| Operations | Preserve deployment paths, live and offline modes, service startup, signals, reload, shutdown, control socket behavior and companion tool workflows. |
| Outputs | Preserve log formats, EVE schemas, field meanings, event relationships, counters and integrations used by downstream consumers. |

Test unchanged invocation and configuration pairs against both builds,
including invalid inputs. Compare effective settings and observed behavior.
For values that vary between runs, such as flow IDs, verify the relationships
they encode. Document every normalization.

## Rust ownership and C integration

Rust owns the application, including startup, scheduling, state and shutdown.
Aim for roughly 99% Rust. Isolate unavoidable native code, such as a platform
capture helper, in small libraries called by Rust. Avoid callbacks into Rust
where possible.

**C plugins and library clients may require migration.** The C APIs and ABIs
may change. Preserve equivalent functionality for both plugin authors and
applications embedding Suricata. Document how each capability maps to the new
interfaces, including ownership, error handling and lifecycle. Demonstrate
the migration with working examples from [plugins](examples/plugins/) and
[libsuricata](examples/lib/). Existing integrations may need source changes
and recompilation.

## Acceptance test

Build and test from a clean checkout. In a representative deployment, swap
the release binaries, retain the existing operator files and commands, and
run the same workload. Exercise offline replay, live capture, inline operation,
reload, control and shutdown. Compare decisions, events, resource use and
downstream results against the reference. Run the applicable SV suites and
account for every failure and skip. Verify migrated plugins and embedded
clients separately. Any remaining operator migration requirement is a gap
against the drop-in goal.
