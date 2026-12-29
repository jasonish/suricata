# Embedding Suricata

Build the library with `cargo build` at the repository root. On Linux
`engine/check_embed.sh` builds these clients against the local shared
library and compares offline results with the command-line program. It uses
the Suricata-Verify checkout at `../../verify/master`.

| Example | Who owns the capture loop? |
| --- | --- |
| [C](simple/) and [C++](cplusplus/) | Suricata runs the supplied command synchronously. |
| [Offline worker](custom/) | The host reads a capture and receives per-packet verdicts. |
| [Live worker](live/) | The host polls libpcap devices and handles shutdown signals. |

The commands in each directory assume a Linux installation with
`libsuricata-config` on the path and the shared library on the loader
search path. Run them from the repository root. Add `--static` to
`libsuricata-config` for the static library and its dependencies.

See [the API](../../engine/suricata-rust.h) and
[the migration guide](../../engine/INTEGRATIONS.md) for buffer lifetimes,
error handling, process-wide settings and teardown.
