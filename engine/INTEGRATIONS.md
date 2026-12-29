# Migrating library clients and plugins

Use the Rust engine to run commands or process host-supplied packets.
Modules can supply capture, EVE output, logging or TCP message parsing. Build the workspace with `cargo build`. On Linux this
produces `target/debug/libsuricata_embed.so`. Recompile clients with
[the versioned declarations](suricata-rust.h). Run `engine/check_embed.sh`
to build the C and C++ examples, link them to this library, compile the
shared plugins and check output against the Rust command. The script uses
the same Verify capture and rules for all three hosts. It checks plugin
rejection and successful shutdown too.

| Existing capability | Rust migration and status |
| --- | --- |
| examples/lib/simple and cplusplus | See the new rust-engine.c and rust-engine.cpp in those directories. Replace global startup, CLI parsing, main loop and teardown with sc_run_v1. Rust callers use suricata::run_from. |
| examples/plugins/c-json-filetype | See rust-engine.c in the same directory. Replace registration with the three sc_eve_*_v1 exports. Set plugins to a list containing the absolute shared library path and outputs.eve-log.filetype to example. |
| examples/lib/custom | Use sc_worker_open_v1, sc_worker_packet_v1 and sc_worker_close_v1. The host controls scheduling and acts on each synchronous verdict. |
| examples/lib/live and plugins/ci-capture | Register named devices with the worker or implement a pull source with the sc_capture functions. |
| examples/plugins/c-custom-loggers and rust | Use the sc_logger functions for packet, DNS and flow notifications, per-worker storage and EVE enrichment. |
| examples/plugins/c-custom-loggers/packet-keyword.c | Use sc_keyword registration, compilation and packet matching for signature options. |
| examples/plugins/altemplate | Register a TCP message parser using the sc_protocol functions. Use the registered protocol name in configuration and signatures and its .buffer keyword for inspection. |

[The C utility example](../examples/lib/simple/utilities.c) uses the
original SCIPv6Compress and SCParseTimeDuration signatures. Both borrow
their inputs and write to caller-owned buffers. For file identification
replace the separate MD5, SHA-1 and SHA-256 contexts with
sc_file_hash_open_v1, sc_file_hash_update_v1 and sc_file_hash_close_v1.
Choose the algorithm at open. Use one handle per file and close it once,
including when an update fails. Close writes a lowercase, NUL-terminated
digest or accepts a null output and zero capacity to discard the context.
The [header](suricata-rust.h) lists sizes and failure codes.

The host owns argv including argv[0] and keeps all strings readable and
unchanged until return. The command writes diagnostics to the process
streams. It returns 0 for success or 1 for an error, including argument
errors. Repeated sequential calls are supported. The C boundary catches
unwinding Rust panics. It cannot recover from process aborts or invalid C
pointers. Calls are synchronous and process-wide configuration such as the
current directory must remain stable.

The Rust loader uses libloading. The configured module runs with process
privileges and must be trusted. Open receives a borrowed filetype name and
returns an owned context or NULL. Each write borrows one JSON record without
a newline. Copy the bytes before returning if later use is required. The
engine serializes calls on one worker. It calls close once per successful
open, including on write errors. Close consumes the context. Return zero
on success and nonzero on error from write and close. Errors stop replay.
When replay has already failed, the original error takes precedence.
No exceptions or long jumps may cross the boundary.

## Loading modules

List absolute paths to trusted libraries in YAML under `plugins`. Repeated
`--plugin PATH` arguments append to this list. For EVE destinations, filetype takes
precedence over the legacy type key. Built-in names and redis are
reserved. For other names the first module accepting the name owns
that destination. One
library can supply multiple independent contexts. The integration check
exercises three destinations across two libraries.

Select a source with `--capture-plugin NAME --capture-plugin-args ARGS`.
Implement sc_capture_open_v1, sc_capture_next_v1 and sc_capture_close_v1
from the header. Open borrows the name and arguments, sets the link type
and returns an owned context or NULL to decline. Next fills the borrowed
packet buffer and Unix timestamp in microseconds. Return the number of
bytes written within capacity, 0 for EOF, -2 when idle or -1 for failure.
Close consumes the context once, including after a read error. Return
zero on success. The example replays a fixed DNS request in memory.

## Packet keywords

Build [packet-keyword.c](../examples/plugins/c-custom-loggers/packet-keyword.c)
as a shared object with the include flags from libsuricata-config. Load
its absolute path with `--plugin` or YAML. Check the registration with
`--list-keywords=example.ttl` and use, for example,

```
alert udp any any -> any any (requires: keyword example.ttl; example.ttl:64; example.dport:!53; sid:1;)
```

Export the three sc_keyword functions declared in
[suricata-rust.h](suricata-rust.h). Each module supplies up to 256
zero-based keyword entries. Register a lowercase ASCII name starting
with a letter. Digits, dots, underscores and hyphens can follow. Use a
nonempty UTF-8 description. The engine rejects duplicate names and
keeps the library loaded while any rule refers to it.

The engine removes the leading negation and calls compile for each
occurrence, passing the negation flag and the already compiled instances
of the same keyword in declaration order. Return the byte count, up to
4096, or -1 to reject the signature. Store only self-contained bytes in
that buffer. The engine owns and drops them with the ruleset. Inspect
receives read-only IP header, transport header and payload spans, plus
host-order scalar fields. Return 1 or 0 and let the engine apply negation.
Other results fail the condition in both polarities. All pointers are
borrowed for one call. Concurrent inspection and reload require thread-safe
callbacks. Rust implementations can use the Keyword trait in
[plugin/keyword.rs](plugin/keyword.rs).

For per-worker state implement both sc_keyword_worker_open_v1 and
sc_keyword_worker_close_v1. The module owns its thread-local storage.
Open each registered index for the current worker, returning zero on
success. Clean up a failed open before returning an error. Workers wait
until all opens succeed before reading packets. A failed startup unwinds
successful opens in reverse order on each thread. A ruleset reload uses
the same workers. Each close runs on the opening thread.

Each queued capture gets its own logger and EVE destination contexts.
Reloading a tenant replaces compiled conditions while keeping the module
registered. The integration check combines both keywords with the C logger
and EVE destination, rejects a bad tenant reload and verifies both jobs
through the control socket.

## Regular expressions and static clients

The host evaluates byte-oriented patterns through the Rust wrapper in
`engine/pcre`. PCRE2 owns the compiled program and match context. Rust
shares immutable handles between workers, allocates independent match
data for each iterator and releases all three resources on drop. Names
are copied while the compiled program is live. Match bytes borrow the
original subject. Limit or allocation errors cannot satisfy a negated
pattern. The application retains control of scheduling and rule actions.

On Linux, use `libsuricata-config --libs --static` when linking the
archive. It includes `-lpcre2-8` after the archive along with the other
native dependencies. Shared clients continue to use the same
`sc_run_v1` entry point. The example build and staged release checks
exercise the clients separately.

## Host packet processing

The custom and live examples share [worker.h](../examples/lib/worker.h).
After installing, compile a host with the installed flags and libpcap.

```sh
cc examples/lib/custom/rust-engine.c $(libsuricata-config --cflags --libs) -lpcap -o custom
cc examples/lib/live/rust-engine.c $(libsuricata-config --cflags --libs) -lpcap -o live
./custom -c suricata.yaml -S local.rules -l logs -- input.pcap
./live -c suricata.yaml -S local.rules -l logs -i eth0 -i eth1
```

Open a session with one or more unique device names and their link types.
The host owns capture, BPF filtering, packet order and shutdown signals.
The Rust worker owns reassembly, rules, flow state and output. It accepts
one frame at a time. One session can track flows across devices with
`livedev.use-for-tracking` disabled. Separate sessions need separate
outputs and a stable flow-to-session assignment. The live example polls
all devices from one host thread. The engine services idle timers at
100 ms intervals. Use command replay for offline file and PCAP counters.

The Rust equivalent is `suricata::host::Session`. Both interfaces
copy each frame into reusable worker storage. Keep the original mutable
frame valid and exclusive until the call returns. A rate filter can
choose the original action, retain the proposed action or supply a new
action. It runs on the submitting thread and borrows the change and
user context only for that call. Never reenter the same worker.

Pass `--simulate-ips` for inline decisions. After a successful return,
check blocked first. Apply the returned mark mask to accepted packets.
An accepted replacement updates the original frame and its checksums.
The caller controls forwarding. The example counts the results without
sending traffic. The alert count covers delivery during that frame.
Deferred flow and transaction records can also be written during drain.
On an error, discard the verdict and close. Closing consumes the handle,
ends input, drains flows, flushes output and joins the worker. A nonzero
close result reports a processing or shutdown error.

## Observers and EVE fields

The [C logger](../examples/plugins/c-custom-loggers/rust-engine.c) reads
ScObservationV1. Packet notifications borrow the decoded frame before
tracking. A tracked flow receives start once, update on each tracked
packet and end after the final flow output. DNS callbacks borrow the
complete parsed message without the TCP length prefix. Byte spans and
record pointers expire on return. Copy anything needed later.

The [Rust example](../examples/plugins/rust/src/rust-engine.rs) uses
`suricata_plugin::api` and [typed storage](plugin/storage.rs). The logger
owns a `Storage<Flow, Host, Pair, Worker>` for the opening thread. Replace
storage registration IDs with fields in those types, using `Option<T>`
for a field that starts empty. The `on_flow` method initializes by flow
ID on start and lends the same value to updates and DNS callbacks.
It removes the entry on end, lends it to the final callback and then
drops it. An unknown update returns `None`. The host map uses IP addresses
and `IpPair::new` canonicalizes the two endpoints in either direction.
The logger controls retention of host and pair entries. Each removal
runs the value's destructor. Closing the context drops remaining entries
and worker state.

The example EVE filetype writes JSON to stdout, which can also carry
engine notices. When using the supplied YAML, add
`--set logging.outputs.0.console.enabled=no` to send diagnostics only to
the configured file.

Logger state belongs to the opening thread. The engine uses an
ordered worker when these hooks are active. Enrichment sees one complete
serialized event at a time, including stats. Write a JSON object of at
most 65,536 bytes into the supplied storage. Return the exact byte count
or zero to leave the event unchanged. Existing keys are protected, so a
second writer of the same field fails. A callback failure stops processing.
Close releases the context even if some flows did not reach end.

For Rust clients, `Observation::flow()` returns a read-only view of
the endpoints, protocol and counters. It returns `None` for packet events
delivered before flow lookup. Use `api::enrich` inside the exported
`sc_logger_enrich_v1` callback to build a separate map of EVE additions.
A failed closure produces no fields. The example returns zero to keep
the original event. A plugin can instead signal failure with a negative
length. For parser transaction event names, derive
`suricata_derive::NativeAppLayerEvent` and use `from_string`, `as_u8`,
`from_id` and `as_str` for lookup in either direction. Event IDs follow
declaration order.

## TCP message parsers

Build the workspace and load the [example](../examples/plugins/altemplate/src/rust-engine.rs)
with the original YAML, rules and SV capture.

```sh
target/debug/suricata --plugin "$PWD/target/debug/libsuricata_altemplate.so" \
    -c examples/plugins/altemplate/altemplate.yaml \
    -S examples/plugins/altemplate/altemplate.rules -k none \
    -r ../../verify/master/tests/app-layer-template/input.pcap -l logs
```

The registration record supplies a name and default TCP port. Normal
protocol settings control detection ports, enablement and max-tx.
A module must tolerate concurrent calls and keep no borrowed pointers.
Probe claims a flow. Parse reports one consumed record and a UTF-8 body
inside it, the total bytes needed for a partial record or malformed
input. The engine checks progress and bounds, owns partial data and gap
recovery, pairs replies in order and manages transaction IDs, inspection,
alerts, EVE and counters. The parser contract covers ordered UTF-8
request/reply traffic. Arbitrary protocol state machines, binary
inspection buffers and custom transport bindings require further work.

The protocol example exercises CLI and YAML loading, inventory,
`requires:keyword`, rule headers, sticky buffers, application protocol
matching and both single and autofp execution. The shared libraries for
the examples are built by Cargo and supplied by the plugin author at
deployment. The operator package contains the engine, its libraries and
versioned C header.
