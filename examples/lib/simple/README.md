# C command client

The host keeps the arguments alive until `sc_run_v1` returns and
propagates its exit status. [utilities.c](utilities.c) is a standalone
example of address compression, duration parsing and file hashing.

Follow the [installation assumptions](../) and supply an existing
configuration, rule file, log directory and input.

```sh
cc examples/lib/simple/rust-engine.c -o target/simple $(libsuricata-config --cflags --libs)
target/simple -c suricata.yaml -S local.rules -l logs -r input.pcap
```
