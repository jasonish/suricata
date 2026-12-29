# Host-supplied offline packets

The host opens a libpcap file and passes each packet to one worker.
[worker.h](../worker.h) shows how to use mutable packet storage, handle
rate filter notifications, inspect verdicts and close the worker.
The host reports a summary on standard error.

Follow the [installation assumptions](../) and supply an existing
configuration, rule file, log directory and input.

```sh
cc examples/lib/custom/rust-engine.c -o target/custom $(libsuricata-config --cflags --libs) -lpcap
target/custom -c suricata.yaml -S local.rules -l logs -- input.pcap
```
