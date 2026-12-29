# Host-supplied live packets

Choose a device you have permission to capture on. Repeat `-i` to
register more devices. The host polls libpcap handles, sends packets
through [the shared worker code](../worker.h) and handles SIGINT and
SIGTERM. Each verdict contributes to the final summary.

Follow the [installation assumptions](../) and supply an existing
configuration, rule file, log directory and input.

```sh
cc examples/lib/live/rust-engine.c -o target/live $(libsuricata-config --cflags --libs) -lpcap
target/live -c suricata.yaml -S local.rules -l logs -i eth0
```
