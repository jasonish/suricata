# C++ command client

The C++ host calls the same `sc_run_v1` entry point as the C client.
Suricata runs to completion before returning the command's exit status.

Follow the [installation assumptions](../) and supply an existing
configuration, rule file, log directory and input.

```sh
c++ examples/lib/cplusplus/rust-engine.cpp -o target/cplusplus $(libsuricata-config --cflags --libs)
target/cplusplus -c suricata.yaml -S local.rules -l logs -r input.pcap
```
