# Packet, DNS and flow loggers

Build the two independent [example modules](../) from the repository root.

```sh
cc -Iengine -shared -fPIC examples/plugins/c-custom-loggers/rust-engine.c -o target/loggers.so
cc -Iengine -shared -fPIC examples/plugins/c-custom-loggers/packet-keyword.c -o target/keywords.so
```

Load `loggers.so` to print packet, flow and DNS observations to standard
error. Each worker owns its counters and prints a summary at close.

Load `keywords.so` to add `example.ttl` and `example.dport` to signatures.
[The keyword test](../../../engine/check_keyword_plugin.py) demonstrates
argument checks, matching and worker teardown.
