# Single-packet capture source

Build and load the [example module](../) from the repository root.

```sh
cc -Iengine -shared -fPIC examples/plugins/ci-capture/rust-engine.c -o target/capture.so
target/debug/suricata --plugin "$PWD/target/capture.so" --capture-plugin ci-capture -c engine/suricata.yaml -l target
```

The source supplies [a DNS request](dns-request.h) once, then reports end of
input. Add `--capture-plugin-args fail` to test handling of a source error.
