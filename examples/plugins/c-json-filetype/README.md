# Custom EVE destination

Build the [example module](../) from the repository root.

```sh
cc -Iengine -shared -fPIC examples/plugins/c-json-filetype/rust-engine.c -o target/example.so
```

Load the module and set `filetype: example` under the desired `eve-log`
output. Direct console diagnostics elsewhere to keep standard output
available for JSON. The module writes one line per record and prints
the number of records to standard error when each destination closes.
