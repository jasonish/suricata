# Rust logger and EVE enrichment

Follow [the build instructions](../) and load
`target/debug/libsuricata_rust_plugin.so`. [The logger](src/rust-engine.rs)
tracks packet counts by flow, adds a `rust_wrapped` object to EVE and
reports flow totals at close. Run `cargo test -p suricata-rust-plugin`
to check the lifetime of per-flow storage.
