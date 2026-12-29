# Example plugins

Run `cargo build` at the repository root. On Linux the Rust modules are
built under `target/debug`. Build the C modules using the commands in
their directories, also from the repository root.

| Module | Capability |
| --- | --- |
| [Custom loggers and keywords](c-custom-loggers/) | Observe packets, DNS and flows or register rule options. |
| [EVE filetype](c-json-filetype/) | Receive JSON records from selected EVE destinations. |
| [Capture source](ci-capture/) | Return one packet and signal end of input. |
| [Rust logger](rust/) | Track per-flow state and extend EVE. |
| [Application protocol](altemplate/) | Parse TCP messages, inspect transactions and log events. |

Use `--plugin /absolute/path/to/module.so` or list the path under
`plugins` in YAML. Only load trusted modules. They run inside the
Suricata process. See [the migration guide](../../engine/INTEGRATIONS.md)
for ownership and lifecycle details. Run [the integration checks](../../engine/check_embed.sh)
with Suricata-Verify at `../../verify/master`.
