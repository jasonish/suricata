# TCP message parser

Follow [the build instructions](../) and load
`target/debug/libsuricata_altemplate.so`. [The configuration](altemplate.yaml)
enables TCP detection on port 7000 and logs transactions, alerts and flows.
[The rule](altemplate.rules) matches on the `altemplate.buffer` sticky buffer.

See [the integration test](../../../engine/check_protocol_plugin.py)
for fragmented messages, parser configuration and rule validation.
