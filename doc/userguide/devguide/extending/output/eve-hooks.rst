EVE Hooks
#########

A logger can add fields to an EVE record before it is written. It
receives the serialized event and its flow ID. The ID is zero for an
event without a flow, such as a statistics record.

C API
*****

Export these functions in a shared module and load it with ``--plugin``
or the YAML ``plugins`` list. Use the context returned by open for
per-worker state. A null context reports a startup failure.

.. literalinclude:: ../../../../../engine/suricata-rust.h
   :language: c
   :start-at: void *sc_logger_open_v1
   :end-at: int sc_logger_close_v1

The enrichment callback writes a single JSON object of additions. Respect
the supplied capacity, currently 65,536 bytes. Return zero to leave the
event unchanged. Invalid JSON, conflicting keys or a negative return value
stop processing. The engine owns all input and output buffers.

Example
=======

The Rust plugin in ``examples/plugins/rust`` places its fields under
``rust_wrapped``. The callback checks the available space and returns an error on
overflow. If serialization fails, the example skips enrichment for
that record.

.. literalinclude:: ../../../../../examples/plugins/rust/src/rust-engine.rs
   :language: rust
   :start-at: pub unsafe extern "C" fn sc_logger_enrich_v1
   :end-before: /// # Safety
