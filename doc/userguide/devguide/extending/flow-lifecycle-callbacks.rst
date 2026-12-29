Flow Life Cycle Callbacks
#########################

Flow lifecycle callbacks let plugins and library users observe when
Suricata initializes a flow, updates a flow with a packet, and finishes
with a flow.

These callbacks are useful for maintaining plugin state that follows the
lifetime of a Suricata flow. For example, a plugin can allocate per-flow
state from the init callback, update it as packets are seen, and perform
final accounting from the finish callback.

Observer API
************

Load a trusted logger module with ``--plugin`` or the YAML ``plugins``
list. The engine opens a context for each worker. Export
``sc_logger_open_v1``, ``sc_logger_event_v1`` and ``sc_logger_close_v1``
from the module. The caller borrows the data for one notification.

.. literalinclude:: ../../../../engine/suricata-rust.h
   :language: c
   :start-at: enum { SC_LOG_PACKET
   :end-at: const uint8_t *data, size_t length);

Flow Init Callback
==================

On ``SC_LOG_FLOW_START``, allocate any per-flow state under the supplied
flow ID. A packet observation precedes lookup and can arrive without a
flow. Start and end notifications have no frame bytes.

Flow Update Callback
====================

Each ``SC_LOG_FLOW_UPDATE`` borrows a frame and supplies the current
directional counters. The flow addresses follow the original orientation
in both directions. Copy anything needed after return.

Flow Finish Callback
====================

``SC_LOG_FLOW_END`` follows the last flow output. Perform final accounting
and release the entry for that ID. The close function must also release
any remaining state if processing stops early.

Example
=======

The Rust logger in ``examples/plugins/rust`` uses typed storage. Its
``on_flow`` method gives the last observation access to the flow before
dropping it. The worker counters survive individual flows.

.. literalinclude:: ../../../../examples/plugins/rust/src/rust-engine.rs
   :language: rust
   :start-at: fn observe(
   :end-before: fn extra(
   :dedent: 4

See :ref:`libsuricata` for building and testing the modules.
