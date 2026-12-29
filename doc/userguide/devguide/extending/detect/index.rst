Detection
#########

.. toctree::
   :maxdepth: 1

   transforms.rst

Rate Filter Callback
********************

An embedded host can override the action proposed by a rate filter on
a signature hit. Supply the callback and a caller-owned context to
``sc_worker_packet_v1`` for each packet. A null callback accepts the
engine's decisions.

The Callback
============

The worker calls the host on the submitting thread when a rate filter
changes an action. The change identifies the rule and carries both the
original and proposed actions.

.. literalinclude:: ../../../../../engine/suricata-rust.h
   :language: c
   :start-at: enum { SC_ACTION_KEEP
   :end-at: typedef uint32_t (*ScRateFilterV1)

Callback Registration
=====================

The offline and live clients in ``examples/lib`` use the same callback.
Both accept the proposed action and count changes for the final report.

.. literalinclude:: ../../../../../examples/lib/worker.h
   :language: c
   :start-at: static uint32_t RateFilter
   :end-at: }

The context must remain valid until packet processing returns. The
callback may run more than once for a packet with multiple rule hits.

.. literalinclude:: ../../../../../examples/lib/worker.h
   :language: c
   :start-at: ScVerdictV1 verdict
   :end-at: return -1;
   :dedent: 4
