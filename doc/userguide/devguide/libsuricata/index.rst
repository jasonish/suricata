.. _libsuricata:

LibSuricata and Plugins
=======================

Using Suricata as a Library
---------------------------

Build the workspace with ``cargo build``. On Linux the shared library
is ``target/debug/libsuricata_embed.so``. For an installed library use
``libsuricata-config --cflags --libs`` to obtain compiler and linker
options. Add ``--static`` for the static library and its dependencies.
Recompile existing clients against ``suricata-rust.h``.

The simplest client runs a command synchronously. Keep the argument
vector, including the program name, valid until the call returns.
The return value is the command's exit status.

.. literalinclude:: ../../../../examples/lib/simple/rust-engine.c
   :language: c

Host-provided packets
~~~~~~~~~~~~~~~~~~~~~

Use ``examples/lib/custom`` for an offline host and ``examples/lib/live``
for a host that polls libpcap devices. Register devices when opening
the worker. Supply a device index, timestamp in Unix microseconds,
writable frame and captured and original lengths for each packet.

.. literalinclude:: ../../../../engine/suricata-rust.h
   :language: c
   :start-at: ScWorkerV1 *sc_worker_open_v1
   :end-at: int sc_worker_close_v1

Serialize calls on each worker. Act on the verdict only after a
successful return. For an inline host use ``--simulate-ips`` and have
the host enforce blocking, replacement and marks. Close each opened
worker exactly once, including after a packet error.

Plugins
-------

List absolute module paths under ``plugins`` in YAML or repeat
``--plugin PATH`` on the command line. Modules execute in the engine
process with its privileges. Only load trusted code.

The examples under ``examples/plugins`` cover capture, packet keywords,
TCP message parsing, :doc:`flow observations <../extending/flow-lifecycle-callbacks>`,
:doc:`EVE enrichment <../extending/output/eve-hooks>` and
:doc:`output destinations <../extending/output/eve-filetypes>`.
See ``engine/INTEGRATIONS.md`` for ownership and error handling for
each interface. Run ``engine/check_embed.sh`` at the repository root
with Suricata-Verify checked out at ``../../verify/master``.
