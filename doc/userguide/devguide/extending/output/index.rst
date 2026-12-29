Output
======

Low Level Logging
-----------------

Choose the interface that supplies the data you need. The declarations
in ``engine/suricata-rust.h`` define the plugin ABI. The examples under
``examples/plugins`` are built and exercised by ``engine/check_embed.sh``.

Packet and Flow Loggers
~~~~~~~~~~~~~~~~~~~~~~~

Load a logger to observe packets, tracked flows and DNS messages. Open
allocates worker state and close consumes it. A nonzero event or close
result stops processing. A module can also enrich EVE without subscribing
to observations.

.. literalinclude:: ../../../../../engine/suricata-rust.h
   :language: c
   :start-at: void *sc_logger_open_v1
   :end-at: int sc_logger_close_v1

The C example counts notifications and reports the totals on close.

.. literalinclude:: ../../../../../examples/plugins/c-custom-loggers/rust-engine.c
   :language: c
   :start-at: int sc_logger_close_v1

See :doc:`../flow-lifecycle-callbacks` for per-flow storage and
:doc:`eve-hooks` for adding fields to a record.

Transactions, Files and Statistics
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Select the required event types under ``outputs.eve-log`` and register
a :doc:`custom destination <eve-filetypes>` to receive the resulting
JSON. A DNS observation also carries the message bytes without the TCP
length prefix. An EVE file record carries metadata. Enable file storage
separately when a consumer needs the extracted file.

The observer ABI does not provide a general callback for arbitrary
parser state, reassembled stream chunks or extracted file bytes.
The example in ``examples/plugins/altemplate`` demonstrates a module
that parses its own TCP messages. See :ref:`libsuricata` for loading
and testing modules.
