EVE Filetypes
#############

Introduction
************

The Suricata EVE/JSON output supports filetypes to extend how
EVE records are processed and delivered. Custom filetypes
provide alternatives to standard file output by implementing a
file-like interface that Suricata can write to. These filetypes can
send events to databases, sockets, or other destinations, and can even
perform custom processing on the output before storing it.

EVE Filetype Life Cycle
***********************

The host opens a separate context for each destination. It passes the
configured name as a borrowed byte string. Return null to decline the
name. The first module to accept a name handles that destination.

.. literalinclude:: ../../../../../engine/suricata-rust.h
   :language: c
   :start-at: void *sc_eve_open_v1
   :end-at: int sc_eve_close_v1

Each write receives one serialized event without a newline. Copy any
bytes needed after return. The engine closes each successful open once,
including after a write failure. Write and close both return zero on
success. A nonzero return stops processing.

Example
*******

Build the shared object in ``examples/plugins/c-json-filetype`` and
substitute its absolute path in this configuration.

.. code-block:: yaml

   plugins:
     - /path/to/example.so
   outputs:
     - eve-log:
         enabled: yes
         filetype: example
         types: [alert, flow]

The example writes records to standard output. Disable console logging
when another program consumes this stream as JSON.

.. literalinclude:: ../../../../../examples/plugins/c-json-filetype/rust-engine.c
   :language: c
   :start-at: void *sc_eve_open_v1
