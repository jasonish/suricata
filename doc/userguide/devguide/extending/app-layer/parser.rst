*******
Parsers
*******

Register a TCP message parser
=============================

The Rust example in ``examples/plugins/altemplate/src/rust-engine.rs``
exports three functions. The shared definitions live in
``engine/plugin/api.rs`` and the loader in ``engine/plugin/protocol.rs``.
The module runs inside the process and must be trusted. Keep all borrowed
pointers within the call, allow concurrent calls from workers and prevent
panics from crossing the ABI boundary.

``sc_protocol_register_v1``
    Write the protocol name and default TCP port into the registration
    slot. Return zero on success. Use a unique, NUL-terminated name of
    at most 31 bytes starting with a lowercase ASCII letter. Subsequent
    characters may be lowercase letters, digits, hyphens or underscores.
    The default port must be nonzero. The example uses ``altemplate``
    and port 7000.

``sc_protocol_probe_v1``
    Return one to claim the input. The example recognizes decimal digits
    followed by a colon within the first ten bytes. The engine applies
    the configured detection ports before calling the probe.

``sc_protocol_parse_v1``
    Decode one message from the start of the borrowed slice. The first
    argument is zero for a request and one for a reply. Write the result
    into the supplied ``Message``. The example uses the same format in
    both directions and delegates to this helper.

.. literalinclude:: ../../../../../examples/plugins/altemplate/src/rust-engine.rs
   :language: rust
   :start-at: fn parse(
   :end-before: /// # Safety

Interpret the result
====================

.. list-table::
   :header-rows: 1

   * - Return value
     - Meaning
     - Required fields
   * - ``1``
     - Complete message
     - ``consumed`` covers at least one byte and fits in the input.
       ``offset`` and ``length`` locate the UTF-8 body within that prefix.
   * - ``0``
     - Incomplete message
     - ``needed`` is the minimum **total** input length for another
       attempt. It must exceed the current slice length.
   * - ``-1``
     - Invalid message
     - No fields required. The template stops parsing this flow.

For example, ``11:Hello`` needs 14 bytes in total. With
``11:Hello World3:Bye`` the first call consumes 14 bytes and returns
the 11-byte body at offset 3. The host passes the remaining ``3:Bye``
to the next call. It retains incomplete input between deliveries.

The host treats invalid UTF-8 as an invalid message. An unknown status,
impossible length or out-of-range body is a plugin error. Test these
conditions separately from ordinary incomplete input.

Expose the message to rules
===========================

The settings in ``examples/plugins/altemplate/altemplate.yaml`` enable
the protocol, set its detection port and select its EVE type. Loading the
module also registers ``altemplate.buffer``. The example rules inspect
the message body without the length prefix.

.. literalinclude:: ../../../../../examples/plugins/altemplate/altemplate.rules
   :language: text

See :doc:`transactions` for the lifetime of these buffers and :doc:`overview`
for a runnable check.
