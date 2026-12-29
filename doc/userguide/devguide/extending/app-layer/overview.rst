Application Layer Overview
##########################

.. contents:: Table of Contents

An application protocol connects three parts of the engine. The parser
identifies message boundaries and updates per-flow state. Detection reads
the fields available at each stage of a :doc:`transaction <transactions>`.
The logger writes EVE records that downstream consumers can correlate with
alerts and flows.

Choose an integration
*********************

Start with a capture and write down which messages form a transaction.
Include a partial message, two messages in one TCP segment and a stream
that ends before a reply arrives.

* For a TCP protocol with one UTF-8 body per message and replies in request
  order, see the ``altemplate`` plugin in :doc:`parser`. The engine handles
  stream delivery, request and reply pairing, a sticky buffer, transaction
  logging and counters. The plugin supplies a probe and a decoder.
* For a built-in protocol, start with ``engine/template.rs`` and
  ``rust/src/applayertemplate/native.rs``. The built-in parser uses the
  same transaction model as the example plugin. Protocols with different
  transports, message relationships or inspection stages need their own
  state. For example, HTTP/2 tracks concurrent streams by identifier.
  See :doc:`app-layer-frames` for inspection of individual frames.

Keep the byte parser independent of the driver. The built-in example in
``rust/src/applayertemplate/parser.rs`` accepts a byte slice and returns
the unconsumed suffix along with the message. This makes the parser
testable with ``cargo test`` from the repository root.

Verify the integration
**********************

Check both protocol lists, the rule keywords and the effects of enabling,
disabling and moving detection ports. Compare alert order, directions,
flow and transaction identifiers, transaction events and application
counters. A successful probe alone only verifies protocol selection.

On Linux, with Suricata-Verify checked out at ``../../verify/master``,
run the following from the repository root. Choose an unused output path.
The check creates the directory and keeps the run logs there.

.. code-block:: console

   $ cargo build
   $ python3 -B engine/check_protocol_plugin.py target/debug target/protocol-example

The check loads ``libsuricata_altemplate.so``, compares the example with
the built-in template on the same capture, then tests split and pipelined
messages with a changed port and both single and autofp modes. See
``engine/INTEGRATIONS.md`` for module ownership and lifecycle requirements.
