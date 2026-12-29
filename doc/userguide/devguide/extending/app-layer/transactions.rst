.. _transactions:

************
Transactions
************

.. contents:: Table of Contents

Choose a unit of work
=====================

A transaction groups the data that detection and logging need for one
operation. A flow can carry many transactions. Pick the boundary that
lets a rule inspect related fields together. Document when fields become
available, when the logger can emit a record and when the parser can
release its state. These points may occur on different packets.

A DNS request can form a transaction on its own.

.. image:: diagrams/DnsUnidirectionalTransactions.png
   :width: 600
   :alt: A DNS request completes a transaction without waiting for a response.

An HTTP/2 stream can carry a request and its response. Several streams
may be active on the same flow. The diagram shows one of them.

.. image:: diagrams/HTTP2BidirectionalTransaction.png
   :width: 600
   :alt: An HTTP/2 request and reply belong to the same transaction.

A TLS handshake can require several messages before the relevant
metadata is available to the logger.

.. image:: diagrams/TlsHandshake.png
   :width: 600
   :alt: Multiple client and server messages advance one TLS handshake.

Follow a template transaction
=============================

The built-in template and the :doc:`example plugin <parser>` share the
state defined in ``rust/src/applayertemplate/native.rs``. Each flow owns
a queue of pending transactions. The plugin only decodes individual
messages.

.. image:: diagrams/TemplateTransaction.png
   :width: 600
   :alt: One request and one reply complete a template transaction.

.. literalinclude:: ../../../../../rust/src/applayertemplate/native.rs
   :language: rust
   :start-at: pub struct Transaction {
   :end-before: #[derive(Debug

#. **Receive the request.** The parser assigns the next flow-local
   identifier, starting at zero. It owns a copy of the message body.
   A single delivery may enqueue several requests. A partial request
   remains in the stream until enough data arrives.
#. **Inspect available fields.** In ``engine/template.rs``,
   ``State::inspect`` can present the request buffer to ordinary rules
   before the reply. The ``request_inspected`` flag prevents a repeat
   match when the reply completes the transaction. Rules with explicit
   hooks run at their selected stage.
#. **Pair the reply.** The reply fills the oldest unanswered request.
   A protocol that allows replies out of order needs a key such as a
   stream identifier to choose the right transaction.
#. **Log and retire.** Completion makes the transaction eligible for
   logging. Stream shutdown can also expose an unanswered request.
   The ``logged`` flag prevents duplicate transaction records. The
   engine removes entries from the front of the queue once both
   directions have been inspected. It can retain the last transaction
   for packet metadata lookup.

Check resource limits and incomplete streams
============================================

Set limits on both the number of transactions and the bytes retained.
The template defaults to 256 pending transactions, configurable through
``app-layer.protocols.template.max-tx``. A plugin uses its registered
name in place of ``template``. The template stops parsing once the
queue reaches the configured limit or adding a message would exceed
2 MiB of retained bodies.

After a stream gap, the template probes the next available data in that
direction before resuming. A successful probe cannot prove that an
arbitrary byte boundary starts a new message. Decide which gaps your
protocol can handle from known framing information. Test stream shutdown,
missing replies, gaps and queue limits alongside complete exchanges.
Compare transaction counts, parser errors and alert associations as well
as the message bodies.
