*******************************
Application Layer Frame Support
*******************************

.. contents:: Table of Contents

Baseline
========

- `Suricata rules format <https://docs.suricata.io/en/latest/rules/intro.html>`_

General Concepts
================

Frame support was introduced with Suricata 7.0. Up until 6.0.x, Suricata's architecture and state of parsers meant that the network traffic available to the detection engine was just a stream of data, without detail about higher level parsers.

.. note:: For Suricata, *Frame* is a generic term that can represent any unit of network data we are interested in, which could be comprised of one or several records of other, lower level protocol(s). Frames work as "stream annotations", allowing Suricata to tell the detection engine what type of record exists at a specific offset in the stream.

The normal pipeline of detection in Suricata implied that:

- Certain rules could be quite costly performance-wise. This happened because the same stream could be inspected several times for different rules, since for certain signatures the detection is done when Suricata is still inspecting a lower level stream, not the application layer protocol (e.g., *TCP* traffic, in place of *SMB* one);
- Rules could be difficult and tedious to write (and read), requiring that writers went in byte-detail to express matching on specific payload patterns.

What the Frame support offers is the ability to "point" to a specific portion of stream and identify what type of traffic Suricata is looking at. Then, as the engine reassembles the stream, one can have "read access" to that portion of the stream, aggregating concepts like what type of application layer protocol that is, and differentiating between ``header``, ``data`` or even protocol versions (*SMB1*, *SMB2*...).

The goal of the stream *Frame* is to expose application layer protocol `PDUs <https://en.wikipedia.org/wiki/Protocol_data_unit>`_ and other such arbitrary elements to the detection engine directly, instead of relying on Transactions. The main purpose is to bring *TCP data* processing times down by specialising/ filtering down traffic detection.

Adding Frame Support to a Parser
================================

Choose frame names for sections that a rule writer can identify, such as
a complete protocol data unit (``pdu``), its header (``hdr``) or the
payload (``data``). A single message may have several overlapping frames.
Record the position of each section when parsing the message, while the
original bytes and the stream position are available.

The engine represents a frame with a borrowed view. Its length describes
the whole section. The available bytes may contain only a preview. Keep
the frame ID stable across updates and include the transaction ID when
the association is known.

.. literalinclude:: ../../../../../engine/frames.rs
   :language: rust
   :start-at: pub struct Frame<
   :end-at: }

SIP example
-----------

In ``engine/sip.rs``, the parser locates a named part of the message and
combines its start position with the stream offset. The logged preview
is bounded independently of the bytes used by detection.

.. literalinclude:: ../../../../../engine/sip.rs
   :language: rust
   :start-at: pub fn view(
   :end-before: pub fn matches(
   :dedent: 4

Expose the frame name to rule validation and make the corresponding
bytes available for matching. Verify the name, direction, offset,
length and transaction association in EVE. Check both complete messages
and messages split across packets. The comparisons in
``engine/check_frames.py`` exercise frame rules and their output.

Visual context
==============

As the stream buffer advances, a frame can start before the current
window. The relative position in the diagram changes while the absolute
offset still identifies the same bytes.

.. code-block:: text

    Start:
    [ stream ]
      [ frame   ...........]
       rel_offset: 2
       len: 19

    Slide:
         [ stream ]
    [ frame ....          .]
     rel_offset: -10
     len: 19

    Slide:
                [ stream ]
    [ frame ...........    ]
     rel_offset: -16
     len: 19

The way the engine handles stream frames can be illustrated as follows:

.. image:: img/StreamFrames.png
   :scale: 80
