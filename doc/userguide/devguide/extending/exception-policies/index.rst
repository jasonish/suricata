.. _devguide-exception-policies:

Exception Policies
##################

This section offers an overview on the Suricata Exception Policies from a
development perspective, for those interested in extending them. For more on
usage, configuration etc, see the chapter `Exception Policies
<https://docs.suricata.io/en/latest/configuration/exception-policies.html>`_.

Exception Policies allow control on how the engine will behave when it reaches
exception scenarios where it could lose visibility into traffic being processed,
for instance.

Briefly, they give the ability to fail close or open, for a set of known
conditions, currently related to (This may be expanded by future work):

    - hitting memory capacity limits;
    - encountering application layer protocol errors;
    - picking a TCP session midstream.

When failing close or open, the chosen policies may affect:

    - individual packets, or
    - the whole flow.

In the Suricata documentation, it is common to refer to anything in this scope
as Exception Policies, but more strictly, what the engine proactively does when
it reaches any of those conditions is an Exception Policy.

Adding a New Policy
*******************

Decide whether the new action applies to a packet or persists for the
flow. The engine distinguishes exceptions encountered before allocating
a flow from those raised during parsing or reassembly.

.. literalinclude:: ../../../../../engine/flow.rs
   :language: rust
   :start-at: pub enum ParserPolicy
   :end-before: impl PacketPolicy

Check how ``ParserPolicy`` parses configuration values and how
``PacketPolicy`` selects a local override, the master policy or a built-in
default. Midstream pickup has its own validation in ``engine/midstream.rs``
because the setting also affects whether a session can be picked up.

.. literalinclude:: ../../../../../engine/midstream.rs
   :language: rust
   :start-at: pub enum Policy
   :end-before: impl Policy

Adding a New Exception Scenario
*******************************

Resolve the configured policy before processing packets. At the point
where inspection fails, apply the decision to the affected packet or
flow. Check the drop reason, exception counters and EVE fields in both
IDS and IPS modes. Verify that later packets and flows carry only the
decisions relevant to them.

Update ``suricata.yaml.in``, the configuration and exception policy
chapters, and the EVE schema in ``etc/schema.json`` along with the code.

Testing
*******

For any significant fixes or new features, tests are required. For Exception
Policies, please add Suricata-Verify tests. To learn more about testing Suricata
refer to:

    - :ref:`Suricata Testing: Suricata Verify<testing-suricata-verify>`
    - Suricata-verify: https://github.com/OISF/suricata-verify/blob/master/README.md
    - Suricata Testing 101 - Building Robust Security Tools (SuriCon 2024 talk
      by Haleema Khan and Modupe Falodun): https://www.youtube.com/watch?v=9gOGkrSIcXQ
