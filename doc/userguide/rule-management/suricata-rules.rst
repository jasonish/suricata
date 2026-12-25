Rule Management with suricata-rules
===================================

``suricata-rules`` is a tool to download and manage rules that is included with
Suricata. It does the same job as ``suricata-update``, but does not need Python.

To download the enabled rulesets, or the Emerging Threats Open ruleset if none
are enabled:

::

    sudo suricata-rules update

Unlike ``suricata-update`` nothing is updated without the ``update`` command.

The new rules are tested with Suricata. If that fails the previous rules are
restored.

To see which rulesets are available, and to enable one of them:

::

    sudo suricata-rules update-sources
    sudo suricata-rules list-sources
    sudo suricata-rules enable-source oisf/trafficid
    sudo suricata-rules update

See :doc:`../manpages/suricata-rules` for all commands and options.

Coming from suricata-update
~~~~~~~~~~~~~~~~~~~~~~~~~~~

``suricata-rules`` uses the same files as ``suricata-update``: the enabled
sources and the output in ``/var/lib/suricata``, the configuration file
``/etc/suricata/update.yaml``, and the filters in ``disable.conf``,
``enable.conf``, ``drop.conf`` and ``modify.conf``. An existing setup can be
used without changes.

The differences are:

- The ``update`` command is required to update the rules.
- The ``--yaml-fragment``, ``--sid-msg-map`` and ``--sid-msg-map-2`` options are
  not available.
- There is no ``--show-advanced`` option, use ``--help`` instead of ``-h`` to
  see all options.
