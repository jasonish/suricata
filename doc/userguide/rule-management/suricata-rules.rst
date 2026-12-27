Rule Management with suricata-rules
===================================

``suricata-rules`` is a tool to download and manage rules that is included with
Suricata. It does the same job as ``suricata-update``, but does not need Python.

To download the enabled rulesets, or the Emerging Threats Open ruleset if none
are enabled:

::

    sudo suricata-rules update

Nothing is updated without the ``update`` command.

The new rules are tested with Suricata. If that fails the previous rules are
restored.

To see which rulesets are available, and to enable one of them:

::

    sudo suricata-rules update-sources
    sudo suricata-rules list-sources
    sudo suricata-rules enable-source oisf/trafficid
    sudo suricata-rules update

See :doc:`../manpages/suricata-rules` for all commands and options.

On Windows
~~~~~~~~~~

On Windows the enabled sources and the output are in
``%LOCALAPPDATA%\suricata``, so ``suricata-rules`` can be used without
administrator rights. Suricata does not look for rules there by default, so set
``default-rule-path`` in ``suricata.yaml`` to the ``rules`` directory in it, or
use the ``-S`` option of Suricata.

Coming from suricata-update
~~~~~~~~~~~~~~~~~~~~~~~~~~~

``suricata-rules`` uses the same files as ``suricata-update``: the enabled
sources and the output in ``/var/lib/suricata``, the configuration file
``/etc/suricata/update.yaml``, and the filters in ``disable.conf``,
``enable.conf``, ``drop.conf`` and ``modify.conf``. An existing setup can be
used without changes.

The ``suricata-update`` command is still installed, as a link to
``suricata-rules``. When called by that name the rules are updated if there is
no other command, so existing scripts and scheduled jobs keep working:

::

    sudo suricata-update

The differences are:

- With ``suricata-rules`` the ``update`` command is required to update the
  rules.
- The ``--yaml-fragment``, ``--sid-msg-map`` and ``--sid-msg-map-2`` options are
  not available with either name, and using them is an error.
- There is no ``--show-advanced`` option, use ``--help`` instead of ``-h`` to
  see all options.
