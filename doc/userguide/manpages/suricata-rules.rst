Suricata Rules
==============

SYNOPSIS
--------

**suricata-rules** [OPTIONS] <COMMAND>

DESCRIPTION
-----------

Suricata rule download and management tool.

Nothing is done without a command. Use the ``update`` command to update the
rules.

OPTIONS
-------

These options can be used with all commands.

.. option:: -v, --verbose

   Be more verbose.

.. option:: -q, --quiet

   Be quiet, warning and error messages only.

.. option:: -D, --data-dir <DIRECTORY>

   Data directory, by default ``lib/suricata`` in the *localstatedir* of
   Suricata, normally ``/var/lib/suricata``. On Windows the default is
   ``%LOCALAPPDATA%\suricata``. Can also be set with the environment variable
   ``DATA_DIRECTORY``.

.. option:: -c, --config <FILENAME>

   Configuration file, by default ``/etc/suricata/update.yaml`` if it exists.

.. option:: --suricata-conf <FILENAME>

   Suricata configuration file, used to find the protocols and variables that
   are available to rules.

.. option:: --suricata <PATH>

   Path to the Suricata program. By default it is looked for in the directory
   of this program, and then in the path.

.. option:: --suricata-version <VERSION>

   Override the Suricata version.

.. option:: --user-agent <USER-AGENT>

   Set a custom user agent. If empty no user agent is sent.

.. option:: --no-check-certificate

   Disable TLS certificate verification.

.. option:: -h, --help

   Print help. Use ``--help`` to include the less common options.

.. option:: -V, --version

   Print version.

COMMANDS
--------

update
~~~~~~

Fetch the rules from the enabled sources, apply the filters, and write the
rules to the output directory. The rules are then tested with Suricata. If the
test fails, the previous rules are restored.

If no sources are enabled the Emerging Threats Open rules are used.

.. option:: -o, --output <DIRECTORY>

   Directory to write rules to, by default ``rules`` in the data directory.

.. option:: -f, --force

   Force operations that might otherwise be skipped, like downloading a file
   that was not changed, or testing if there are no changes.

.. option:: --disable-conf <FILENAME>

   Filename of rule disable filters.

.. option:: --enable-conf <FILENAME>

   Filename of rule enable filters.

.. option:: --modify-conf <FILENAME>

   Filename of rule modification filters.

.. option:: --drop-conf <FILENAME>

   Filename of drop rule filters.

.. option:: --no-reload

   Don't run the reload command.

.. option:: --no-test

   Don't test the rules with Suricata.

.. option:: --offline

   Run offline using the most recent cached rules.

.. option:: --fail

   Strictly fail and exit in case of an error. By default a source that fails
   to download is skipped, or the last download of it is used.

.. option:: --url <URL>

   URL to use, in addition to the enabled sources. Can be specified multiple
   times.

.. option:: --etopen

   Use the Emerging Threats Open rules, in addition to other sources.

.. option:: --local <PATH>

   Local rule file or directory, in addition to those in the configuration
   file. May be a pattern like ``/rules/*.rules``. Can be specified multiple
   times.

.. option:: --ignore <PATTERN>

   Filenames to ignore, by default ``*deleted.rules``. Can be specified
   multiple times.

.. option:: --no-ignore

   Don't ignore any files.

.. option:: --no-merge

   Do not merge the rules into a single file.

.. option:: --threshold-in <FILENAME>

   Filename of a threshold configuration template. Lines with ``re:<REGEX>``
   are replaced with a line for each rule that matches.

.. option:: --threshold-out <FILENAME>

   Filename to write the processed threshold configuration to.

.. option:: --reload-command <COMMAND>

   Command to run after an update, if there are any changes.

.. option:: -T, --test-command <COMMAND>

   Command to test the rules with, instead of using ``suricata -T``. The
   environment variables ``SURICATA_PATH``, ``OUTPUT_DIR`` and
   ``OUTPUT_FILENAME`` are set for the command.

.. option:: --dump-sample-configs

   Write sample configuration files to the current directory.

update-sources
~~~~~~~~~~~~~~

Update the index of available sources.

list-sources
~~~~~~~~~~~~

List the sources in the index.

.. option:: --free

   List only freely available sources.

.. option:: --enabled

   List the enabled sources, like ``list-enabled-sources``.

.. option:: --all

   List all sources, including deprecated and obsolete.

list-enabled-sources
~~~~~~~~~~~~~~~~~~~~

List the enabled sources, including those from the configuration file.

enable-source <NAME> [PARAM=VALUE]...
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Enable a source from the index, or a source that was disabled. Parameters that
are required but not provided will be prompted for.

disable-source <NAME>
~~~~~~~~~~~~~~~~~~~~~

Disable a source. Its parameters are kept for when it is enabled again.

remove-source <NAME>
~~~~~~~~~~~~~~~~~~~~

Remove an enabled or disabled source, including its parameters.

add-source [NAME] [URL]
~~~~~~~~~~~~~~~~~~~~~~~

Add a source that is not in the index. The URL may contain
``%(__version__)s``, which is replaced with the version of Suricata.

.. option:: --http-header <HEADER>

   Additional HTTP header to send, for example
   ``"Authorization: Basic dXNlcjpwYXNz"``.

.. option:: --no-checksum

   Don't use a checksum to check for changes. By default the URL with ``.md5``
   added is checked before downloading the source again.

check-versions
~~~~~~~~~~~~~~

Check if the version of Suricata is up to date, using the source index.

SURICATA-UPDATE COMPATIBILITY
-----------------------------

This program is also installed as ``suricata-update``. When called by that
name it accepts the command line of Suricata-Update, and the ``update`` command
is used if there is no command.

Long options cannot be abbreviated. The ``--yaml-fragment``, ``--sid-msg-map``,
``--sid-msg-map-2`` and ``--show-advanced`` (``-s``) options are not supported.
Use ``--help`` instead of ``-h`` to include the less common options.

FILES
-----

/etc/suricata/update.yaml
   Configuration file.

/etc/suricata/{disable,enable,drop,modify}.conf
   Rule filters.

/var/lib/suricata/rules/suricata.rules
   The rules.

BUGS
----

Please visit Suricata's support page for information about submitting
bugs or feature requests.

NOTES
-----

* Suricata Home Page

    https://suricata.io/

* Suricata Support Page

    https://suricata.io/support/
