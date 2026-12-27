.. _Installation from GIT:

Installation from Git
=====================

Check out the revision you intend to test. Work at the root containing
``Cargo.toml`` and ``Cargo.lock``. See :ref:`installation` for the platform
dependencies and Linux installation layout.

.. code-block:: sh

    git rev-parse HEAD
    cargo build --locked
    cargo test --locked
    target/debug/suricata --build-info
    logdir=$(mktemp -d)
    target/debug/suricata -T -c engine/suricata.yaml -l "$logdir"

Cargo resolves the locked workspace from the repository root. Its
default members include the command-line tools, parsers, library and
plugin examples. Use a separate checkout for the previous C engine
when comparing an upgrade.

On Linux, ``sh engine/check_build.sh`` creates a source archive and
runs both bare Cargo commands in a fresh directory. It checks the
compiler options, release manifest and legacy test inventory. The
inventory comparison requires the recorded reference revision in the
local Git history.

Use a separate Suricata-Verify checkout for integration tests. The
survey command stages a copy of the binary and sample configuration
under ``target/``. It records per-case results and the revision of each
checkout. Install PyYAML and the dependencies of the chosen suite.

.. code-block:: sh

    python3 -B engine/survey.py --binary target/debug/suricata \
        --verify ../../verify/master

Run the strict variant in a disposable environment with a private
``/tmp`` for tests that use absolute paths. See ``engine/CI.md`` in the
repository for the supervised checks and ``engine/ACCEPTANCE.md`` for
known differences.
