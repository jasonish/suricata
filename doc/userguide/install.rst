.. _installation:

Installation
============

This branch builds the Rust application from source. The
:ref:`binary package instructions <install-binary-packages>` describe
published releases. Check the build information and supported features
of your chosen release before replacing a running service.

Source
------

Start at the repository root. For a source distribution, first follow
:doc:`verifying-source-files`. Use Rust and Cargo 1.89 or newer. Check
both versions when the distribution supplies multiple toolchains.

.. code-block:: sh

    rustc --version
    cargo --version

The workspace needs a C toolchain for native dependencies, including
libpcap and PCRE2. Linux builds detect libxdp 1.2 or newer through
pkg-config. Install its development headers and libbpf before building
if you need AF_XDP. Python 3.11 or newer is required for Linux packaging.

Dependencies and compilation
^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Debian 13+
""""""""""

.. note:: The following instructions require ``sudo`` to be installed.

.. literalinclude:: ../../scripts/docs-debian-minimal-build.sh
    :caption: Minimal dependencies for Debian
    :language: bash
    :start-after: # install-guide-documentation tag start: Minimal dependencies
    :end-before: # install-guide-documentation tag end: Minimal dependencies

Ubuntu
""""""

.. note:: The following instructions require ``sudo`` to be installed.

.. literalinclude:: ../../scripts/docs-ubuntu-minimal-build.sh
    :caption: Minimal dependencies for Ubuntu
    :language: bash
    :start-after: # install-guide-documentation tag start: Minimal dependencies
    :end-before: # install-guide-documentation tag end: Minimal dependencies

CentOS, AlmaLinux, RockyLinux, Fedora, etc
""""""""""""""""""""""""""""""""""""""""""

.. note:: The following instructions require ``sudo`` to be installed.

AlmaLinux and Rocky Linux may need an additional repository for
development packages. Enable the one matching your release.

.. code-block:: sh

    # Version 8
    sudo dnf config-manager --set-enabled powertools
    # Version 9 or 10
    sudo dnf config-manager --set-enabled crb

.. literalinclude:: ../../scripts/docs-almalinux9-minimal-build.sh
    :caption: Minimal dependencies for RPM-based distributions
    :language: bash
    :start-after: # install-guide-documentation tag start: Minimal RPM-based dependencies
    :end-before: # install-guide-documentation tag end: Minimal RPM-based dependencies

Windows
"""""""

For building and installing from source on Windows, see :doc:`install/windows`.

Compilation
"""""""""""

The default Cargo profile optimizes the application and places the
executables under ``target/debug/``. Run the workspace tests separately
from Suricata-Verify.

.. code-block:: sh

    cargo build
    cargo test
    target/debug/suricata --build-info
    logdir=$(mktemp -d)
    target/debug/suricata -T -c engine/suricata.yaml -l "$logdir"

The executables are ``suricata``, ``suricatactl``, ``suricatasc`` and
``libsuricata-config``. The development tree uses the separate
Suricata-Update distribution for rule management. Preserve your existing
rules, configuration, service options and rule update process.

Linux installation and packaging
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

Stage a complete image in a new directory. The example installs to a
private prefix so that you can try the binaries without changing the
system installation. A pre-existing staging directory is rejected.

.. code-block:: sh

    work=$(mktemp -d)
    prefix="$work/installed"
    python3 -B engine/package.py --prefix "$prefix" --destdir "$work/image"
    mv "$work/image$prefix" "$prefix"
    "$prefix/bin/suricata" --build-info
    "$prefix/bin/suricata" -T -c "$prefix/etc/suricata/suricata.yaml" \
        -S "$prefix/share/suricata/rules/decoder-events.rules"

This first check uses a rule file shipped with the package. After you
install your deployment's rules at the paths in ``suricata.yaml``, run
the check again without ``-S`` to test the configured rule set.

For a distribution package, set the final prefix to ``/usr``. The
archive contains ``/usr/bin``, the embedding libraries and headers,
the systemd unit, log rotation policy, configuration in
``/etc/suricata``, state in ``/var/lib/suricata`` and logs in
``/var/log/suricata``.

.. code-block:: sh

    python3 -B engine/package.py --prefix /usr --destdir "$work/root" \
        --archive "$work/suricata-root.tar.gz"
    tar tzf "$work/suricata-root.tar.gz"

Other prefixes, including the default ``/usr/local``, keep configuration
and state below that prefix. Use your package manager to deploy the image.
On upgrade, retain local files, test the actual service arguments with
``-T`` and keep a copy of the previous binaries for rollback. Existing
C plugin and embedding clients require rebuilding against
``include/suricata/suricata-rust.h``. The migration examples are in
``examples/plugins`` and ``examples/lib``.

.. _install-binary-packages:

Binary packages
---------------

.. toctree::
   :maxdepth: 1

   install/ubuntu
   install/debian
   install/rpm
   install/other

Suricata is available on various distributions as binary
packages. These offer a convenient way to install and manage Suricata
without compiling from source.

**For Ubuntu systems**:

    See :doc:`install/ubuntu` for detailed instructions on
    installing from PPA repositories.

**For Debian systems**:

    See :doc:`install/debian` for detailed instructions on
    installing from official repositories and backports.

**For RPM-based distributions (CentOS, AlmaLinux, RockyLinux, Fedora, etc)**:

    See :doc:`install/rpm` for detailed instructions on
    installing from COPR repositories.

**For other distributions**:

    See :doc:`install/other` for installation instructions
    for Arch Linux and other distributions.

.. _install-advanced:

Advanced Installation
---------------------

For a checkout with local changes, see
:doc:`devguide/codebase/installation-from-git`.
