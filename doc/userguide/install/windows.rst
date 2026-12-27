:orphan:

Building on Windows
###################

For a development build use the MSYS2 UCRT64 shell and a Rust toolchain
at least as recent as the one specified in :ref:`installation`.
The CI workflow uses the following MSYS2 packages.

.. code-block:: sh

    pacman -S --needed git make mingw-w64-ucrt-x86_64-toolchain \
        mingw-w64-ucrt-x86_64-rust mingw-w64-ucrt-x86_64-pkgconf \
        mingw-w64-ucrt-x86_64-pcre2

For offline replay, install the MSYS2 libpcap package.

.. code-block:: sh

    pacman -S --needed mingw-w64-ucrt-x86_64-libpcap

For the Npcap build, use the matching x64 import library from the
`Npcap SDK <https://npcap.com/>`_. Set ``LIBPCAP_LIBDIR`` to the
directory containing ``wpcap.lib``. The runtime also needs
``wpcap.dll`` in the DLL search path. Live capture requires Npcap on
the target computer.

.. code-block:: sh

    # For an SDK extracted into /npcap
    export LIBPCAP_LIBDIR="$(cygpath -w /npcap/Lib/x64)"

Build from the root of the source tree.

.. code-block:: sh

    cargo build --locked
    target/debug/suricata.exe --build-info
    cargo test --locked

This branch has been cross-linked with the GNU Windows toolchain.
Check runtime behavior on the target before deployment. WinDivert and
the previous Windows installer are outside the current Cargo build.
