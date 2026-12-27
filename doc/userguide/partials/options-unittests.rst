The Cargo distribution runs the unit suite through the workspace test
harness. From the repository root, run all tests or filter by name.

.. code-block:: sh

    cargo test
    cargo test http
    cargo test -- --list

The reference engine's built-in test runner requires a separate
unit-test build. The installed Cargo binaries do not contain that runner.
