**************
Unit Tests - C
**************

Unit tests are a great way to create tests that can check the internal state
of parsers, structures and other objects.

Tests should:

- use ``FAIL``/``PASS`` macros
- be deterministic
- not leak memory on ``PASS``
- not use conditions

This page documents the historical C tests. To run the migrated tests
and all other workspace tests, run ``cargo test`` at the repository root.
Use ``cargo test flowbit`` to select tests by name. See
``engine/legacy/registrations.tsv`` for the mapping from the C
registrations to the Rust suite.

The examples below use the macros from the reference engine.

Writing Unit Tests - C codebase
===============================

Suricata unit tests are somewhat different in C and in Rust. In C, they are comprised of a function with no arguments and returning 0 for failure or 1 for success. Instead of explicitly returning a value, FAIL_* and PASS macros should be used. For example:

.. code-block:: c

    void MyUnitTest(void)
    {
        int n = 1;
        void *p = NULL;

        FAIL_IF(n != 1);
        FAIL_IF_NOT(n == 1);
        FAIL_IF_NOT_NULL(p);
        FAIL_IF_NULL(p);

        PASS;
    }

Each unit test needs to be registered with ``UtRegisterTest()``. Example::

    UtRegisterTest("MyUnitTest", MyUnitTest);

where the first argument is the name of the test, and the second argument is the function. Existing modules should already have a function that registers its unit tests. Otherwise the unit tests will need to be registered. Look for a module similar to your new module to see how best to register the unit tests or ask the development team for help.

Examples
--------

From ``conf-yaml-loader.c``:

.. code-block:: c

    /**
     * Test that a configuration section is overridden but subsequent
     * occurrences.
     */
    static int
    ConfYamlOverrideTest(void)
    {
        char config[] =
            "%YAML 1.1\n"
            "---\n"
            "some-log-dir: /var/log\n"
            "some-log-dir: /tmp\n"
            "\n"
            "parent:\n"
            "  child0:\n"
            "    key: value\n"
            "parent:\n"
            "  child1:\n"
            "    key: value\n"
            ;
        const char *value;

        SCConfCreateContextBackup();
        SCConfInit();

        FAIL_IF(SCConfYamlLoadString(config, strlen(config)) != 0);
        FAIL_IF_NOT(SCConfGet("some-log-dir", &value));
        FAIL_IF(strcmp(value, "/tmp") != 0);

        /* Test that parent.child0 does not exist, but child1 does. */
        FAIL_IF_NOT_NULL(SCConfGetNode("parent.child0"));
        FAIL_IF_NOT(SCConfGet("parent.child1.key", &value));
        FAIL_IF(strcmp(value, "value") != 0);

        SCConfDeInit();
        SCConfRestoreContextBackup();

        PASS;
    }

In ``detect-ike-chosen-sa.c``, it is possible to see the freeing of resources (``DetectIkeChosenSaFree``) and the
function that should group all the ``UtRegisterTest`` calls:

.. code-block:: c

    #ifdef UNITTESTS
    .
    .
    .
    static int IKEChosenSaParserTest(void)
    {
        DetectIkeChosenSaData *de = NULL;
        de = DetectIkeChosenSaParse("alg_hash=2");

        FAIL_IF_NULL(de);
        FAIL_IF(de->sa_value != 2);
        FAIL_IF(strcmp(de->sa_type, "alg_hash") != 0);

        DetectIkeChosenSaFree(NULL, de);
        PASS;
    }

    #endif /* UNITTESTS */

    void IKEChosenSaRegisterTests(void)
    {
    #ifdef UNITTESTS
        UtRegisterTest("IKEChosenSaParserTest", IKEChosenSaParserTest);
    #endif /* UNITTESTS */
