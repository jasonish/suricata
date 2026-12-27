from collections import Counter
import unittest

from check_legacy_tests import check_results, load_registrations
from check_legacy_tests import adapted_tests, c_cases, c_ports, moved_tests, ported_doctests, rust_cases, shifted_doctests


class Inventory(unittest.TestCase):
    def test_saved_registration_counts(self):
        header = "revision\t123\nfeatures\tdebug\nbuild\tDEBUG UNITTESTS\n"
        cases = "C\ttest \t2\nsuricata\ttests::abc\t1\n"
        revision, c, rust = load_registrations(header + cases)
        self.assertEqual(revision, "123")
        self.assertEqual(c, Counter({"test ": 2}))
        self.assertEqual(rust, Counter({("suricata", "tests::abc"): 1}))
        for invalid in [cases, header, header + cases.replace("2", "0"),
                        header + cases.splitlines()[0], header + cases.splitlines()[1]]:
            with self.assertRaises(ValueError):
                load_registrations(invalid)

    def test_bare_test_counts(self):
        result = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        check_results(result * 2, 2)
        for bad in ["", result, result.replace("0 ignored", "1 ignored") * 2,
                    result.replace("0 filtered", "1 filtered") * 2, result * 3]:
            with self.assertRaises(ValueError):
                check_results(bad, 2)

    def test_adapted_registration(self):
        legacy = Counter({("suricata_ffi", "old::example"): 1})
        native = Counter({("suricata", "client::example"): 1})
        mapping = [("suricata_ffi", "old", "client", "old.rs", "client.rs", ("example",))]
        def source(path, original):
            return "fn example() {\n    assert!(ok());\n}"
        self.assertEqual(len(list(adapted_tests(legacy, native, source, mapping))), 1)
        with self.assertRaises(ValueError):
            list(adapted_tests(legacy, native, lambda *_: "", mapping))
        with self.assertRaises(ValueError):
            list(adapted_tests(legacy, native + native, source, mapping))
        with self.assertRaises(ValueError):
            list(adapted_tests(legacy, legacy + native, source, mapping))

    def test_cross_crate_migration_requires_the_declared_destination(self):
        cases = Counter({("suricata", "ffi::example"): 1})
        native = Counter({("suricata_embed", "ffi::example"): 1})
        moves = [("suricata", "ffi", "ffi", "a.rs", "b.rs", ("example",))]
        def source(*_):
            return "fn example() {\n    assert!(ok());\n}"
        migrated, = adapted_tests(cases, native, source, moves, "suricata_embed")
        self.assertEqual(migrated[2:4], ("suricata_embed::ffi::example", "unchanged"))
        with self.assertRaises(ValueError):
            list(adapted_tests(cases, native, source, moves, "wrong_crate"))

    def test_duplicate_registrations(self):
        tests = c_cases("Starting\n* Done running Unittesting subsystem selftests...\na\nb\na\n")
        self.assertEqual(tests, {"a": 2, "b": 1})

    def test_empty_runner(self):
        with self.assertRaises(ValueError):
            c_cases("Unit tests not enabled\n")

    def test_harness_names(self):
        listing = """     Running unittests engine/lib.rs (target/debug/deps/suricata-abc123)
parser::one: test
1 test, 0 benchmarks
     Running unittests engine/main.rs (target/debug/deps/suricata-def123)
0 tests, 0 benchmarks
   Doc-tests suricata_derive
engine/derive/../../rust/derive/src/lib.rs - example (line 4): test
1 test, 0 benchmarks
"""
        self.assertEqual(rust_cases(listing), {
            ("suricata", "parser::one"): 1,
            ("doc-suricata_derive", "derive/src/lib.rs - example (line 4)"): 1,
        })

    def test_incomplete_listing(self):
        for suffix in ["", "2 tests, 0 benchmarks", "1 test, 1 benchmark"]:
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                rust_cases("   Doc-tests example\nexample: test\n" + suffix)

    def test_renamed_test_needs_a_unique_unchanged_body(self):
        old = Counter({("suricata", "old::sample"): 1})
        new = Counter({("suricata", "new::sample"): 1})
        body = "    fn sample() {\n        assert!(one());\n    }"
        def mapped(text):
            def read(_, original):
                return body if original else text
            return list(moved_tests(old, new, read, [("old", "new", "a", "b")]))
        self.assertEqual(mapped(body), [("suricata", "old::sample", "new::sample",
                                         "unchanged", "a.rs", "b.rs")])
        self.assertEqual(mapped(body.replace("one()", "two()")), [])
        self.assertEqual(mapped(body + "\n" + body), [])
        new["suricata", "new::sample"] += 1
        self.assertEqual(mapped(body), [])

    def test_ported_doctest_checks_destination_fence_and_harness(self):
        src = "ffi/src/packet.rs - packet::flow"
        dst = "engine/plugin/api.rs - api::flow"
        old = Counter({("doc-old", src + " (line 1)"): 1})
        new = Counter({("doc-new", dst + " (line 2)"): 1})
        ports = [("old", src, "compile_fail", "new", dst, "compile_fail,E0594")]
        def source(_, original):
            fence = "/// ```"
            start = fence + "compile_fail" if original else "\n" + fence + "compile_fail,E0594"
            return start + "\n/// example();\n" + fence
        self.assertEqual(len(list(ported_doctests(old, new, source, ports))), 1)
        with self.assertRaises(ValueError):
            list(ported_doctests(old, new + new, source, ports))
        with self.assertRaises(ValueError):
            list(ported_doctests(old, new, lambda *a: source(*a).replace(",E0594", ""), ports))

    def test_shifted_doctest_compares_example(self):
        old = Counter({("doc-example", "derive/src/lib.rs - item (line 2)"): 1})
        new = Counter({("doc-example", "derive/src/lib.rs - item (line 3)"): 1})
        fence = "```"
        block = f"/// Example\n/// {fence}ignore\n/// assert!(true);\n/// {fence}"
        def examples(after):
            return list(shifted_doctests(old, new, lambda _, original: block if original else after))
        self.assertEqual(len(examples("\n" + block)), 1)
        self.assertEqual(examples("\n" + block.replace("true", "false")), [])
        self.assertEqual(examples(block), [])

    def test_repeated_c_registration_needs_distinct_targets(self):
        legacy = Counter(["twice", "twice", "once"])
        native = Counter({("suricata", "first"): 1, ("suricata", "second"): 1})
        both = ("first", "second")
        self.assertEqual(list(c_ports(legacy, native, {"twice": both})),
                         [("twice", "first"), ("twice", "second")])
        for invalid in [{"once": both}, {"twice": ("first", "first")}, {"twice": ()}]:
            with self.assertRaises(ValueError):
                list(c_ports(legacy, native, invalid))

    def test_c_port_doctest_requires_exactly_one_item(self):
        legacy = Counter(["a", "b"])
        item = "engine/test.rs - test::Example"
        target = "doc-suricata::" + item
        mapping = {"a": target}
        def doc(line):
            return ("doc-suricata", f"{item} (line {line})")
        native = Counter([doc(8)])
        self.assertEqual(list(c_ports(legacy, native, mapping)), [("a", target)])
        for bad in [Counter(), Counter([doc(1), doc(2)]), Counter([doc(8), doc(8)]),
                    Counter([("doc-other", doc(8)[1])])]:
            with self.assertRaises(ValueError):
                list(c_ports(legacy, bad, mapping))
        with self.assertRaises(ValueError):
            list(c_ports(legacy, native, {"a": target, "b": target}))

    def test_c_ports_require_one_native_test_per_registration(self):
        legacy = Counter(["alpha", "alpha", "beta"])
        native = Counter({("suricata", "tests::one"): 1})
        self.assertEqual(list(c_ports(legacy, native, {"alpha": "tests::one"})), [("alpha", "tests::one")])
        for invalid in [{"absent": "tests::one"}, {"beta": "missing"},
                        {"alpha": "tests::one", "beta": "tests::one"}]:
            with self.assertRaises(ValueError):
                list(c_ports(legacy, native, invalid))
