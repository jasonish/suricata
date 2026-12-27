import unittest

from check_features import inventory, validate


class FeatureInventoryTests(unittest.TestCase):
    def test_registered_inputs(self):
        features, parsers, groups, checks = validate(inventory())
        self.assertGreater(features, parsers)
        self.assertGreater(min(parsers, groups, checks), 0)

    def test_registration_drift(self):
        rows = inventory()
        protocols = {row["feature"] for row in rows if row["kind"] == "parser"}
        with self.assertRaisesRegex(ValueError, "missing .*unlisted"):
            validate(rows, protocols | {"unlisted"})
        with self.assertRaisesRegex(ValueError, "stale .*http2"):
            validate(rows, protocols - {"http2"})

    def test_removed_implementation_or_case_list(self):
        for key, value in [("implementation", "missing.rs"), ("reuse", "retired-parser"),
                           ("checks", "unused"), ("groups", "unused")]:
            rows = inventory()
            rows[0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate(rows)
