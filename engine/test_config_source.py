"""Check literal configuration coverage independently of a configured C tree."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from config_source import inventory, source_keys


class ConfigSource(unittest.TestCase):
    def test_multiline(self):
        code = '''/* SCConfGet("hidden", &x);
                   SCConfGetNode("hidden"); */
const char *s = "http://example.org"; SCConfGetBool(
    "actual.switch", &x); // SCConfGetInt("skip", &n);
SCConfGetNode /* include */ ("actual");
SCConfGetInt(variable, &n);
SCConfGetChildValueBool(node, "child", &x);'''
        self.assertEqual(list(source_keys(code)),
                         [("actual.switch", False, 3), ("actual", True, 5)])

    def test_conditional(self):
        code = '''#ifdef UNITTESTS
#if FEATURE
SCConfGetDouble("hidden", &x);
#endif
#elif defined(FEATURE)
SCConfGetDouble("primary", &x);
#else
SCConfGetFloat("alternative", &x);
#endif
#if !defined(UNITTESTS)
SCConfGetNonNull("normal", &x);
#elif OTHER
SCConfGetInt("hidden", &x);
#endif
#ifndef UNITTESTS
SCConfGetTime("interval", &x);
#else
SCConfGet("hidden", &x);
#endif'''
        self.assertEqual([key for key, *_ in source_keys(code)],
                         ["primary", "alternative", "normal", "interval"])

    def test_section_and_scalar(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            index = {"section.flag": {"state": "wired"}}
            (root / "config.h").write_text('SCConfGetNode("section");')
            (root / "read.c").write_text('SCConfGetBool("section.flag", &flag);')
            inventory(root, index, root)
            self.assertEqual((root / "configuration-lookups.tsv").read_text(),
                             "path\tstate\tsites\nsection\tsection\tconfig.h:1\n"
                             "section.flag\twired\tread.c:1\n")
            (root / "second.c").write_text('SCConfGet("section", &x);')
            with self.assertRaisesRegex(AssertionError, "section"):
                inventory(root, index, root)
            (root / "second.c").write_text('SCConfGetNode("new");')
            with self.assertRaisesRegex(AssertionError, "new"):
                inventory(root, index, root)
