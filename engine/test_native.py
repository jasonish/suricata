from pathlib import Path
import tempfile
import unittest

from check_native import check_dynamic, check_source, inputs


class NativeTests(unittest.TestCase):
    def test_make_paths(self):
        with tempfile.TemporaryDirectory(prefix="rust checkout ") as folder:
            root = Path(folder).resolve()
            path = root / "engine" / "unit test.rs"
            path.parent.mkdir()
            path.touch()
            depfile = root / "test.d"
            depfile.write_text("test: " + str(path).replace(" ", "\\ ") + "\n")
            self.assertEqual(inputs(root, depfile), {"engine/unit test.rs"})
            legacy = root / "src"
            legacy.mkdir()
            (legacy / "old.c").touch()
            depfile.write_text("test: engine/../src/old.c\n")
            with self.assertRaises(ValueError):
                inputs(root, depfile)
            if hasattr(Path, "symlink_to"):
                (path.parent / "outside").symlink_to(root.parent)
                depfile.write_text("test: engine/outside\n")
                with self.assertRaises(ValueError):
                    inputs(root, depfile)

    def test_revision(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            stamp = root / "SOURCE-REVISION"
            depfile = root / "test.d"
            depfile.write_text("test: SOURCE-REVISION\n")
            stamp.write_text("1" * 40 + " 2026-12-18\n")
            self.assertEqual(inputs(root, depfile), set())
            stamp.write_text("1" * 40 + " 2026-12-18\nextra data\n")
            with self.assertRaises(ValueError):
                inputs(root, depfile)

    def test_boundaries(self):
        check_source("engine/packet/xdp.c", "")
        check_source("engine/lib.rs", "#![forbid(unsafe_code)]")
        for name in ["engine/new.c", "engine/new.rs", "rust/src/old.h", "rust/test.a"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                check_source(name, "unsafe {}")

    def test_elf(self):
        libc = "(NEEDED) Shared library: [libc.so.6]\n"
        self.assertEqual(check_dynamic("test", libc), {"libc.so.6"})
        for extra in ["(NEEDED) [libsuricata.so.0]", "(NEEDED) [libhtp.so]",
                      "(NEEDED) [/tmp/test.so]", "(RUNPATH) [/tmp]", "(RPATH) [/opt]"]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check_dynamic("test", libc + extra)
