"""Confirm staged package paths without touching host configuration."""
from pathlib import Path
import tarfile
import tempfile
import unittest

from package import MANIFEST, archive, stage


class Layout(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.build = self.root / "artifacts"
        self.build.mkdir()
        for name in MANIFEST["binaries"] + MANIFEST["libraries"]:
            (self.build / name).write_bytes(name.encode())

    def test_layouts(self):
        for index, prefix in enumerate(("/usr", "/usr/local", "/opt/suricata")):
            with self.subTest(prefix=prefix):
                output = self.root / f"stage-{index}"
                base = stage(self.build, output, Path(prefix))
                self.assertEqual(base, output / prefix[1:])
                state = "" if prefix == "/usr" else prefix
                root = output / state[1:]
                for name in MANIFEST["binaries"]:
                    self.assertEqual((base / "bin" / name).read_bytes(), name.encode())
                config = root / "etc/suricata"
                for name in [*MANIFEST["configuration"], "suricata.yaml"]:
                    self.assertEqual((config / name).stat().st_mode & 0o777, 0o600)
                for folder in ["run/suricata", "log/suricata", "lib/suricata/rules", "lib/suricata/cache/sgh"]:
                    self.assertTrue((root / "var" / folder).is_dir())
                text = (config / "suricata.yaml").read_text()
                self.assertIn(f"default-log-dir: {state}/var/log/suricata/", text)
                self.assertIn(f"default-rule-path: {state}/var/lib/suricata/rules", text)
                self.assertIn(f"classification-file: {state}/etc/suricata/classification.config", text)
                service = (base / "share/suricata/suricata.service").read_text()
                self.assertIn(f"ExecStart={prefix}/bin/suricata -c {state}/etc/suricata/suricata.yaml", service)
                self.assertIn(f"--pidfile {state}/var/run/suricata.pid", service)
                self.assertEqual("RuntimeDirectory=suricata" in service, prefix == "/usr")
                if prefix == "/usr":
                    self.assertFalse((base / "etc").exists())
                    self.assertFalse((base / "var").exists())
                    self.assertEqual((base / "lib/systemd/system/suricata.service").read_text(), service)
                    rotation = (root / "etc/logrotate.d/suricata").read_text()
                    self.assertIn("/var/log/suricata/*.log", rotation)
                    self.assertNotIn("/usr/var", rotation)
                package = self.root / f"package-{index}.tar.gz"
                archive(output, package)
                with tarfile.open(package) as handle:
                    self.assertEqual(set(handle.getnames()), {str(p.relative_to(output)) for p in output.rglob("*")})

    def test_reject_existing_staging_tree(self):
        output = self.root / "existing"
        output.mkdir()
        sentinel = output / "operator.yaml"
        sentinel.write_bytes(b"custom")
        with self.assertRaises(FileExistsError):
            stage(self.build, output, Path("/usr"))
        self.assertEqual(sentinel.read_bytes(), b"custom")

    def test_reject_relative_or_escaping_prefix(self):
        for prefix in ("etc", "/opt/../usr", "/opt/a b"):
            with self.assertRaises(ValueError):
                stage(self.build, self.root / "bad", Path(prefix))
        self.assertFalse((self.root / "bad").exists())


if __name__ == "__main__":
    unittest.main()
