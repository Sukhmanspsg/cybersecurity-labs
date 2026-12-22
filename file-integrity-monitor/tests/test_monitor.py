import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import monitor

ROOT = Path(__file__).resolve().parents[1]


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "files"
        self.root.mkdir()
        self.config = self.root / "svc.conf"
        self.config.write_text("debug=false\n")
        self.key_path = self.base / "key"
        self.manifest = self.base / "manifest.json"
        self.key = b"A" * 32  # Synthetic test key only; CLI creates random keys.
        monitor.secure_create(self.key_path, self.key)

    def before(self):
        return monitor.snapshot(self.root)

    def save(self):
        monitor.secure_create(self.manifest,
                              monitor.canonical(monitor.authenticate(self.before(), self.key)))

    def run_cli(self, command, *args):
        return subprocess.run([sys.executable, str(ROOT / "monitor.py"), command, *map(str, args)],
                              capture_output=True, text=True)

    def options(self):
        return ("--root", self.root, "--key", self.key_path, "--baseline", self.manifest)

    def test_unchanged(self):
        before = self.before()
        self.assertEqual(monitor.compare(before, self.before())["status"], "clean")

    def test_modified_same_size(self):
        before = self.before()
        self.config.write_text("debug=other\n")
        report = monitor.compare(before, self.before())
        self.assertEqual(report["changed"], [{"path": "svc.conf", "attributes": ["sha256"]}])

    def test_added(self):
        before = self.before()
        (self.root / "x").write_text("new")
        self.assertEqual(monitor.compare(before, self.before())["added"], ["x"])

    def test_removed(self):
        before = self.before()
        self.config.unlink()
        self.assertEqual(monitor.compare(before, self.before())["removed"], ["svc.conf"])

    def test_permission_change(self):
        self.config.chmod(0o644)
        before = self.before()
        self.config.chmod(0o600)
        self.assertEqual(monitor.compare(before, self.before())["changed"][0]["attributes"], ["mode"])

    def test_nested_path(self):
        nested = self.root / "nested"
        nested.mkdir()
        (nested / "config").write_text("test")
        self.assertIn("nested/config", self.before()["files"])

    def test_empty_tree(self):
        self.config.unlink()
        self.assertEqual(self.before()["files"], {})

    def test_symlink_file_rejected(self):
        (self.root / "link").symlink_to(self.key_path)
        with self.assertRaises(monitor.IntegrityError):
            self.before()

    def test_symlink_directory_rejected(self):
        (self.root / "link").symlink_to(self.base, target_is_directory=True)
        with self.assertRaises(monitor.IntegrityError):
            self.before()

    def test_root_symlink_rejected(self):
        alias = self.base / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(monitor.IntegrityError):
            monitor.snapshot(alias)

    def test_fifo_rejected(self):
        os.mkfifo(self.root / "pipe")
        with self.assertRaises(monitor.IntegrityError):
            self.before()

    def test_hmac_round_trip(self):
        self.save()
        self.assertEqual(monitor.read_baseline(self.manifest, self.key), self.before())

    def test_tampered_manifest_rejected(self):
        self.save()
        data = json.loads(self.manifest.read_text())
        data["manifest"]["files"]["svc.conf"]["sha256"] = "0" * 64
        self.manifest.write_text(json.dumps(data))
        with self.assertRaisesRegex(monitor.IntegrityError, "authentication failed"):
            monitor.read_baseline(self.manifest, self.key)

    def test_wrong_key_rejected(self):
        self.save()
        with self.assertRaisesRegex(monitor.IntegrityError, "authentication failed"):
            monitor.read_baseline(self.manifest, b"B" * 32)

    def test_invalid_authenticated_schema_rejected(self):
        data = {"version": 2, "files": {}}
        self.manifest.write_bytes(monitor.canonical(monitor.authenticate(data, self.key)))
        with self.assertRaisesRegex(monitor.IntegrityError, "version"):
            monitor.read_baseline(self.manifest, self.key)

    def test_duplicate_json_keys_rejected(self):
        self.manifest.write_text('{"manifest":{},"manifest":{},"hmac_sha256":""}')
        with self.assertRaisesRegex(monitor.IntegrityError, "duplicate"):
            monitor.read_baseline(self.manifest, self.key)

    def test_path_traversal_rejected_even_if_authenticated(self):
        manifest = self.before()
        manifest["files"]["../outside"] = manifest["files"]["svc.conf"]
        self.manifest.write_bytes(monitor.canonical(monitor.authenticate(manifest, self.key)))
        with self.assertRaisesRegex(monitor.IntegrityError, "relative path"):
            monitor.read_baseline(self.manifest, self.key)

    def test_key_permission_enforced(self):
        self.key_path.chmod(0o644)
        with self.assertRaisesRegex(monitor.IntegrityError, "accessible"):
            monitor.load_key(self.key_path)

    def test_generated_key_length_and_mode(self):
        key = self.base / "generated"
        result = self.run_cli("init-key", "--key", key)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(key.read_bytes()), 32)
        self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)

    def test_existing_key_not_overwritten(self):
        result = self.run_cli("init-key", "--key", self.key_path)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.key_path.read_bytes(), self.key)

    def test_existing_baseline_not_overwritten(self):
        self.save()
        original = self.manifest.read_bytes()
        result = self.run_cli("baseline", *self.options())
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.manifest.read_bytes(), original)

    def test_baseline_inside_root_refused(self):
        result = self.run_cli("baseline", "--root", self.root, "--key", self.key_path,
                              "--baseline", self.root / "manifest.json")
        self.assertEqual(result.returncode, 2)
        self.assertIn("outside monitored root", result.stderr)

    def test_key_inside_root_refused(self):
        key = self.root / "key"
        monitor.secure_create(key, self.key)
        result = self.run_cli("baseline", "--root", self.root, "--key", key,
                              "--baseline", self.manifest)
        self.assertEqual(result.returncode, 2)

    def test_audit_exit_codes(self):
        self.assertEqual(self.run_cli("baseline", *self.options()).returncode, 0)
        self.assertEqual(self.run_cli("audit", *self.options()).returncode, 0)
        self.config.write_text("modified")
        drift = self.run_cli("audit", *self.options())
        self.assertEqual(drift.returncode, 1)
        self.assertEqual(json.loads(drift.stdout)["status"], "drift")
        self.manifest.write_text("{}")
        invalid = self.run_cli("audit", *self.options())
        self.assertEqual(invalid.returncode, 2)
        self.assertEqual(json.loads(invalid.stderr)["status"], "error")

    def test_during_read_change_is_rejected(self):
        real_fstat = os.fstat
        call_count = 0
        def modified_stat(fd):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                self.config.write_text("mutation")
            return real_fstat(fd)
        fd = os.open(self.root, os.O_RDONLY)
        try:
            expected = self.config.stat()
            with patch("monitor.os.fstat", side_effect=modified_stat):
                with self.assertRaisesRegex(monitor.IntegrityError, "changed during scan"):
                    monitor.file_record(fd, self.config.name, expected)
        finally:
            os.close(fd)

    def test_demo_output_matches_expected(self):
        output = subprocess.check_output([sys.executable, str(ROOT / "examples/demo.py")], text=True)
        expected = json.loads((ROOT / "examples/expected-report.json").read_text())
        self.assertEqual(json.loads(output), expected)


if __name__ == "__main__":
    unittest.main()
