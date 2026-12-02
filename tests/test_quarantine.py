import hashlib
import json
import stat
import tempfile
import unittest
from pathlib import Path

from linux_defense.quarantine import quarantine_file, restore_quarantined_file


class QuarantineTests(unittest.TestCase):
    def test_quarantines_restricts_metadata_and_restores_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            original = root / "sample.txt"
            content = b"safe test fixture"
            original.write_bytes(content)
            quarantine_dir = root / "vault"
            expected_hash = hashlib.sha256(content).hexdigest()

            quarantined = quarantine_file(
                original,
                quarantine_dir,
                sha256=expected_hash,
                detection="Test.Signature",
                engine="test",
            )

            self.assertFalse(original.exists())
            self.assertEqual(stat.S_IMODE(quarantined.stat().st_mode), 0)
            self.assertEqual(stat.S_IMODE(quarantine_dir.stat().st_mode), 0o700)
            metadata = json.loads(quarantined.with_suffix(".json").read_text())
            self.assertEqual(metadata["original_path"], str(original.absolute()))
            self.assertEqual(metadata["sha256"], expected_hash)

            restored = restore_quarantined_file(quarantined)

            self.assertEqual(restored, original)
            self.assertEqual(original.read_bytes(), content)
            self.assertFalse(quarantined.with_suffix(".json").exists())

    def test_refuses_to_quarantine_content_changed_after_scan(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            original = root / "sample.txt"
            original.write_text("changed\n", encoding="utf-8")

            with self.assertRaises(ValueError):
                quarantine_file(
                    original,
                    root / "vault",
                    sha256="0" * 64,
                    detection="Test.Signature",
                    engine="test",
                )

            self.assertTrue(original.exists())

    def test_refuses_world_accessible_quarantine_directory_without_chmod(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            original = root / "sample.txt"
            original.write_text("content", encoding="utf-8")
            quarantine_dir = root / "vault"
            quarantine_dir.mkdir(mode=0o755)
            quarantine_dir.chmod(0o755)
            digest = hashlib.sha256(original.read_bytes()).hexdigest()

            with self.assertRaises(PermissionError):
                quarantine_file(
                    original,
                    quarantine_dir,
                    sha256=digest,
                    detection="Test.Signature",
                    engine="test",
                )

            self.assertEqual(stat.S_IMODE(quarantine_dir.stat().st_mode), 0o755)
            self.assertTrue(original.exists())

    def test_refuses_restore_when_destination_exists(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            original = root / "sample.txt"
            original.write_text("content", encoding="utf-8")
            digest = hashlib.sha256(original.read_bytes()).hexdigest()
            quarantined = quarantine_file(
                original,
                root / "vault",
                sha256=digest,
                detection="Test.Signature",
                engine="test",
            )
            original.write_text("replacement", encoding="utf-8")

            with self.assertRaises(FileExistsError):
                restore_quarantined_file(quarantined, original)


if __name__ == "__main__":
    unittest.main()
