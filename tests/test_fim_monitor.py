import tempfile
import unittest
from pathlib import Path

from linux_defense.fim_monitor import _snapshot


class FileIntegrityTests(unittest.TestCase):
    def test_snapshot_detects_content_and_entry_changes(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            tracked = root / "authorized_keys"
            tracked.write_text("ssh-ed25519 old\n", encoding="utf-8")
            before = _snapshot([root])

            tracked.write_text("ssh-ed25519 changed\n", encoding="utf-8")
            added = root / "new-key"
            added.write_text("ssh-ed25519 new\n", encoding="utf-8")
            after = _snapshot([root])

            self.assertNotEqual(before[str(tracked)], after[str(tracked)])
            self.assertNotIn(str(added), before)
            self.assertIn(str(added), after)


if __name__ == "__main__":
    unittest.main()
