import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from linux_defense.auth_monitor import _extract_ip, _select_auth_source


class AuthMonitorTests(unittest.TestCase):
    def test_extracts_sshd_failed_password_ip(self):
        line = "Failed password for invalid user guest from 203.0.113.8 port 22 ssh2"
        self.assertEqual(_extract_ip(line), "203.0.113.8")

    def test_extracts_pam_authentication_failure_ip(self):
        line = "pam_unix(sshd:auth): authentication failure; rhost=2001:db8::1 user=root"
        self.assertEqual(_extract_ip(line), "2001:db8::1")

    def test_ignores_non_failure_lines(self):
        self.assertIsNone(_extract_ip("Accepted publickey for admin from 203.0.113.8"))

    def test_auto_uses_journal_when_auth_log_is_absent(self):
        with TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "auth.log"
            self.assertEqual(_select_auth_source(path, "auto"), "journal")

    def test_auto_uses_file_when_auth_log_exists(self):
        with TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "auth.log"
            path.touch()
            self.assertEqual(_select_auth_source(path, "auto"), "file")


if __name__ == "__main__":
    unittest.main()
