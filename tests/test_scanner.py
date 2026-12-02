import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from linux_defense.events import recent_events
from linux_defense.scanner import _EICAR_SIGNATURE, monitor_scanned_files, scan_file


class ScannerTests(unittest.TestCase):
    def test_detects_eicar_test_string_without_clamav(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "eicar.txt"
            path.write_bytes(b"prefix" + _EICAR_SIGNATURE + b"suffix")

            result = scan_file(path, clamscan=None)

        self.assertEqual(result.status, "detected")
        self.assertEqual(result.engine, "builtin-eicar")
        self.assertEqual(result.detection, "EICAR-Test-File")
        self.assertEqual(len(result.sha256), 64)

    def test_reports_inconclusive_when_clamav_is_unavailable(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "clean.txt"
            path.write_text("ordinary text\n", encoding="utf-8")

            with patch("linux_defense.scanner.shutil.which", return_value=None):
                result = scan_file(path)

        self.assertEqual(result.status, "unscanned")
        self.assertEqual(result.engine, "eicar-only")

    def test_uses_clamav_detection_result(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "sample.bin"
            path.write_bytes(b"sample")
            completed = subprocess.CompletedProcess(
                args=["clamscan"],
                returncode=1,
                stdout=f"{path}: Demo.Signature FOUND\n",
                stderr="",
            )

            with patch("linux_defense.scanner.subprocess.run", return_value=completed) as run:
                result = scan_file(path, clamscan="/usr/bin/clamscan")

        self.assertEqual(result.status, "detected")
        self.assertEqual(result.detection, "Demo.Signature")
        self.assertEqual(run.call_args.args[0][-1], str(path))

    def test_does_not_follow_symlinked_scan_target(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            target = root / "target.txt"
            target.write_text("ordinary text\n", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(target)

            result = scan_file(link)

        self.assertEqual(result.status, "skipped")

    def test_scanner_source_does_not_match_its_test_signature(self):
        repository = Path(__file__).resolve().parents[1]
        path = repository / "linux_defense" / "scanner.py"
        result = scan_file(path)
        self.assertNotEqual(result.status, "detected")

    def test_realtime_watcher_detects_new_eicar_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            stop = threading.Event()
            monitor = threading.Thread(
                target=monitor_scanned_files,
                args=([root], stop),
                daemon=True,
            )
            monitor.start()
            target = root / "new-test-file.txt"
            deadline = time.monotonic() + 3
            try:
                while time.monotonic() < deadline and not any(
                    event.get("event") == "file_scanner_started"
                    and str(root) in event.get("roots", [])
                    for event in recent_events()
                ):
                    time.sleep(0.05)
                target.write_bytes(_EICAR_SIGNATURE)
                while time.monotonic() < deadline:
                    if any(
                        event.get("event") == "malware_detected"
                        and event.get("path") == str(target)
                        for event in recent_events()
                    ):
                        break
                    time.sleep(0.05)
                else:
                    self.fail("The realtime watcher did not report the EICAR test file.")
            finally:
                stop.set()
                monitor.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
