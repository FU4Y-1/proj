import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from linux_defense.events import recent_events, recent_scan_results
from linux_defense.scanner import (
    ScanResult,
    _scan_and_report,
    monitor_scanned_files,
    scan_file,
)


class ScannerTests(unittest.TestCase):
    def test_reports_unscanned_when_clamav_is_unavailable(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "clean.txt"
            path.write_text("ordinary text\n", encoding="utf-8")

            with patch("linux_defense.scanner.shutil.which", return_value=None):
                result = scan_file(path)

        self.assertEqual(result.status, "unscanned")
        self.assertEqual(result.engine, "none")
        self.assertIn("not scanned", result.error or "")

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

    def test_records_clean_scan_result_for_dashboard(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            path = root / "clean.txt"
            path.write_text("ordinary text\n", encoding="utf-8")

            with patch(
                "linux_defense.scanner.scan_file",
                return_value=ScanResult("clean", "a" * 64, "clamav"),
            ):
                _scan_and_report(path, [root], "/usr/bin/clamscan", None, {}, threading.Lock())

            scan = next(
                result
                for result in recent_scan_results()
                if result.get("path") == str(path)
            )

        self.assertEqual(scan["status"], "clean")
        self.assertEqual(scan["engine"], "clamav")
        self.assertEqual(scan["sha256"], "a" * 64)

    def test_does_not_follow_symlinked_scan_target(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            target = root / "target.txt"
            target.write_text("ordinary text\n", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(target)

            result = scan_file(link)

        self.assertEqual(result.status, "skipped")

    def test_realtime_watcher_records_results_for_new_file(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            stop = threading.Event()
            monitor = threading.Thread(
                target=monitor_scanned_files,
                args=([root], stop),
                daemon=True,
            )
            target = root / "new-test-file.txt"
            deadline = time.monotonic() + 3
            with patch("linux_defense.scanner.shutil.which", return_value=None):
                monitor.start()
                try:
                    while time.monotonic() < deadline and not any(
                        event.get("event") == "file_scanner_started"
                        and str(root) in event.get("roots", [])
                        for event in recent_events()
                    ):
                        time.sleep(0.05)
                    target.write_text("ordinary uploaded content\n", encoding="utf-8")
                    while time.monotonic() < deadline:
                        result = next(
                            (
                                scan
                                for scan in recent_scan_results()
                                if scan.get("path") == str(target)
                            ),
                            None,
                        )
                        if result is not None:
                            break
                        time.sleep(0.05)
                    else:
                        self.fail("The real-time watcher did not report the file scan result.")
                    self.assertEqual(result["status"], "unscanned")
                finally:
                    stop.set()
                    monitor.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
