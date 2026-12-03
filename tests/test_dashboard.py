import json
import socket
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from linux_defense.dashboard import serve_dashboard
from linux_defense.events import emit
from linux_defense.scanner import ScanResult


class DashboardTests(unittest.TestCase):
    def test_dashboard_serves_page_and_recent_events_on_loopback(self):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]

        emit("dashboard_test_event", source="test")
        emit(
            "file_scan_result",
            path="/tmp/clean-sample.txt",
            status="clean",
            engine="clamav",
            sha256="a" * 64,
        )
        stop = threading.Event()
        server = threading.Thread(target=serve_dashboard, args=(stop, port), daemon=True)
        server.start()
        base_url = f"http://127.0.0.1:{port}"

        try:
            for _ in range(20):
                try:
                    with urlopen(f"{base_url}/") as response:
                        page = response.read().decode("utf-8")
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                self.fail("Dashboard did not start listening.")

            self.assertIn("Linux Defense", page)
            self.assertIn("Scan selected files", page)
            self.assertIn("File scan results", page)

            with urlopen(f"{base_url}/api/events") as response:
                events = json.loads(response.read())
            self.assertTrue(any(event["event"] == "dashboard_test_event" for event in events))

            with urlopen(f"{base_url}/api/scans") as response:
                scans = json.loads(response.read())
            self.assertTrue(
                any(
                    scan["path"] == "/tmp/clean-sample.txt"
                    and scan["status"] == "clean"
                    for scan in scans
                )
            )

            malicious_request = Request(
                f"{base_url}/api/scan-upload?filename=sample.txt",
                data=b"sample",
                headers={
                    "Content-Type": "application/octet-stream",
                    "Origin": "http://example.invalid",
                },
                method="POST",
            )
            try:
                urlopen(malicious_request)
            except HTTPError as error:
                try:
                    self.assertEqual(error.code, 403)
                finally:
                    error.close()
            else:
                self.fail("Cross-origin file uploads should be rejected.")

            scanned_paths = []

            def return_clean_result(path):
                scanned_paths.append(path)
                return ScanResult("clean", "b" * 64, "clamav")

            upload_request = Request(
                f"{base_url}/api/scan-upload?filename=provided-sample.txt",
                data=b"uploaded sample bytes",
                headers={
                    "Content-Type": "application/octet-stream",
                    "Origin": base_url,
                },
                method="POST",
            )
            with patch(
                "linux_defense.dashboard.scan_file",
                side_effect=return_clean_result,
            ):
                with urlopen(upload_request) as response:
                    upload_result = json.loads(response.read())

            self.assertEqual(upload_result["filename"], "provided-sample.txt")
            self.assertEqual(upload_result["status"], "clean")
            self.assertFalse(scanned_paths[0].exists())

            with urlopen(f"{base_url}/api/scans") as response:
                scans = json.loads(response.read())
            self.assertTrue(
                any(
                    scan.get("source") == "web_upload"
                    and scan.get("filename") == "provided-sample.txt"
                    for scan in scans
                )
            )

            try:
                urlopen(f"{base_url}/unknown")
            except HTTPError as error:
                try:
                    self.assertEqual(error.code, 404)
                finally:
                    error.close()
            else:
                self.fail("Unknown dashboard paths should return HTTP 404.")
        finally:
            stop.set()
            server.join(timeout=2)
        self.assertFalse(server.is_alive())


if __name__ == "__main__":
    unittest.main()
