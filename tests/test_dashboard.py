import json
import socket
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import urlopen

from linux_defense.dashboard import serve_dashboard
from linux_defense.events import emit


class DashboardTests(unittest.TestCase):
    def test_dashboard_serves_page_and_recent_events_on_loopback(self):
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]

        emit("dashboard_test_event", source="test")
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

            with urlopen(f"{base_url}/api/events") as response:
                events = json.loads(response.read())
            self.assertTrue(any(event["event"] == "dashboard_test_event" for event in events))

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
