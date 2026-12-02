import subprocess
import threading
import time
import unittest

import psutil

from linux_defense.events import recent_events
from linux_defense.process_monitor import _matching_spawns, monitor_process_spawns


class ProcessSpawnTests(unittest.TestCase):
    def test_only_new_exact_parent_child_pair_matches(self):
        parent_identity = (100, 1.0)
        child_identity = (200, 2.0)
        current = {
            parent_identity: (100, 1, "python3"),
            child_identity: (200, 100, "sleep"),
        }

        matches = _matching_spawns(
            current,
            {parent_identity},
            {("python3", "sleep")},
        )

        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_rule"], "python3:sleep")

    def test_preexisting_child_and_unmatched_pair_do_not_alert(self):
        parent_identity = (100, 1.0)
        child_identity = (200, 2.0)
        current = {
            parent_identity: (100, 1, "python3"),
            child_identity: (200, 100, "sleep"),
        }

        self.assertEqual(
            _matching_spawns(current, set(current), {("python3", "sleep")}),
            [],
        )
        self.assertEqual(
            _matching_spawns(current, {parent_identity}, {("python3", "curl")}),
            [],
        )

    def test_monitor_reports_a_real_harmless_child_process(self):
        parent_name = psutil.Process().name().lower()
        stop = threading.Event()
        monitor = threading.Thread(
            target=monitor_process_spawns,
            args=(stop, {(parent_name, "sleep")}, 0.05),
            daemon=True,
        )
        child = None
        monitor.start()
        try:
            time.sleep(0.1)
            child = subprocess.Popen(["/bin/sleep", "5"])
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                if any(
                    event.get("event") == "suspicious_process_spawn"
                    and event.get("child_pid") == child.pid
                    for event in recent_events()
                ):
                    break
                time.sleep(0.05)
            else:
                self.fail("The monitor did not report the spawned sleep process.")
        finally:
            stop.set()
            monitor.join(timeout=2)
            if child is not None and child.poll() is None:
                child.terminate()
                child.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
