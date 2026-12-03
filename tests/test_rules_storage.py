import os
import tempfile
import unittest
from pathlib import Path

from linux_defense.events import close_event_store, configure_event_store, emit, recent_events
from linux_defense.rules import apply_detection_rules
from linux_defense.storage import EventStore


class RulesAndStorageTests(unittest.TestCase):
    def test_malware_detection_rule_is_high_risk(self):
        detection = apply_detection_rules({"event": "malware_detected"})
        self.assertEqual(detection["severity"], "high")
        self.assertEqual(detection["risk_score"], 90)

    def test_events_persist_across_store_reopen_and_database_is_private(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            database = Path(temporary_directory) / "events.sqlite3"
            record = apply_detection_rules(
                {"timestamp": "2026-01-01T00:00:00+00:00", "event": "possible_port_scan"}
            )
            store = EventStore(database)
            store.append(record)
            store.close()

            reopened = EventStore(database)
            try:
                events = reopened.recent_events()
            finally:
                reopened.close()

            self.assertEqual(events, [record])
            self.assertEqual(os.stat(database).st_mode & 0o777, 0o600)

    def test_store_retains_only_the_configured_number_of_newest_events(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = EventStore(Path(temporary_directory) / "events.sqlite3", max_events=2)
            try:
                for number in range(3):
                    store.append(
                        apply_detection_rules(
                            {
                                "timestamp": f"2026-01-01T00:00:0{number}+00:00",
                                "event": f"event_{number}",
                            }
                        )
                    )
                self.assertEqual(
                    [event["event"] for event in store.recent_events()],
                    ["event_2", "event_1"],
                )
            finally:
                store.close()

    def test_scan_results_are_separate_from_recent_alert_events(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            store = EventStore(Path(temporary_directory) / "events.sqlite3")
            try:
                store.append(
                    apply_detection_rules(
                        {
                            "timestamp": "2026-01-01T00:00:00+00:00",
                            "event": "file_scan_result",
                            "path": "/tmp/clean.txt",
                            "status": "clean",
                        }
                    )
                )
                store.append(
                    apply_detection_rules(
                        {
                            "timestamp": "2026-01-01T00:00:01+00:00",
                            "event": "malware_detected",
                            "path": "/tmp/test.txt",
                        }
                    )
                )

                self.assertEqual(
                    [event["event"] for event in store.recent_events()],
                    ["malware_detected"],
                )
                scans = store.recent_scan_results()
                self.assertEqual(len(scans), 1)
                self.assertEqual(scans[0]["path"], "/tmp/clean.txt")
            finally:
                store.close()

    def test_event_pipeline_persists_rule_classification_for_dashboard(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            configure_event_store(Path(temporary_directory) / "events.sqlite3")
            try:
                emit("malware_detected", path="/tmp/suspicious-file")
                event = recent_events()[0]
                self.assertEqual(event["severity"], "high")
                self.assertEqual(event["risk_score"], 90)
            finally:
                close_event_store()


if __name__ == "__main__":
    unittest.main()
