import os
import tempfile
import unittest
from pathlib import Path

from linux_defense.events import close_event_store, configure_event_store, emit, recent_events
from linux_defense.rules import apply_detection_rules
from linux_defense.storage import EventStore


class RulesAndStorageTests(unittest.TestCase):
    def test_auth_failure_rule_scores_repeated_attempts(self):
        baseline = apply_detection_rules({"event": "repeated_auth_failures", "failures": 5})
        higher_count = apply_detection_rules({"event": "repeated_auth_failures", "failures": 8})
        self.assertEqual(baseline["severity"], "high")
        self.assertGreater(higher_count["risk_score"], baseline["risk_score"])
        self.assertLessEqual(higher_count["risk_score"], 100)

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

    def test_event_pipeline_persists_rule_classification_for_dashboard(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            configure_event_store(Path(temporary_directory) / "events.sqlite3")
            try:
                emit("repeated_auth_failures", source_ip="203.0.113.8", failures=6)
                event = recent_events()[0]
                self.assertEqual(event["severity"], "high")
                self.assertEqual(event["risk_score"], 84)
            finally:
                close_event_store()


if __name__ == "__main__":
    unittest.main()
