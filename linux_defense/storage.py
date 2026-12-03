import json
import os
import sqlite3
from pathlib import Path
from threading import Lock
from typing import Mapping


class EventStore:
    def __init__(self, path: Path, max_events: int = 100_000) -> None:
        if max_events < 1:
            raise ValueError("max_events must be at least one.")
        self.path = path
        self.max_events = max_events
        self._prune_interval = max(1, min(1000, max_events // 10))
        self._writes_since_prune = 0
        self._lock = Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise ValueError("The event database path must not be a symbolic link.")
        try:
            file_descriptor = os.open(
                self.path,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
        except FileExistsError:
            pass
        else:
            os.close(file_descriptor)
        self._connection = sqlite3.connect(
            self.path,
            timeout=5,
            isolation_level=None,
            check_same_thread=False,
        )
        os.chmod(self.path, 0o600)
        self._connection.execute("PRAGMA busy_timeout = 5000")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                payload TEXT NOT NULL
            )
            """
        )
        self._connection.execute(
            "CREATE INDEX IF NOT EXISTS events_timestamp_idx ON events(timestamp)"
        )
        self._prune()

    def append(self, record: Mapping[str, object]) -> None:
        payload = json.dumps(record, sort_keys=True, default=str)
        with self._lock:
            self._connection.execute(
                """
                INSERT INTO events (timestamp, event, severity, risk_score, payload)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(record["timestamp"]),
                    str(record["event"]),
                    str(record["severity"]),
                    int(record["risk_score"]),
                    payload,
                ),
            )
            self._writes_since_prune += 1
            if self._writes_since_prune >= self._prune_interval:
                self._prune()
                self._writes_since_prune = 0

    def recent_events(self) -> list[dict[str, object]]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT payload FROM events
                WHERE event != 'file_scan_result'
                ORDER BY id DESC
                LIMIT 500
                """
            ).fetchall()
        return [json.loads(payload) for (payload,) in rows]

    def recent_scan_results(self) -> list[dict[str, object]]:
        with self._lock:
            rows = self._connection.execute(
                """
                SELECT payload FROM events
                WHERE event = 'file_scan_result'
                ORDER BY id DESC
                LIMIT 200
                """
            ).fetchall()
        return [json.loads(payload) for (payload,) in rows]

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    def _prune(self) -> None:
        self._connection.execute(
            """
            DELETE FROM events
            WHERE id NOT IN (
                SELECT id FROM events ORDER BY id DESC LIMIT ?
            )
            """,
            (self.max_events,),
        )
