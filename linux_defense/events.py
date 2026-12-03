import json
import logging
import sqlite3
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

from .rules import apply_detection_rules
from .storage import EventStore

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("linux_defense")
_recent_events: deque[dict[str, object]] = deque(maxlen=500)
_events_lock = Lock()
_event_store: EventStore | None = None


def configure_event_store(path: Path) -> None:
    global _event_store
    store = EventStore(path)
    with _events_lock:
        previous_store = _event_store
        _event_store = store
    if previous_store is not None:
        previous_store.close()


def close_event_store() -> None:
    global _event_store
    with _events_lock:
        store = _event_store
        _event_store = None
    if store is not None:
        store.close()


def recent_events() -> list[dict[str, object]]:
    with _events_lock:
        store = _event_store
        if store is None:
            return [
                record.copy()
                for record in reversed(_recent_events)
                if record.get("event") != "file_scan_result"
            ][:500]
    return store.recent_events()


def recent_scan_results() -> list[dict[str, object]]:
    with _events_lock:
        store = _event_store
        if store is None:
            return [
                record.copy()
                for record in reversed(_recent_events)
                if record.get("event") == "file_scan_result"
            ][:200]
    return store.recent_scan_results()


def emit(event: str, **details: object) -> None:
    record = apply_detection_rules(
        {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            **details,
        }
    )
    with _events_lock:
        store = _event_store
        _recent_events.append(record)
    if store is not None:
        try:
            store.append(record)
        except (OSError, sqlite3.Error):
            logger.exception("Could not persist event %s to the local database.", event)
            raise
    logger.info(json.dumps(record, sort_keys=True, default=str))


def recommend(event: str, **details: object) -> None:
    emit(event, operator_action="Review the alert and decide whether to respond.", **details)
