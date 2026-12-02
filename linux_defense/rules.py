from collections.abc import Mapping


_EVENT_RULES: dict[str, tuple[str, int]] = {
    "possible_port_scan": ("high", 80),
    "arp_mapping_changed": ("high", 75),
    "shell_or_script_external_connection": ("critical", 95),
    "suspicious_process_spawn": ("medium", 65),
    "file_added": ("medium", 60),
    "file_modified": ("high", 75),
    "file_removed": ("high", 75),
    "malware_detected": ("high", 90),
    "file_quarantined": ("high", 90),
    "file_scan_failed": ("medium", 50),
    "file_quarantine_failed": ("high", 75),
    "scanner_engine_unavailable": ("medium", 50),
    "auth_log_unavailable": ("medium", 50),
    "auth_source_unavailable": ("medium", 50),
    "process_monitor_unavailable": ("medium", 50),
    "monitor_stopped_with_error": ("high", 70),
}


def apply_detection_rules(record: Mapping[str, object]) -> dict[str, object]:
    result = dict(record)
    event = str(result.get("event", ""))
    severity, score = _EVENT_RULES.get(event, ("info", 0))

    result["severity"] = severity
    result["risk_score"] = score
    return result
