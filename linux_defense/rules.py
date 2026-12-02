from collections.abc import Mapping


_EVENT_RULES: dict[str, tuple[str, int]] = {
    "repeated_auth_failures": ("high", 80),
    "possible_port_scan": ("high", 80),
    "arp_mapping_changed": ("high", 75),
    "shell_or_script_external_connection": ("critical", 95),
    "suspicious_process_spawn": ("medium", 65),
    "file_added": ("medium", 60),
    "file_modified": ("high", 75),
    "file_removed": ("high", 75),
    "auth_log_unavailable": ("medium", 50),
    "auth_source_unavailable": ("medium", 50),
    "process_monitor_unavailable": ("medium", 50),
    "monitor_stopped_with_error": ("high", 70),
}


def apply_detection_rules(record: Mapping[str, object]) -> dict[str, object]:
    result = dict(record)
    event = str(result.get("event", ""))
    severity, score = _EVENT_RULES.get(event, ("info", 0))

    if event == "repeated_auth_failures":
        failures = result.get("failures")
        if isinstance(failures, int):
            score = min(100, score + max(0, failures - 5) * 4)

    result["severity"] = severity
    result["risk_score"] = score
    return result
