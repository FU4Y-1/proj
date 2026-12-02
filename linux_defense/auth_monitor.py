import codecs
import ipaddress
import os
import re
import select
import shutil
import subprocess
import time
from collections import defaultdict, deque
from pathlib import Path
from threading import Event

from .events import emit, recommend


_FAILED_AUTH = re.compile(
    r"(?:Failed password for (?:invalid user )?\S+ from "
    r"(?P<ssh_ip>[0-9a-fA-F:.]+)|authentication failure.*? rhost=(?P<pam_ip>\S+))"
)


def _extract_ip(line: str) -> str | None:
    match = _FAILED_AUTH.search(line)
    if not match:
        return None
    candidate = match.group("ssh_ip") or match.group("pam_ip")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _select_auth_source(path: Path, source: str) -> str:
    if source != "auto":
        return source
    if not path.is_file():
        return "journal"
    try:
        with path.open("r", encoding="utf-8", errors="replace"):
            return "file"
    except OSError:
        return "journal"


def _record_failure(
    line: str,
    attempts: dict[str, deque[float]],
    last_alert: dict[str, float],
    threshold: int,
    window_seconds: int,
) -> None:
    source_ip = _extract_ip(line)
    if source_ip is None:
        return

    now = time.monotonic()
    history = attempts[source_ip]
    history.append(now)
    while history and now - history[0] > window_seconds:
        history.popleft()

    if len(history) >= threshold and (
        source_ip not in last_alert or now - last_alert[source_ip] > window_seconds
    ):
        last_alert[source_ip] = now
        recommend(
            "repeated_auth_failures",
            source_ip=source_ip,
            failures=len(history),
            window_seconds=window_seconds,
            suggested_action="Review authentication logs and firewall policy before any block.",
        )


def _watch_journal(
    stop: Event,
    attempts: dict[str, deque[float]],
    last_alert: dict[str, float],
    threshold: int,
    window_seconds: int,
) -> None:
    journalctl = shutil.which("journalctl")
    if journalctl is None:
        emit(
            "auth_source_unavailable",
            source="journal",
            error="journalctl was not found; install systemd journal tools or configure an auth log file.",
        )
        return

    while not stop.is_set():
        try:
            process = subprocess.Popen(
                [journalctl, "--follow", "--output=cat"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
            )
        except OSError as error:
            emit("auth_source_unavailable", source="journal", error=str(error))
            stop.wait(5)
            continue

        assert process.stdout is not None
        emit("auth_source_connected", source="journal", command="journalctl --follow --output=cat")
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        pending = ""
        last_output = ""
        try:
            while not stop.is_set():
                readable, _, _ = select.select([process.stdout], [], [], 0.5)
                if not readable:
                    if process.poll() is not None:
                        break
                    continue

                chunk = os.read(process.stdout.fileno(), 4096)
                if not chunk:
                    break
                pending += decoder.decode(chunk)
                while "\n" in pending:
                    line, pending = pending.split("\n", 1)
                    last_output = line.strip()
                    _record_failure(line, attempts, last_alert, threshold, window_seconds)

            pending += decoder.decode(b"", final=True)
            if pending:
                last_output = pending.strip()
                _record_failure(pending, attempts, last_alert, threshold, window_seconds)
        finally:
            process.stdout.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()

        if stop.is_set():
            return

        return_code = process.returncode
        emit(
            "auth_source_unavailable",
            source="journal",
            error=last_output if return_code else "journalctl stopped unexpectedly; retrying.",
            return_code=return_code,
        )
        stop.wait(5)


def watch_auth_log(
    path: Path,
    stop: Event,
    threshold: int = 5,
    window_seconds: int = 60,
    source: str = "auto",
) -> None:
    attempts: dict[str, deque[float]] = defaultdict(deque)
    last_alert: dict[str, float] = {}
    opened_once = False
    selected_source = _select_auth_source(path, source)
    emit(
        "auth_monitor_started",
        path=str(path),
        source=selected_source,
        threshold=threshold,
        window_seconds=window_seconds,
    )
    if selected_source == "journal":
        if source == "auto":
            emit(
                "auth_source_fallback",
                path=str(path),
                source="journal",
                reason="Configured auth log is absent or unreadable.",
            )
        _watch_journal(stop, attempts, last_alert, threshold, window_seconds)
        return

    while not stop.is_set():
        try:
            with path.open("r", encoding="utf-8", errors="replace") as log:
                if not opened_once:
                    log.seek(0, 2)
                    opened_once = True
                opened_stat = os.fstat(log.fileno())
                opened_identity = (opened_stat.st_dev, opened_stat.st_ino)
                while not stop.is_set():
                    line = log.readline()
                    if not line:
                        stop.wait(0.5)
                        try:
                            current_stat = path.stat()
                        except FileNotFoundError:
                            continue
                        if (current_stat.st_dev, current_stat.st_ino) != opened_identity:
                            break
                        if log.tell() > current_stat.st_size:
                            log.seek(0)
                        continue

                    _record_failure(line, attempts, last_alert, threshold, window_seconds)
        except FileNotFoundError:
            emit("auth_log_unavailable", path=str(path), error="File does not exist; retrying.")
            stop.wait(1)
        except PermissionError as error:
            emit("auth_log_unavailable", path=str(path), error=str(error))
            stop.wait(5)
