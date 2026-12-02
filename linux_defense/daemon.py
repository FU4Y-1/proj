import argparse
import os
import signal
import threading
from pathlib import Path
from typing import Callable

from .auth_monitor import watch_auth_log
from .dashboard import serve_dashboard
from .events import close_event_store, configure_event_store, emit
from .fim_monitor import monitor_files
from .network_monitor import monitor_packets
from .process_monitor import monitor_process_sockets, monitor_process_spawns


def _run_monitor(name: str, monitor: Callable[..., None], *args: object) -> None:
    try:
        monitor(*args)
    except Exception as error:
        emit("monitor_stopped_with_error", monitor=name, error=str(error))


def _default_database_path() -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    base = Path(state_home) if state_home else Path.home() / ".local" / "state"
    return base / "linux-defense" / "events.sqlite3"


def main() -> None:
    parser = argparse.ArgumentParser(description="Alert-only Linux defense monitor.")
    parser.add_argument("--auth-log", type=Path, default=Path("/var/log/auth.log"))
    parser.add_argument(
        "--auth-source",
        choices=("auto", "file", "journal"),
        default="auto",
        help="Authentication source; auto uses the log file when present, otherwise journalctl.",
    )
    parser.add_argument(
        "--watch",
        type=Path,
        action="append",
        default=None,
        help="File or directory to monitor; may be supplied more than once.",
    )
    parser.add_argument("--interface", help="Optional interface for passive Scapy packet monitoring.")
    parser.add_argument(
        "--spawn-rule",
        action="append",
        default=[],
        metavar="PARENT:CHILD",
        help="Alert on this exact process parent-child pair; repeat to add rules.",
    )
    parser.add_argument("--dashboard-port", type=int, default=8765)
    parser.add_argument("--database", type=Path, default=_default_database_path())
    args = parser.parse_args()

    if not 1 <= args.dashboard_port <= 65535:
        parser.error("--dashboard-port must be between 1 and 65535")

    configure_event_store(args.database)
    stop = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: stop.set())

    roots = args.watch or [Path("/etc/ssh"), Path("/etc/sudoers.d")]
    spawn_rules: set[tuple[str, str]] = set()
    for rule in args.spawn_rule:
        parent, separator, child = rule.partition(":")
        if not separator or not parent.strip() or not child.strip():
            parser.error("--spawn-rule must use the form PARENT:CHILD")
        spawn_rules.add((Path(parent.strip()).name.lower(), Path(child.strip()).name.lower()))

    monitors: list[tuple[str, Callable[..., None], tuple[object, ...]]] = [
        ("auth", watch_auth_log, (args.auth_log, stop, 5, 60, args.auth_source)),
        ("fim", monitor_files, (roots, stop)),
        ("process", monitor_process_sockets, (stop,)),
        ("dashboard", serve_dashboard, (stop, args.dashboard_port)),
    ]
    if spawn_rules:
        monitors.append(("process_spawns", monitor_process_spawns, (stop, spawn_rules)))
    if args.interface:
        monitors.append(("network", monitor_packets, (args.interface, stop)))

    threads = [
        threading.Thread(
            target=_run_monitor,
            args=(name, monitor, *monitor_args),
            name=f"linux-defense-{name}",
            daemon=True,
        )
        for name, monitor, monitor_args in monitors
    ]
    emit("daemon_started", monitors=[name for name, _, _ in monitors])
    for thread in threads:
        thread.start()

    try:
        while any(thread.is_alive() for thread in threads):
            for thread in threads:
                thread.join(timeout=0.5)
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=2)
        try:
            emit("daemon_stopped")
        finally:
            close_event_store()


if __name__ == "__main__":
    main()
