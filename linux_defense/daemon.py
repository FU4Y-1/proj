import argparse
import os
import signal
import threading
from pathlib import Path
from typing import Callable

from .dashboard import serve_dashboard
from .events import close_event_store, configure_event_store, emit
from .fim_monitor import monitor_files
from .network_monitor import monitor_packets
from .process_monitor import monitor_process_sockets, monitor_process_spawns
from .quarantine import prepare_quarantine_dir
from .scanner import monitor_scanned_files


def _run_monitor(name: str, monitor: Callable[..., None], *args: object) -> None:
    try:
        monitor(*args)
    except Exception as error:
        emit("monitor_stopped_with_error", monitor=name, error=str(error))


def _default_database_path() -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    base = Path(state_home) if state_home else Path.home() / ".local" / "state"
    return base / "linux-defense" / "events.sqlite3"


def _validate_scan_paths(
    parser: argparse.ArgumentParser,
    roots: list[Path],
    quarantine_dir: Path | None,
) -> tuple[list[Path], Path | None]:
    resolved_roots: list[Path] = []
    virtual_roots = (Path("/proc"), Path("/sys"), Path("/dev"), Path("/run"))
    for root in roots:
        if root.is_symlink() or not root.exists():
            parser.error(f"--scan path must exist and must not be a symlink: {root}")
        resolved = root.resolve()
        if resolved == Path("/") or any(
            resolved == virtual or virtual in resolved.parents for virtual in virtual_roots
        ):
            parser.error(f"Refusing to scan a virtual filesystem or the filesystem root: {root}")
        resolved_roots.append(resolved)

    resolved_quarantine: Path | None = None
    if quarantine_dir is not None:
        if quarantine_dir.is_symlink():
            parser.error("--quarantine-dir must not be a symbolic link.")
        resolved_quarantine = quarantine_dir.resolve()
        if resolved_quarantine == Path("/"):
            parser.error("--quarantine-dir cannot be the filesystem root.")
        for root in resolved_roots:
            if (
                resolved_quarantine == root
                or resolved_quarantine in root.parents
                or root in resolved_quarantine.parents
            ):
                parser.error("--quarantine-dir must not overlap a --scan path.")
        if any(
            resolved_quarantine == virtual
            or virtual in resolved_quarantine.parents
            for virtual in virtual_roots
        ):
            parser.error("--quarantine-dir must not be within a virtual filesystem.")
        try:
            prepare_quarantine_dir(resolved_quarantine)
        except (OSError, ValueError) as error:
            parser.error(f"Invalid --quarantine-dir: {error}")

    return resolved_roots, resolved_quarantine


def main() -> None:
    parser = argparse.ArgumentParser(description="Linux host and network defense monitor.")
    parser.add_argument(
        "--watch",
        type=Path,
        action="append",
        default=None,
        help="File or directory to monitor; may be supplied more than once.",
    )
    parser.add_argument(
        "--scan",
        type=Path,
        action="append",
        default=[],
        help="File or directory to scan with ClamAV/EICAR checks and monitor for changes.",
    )
    parser.add_argument(
        "--quarantine-dir",
        type=Path,
        help="Opt in to moving detected files into this restricted directory.",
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
    if args.quarantine_dir is not None and not args.scan:
        parser.error("--quarantine-dir requires at least one --scan path.")

    roots = args.watch or [Path("/etc/ssh"), Path("/etc/sudoers.d")]
    scan_roots, quarantine_dir = _validate_scan_paths(
        parser,
        args.scan,
        args.quarantine_dir,
    )

    configure_event_store(args.database)
    stop = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: stop.set())

    spawn_rules: set[tuple[str, str]] = set()
    for rule in args.spawn_rule:
        parent, separator, child = rule.partition(":")
        if not separator or not parent.strip() or not child.strip():
            parser.error("--spawn-rule must use the form PARENT:CHILD")
        spawn_rules.add((Path(parent.strip()).name.lower(), Path(child.strip()).name.lower()))

    monitors: list[tuple[str, Callable[..., None], tuple[object, ...]]] = [
        ("fim", monitor_files, (roots, stop)),
        ("process", monitor_process_sockets, (stop,)),
        ("dashboard", serve_dashboard, (stop, args.dashboard_port)),
    ]
    if spawn_rules:
        monitors.append(("process_spawns", monitor_process_spawns, (stop, spawn_rules)))
    if args.interface:
        monitors.append(("network", monitor_packets, (args.interface, stop)))
    if scan_roots:
        monitors.append(
            ("scanner", monitor_scanned_files, (scan_roots, stop, quarantine_dir))
        )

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
