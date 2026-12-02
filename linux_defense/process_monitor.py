import ipaddress
from threading import Event

import psutil

from .events import emit, recommend


ProcessIdentity = tuple[int, float]
ProcessInfo = tuple[int, int, str]
ProcessSnapshot = dict[ProcessIdentity, ProcessInfo]


_SHELL_OR_NETWORK_TOOLS = {
    "bash",
    "dash",
    "nc",
    "ncat",
    "netcat",
    "perl",
    "python",
    "python2",
    "python3",
    "ruby",
    "sh",
    "socat",
    "zsh",
}


def _process_snapshot() -> ProcessSnapshot:
    snapshot: ProcessSnapshot = {}
    for process in psutil.process_iter(
        ["pid", "ppid", "name", "create_time"],
        ad_value=None,
    ):
        info = process.info
        pid = info["pid"]
        parent_pid = info["ppid"]
        name = info["name"]
        created = info["create_time"]
        if (
            not isinstance(pid, int)
            or not isinstance(parent_pid, int)
            or not isinstance(name, str)
            or not isinstance(created, (int, float))
        ):
            continue
        snapshot[(pid, float(created))] = (pid, parent_pid, name.lower())
    return snapshot


def _matching_spawns(
    current: ProcessSnapshot,
    previous: set[ProcessIdentity],
    rules: set[tuple[str, str]],
) -> list[dict[str, object]]:
    processes_by_pid = {info[0]: info for info in current.values()}
    matches: list[dict[str, object]] = []
    for identity, (child_pid, parent_pid, child_name) in current.items():
        if identity in previous:
            continue
        parent = processes_by_pid.get(parent_pid)
        if parent is None:
            continue
        parent_name = parent[2]
        if (parent_name, child_name) in rules:
            matches.append(
                {
                    "parent_pid": parent_pid,
                    "parent_process": parent_name,
                    "child_pid": child_pid,
                    "child_process": child_name,
                    "matched_rule": f"{parent_name}:{child_name}",
                }
            )
    return matches


def monitor_process_spawns(
    stop: Event,
    rules: set[tuple[str, str]],
    interval_seconds: float = 1,
) -> None:
    previous = set(_process_snapshot())
    emit(
        "process_spawn_monitor_started",
        rules=[f"{parent}:{child}" for parent, child in sorted(rules)],
        interval_seconds=interval_seconds,
    )

    while not stop.wait(interval_seconds):
        current = _process_snapshot()
        for match in _matching_spawns(current, previous, rules):
            recommend(
                "suspicious_process_spawn",
                **match,
                suggested_action="Review the parent-child process relationship.",
            )
        previous = set(current)


def _is_external(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def monitor_process_sockets(stop: Event, interval_seconds: int = 10) -> None:
    reported: set[tuple[int, str, int]] = set()
    emit("process_monitor_started", interval_seconds=interval_seconds)

    while not stop.wait(interval_seconds):
        active: set[tuple[int, str, int]] = set()
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied as error:
            emit("process_monitor_unavailable", error=str(error))
            continue

        for connection in connections:
            if (
                connection.status != psutil.CONN_ESTABLISHED
                or connection.pid is None
                or not connection.raddr
                or not _is_external(connection.raddr.ip)
            ):
                continue
            identity = (connection.pid, connection.raddr.ip, connection.raddr.port)
            active.add(identity)
            if identity in reported:
                continue
            try:
                process = psutil.Process(connection.pid)
                name = process.name().lower()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
            if name in _SHELL_OR_NETWORK_TOOLS or name.startswith("python"):
                reported.add(identity)
                recommend(
                    "shell_or_script_external_connection",
                    pid=connection.pid,
                    process=name,
                    remote_ip=connection.raddr.ip,
                    remote_port=connection.raddr.port,
                    suggested_action="Verify the process owner, command line, and destination.",
                )
        reported.intersection_update(active)
