import hashlib
import os
import stat
from pathlib import Path
from threading import Event

from .events import emit, recommend


def _fingerprint(path: Path) -> str | None:
    try:
        file_stat = path.lstat()
        metadata = (
            f"{stat.S_IFMT(file_stat.st_mode):o}:{stat.S_IMODE(file_stat.st_mode):o}:"
            f"{file_stat.st_uid}:{file_stat.st_gid}"
        )
        if stat.S_ISREG(file_stat.st_mode):
            hasher = hashlib.sha256()
            with path.open("rb") as file:
                for block in iter(lambda: file.read(1024 * 1024), b""):
                    hasher.update(block)
            return f"file:{metadata}:{hasher.hexdigest()}"
        if stat.S_ISLNK(file_stat.st_mode):
            return f"symlink:{metadata}:{os.readlink(path)}"
        if stat.S_ISDIR(file_stat.st_mode):
            return f"directory:{metadata}"
        return f"special:{metadata}"
    except OSError as error:
        emit("fim_file_unreadable", path=str(path), error=str(error))
        return None


def _snapshot(roots: list[Path]) -> dict[str, str]:
    result: dict[str, str] = {}
    for root in roots:
        try:
            root_mode = root.lstat().st_mode
        except OSError as error:
            emit("fim_path_unavailable", path=str(root), error=str(error))
            continue
        if stat.S_ISREG(root_mode):
            paths = [root]
        elif stat.S_ISDIR(root_mode):
            def report_walk_error(error: OSError) -> None:
                emit("fim_path_unavailable", path=error.filename or str(root), error=str(error))

            def walk_paths():
                for directory, directories, filenames in os.walk(
                    root,
                    followlinks=False,
                    onerror=report_walk_error,
                ):
                    parent = Path(directory)
                    yield parent
                    for name in directories + filenames:
                        yield parent / name

            paths = walk_paths()
        else:
            paths = [root]
        for path in paths:
            fingerprint = _fingerprint(path)
            if fingerprint is not None:
                result[str(path)] = fingerprint
    return result


def monitor_files(roots: list[Path], stop: Event, interval_seconds: int = 30) -> None:
    previous = _snapshot(roots)
    emit("fim_baseline_created", files=len(previous), roots=[str(root) for root in roots])

    while not stop.wait(interval_seconds):
        current = _snapshot(roots)
        for path in sorted(current.keys() - previous.keys()):
            recommend("file_added", path=path)
        for path in sorted(previous.keys() - current.keys()):
            recommend("file_removed", path=path)
        for path in sorted(current.keys() & previous.keys()):
            if current[path] != previous[path]:
                recommend("file_modified", path=path)
        previous = current
