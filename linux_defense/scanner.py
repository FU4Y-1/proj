import hashlib
import os
import shutil
import stat
import subprocess
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from threading import Event

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .events import emit, recommend
from .quarantine import quarantine_file


_EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-"
    b"ANTIVIRUS-TEST-FILE!$H+H*"
)
_READ_SIZE = 1024 * 1024


@dataclass(frozen=True)
class ScanResult:
    status: str
    sha256: str
    engine: str
    detection: str | None = None
    error: str | None = None


def _hash_and_check_eicar(path: Path) -> tuple[str, bool]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    hasher = hashlib.sha256()
    tail = b""
    found_eicar = False
    with os.fdopen(descriptor, "rb") as file:
        opened_stat = os.fstat(file.fileno())
        if not stat.S_ISREG(opened_stat.st_mode):
            raise OSError(f"Not a regular file: {path}")
        overlap = len(_EICAR_SIGNATURE) - 1
        while block := file.read(_READ_SIZE):
            hasher.update(block)
            if not found_eicar:
                content = tail + block
                found_eicar = _EICAR_SIGNATURE in content
                tail = content[-overlap:]
        final_stat = os.fstat(file.fileno())
        if (
            opened_stat.st_dev != final_stat.st_dev
            or opened_stat.st_ino != final_stat.st_ino
            or opened_stat.st_size != final_stat.st_size
            or opened_stat.st_mtime_ns != final_stat.st_mtime_ns
        ):
            raise OSError(f"File changed while it was being read: {path}")
    return hasher.hexdigest(), found_eicar


def scan_file(path: Path, clamscan: str | None = None) -> ScanResult:
    try:
        file_stat = path.lstat()
    except OSError as error:
        return ScanResult("error", "", "none", error=str(error))
    if not stat.S_ISREG(file_stat.st_mode):
        return ScanResult("skipped", "", "none")

    try:
        digest, found_eicar = _hash_and_check_eicar(path)
    except OSError as error:
        return ScanResult("error", "", "builtin-eicar", error=str(error))
    try:
        hashed_stat = path.lstat()
    except OSError as error:
        return ScanResult("error", digest, "builtin-eicar", error=str(error))
    if (
        not stat.S_ISREG(hashed_stat.st_mode)
        or file_stat.st_dev != hashed_stat.st_dev
        or file_stat.st_ino != hashed_stat.st_ino
        or file_stat.st_size != hashed_stat.st_size
        or file_stat.st_mtime_ns != hashed_stat.st_mtime_ns
    ):
        return ScanResult("error", digest, "builtin-eicar", error="File changed while scanning.")

    if found_eicar:
        return ScanResult(
            "detected",
            digest,
            "builtin-eicar",
            detection="EICAR-Test-File",
        )

    scanner = clamscan if clamscan is not None else shutil.which("clamscan")
    if scanner is None:
        return ScanResult("unscanned", digest, "eicar-only")

    try:
        result = subprocess.run(
            [scanner, "--no-summary", "--infected", "--", str(path)],
            capture_output=True,
            check=False,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return ScanResult("error", digest, "clamav", error=str(error))

    try:
        scanned_stat = path.lstat()
    except OSError as error:
        return ScanResult("error", digest, "clamav", error=str(error))
    if (
        not stat.S_ISREG(scanned_stat.st_mode)
        or hashed_stat.st_dev != scanned_stat.st_dev
        or hashed_stat.st_ino != scanned_stat.st_ino
        or hashed_stat.st_size != scanned_stat.st_size
        or hashed_stat.st_mtime_ns != scanned_stat.st_mtime_ns
    ):
        return ScanResult("error", digest, "clamav", error="File changed while ClamAV scanned it.")

    output = "\n".join(part for part in (result.stdout, result.stderr) if part).strip()
    if result.returncode == 0:
        return ScanResult("clean", digest, "clamav")
    if result.returncode == 1:
        detection = "ClamAV detection"
        for line in output.splitlines():
            if line.endswith(" FOUND"):
                detection = line.rsplit(": ", 1)[-1][:-6]
                break
        return ScanResult("detected", digest, "clamav", detection=detection)
    return ScanResult(
        "error",
        digest,
        "clamav",
        error=output or f"clamscan exited with status {result.returncode}",
    )


def _iter_files(roots: list[Path]) -> Iterable[Path]:
    for root in roots:
        try:
            root_stat = root.lstat()
        except OSError as error:
            emit("scan_path_unavailable", path=str(root), error=str(error))
            continue
        if stat.S_ISREG(root_stat.st_mode):
            yield root
            continue
        if not stat.S_ISDIR(root_stat.st_mode):
            emit("scan_path_skipped", path=str(root), reason="Not a regular file or directory.")
            continue

        def report_walk_error(error: OSError) -> None:
            emit("scan_path_unavailable", path=error.filename or str(root), error=str(error))

        for directory, directories, filenames in os.walk(
            root,
            followlinks=False,
            onerror=report_walk_error,
        ):
            parent = Path(directory)
            directories[:] = [
                name for name in directories if not (parent / name).is_symlink()
            ]
            for name in filenames:
                path = parent / name
                try:
                    if stat.S_ISREG(path.lstat().st_mode):
                        yield path
                except OSError as error:
                    emit("scan_path_unavailable", path=str(path), error=str(error))


def _within_roots(path: Path, roots: list[Path]) -> bool:
    for root in roots:
        try:
            path.relative_to(root)
        except ValueError:
            if path != root:
                continue
        return True
    return False


def _scan_and_report(
    path: Path,
    roots: list[Path],
    clamscan: str | None,
    quarantine_dir: Path | None,
    seen: dict[str, str],
    lock: threading.Lock,
) -> None:
    if not _within_roots(path, roots):
        return
    try:
        if not stat.S_ISREG(path.lstat().st_mode):
            return
    except OSError:
        return

    key = str(path)
    result = scan_file(path, clamscan)
    if result.status == "error":
        emit("file_scan_failed", path=key, error=result.error or "Unknown scanner error.")
        return
    if result.status == "skipped":
        return

    with lock:
        if seen.get(key) == result.sha256:
            return
        seen[key] = result.sha256
        if len(seen) > 10_000:
            seen.clear()

    if result.status == "unscanned":
        return
    if result.status == "clean":
        return

    recommend(
        "malware_detected",
        path=key,
        sha256=result.sha256,
        engine=result.engine,
        detection=result.detection or "Unknown detection",
        suggested_action="Review the detection and verify the file is handled appropriately.",
    )
    if quarantine_dir is None:
        return

    try:
        quarantined_path = quarantine_file(
            path,
            quarantine_dir,
            sha256=result.sha256,
            detection=result.detection or "Unknown detection",
            engine=result.engine,
        )
    except (OSError, ValueError) as error:
        emit("file_quarantine_failed", path=key, error=str(error))
    else:
        recommend(
            "file_quarantined",
            path=key,
            quarantine_path=str(quarantined_path),
            sha256=result.sha256,
            suggested_action="Restore only after verifying the file is safe.",
        )


class _ScanEventHandler(FileSystemEventHandler):
    def __init__(
        self,
        roots: list[Path],
        clamscan: str | None,
        quarantine_dir: Path | None,
        seen: dict[str, str],
        lock: threading.Lock,
    ) -> None:
        self.roots = roots
        self.clamscan = clamscan
        self.quarantine_dir = quarantine_dir
        self.seen = seen
        self.lock = lock

    def _scan(self, path: str) -> None:
        _scan_and_report(
            Path(path),
            self.roots,
            self.clamscan,
            self.quarantine_dir,
            self.seen,
            self.lock,
        )

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._scan(event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._scan(event.src_path)

    def on_closed(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._scan(event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._scan(event.dest_path)


def monitor_scanned_files(
    roots: list[Path],
    stop: Event,
    quarantine_dir: Path | None = None,
) -> None:
    normalized_roots = [root.absolute() for root in roots]
    clamscan = shutil.which("clamscan")
    engine = "clamav" if clamscan else "eicar-only"
    if clamscan is None:
        emit(
            "scanner_engine_unavailable",
            engine="clamav",
            message="Install ClamAV for malware signatures; built-in scanning detects EICAR only.",
        )

    seen: dict[str, str] = {}
    lock = threading.Lock()
    handler = _ScanEventHandler(
        normalized_roots,
        clamscan,
        quarantine_dir,
        seen,
        lock,
    )
    observer = Observer()
    scheduled: set[tuple[Path, bool]] = set()
    for root in normalized_roots:
        is_directory = root.is_dir()
        watch_path = root if is_directory else root.parent
        schedule = (watch_path, is_directory)
        if schedule not in scheduled:
            observer.schedule(handler, str(watch_path), recursive=is_directory)
            scheduled.add(schedule)

    observer.start()
    try:
        emit("file_scanner_started", roots=[str(root) for root in roots], engine=engine)
        for path in _iter_files(normalized_roots):
            _scan_and_report(path, normalized_roots, clamscan, quarantine_dir, seen, lock)
        while not stop.wait(0.5):
            pass
    finally:
        observer.stop()
        observer.join(timeout=5)
