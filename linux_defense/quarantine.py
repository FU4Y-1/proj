import hashlib
import json
import os
import secrets
import stat
from datetime import datetime, timezone
from pathlib import Path


def _sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            hasher.update(block)
    return hasher.hexdigest()


def prepare_quarantine_dir(quarantine_dir: Path) -> None:
    if quarantine_dir.is_symlink():
        raise ValueError("The quarantine directory must not be a symbolic link.")
    quarantine_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    quarantine_stat = quarantine_dir.stat()
    if not stat.S_ISDIR(quarantine_stat.st_mode):
        raise ValueError("The quarantine path must be a directory.")
    if quarantine_stat.st_uid != os.geteuid():
        raise PermissionError("The quarantine directory must be owned by the daemon user.")
    if stat.S_IMODE(quarantine_stat.st_mode) & 0o077:
        raise PermissionError("The quarantine directory must not be accessible by group or others.")


def quarantine_file(
    path: Path,
    quarantine_dir: Path,
    *,
    sha256: str,
    detection: str,
    engine: str,
) -> Path:
    source_path = path.absolute()
    quarantine_path = quarantine_dir.resolve()
    if (
        source_path == quarantine_path
        or source_path in quarantine_path.parents
        or quarantine_path in source_path.parents
    ):
        raise ValueError("The quarantine directory must not overlap the source file.")

    source_stat = path.lstat()
    if not stat.S_ISREG(source_stat.st_mode):
        raise ValueError("Only regular files can be quarantined.")
    if _sha256(path) != sha256:
        raise ValueError("File content changed after scanning; refusing to quarantine it.")
    current_source_stat = path.lstat()
    if (
        not stat.S_ISREG(current_source_stat.st_mode)
        or current_source_stat.st_dev != source_stat.st_dev
        or current_source_stat.st_ino != source_stat.st_ino
    ):
        raise ValueError("File was replaced after scanning; refusing to quarantine it.")

    prepare_quarantine_dir(quarantine_dir)
    quarantine_stat = quarantine_dir.stat()
    if source_stat.st_dev != quarantine_stat.st_dev:
        raise OSError("Quarantine must be on the same filesystem for an atomic move.")

    identifier = secrets.token_hex(16)
    quarantined_path = quarantine_dir / f"{identifier}.quarantine"
    metadata_path = quarantine_dir / f"{identifier}.json"
    metadata = {
        "version": 1,
        "quarantine_file": quarantined_path.name,
        "original_path": str(path.absolute()),
        "sha256": sha256,
        "detection": detection,
        "engine": engine,
        "original_mode": stat.S_IMODE(source_stat.st_mode),
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
    }

    descriptor = os.open(
        metadata_path,
        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            json.dump(metadata, file, sort_keys=True)
            file.flush()
            os.fsync(file.fileno())
        os.replace(path, quarantined_path)
        moved_stat = quarantined_path.lstat()
        if (
            not stat.S_ISREG(moved_stat.st_mode)
            or moved_stat.st_dev != source_stat.st_dev
            or moved_stat.st_ino != source_stat.st_ino
            or _sha256(quarantined_path) != sha256
        ):
            os.replace(quarantined_path, path)
            raise ValueError("File content changed during quarantine; restored original path.")
        os.chmod(quarantined_path, 0)
    except (OSError, ValueError):
        if quarantined_path.exists() and not path.exists():
            os.replace(quarantined_path, path)
        metadata_path.unlink(missing_ok=True)
        raise

    return quarantined_path


def restore_quarantined_file(
    quarantined_path: Path,
    destination: Path | None = None,
) -> Path:
    if quarantined_path.is_symlink() or not quarantined_path.is_file():
        raise ValueError("The quarantined item must be a regular file, not a symlink.")
    metadata_path = quarantined_path.with_suffix(".json")
    if metadata_path.is_symlink() or not metadata_path.is_file():
        raise ValueError("Quarantine metadata is missing or is not a regular file.")

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    if not isinstance(metadata, dict):
        raise ValueError("Quarantine metadata must be a JSON object.")
    if (
        metadata.get("version") != 1
        or metadata.get("quarantine_file") != quarantined_path.name
        or not isinstance(metadata.get("original_path"), str)
        or not isinstance(metadata.get("sha256"), str)
    ):
        raise ValueError("Quarantine metadata is invalid.")

    target = destination or Path(metadata["original_path"])
    if target.exists() or target.is_symlink():
        raise FileExistsError(f"Restore destination already exists: {target}")
    if not target.parent.is_dir():
        raise FileNotFoundError(f"Restore destination directory does not exist: {target.parent}")

    os.chmod(quarantined_path, 0o600)
    if _sha256(quarantined_path) != metadata["sha256"]:
        os.chmod(quarantined_path, 0)
        raise ValueError("Quarantined file hash does not match its metadata.")

    original_mode = metadata.get("original_mode")
    if not isinstance(original_mode, int):
        os.chmod(quarantined_path, 0)
        raise ValueError("Quarantine metadata does not contain a valid original mode.")
    try:
        os.chmod(quarantined_path, original_mode & 0o777)
        os.replace(quarantined_path, target)
    except OSError:
        if quarantined_path.exists():
            os.chmod(quarantined_path, 0)
        raise
    metadata_path.unlink()
    return target
