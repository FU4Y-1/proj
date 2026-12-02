import argparse
import json
from pathlib import Path

from .quarantine import restore_quarantined_file


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Interactively restore one Linux Defense quarantined file."
    )
    parser.add_argument("quarantined_file", type=Path)
    parser.add_argument(
        "--to",
        type=Path,
        help="Restore destination; defaults to the original path recorded in metadata.",
    )
    args = parser.parse_args()

    metadata_path = args.quarantined_file.with_suffix(".json")
    if metadata_path.is_symlink():
        parser.error("Quarantine metadata must not be a symbolic link.")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        parser.error(f"Cannot read quarantine metadata: {error}")

    if not isinstance(metadata, dict):
        parser.error("Quarantine metadata must be a JSON object.")
    original_path = metadata.get("original_path")
    if not isinstance(original_path, str) or not original_path:
        parser.error("Quarantine metadata does not contain an original path.")
    destination = args.to or Path(original_path)
    print(f"Restore {args.quarantined_file} to {destination}?")
    print("Only restore a file after verifying its contents and detection result.")
    if input('Type "RESTORE" to confirm: ') != "RESTORE":
        print("Cancelled; the file remains quarantined.")
        return

    try:
        restored = restore_quarantined_file(args.quarantined_file, args.to)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.error(str(error))
    print(f"Restored to {restored}")


if __name__ == "__main__":
    main()
