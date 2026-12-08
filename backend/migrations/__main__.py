"""Command line: python -m backend.migrations {status|upgrade|downgrade} [--database PATH]"""
import argparse
import sys
from pathlib import Path

from . import LATEST_VERSION, MigrationError, current_version, downgrade, upgrade


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.migrations", description=__doc__)
    parser.add_argument("command", choices=("status", "upgrade", "downgrade"))
    parser.add_argument("--database", type=Path, help="database file (default: the configured DATABASE_PATH)")
    args = parser.parse_args(argv)

    path = args.database
    if path is None:
        from ..config import DATABASE_PATH
        path = DATABASE_PATH
    if not path.is_file():
        print(f"No database at {path}", file=sys.stderr)
        return 1

    try:
        if args.command == "status":
            print(f"{path.name}: schema version {current_version(path)} (latest {LATEST_VERSION})")
            return 0
        result = (upgrade if args.command == "upgrade" else downgrade)(path)
    except MigrationError as exc:
        print(exc, file=sys.stderr)
        return 1

    print(f"{path.name}: version {result.from_version} -> {result.to_version}")
    if result.backup:
        print(f"Backup: {result.backup}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
