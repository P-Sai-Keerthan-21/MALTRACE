"""Versioned, reversible database migrations, recorded in PRAGMA user_version.

Functions take paths and import no application settings, so they can run against
any database file (tests, the command line, the server's startup).
"""
import logging
import sqlite3
import uuid
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, Optional

from . import m001_unified

log = logging.getLogger("ps02.migrations")

LATEST_VERSION = m001_unified.VERSION
_ORIGINAL_TABLES = ("users", "investigations", "investigation_strings")


class MigrationError(RuntimeError):
    """A migration could not be applied. The database was left as it was."""


@dataclass(frozen=True)
class Result:
    from_version: int
    to_version: int
    backup: Optional[Path] = None


def _connect(db_path: Path) -> sqlite3.Connection:
    # isolation_level=None: transactions are opened and closed explicitly below
    conn = sqlite3.connect(db_path, timeout=30.0, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _version(conn: sqlite3.Connection) -> int:
    return conn.execute("PRAGMA user_version").fetchone()[0]


def _statements(script: str) -> Iterator[str]:
    """Split a script into statements. (executescript() would commit the open transaction.)"""
    buffer = ""
    for line in script.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            yield buffer
            buffer = ""
    if buffer.strip():
        yield buffer


def _run(conn: sqlite3.Connection, script: str) -> None:
    for statement in _statements(script):
        conn.execute(statement)


def _original_row_counts(conn: sqlite3.Connection) -> list:
    return [conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in _ORIGINAL_TABLES]


def _backup(db_path: Path, backup_dir: Path, version: int) -> Path:
    """Copy the database with SQLite's backup API, which is safe with a WAL file present."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = backup_dir / f"{db_path.stem}-v{version}-{stamp}-{uuid.uuid4().hex[:6]}.db"
    try:
        backup_dir.mkdir(parents=True, exist_ok=True)
        with closing(_connect(db_path)) as source, closing(sqlite3.connect(target)) as copy:
            source.backup(copy)
    except (OSError, sqlite3.Error) as exc:
        if target.is_file():
            target.unlink()
        raise MigrationError(f"Could not back up the database before migrating: {exc}") from exc
    log.info("Database backed up to %s", target.name)
    return target


def current_version(db_path: Path) -> int:
    with closing(_connect(Path(db_path))) as conn:
        return _version(conn)


def upgrade(db_path: Path, backup_dir: Optional[Path] = None) -> Result:
    """Bring the database to LATEST_VERSION in one transaction, backing it up first if it holds data."""
    db_path = Path(db_path)
    backup_dir = Path(backup_dir) if backup_dir else db_path.parent / "backups"
    with closing(_connect(db_path)) as conn:
        version = _version(conn)
        if version == LATEST_VERSION:
            return Result(version, version)
        try:
            conn.execute("BEGIN IMMEDIATE")      # holds off other writers, including another upgrade
            version = _version(conn)
            if version > LATEST_VERSION:
                raise MigrationError(
                    f"Database schema version {version} is newer than this application ({LATEST_VERSION})."
                )
            if version == LATEST_VERSION:
                conn.execute("ROLLBACK")
                return Result(version, version)

            has_data = any(conn.execute(f"SELECT EXISTS(SELECT 1 FROM {t})").fetchone()[0]
                           for t in ("users", "investigations"))
            backup = _backup(db_path, backup_dir, version) if has_data else None

            before = _original_row_counts(conn)
            _run(conn, m001_unified.UPGRADE)
            _run(conn, m001_unified.BACKFILL)
            for table in m001_unified.NEW_TABLES:
                if conn.execute(f"PRAGMA foreign_key_check({table})").fetchall():
                    raise MigrationError(f"Foreign key check failed for {table}.")
            if _original_row_counts(conn) != before:
                raise MigrationError("Row counts of the original tables changed.")
            conn.execute(f"PRAGMA user_version = {LATEST_VERSION}")
            conn.execute("COMMIT")
        except Exception as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if isinstance(exc, sqlite3.Error):
                raise MigrationError(f"Database upgrade failed and was rolled back: {exc}") from exc
            raise
    log.info("Database upgraded from version %d to %d", version, LATEST_VERSION)
    return Result(version, LATEST_VERSION, backup)


def downgrade(db_path: Path, backup_dir: Optional[Path] = None) -> Result:
    """Return to the original schema. Data held only in the new tables survives only in the backup."""
    db_path = Path(db_path)
    backup_dir = Path(backup_dir) if backup_dir else db_path.parent / "backups"
    with closing(_connect(db_path)) as conn:
        version = _version(conn)
        if version == 0:
            return Result(0, 0)
        try:
            conn.execute("BEGIN IMMEDIATE")
            version = _version(conn)
            if version != m001_unified.VERSION:
                raise MigrationError(f"Cannot downgrade from schema version {version}.")
            backup = _backup(db_path, backup_dir, version)
            _run(conn, m001_unified.DOWNGRADE)
            conn.execute("COMMIT")
        except Exception as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            if isinstance(exc, sqlite3.Error):
                raise MigrationError(f"Database downgrade failed and was rolled back: {exc}") from exc
            raise
    log.info("Database downgraded from version %d to 0", version)
    return Result(version, 0, backup)


def catch_up(db_path: Path) -> int:
    """Link investigations that have no job yet (written by older code). Returns how many were linked."""
    with closing(_connect(Path(db_path))) as conn:
        if _version(conn) != LATEST_VERSION:
            return 0
        try:
            conn.execute("BEGIN IMMEDIATE")
            before = conn.execute("SELECT COUNT(*) FROM analysis_jobs").fetchone()[0]
            _run(conn, m001_unified.BACKFILL)
            added = conn.execute("SELECT COUNT(*) FROM analysis_jobs").fetchone()[0] - before
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise MigrationError(f"Linking older investigations failed: {exc}") from exc
    if added:
        log.info("Linked %d investigations to evidence and job records", added)
    return added
