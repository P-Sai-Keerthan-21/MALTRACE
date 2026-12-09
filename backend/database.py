import sqlite3
import json
from contextlib import contextmanager, nullcontext
from typing import Dict, Any, List, Optional, Iterator
from datetime import datetime, timezone
from . import migrations
from .analyzers.result import hide_report_paths
from .config import DATABASE_PATH
from .logging_config import logger


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def get_db_connection() -> sqlite3.Connection:
    """Create a configured SQLite connection with WAL mode and busy timeout."""
    conn = sqlite3.connect(DATABASE_PATH, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=30000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


@contextmanager
def db_session() -> Iterator[sqlite3.Connection]:
    """Context manager providing safe transaction handling and guaranteed cleanup."""
    conn = get_db_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _ensure_column(cursor: sqlite3.Cursor, table: str, column: str, definition: str) -> None:
    cursor.execute(f"PRAGMA table_info({table})")
    existing = {row["name"] for row in cursor.fetchall()}
    if column not in existing:
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def init_db() -> None:
    """Initialize SQLite schema, WAL mode, indexes, and non-destructive migrations."""
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS investigations (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                sha1 TEXT,
                md5 TEXT,
                file_size INTEGER,
                file_type TEXT,
                verdict TEXT,
                highest_severity TEXT,
                yara_match_count INTEGER DEFAULT 0,
                iocs_count INTEGER DEFAULT 0,
                status TEXT,
                duration_ms REAL,
                created_at TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
        """)
        # Non-destructive additive migrations for Phase 1
        _ensure_column(cursor, "investigations", "submitted_by", "TEXT")
        _ensure_column(cursor, "investigations", "quarantine_path", "TEXT")
        _ensure_column(cursor, "investigations", "error_message", "TEXT")

        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sha256 ON investigations(sha256)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_created_at ON investigations(created_at DESC)")

        # Users table for JWT Authentication & RBAC
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('analyst', 'admin')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)")

        # Normalized extracted strings table (PERF-03)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS investigation_strings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id TEXT NOT NULL,
                offset INTEGER,
                encoding TEXT NOT NULL,
                value TEXT NOT NULL,
                FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
            )
        """)
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_inv_strings_inv_id ON investigation_strings(investigation_id)"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_inv_strings_inv_enc ON investigation_strings(investigation_id, encoding)"
        )

    # Versioned schema (backs up first), then link investigations written by older code
    migrations.upgrade(DATABASE_PATH)
    migrations.catch_up(DATABASE_PATH)
    logger.info("Database initialized (SQLite WAL mode enabled)")


def _extract_normalized_strings(investigation_id: str, report: Any) -> tuple[Any, List[tuple]]:
    """
    Separate large ascii/utf16le string arrays from report_json into normalized
    rows for investigation_strings, keeping summary/IOCs/metadata intact.
    """
    if not isinstance(report, dict):
        return report, []

    strings_section = report.get("strings")
    if not isinstance(strings_section, dict):
        return report, []

    ascii_list = strings_section.get("ascii") or []
    utf16_list = strings_section.get("utf16le") or []
    rows: List[tuple] = []

    for item in ascii_list:
        if isinstance(item, dict) and "value" in item:
            rows.append((investigation_id, item.get("offset"), "ASCII", str(item["value"])))
        elif isinstance(item, str):
            rows.append((investigation_id, None, "ASCII", item))

    for item in utf16_list:
        if isinstance(item, dict) and "value" in item:
            rows.append((investigation_id, item.get("offset"), "UTF-16LE", str(item["value"])))
        elif isinstance(item, str):
            rows.append((investigation_id, None, "UTF-16LE", item))

    if not rows:
        return report, []

    # Compact copy for report_json storage (preserves original dict for caller)
    compact_strings = dict(strings_section)
    compact_strings["ascii"] = []
    compact_strings["utf16le"] = []
    compact_report = dict(report)
    compact_report["strings"] = compact_strings
    return compact_report, rows


def save_investigation(record: Dict[str, Any], conn: Optional[sqlite3.Connection] = None) -> str:
    """Persist or update an investigation record and normalized strings atomically.

    Pass ``conn`` to make this part of a larger transaction.
    """
    inv_id = record["id"]
    compact_report, string_rows = _extract_normalized_strings(inv_id, record["report"])
    report_payload = (
        json.dumps(compact_report) if isinstance(compact_report, dict) else compact_report
    )

    with (nullcontext(conn) if conn else db_session()) as conn:
        cursor = conn.cursor()
        # Upsert, not INSERT OR REPLACE: replacing deletes the row, which cascades to
        # the job, results and matches that reference this investigation.
        cursor.execute("""
            INSERT INTO investigations (
                id, filename, sha256, sha1, md5, file_size, file_type,
                verdict, highest_severity, yara_match_count, iocs_count,
                status, duration_ms, created_at, report_json,
                submitted_by, quarantine_path, error_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                filename = excluded.filename, sha256 = excluded.sha256, sha1 = excluded.sha1,
                md5 = excluded.md5, file_size = excluded.file_size, file_type = excluded.file_type,
                verdict = excluded.verdict, highest_severity = excluded.highest_severity,
                yara_match_count = excluded.yara_match_count, iocs_count = excluded.iocs_count,
                status = excluded.status, duration_ms = excluded.duration_ms,
                created_at = excluded.created_at, report_json = excluded.report_json,
                submitted_by = excluded.submitted_by, quarantine_path = excluded.quarantine_path,
                error_message = excluded.error_message
        """, (
            inv_id,
            record["filename"],
            record["sha256"],
            record.get("sha1"),
            record.get("md5"),
            record.get("file_size"),
            record.get("file_type"),
            record.get("verdict"),
            record.get("highest_severity"),
            record.get("yara_match_count", 0),
            record.get("iocs_count", 0),
            record.get("status"),
            record.get("duration_ms", 0.0),
            record.get("created_at") or utc_now_iso(),
            report_payload,
            record.get("submitted_by"),
            record.get("quarantine_path"),
            record.get("error_message"),
        ))
        cursor.execute("DELETE FROM investigation_strings WHERE investigation_id = ?", (inv_id,))
        if string_rows:
            cursor.executemany(
                "INSERT INTO investigation_strings (investigation_id, offset, encoding, value) VALUES (?, ?, ?, ?)",
                string_rows,
            )
        return inv_id


def get_investigations(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    verdict: Optional[str] = None,
    file_type: Optional[str] = None
) -> Dict[str, Any]:
    with db_session() as conn:
        cursor = conn.cursor()
        base_where = " FROM investigations WHERE 1=1"
        params: List[Any] = []

        if search and isinstance(search, str) and search.strip():
            search_param = f"%{search.strip()}%"
            base_where += " AND (filename LIKE ? OR sha256 LIKE ? OR id LIKE ?)"
            params.extend([search_param, search_param, search_param])

        if verdict and isinstance(verdict, str) and verdict.strip():
            base_where += " AND verdict = ?"
            params.append(verdict.strip())

        if file_type and isinstance(file_type, str) and file_type.strip():
            base_where += " AND file_type = ?"
            params.append(file_type.strip())

        cursor.execute(f"SELECT COUNT(*){base_where}", params)
        total_count = cursor.fetchone()[0]

        select_cols = (
            "SELECT id, filename, sha256, file_size, file_type, verdict, "
            "highest_severity, yara_match_count, iocs_count, status, duration_ms, "
            "created_at, submitted_by"
        )
        query = f"{select_cols}{base_where} ORDER BY created_at DESC LIMIT ? OFFSET ?"
        cursor.execute(query, params + [limit, offset])
        items = [dict(row) for row in cursor.fetchall()]

        return {
            "total": total_count,
            "items": items,
            "limit": limit,
            "offset": offset,
        }


def get_investigation_by_id(investigation_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,))
        row = cursor.fetchone()
        if not row:
            return None
        res = dict(row)
        # Records stored before messages were cleaned may still name server paths
        res["report"] = hide_report_paths(json.loads(res["report_json"]))
        del res["report_json"]
        return res


def delete_investigation(investigation_id: str) -> bool:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
        return cursor.rowcount > 0


def get_investigation_strings(
    investigation_id: str,
    limit: int = 100,
    offset: int = 0,
    search: Optional[str] = None,
    encoding: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """
    Retrieve paginated, filtered strings for an investigation from the normalized
    investigation_strings table, falling back to legacy report_json if needed.
    """
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT report_json FROM investigations WHERE id = ?", (investigation_id,))
        inv_row = cursor.fetchone()
        if not inv_row:
            return None

        cursor.execute(
            "SELECT COUNT(*) FROM investigation_strings WHERE investigation_id = ?",
            (investigation_id,),
        )
        normalized_count = cursor.fetchone()[0]

        enc_norm = None
        if encoding and encoding.strip().lower() not in ("", "all"):
            low = encoding.strip().lower()
            if low == "ascii":
                enc_norm = "ASCII"
            elif low in ("utf16", "utf-16", "utf16le", "utf-16le"):
                enc_norm = "UTF-16LE"

        if normalized_count > 0:
            where = " FROM investigation_strings WHERE investigation_id = ?"
            params: List[Any] = [investigation_id]

            if enc_norm:
                where += " AND encoding = ?"
                params.append(enc_norm)

            if search and isinstance(search, str) and search.strip():
                where += " AND value LIKE ?"
                params.append(f"%{search.strip()}%")

            cursor.execute(f"SELECT COUNT(*){where}", params)
            total = cursor.fetchone()[0]

            cursor.execute(
                f"SELECT offset, encoding, value{where} ORDER BY id ASC LIMIT ? OFFSET ?",
                params + [limit, offset],
            )
            items = [dict(r) for r in cursor.fetchall()]
            return {
                "total": total,
                "items": items,
                "limit": limit,
                "offset": offset,
                "source": "normalized",
            }

        # Legacy fallback for records created before Phase 2
        report = json.loads(inv_row["report_json"])
        strings_sec = report.get("strings") or {}
        combined: List[Dict[str, Any]] = []
        if not enc_norm or enc_norm == "ASCII":
            for s in strings_sec.get("ascii") or []:
                if isinstance(s, dict):
                    combined.append({"offset": s.get("offset"), "encoding": "ASCII", "value": s.get("value", "")})
        if not enc_norm or enc_norm == "UTF-16LE":
            for s in strings_sec.get("utf16le") or []:
                if isinstance(s, dict):
                    combined.append({"offset": s.get("offset"), "encoding": "UTF-16LE", "value": s.get("value", "")})

        if search and isinstance(search, str) and search.strip():
            needle = search.strip().lower()
            combined = [s for s in combined if needle in str(s.get("value", "")).lower()]

        total = len(combined)
        paged = combined[offset : offset + limit]
        return {
            "total": total,
            "items": paged,
            "limit": limit,
            "offset": offset,
            "source": "legacy_fallback",
        }


def hydrate_report_strings(investigation_id: str, report: Dict[str, Any]) -> Dict[str, Any]:
    """Re-attach normalized strings into a report dict for full JSON export."""
    if not isinstance(report, dict):
        return report
    strings_sec = report.get("strings")
    if not isinstance(strings_sec, dict):
        return report
    if (strings_sec.get("ascii") or []) or (strings_sec.get("utf16le") or []):
        return report

    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT offset, encoding, value FROM investigation_strings WHERE investigation_id = ? ORDER BY id ASC",
            (investigation_id,),
        )
        rows = cursor.fetchall()

    if not rows:
        return report

    ascii_items = []
    utf16_items = []
    for r in rows:
        entry = {"offset": r["offset"], "value": r["value"]}
        if r["encoding"] == "UTF-16LE":
            utf16_items.append(entry)
        else:
            ascii_items.append(entry)

    hydrated = dict(report)
    hydrated["strings"] = dict(strings_sec)
    hydrated["strings"]["ascii"] = ascii_items
    hydrated["strings"]["utf16le"] = utf16_items
    return hydrated


def get_stats() -> Dict[str, Any]:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM investigations")
        total_samples = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM investigations 
            WHERE verdict IN ('likely_malicious', 'suspicious') 
               OR highest_severity IN ('critical', 'high')
        """)
        malicious_samples = cursor.fetchone()[0]

        cursor.execute("""
            SELECT COUNT(*) FROM investigations 
            WHERE verdict IN ('no_detections', 'informational') 
               AND (highest_severity IS NULL OR highest_severity IN ('info', 'low', ''))
        """)
        clean_samples = cursor.fetchone()[0]

        cursor.execute("""
            SELECT file_type, COUNT(*) as count 
            FROM investigations 
            GROUP BY file_type 
            ORDER BY count DESC
        """)
        type_breakdown = {row["file_type"] or "unknown": row["count"] for row in cursor.fetchall()}

        cursor.execute("""
            SELECT id, filename, sha256, file_size, file_type, verdict, highest_severity, yara_match_count, created_at
            FROM investigations
            ORDER BY created_at DESC
            LIMIT 5
        """)
        recent_investigations = [dict(r) for r in cursor.fetchall()]

        jobs_by_module = {module: 0 for module in ("static", "network", "disk", "dynamic")}
        for module, count in conn.execute("SELECT module, COUNT(*) FROM analysis_jobs GROUP BY module"):
            jobs_by_module[module] = count
        active_jobs = conn.execute(
            "SELECT COUNT(*) FROM analysis_jobs WHERE status IN ('queued', 'running')").fetchone()[0]

        return {
            "total_samples": total_samples,
            "malicious_samples": malicious_samples,
            "clean_samples": clean_samples,
            "pending_investigations": 0,
            "type_breakdown": type_breakdown,
            "recent_investigations": recent_investigations,
            "jobs_by_module": jobs_by_module,
            "active_jobs": active_jobs,
        }


# --- User & RBAC Persistence ---

def count_users() -> int:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        return cursor.fetchone()[0]


def get_user_by_username(username: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        row = cursor.fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, role, is_active, created_at FROM users WHERE id = ?", (user_id,))
        row = cursor.fetchone()
        return dict(row) if row else None


def create_user(user_id: str, username: str, password_hash: str, role: str) -> Dict[str, Any]:
    created_at = utc_now_iso()
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO users (id, username, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (user_id, username, password_hash, role, created_at),
        )
    return {
        "id": user_id,
        "username": username,
        "role": role,
        "is_active": 1,
        "created_at": created_at,
    }


def list_users() -> List[Dict[str, Any]]:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, role, is_active, created_at FROM users ORDER BY created_at ASC")
        return [dict(row) for row in cursor.fetchall()]
