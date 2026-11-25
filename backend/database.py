import sqlite3
import json
from contextlib import contextmanager
from typing import Dict, Any, List, Optional, Iterator
from datetime import datetime, timezone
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

    logger.info("Database initialized (SQLite WAL mode enabled)")


def save_investigation(record: Dict[str, Any]) -> str:
    """Persist or update an investigation record safely within a transaction."""
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO investigations (
                id, filename, sha256, sha1, md5, file_size, file_type,
                verdict, highest_severity, yara_match_count, iocs_count,
                status, duration_ms, created_at, report_json,
                submitted_by, quarantine_path, error_message
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            record["id"],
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
            json.dumps(record["report"]) if isinstance(record["report"], dict) else record["report"],
            record.get("submitted_by"),
            record.get("quarantine_path"),
            record.get("error_message"),
        ))
        return record["id"]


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
        res["report"] = json.loads(res["report_json"])
        del res["report_json"]
        return res


def delete_investigation(investigation_id: str) -> bool:
    with db_session() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
        return cursor.rowcount > 0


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

        return {
            "total_samples": total_samples,
            "malicious_samples": malicious_samples,
            "clean_samples": clean_samples,
            "pending_investigations": 0,
            "type_breakdown": type_breakdown,
            "recent_investigations": recent_investigations,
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
