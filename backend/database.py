import sqlite3
import json
from typing import Dict, Any, List, Optional
from datetime import datetime
from .config import DATABASE_PATH


def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    try:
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
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_sha256 ON investigations(sha256)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_created_at ON investigations(created_at DESC)")
        conn.commit()
    finally:
        conn.close()


def save_investigation(record: Dict[str, Any]) -> str:
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO investigations (
                id, filename, sha256, sha1, md5, file_size, file_type,
                verdict, highest_severity, yara_match_count, iocs_count,
                status, duration_ms, created_at, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            record.get("created_at", datetime.utcnow().isoformat() + "Z"),
            json.dumps(record["report"]) if isinstance(record["report"], dict) else record["report"]
        ))
        conn.commit()
        return record["id"]
    finally:
        conn.close()


def get_investigations(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    verdict: Optional[str] = None,
    file_type: Optional[str] = None
) -> Dict[str, Any]:
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        query = "SELECT id, filename, sha256, file_size, file_type, verdict, highest_severity, yara_match_count, iocs_count, status, duration_ms, created_at FROM investigations WHERE 1=1"
        params: List[Any] = []

        if search and isinstance(search, str) and search.strip():
            search_param = f"%{search.strip()}%"
            query += " AND (filename LIKE ? OR sha256 LIKE ? OR id LIKE ?)"
            params.extend([search_param, search_param, search_param])

        if verdict and isinstance(verdict, str) and verdict.strip():
            query += " AND verdict = ?"
            params.append(verdict.strip())

        if file_type and isinstance(file_type, str) and file_type.strip():
            query += " AND file_type = ?"
            params.append(file_type.strip())

        count_query = query.replace("SELECT id, filename, sha256, file_size, file_type, verdict, highest_severity, yara_match_count, iocs_count, status, duration_ms, created_at", "SELECT COUNT(*)")
        cursor.execute(count_query, params)
        total_count = cursor.fetchone()[0]

        query += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        cursor.execute(query, params)
        rows = cursor.fetchall()
        items = [dict(row) for row in rows]

        return {
            "total": total_count,
            "items": items,
            "limit": limit,
            "offset": offset
        }
    finally:
        conn.close()


def get_investigation_by_id(investigation_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,))
        row = cursor.fetchone()
        if not row:
            return None
        res = dict(row)
        res["report"] = json.loads(res["report_json"])
        del res["report_json"]
        return res
    finally:
        conn.close()


def delete_investigation(investigation_id: str) -> bool:
    conn = get_db_connection()
    try:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM investigations WHERE id = ?", (investigation_id,))
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


def get_stats() -> Dict[str, Any]:
    conn = get_db_connection()
    try:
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
            "recent_investigations": recent_investigations
        }
    finally:
        conn.close()
