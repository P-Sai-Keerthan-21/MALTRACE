"""Queries for the unified tables (docs/UNIFIED_DATABASE_SCHEMA.md).

Functions that take ``conn`` are meant to share the caller's transaction.
"""
import json
import sqlite3
import uuid
from typing import Any, Dict, List, Optional, Tuple

from .analyzers import result as module_result
from .intel import attack_map
from .database import utc_now_iso


def new_id() -> str:
    return uuid.uuid4().hex


# ------------------------------------------------------------------------- cases

def create_case(conn: sqlite3.Connection, title: str, description: Optional[str], user: Dict[str, Any]) -> str:
    case_id = new_id()
    conn.execute(
        "INSERT INTO cases (id, title, description, created_by, created_by_name, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (case_id, title, description, user["id"], user["username"], utc_now_iso()),
    )
    return case_id


def case_exists(conn: sqlite3.Connection, case_id: str) -> bool:
    return conn.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone() is not None


_CASE_SELECT = (
    "SELECT c.id, c.title, c.description, c.created_by_name AS created_by, c.created_at, "
    "(SELECT COUNT(*) FROM evidence_submissions s WHERE s.case_id = c.id) AS submission_count "
    "FROM cases c "
)


def _page(conn: sqlite3.Connection, select: str, table: str, order: str, limit: int, offset: int,
          where: str = "", params: Tuple[Any, ...] = ()) -> Tuple[int, List[Dict[str, Any]]]:
    """One page of ``select`` and the total number of rows matching ``where``."""
    total = conn.execute(f"SELECT COUNT(*) FROM {table} {where}", params).fetchone()[0]
    rows = conn.execute(f"{select} {where} ORDER BY {order} LIMIT ? OFFSET ?", (*params, limit, offset))
    return total, [dict(row) for row in rows]


def list_cases(conn: sqlite3.Connection, limit: int, offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    return _page(conn, _CASE_SELECT, "cases c", "c.created_at DESC, c.id", limit, offset)


def get_case(conn: sqlite3.Connection, case_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(_CASE_SELECT + "WHERE c.id = ?", (case_id,)).fetchone()
    return dict(row) if row else None


def delete_case(conn: sqlite3.Connection, case_id: str) -> bool:
    """Submissions and their results stay; they just no longer belong to a case."""
    return conn.execute("DELETE FROM cases WHERE id = ?", (case_id,)).rowcount > 0


# ---------------------------------------------------------------------- evidence

_EVIDENCE_UPSERT = """
INSERT INTO evidence_files (id, sha256, size_bytes, stored_path, first_seen_at)
VALUES (:id, :sha256, :size, :path, :now)
ON CONFLICT (sha256) DO UPDATE SET
    stored_path = COALESCE(excluded.stored_path, evidence_files.stored_path),
    purged_at = CASE WHEN excluded.stored_path IS NULL THEN evidence_files.purged_at END,
    purged_by_name = CASE WHEN excluded.stored_path IS NULL THEN evidence_files.purged_by_name END
RETURNING id
"""


def upsert_evidence(conn: sqlite3.Connection, sha256: str, sha1: Optional[str], md5: Optional[str],
                    size: int, stored_path: Optional[str]) -> Tuple[str, bool]:
    """Record a file by content. Returns (evidence id, whether it was already known)."""
    candidate = new_id()
    row = conn.execute(_EVIDENCE_UPSERT, {
        "id": candidate, "sha256": sha256, "size": size, "path": stored_path, "now": utc_now_iso()}).fetchall()[0]
    conn.execute("UPDATE evidence_files SET sha1 = COALESCE(sha1, ?), md5 = COALESCE(md5, ?) WHERE id = ?",
                 (sha1, md5, row[0]))
    return row[0], row[0] != candidate


def clear_purge_mark(conn: sqlite3.Connection, evidence_id: str) -> None:
    """For content that is held again after a purge."""
    conn.execute("UPDATE evidence_files SET purged_at = NULL, purged_by_name = NULL WHERE id = ?", (evidence_id,))


def add_submission(conn: sqlite3.Connection, evidence_id: str, case_id: Optional[str], name: str, kind: str,
                   user: Dict[str, Any], submission_id: Optional[str] = None) -> str:
    submission_id = submission_id or new_id()
    conn.execute(
        "INSERT INTO evidence_submissions (id, evidence_id, case_id, original_name, kind, submitted_by, "
        "submitted_by_name, submitted_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (submission_id, evidence_id, case_id, name, kind, user.get("id"), user.get("username"), utc_now_iso()),
    )
    return submission_id


def list_submissions(conn: sqlite3.Connection, column: str, value: str) -> List[Dict[str, Any]]:
    """Submissions of one case (``column="case_id"``) or one file (``"evidence_id"``), newest first."""
    column = {"case_id": "s.case_id", "evidence_id": "s.evidence_id"}[column]
    rows = conn.execute(
        "SELECT s.id, s.evidence_id, s.case_id, s.original_name AS file_name, s.kind, "
        "s.submitted_by_name AS submitted_by, s.submitted_at, e.sha256, e.size_bytes "
        "FROM evidence_submissions s JOIN evidence_files e ON e.id = s.evidence_id "
        f"WHERE {column} = ? ORDER BY s.submitted_at DESC, s.id", (value,),
    )
    return [dict(row) for row in rows]


_EVIDENCE_LIST = (
    "SELECT e.*, "
    "(SELECT COUNT(*) FROM evidence_submissions s WHERE s.evidence_id = e.id) AS submission_count, "
    "(SELECT s.original_name FROM evidence_submissions s WHERE s.evidence_id = e.id "
    " ORDER BY s.submitted_at DESC LIMIT 1) AS file_name, "
    "(SELECT s.kind FROM evidence_submissions s WHERE s.evidence_id = e.id "
    " ORDER BY s.submitted_at DESC LIMIT 1) AS kind "
    "FROM evidence_files e"
)


def list_evidence(conn: sqlite3.Connection, limit: int, offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    return _page(conn, _EVIDENCE_LIST, "evidence_files e", "e.first_seen_at DESC, e.id", limit, offset)


def get_evidence_row(conn: sqlite3.Connection, evidence_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT * FROM evidence_files WHERE id = ?", (evidence_id,)).fetchone()
    return dict(row) if row else None


def has_active_jobs(conn: sqlite3.Connection, evidence_id: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM analysis_jobs j JOIN evidence_submissions s ON s.id = j.submission_id "
        "WHERE s.evidence_id = ? AND j.status IN ('queued', 'running') LIMIT 1", (evidence_id,),
    ).fetchone() is not None


def quarantine_refs(conn: sqlite3.Connection, sha256: str) -> List[str]:
    """Quarantine copies written by the original upload route for this content."""
    rows = conn.execute(
        "SELECT DISTINCT quarantine_path FROM investigations WHERE lower(sha256) = ? AND quarantine_path IS NOT NULL",
        (sha256,),
    ).fetchall()
    return [r[0] for r in rows]


def mark_purged(conn: sqlite3.Connection, evidence_id: str, by_name: str) -> None:
    conn.execute("UPDATE evidence_files SET stored_path = NULL, purged_at = ?, purged_by_name = ? WHERE id = ?",
                 (utc_now_iso(), by_name, evidence_id))


def forget_quarantine_copies(conn: sqlite3.Connection, sha256: str) -> None:
    conn.execute("UPDATE investigations SET quarantine_path = NULL WHERE lower(sha256) = ?", (sha256,))


# -------------------------------------------------------------------------- jobs

def create_job(conn: sqlite3.Connection, submission_id: str, module: str, user: Dict[str, Any],
               options: Optional[Dict[str, Any]] = None, status: str = "queued",
               job_id: Optional[str] = None) -> str:
    """Raises sqlite3.IntegrityError if this module is already queued or running for the submission."""
    job_id = job_id or new_id()
    conn.execute(
        "INSERT INTO analysis_jobs (id, submission_id, module, status, requested_by, requested_by_name, "
        "options_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (job_id, submission_id, module, status, user.get("id"), user.get("username"),
         json.dumps(options) if options else None, utc_now_iso()),
    )
    return job_id


_CLAIM_TEMPLATE = """
UPDATE analysis_jobs SET status = 'running', started_at = :now, stage = 'starting'
WHERE id = (SELECT id FROM analysis_jobs
            WHERE status = 'queued' AND {modules}
            ORDER BY created_at, id LIMIT 1)
  AND status = 'queued'
RETURNING id
"""
_CLAIM = _CLAIM_TEMPLATE.format(modules="module IN ('static', 'network', 'disk')")
_CLAIM_SANDBOX = _CLAIM_TEMPLATE.format(modules="module = 'dynamic'")

_JOB_SELECT = (
    "SELECT j.*, s.evidence_id, s.case_id, s.original_name, s.kind, e.sha256, e.size_bytes, "
    "o.verdict, o.highest_severity "
    "FROM analysis_jobs j "
    "JOIN evidence_submissions s ON s.id = j.submission_id "
    "JOIN evidence_files e ON e.id = s.evidence_id "
    "LEFT JOIN job_outcomes o ON o.job_id = j.id "
)
_JOB_FILTERS = {
    "status": "j.status", "module": "j.module", "submission_id": "j.submission_id",
    "case_id": "s.case_id", "evidence_id": "s.evidence_id",
}


def list_job_rows(conn: sqlite3.Connection, filters: Dict[str, Optional[str]], limit: int = -1,
                  offset: int = 0) -> Tuple[int, List[Dict[str, Any]]]:
    """Newest jobs first. Filters that are None are ignored; ``limit=-1`` returns all."""
    chosen = {_JOB_FILTERS[name]: value for name, value in filters.items() if value is not None}
    where = "WHERE " + " AND ".join(f"{column} = ?" for column in chosen) if chosen else ""
    params = tuple(chosen.values())
    total = conn.execute(
        f"SELECT COUNT(*) FROM analysis_jobs j JOIN evidence_submissions s ON s.id = j.submission_id {where}",
        params).fetchone()[0]
    rows = conn.execute(f"{_JOB_SELECT} {where} ORDER BY j.created_at DESC, j.id LIMIT ? OFFSET ?",
                        (*params, limit, offset))
    return total, [dict(row) for row in rows]


def claim_job(conn: sqlite3.Connection) -> Optional[str]:
    rows = conn.execute(_CLAIM, {"now": utc_now_iso()}).fetchall()
    return rows[0][0] if rows else None


def claim_sandbox_job(conn: sqlite3.Connection) -> Optional[str]:
    """Sandbox jobs are taken by the sandbox poller, never by the local workers."""
    rows = conn.execute(_CLAIM_SANDBOX, {"now": utc_now_iso()}).fetchall()
    return rows[0][0] if rows else None


def list_submitted_sandbox_jobs(conn: sqlite3.Connection) -> List[str]:
    return [row[0] for row in conn.execute(
        "SELECT id FROM analysis_jobs WHERE status = 'running' AND module = 'dynamic' "
        "AND external_ref IS NOT NULL ORDER BY started_at, id")]


def set_external_ref(conn: sqlite3.Connection, job_id: str, reference: str) -> None:
    conn.execute("UPDATE analysis_jobs SET external_ref = ? WHERE id = ?", (reference, job_id))


def get_submission(conn: sqlite3.Connection, submission_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(
        "SELECT s.*, e.sha256, e.size_bytes FROM evidence_submissions s "
        "JOIN evidence_files e ON e.id = s.evidence_id WHERE s.id = ?", (submission_id,),
    ).fetchone()
    return dict(row) if row else None


def get_job_row(conn: sqlite3.Connection, job_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(_JOB_SELECT + "WHERE j.id = ?", (job_id,)).fetchone()
    return dict(row) if row else None


def set_stage(conn: sqlite3.Connection, job_id: str, stage: str) -> None:
    conn.execute("UPDATE analysis_jobs SET stage = ? WHERE id = ? AND status = 'running'", (stage, job_id))


def finish_job(conn: sqlite3.Connection, job_id: str, status: str, error: Optional[str] = None,
               investigation_id: Optional[str] = None) -> None:
    conn.execute(
        "UPDATE analysis_jobs SET status = ?, stage = NULL, error_message = ?, finished_at = ?, "
        "investigation_id = COALESCE(?, investigation_id) WHERE id = ?",
        (status, error, utc_now_iso(), investigation_id, job_id),
    )


def fail_interrupted_jobs(conn: sqlite3.Connection, message: str) -> int:
    """Running local jobs, and sandbox jobs that never got a task ID, cannot be resumed."""
    return conn.execute(
        "UPDATE analysis_jobs SET status = 'failed', stage = NULL, error_message = ?, finished_at = ? "
        "WHERE status = 'running' AND (module <> 'dynamic' OR external_ref IS NULL)",
        (message, utc_now_iso()),
    ).rowcount


# ----------------------------------------------------------------------- results

def save_result(conn: sqlite3.Connection, job_id: str, result: Dict[str, Any]) -> None:
    conn.execute(
        "INSERT INTO analysis_results (job_id, schema_version, verdict, highest_severity, result_json, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (job_id, result["schema_version"], result["verdict"], result["highest_severity"], json.dumps(result),
         utc_now_iso()),
    )


def get_result_json(conn: sqlite3.Connection, job_id: str) -> Optional[str]:
    row = conn.execute("SELECT result_json FROM analysis_results WHERE job_id = ?", (job_id,)).fetchone()
    return row[0] if row else None


def write_findings(conn: sqlite3.Connection, job_id: str, result: Dict[str, Any]) -> None:
    """Record the indicators, YARA matches and ATT&CK mappings of a ModuleResult against its job."""
    now = utc_now_iso()
    for kind, value, severity, context in module_result.indicators(result):
        conn.execute("INSERT OR IGNORE INTO iocs (type, value, first_seen_at) VALUES (?, ?, ?)", (kind, value, now))
        conn.execute(
            "INSERT OR IGNORE INTO ioc_sightings (ioc_id, job_id, severity, context) "
            "SELECT id, ?, ?, ? FROM iocs WHERE type = ? AND value = ?",
            (job_id, severity, context, kind, value),
        )
    for match in result.get("yara_matches", []):
        if not isinstance(match, dict) or not match.get("rule"):
            continue
        conn.execute(
            "INSERT OR IGNORE INTO yara_matches (job_id, rule, namespace, severity, category, description, target) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (job_id, match["rule"], match.get("namespace"), match.get("severity"), match.get("category"),
             match.get("description"), match.get("target") or "file"),
        )
    for mapping in attack_map.mappings(result):
        _add_mapping(conn, job_id, mapping)


# ------------------------------------------------------------------------ ATT&CK

def _add_mapping(conn: sqlite3.Connection, job_id: str, mapping: Tuple[str, ...]) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO mitre_mappings (job_id, technique_id, technique_name, tactic, basis, evidence_key, "
        "detail) VALUES (?, ?, ?, ?, ?, ?, ?)", (job_id, *mapping))


def _marks(values) -> str:
    return ", ".join("?" * len(values))


def refresh_attack_mappings(conn: sqlite3.Connection) -> None:
    """Derive every mapping again from what is stored, so older results follow the current table."""
    conn.execute("DELETE FROM mitre_mappings")
    rules, keys = list(attack_map.YARA_RULES), list(attack_map.FINDINGS)
    matches = conn.execute(
        "SELECT y.job_id, y.rule, y.description FROM yara_matches y JOIN analysis_jobs j ON j.id = y.job_id "
        f"WHERE j.module IN ('static', 'disk') AND y.rule IN ({_marks(rules)})", rules).fetchall()
    for job_id, rule, description in matches:
        _add_mapping(conn, job_id, attack_map.row(attack_map.YARA_RULES[rule], "capability", rule, description))
    findings = conn.execute(
        "SELECT r.job_id, json_extract(f.value, '$.key'), json_extract(f.value, '$.title') "
        "FROM analysis_results r, json_each(r.result_json, '$.findings') f "
        f"WHERE f.type = 'object' AND json_extract(f.value, '$.key') IN ({_marks(keys)})", keys).fetchall()
    for job_id, key, title in findings:
        _add_mapping(conn, job_id, attack_map.row(attack_map.FINDINGS[key], "observed", key, title))


def list_attack_mappings(conn: sqlite3.Connection, job_ids: List[str]) -> List[Dict[str, Any]]:
    return [dict(row) for row in conn.execute(
        "SELECT job_id, technique_id, technique_name, tactic, basis, evidence_key, detail FROM mitre_mappings "
        "WHERE job_id IN (SELECT value FROM json_each(?)) ORDER BY technique_id, job_id, evidence_key",
        (json.dumps(job_ids),))]


def yara_rules_by_job(conn: sqlite3.Connection, job_ids: List[str]) -> Dict[str, List[str]]:
    found: Dict[str, List[str]] = {}
    for job_id, rule in conn.execute(
            "SELECT DISTINCT job_id, rule FROM yara_matches "
            "WHERE job_id IN (SELECT value FROM json_each(?)) ORDER BY rule", (json.dumps(job_ids),)):
        found.setdefault(job_id, []).append(rule)
    return found


# -------------------------------------------------------------------- indicators

# A severity as a number, so that the highest one of several sightings can be taken
_SEVERITY_RANK = "CASE s.severity " + " ".join(
    f"WHEN '{name}' THEN {rank}" for rank, name in enumerate(module_result.SEVERITIES)) + " ELSE 0 END"
_SIGHTED = ("FROM ioc_sightings s JOIN analysis_jobs j ON j.id = s.job_id "
            "JOIN evidence_submissions b ON b.id = j.submission_id ")


def list_iocs(conn: sqlite3.Connection, kind: Optional[str], text: Optional[str], case_id: Optional[str],
              limit: int, offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    """Newest first. ``text`` is searched for as written, ignoring case."""
    clauses, params = [], []
    if kind:
        clauses.append("i.type = ?")
        params.append(kind)
    if text:
        escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("i.value LIKE ? ESCAPE '\\'")
        params.append(f"%{escaped}%")
    if case_id:
        clauses.append(f"EXISTS (SELECT 1 {_SIGHTED} WHERE s.ioc_id = i.id AND b.case_id = ?)")
        params.append(case_id)
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    total = conn.execute(f"SELECT COUNT(*) FROM iocs i {where}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT i.id, i.type, i.value, i.first_seen_at FROM iocs i {where} "
        "ORDER BY i.first_seen_at DESC, i.id DESC LIMIT ? OFFSET ?", (*params, limit, offset))
    items = [dict(row) for row in rows]
    for item in items:
        counts = conn.execute(
            f"SELECT COUNT(*), COUNT(DISTINCT b.evidence_id), MAX({_SEVERITY_RANK}) {_SIGHTED} WHERE s.ioc_id = ?",
            (item["id"],)).fetchone()
        item.update(sighting_count=counts[0], evidence_count=counts[1],
                    highest_severity=module_result.SEVERITIES[counts[2] or 0])
    return total, items


def get_ioc(conn: sqlite3.Connection, ioc_id: int) -> Optional[Dict[str, Any]]:
    row = conn.execute("SELECT id, type, value, first_seen_at FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    return dict(row) if row else None


def stored_evidence_for(conn: sqlite3.Connection, ioc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evidence whose own SHA-256 is this indicator: a file one module found that is also stored."""
    if ioc["type"] != "sha256":
        return []
    rows = conn.execute(
        "SELECT e.id, e.first_seen_at, e.purged_at, "
        "(SELECT json_group_array(name) FROM (SELECT DISTINCT s.original_name AS name FROM evidence_submissions s "
        " WHERE s.evidence_id = e.id ORDER BY s.submitted_at)) AS names "
        "FROM evidence_files e WHERE e.sha256 = ?", (ioc["value"].lower(),)).fetchall()
    return [{"evidence_id": row[0], "first_seen_at": row[1], "purged_at": row[2], "file_names": json.loads(row[3])}
            for row in rows]


def list_sightings(conn: sqlite3.Connection, ioc_id: int, limit: int,
                   offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    total = conn.execute("SELECT COUNT(*) FROM ioc_sightings WHERE ioc_id = ?", (ioc_id,)).fetchone()[0]
    rows = conn.execute(
        "SELECT s.job_id, j.module, j.finished_at AS seen_at, b.id AS submission_id, b.case_id, b.evidence_id, "
        f"b.original_name AS file_name, e.sha256, s.severity, s.context {_SIGHTED}"
        "JOIN evidence_files e ON e.id = b.evidence_id WHERE s.ioc_id = ? ORDER BY s.id DESC LIMIT ? OFFSET ?",
        (ioc_id, limit, offset))
    return total, [dict(row) for row in rows]


# ------------------------------------------------------------------ disk listing

def write_disk_entries(conn: sqlite3.Connection, job_id: str, entries: Any) -> None:
    """Store a disk analyzer's file listing; anything that is not an entry is dropped."""
    def whole(value: Any) -> Optional[int]:
        return value if isinstance(value, int) and -2**63 <= value < 2**63 else None

    def text(value: Any) -> Optional[str]:
        return value if isinstance(value, str) else None

    rows = [
        (job_id, whole(item.get("partition_index")) or 0, item["path"], whole(item.get("inode")), item["type"],
         whole(item.get("size")), 1 if item.get("deleted") else 0, text(item.get("sha256")),
         item.get("severity") if item.get("severity") in module_result.SEVERITIES else None,
         json.dumps(item.get("details") or {}))
        for item in (entries if isinstance(entries, list) else [])
        if isinstance(item, dict) and isinstance(item.get("path"), str) and isinstance(item.get("type"), str)
    ]
    conn.executemany(
        "INSERT INTO disk_entries (job_id, partition_index, path, inode, entry_type, size_bytes, deleted, "
        "sha256, severity, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows,
    )


def list_disk_entries(conn: sqlite3.Connection, job_id: str, limit: int,
                      offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    total, rows = _page(
        conn, "SELECT partition_index, path, inode, entry_type AS type, size_bytes AS size, deleted, sha256, "
        "severity, details_json FROM disk_entries", "disk_entries", "id", limit, offset,
        "WHERE job_id = ?", (job_id,),
    )
    for row in rows:
        row["deleted"] = bool(row["deleted"])
        row["details"] = json.loads(row.pop("details_json") or "{}")
    return total, rows


# ----------------------------------------------------------------------- reports

def list_case_evidence(conn: sqlite3.Connection, case_id: str) -> List[Dict[str, Any]]:
    """The case's submissions with their file hashes, oldest first. Never server paths."""
    return [dict(row) for row in conn.execute(
        "SELECT s.id AS submission_id, s.original_name AS file_name, s.kind, e.sha256, e.sha1, e.md5, e.size_bytes, "
        "s.submitted_by_name AS submitted_by, s.submitted_at, e.purged_at "
        "FROM evidence_submissions s JOIN evidence_files e ON e.id = s.evidence_id "
        "WHERE s.case_id = ? ORDER BY s.submitted_at, s.id", (case_id,))]


def list_job_indicators(conn: sqlite3.Connection, job_ids: List[str]) -> List[Dict[str, Any]]:
    return [dict(row) for row in conn.execute(
        "SELECT s.job_id, i.type, i.value, s.severity, s.context FROM ioc_sightings s JOIN iocs i ON i.id = s.ioc_id "
        "WHERE s.job_id IN (SELECT value FROM json_each(?)) ORDER BY s.id", (json.dumps(job_ids),))]


def list_job_yara(conn: sqlite3.Connection, job_ids: List[str]) -> List[Dict[str, Any]]:
    return [dict(row) for row in conn.execute(
        "SELECT job_id, rule, namespace, severity, category, description, target FROM yara_matches "
        "WHERE job_id IN (SELECT value FROM json_each(?)) ORDER BY rule, target, id", (json.dumps(job_ids),))]


_REPORT_FIELDS = "id, case_id, title, verdict, content_sha256, created_by_name AS created_by, created_at"


def add_report(conn: sqlite3.Connection, report_id: str, case_id: str, title: str, verdict: str, content: str,
               sha256: str, user: Dict[str, Any], created_at: str) -> None:
    conn.execute(
        "INSERT INTO reports (id, case_id, title, verdict, content_json, content_sha256, created_by, "
        "created_by_name, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (report_id, case_id, title, verdict, content, sha256, user["id"], user["username"], created_at),
    )


def list_reports(conn: sqlite3.Connection, case_id: Optional[str], limit: int,
                 offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    where, params = ("WHERE case_id = ?", (case_id,)) if case_id else ("", ())
    return _page(conn, f"SELECT {_REPORT_FIELDS} FROM reports", "reports", "created_at DESC, rowid DESC", limit,
                 offset, where, params)


def get_report(conn: sqlite3.Connection, report_id: str) -> Optional[Dict[str, Any]]:
    row = conn.execute(f"SELECT {_REPORT_FIELDS}, content_json FROM reports WHERE id = ?", (report_id,)).fetchone()
    return dict(row) if row else None


# ------------------------------------------------------------------------- audit

def add_audit_event(conn: sqlite3.Connection, action: str, actor_id: Optional[str], actor_name: Optional[str],
                    outcome: str, object_type: Optional[str], object_id: Optional[str],
                    source_ip: Optional[str], details: Optional[Dict[str, Any]]) -> None:
    conn.execute(
        "INSERT INTO audit_events (occurred_at, actor_id, actor_name, action, object_type, object_id, outcome, "
        "source_ip, details_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (utc_now_iso(), actor_id, actor_name, action, object_type, object_id, outcome, source_ip,
         json.dumps(details) if details else None),
    )


def list_audit_events(conn: sqlite3.Connection, action: Optional[str], limit: int,
                      offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    where, params = ("WHERE action = ?", (action,)) if action else ("", ())
    total, rows = _page(conn, "SELECT * FROM audit_events", "audit_events", "id DESC", limit, offset, where, params)
    for row in rows:
        details = row.pop("details_json")
        row["details"] = json.loads(details) if details else None
    return total, rows
