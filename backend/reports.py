"""Reports: a stored snapshot of a case. JSON is the canonical form; HTML is rendered from it."""
import hashlib
import json
import sqlite3
from typing import Any, Dict, List, Optional

from . import jobs, store
from .analyzers.result import SEVERITIES
from .database import db_session, utc_now_iso
from .errors import NotFound
from .intel import assessment

REPORT_VERSION = "1.0"
LIMITS = {"findings": 2000, "indicators": 10000, "yara_matches": 5000, "attack_techniques": 2000}
_LABELS = {"findings": "findings", "indicators": "indicators", "yara_matches": "YARA matches",
           "attack_techniques": "ATT&CK mappings"}
_NOTES_PER_JOB = 50

LIMITATIONS = ["A result with no detections does not show that the evidence is harmless."]
# The static engine's report carries no limitations of its own
STATIC_LIMITATIONS = [
    "Static analysis reads a file without running it: packed or encrypted content, and behaviour that only "
    "appears when it runs, can be missed.",
    "A YARA match shows that a pattern is present, not what the file does.",
]


def _rank(item: Dict[str, Any]) -> int:
    return -SEVERITIES.index(item["severity"]) if item.get("severity") in SEVERITIES else 1


def _error(item: Any) -> str:
    """The static engine's errors are objects whose message can quote a server path: leave it out."""
    return f"{item.get('stage')}: {item.get('error_type')}" if isinstance(item, dict) else str(item)


def _indicators(rows: List[Dict[str, Any]], files: Dict[str, str]) -> List[Dict[str, Any]]:
    """One entry per indicator, with its highest severity and every file it was seen in."""
    found: Dict[tuple, Dict[str, Any]] = {}
    for row in rows:
        entry = found.setdefault((row["type"], row["value"]), {
            "type": row["type"], "value": row["value"], "severity": row["severity"], "context": row["context"],
            "files": {}})
        if _rank(row) < _rank(entry):
            entry.update(severity=row["severity"], context=row["context"])
        entry["files"][files[row["job_id"]]] = None
    ordered = sorted(found.values(), key=lambda e: (_rank(e), e["type"], e["value"]))
    return [{**entry, "files": list(entry["files"])} for entry in ordered]


def _content(case: Dict[str, Any], title: str, user: Dict[str, Any], created_at: str) -> Dict[str, Any]:
    state = assessment.assess(case["id"])
    counted = {row["result_job_id"]: row for row in state["coverage"] if row["result_job_id"]}
    files = {job_id: row["file_name"] for job_id, row in counted.items()}

    findings, notes, limitations = [], [], dict.fromkeys(LIMITATIONS)
    for job_id, row in counted.items():
        result = jobs.get_result(job_id)
        source = {"module": row["module"], "file_name": row["file_name"]}
        findings += [{**source, **{key: f.get(key) for key in ("key", "severity", "title", "detail")}}
                     for f in result["findings"]]
        warnings = [str(w) for w in result["warnings"][:_NOTES_PER_JOB]]
        errors = [_error(e) for e in result["errors"][:_NOTES_PER_JOB]]
        if warnings or errors:
            notes.append({**source, "warnings": warnings, "errors": errors})
        stated = result["details"].get("limitations") or (STATIC_LIMITATIONS if row["module"] == "static" else [])
        limitations.update(dict.fromkeys(str(item) for item in stated))

    with db_session() as conn:
        evidence = store.list_case_evidence(conn, case["id"])
        indicators = store.list_job_indicators(conn, list(counted))
        matches = store.list_job_yara(conn, list(counted))

    lists = {
        "findings": sorted(findings, key=_rank),
        "indicators": _indicators(indicators, files),
        "yara_matches": sorted(({**m, "module": counted[m["job_id"]]["module"], "file_name": files[m["job_id"]]}
                                for m in matches), key=_rank),
        "attack_techniques": state["techniques"],
    }
    truncated = [f"Only {LIMITS[name]} of {len(items)} {_LABELS[name]} are included."
                 for name, items in lists.items() if len(items) > LIMITS[name]]

    return {
        "report_version": REPORT_VERSION, "title": title, "generated_at": created_at,
        "generated_by": user["username"],
        "case": {key: case[key] for key in ("id", "title", "description", "created_by", "created_at")},
        "assessment": {key: state[key] for key in ("verdict", "highest_severity", "reasons")},
        "coverage": state["coverage"],
        "evidence": evidence,
        **{name: items[:LIMITS[name]] for name, items in lists.items()},
        "analysis_notes": notes,
        "limitations": list(limitations),
        "truncated": truncated,
    }


def generate(case_id: str, title: Optional[str], user: Dict[str, Any]) -> Dict[str, Any]:
    with db_session() as conn:
        case = store.get_case(conn, case_id)
    if not case:
        raise NotFound("Case not found.")
    created_at, title = utc_now_iso(), title or case["title"]
    content = _content(case, title, user, created_at)
    text = json.dumps(content, indent=2)
    report_id = store.new_id()
    try:
        with db_session() as conn:
            store.add_report(conn, report_id, case_id, title, content["assessment"]["verdict"], text,
                             hashlib.sha256(text.encode()).hexdigest(), user, created_at)
    except sqlite3.IntegrityError:                  # the case was deleted while the report was built
        raise NotFound("Case not found.") from None
    return metadata(report_id)


def stored(report_id: str) -> Dict[str, Any]:
    """One report row, its content still the exact JSON text that was hashed."""
    with db_session() as conn:
        row = store.get_report(conn, report_id)
    if not row:
        raise NotFound("Report not found.")
    return row


def metadata(report_id: str) -> Dict[str, Any]:
    row = stored(report_id)
    row.pop("content_json")
    return row


def read(report_id: str) -> Dict[str, Any]:
    row = stored(report_id)
    return {**row, "content": json.loads(row.pop("content_json"))}
