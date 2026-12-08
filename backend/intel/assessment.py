"""What the stored results say about one case.

The case verdict is the highest verdict among its results, shown with the findings that
produced it and with what ran, failed or was not run. There is deliberately no combined
score: the modules' signals are not comparable.
"""
from typing import Any, Dict, List

from .. import analyzers, jobs, modules, store
from ..analyzers.result import SEVERITIES, VERDICTS
from ..database import db_session

_FINISHED = ("success", "partial")
_REASONS_FROM = VERDICTS.index("informational")         # lower verdicts need no explanation
_FINDINGS_PER_REASON = 20


def _highest(values, order):
    return max((value for value in values if value in order), key=order.index, default=None)


def coverage(case_id: str) -> List[Dict[str, Any]]:
    """One row for each module that applies to, or was run on, each submission of the case.

    ``job_id`` is the latest run; ``result_job_id`` the latest run that produced a result,
    which is the one the assessment and reports use.
    """
    with db_session() as conn:
        submissions = store.list_submissions(conn, "case_id", case_id)
    runs: Dict[tuple, list] = {}
    for job in jobs.list_jobs(case_id=case_id)[1]:          # newest first
        runs.setdefault((job["submission_id"], job["module"]), []).append(job)

    rows = []
    for submission in reversed(submissions):
        applicable = {analyzers.AUTOMATIC_MODULE[submission["kind"]]}
        if submission["kind"] == "file":
            applicable.add("dynamic")
        applicable.update(module for found, module in runs if found == submission["id"])
        for module in analyzers.MODULES:
            if module not in applicable:
                continue
            attempts = runs.get((submission["id"], module), [])
            latest = attempts[0] if attempts else None
            counted = next((job for job in attempts if job["status"] in _FINISHED), None)
            note = latest["error"] if latest else modules.availability(module)[1] or None
            rows.append({
                "submission_id": submission["id"], "file_name": submission["file_name"],
                "kind": submission["kind"], "module": module,
                "status": latest["status"] if latest else "not_run",
                "job_id": latest["id"] if latest else None,
                "result_job_id": counted["id"] if counted else None,
                "verdict": counted["verdict"] if counted else None,
                "highest_severity": counted["highest_severity"] if counted else None,
                "note": note,
            })
    return rows


def assess(case_id: str) -> Dict[str, Any]:
    rows = coverage(case_id)
    counted = {row["result_job_id"]: row for row in rows if row["result_job_id"]}
    verdict = _highest((row["verdict"] for row in counted.values()), VERDICTS) or "not_assessed"
    with db_session() as conn:
        rules = store.yara_rules_by_job(conn, list(counted))
        mapped = store.list_attack_mappings(conn, list(counted))

    reasons = []
    if VERDICTS.index(verdict) >= _REASONS_FROM:
        for job_id, row in counted.items():
            if row["verdict"] != verdict:
                continue
            findings = sorted(jobs.get_result(job_id)["findings"],
                              key=lambda f: -SEVERITIES.index(f["severity"]))
            reasons.append({
                "job_id": job_id, "module": row["module"], "file_name": row["file_name"],
                "verdict": verdict, "highest_severity": row["highest_severity"],
                "findings": [{key: f[key] for key in ("key", "severity", "title")}
                             for f in findings[:_FINDINGS_PER_REASON]],
                "yara_rules": rules.get(job_id, []),
            })

    return {
        "verdict": verdict,
        "highest_severity": _highest((row["highest_severity"] for row in counted.values()), SEVERITIES),
        "reasons": reasons,
        "coverage": rows,
        "techniques": [{**item, "module": counted[item["job_id"]]["module"],
                        "file_name": counted[item["job_id"]]["file_name"]} for item in mapped],
    }
