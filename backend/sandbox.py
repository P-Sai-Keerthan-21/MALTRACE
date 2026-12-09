"""Dynamic analysis jobs: send the file to the CAPE sandbox, follow its tasks and import the reports.

Nothing is executed on this machine. One thread calls ``step`` again and again. A file is
sent at most once: a job whose submission failed or was interrupted is failed, never resent.
"""
import json
import ssl
from datetime import datetime, timezone
from typing import Any, Dict, List

from . import analyzers, audit, config, evidence, jobs, modules, store, worker
from .analyzers import result as module_result
from .analyzers.dynamic.client import FAILED_STATES, SUCCESS_STATE, CapeClient, SandboxError
from .config import settings
from .database import db_session
from .logging_config import logger

POLL_SECONDS = 10.0
MAX_TASKS = 25                              # a submitted archive can become several tasks
MAX_REPORT_BYTES = 200 * 1024 * 1024        # all of a job's reports together
PARSE_TIMEOUT_SECONDS = 300


def step() -> None:
    """Submit what is queued, then look at every task being waited for. Never raises."""
    while True:
        with db_session() as conn:
            job_id = store.claim_sandbox_job(conn)
        if job_id is None:
            break
        _guarded(_submit, job_id)
    with db_session() as conn:
        waiting = store.list_submitted_sandbox_jobs(conn)
    for job_id in waiting:
        _guarded(_follow, job_id)


def _guarded(action, job_id: str) -> None:
    try:
        with db_session() as conn:
            job = store.get_job_row(conn, job_id)
        try:
            action(job)
        finally:
            evidence.release_if_not_retained(job["evidence_id"])       # does nothing while the job runs
    except Exception as exc:
        logger.error("Job %s: unexpected %s", job_id[:8], type(exc).__name__)
        jobs.fail_job(job_id, "Analysis failed.")


def _client(timeout: float = 60.0) -> CapeClient:
    verify: Any = settings.SANDBOX_VERIFY_TLS
    if verify and settings.SANDBOX_CA_BUNDLE:
        verify = ssl.create_default_context(cafile=settings.SANDBOX_CA_BUNDLE)
    return CapeClient(settings.SANDBOX_API_URL.strip(), settings.SANDBOX_API_KEY.get_secret_value(), verify=verify,
                      timeout=timeout)


def _submit(job: Dict[str, Any]) -> None:
    available, reason = modules.availability("dynamic")
    path = evidence.locate(job["evidence_id"]) if available else None
    if path is None:
        jobs.fail_job(job["id"], reason or "The file for this evidence is not available.")
        return

    route = settings.SANDBOX_NETWORK_ROUTE
    user = {"id": job["requested_by"], "username": job["requested_by_name"]}
    with db_session() as conn:
        store.set_stage(conn, job["id"], "submitting")
    try:
        with _client() as client:
            task_ids = client.submit(path, job["original_name"], timeout=settings.SANDBOX_TIMEOUT_SECONDS,
                                     route=route)
    except SandboxError as exc:
        audit.record("sandbox_submitted", user, outcome="failure", object_type="job", object_id=job["id"],
                     details={"sha256": job["sha256"], "route": route})
        jobs.fail_job(job["id"], str(exc))
        return

    with db_session() as conn:
        store.set_external_ref(conn, job["id"], json.dumps({"tasks": task_ids, "route": route}))
        store.set_stage(conn, job["id"], "sandbox_running")
    audit.record("sandbox_submitted", user, object_type="job", object_id=job["id"],
                 details={"sha256": job["sha256"], "route": route, "task_ids": task_ids})
    logger.info("Job %s submitted to the sandbox: %d task(s)", job["id"][:8], len(task_ids))


def _follow(job: Dict[str, Any]) -> None:
    available, reason = modules.availability("dynamic")
    if not available:
        jobs.fail_job(job["id"], reason)
        return
    submitted = json.loads(job["external_ref"])
    tasks = submitted["tasks"][:MAX_TASKS]
    started = datetime.fromisoformat(job["started_at"].replace("Z", "+00:00"))
    expired = (datetime.now(timezone.utc) - started).total_seconds() > settings.SANDBOX_MAX_WAIT_SECONDS

    try:
        with _client() as client:
            states = {task: client.status(task) for task in tasks}
            reported = [task for task, state in states.items() if state == SUCCESS_STATE]
            pending = [task for task, state in states.items()
                       if state != SUCCESS_STATE and state not in FAILED_STATES]
            if pending and not expired:
                return
            if reported:
                _import(job, client, reported, len(submitted["tasks"]) - len(reported), submitted["route"])
            else:
                jobs.fail_job(job["id"], "The sandbox did not finish in time." if pending
                              else "The sandbox could not analyse this file.")
    except SandboxError as exc:
        if exc.permanent or expired:
            jobs.fail_job(job["id"], str(exc))
        else:
            with db_session() as conn:                  # asked again on the next round
                store.set_stage(conn, job["id"], "sandbox_running")


def _import(job: Dict[str, Any], client: CapeClient, tasks: List[int], failed: int, route: str) -> None:
    with db_session() as conn:
        store.set_stage(conn, job["id"], "parsing")
    work_dir = config.WORK_DIR / "jobs" / job["id"]
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        remaining = MAX_REPORT_BYTES
        for number, task in enumerate(tasks, 1):
            target = work_dir / f"report_{number}.json"
            client.download_report(task, target, remaining)
            remaining -= target.stat().st_size
        # Reports are untrusted and can be huge, so they are read in a limited child process
        raw = worker.run_in_child(analyzers.REGISTRY["dynamic"], work_dir.resolve(), job["original_name"],
                                  {"network_route": route, "failed_tasks": failed}, work_dir.resolve(),
                                  PARSE_TIMEOUT_SECONDS, settings.WORKER_MEMORY_LIMIT_MB)
        result = module_result.validate(raw, "dynamic")
    except worker.WorkerError as exc:
        if not jobs.stopping():                 # otherwise the next server reads the report again
            jobs.fail_job(job["id"], str(exc))
        return
    except module_result.InvalidResult as exc:
        logger.error("Job %s: invalid dynamic result: %s", job["id"][:8], exc)
        jobs.fail_job(job["id"], "The analyzer returned an invalid result.")
        return
    finally:
        jobs.remove_tree(work_dir)
    jobs.save_module_result(job["id"], result)
    logger.info("Job %s finished", job["id"][:8])
