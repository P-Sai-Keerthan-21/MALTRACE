"""Analysis jobs: one module run on one submission.

``queued -> running -> success | partial | failed``. A single server process owns the
queue; the database claim keeps its worker threads from taking the same job.
"""
import json
import os
import shutil
import sqlite3
import stat
import sys
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import analyzers, config, database, evidence, modules, services, store, worker
from .analyzers import result as module_result
from .analyzers.static import to_module_result
from .config import settings
from .database import db_session
from .errors import Conflict, InvalidRequest, NotFound, TooLarge
from .logging_config import logger

_wake = threading.Event()
_wake_poller = threading.Event()
_stopping = threading.Event()


def stopping() -> bool:
    """Whether the server is shutting down: child processes are being killed."""
    return _stopping.is_set()


def notify() -> None:
    """Tell idle threads that something was queued."""
    _wake.set()
    _wake_poller.set()


# ----------------------------------------------------------------------- reading

def _public(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": row["id"], "submission_id": row["submission_id"], "evidence_id": row["evidence_id"],
        "case_id": row["case_id"], "file_name": row["original_name"], "sha256": row["sha256"],
        "module": row["module"], "status": row["status"], "stage": row["stage"],
        "requested_by": row["requested_by_name"], "created_at": row["created_at"],
        "started_at": row["started_at"], "finished_at": row["finished_at"], "error": row["error_message"],
        "investigation_id": row["investigation_id"], "verdict": row["verdict"],
        "highest_severity": row["highest_severity"],
    }


def get_job(job_id: str) -> Dict[str, Any]:
    with db_session() as conn:
        row = store.get_job_row(conn, job_id)
    if not row:
        raise NotFound("Job not found.")
    return _public(row)


def list_jobs(limit: int = -1, offset: int = 0, **filters: Optional[str]) -> Tuple[int, List[Dict[str, Any]]]:
    with db_session() as conn:
        total, rows = store.list_job_rows(conn, filters, limit, offset)
    return total, [_public(row) for row in rows]


def get_result(job_id: str) -> Dict[str, Any]:
    """The ModuleResult of a finished job."""
    job = get_job(job_id)
    if job["status"] in ("queued", "running"):
        raise Conflict("The job has not finished yet.")
    if job["module"] == "static" and job["investigation_id"]:
        record = database.get_investigation_by_id(job["investigation_id"])
        if record:
            return to_module_result(record["report"])
    with db_session() as conn:
        stored = store.get_result_json(conn, job_id)
    if stored is None:
        raise NotFound("This job produced no result.")
    return json.loads(stored)


def list_disk_entries(job_id: str, limit: int, offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    """One page of the files found in a disk image."""
    job = get_job(job_id)
    if job["module"] != "disk":
        raise NotFound("This job has no file listing.")
    if job["status"] in ("queued", "running"):
        raise Conflict("The job has not finished yet.")
    with db_session() as conn:
        return store.list_disk_entries(conn, job_id, limit, offset)


# ---------------------------------------------------------------------- queueing

def request_job(submission_id: str, module: str, user: Dict[str, Any],
                options: Optional[Dict[str, Any]] = None, confirm_execution: bool = False) -> Dict[str, Any]:
    if module not in analyzers.MODULES:
        raise InvalidRequest(f"module must be one of: {', '.join(analyzers.MODULES)}.")
    available, reason = modules.availability(module, check_connection=True)
    if not available:
        raise Conflict(f"The {module} module is not available: {reason}")
    if module == "dynamic" and confirm_execution is not True:
        raise InvalidRequest("Dynamic analysis runs the file in the sandbox. Send confirm_execution: true.")

    with evidence.storage_lock:
        with db_session() as conn:
            submission = store.get_submission(conn, submission_id)
        if not submission:
            raise NotFound("Submission not found.")
        if module == "dynamic" and submission["kind"] != "file":
            raise InvalidRequest("Dynamic analysis accepts ordinary files only.")
        limit = {"static": settings.MAX_UPLOAD_SIZE_BYTES, "network": settings.MAX_PCAP_SIZE_BYTES,
                 "disk": settings.MAX_DISK_IMAGE_SIZE_BYTES, "dynamic": settings.SANDBOX_MAX_FILE_BYTES}[module]
        if submission["size_bytes"] > limit:
            raise TooLarge(f"This file is larger than {module} analysis accepts.")
        if evidence.locate(submission["evidence_id"]) is None:
            raise Conflict("The file for this evidence is no longer stored.")
        try:
            with db_session() as conn:
                job_id = store.create_job(conn, submission_id, module, user, options)
        except sqlite3.IntegrityError:
            raise Conflict("This module is already queued or running for this submission.") from None
    notify()
    return get_job(job_id)


# ----------------------------------------------------------------------- running

def claim_next() -> Optional[str]:
    with db_session() as conn:
        return store.claim_job(conn)


def fail_job(job_id: str, message: str) -> None:
    with db_session() as conn:
        store.finish_job(conn, job_id, "failed", message)
    logger.warning("Job %s failed: %s", job_id[:8], message)


def remove_tree(path) -> None:
    def make_writable(function, target, _error):
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            function(target)
        except OSError:
            logger.warning("Could not remove a temporary file")

    if path.exists():
        handler = {"onexc": make_writable} if sys.version_info >= (3, 12) else {"onerror": make_writable}
        shutil.rmtree(path, **handler)


def _run_static(job: Dict[str, Any], path) -> None:
    name, user = job["original_name"], job["requested_by_name"]
    try:
        report = services.analyze_sample(path, name)
    except Exception as exc:
        logger.error("Job %s: static engine raised %s", job["id"][:8], type(exc).__name__)
        record = services.failure_record(job["sha256"], job["size_bytes"], name, user)
        with db_session() as conn:
            database.save_investigation(record, conn)
            store.finish_job(conn, job["id"], "failed", services.ENGINE_ERROR_MESSAGE, record["id"])
        return

    record = services.build_record(report, name, user)
    status = report.get("status") if report.get("status") in ("success", "partial") else "failed"
    with db_session() as conn:          # history entry, findings and job status together
        database.save_investigation(record, conn)
        store.write_findings(conn, job["id"], to_module_result(report))
        store.finish_job(conn, job["id"], status,
                         None if status != "failed" else services.ENGINE_ERROR_MESSAGE, record["id"])


def _run_child(job: Dict[str, Any], path) -> None:
    module = job["module"]
    timeout = {"network": settings.NETWORK_TIMEOUT_SECONDS, "disk": settings.DISK_TIMEOUT_SECONDS}[module]
    options = json.loads(job["options_json"]) if job["options_json"] else {}
    # Stop by itself, with a partial result, before the process is killed
    if module == "network":
        options.update(max_packets=settings.NETWORK_MAX_PACKETS, time_budget_seconds=timeout * 0.8)
    elif module == "disk":
        options.update(max_image_size_bytes=settings.MAX_DISK_IMAGE_SIZE_BYTES,
                       time_budget_seconds=timeout * 0.8)
    work_dir = config.WORK_DIR / "jobs" / job["id"]
    work_dir.mkdir(parents=True, exist_ok=True)
    try:
        raw = worker.run_in_child(analyzers.REGISTRY[module], path.resolve(), job["original_name"], options,
                                  work_dir.resolve(), timeout, settings.WORKER_MEMORY_LIMIT_MB)
        result = module_result.validate(raw, module)
    except worker.WorkerError as exc:
        fail_job(job["id"], str(exc))
        return
    except module_result.InvalidResult as exc:
        logger.error("Job %s: invalid %s result: %s", job["id"][:8], module, exc)
        fail_job(job["id"], "The analyzer returned an invalid result.")
        return
    finally:
        remove_tree(work_dir)
    save_module_result(job["id"], result)


def save_module_result(job_id: str, result: Dict[str, Any]) -> None:
    """Store a validated ModuleResult and finish its job."""
    status = {"success": "success", "partial": "partial", "error": "failed"}[result["status"]]
    # A disk image's file listing is too long to keep in the result: it is stored and paged on its own
    entries = result["details"].pop("entries", []) if result["module"] == "disk" else []
    with db_session() as conn:
        store.save_result(conn, job_id, result)
        store.write_disk_entries(conn, job_id, entries)
        store.write_findings(conn, job_id, result)
        store.finish_job(conn, job_id, status,
                         "The analyzer could not process this evidence." if status == "failed" else None)


def run_job(job_id: str) -> None:
    """Run a claimed job to completion. Never raises."""
    evidence_id = None
    try:
        with db_session() as conn:
            job = store.get_job_row(conn, job_id)
        evidence_id = job["evidence_id"]
        logger.info("Job %s started: module=%s", job_id[:8], job["module"])
        path = evidence.locate(evidence_id)
        if path is None:
            fail_job(job_id, "The file for this evidence is not available.")
            return
        with db_session() as conn:
            store.set_stage(conn, job_id, "analyzing")
        (_run_static if job["module"] == "static" else _run_child)(job, path)
        logger.info("Job %s finished", job_id[:8])
    except Exception as exc:
        logger.error("Job %s: unexpected %s", job_id[:8], type(exc).__name__)
        fail_job(job_id, "Analysis failed.")
    finally:
        if evidence_id:
            evidence.release_if_not_retained(evidence_id)


def run_pending() -> int:
    """Run queued jobs one after another in this thread. Returns how many ran."""
    count = 0
    while True:
        job_id = claim_next()
        if job_id is None:
            return count
        run_job(job_id)
        count += 1


def recover() -> int:
    """At startup: fail jobs a previous server left running and clear temporary files."""
    with db_session() as conn:
        failed = store.fail_interrupted_jobs(conn, "Interrupted by a server restart.")
        store.refresh_attack_mappings(conn)
    for name in ("jobs", "incoming"):
        remove_tree(config.WORK_DIR / name)
    if failed:
        logger.warning("Marked %d interrupted jobs as failed", failed)
    return failed


class Dispatcher:
    """Worker threads that take queued jobs while the server runs.

    ``poller`` (the sandbox's ``step``) is called by one more thread, after each request and
    every ``interval`` seconds.
    """

    def __init__(self, workers: int, poller: Optional[Callable[[], None]] = None, interval: float = 10.0) -> None:
        self._stop = threading.Event()
        self._threads = [threading.Thread(target=self._loop, name=f"job-worker-{i}", daemon=True)
                         for i in range(workers)]
        if poller:
            self._threads.append(threading.Thread(target=self._poll, args=(poller, interval),
                                                  name="sandbox-poller", daemon=True))

    def start(self) -> None:
        for thread in self._threads:
            thread.start()
        logger.info("Job dispatcher started with %d workers", len(self._threads))

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                job_id = claim_next()
            except sqlite3.Error as exc:
                logger.error("Could not claim a job: %s", type(exc).__name__)
                job_id = None
            if job_id:
                run_job(job_id)
            else:
                _wake.wait(1.0)
                _wake.clear()

    def _poll(self, poller: Callable[[], None], interval: float) -> None:
        while not self._stop.is_set():
            _wake_poller.clear()
            try:
                poller()
            except Exception as exc:                    # this thread must outlive any error
                logger.error("Sandbox polling failed: %s", type(exc).__name__)
            _wake_poller.wait(interval)

    def stop(self, timeout: float = 30.0) -> None:
        """Stop taking jobs and end worker processes.

        Interrupted local jobs are marked failed; submitted sandbox jobs are resumed by the next server.
        """
        self._stop.set()
        _stopping.set()
        notify()
        waited = 0.0
        for thread in self._threads:
            while thread.is_alive() and waited < timeout:
                worker.terminate_all()      # repeated: a thread may have been about to start one
                thread.join(0.2)
                waited += 0.2
        _stopping.clear()
