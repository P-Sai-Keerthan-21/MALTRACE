"""
Phase 3 core: evidence storage, analysis jobs, audit logging and their APIs.

Every test gets its own temporary database and storage folders.
"""
import hashlib
import io
import json
import os
import sqlite3
import stat
import struct
import time
from pathlib import Path

import pytest

from backend import analyzers, config, database, errors, evidence, jobs, services, store
from backend.config import STATIC_ENGINE_DIR, settings

SAMPLES = STATIC_ENGINE_DIR / "samples"
PCAP_HEAD = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
PE_BYTES = (SAMPLES / "sample_pe.exe").read_bytes()


@pytest.fixture
def platform(tmp_path, monkeypatch):
    """An initialised, empty platform in a temporary folder with one admin and one analyst."""
    quarantine = tmp_path / "quarantine_uploads"
    quarantine.mkdir()
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "investigations.db")
    monkeypatch.setattr(config, "EVIDENCE_DIR", tmp_path / "evidence")
    monkeypatch.setattr(config, "WORK_DIR", tmp_path / "work")
    monkeypatch.setattr(services, "UPLOADS_DIR", quarantine)
    database.init_db()

    class Platform:
        root = tmp_path
        db = tmp_path / "investigations.db"
        uploads = quarantine
        evidence_dir = tmp_path / "evidence"
        admin = database.create_user("usr_admin", "admin_t", "unused", "admin")
        analyst = database.create_user("usr_analyst", "analyst_t", "unused", "analyst")

        def query(self, sql, *args):
            conn = sqlite3.connect(self.db)
            try:
                return conn.execute(sql, args).fetchall()
            finally:
                conn.close()

        def count(self, table):
            return self.query(f"SELECT COUNT(*) FROM {table}")[0][0]

        def ingest(self, data, name="sample.bin", **kwargs):
            return evidence.ingest(io.BytesIO(data), name, self.analyst, **kwargs)

        def stored_files(self):
            return [p for p in self.evidence_dir.rglob("*") if p.is_file()]

    return Platform()


def leftovers(platform):
    incoming = config.WORK_DIR / "incoming"
    return list(incoming.glob("*")) if incoming.exists() else []


# --------------------------------------------------------------- evidence storage

def test_upload_is_stored_by_its_hash_and_read_only(platform):
    result = platform.ingest(b"hello evidence", "note.txt")

    digest = hashlib.sha256(b"hello evidence").hexdigest()
    stored = platform.evidence_dir / digest[:2] / f"{digest}.quarantine"
    assert result["sha256"] == digest
    assert result["already_known"] is False
    assert stored.read_bytes() == b"hello evidence"
    # The permission bits, not os.access: root may write to any file whatever its mode
    assert stored.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH) == 0
    assert platform.query("SELECT sha1, md5, size_bytes, stored_path FROM evidence_files") == [
        (hashlib.sha1(b"hello evidence").hexdigest(), hashlib.md5(b"hello evidence").hexdigest(), 14,
         f"{digest[:2]}/{digest}.quarantine")]
    assert leftovers(platform) == []


def test_same_content_twice_is_one_evidence_record_and_two_submissions(platform):
    first = platform.ingest(b"same bytes", "a.bin")
    second = platform.ingest(b"same bytes", "b.bin")

    assert second["already_known"] is True
    assert second["evidence_id"] == first["evidence_id"]
    assert second["submission_id"] != first["submission_id"]
    assert platform.count("evidence_files") == 1
    assert platform.query("SELECT original_name FROM evidence_submissions ORDER BY original_name") == [
        ("a.bin",), ("b.bin",)]
    assert len(platform.stored_files()) == 1


@pytest.mark.parametrize("data, name, kind", [
    (PCAP_HEAD, "capture.pcap", "pcap"),
    (PCAP_HEAD, "renamed.exe", "pcap"),
    (b"\x0a\x0d\x0d\x0a" + b"\x00" * 24, "capture.pcapng", "pcap"),
    (b"\x00" * 1024, "disk.dd", "disk_image"),
    (b"\x00" * 1024, "DISK.IMG", "disk_image"),
    (b"\x00" * 1024, "disk.raw", "disk_image"),
    (b"MZ anything", "tool.exe", "file"),
    (b"plain text", "capture.pcap", "file"),
])
def test_kind_is_detected_from_content_then_name(platform, data, name, kind):
    assert platform.ingest(data, name)["kind"] == kind


def test_uploader_can_override_the_detected_kind(platform):
    result = platform.ingest(b"\x00" * 64, "firmware.img", kind="file")

    assert result["kind"] == "file"
    assert [j["module"] for j in result["jobs"]] == ["static"]


def test_unknown_kind_is_rejected(platform):
    with pytest.raises(errors.InvalidRequest):
        platform.ingest(b"x", "a.bin", kind="video")


def test_file_over_its_limit_is_rejected_and_nothing_is_kept(platform, monkeypatch):
    monkeypatch.setattr(settings, "MAX_UPLOAD_SIZE_BYTES", 10)

    with pytest.raises(errors.TooLarge):
        platform.ingest(b"x" * 11, "big.bin")

    assert platform.stored_files() == [] and leftovers(platform) == []
    assert platform.count("evidence_files") == 0 and platform.count("cases") == 0


def test_captures_have_their_own_limit(platform, monkeypatch):
    monkeypatch.setattr(settings, "MAX_UPLOAD_SIZE_BYTES", 10)

    assert platform.ingest(PCAP_HEAD, "c.pcap")["kind"] == "pcap"


def test_empty_file_is_rejected(platform):
    with pytest.raises(errors.InvalidRequest):
        platform.ingest(b"", "empty.bin")

    assert platform.count("evidence_files") == 0 and leftovers(platform) == []


def test_hostile_file_name_never_shapes_the_storage_path(platform):
    platform.ingest(b"abc", "..\\..\\..\\windows/evil<>.exe")

    (stored,) = platform.stored_files()
    assert platform.evidence_dir in stored.parents
    (name,), = platform.query("SELECT original_name FROM evidence_submissions")
    assert "/" not in name and "\\" not in name and ".." not in name


# --------------------------------------------------------- submissions and cases

def test_case_is_created_from_the_file_name_unless_one_is_given(platform):
    first = platform.ingest(b"one", "invoice.pdf")
    second = platform.ingest(b"two", "other.pdf", case_id=first["case_id"])

    assert platform.query("SELECT title, created_by_name FROM cases") == [("invoice.pdf", "analyst_t")]
    assert second["case_id"] == first["case_id"]


def test_unknown_case_is_refused(platform):
    with pytest.raises(errors.NotFound):
        platform.ingest(b"one", "a.bin", case_id="0" * 32)

    assert platform.count("evidence_submissions") == 0


def test_ordinary_file_queues_a_static_job(platform):
    result = platform.ingest(b"MZ....", "tool.exe")

    (job,) = result["jobs"]
    assert (job["module"], job["status"]) == ("static", "queued")
    assert platform.query("SELECT requested_by_name, status FROM analysis_jobs") == [("analyst_t", "queued")]


def test_evidence_without_a_module_is_stored_and_says_why_nothing_was_queued(platform, monkeypatch):
    monkeypatch.delitem(analyzers.REGISTRY, "disk", raising=False)
    result = platform.ingest(b"\x00" * 1024, "disk.dd")

    assert result["jobs"] == []
    assert result["unavailable"] == [{"module": "disk", "reason": "Not implemented yet."}]
    assert platform.count("evidence_files") == 1


# ----------------------------------------------------------------- finding a file

def test_stored_evidence_can_be_located(platform):
    result = platform.ingest(b"find me", "a.bin")

    assert evidence.locate(result["evidence_id"]).read_bytes() == b"find me"


def _legacy_investigation(platform, data, quarantine_name):
    (platform.uploads / quarantine_name).write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    database.save_investigation({
        "id": "legacy1", "filename": "old.bin", "sha256": digest, "file_size": len(data), "status": "success",
        "report": {}, "quarantine_path": quarantine_name, "submitted_by": "analyst_t"})
    database.init_db()      # links it, as at startup
    (evidence_id,), = platform.query("SELECT id FROM evidence_files WHERE sha256 = ?", digest)
    return evidence_id


def test_quarantine_copy_of_an_old_upload_is_used(platform):
    evidence_id = _legacy_investigation(platform, b"old sample", "abc_old.bin.quarantine")

    assert evidence.locate(evidence_id).name == "abc_old.bin.quarantine"


def test_quarantine_copy_with_different_content_is_not_trusted(platform):
    evidence_id = _legacy_investigation(platform, b"old sample", "abc_old.bin.quarantine")
    (platform.uploads / "abc_old.bin.quarantine").write_bytes(b"tampered")

    assert evidence.locate(evidence_id) is None


# --------------------------------------------------------------------------- purge

def _finish_all_jobs(platform):
    conn = sqlite3.connect(platform.db)
    conn.execute("UPDATE analysis_jobs SET status = 'success'")
    conn.commit()
    conn.close()


def test_purge_removes_every_copy_but_keeps_the_records(platform):
    evidence_id = _legacy_investigation(platform, b"sample", "abc_old.bin.quarantine")
    result = platform.ingest(b"sample", "again.bin")
    _finish_all_jobs(platform)

    outcome = evidence.purge(evidence_id, platform.admin)

    assert outcome["removed_files"] == 2
    assert platform.stored_files() == [] and list(platform.uploads.iterdir()) == []
    assert evidence.locate(evidence_id) is None
    ((stored_path, purged_by),) = platform.query("SELECT stored_path, purged_by_name FROM evidence_files")
    assert stored_path is None and purged_by == "admin_t"
    assert platform.query("SELECT quarantine_path FROM investigations") == [(None,)]
    assert platform.count("evidence_submissions") == 2
    assert result["evidence_id"] == evidence_id


def test_uploading_purged_content_again_brings_it_back(platform):
    first = platform.ingest(b"sample", "a.bin")
    _finish_all_jobs(platform)
    evidence.purge(first["evidence_id"], platform.admin)

    platform.ingest(b"sample", "a.bin")

    assert platform.query("SELECT purged_at, purged_by_name FROM evidence_files") == [(None, None)]
    assert evidence.locate(first["evidence_id"]).read_bytes() == b"sample"


def test_purge_is_refused_while_a_job_is_waiting(platform):
    result = platform.ingest(b"sample", "a.bin")

    with pytest.raises(errors.Conflict):
        evidence.purge(result["evidence_id"], platform.admin)

    assert len(platform.stored_files()) == 1


def test_purge_of_unknown_evidence(platform):
    with pytest.raises(errors.NotFound):
        evidence.purge("0" * 32, platform.admin)


# --------------------------------------------------------------- static analysis jobs

def _only_job(platform):
    ((job_id,),) = platform.query("SELECT id FROM analysis_jobs")
    return jobs.get_job(job_id)


def test_queued_static_job_produces_an_investigation_with_matches_and_indicators(platform):
    platform.ingest(PE_BYTES, "dropper.exe")

    assert jobs.run_pending() == 1

    job = _only_job(platform)
    assert (job["status"], job["error"]) == ("success", None)
    assert job["started_at"] and job["finished_at"]
    ((name, verdict, user, quarantine),) = platform.query(
        "SELECT filename, verdict, submitted_by, quarantine_path FROM investigations")
    assert (name, verdict, user, quarantine) == ("dropper.exe", "likely_malicious", "analyst_t", None)
    assert platform.count("yara_matches") >= 1
    assert platform.query("SELECT COUNT(*) FROM investigations WHERE id = ?", job["investigation_id"]) == [(1,)]
    assert len(platform.stored_files()) == 1                # the shared evidence file is not deleted


def test_job_analysis_sees_the_original_extension(platform):
    platform.ingest(PE_BYTES, "invoice.pdf")

    jobs.run_pending()

    ((report,),) = platform.query("SELECT report_json FROM investigations")
    file_type = json.loads(report)["file_type"]
    assert file_type["declared_extension"] == ".pdf"
    assert file_type["extension_mismatch"] is True


def test_static_indicators_are_recorded_once_per_job(platform):
    platform.ingest((SAMPLES / "sample_iocs.txt").read_bytes(), "notes.txt")

    jobs.run_pending()

    assert platform.count("iocs") > 0
    assert platform.count("ioc_sightings") == platform.count("iocs")


def test_engine_failure_fails_the_job_without_leaking_details(platform, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("secret internal detail")
    monkeypatch.setattr(services, "analyze_file", boom)
    platform.ingest(b"data", "a.bin")

    jobs.run_pending()

    job = _only_job(platform)
    assert job["status"] == "failed"
    assert "secret" not in job["error"]
    assert platform.query("SELECT verdict, status FROM investigations") == [("analysis_failed", "error")]
    assert len(platform.stored_files()) == 1


def test_job_fails_cleanly_when_the_file_is_gone(platform):
    platform.ingest(b"data", "a.bin")
    (stored,) = platform.stored_files()
    os.chmod(stored, 0o600)
    stored.unlink()

    jobs.run_pending()

    job = _only_job(platform)
    assert job["status"] == "failed" and "not available" in job["error"]


def test_samples_are_not_kept_when_retention_is_off(platform, monkeypatch):
    monkeypatch.setattr(settings, "QUARANTINE_RETAIN_SAMPLES", False)
    platform.ingest(b"data", "a.bin")

    jobs.run_pending()

    assert platform.stored_files() == []
    assert platform.query("SELECT stored_path, purged_by_name FROM evidence_files") == [(None, "retention")]
    assert platform.count("investigations") == 1


# ------------------------------------------------------------- requesting and queueing

def test_a_module_can_be_run_again_on_the_same_submission(platform):
    result = platform.ingest(b"data", "a.bin")
    jobs.run_pending()

    job = jobs.request_job(result["submission_id"], "static", platform.admin)

    assert (job["status"], job["requested_by"]) == ("queued", "admin_t")


@pytest.mark.parametrize("module, error", [
    ("static", "Conflict"),           # already queued
    ("dynamic", "Conflict"),          # module not available
    ("magic", "InvalidRequest"),
])
def test_job_requests_that_are_refused(platform, module, error):
    result = platform.ingest(b"data", "a.bin")

    with pytest.raises(getattr(errors, error)):
        jobs.request_job(result["submission_id"], module, platform.analyst)

    assert platform.count("analysis_jobs") == 1


def test_job_for_unknown_submission(platform):
    with pytest.raises(errors.NotFound):
        jobs.request_job("0" * 32, "static", platform.analyst)


def test_restart_fails_jobs_that_were_running_and_keeps_queued_ones(platform):
    platform.ingest(b"one", "a.bin")
    platform.ingest(b"two", "b.bin")
    running = jobs.claim_next()
    (config.WORK_DIR / "jobs" / running).mkdir(parents=True)

    assert jobs.recover() == 1

    job = jobs.get_job(running)
    assert job["status"] == "failed" and "restart" in job["error"]
    assert platform.query("SELECT COUNT(*) FROM analysis_jobs WHERE status = 'queued'") == [(1,)]
    assert not (config.WORK_DIR / "jobs" / running).exists()


def test_dispatcher_threads_run_every_job_exactly_once(platform):
    for index in range(8):
        platform.ingest(f"file number {index}".encode(), f"f{index}.bin")

    dispatcher = jobs.Dispatcher(workers=4)
    dispatcher.start()
    try:
        deadline = time.monotonic() + 60
        while platform.query("SELECT COUNT(*) FROM analysis_jobs WHERE status = 'success'")[0][0] < 8:
            assert time.monotonic() < deadline, platform.query("SELECT status, error_message FROM analysis_jobs")
            time.sleep(0.05)
    finally:
        dispatcher.stop()

    assert platform.count("investigations") == 8


# ------------------------------------------------------------- modules in child processes

@pytest.fixture
def fake_module(platform, monkeypatch):
    """Register a stand-in analyzer as the network module and queue a job for a capture."""
    def use(class_name, **options):
        monkeypatch.setitem(analyzers.REGISTRY, "network", f"tests_phase3_fakes:{class_name}")
        result = platform.ingest(PCAP_HEAD, "traffic.pcap")
        if options:
            conn = sqlite3.connect(platform.db)
            conn.execute("UPDATE analysis_jobs SET options_json = ?", (json.dumps(options),))
            conn.commit()
            conn.close()
        return result

    return use


def _alive(pid):
    if os.name == "nt":
        import ctypes
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)    # QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return code.value == 259                                            # STILL_ACTIVE
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def test_child_module_result_is_stored_and_normalised(platform, fake_module, monkeypatch):
    monkeypatch.setenv("JWT_SECRET_KEY", "must-not-reach-the-child-0123456789abcdef")
    fake_module("Reporting")

    jobs.run_pending()

    job = _only_job(platform)
    assert (job["status"], job["error"]) == ("success", None)
    result = jobs.get_result(job["id"])
    assert result["details"]["input_bytes"] == len(PCAP_HEAD)
    assert result["details"]["declared_name"] == "traffic.pcap"
    assert "JWT_SECRET_KEY" not in result["details"]["environment"]
    assert platform.query("SELECT type, value FROM iocs ORDER BY type") == [
        ("domain", "beacon.example"), ("ipv4", "203.0.113.9")]
    assert platform.count("ioc_sightings") == 2
    assert platform.query("SELECT rule, target FROM yara_matches") == [("Test_Rule", "a/b.bin")]
    assert platform.query("SELECT verdict, highest_severity FROM analysis_results") == [("suspicious", "low")]
    assert not (config.WORK_DIR / "jobs" / job["id"]).exists()


@pytest.mark.parametrize("class_name, status", [("Partial", "partial"), ("ReportsError", "failed")])
def test_job_status_follows_the_module_result(platform, fake_module, class_name, status):
    fake_module(class_name)

    jobs.run_pending()

    assert _only_job(platform)["status"] == status
    assert platform.count("analysis_results") == 1


def test_a_module_over_its_time_limit_is_killed(platform, fake_module, monkeypatch):
    monkeypatch.setattr(settings, "NETWORK_TIMEOUT_SECONDS", 4)
    pid_file = platform.root / "pid.txt"
    fake_module("Sleeping", pid_file=str(pid_file))
    started = time.monotonic()

    jobs.run_pending()

    job = _only_job(platform)
    assert job["status"] == "failed" and "time limit" in job["error"]
    assert time.monotonic() - started < 60
    assert not _alive(int(pid_file.read_text()))


def test_a_module_over_its_memory_limit_fails(platform, fake_module, monkeypatch):
    monkeypatch.setattr(settings, "WORKER_MEMORY_LIMIT_MB", 256)
    fake_module("Greedy")

    jobs.run_pending()

    job = _only_job(platform)
    assert job["status"] == "failed" and "memory limit" in job["error"]


@pytest.mark.parametrize("class_name", ["Crashing", "Raising", "Garbage"])
def test_a_broken_module_fails_only_its_job(platform, fake_module, class_name):
    fake_module(class_name)

    jobs.run_pending()

    job = _only_job(platform)
    assert job["status"] == "failed"
    assert "secret" not in job["error"] and "C:" not in job["error"]
    assert platform.count("analysis_results") == 0


def test_stopping_the_dispatcher_ends_running_worker_processes(platform, fake_module):
    pid_file = platform.root / "pid.txt"
    fake_module("Sleeping", pid_file=str(pid_file))
    dispatcher = jobs.Dispatcher(workers=1)
    dispatcher.start()
    deadline = time.monotonic() + 30
    while not (pid_file.exists() and pid_file.read_text()):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    worker_pid = int(pid_file.read_text())
    assert _alive(worker_pid)

    dispatcher.stop()

    assert not _alive(worker_pid)
