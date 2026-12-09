"""Phase 3 HTTP behaviour: new routes, authorisation, upload limits and the audit trail."""
import asyncio
import logging
import runpy
import secrets
import sqlite3
import sys
import time
from pathlib import Path

import pytest
import uvicorn
from fastapi.testclient import TestClient

from backend import database, jobs, services, store
from backend.app import app
from backend.auth import hash_password
from backend.config import settings
from backend.rate_limit import rate_limiter
from tests_phase3_core import PCAP_HEAD, PE_BYTES, platform  # noqa: F401 - platform is a fixture

PASSWORD = "T3st-" + secrets.token_urlsafe(12)


@pytest.fixture(autouse=True)
def reset_limits():
    rate_limiter.reset()
    yield
    rate_limiter.reset()


class Api:
    def __init__(self, platform):
        self.platform = platform
        self.client = TestClient(app, raise_server_exceptions=False)
        digest = hash_password(PASSWORD)
        for user_id, name, role in (("usr_a", "boss", "admin"), ("usr_b", "worker", "analyst")):
            database.create_user(user_id, name, digest, role)
        self.admin = self._login("boss")
        self.analyst = self._login("worker")

    def _login(self, name):
        response = self.client.post("/api/auth/login", json={"username": name, "password": PASSWORD})
        assert response.status_code == 200, response.text
        return {"Authorization": f"Bearer {response.json()['access_token']}"}

    def upload(self, data=b"hello", name="a.bin", headers=None, **form):
        return self.client.post("/api/evidence", headers=headers or self.analyst,
                                files={"file": (name, data)}, data=form)

    def get(self, path, headers=None):
        return self.client.get(path, headers=headers or self.analyst)

    def audit(self, action):
        return self.client.get(f"/api/audit?action={action}", headers=self.admin).json()["items"]


@pytest.fixture
def api(platform):
    return Api(platform)


NEW_ROUTES = [
    ("get", "/api/modules"), ("get", "/api/cases"), ("post", "/api/cases"), ("get", "/api/cases/x"),
    ("delete", "/api/cases/x"), ("post", "/api/evidence"), ("get", "/api/evidence"), ("get", "/api/evidence/x"),
    ("delete", "/api/evidence/x"), ("post", "/api/jobs"), ("get", "/api/jobs"), ("get", "/api/jobs/x"),
    ("get", "/api/jobs/x/result"), ("get", "/api/jobs/x/disk-entries"), ("get", "/api/audit"),
    ("get", "/api/iocs"), ("get", "/api/iocs/x"), ("post", "/api/cases/x/reports"), ("get", "/api/reports"),
    ("get", "/api/reports/x"), ("get", "/api/reports/x/download"),
]
ADMIN_ROUTES = [("delete", "/api/cases/x"), ("delete", "/api/evidence/x"), ("get", "/api/audit")]


@pytest.mark.parametrize("method, path", NEW_ROUTES)
def test_new_routes_require_a_valid_token(api, method, path):
    for headers in ({}, {"Authorization": "Bearer not-a-token"}):
        assert getattr(api.client, method)(path, headers=headers).status_code == 401


@pytest.mark.parametrize("method, path", ADMIN_ROUTES)
def test_destructive_and_audit_routes_are_for_admins(api, method, path):
    assert getattr(api.client, method)(path, headers=api.analyst).status_code == 403


def test_every_api_route_is_in_the_list_above():
    """A route added later must be added to the authorisation test too."""
    prefixes = ("/api/modules", "/api/cases", "/api/evidence", "/api/jobs", "/api/audit", "/api/iocs",
                "/api/reports")
    registered = {(method, path) for path, methods in app.openapi()["paths"].items()
                  if path.startswith(prefixes) for method in methods}
    names = {"cases": "case_id", "evidence": "evidence_id", "jobs": "job_id", "iocs": "ioc_id",
             "reports": "report_id"}
    listed = {(m, p.replace("/x", "/{%s}" % names.get(p.split("/")[2], ""))) for m, p in NEW_ROUTES}
    assert registered == listed


# --------------------------------------------------------------- upload to result

def test_upload_run_and_read_the_result(api):
    response = api.upload(PE_BYTES, "dropper.exe")

    assert response.status_code == 202, response.text
    body = response.json()
    (job,) = body["jobs"]
    assert api.get(f"/api/jobs/{job['id']}").json()["status"] == "queued"
    assert api.get(f"/api/jobs/{job['id']}/result").status_code == 409

    jobs.run_pending()

    status = api.get(f"/api/jobs/{job['id']}").json()
    assert (status["status"], status["verdict"], status["requested_by"], status["file_name"]) == (
        "success", "likely_malicious", "worker", "dropper.exe")
    result = api.get(f"/api/jobs/{job['id']}/result").json()
    assert result["module"] == "static" and result["yara_matches"]
    assert api.get("/api/analyses").json()["items"][0]["filename"] == "dropper.exe"


def test_the_running_server_processes_uploads_by_itself(api):
    with TestClient(app) as live:
        response = live.post("/api/evidence", headers=api.analyst, files={"file": ("a.txt", b"hello")})
        job_id = response.json()["jobs"][0]["id"]
        deadline = time.monotonic() + 60
        while live.get(f"/api/jobs/{job_id}", headers=api.analyst).json()["status"] != "success":
            assert time.monotonic() < deadline
            time.sleep(0.1)


@pytest.mark.parametrize("path", ["/api/evidence", "/api/jobs", "/api/cases"])
def test_lists_share_one_shape_and_bounds(api, path):
    api.upload()

    body = api.get(path).json()

    assert set(body) == {"total", "items", "limit", "offset"} and body["total"] == 1
    for query in ("limit=0", "limit=201", "offset=-1"):
        assert api.get(f"{path}?{query}").status_code == 400


def test_job_list_filters(api):
    first = api.upload(b"one", "a.bin").json()
    api.upload(b"two", "b.bin")
    jobs.run_pending()

    assert api.get(f"/api/jobs?submission_id={first['submission_id']}").json()["total"] == 1
    assert api.get(f"/api/jobs?case_id={first['case_id']}").json()["total"] == 1
    assert api.get("/api/jobs?status=success&module=static").json()["total"] == 2
    assert api.get("/api/jobs?status=queued").json()["total"] == 0


def test_evidence_detail_has_history_but_no_server_paths(api):
    uploaded = api.upload(b"content", "a.bin").json()
    api.upload(b"content", "b.bin")

    response = api.get(f"/api/evidence/{uploaded['evidence_id']}")

    body = response.json()
    assert body["sha256"] == uploaded["sha256"] and body["stored"] is True
    assert sorted(s["file_name"] for s in body["submissions"]) == ["a.bin", "b.bin"]
    assert len(body["jobs"]) == 2
    assert "stored_path" not in response.text and ".quarantine" not in response.text
    assert str(api.platform.root).replace("\\", "\\\\") not in response.text
    assert api.get("/api/evidence").json()["items"][0]["submission_count"] == 2
    assert api.get("/api/evidence/" + "0" * 32).status_code == 404


def test_modules_say_what_is_available(api):
    modules = {m["name"]: m for m in api.get("/api/modules").json()}

    assert modules["static"]["available"] is True and modules["network"]["available"] is True
    assert set(modules) == {"static", "network", "disk", "dynamic"}
    assert modules["dynamic"] == {"name": "dynamic", "available": False,
                                  "reason": "No sandbox is configured on this server."}


def test_job_requests_over_http(api):
    uploaded = api.upload().json()

    def request(module, submission=uploaded["submission_id"]):
        return api.client.post("/api/jobs", headers=api.analyst,
                               json={"submission_id": submission, "module": module})

    assert request("static").status_code == 409              # already queued
    assert request("dynamic").status_code == 409             # not available
    assert request("magic").status_code == 400
    assert request("static", "0" * 32).status_code == 404
    jobs.run_pending()
    created = request("static")
    assert created.status_code == 202 and created.json()["status"] == "queued"


# ------------------------------------------------------------------------- cases

def test_case_lifecycle(api):
    created = api.client.post("/api/cases", headers=api.analyst, json={"title": "  Phishing wave  "})
    assert created.status_code == 201
    case_id = created.json()["id"]
    api.upload(PE_BYTES, "x.exe", case_id=case_id)
    jobs.run_pending()

    detail = api.get(f"/api/cases/{case_id}").json()

    assert detail["title"] == "Phishing wave"
    assert detail["submissions"][0]["file_name"] == "x.exe"
    assert detail["jobs"][0]["verdict"] == "likely_malicious"
    assert api.client.delete(f"/api/cases/{case_id}", headers=api.admin).status_code == 200
    assert api.get(f"/api/cases/{case_id}").status_code == 404
    assert api.platform.count("evidence_submissions") == 1 and api.platform.count("investigations") == 1


@pytest.mark.parametrize("title", ["", "   ", "x" * 201])
def test_case_titles_are_validated(api, title):
    assert api.client.post("/api/cases", headers=api.analyst, json={"title": title}).status_code in (400, 422)


# ------------------------------------------------------------------ upload limits

def test_unknown_case_and_kind_are_refused(api):
    assert api.upload(case_id="0" * 32).status_code == 404
    assert api.upload(kind="video").status_code == 400
    assert api.upload(b"").status_code == 400


def test_file_over_its_limit_gets_413(api, monkeypatch):
    monkeypatch.setattr(settings, "MAX_UPLOAD_SIZE_BYTES", 100)

    assert api.upload(b"x" * 101).status_code == 413
    assert api.platform.count("evidence_files") == 0


def _small_limits(monkeypatch):
    for name in ("MAX_UPLOAD_SIZE_BYTES", "MAX_PCAP_SIZE_BYTES", "MAX_DISK_IMAGE_SIZE_BYTES"):
        monkeypatch.setattr(settings, name, 1000)


def post_directly(headers, chunks):
    """Send an upload to the application itself and count how much of the body it asked for."""
    pending, reads, sent = list(chunks), [], []

    async def receive():
        reads.append(1)
        body = pending.pop(0) if pending else b""
        return {"type": "http.request", "body": body, "more_body": bool(pending)}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
        "path": "/api/evidence", "raw_path": b"/api/evidence", "query_string": b"", "root_path": "",
        "client": ("127.0.0.1", 50000), "server": ("testserver", 80),
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }
    asyncio.run(app(scope, receive, send))
    return sent[0]["status"], len(reads)


MULTIPART = {"Content-Type": "multipart/form-data; boundary=edge"}
FILE_PART = b"\r\n".join([
    b"--edge",
    b'Content-Disposition: form-data; name="file"; filename="a.bin"',
    b"Content-Type: application/octet-stream",
    b"", b"",
])


@pytest.mark.parametrize("authorization", [{}, {"Authorization": "Bearer not-a-token"}])
def test_upload_without_a_token_is_refused_before_it_is_read(api, authorization):
    status, reads = post_directly({**MULTIPART, **authorization}, [FILE_PART] + [b"x" * 8192] * 50)

    assert (status, reads) == (401, 0)


def test_request_larger_than_any_limit_is_refused_before_it_is_read(api, monkeypatch):
    _small_limits(monkeypatch)

    status, reads = post_directly({**MULTIPART, **api.analyst, "Content-Length": "200000"}, [FILE_PART])

    assert (status, reads) == (413, 0)


def test_oversized_body_without_a_declared_length_is_cut_off(api, monkeypatch):
    _small_limits(monkeypatch)

    status, reads = post_directly({**MULTIPART, **api.analyst}, [FILE_PART] + [b"x" * 8192] * 50)

    assert status == 413
    assert reads < 15                                          # stopped near 64 KB, not after 400 KB
    assert api.platform.count("evidence_files") == 0


def test_uploads_are_rate_limited(api, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ANALYZE_PER_MINUTE", 2)

    codes = [api.upload(f"{i}".encode()).status_code for i in range(3)]

    assert codes == [202, 202, 429]


@pytest.mark.parametrize("trusted, expected", [(False, 429), (True, 200)])
def test_forwarded_header_counts_only_behind_a_trusted_proxy(api, monkeypatch, trusted, expected):
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", trusted)
    monkeypatch.setattr(settings, "RATE_LIMIT_AUTH_PER_MINUTE", 1)
    rate_limiter.reset()

    def login(address):
        return api.client.post("/api/auth/login", headers={"X-Forwarded-For": address},
                               json={"username": "worker", "password": PASSWORD}).status_code

    assert login("203.0.113.1") == 200
    assert login("203.0.113.2") == expected


@pytest.mark.parametrize("trusted", [False, True])
def test_the_server_runner_reads_proxy_headers_only_if_trusted(monkeypatch, trusted):
    """uvicorn would otherwise apply X-Forwarded-For itself to connections from 127.0.0.1."""
    started = {}
    monkeypatch.setattr(uvicorn, "run", lambda _app, **options: started.update(options))
    monkeypatch.setattr(settings, "TRUST_PROXY_HEADERS", trusted)
    monkeypatch.setattr(sys, "path", list(sys.path))

    runpy.run_path(str(Path(__file__).parent / "run_server.py"), run_name="__main__")

    assert started["proxy_headers"] is trusted


# ------------------------------------------------------------------ purge & audit

def test_purge_over_http(api):
    uploaded = api.upload().json()
    url = f"/api/evidence/{uploaded['evidence_id']}"

    assert api.client.delete(url, headers=api.admin).status_code == 409     # job still queued
    jobs.run_pending()
    purged = api.client.delete(url, headers=api.admin)

    assert purged.status_code == 200 and purged.json()["removed_files"] == 1
    assert api.get(url).json()["stored"] is False


def test_the_audit_trail_records_who_did_what(api):
    api.client.post("/api/auth/login", json={"username": "worker", "password": "wrong-password"})
    api.client.post("/api/auth/users", headers=api.admin,
                    json={"username": "newbie", "password": PASSWORD, "role": "analyst"})
    uploaded = api.upload().json()
    jobs.run_pending()
    api.client.post("/api/jobs", headers=api.analyst,
                    json={"submission_id": uploaded["submission_id"], "module": "static"})
    jobs.run_pending()
    (analysis, *_) = api.get("/api/analyses").json()["items"]
    api.get(f"/api/analyses/{analysis['id']}/export")
    api.client.delete(f"/api/analyses/{analysis['id']}", headers=api.admin)
    api.client.delete(f"/api/evidence/{uploaded['evidence_id']}", headers=api.admin)
    api.client.post("/api/quarantine/cleanup", headers=api.admin)

    assert {e["outcome"] for e in api.audit("login")} == {"success", "failure"}
    for action, actor in [("user_created", "boss"), ("evidence_uploaded", "worker"), ("job_requested", "worker"),
                          ("analysis_exported", "worker"), ("investigation_deleted", "boss"),
                          ("evidence_purged", "boss"), ("quarantine_cleanup", "boss")]:
        events = api.audit(action)
        assert events and events[0]["actor_name"] == actor, action
        assert events[0]["occurred_at"].endswith("Z")
    everything = api.get("/api/audit?limit=200", api.admin).text
    assert PASSWORD not in everything and "wrong-password" not in everything


def test_uploads_through_the_original_route_are_audited_too(api):
    report = api.client.post("/api/analyze", headers=api.analyst, files={"file": ("old.txt", b"hello")}).json()

    (event,) = api.audit("evidence_uploaded")

    assert (event["actor_name"], event["object_type"], event["object_id"]) == (
        "worker", "investigation", report["analysis_id"])
    assert event["source_ip"] == "testclient"


def test_an_audit_failure_does_not_break_the_request(api, monkeypatch):
    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("disk full")

    monkeypatch.setattr(store, "add_audit_event", broken)

    assert api.upload().status_code == 202


# ------------------------------------------------ the original analysis routes

def legacy_analyze(api, data=PE_BYTES, name="dropper.exe"):
    return api.client.post("/api/analyze", headers=api.analyst, files={"file": (name, data)})


def test_the_original_route_records_evidence_job_and_findings(api):
    report = legacy_analyze(api).json()

    job = api.get(f"/api/jobs/{report['analysis_id']}").json()
    assert (job["module"], job["status"], job["verdict"]) == ("static", "success", "likely_malicious")
    assert (job["submission_id"], job["investigation_id"]) == (report["analysis_id"],) * 2
    assert (job["requested_by"], job["case_id"], job["file_name"]) == ("worker", None, "dropper.exe")
    assert api.get(f"/api/jobs/{job['id']}/result").json()["yara_matches"]
    (file,) = api.get("/api/evidence").json()["items"]
    assert (file["sha256"], file["stored"]) == (report["hashes"]["sha256"], True)
    assert api.platform.count("yara_matches") == report["summary"]["yara_match_count"] > 0


def test_both_upload_routes_share_one_evidence_file(api):
    report = legacy_analyze(api).json()

    uploaded = api.upload(PE_BYTES, "again.exe").json()

    assert uploaded["already_known"] is True and uploaded["sha256"] == report["hashes"]["sha256"]
    assert api.platform.count("evidence_files") == 1 and api.platform.count("evidence_submissions") == 2


def test_bundled_samples_are_recorded_too(api):
    name = api.get("/api/samples").json()[0]["name"]

    report = api.client.post(f"/api/analyze-sample/{name}", headers=api.analyst).json()

    assert api.get(f"/api/jobs/{report['analysis_id']}").json()["file_name"] == name


def test_a_failed_analysis_on_the_original_route_leaves_a_failed_job(api, monkeypatch):
    def explode(*_args):
        raise ValueError("engine bug")

    monkeypatch.setattr(services, "analyze_sample", explode)

    assert legacy_analyze(api).status_code == 500
    (job,) = api.get("/api/jobs").json()["items"]
    assert (job["status"], job["error"]) == ("failed", services.ENGINE_ERROR_MESSAGE)


@pytest.mark.parametrize("path", ["/api/analyze", "/api/analyze-sample/sample_pe.exe"])
def test_a_failed_analysis_on_the_original_routes_is_audited(api, monkeypatch, path):
    def explode(*_args):
        raise ValueError("engine bug")

    monkeypatch.setattr(services, "analyze_sample", explode)
    files = {"file": ("x.exe", PE_BYTES)} if path == "/api/analyze" else None

    assert api.client.post(path, headers=api.analyst, files=files).status_code == 500

    (event,) = api.audit("evidence_uploaded")
    assert (event["actor_name"], event["outcome"]) == ("worker", "failure")


def test_the_original_route_still_works_if_linking_fails(api, monkeypatch):
    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("locked")

    monkeypatch.setattr(store, "add_submission", broken)

    response = legacy_analyze(api)

    assert response.status_code == 200
    assert api.platform.count("investigations") == 1 and api.platform.count("evidence_files") == 0


def test_analyzing_purged_content_again_clears_the_purge_mark(api):
    uploaded = api.upload(PE_BYTES, "a.exe").json()
    jobs.run_pending()
    api.client.delete(f"/api/evidence/{uploaded['evidence_id']}", headers=api.admin)

    legacy_analyze(api)

    body = api.get(f"/api/evidence/{uploaded['evidence_id']}").json()
    assert (body["stored"], body["purged_at"], body["purged_by"]) == (True, None, None)


def test_engine_log_messages_reach_the_platform_log():
    platform_handlers = logging.getLogger("ps02").handlers

    assert set(platform_handlers) <= set(logging.getLogger("static_analysis").handlers)


# ---------------------------------------------------------- dashboard additions

def test_health_states_the_upload_limit_of_each_kind(api):
    limits = api.client.get("/api/health").json()["upload_limits_bytes"]

    assert limits == {"file": settings.MAX_UPLOAD_SIZE_BYTES, "pcap": settings.MAX_PCAP_SIZE_BYTES,
                      "disk_image": settings.MAX_DISK_IMAGE_SIZE_BYTES}


def test_stats_count_jobs_by_module_and_those_still_waiting(api):
    api.upload(PE_BYTES, "a.exe")
    jobs.run_pending()
    api.upload(PCAP_HEAD, "b.pcap")

    body = api.get("/api/stats").json()

    assert body["jobs_by_module"] == {"static": 1, "network": 1, "disk": 0, "dynamic": 0}
    assert body["active_jobs"] == 1
    assert body["total_samples"] == 1                       # existing fields are unchanged
