"""
Phase 7: security fixes found by the review (docs/INTEGRATION_ARCHITECTURE.md, section 20).
"""
import asyncio
import json

import pytest
from pydantic import SecretStr

from backend import config, database, jobs, modules, services
from backend.app import app
from backend.config import settings
from backend.rate_limit import rate_limiter
from backend.upload_guard import UploadGuard
from tests_phase3_api import Api, reset_limits  # noqa: F401 - reset_limits is a fixture
from tests_phase3_core import PE_BYTES, platform  # noqa: F401 - platform is a fixture


@pytest.fixture
def api(platform):
    return Api(platform)


# ------------------------------------------------------------------- headers

def test_every_response_carries_protective_headers(api):
    for response in (api.client.get("/api/health"), api.get("/api/cases"), api.client.get("/api/nope")):
        headers = response.headers
        assert headers["x-content-type-options"] == "nosniff"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in headers["content-security-policy"]


def test_the_dashboard_page_may_only_load_its_own_code(api):
    if not (config.FRONTEND_DIST_DIR / "index.html").exists():
        pytest.skip("the dashboard has not been built")
    policy = api.client.get("/").headers["content-security-policy"]

    assert "default-src 'self'" in policy and "script-src 'self'" in policy
    assert "unsafe-eval" not in policy and "object-src 'none'" in policy


def test_a_report_download_keeps_its_own_stricter_policy(api):
    case_id = api.client.post("/api/cases", headers=api.analyst, json={"title": "c"}).json()["id"]
    report = api.client.post(f"/api/cases/{case_id}/reports", headers=api.analyst, json={}).json()

    policy = api.get(f"/api/reports/{report['id']}/download?format=html").headers["content-security-policy"]

    assert policy.startswith("sandbox; default-src 'none'")


# ------------------------------------------------- original upload route guard

def call_guard(path, headers):
    """Run the guard alone; returns (status, whether the body was read, whether the app was reached)."""
    state = {"read": False, "app": False, "status": None}

    async def inner(scope, receive, send):
        state["app"] = True

    async def receive():
        state["read"] = True
        return {"type": "http.request", "body": b"x", "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            state["status"] = message["status"]

    scope = {"type": "http", "method": "POST", "path": path,
             "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]}
    asyncio.run(UploadGuard(inner)(scope, receive, send))
    return state["status"], state["read"], state["app"]


@pytest.mark.parametrize("path", ["/api/evidence", "/api/analyze"])
def test_uploads_without_a_valid_token_are_refused_unread(path):
    for headers in ({}, {"Authorization": "Bearer not-a-token"}):
        assert call_guard(path, headers) == (401, False, False)


def test_an_original_route_upload_over_its_limit_is_refused_unread(api):
    token = api.analyst["Authorization"]
    too_big = str(settings.MAX_UPLOAD_SIZE_BYTES + 1024 * 1024)

    assert call_guard("/api/analyze", {"Authorization": token, "Content-Length": too_big}) == (413, False, False)
    assert call_guard("/api/analyze", {"Authorization": token, "Content-Length": "100"})[2] is True


# ---------------------------------------------------- server paths in errors

def test_engine_errors_never_show_where_the_file_is_stored(api, monkeypatch):
    real = services.analyze_file

    def failing_stage(path, config, declared_name=None):
        report = real(path, config, declared_name=declared_name)
        report["errors"].append({"stage": "strings", "error_type": "PermissionError",
                                 "message": f"[Errno 13] Permission denied: '{path}'"})
        report["warnings"].append(f"Could not read {path} completely")
        return report

    monkeypatch.setattr(services, "analyze_file", failing_stage)
    uploaded = api.upload(PE_BYTES, "a.exe").json()
    jobs.run_pending()
    legacy = api.client.post("/api/analyze", headers=api.analyst, files={"file": ("b.exe", PE_BYTES)}).json()

    job_id = uploaded["jobs"][0]["id"]
    record = api.get(f"/api/analyses/{legacy['analysis_id']}").json()
    # An existing field the original routes have always returned: the quarantine copy's own name, no folder
    stored_name = record.pop("quarantine_path")
    assert "/" not in stored_name and "\\" not in stored_name
    seen = json.dumps([legacy, api.get(f"/api/jobs/{job_id}/result").json(), record,
                       api.get(f"/api/analyses/{legacy['analysis_id']}/export").json()])
    assert ".quarantine" not in seen and str(api.platform.root).replace("\\", "\\\\") not in seen
    assert "Permission denied: '<stored file>'" in seen


def test_records_stored_before_the_fix_are_cleaned_when_read(api):
    record = services.failure_record("ab" * 32, 10, "old.exe", "worker")
    record["report"]["errors"] = [
        {"stage": "x", "error_type": "OSError", "message": r"cannot open C:\srv\data\quarantine_uploads\1_old.exe.quarantine"},
        {"stage": "y", "error_type": "OSError", "message": "cannot open /srv/data/quarantine_uploads/1_old.exe.quarantine now"},
    ]
    record["report"]["warnings"] = [r"read D:\other\place\file.bin failed"]
    database.save_investigation(record)

    report = api.get(f"/api/analyses/{record['id']}").json()["report"]

    assert [e["message"] for e in report["errors"]] == ["cannot open <stored file>", "cannot open <stored file> now"]
    assert report["warnings"] == ["read <server path> failed"]


# ------------------------------------------------------------ sandbox address

def test_production_needs_an_encrypted_sandbox_address(monkeypatch):
    monkeypatch.setattr(settings, "SANDBOX_ENABLED", True)
    monkeypatch.setattr(settings, "SANDBOX_API_KEY", SecretStr("t"))
    monkeypatch.setattr(settings, "SANDBOX_API_URL", "http://cape.internal.test:8000")
    assert modules.availability("dynamic") == (True, "")         # development: allowed, and documented

    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    available, reason = modules.availability("dynamic")
    assert not available and "https" in reason and "cape.internal" not in reason

    monkeypatch.setattr(settings, "SANDBOX_API_URL", "https://cape.internal.test:8000")
    assert modules.availability("dynamic") == (True, "")


# --------------------------------------------------------------- rate limits

def test_report_generation_is_rate_limited(api, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ANALYZE_PER_MINUTE", 2)
    rate_limiter.reset()
    case_id = api.client.post("/api/cases", headers=api.analyst, json={"title": "c"}).json()["id"]

    codes = [api.client.post(f"/api/cases/{case_id}/reports", headers=api.analyst, json={}).status_code
             for _ in range(3)]

    assert codes == [201, 201, 429]

