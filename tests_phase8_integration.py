"""
Phase 8: concurrent analysis through the running server, database integrity after real
workloads, and the dashboard's API calls checked against the server's routes.
"""
import re
import sqlite3
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend import migrations
from backend.app import app
from tests_phase3_api import Api, reset_limits  # noqa: F401 - reset_limits is a fixture
from tests_phase3_core import PE_BYTES, platform  # noqa: F401 - platform is a fixture
from tests_phase3_network import answer, query, save
from backend.config import settings

FRONTEND_API = Path(__file__).parent / "frontend" / "src" / "api.js"


@pytest.fixture
def api(platform):
    return Api(platform)


def capture(tmp_path, number):
    """Every capture asks for the same shared name, plus one of its own."""
    packets = [query("shared.example.com"), answer("shared.example.com"),
               query(f"own{number}.example.com"), answer(f"own{number}.example.com")]
    return save(tmp_path, packets, name=f"c{number}.pcap").read_bytes()


def integrity(db):
    conn = sqlite3.connect(db)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        return (conn.execute("PRAGMA integrity_check").fetchone()[0],
                conn.execute("PRAGMA foreign_key_check").fetchall(),
                conn.execute("PRAGMA user_version").fetchone()[0])
    finally:
        conn.close()


# ----------------------------------------------------------------- concurrency

def test_many_uploads_at_once_are_all_analysed_by_the_running_server(api, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ANALYZE_PER_MINUTE", 1000)
    files = [(f"tool{n}.exe", PE_BYTES + bytes([n])) for n in range(6)]
    files += [(f"traffic{n}.pcap", capture(tmp_path, n)) for n in range(6)]
    errors, job_ids = [], []

    with TestClient(app) as live:                      # the dispatcher and its workers run
        def send(name, data):
            try:
                response = live.post("/api/evidence", headers=api.analyst, files={"file": (name, data)})
                assert response.status_code == 202, response.text
                job_ids.append(response.json()["jobs"][0]["id"])
            except Exception as exc:                    # reported below, with the others
                errors.append(f"{name}: {exc}")

        threads = [threading.Thread(target=send, args=item) for item in files]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert not errors and len(job_ids) == len(files)

        deadline = time.monotonic() + 120
        while True:
            states = [live.get(f"/api/jobs/{job_id}", headers=api.analyst).json() for job_id in job_ids]
            if all(job["status"] in ("success", "partial", "failed") for job in states):
                break
            assert time.monotonic() < deadline, [(j["file_name"], j["status"]) for j in states]
            time.sleep(0.2)

    assert {(job["module"], job["status"]) for job in states} == {("static", "success"), ("network", "success")}
    # one indicator row however many jobs found it at the same time, one sighting per job
    rows = api.platform.query("SELECT i.id, COUNT(s.id) FROM iocs i JOIN ioc_sightings s ON s.ioc_id = i.id "
                              "WHERE i.value = 'shared.example.com' GROUP BY i.id")
    assert rows == [(rows[0][0], 6)]
    assert api.platform.query("SELECT COUNT(*) FROM analysis_jobs WHERE status IN ('queued', 'running')") == [(0,)]
    assert integrity(api.platform.db) == ("ok", [], migrations.LATEST_VERSION)


def test_the_same_module_cannot_be_queued_twice_for_one_submission_at_once(api):
    uploaded = api.upload(PE_BYTES, "a.exe").json()
    answers = []

    def ask():
        answers.append(api.client.post("/api/jobs", headers=api.analyst,
                                       json={"submission_id": uploaded["submission_id"], "module": "static"}).status_code)

    threads = [threading.Thread(target=ask) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert answers == [409] * 5                 # the upload's own job is still queued
    assert api.platform.query("SELECT COUNT(*) FROM analysis_jobs") == [(1,)]


# ---------------------------------------------------------- database integrity

def test_the_database_is_consistent_after_the_full_workflow(api):
    case_id = api.client.post("/api/cases", headers=api.analyst, json={"title": "c"}).json()["id"]
    up = api.upload(PE_BYTES, "a.exe", case_id=case_id).json()
    from backend import jobs
    jobs.run_pending()
    api.client.post(f"/api/cases/{case_id}/reports", headers=api.analyst, json={})
    api.client.delete(f"/api/evidence/{up['evidence_id']}", headers=api.admin)
    api.client.delete(f"/api/analyses/{up['jobs'][0]['id']}", headers=api.admin)
    api.client.delete(f"/api/cases/{case_id}", headers=api.admin)

    assert integrity(api.platform.db) == ("ok", [], migrations.LATEST_VERSION)
    # nothing points at what was removed
    assert api.platform.query("SELECT COUNT(*) FROM reports") == [(0,)]
    assert api.platform.query("SELECT COUNT(*) FROM ioc_sightings s LEFT JOIN analysis_jobs j ON j.id = s.job_id "
                              "WHERE j.id IS NULL") == [(0,)]
    assert api.platform.query("SELECT COUNT(*) FROM iocs i WHERE NOT EXISTS "
                              "(SELECT 1 FROM ioc_sightings s WHERE s.ioc_id = i.id)") == [(0,)]


# ------------------------------------------------- dashboard calls vs routes

def dashboard_calls():
    """(method, path template) for every API call written in frontend/src/api.js."""
    source = FRONTEND_API.read_text(encoding="utf-8")
    calls = set()
    for call in re.finditer(r"(apiJson|postJson|apiFetch|fetch)\(\s*([`'])(.*?)\2(?=(.{0,120}))", source, re.S):
        kind, _quote, path, rest = call.groups()
        path = path.replace("${API_BASE}", "")
        if not path.startswith("/"):
            continue
        method = "post" if kind == "postJson" else "get"
        if found := re.search(r"method:\s*'(\w+)'", rest):
            method = found.group(1).lower()
        path = re.sub(r"\$\{queryString\(.*?\)\}|\?\$\{[^}]*\}", "", path)
        path = re.sub(r"\$\{[^}]*\}", "{}", path)
        calls.add((method, "/api" + path if not path.startswith("/api") else path))
    return calls


def test_every_call_the_dashboard_makes_exists_on_the_server():
    routes = set()
    for path, methods in app.openapi()["paths"].items():
        routes.update((method, re.sub(r"\{[^}]+\}", "{}", path)) for method in methods)
    calls = dashboard_calls()

    assert len(calls) >= 25, sorted(calls)            # the parser found the client's calls
    assert calls - routes == set()
