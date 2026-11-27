"""
Phase 2 Backend Performance & Normalized Strings Tests (PERF-03 / PERF-04)
"""
import io
import time
import uuid
import sqlite3

import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend.config import settings, DATABASE_PATH
from backend.database import save_investigation, delete_investigation, get_db_connection
from backend.rate_limit import rate_limiter


@pytest.fixture(autouse=True)
def reset_limits():
    rate_limiter.reset()
    yield
    rate_limiter.reset()


@pytest.fixture
def client():
    return TestClient(app, raise_server_exceptions=False)


def _login(client: TestClient, username: str, password: str) -> str:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_strings_endpoint_requires_auth(client):
    assert client.get("/api/analyses/any-id/strings").status_code == 401


def test_normalized_strings_persistence_pagination_search_and_cascade(client):
    admin_token = _login(
        client,
        settings.DEFAULT_ADMIN_USERNAME,
        settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Analyze sample_pe.exe so real strings are extracted and normalized
    res = client.post("/api/analyze-sample/sample_pe.exe", headers=headers)
    assert res.status_code == 200
    aid = res.json()["analysis_id"]

    try:
        # Verify normalized rows exist in investigation_strings
        conn = get_db_connection()
        try:
            norm_count = conn.execute(
                "SELECT COUNT(*) FROM investigation_strings WHERE investigation_id = ?", (aid,)
            ).fetchone()[0]
            assert norm_count > 0
        finally:
            conn.close()

        # Verify pagination
        page1 = client.get(f"/api/analyses/{aid}/strings", params={"limit": 5, "offset": 0}, headers=headers)
        assert page1.status_code == 200
        d1 = page1.json()
        assert d1["source"] == "normalized"
        assert len(d1["items"]) <= 5
        assert d1["total"] == norm_count

        # Verify encoding filter
        ascii_res = client.get(
            f"/api/analyses/{aid}/strings", params={"encoding": "ascii", "limit": 10}, headers=headers
        )
        assert ascii_res.status_code == 200
        assert all(item["encoding"] == "ASCII" for item in ascii_res.json()["items"])

        # Verify search filter
        search_res = client.get(
            f"/api/analyses/{aid}/strings", params={"search": "VirtualAllocEx"}, headers=headers
        )
        assert search_res.status_code == 200
        assert search_res.json()["total"] >= 1
        assert any("VirtualAllocEx" in item["value"] for item in search_res.json()["items"])

        # Verify JSON export still hydrates strings
        exp = client.get(f"/api/analyses/{aid}/export", headers=headers)
        assert exp.status_code == 200
        exp_json = exp.json()
        assert len(exp_json["strings"]["ascii"]) > 0

        # Delete investigation and verify cascade cleanup of investigation_strings
        del_res = client.delete(f"/api/analyses/{aid}", headers=headers)
        assert del_res.status_code == 200
        conn = get_db_connection()
        try:
            rem = conn.execute(
                "SELECT COUNT(*) FROM investigation_strings WHERE investigation_id = ?", (aid,)
            ).fetchone()[0]
            assert rem == 0
        finally:
            conn.close()
    finally:
        delete_investigation(aid)


def test_legacy_report_json_fallback_without_normalized_rows(client):
    analyst_token = _login(
        client,
        settings.DEFAULT_ANALYST_USERNAME,
        settings.DEFAULT_ANALYST_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {analyst_token}"}
    aid = f"legacy_{uuid.uuid4().hex[:12]}"

    # Insert legacy row directly without normalized investigation_strings
    legacy_report = {
        "analysis_id": aid,
        "status": "success",
        "strings": {
            "ascii": [{"offset": 16, "value": "legacy_http_c2"}, {"offset": 48, "value": "benign_str"}],
            "utf16le": [{"offset": 128, "value": "WideLegacyAPI"}],
        },
    }
    import json
    conn = get_db_connection()
    try:
        conn.execute(
            """
            INSERT INTO investigations (id, filename, sha256, status, created_at, report_json)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (aid, "legacy.exe", "a" * 64, "success", "2026-11-18T00:00:00Z", json.dumps(legacy_report)),
        )
        conn.commit()
    finally:
        conn.close()

    try:
        res = client.get(f"/api/analyses/{aid}/strings", params={"search": "legacy"}, headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["source"] == "legacy_fallback"
        assert data["total"] == 2
        assert len(data["items"]) == 2
    finally:
        delete_investigation(aid)


def test_large_dataset_pagination_performance(client):
    analyst_token = _login(
        client,
        settings.DEFAULT_ANALYST_USERNAME,
        settings.DEFAULT_ANALYST_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {analyst_token}"}
    aid = f"perf_{uuid.uuid4().hex[:12]}"

    large_ascii = [{"offset": i * 16, "value": f"extracted_token_{i}_payload"} for i in range(2500)]
    save_investigation({
        "id": aid,
        "filename": "large_sample.bin",
        "sha256": "b" * 64,
        "status": "success",
        "report": {"analysis_id": aid, "strings": {"ascii": large_ascii, "utf16le": []}},
    })

    try:
        t0 = time.perf_counter()
        res = client.get(
            f"/api/analyses/{aid}/strings",
            params={"limit": 100, "offset": 1000, "search": "token_10"},
            headers=headers,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert res.status_code == 200
        data = res.json()
        assert data["source"] == "normalized"
        assert data["total"] > 0
        assert len(data["items"]) <= 100
        assert elapsed_ms < 500
    finally:
        delete_investigation(aid)
