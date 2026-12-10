"""
Phase 1 Backend Hardening & Security Test Suite
Covers: Threadpool async execution, SQLite WAL concurrency, Strict CORS,
Environment Config, JWT Auth & RBAC, Upload/Quarantine Security, Rate Limiting,
and Secret-Redacting Logging / Error Handling.
"""
import io
import os
import stat
import time
import logging
import concurrent.futures
from datetime import datetime, timedelta, timezone

import jwt
import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend.config import settings, UPLOADS_DIR
from backend.database import get_db_connection, get_stats
from backend.auth import hash_password, verify_password, create_access_token
from backend.services import sanitize_filename, cleanup_expired_quarantine
from backend.rate_limit import rate_limiter
from backend.logging_config import SecretRedactingFilter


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


# --- Task 2: SQLite WAL & Concurrency ---

def test_sqlite_wal_mode_enabled():
    conn = get_db_connection()
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert mode.lower() == "wal"
    finally:
        conn.close()


def test_sqlite_concurrent_reads_no_lock():
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(get_stats) for _ in range(16)]
        results = [f.result() for f in futures]
    assert len(results) == 16
    assert all("total_samples" in r for r in results)


# --- Task 3: Strict CORS ---

def test_cors_allows_configured_origin_and_blocks_unknown(client):
    allowed = client.options(
        "/api/health",
        headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"},
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"

    disallowed = client.options(
        "/api/health",
        headers={"Origin": "https://evil.example.com", "Access-Control-Request-Method": "GET"},
    )
    assert disallowed.headers.get("access-control-allow-origin") is None


# --- Task 4: Environment Settings & Secret Masking ---

def test_settings_mask_secrets_in_repr():
    rendered = repr(settings)
    assert settings.JWT_SECRET_KEY.get_secret_value() not in rendered
    assert settings.DEFAULT_ADMIN_PASSWORD.get_secret_value() not in rendered
    assert settings.DEFAULT_ANALYST_PASSWORD.get_secret_value() not in rendered


# --- Task 5: Authentication & RBAC ---

def test_password_hashing_and_verification():
    hashed = hash_password("StrongPass!2026")
    assert hashed.startswith("scrypt$")
    assert verify_password("StrongPass!2026", hashed) is True
    assert verify_password("WrongPass!2026", hashed) is False


def test_unauthenticated_requests_rejected(client):
    assert client.get("/api/stats").status_code == 401
    assert client.get("/api/analyses").status_code == 401
    assert client.post("/api/analyze-sample/sample_clean.txt").status_code == 401
    assert client.delete("/api/analyses/nonexistent").status_code == 401


def test_expired_and_invalid_jwt_rejected(client):
    expired_payload = {
        "sub": "usr_123",
        "username": "analyst",
        "role": "analyst",
        "type": "access",
        "iat": int((datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()),
        "exp": int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()),
    }
    expired_token = jwt.encode(
        expired_payload,
        settings.JWT_SECRET_KEY.get_secret_value(),
        algorithm=settings.JWT_ALGORITHM,
    )
    res = client.get("/api/stats", headers={"Authorization": f"Bearer {expired_token}"})
    assert res.status_code == 401

    bad_res = client.get("/api/stats", headers={"Authorization": "Bearer invalid.jwt.token"})
    assert bad_res.status_code == 401


def test_rbac_analyst_vs_admin(client):
    analyst_token = _login(
        client,
        settings.DEFAULT_ANALYST_USERNAME,
        settings.DEFAULT_ANALYST_PASSWORD.get_secret_value(),
    )
    admin_token = _login(
        client,
        settings.DEFAULT_ADMIN_USERNAME,
        settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
    )

    # Analyst can analyze & read
    sample_res = client.post(
        "/api/analyze-sample/sample_clean.txt",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert sample_res.status_code == 200
    analysis_id = sample_res.json()["analysis_id"]

    # Analyst CANNOT delete or list users
    del_forbidden = client.delete(
        f"/api/analyses/{analysis_id}",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert del_forbidden.status_code == 403

    users_forbidden = client.get(
        "/api/auth/users",
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert users_forbidden.status_code == 403

    # Admin CAN delete
    del_ok = client.delete(
        f"/api/analyses/{analysis_id}",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert del_ok.status_code == 200


# --- Task 6: Upload, Quarantine, Retention & Rate Limiting ---

def test_filename_sanitization():
    assert sanitize_filename("../../etc/passwd") == "passwd"
    assert sanitize_filename("evil\x00file|name?.exe") == "evilfile_name_.exe"
    assert sanitize_filename("...") .startswith("sample_")


def test_empty_upload_rejected(client):
    analyst_token = _login(
        client,
        settings.DEFAULT_ANALYST_USERNAME,
        settings.DEFAULT_ANALYST_PASSWORD.get_secret_value(),
    )
    res = client.post(
        "/api/analyze",
        files={"file": ("empty.bin", io.BytesIO(b""), "application/octet-stream")},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert res.status_code == 400


def test_upload_stored_non_executable_and_cleanup(client):
    admin_token = _login(
        client,
        settings.DEFAULT_ADMIN_USERNAME,
        settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
    )
    payload = b"Benign test text for quarantine retention check."
    res = client.post(
        "/api/analyze",
        files={"file": ("../../quarantine_test.txt", io.BytesIO(payload), "text/plain")},
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["file"]["name"] == "quarantine_test.txt"
    assert "path" not in data["file"]

    # Verify quarantined file exists with .quarantine suffix and read-only mode
    detail = client.get(
        f"/api/analyses/{data['analysis_id']}",
        headers={"Authorization": f"Bearer {admin_token}"},
    ).json()
    q_name = detail.get("quarantine_path")
    assert q_name and q_name.endswith(".quarantine")
    q_path = UPLOADS_DIR / q_name
    assert q_path.exists()
    assert not (q_path.stat().st_mode & stat.S_IWRITE)

    # Clean up test record (which now also safely removes the quarantined file)
    client.delete(f"/api/analyses/{data['analysis_id']}", headers={"Authorization": f"Bearer {admin_token}"})
    assert not q_path.exists()

    # Verify expired quarantine cleanup works
    old_file = UPLOADS_DIR / "expired_test.quarantine"
    old_file.write_bytes(b"old")
    old_ts = time.time() - 7200
    os.utime(old_file, (old_ts, old_ts))
    cleanup_res = cleanup_expired_quarantine(max_age_hours=1)
    assert cleanup_res["removed_files"] >= 1
    assert not old_file.exists()


def test_rate_limiting_enforced(client):
    analyst_token = _login(
        client,
        settings.DEFAULT_ANALYST_USERNAME,
        settings.DEFAULT_ANALYST_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {analyst_token}"}
    # Exhaust analyze limit
    for _ in range(settings.RATE_LIMIT_ANALYZE_PER_MINUTE):
        r = client.post("/api/analyze-sample/sample_clean.txt", headers=headers)
        assert r.status_code == 200
        # Clean up created record? Keep lightweight; rate limit triggers next
    blocked = client.post("/api/analyze-sample/sample_clean.txt", headers=headers)
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers


# --- Task 7: Secret Redaction in Logs ---

def test_log_secret_redaction():
    flt = SecretRedactingFilter()
    record = logging.LogRecord(
        name="ps02",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abc.def password=MySecret123",
        args=(),
        exc_info=None,
    )
    flt.filter(record)
    assert "eyJhbGciOiJIUzI1NiJ9" not in record.msg
    assert "MySecret123" not in record.msg
    assert "[REDACTED]" in record.msg


@pytest.mark.parametrize("line", [
    # The comma-separated form .env.example uses
    "ALLOWED_ORIGINS=http://127.0.0.1:8000,http://localhost:5173",
    # The JSON list form
    'ALLOWED_ORIGINS=["http://127.0.0.1:8000","http://localhost:5173"]',
])
def test_allowed_origins_read_from_env_file_in_both_forms(tmp_path, monkeypatch, line):
    from backend.config import Settings
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(line + "\n", encoding="utf-8")
    loaded = Settings(_env_file=str(env_file))
    assert loaded.ALLOWED_ORIGINS == ["http://127.0.0.1:8000", "http://localhost:5173"]


def test_env_example_loads_without_errors(monkeypatch):
    from backend.config import BASE_DIR, Settings
    monkeypatch.delenv("ALLOWED_ORIGINS", raising=False)
    loaded = Settings(_env_file=str(BASE_DIR / ".env.example"))
    assert "http://127.0.0.1:8000" in loaded.ALLOWED_ORIGINS
