"""
Phase 1.1 Security & Data Integrity Tests
Covers: Production secret/credential validation, development fallback warnings,
and path-safe quarantine cleanup on investigation deletion.
"""
import io
import os
import stat
import uuid
import logging
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.app import app
from backend.config import Settings, settings, UPLOADS_DIR
from backend.database import save_investigation, delete_investigation, get_investigation_by_id
from backend.rate_limit import rate_limiter
from backend.services import validate_quarantine_ref, delete_quarantined_sample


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


# --- Task 1: Production Configuration Security ---

def test_production_rejects_missing_jwt_secret():
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET_KEY=None,
            DEFAULT_ADMIN_PASSWORD="StrongAdmin!2026_Prod",
            DEFAULT_ANALYST_PASSWORD="StrongAnalyst!2026_Prod",
        )


def test_production_rejects_weak_or_placeholder_jwt_secret():
    for bad_secret in ["replace-with-strong-random-secret", "short", "a" * 40]:
        with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
            Settings(
                _env_file=None,
                ENVIRONMENT="production",
                JWT_SECRET_KEY=bad_secret,
                DEFAULT_ADMIN_PASSWORD="StrongAdmin!2026_Prod",
                DEFAULT_ANALYST_PASSWORD="StrongAnalyst!2026_Prod",
            )


def test_production_rejects_missing_or_default_bootstrap_passwords():
    strong_jwt = "X9k!mP2vQ7zL4nR8wT1yB6cF3hJ5dG0sA9eU2iO4"
    with pytest.raises(ValueError, match="DEFAULT_ADMIN_PASSWORD"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET_KEY=strong_jwt,
            DEFAULT_ADMIN_PASSWORD="Admin@SOC2026!",
            DEFAULT_ANALYST_PASSWORD="StrongAnalyst!2026_Prod",
        )

    with pytest.raises(ValueError, match="DEFAULT_ANALYST_PASSWORD"):
        Settings(
            _env_file=None,
            ENVIRONMENT="production",
            JWT_SECRET_KEY=strong_jwt,
            DEFAULT_ADMIN_PASSWORD="StrongAdmin!2026_Prod",
            DEFAULT_ANALYST_PASSWORD=None,
        )


def test_production_succeeds_with_strong_explicit_secrets():
    cfg = Settings(
        _env_file=None,
        ENVIRONMENT="production",
        JWT_SECRET_KEY="X9k!mP2vQ7zL4nR8wT1yB6cF3hJ5dG0sA9eU2iO4",
        DEFAULT_ADMIN_PASSWORD="StrongAdmin!2026_Prod",
        DEFAULT_ANALYST_PASSWORD="StrongAnalyst!2026_Prod",
    )
    assert cfg.ENVIRONMENT == "production"
    assert cfg._ephemeral_jwt_secret is False
    assert cfg._using_default_passwords is False


def test_development_defaults_work_and_secrets_never_in_repr():
    cfg = Settings(_env_file=None, ENVIRONMENT="development")
    assert cfg._ephemeral_jwt_secret is True
    assert cfg._using_default_passwords is True
    rendered = repr(cfg)
    assert cfg.JWT_SECRET_KEY.get_secret_value() not in rendered
    assert cfg.DEFAULT_ADMIN_PASSWORD.get_secret_value() not in rendered
    assert cfg.DEFAULT_ANALYST_PASSWORD.get_secret_value() not in rendered


# --- Task 2: Safe Quarantine File Cleanup ---

def test_admin_delete_removes_record_and_quarantine_file_leaving_unrelated_intact(client):
    admin_token = _login(
        client,
        settings.DEFAULT_ADMIN_USERNAME,
        settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Unrelated file in quarantine dir must remain untouched
    unrelated = UPLOADS_DIR / "unrelated_keep_me.quarantine"
    unrelated.write_bytes(b"unrelated")

    try:
        up = client.post(
            "/api/analyze",
            files={"file": ("cleanup_target.txt", io.BytesIO(b"clean test sample"), "text/plain")},
            headers=headers,
        )
        assert up.status_code == 200
        aid = up.json()["analysis_id"]
        detail = client.get(f"/api/analyses/{aid}", headers=headers).json()
        q_path = UPLOADS_DIR / detail["quarantine_path"]
        assert q_path.exists()

        del_res = client.delete(f"/api/analyses/{aid}", headers=headers)
        assert del_res.status_code == 200
        assert del_res.json()["quarantine_cleanup"] == "removed"
        assert not q_path.exists()
        assert unrelated.exists()
    finally:
        if unrelated.exists():
            unrelated.unlink()


def test_unauthorized_delete_rejected_and_preserves_quarantine_file(client):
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

    up = client.post(
        "/api/analyze",
        files={"file": ("rbac_keep.txt", io.BytesIO(b"rbac test"), "text/plain")},
        headers={"Authorization": f"Bearer {analyst_token}"},
    )
    assert up.status_code == 200
    aid = up.json()["analysis_id"]
    detail = client.get(f"/api/analyses/{aid}", headers={"Authorization": f"Bearer {admin_token}"}).json()
    q_path = UPLOADS_DIR / detail["quarantine_path"]

    try:
        assert client.delete(f"/api/analyses/{aid}").status_code == 401
        assert client.delete(f"/api/analyses/{aid}", headers={"Authorization": f"Bearer {analyst_token}"}).status_code == 403
        assert q_path.exists()
    finally:
        client.delete(f"/api/analyses/{aid}", headers={"Authorization": f"Bearer {admin_token}"})


def test_missing_quarantine_file_handled_safely(client):
    admin_token = _login(
        client,
        settings.DEFAULT_ADMIN_USERNAME,
        settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    aid = f"missing_{uuid.uuid4().hex[:12]}"
    save_investigation({
        "id": aid,
        "filename": "ghost.txt",
        "sha256": "0" * 64,
        "status": "success",
        "report": {"analysis_id": aid},
        "quarantine_path": f"{aid}_ghost.txt.quarantine",
    })

    del_res = client.delete(f"/api/analyses/{aid}", headers=headers)
    assert del_res.status_code == 200
    assert del_res.json()["quarantine_cleanup"] == "missing"
    assert get_investigation_by_id(aid) is None


def test_invalid_or_traversal_quarantine_path_rejected(client):
    for bad_ref in ["../outside.quarantine", "../../etc/passwd.quarantine", "sub/file.quarantine", "not_quarantine.txt"]:
        with pytest.raises(ValueError):
            validate_quarantine_ref(bad_ref)

    admin_token = _login(
        client,
        settings.DEFAULT_ADMIN_USERNAME,
        settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    aid = f"trav_{uuid.uuid4().hex[:12]}"
    save_investigation({
        "id": aid,
        "filename": "evil.txt",
        "sha256": "1" * 64,
        "status": "success",
        "report": {"analysis_id": aid},
        "quarantine_path": "../../evil.quarantine",
    })
    try:
        res = client.delete(f"/api/analyses/{aid}", headers=headers)
        assert res.status_code == 400
        assert get_investigation_by_id(aid) is not None
    finally:
        delete_investigation(aid)


def test_database_failure_does_not_delete_quarantine_file(client):
    admin_token = _login(
        client,
        settings.DEFAULT_ADMIN_USERNAME,
        settings.DEFAULT_ADMIN_PASSWORD.get_secret_value(),
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    aid = f"dbfail_{uuid.uuid4().hex[:12]}"
    q_name = f"{aid}_dbfail.quarantine"
    q_path = UPLOADS_DIR / q_name
    q_path.write_bytes(b"db failure preservation test")
    save_investigation({
        "id": aid,
        "filename": "dbfail.txt",
        "sha256": "2" * 64,
        "status": "success",
        "report": {"analysis_id": aid},
        "quarantine_path": q_name,
    })

    try:
        with patch("backend.app.delete_investigation", side_effect=RuntimeError("Simulated DB error")):
            res = client.delete(f"/api/analyses/{aid}", headers=headers)
            assert res.status_code == 500
            assert q_path.exists()
    finally:
        delete_investigation(aid)
        if q_path.exists():
            os.chmod(q_path, stat.S_IWRITE | stat.S_IREAD)
            q_path.unlink()


def test_filesystem_cleanup_failure_logged_and_recoverable(caplog):
    q_name = f"fsfail_{uuid.uuid4().hex[:8]}.quarantine"
    q_path = UPLOADS_DIR / q_name
    q_path.write_bytes(b"fs fail test")
    try:
        with caplog.at_level(logging.ERROR, logger="ps02"):
            with patch.object(Path, "unlink", side_effect=PermissionError("Locked by AV")):
                res = delete_quarantined_sample(q_name)
                assert res["status"] == "error"
                assert res["deleted"] is False
        assert any("Failed to remove quarantine artifact" in rec.message for rec in caplog.records)
        assert all(str(UPLOADS_DIR) not in rec.message for rec in caplog.records)
    finally:
        if q_path.exists():
            os.chmod(q_path, stat.S_IWRITE | stat.S_IREAD)
            q_path.unlink()
