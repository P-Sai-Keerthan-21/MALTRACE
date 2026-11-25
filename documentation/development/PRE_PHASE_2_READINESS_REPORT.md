# Pre-Phase 2 Readiness Audit Report
## PS-02: Automated Malware Analysis & Threat Intelligence Platform

**Audit Date**: November 25, 2026  
**Auditor**: Senior Cybersecurity Architect & Application Security Auditor  
**Scope**: Independent Verification of Phase 0 (Stabilization) and Phase 1 (Backend Hardening)  
**Mode**: Verification-Only (No application source code modified)

---

## 1. Verification Summary

An independent security, functional, database, and regression audit was conducted across the Phase 0 and Phase 1 implementation.

- **Automated Regression Suites**: **77/77 checks passed** (52 static engine tests, 13 Phase 1 hardening tests, 12 backend integration checkpoints).
- **Frontend Production Build**: **Succeeded** (`vite build`, 965ms).
- **Database Integrity & Recovery**: SQLite WAL mode active; `PRAGMA integrity_check` returned `ok` on both live `data/investigations.db` (58 investigations, 2 users) and `data/investigations.db.bak` (20 investigations); non-destructive restore test passed.
- **Live Server HTTP Verification**: Verified SPA asset serving, unauthenticated `401` enforcement, JWT login, file upload analysis, search, export, and admin deletion against `http://127.0.0.1:8000`.
- **Browser UI Automation Limitation**: Automated Chrome DevTools browser testing was blocked because Chrome remote debugging (`DevToolsActivePort`) was unavailable on the host.

---

## 2. Authentication Audit Findings

Inspected: `backend/auth.py`, `backend/config.py`, `backend/app.py`, `frontend/src/api.js`, `frontend/src/App.jsx`, `frontend/src/components/LoginModal.jsx`.

| Check | Status | Findings |
| :--- | :---: | :--- |
| 1. Password hashing & scrypt parameters | **PASS** | Uses `hashlib.scrypt` (`n=16384, r=8, p=1, dklen=32`) with 16-byte random salt (`os.urandom(16)`) and constant-time `hmac.compare_digest`. (Note: `n=32768` is preferred for high-security deployments.) |
| 2. JWT signing & verification | **PASS** | Uses `PyJWT` (`HS256`) validating signature, `exp`, `iat`, `sub`, `role in {'analyst', 'admin'}`, and `type == 'access'`. |
| 3. JWT secret strength | **PASS (with caveat)** | Uses `secrets.token_urlsafe(32)` (256-bit entropy) when unset, masked via `SecretStr`. |
| 4. Missing-secret behavior | **MEDIUM RISK** | If `JWT_SECRET_KEY` is omitted from `.env`, an ephemeral per-process secret is generated. Server restarts invalidate all tokens, and multi-worker Uvicorn deployments will experience signature mismatches across workers. |
| 5. Default admin provisioning | **HIGH RISK** | `DEFAULT_ADMIN_PASSWORD` defaults to `"Admin@SOC2026!"` in `backend/config.py`. `seed_default_users()` seeds this predictable password on first run even if `ENVIRONMENT=production`. |
| 6. Default analyst provisioning | **HIGH RISK** | `DEFAULT_ANALYST_PASSWORD` defaults to `"Analyst@SOC2026!"` with the same predictable provisioning risk in production. |
| 7. Token expiration | **PASS** | Defaults to 60 minutes (`JWT_ACCESS_TOKEN_EXPIRE_MINUTES=60`); expired tokens are rejected with `401`. |
| 8. Role-based permissions | **PASS** | `analyst` can read/upload/analyze/export; `admin` is required for `DELETE /api/analyses/{id}`, `POST /api/quarantine/cleanup`, and `/api/auth/users`. |
| 9. Unauthorized API access | **PASS** | All endpoints except `/api/health`, `/api/auth/login`, and static SPA assets return `401` without a valid Bearer token. |
| 10. Frontend token handling | **PASS** | Token stored in `localStorage` (`soc_auth_token`), attached via `Authorization: Bearer` in `api.js`; export uses authenticated `fetch` + `Blob` download. |
| 11. Login and logout | **PASS** | `LoginModal.jsx` authenticates via `/api/auth/login`; `Header.jsx` `Sign Out` clears storage and resets state. |
| 12. Session expiration behavior | **PASS** | `401` responses trigger `clearAuth()` and dispatch `soc-unauthorized`, returning the user to `LoginModal`. |

**Critical Assessment**: Yes—if deployed without a `.env` override, the application **will** start with predictable default credentials (`Admin@SOC2026!`, `Analyst@SOC2026!`) and an ephemeral `JWT_SECRET_KEY`. A production startup guard is required before production deployment.

---

## 3. Quarantine Security Audit Findings

Inspected: `backend/services.py`, `backend/config.py`, `backend/database.py`, `backend/app.py`.

| Check | Status | Findings |
| :--- | :---: | :--- |
| 1. Server-generated filenames | **PASS** | Uses `{uuid4().hex}_{safe_name}.quarantine`. |
| 2. Path traversal prevention | **PASS** | `sanitize_filename()` strips directory components, null bytes, control chars, and dangerous characters; `.resolve()` containment check verifies path is inside `UPLOADS_DIR`. |
| 3. File size restrictions | **PASS** | Streaming 1 MB chunk reader enforces `MAX_UPLOAD_SIZE_BYTES` (100 MB) and unlinks partial files on overflow. |
| 4. Empty-file rejection | **PASS** | 0-byte uploads are unlinked and rejected with HTTP `400`. |
| 5. File permissions (Windows/Linux) | **LOW / INFO** | `os.chmod(path, stat.S_IREAD)` sets read-only (`FILE_ATTRIBUTE_READONLY` on Windows, `0o444` on POSIX). |
| 6. Storage outside public dirs | **PASS** | Stored in `data/quarantine_uploads/`, outside `frontend/dist/`. |
| 7. Sample retention | **PASS** | Controlled by `QUARANTINE_RETAIN_SAMPLES=True` and `QUARANTINE_RETENTION_HOURS=168`, recording `quarantine_path` in SQLite. |
| 8. Cleanup behavior | **LOW RISK** | `cleanup_expired_quarantine()` purges expired files by `mtime`, but is manual-only (`POST /api/quarantine/cleanup`) and does not check if an investigation is pinned/active. |
| 9. Active investigation preservation | **LOW BUG** | Deleting an investigation (`DELETE /api/analyses/{id}`) deletes the SQLite row but leaves the `.quarantine` file orphaned on disk. |
| 10. Unauthorized sample access | **PASS** | No endpoint serves raw quarantined bytes; bundled sample access requires `analyst` auth and root containment. |
| 11. SHA-256 integrity | **PASS** | Computed by static engine and verified on failed analyses via `_compute_sha256()`. |
| 12. Temporary file cleanup | **PASS** | Partial uploads, empty files, and failed analyses clean up temporary files via `_safe_unlink()`. |

**Execution-Isolation Assessment**: Read-only permissions (`stat.S_IREAD`) are **not** a complete execution-isolation mechanism (especially on Windows, where `FILE_ATTRIBUTE_READONLY` does not block execution, and on Linux where interpreters can still read `0o444` files). Actual safety relies on the `.quarantine` extension, non-execution by the static analysis engine, and storage outside web-served directories. Production dynamic analysis hosts should mount quarantine storage with `noexec,nosuid,nodev`.

---

## 4. Frontend Integration Audit Findings

- **Production Build**: `npm run build` succeeded (`dist/index.html`, `dist/assets/index-CgymGno7.css`, `dist/assets/index-CGo1o2cr.js`).
- **Live HTTP API & Asset Verification** (against `uvicorn` on `http://127.0.0.1:8000`):
  - `GET /` -> `200 OK` (SPA served)
  - `GET /assets/*` -> `200 OK`
  - `GET /api/health` -> `200 OK`
  - `GET /api/stats` (unauthenticated) -> `401 Unauthorized`
  - `POST /api/auth/login` -> `200 OK` (JWT issued)
  - `GET /api/auth/me` -> `200 OK` (`role: admin`)
  - `GET /api/stats` (authenticated) -> `200 OK`
  - `POST /api/analyze` (multipart file upload) -> `200 OK` (`no_detections`)
  - `GET /api/analyses/{id}` -> `200 OK`
  - `GET /api/analyses/{id}/export` -> `200 OK` (`Content-Disposition: attachment`)
  - `GET /api/analyses?search=live_audit` -> `200 OK` (`total: 1`)
  - `DELETE /api/analyses/{id}` -> `200 OK`
- **Browser UI Verification Gap**: Live Chrome DOM interaction and browser console inspection could not be executed because Chrome remote debugging (`DevToolsActivePort`) was not enabled on the host.

---

## 5. Database & Recovery Audit Findings

- **WAL Mode**: `PRAGMA journal_mode` on `data/investigations.db` returned `wal`.
- **Integrity**: `PRAGMA integrity_check` returned `ok` on `data/investigations.db` (`58` investigation records preserved, `2` user records persisted).
- **Backup & Restore**: `data/investigations.db.bak` passed `PRAGMA integrity_check` (`ok`, `20` records) and restored cleanly to a temporary test path without affecting the live database.
- **Concurrency**: 16 concurrent threaded reads verified with zero `database is locked` errors; `db_session()` enforces commit/rollback/close.

---

## 6. Full Regression Test Results

| Suite | Command | Result |
| :--- | :--- | :--- |
| Static Engine Unit Tests | `pytest static_analysis_engine/tests -v` | **52 passed** (2.23s) |
| Phase 1 Hardening Tests | `pytest tests_phase1_hardening.py -v` | **13 passed** (2.29s) |
| Backend Integration Suite | `python tests_backend.py` | **12/12 checkpoints passed** |
| Frontend Production Build | `cd frontend; npm run build` | **Succeeded** (965ms) |

---

## 7. Remaining Infrastructure Risks

| ID | Risk | Severity | Details |
| :--- | :--- | :---: | :--- |
| **RISK-01** | Predictable default bootstrap credentials | **HIGH** | `Admin@SOC2026!` / `Analyst@SOC2026!` used if `.env` omits them, even when `ENVIRONMENT=production`. |
| **RISK-02** | Ephemeral `JWT_SECRET_KEY` fallback | **MEDIUM** | Missing `JWT_SECRET_KEY` in `.env` causes session invalidation on restart and breaks multi-worker deployments. |
| **RISK-03** | In-memory rate limiting | **MEDIUM** | `SlidingWindowRateLimiter` is process-local; multi-worker/multi-node setups require Redis-backed rate limiting. |
| **RISK-04** | Orphaned `.quarantine` files on record deletion | **LOW** | `DELETE /api/analyses/{id}` removes the DB row without unlinking `quarantine_path`. |
| **RISK-05** | Manual quarantine cleanup | **LOW** | `cleanup_expired_quarantine()` requires manual admin trigger; no background scheduler yet. |
| **RISK-06** | `scrypt` cost parameter & `localStorage` JWT | **INFORMATIONAL** | `n=16384` could be raised to `32768`; `localStorage` relies on React XSS escaping (HttpOnly cookies optional for future hardening). |

---

## 8. Outstanding Bugs & Required Fixes

1. **Production Startup Guard (Required before production, recommended before Phase 2)**: Fail startup when `ENVIRONMENT=production` if `JWT_SECRET_KEY` is not explicitly configured or default bootstrap passwords are unchanged.
2. **Orphaned Quarantine Cleanup on Delete (Minor)**: Update `DELETE /api/analyses/{id}` to unlink the associated `.quarantine` file if `quarantine_path` is set.
3. **Manual Browser Walkthrough (Verification)**: Perform a manual UI click-through in Chrome on `http://127.0.0.1:8000` (login, sample analysis, upload, export, history delete, logout) to confirm zero browser console errors.

---

## 9. Phase 2 Readiness Decision

### **CONDITIONALLY APPROVED: Minor documented fixes required.**

Phase 0 and Phase 1 core hardening objectives are verified and all 77 automated checks pass. Phase 2 may proceed once the minor fixes above (production credential/JWT guard, orphaned `.quarantine` file cleanup on `DELETE /api/analyses/{id}`, and a manual browser UI check) are acknowledged or applied.
