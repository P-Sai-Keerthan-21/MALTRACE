# Bug, Vulnerability & Code Quality Audit Report

**Project**: PS-02: Automated Malware Analysis & Threat Intelligence Platform  
**Audit Timestamp**: November 2026  
**Auditor**: Senior Cybersecurity Architect, Code Auditor & Malware Analysis Engineer  

---

## 1. Executive Summary of Audit Findings

A comprehensive static security audit, dependency review, code quality analysis, and runtime performance assessment were conducted on the codebase.

### Vulnerability & Defect Summary Count

| Severity | Security Vulnerabilities | Code Quality Defects | Performance Limitations | Total Issues |
| :---: | :---: | :---: | :---: | :---: |
| **CRITICAL** | 0 | 0 | 0 | **0** |
| **HIGH** | 0 | 0 | 1 | **1** |
| **MEDIUM** | 2 | 1 | 2 | **5** |
| **LOW** | 3 | 3 | 1 | **7** |
| **TOTAL** | **5** | **4** | **4** | **13** |

* **Zero Critical Vulnerabilities**: The application strictly enforces non-execution of malware samples, uses chunked streaming file handling, applies path-traversal sanitization, and has no direct remote code execution vectors.
* **Primary Areas for Improvement**: Absence of API authentication (open endpoints), synchronous request-loop execution during analysis, lack of Celery/Redis background task queues, and SQLite database write concurrency.

---

## 2. Security Vulnerabilities & Exposure Audit

### SEC-01: Absence of Authentication and Role-Based Access Control (RBAC)
* **Severity**: **MEDIUM**
* **Status**: **RESOLVED (Phase 1)**
* **Resolution**: Implemented `scrypt` salted password hashing and `PyJWT` Bearer token authentication in `backend/auth.py`, `users` table in `backend/database.py`, `analyst`/`admin` RBAC dependencies on all protected endpoints in `backend/app.py`, and frontend `LoginModal.jsx` + `api.js` Bearer flow.

---

### SEC-02: Permissive Cross-Origin Resource Sharing (CORS) Configuration
* **Severity**: **MEDIUM**
* **Status**: **RESOLVED (Phase 1)**
* **Resolution**: Replaced wildcard `allow_origins=["*"]` with explicitly configured `settings.ALLOWED_ORIGINS` from `backend/config.py` and restricted `allow_methods` and `allow_headers`.

---

### SEC-03: Ephemeral File Deletion Prevents Chain of Custody & Dynamic Re-analysis
* **Severity**: **LOW**
* **Status**: **RESOLVED (Phase 1 & 1.1)**
* **Resolution**: Quarantined samples are stored with a `.quarantine` suffix and read-only permissions (`stat.S_IREAD`), retained per `QUARANTINE_RETAIN_SAMPLES` / `QUARANTINE_RETENTION_HOURS`, and deleted safely via `validate_quarantine_ref()` + `delete_quarantined_sample()` when an investigation is deleted (`DELETE /api/analyses/{id}`). Note: `.quarantine` and read-only permissions are not OS-level execution isolation; Linux production hosts should mount quarantine storage with `noexec` and dynamic analysis must run in isolated sandboxes.

---

### SEC-04: Lack of API Rate Limiting on File Submissions
* **Severity**: **LOW**
* **Status**: **RESOLVED (Phase 1)**
* **Resolution**: Implemented thread-safe `SlidingWindowRateLimiter` in `backend/rate_limit.py` protecting `/api/auth/login`, `/api/analyze`, and `/api/analyze-sample/{sample_name}` with HTTP `429` + `Retry-After`.

---

### SEC-05: Path Extension Reliance in FileDropzone Client-Side UI
* **Severity**: **LOW**
* **Status**: **POTENTIAL RISK**
* **Affected File**: `frontend/src/components/FileDropzone.jsx`
* **Code Location**: Lines 31–37
* **Why it is a problem**: While the backend accurately detects file types via magic bytes (`analyzer/file_type.py`), the frontend dropzone relies partially on file extension regex for visual hints. Attackers frequently disguise PE files as `.jpg` or `.txt`.
* **Recommended Solution**: Ensure the frontend does not block uploads of files with misleading extensions; allow all files to proceed to backend magic-byte classification.

---

## 3. Performance & Concurrency Audit

### PERF-01: Synchronous Analysis Pipeline Blocking the ASGI Worker Loop
* **Severity**: **HIGH**
* **Status**: **RESOLVED (Phase 1)**
* **Resolution**: Wrapped `run_static_analysis` and `stage_bundled_sample` in `fastapi.concurrency.run_in_threadpool` for both `POST /api/analyze` and `POST /api/analyze-sample/{sample_name}` in `backend/app.py`.

---

### PERF-02: SQLite Concurrency Under High Simultaneous Write Volume
* **Severity**: **MEDIUM**
* **Status**: **RESOLVED (Phase 1)**
* **Resolution**: Enabled `PRAGMA journal_mode=WAL;`, `PRAGMA synchronous=NORMAL;`, `PRAGMA busy_timeout=30000;`, `timeout=30.0`, and `db_session()` context-managed transactions in `backend/database.py`.

---

### PERF-03: In-Memory JSON Deserialization of Large Reports
* **Severity**: **MEDIUM**
* **Status**: **POTENTIAL RISK**
* **Affected File**: `backend/database.py`
* **Code Location**: Lines 130–135 (`get_investigation_by_id`)
* **Why it is a problem**: `report_json` stores the complete static analysis output, including up to 1,000 extracted strings. Deserializing large JSON reports for multiple concurrent history requests increases memory overhead.
* **Recommended Solution**: Store strings in a normalized child table `investigation_strings` and query them on-demand via pagination rather than loading all strings in the initial report query.

---

### PERF-04: Large Array Rendering in Strings Explorer
* **Severity**: **LOW**
* **Status**: **CONFIRMED**
* **Affected File**: `frontend/src/components/AnalysisReport.jsx`
* **Code Location**: Lines 452–495
* **Why it is a problem**: Rendering up to 500 table rows directly in the DOM without virtual scrolling can produce minor rendering lag on lower-spec analyst workstations.
* **Recommended Solution**: Integrate `@tanstack/react-virtual` or `react-window` for virtualized DOM rendering of extracted strings.

---

## 4. Code Quality & Architectural Integrity Audit

### CQ-01: Disconnected Scaffolded Stylesheet (`frontend/src/App.css`)
* **Severity**: **LOW**
* **Status**: **CONFIRMED**
* **Affected File**: `frontend/src/App.css`
* **Code Location**: Entire file (2,891 bytes)
* **Why it is a problem**: Scaffolded during initial Vite setup. The application styling is completely defined in `frontend/src/index.css` via Tailwind CSS v4, leaving `App.css` as unused legacy code.
* **Recommended Solution**: Safely remove `frontend/src/App.css` or archive it.

---

### CQ-02: Missing `.env` Configuration File & Hardcoded Constants
* **Severity**: **LOW**
* **Status**: **RESOLVED (Phase 1)**
* **Resolution**: Integrated `pydantic-settings` in `backend/config.py` with `.env.example` and `SecretStr` masking.

---

### CQ-03: Lack of Formal Git Version Control in Workspace
* **Severity**: **MEDIUM**
* **Status**: **RESOLVED (Phase 0)**
* **Resolution**: Initialized Git repository, configured `.gitignore`, and committed the Phase 0 baseline.

---

### CQ-04: Missing Automated CI/CD Workflows
* **Severity**: **LOW**
* **Status**: **CONFIRMED**
* **Affected File**: `.github/workflows/` (Missing)
* **Why it is a problem**: No automated testing runs when code is committed. Regressions in parser logic or frontend build breaks could go unnoticed.
* **Recommended Solution**: Add a GitHub Actions workflow executing `pytest static_analysis_engine/tests`, `python tests_backend.py`, and `cd frontend && npm run build`.
