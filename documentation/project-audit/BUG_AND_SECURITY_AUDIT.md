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
* **Status**: **CONFIRMED**
* **Affected File**: `backend/app.py`
* **Code Location**: Lines 45–195 (All endpoints: `/api/analyze`, `/api/analyses`, `/api/analyses/{id}`)
* **Why it is a problem**: Currently, all REST API endpoints are public and unauthenticated. Any client capable of reaching port 8000 on the network can upload files for analysis, view historical forensic records, download JSON reports, or delete records from the investigation vault.
* **Recommended Solution**:
  1. Implement OAuth2 with JWT bearer tokens (`fastapi.security.OAuth2PasswordBearer`).
  2. Create an `analysts` database table with salted password hashes (Argon2id or bcrypt).
  3. Define RBAC scopes: `analyst:read`, `analyst:upload`, and `admin:delete`. Require `admin:delete` to invoke `DELETE /api/analyses/{id}`.

---

### SEC-02: Permissive Cross-Origin Resource Sharing (CORS) Configuration
* **Severity**: **MEDIUM**
* **Status**: **CONFIRMED**
* **Affected File**: `backend/app.py`
* **Code Location**: Lines 36–42
  ```python
  app.add_middleware(
      CORSMiddleware,
      allow_origins=["*"],
      allow_credentials=True,
      allow_methods=["*"],
      allow_headers=["*"],
  )
  ```
* **Why it is a problem**: Wildcard `allow_origins=["*"]` allows any third-party malicious website visited in the analyst's browser to execute unauthorized cross-origin requests against `http://127.0.0.1:8000`, potentially leaking investigation hashes or submitting arbitrary payloads.
* **Recommended Solution**: Restrict origins to explicitly authorized endpoints (e.g., `allow_origins=["http://127.0.0.1:8000", "http://localhost:5173"]`).

---

### SEC-03: Ephemeral File Deletion Prevents Chain of Custody & Dynamic Re-analysis
* **Severity**: **LOW**
* **Status**: **CONFIRMED**
* **Affected File**: `backend/services.py`
* **Code Location**: Lines 116–120
  ```python
  try:
      if file_path.exists():
          file_path.unlink()
  except Exception:
      pass
  ```
* **Why it is a problem**: Deleting the quarantined sample immediately following static analysis saves disk space, but prevents subsequent dynamic sandbox execution (Milestone 2) unless the user re-uploads the sample. In legal forensic investigations, destroying the analyzed artifact breaks chain of custody.
* **Recommended Solution**: Retain quarantined samples in `data/quarantine_uploads/` under restricted read-only permissions (`0o400`), encrypted at rest with AES-256, and provide an investigator configuration option to archive or securely wipe samples.

---

### SEC-04: Lack of API Rate Limiting on File Submissions
* **Severity**: **LOW**
* **Status**: **POTENTIAL RISK**
* **Affected File**: `backend/app.py`
* **Code Location**: Line 73 (`POST /api/analyze`)
* **Why it is a problem**: Without rate limiting, an automated script could flood the endpoint with hundreds of simultaneous 100MB files, exhausting server memory, CPU cores during YARA compilation, or disk storage.
* **Recommended Solution**: Implement `slowapi` or Redis-backed token-bucket rate limiting (e.g., maximum 10 analysis submissions per minute per IP address).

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
* **Status**: **CONFIRMED**
* **Affected File**: `backend/app.py`
* **Code Location**: Lines 102–104
  ```python
  try:
      report = run_static_analysis(saved_path, safe_filename)
      return JSONResponse(status_code=200, content=report)
  ```
* **Why it is a problem**: `run_static_analysis` is CPU and IO bound. In FastAPI, defining `async def analyze_file_endpoint(...)` and calling a synchronous, blocking function directly inside the async function blocks the event loop thread. If one user uploads a 95MB sample that takes 15 seconds to scan, all other API requests (such as dashboard stats or investigation history pagination) stall until the scan completes.
* **Recommended Solution**:
  1. Wrap synchronous analysis in `fastapi.concurrency.run_in_threadpool`:
     ```python
     report = await run_in_threadpool(run_static_analysis, saved_path, safe_filename)
     ```
  2. For production scalability, migrate long-running jobs to Celery with Redis as the broker and return an asynchronous task ID (`202 Accepted`).

---

### PERF-02: SQLite Concurrency Under High Simultaneous Write Volume
* **Severity**: **MEDIUM**
* **Status**: **POTENTIAL RISK**
* **Affected File**: `backend/database.py`
* **Code Location**: Lines 8–11 (`get_db_connection`)
* **Why it is a problem**: SQLite utilizes file-level write locking. If multiple analysts submit samples concurrently, concurrent write operations to `investigations.db` can encounter `sqlite3.OperationalError: database is locked`.
* **Recommended Solution**:
  1. Configure WAL (Write-Ahead Logging) mode on startup: `PRAGMA journal_mode=WAL;`.
  2. Increase timeout: `sqlite3.connect(DATABASE_PATH, timeout=30.0)`.
  3. For multi-node deployments, migrate to PostgreSQL.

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
* **Status**: **CONFIRMED**
* **Affected File**: `backend/config.py`
* **Code Location**: Lines 15–28
* **Why it is a problem**: Configuration values like `MAX_UPLOAD_SIZE_BYTES`, `DATABASE_PATH`, and port numbers are defined in code. In production environments, administrators need to tune parameters using environment variables without modifying source files.
* **Recommended Solution**: Integrate `pydantic-settings` to read environment variables from a `.env` file with sensible fallbacks.

---

### CQ-03: Lack of Formal Git Version Control in Workspace
* **Severity**: **MEDIUM**
* **Status**: **CONFIRMED**
* **Affected File**: Workspace Root
* **Why it is a problem**: No `.git` directory exists in the workspace. Code changes are not tracked by commit history, branch management is unavailable, and automated change rollbacks are impossible.
* **Recommended Solution**: Initialize git (`git init`), configure `.gitignore` (ignoring `.venv`, `node_modules`, `data/*.db`, `data/quarantine_uploads/*`), and commit the baseline code.

---

### CQ-04: Missing Automated CI/CD Workflows
* **Severity**: **LOW**
* **Status**: **CONFIRMED**
* **Affected File**: `.github/workflows/` (Missing)
* **Why it is a problem**: No automated testing runs when code is committed. Regressions in parser logic or frontend build breaks could go unnoticed.
* **Recommended Solution**: Add a GitHub Actions workflow executing `pytest static_analysis_engine/tests`, `python tests_backend.py`, and `cd frontend && npm run build`.
