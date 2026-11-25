# Prioritized Development Roadmap

**Project**: PS-02: Automated Malware Analysis & Threat Intelligence Platform  
**Target Milestone**: Reviews 2 & 3 / National Hackathon Final Submission  
**Auditor**: Senior Cybersecurity Architect & Full-Stack Lead  

---

## Roadmap Overview

```mermaid
gantt
    title Malware Analysis Platform Development Roadmap
    dateFormat  YYYY-MM-DD
    section Phase 1: Hardening
    Asynchronous Threading & WAL Mode       :p1_1, 2026-11-20, 3d
    CORS & Environment Settings (.env)      :p1_2, after p1_1, 2d
    section Phase 2: Completion
    STIX 2.1 Backend Builder Integration    :p2_1, after p1_2, 4d
    Normalized Investigation Strings Table  :p2_2, after p2_1, 3d
    section Phase 3: Core Features
    JWT Authentication & Analyst RBAC       :p3_1, after p2_2, 5d
    Celery + Redis Task Queue Worker        :p3_2, after p3_1, 5d
    section Phase 4: Dynamic Sandbox
    CAPE Sandbox REST API Integration       :p4_1, after p3_2, 7d
    QEMU/KVM Guest Detonation VM Lifecycle  :p4_2, after p4_1, 7d
    section Phase 5: Threat Intel
    TAXII 2.1 Server Ingestion Channel      :p5_1, after p4_2, 5d
    MITRE ATT&CK Automated Technique Matrix :p5_2, after p5_1, 4d
    section Phase 6: Verification
    End-to-End Stress & Fuzz Testing        :p6_1, after p5_2, 4d
    section Phase 7: Deployment
    Docker Compose Production Multi-Node    :p7_1, after p6_1, 4d
```

---

## Phase 1: Fix Existing Issues & Architectural Hardening

### Task 1.1: Offload Analysis Pipeline to ThreadPool
* **Task ID**: `TASK-HARDEN-01`
* **Priority**: **HIGH**
* **Dependencies**: None
* **Description**: Wrap the synchronous CPU-bound static analysis engine call in `backend/app.py` inside `fastapi.concurrency.run_in_threadpool` or an `asyncio` executor so large file parsing does not block the ASGI event loop.
* **Expected Outcome**: Analysis requests execute concurrently without starving dashboard polling, stats requests, or history searches.
* **Acceptance Criteria**: Simultaneous submission of two 50MB files does not degrade response times for `GET /api/stats` (< 50ms).

### Task 1.2: Enable SQLite Write-Ahead Logging (WAL) Mode & Timeouts
* **Task ID**: `TASK-HARDEN-02`
* **Priority**: **MEDIUM**
* **Dependencies**: None
* **Description**: Configure `PRAGMA journal_mode=WAL;` and `sqlite3.connect(DATABASE_PATH, timeout=30.0)` in `backend/database.py`.
* **Expected Outcome**: Concurrency handling improved; reads no longer block writes, and simultaneous writers queue cleanly without `database is locked` exceptions.
* **Acceptance Criteria**: Zero lock errors under concurrent load tests with 10 parallel sample submissions.

### Task 1.3: Configure Strict CORS & Environment Settings via Pydantic
* **Task ID**: `TASK-HARDEN-03`
* **Priority**: **MEDIUM**
* **Dependencies**: None
* **Description**: Replace wildcard CORS with strict origin validation and create a `.env` loader via `pydantic-settings` in `backend/config.py`.
* **Expected Outcome**: Eliminates cross-origin exposure risk and allows administrators to configure storage directories, ports, and limits via `.env`.
* **Acceptance Criteria**: Unauthorized cross-origin requests receive CORS rejection; server boots cleanly reading parameters from `.env`.

---

## Phase 2: Complete Existing Modules

### Task 2.1: Native STIX 2.1 Backend Generation
* **Task ID**: `TASK-MODULE-01`
* **Priority**: **HIGH**
* **Dependencies**: `TASK-HARDEN-01`
* **Description**: Implement a Python serialization module using `stix2` that transforms extracted hashes, domains, IPv4 addresses, and suspicious APIs into valid OASIS STIX 2.1 Indicator and Malware objects.
* **Expected Outcome**: New API endpoint `GET /api/analyses/{id}/stix` returns a valid STIX 2.1 JSON bundle.
* **Acceptance Criteria**: Generated STIX JSON passes official OASIS STIX 2.1 validator (`stix2_validator`).

### Task 2.2: Normalized Strings Database Storage & Virtualized UI Table
* **Task ID**: `TASK-MODULE-02`
* **Priority**: **MEDIUM**
* **Dependencies**: None
* **Description**: Move large string lists out of `report_json` into a separate SQLite table `investigation_strings (id, investigation_id, offset, encoding, value)` and integrate `@tanstack/react-virtual` in `AnalysisReport.jsx`.
* **Expected Outcome**: Rapid initial report rendering and infinite-scroll performance over 10,000+ extracted strings.
* **Acceptance Criteria**: 10,000 strings scroll smoothly at 60 FPS without DOM node inflation.

---

## Phase 3: Implement Missing Core Features

### Task 3.1: JWT Authentication & Role-Based Access Control (RBAC)
* **Task ID**: `TASK-CORE-01`
* **Priority**: **HIGH**
* **Dependencies**: None
* **Description**: Create user accounts, password hashing (Argon2id), and JWT bearer authentication middleware in FastAPI. Protect all analysis and deletion endpoints.
* **Expected Outcome**: Only authenticated analysts can upload samples, view findings, and delete investigations.
* **Acceptance Criteria**: Unauthenticated requests to `/api/analyze` or `/api/analyses` receive HTTP 401 Unauthorized; valid JWT tokens are accepted.

### Task 3.2: Celery + Redis Background Task Worker Integration
* **Task ID**: `TASK-CORE-02`
* **Priority**: **HIGH**
* **Dependencies**: `TASK-HARDEN-01`
* **Description**: Decouple file analysis from the HTTP request cycle using Celery and Redis. Submitting a file immediately returns HTTP 202 with an `analysis_id`, while Celery workers execute the pipeline in isolated processes.
* **Expected Outcome**: Server handles arbitrary volume of concurrent submissions; progress is polled or streamed via WebSockets.
* **Acceptance Criteria**: 20 files submitted simultaneously are queued in Redis and processed without timeouts.

---

## Phase 4: Advanced Malware Analysis & Dynamic Sandbox

### Task 4.1: CAPE Sandbox REST API Client Integration
* **Task ID**: `TASK-SANDBOX-01`
* **Priority**: **HIGH**
* **Dependencies**: `TASK-CORE-02`
* **Description**: Build an integration client interfacing with a local or remote CAPE Sandbox instance. Add a "Trigger Dynamic Detonation" button in the frontend.
* **Expected Outcome**: Samples can be submitted to CAPE VMs; behavioral reports (API logs, created processes, PCAP) are retrieved and unified with static findings.
* **Acceptance Criteria**: Dynamic report displays process tree, dropped files, and network connections directly in the web dashboard.

### Task 4.2: FLOSS Integration for Obfuscated Strings
* **Task ID**: `TASK-STATIC-01`
* **Priority**: **MEDIUM**
* **Dependencies**: None
* **Description**: Integrate Mandiant FLOSS (FireEye Labs Obfuscated String Solver) to deobfuscate stack strings and tight decoding loops in PE files.
* **Expected Outcome**: Discovers hidden strings that evade plain ASCII/UTF-16 regex scanning.
* **Acceptance Criteria**: Sample packed with stack strings reveals decrypted strings in the report.

---

## Phase 5: Threat Intelligence Enhancement

### Task 5.1: MITRE ATT&CK Automated Mapping Engine
* **Task ID**: `TASK-INTEL-01`
* **Priority**: **HIGH**
* **Dependencies**: `TASK-MODULE-01`
* **Description**: Map extracted suspicious APIs, YARA rule hits, and dynamic behaviors to specific MITRE ATT&CK Technique IDs (e.g., `VirtualAllocEx` -> T1055 Process Injection).
* **Expected Outcome**: Interactive MITRE ATT&CK heatmap displayed in the report, showing tactics (Execution, Persistence, Defense Evasion).
* **Acceptance Criteria**: Analysis report displays active MITRE matrix with clickable technique details.

### Task 5.2: TAXII 2.1 Automated Threat Ingestion Channel
* **Task ID**: `TASK-INTEL-02`
* **Priority**: **MEDIUM**
* **Dependencies**: `TASK-MODULE-01`
* **Description**: Implement a TAXII 2.1 collection server and client for sharing discovered indicators with peer SOCs and CERT teams.
* **Expected Outcome**: Automated broadcast of verified malicious indicators.
* **Acceptance Criteria**: External TAXII client (`taxii2-client`) successfully polls and retrieves analysis bundles.

---

## Phase 6: Testing, Fuzzing & Security Hardening

### Task 6.1: Malformed File Fuzzing & Corrupted Input Test Suite
* **Task ID**: `TASK-TEST-01`
* **Priority**: **MEDIUM**
* **Dependencies**: None
* **Description**: Generate truncated, corrupted, and malformed PE, ELF, PDF, and APK binaries using `sample_factory.py` to ensure zero uncaught crashes or unhandled exceptions.
* **Expected Outcome**: Engine produces `status: partial` or `status: error` gracefully on corrupted inputs without crashing.
* **Acceptance Criteria**: 100 malformed fuzzed inputs execute with 0 unhandled Python tracebacks.

---

## Phase 7: Deployment, Containerization & CI/CD

### Task 7.1: Multi-Stage Dockerfile & Docker Compose Stack
* **Task ID**: `TASK-DEPLOY-01`
* **Priority**: **HIGH**
* **Dependencies**: `TASK-CORE-02`
* **Description**: Create a production `docker-compose.yml` orchestrating:
  1. `web`: FastAPI backend + compiled SPA assets.
  2. `worker`: Celery static & dynamic analysis worker.
  3. `redis`: Redis task broker and result backend.
  4. `db`: PostgreSQL database for persistent investigation storage.
* **Expected Outcome**: Single-command production deployment: `docker compose up -d`.
* **Acceptance Criteria**: Entire stack boots up cleanly on a fresh Linux or Windows host; health check returns 200 OK.

### Task 7.2: Automated GitHub Actions CI/CD Pipeline
* **Task ID**: `TASK-DEPLOY-02`
* **Priority**: **MEDIUM**
* **Dependencies**: None
* **Description**: Add `.github/workflows/ci.yml` running pytest across all 52 engine tests, the 12-point backend test suite, and the frontend Vite production build on every push and pull request.
* **Expected Outcome**: Guaranteed code quality and automated regression prevention.
* **Acceptance Criteria**: GitHub Actions pipeline reports green checkmark on all test stages.
