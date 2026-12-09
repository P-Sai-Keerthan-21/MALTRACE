# MALTRACE Integration Architecture (Phase 2)

**Date:** 2026-12-08  
**Status:** Approved design, implemented. Phase 3 is done: evidence, jobs and audit; network; disk; dynamic; threat intelligence and reporting. Phases 5 (dashboard), 6 (workflow verification), 7 (security review), 8 (testing) and 9 (documentation) are done. Section 20 lists what exists and where it differs.  
**Builds on:** [INTEGRATION_AUDIT.md](INTEGRATION_AUDIT.md), approved with its recommendations (no CAPE server assumed, host-monitoring features dropped, `pytsk3` disk module only, 1 GB disk image limit, `dpkt` and `pytsk3` may be installed in Phase 3).

---

## 1. Goals and non-goals

**Goals:** one frontend, one API server, one database, one authentication system, one evidence store, one job workflow and one reporting path for static, dynamic, network and disk analysis. The existing static analysis API keeps working unchanged for current clients.

**Non-goals:** a frontend redesign, a second server or database, an external message queue, building a sandbox, E01/VMDK support, STIX/TAXII exchange, multi-tenant access control.

---

## 2. Approaches considered

### How long-running analysis runs

| Option | Trade-off |
| :--- | :--- |
| A. Threadpool inside the request (as static does today) | Least code. A disk run (up to 30 minutes) cannot live in a request, a hung parser cannot be stopped, and a native crash in `pytsk3` takes the API down. |
| **B. Job table in SQLite, dispatcher inside the server, one child process per network or disk job** (chosen) | No new service or dependency. Hard timeouts, memory limits and crash isolation. Suits one server. |
| C. Celery or RQ with Redis | Scales across machines, but adds two dependencies and a service for a single-host platform. |

### Where the contributed code goes

| Option | Trade-off |
| :--- | :--- |
| A. Mount the contributed FastAPI app inside the platform | Keeps its second database, no authentication and clashing package names. |
| **B. Port the useful logic behind one analyzer interface** (chosen) | More rewriting, one set of conventions. |
| C. Rewrite all three modules | Discards working, tested disk code. |

### How new results are stored

| Option | Trade-off |
| :--- | :--- |
| A. One results table per module (`static_results`, `dynamic_results`, ...) | Matches the suggested list, but `investigations` already is the static table and the other three would share the same columns. |
| **B. Keep `investigations` for static; one `analysis_results` table for the other modules** (chosen) | Existing data and queries stay as they are; shared code for listing and reporting. |

---

## 3. Overview

```mermaid
flowchart TB
    UI["React SOC dashboard"] -->|"/api, Bearer JWT"| API["FastAPI app: routers, auth, rate limits"]
    API --> EV["Evidence management"]
    API --> ORCH["Orchestration: jobs and dispatcher"]
    API --> TI["Threat intelligence"]
    API --> REP["Reporting"]
    ORCH -->|"in process"| ST["Static engine (existing)"]
    ORCH -->|"child process"| NET["Network analyzer"]
    ORCH -->|"child process"| DISK["Disk analyzer (pytsk3)"]
    ORCH -->|"HTTPS"| DYN["Dynamic adapter"]
    DYN --> CAPE["External CAPEv2 sandbox"]
    EV --> FS[("data/: evidence files")]
    EV --> DB[("SQLite: investigations.db")]
    ORCH --> DB
    TI --> DB
    REP --> DB
```

The platform never executes a sample. Execution happens only inside the external sandbox.

---

## 4. Module boundaries

| Module | Owns | Location | Must not |
| :--- | :--- | :--- | :--- |
| Static | File analysis, YARA, strings | `static_analysis_engine/analyzer/` (existing) | Touch the database or HTTP |
| Disk forensics | Image validation, partitions, file walk, extraction | `static_analysis_engine/analyzer/disk/` (contributed) | Keep extracted files unless configured |
| Network | Capture parsing, traffic findings | `backend/analyzers/network/` | Read whole captures into memory or keep credentials |
| Dynamic | CAPE submission, polling, report normalisation | `backend/analyzers/dynamic/` | Execute anything locally |
| Evidence management | Upload, hashing, storage, purge | `backend/evidence.py` | Build paths from user input |
| Orchestration | Job lifecycle, dispatcher, worker processes | `backend/jobs.py`, `backend/worker.py` | Contain analysis logic |
| Threat intelligence | IOC consolidation, ATT&CK mapping, assessment | `backend/intel/` | Claim a technique without evidence |
| Reporting | Report snapshots, JSON and HTML output | `backend/reporting.py` | Recompute analysis |

New HTTP routes live in `backend/routers/` (`cases`, `evidence`, `jobs`, `intel`, `reports`, `audit`) and are registered in `backend/app.py` **before** the SPA catch-all route. New tables are accessed through `backend/store.py` using the existing `db_session()`. Platform code imports the engine only as `static_analysis_engine.analyzer`.

Dependencies point one way: routers → services (evidence, jobs, intel, reporting) → analyzers. Analyzers never import `backend.config` or the database; they receive paths and options and return data.

---

## 5. Shared data structures

### Analyzer interface

```python
class Analyzer(Protocol):
    name: str                                              # static | network | disk | dynamic
    def availability(self) -> tuple[bool, str]: ...        # e.g. (False, "pytsk3 is not installed")
    def accepts(self, evidence) -> tuple[bool, str]: ...   # checks content and size
    def run(self, path, declared_name, options) -> dict: ...  # returns a ModuleResult
```

### ModuleResult

```json
{
  "schema_version": "1.0",
  "module": "network",
  "status": "success | partial | error",
  "verdict": "not_assessed | no_detections | informational | suspicious | likely_malicious",
  "highest_severity": "info | low | medium | high | critical | null",
  "findings":    [{"key": "net.nxdomain_burst", "severity": "medium", "title": "...", "detail": "...", "context": {}}],
  "indicators":  [{"type": "domain", "value": "example.test", "severity": "info", "context": "DNS query"}],
  "yara_matches":[{"rule": "...", "severity": "high", "category": "...", "target": "..."}],
  "details": {},
  "warnings": [], "errors": []
}
```

The verdict and severity words are the static engine's, so existing badges and filters work for every module. `findings.key` is stable, which lets ATT&CK mapping and tests refer to it. The static module keeps its current report format; an adapter derives a `ModuleResult` from it for correlation.

### Indicator types

`url`, `ipv4`, `ipv6`, `domain`, `email`, `windows_path`, `unix_path`, `registry_key`, `sha256`. Engine keys (`urls`, `domains`, ...) map to these. Domains are lower-cased and stripped of a trailing dot; duplicates are merged on `(type, value)`.

---

## 6. Evidence management

**Storage:** new uploads are stored once, by content, at `data/evidence/<first two hex>/<sha256>.quarantine`, read-only. No part of the path comes from the user.

**Records:** `evidence_files` has one row per unique SHA-256. `evidence_submissions` has one row per upload (who, when, original name, kind, case), which gives a custody history without duplicating files or evidence records.

**Existing behaviour:** `POST /api/analyze` keeps writing its own copy to `data/quarantine_uploads/` with the current deletion and cleanup rules. It additionally records the evidence and submission. If another module later needs that content, the evidence service uses a matching quarantine copy after re-checking its hash.

**Removal:** evidence files are removed only by an explicit administrator purge, which keeps hashes, results and history. There is no new automatic deletion. A purge is refused while a job for that evidence is queued or running. If `QUARANTINE_RETAIN_SAMPLES` is false, evidence files are removed once their jobs finish.

**Upload handling:** stream to `data/work/incoming/`, hash while writing, enforce the limit for the kind, then rename into place. For `/api/evidence`, a small middleware also stops reading the request once it passes the largest limit, because the web framework otherwise spools the whole body to disk first. A large image needs about twice its size in free disk space during upload.

| Kind | Detected by | Limit (configurable) | Analysis on upload | On request |
| :--- | :--- | :--- | :--- | :--- |
| `file` | anything else | 100 MB (existing) | static | dynamic |
| `pcap` | capture magic bytes | 200 MB | network | |
| `disk_image` | `.dd`, `.img`, `.raw` | 1 GB | disk | |

The uploader may override the detected kind (for example, a firmware `.img` to be treated as a file); the analyzer still validates the content.

---

## 7. Orchestration

### Job lifecycle

One job is one module run on one submission.

```mermaid
stateDiagram-v2
    [*] --> queued
    queued --> running
    running --> success
    running --> partial : finished with errors
    running --> failed : error, timeout or restart
    success --> [*]
    partial --> [*]
    failed --> [*]
```

A `stage` field adds detail while running (for example `submitting`, `sandbox_running`, `parsing`).

- The dispatcher starts with the application (FastAPI lifespan) with `JOB_WORKERS` threads (default 2) and one sandbox poller.
- A job is claimed with a single `UPDATE ... WHERE status='queued' ... RETURNING`, so two workers cannot take the same job (the installed SQLite 3.49 supports this).
- Results, indicators, YARA matches and mappings are written by the server in **one transaction**, so a job is never half-recorded.
- On startup, interrupted local jobs become `failed`. Sandbox jobs that already have a task ID resume polling. A job interrupted during submission is failed, not resubmitted, to avoid running a sample twice.

### Worker processes (network and disk)

The server starts `python -m backend.worker` with the module, input path, a private work directory and options. The child writes `result.json`; it has no database access.

| Control | How |
| :--- | :--- |
| Time limit | Parent kills the child: network 300 s, disk 1800 s |
| Memory limit | `WORKER_MEMORY_LIMIT_MB` (default 1024): Windows Job Object, `RLIMIT_AS` on Linux. The Windows mechanism was checked on this machine; Linux was not. |
| Secrets | Child gets a minimal environment, without the JWT or sandbox keys |
| Output | Result size capped; stderr logged on the server only |
| Cleanup | Work directory removed after the job and swept at startup |

Tested on Windows: killing the virtual-environment launcher also ends the underlying interpreter.

Static jobs run in a dispatcher thread, as static analysis does today, with the engine's own limits. Both memory and time limits above apply to child processes only.

### End-to-end workflow

1. Upload with an optional case. A case is created from the file name if none is given.
2. Validate, hash, store, record the submission.
3. Queue the automatic module for the kind. Dynamic is queued only when requested with an explicit confirmation.
4. Modules run; each result is normalised.
5. Indicators, YARA matches and ATT&CK mappings are consolidated.
6. The case assessment is computed from the stored results.
7. The analyst generates a report.

`POST /api/analyze` and `/api/analyze-sample/{name}` stay synchronous with the same responses. Each records a finished static job without a case, so legacy and new uploads appear together in IOC and history views.

---

## 8. Module designs

### 8.1 Static (existing, one fix)

Jobs call `analyze_sample`, which only reads the file. `run_static_analysis`, used by the original routes, keeps today's deletion behaviour.

**Existing defect found during design:** uploads are analysed under their `<name>.quarantine` path, so the engine sees `.quarantine` as the extension and **never reports an extension mismatch for uploaded files**. Reproduced: an executable named `invoice.pdf` is flagged, but not once stored as `invoice.pdf.quarantine`. Proposed fix: `analyze_file(path, config, declared_name=None)` and pass the original name. New analyses can then report a mismatch they previously missed; stored results are not changed.

### 8.2 Network

- Reads captures as a stream: PCAP and PCAPNG; Ethernet, Linux cooked and raw IP; IPv4 and IPv6.
- Collects connections, DNS queries and responses, and HTTP requests on any TCP port. Only `Host`, `User-Agent`, `Content-Type` and `Content-Length` are kept.
- Limits: 500,000 packets, 100,000 tracked connections, plus the time and memory limits. Hitting a limit sets `partial` and says so.
- Addresses, domains and URLs are indicators with severity `info`. Being external is not by itself suspicious.
- Findings: unusual destination port (`low`), unusual-looking domain name (`low`), many failed lookups for different names from one host (`medium`), HTTP to a bare IP address (`low`).
- Network heuristics alone never give a verdict above `suspicious`. A test will assert that `facebook.com`, `linkedin.com` and `wikipedia.org` produce no finding above `info`.
- Limitations to state in results: no TCP reassembly, no TLS inspection.
- Zeek and Suricata runners are **not ported**: neither tool is installed, so they cannot be tested.

### 8.3 Disk forensics

The contributed package is used with two small changes: the validator and pipeline accept a `declared_name` (stored evidence ends in `.quarantine`, which its extension check would reject).

- Extraction goes into the job's work directory and is deleted after analysis (`DISK_KEEP_EXTRACTED=false`).
- Host paths are removed from the result before it is stored.
- Summary, partitions and suspicious files go in the result; the file listing (up to 20,000 entries) goes in `disk_entries` for paging.
- The analyzer's own time budget is set below the parent's limit, so a long image returns partial results instead of being killed. The network analyzer does the same.
- Without `pytsk3` the module reports itself unavailable.
- RAW images only. Antivirus on the host may block extracted files; that appears as per-file errors and a `partial` status.

### 8.4 Dynamic (CAPEv2 adapter)

- Available only if `SANDBOX_ENABLED=true` and a URL is configured. Uses `httpx`.
- Requires `confirm_execution: true` and writes an audit event.
- Submits under the original sanitised file name, because the sandbox uses it to choose how to open the sample.
- Always sends an explicit `route` (default `none`). If it is omitted and random routing is enabled on the CAPE host, CAPE picks an outbound route itself.
- Reads `data.task_ids` (a list) and tracks every task.
- Polls in the background; `reported` is success, the failure states fail the job, and `SANDBOX_MAX_WAIT_SECONDS` (default 1800) bounds the wait.
- TLS verification is **on** by default; a private CA can be supplied. Turning it off is rejected in production mode.
- Stores a normalised, size-capped report. The sandbox URL, token and raw errors never reach API clients. Callers cannot pass raw CAPE options or tags.
- Proposed verdict: a malware family detection gives `likely_malicious`; a high-severity signature gives `suspicious`; only lower ones give `informational`; none gives `no_detections`. CAPE's own score is shown as reported.

**Unverified:** with no CAPE server, status and report formats are tested only against mocked responses. The signature severity scale must be confirmed on a real instance. Network isolation of the guest depends on the CAPE host's configuration, which MALTRACE cannot check.

---

## 9. Threat intelligence

**IOC consolidation:** `iocs` holds each unique indicator; `ioc_sightings` links it to the jobs that saw it, with context. This answers "which other evidence has this indicator?".

**ATT&CK mapping:** a reviewed table in `backend/intel/attack_map.py` maps specific evidence (YARA rule name or finding key) to a technique. Each mapping records its basis:

- `capability`: static signature, the file *could* do this
- `observed`: seen in sandbox or traffic

Examples: `PE_Process_Injection_APIs` → T1055, `PE_Keylogging_APIs` → T1056.001, `PE_UPX_Packed` → T1027.002, `Generic_PowerShell_Download_Cradle` → T1059.001. Unmapped evidence gets no technique. Every ID is checked against attack.mitre.org before it is added.

**Assessment:** the case verdict is the highest verdict among its module results, shown with the findings that produced it and with coverage (which modules ran, failed or were not run). There is no combined numeric score, because the modules' signals are not comparable and a number would hide the reasons.

---

## 10. Reporting

A report is a stored snapshot of a case at the moment of generation: case details, evidence and hashes, submissions, module coverage, assessment with reasons, findings, indicators, YARA matches, ATT&CK mappings, limitations, author and time.

- **JSON** is the canonical form. **HTML** is rendered from it with all values escaped and indicators defanged (`hxxp`, `[.]`), for reading and printing.
- Downloads are sent as attachments with `nosniff` and a sandboxing content security policy.
- No new dependency. The existing `/api/analyses/{id}/export` is unchanged.

---

## 11. Data model outline

The full schema, indexes, migrations and rollback are specified in `UNIFIED_DATABASE_SCHEMA.md` (next step).

```mermaid
erDiagram
    cases ||--o{ evidence_submissions : contains
    evidence_files ||--o{ evidence_submissions : "submitted as"
    evidence_submissions ||--o{ analysis_jobs : analysed_by
    analysis_jobs ||--o| investigations : "static result"
    analysis_jobs ||--o| analysis_results : "other result"
    analysis_jobs ||--o{ disk_entries : lists
    analysis_jobs ||--o{ yara_matches : produces
    analysis_jobs ||--o{ mitre_mappings : produces
    analysis_jobs ||--o{ ioc_sightings : produces
    iocs ||--o{ ioc_sightings : seen_in
    investigations ||--o{ investigation_strings : has
    cases ||--o{ reports : has
    users ||--o{ audit_events : performs
```

Migrations are additive, versioned with `PRAGMA user_version`, preceded by a database backup, and tested on a copy of the real database. Existing `investigations` and `users` rows are kept; existing investigations are back-filled into evidence, submissions and jobs. `save_investigation` changes from `INSERT OR REPLACE` to an upsert so related rows are not cascade-deleted. Deleting an investigation through the existing route also removes its job and that job's derived matches, mappings and sightings.

---

## 12. API contracts

### Unchanged

All current routes keep their paths, roles and response shapes. `/api/health` and `/api/stats` only gain fields.

### New

| Method and path | Role | Purpose |
| :--- | :--- | :--- |
| `GET /api/modules` | analyst | Which modules are available, and why not |
| `GET`, `POST /api/cases` | analyst | List, create |
| `GET /api/cases/{id}` | analyst | Details, evidence, jobs, assessment |
| `DELETE /api/cases/{id}` | admin | Remove the case and its reports; evidence and results remain |
| `POST /api/evidence` | analyst, rate limited | Multipart `file`, optional `case_id`, `kind`; returns 202 |
| `GET /api/evidence`, `/{id}` | analyst | Metadata and hashes (never file content) |
| `DELETE /api/evidence/{id}` | admin | Purge the stored file |
| `POST /api/jobs` | analyst, rate limited | Run a module on a submission |
| `GET /api/jobs`, `/{id}` | analyst | Status |
| `GET /api/jobs/{id}/result` | analyst | `ModuleResult` |
| `GET /api/jobs/{id}/disk-entries` | analyst | Paged file listing |
| `GET /api/iocs`, `/{id}` | analyst | Indicators and sightings |
| `POST /api/cases/{id}/reports` | analyst | Generate |
| `GET /api/reports`, `/{id}`, `/{id}/download?format=json\|html` | analyst | Read, download |
| `GET /api/audit` | admin | Audit events |

No route offers sample or extracted file download.

### Conventions

- Lists: `{"total", "items", "limit", "offset"}`, as `/api/analyses` does today.
- Errors: `{"detail": "..."}` with 400 invalid, 401, 403, 404, 409 module unavailable or conflicting state, 413 too large, 429.
- IDs are 32-character hex; times are UTC ISO-8601 with `Z`.

### Examples

`POST /api/evidence` → `202`

```json
{
  "case_id": "9f0c...", "evidence_id": "1ab2...", "submission_id": "77de...",
  "sha256": "e3b0...", "kind": "disk_image", "already_known": false,
  "jobs": [{"id": "c41a...", "module": "disk", "status": "queued"}]
}
```

`POST /api/jobs`

```json
{"submission_id": "77de...", "module": "dynamic", "confirm_execution": true}
```

`GET /api/jobs/{id}`

```json
{
  "id": "c41a...", "module": "disk", "status": "running", "stage": "analyzing",
  "requested_by": "analyst", "created_at": "2026-12-08T10:00:00Z",
  "started_at": "2026-12-08T10:00:01Z", "finished_at": null, "error": null
}
```

---

## 13. Errors, logging and audit

- Analyzers return errors in the result and do not raise for bad input. The existing global handler stays; no exception text or host path is returned.
- All logging goes through the `ps02` logger with secret redaction; the engine's `static_analysis` logger is attached to it. Messages carry the job ID.
- `audit_events` records: login success and failure, user creation, uploads, job requests, sandbox submissions, report generation and downloads, exports, deletions, purges and cleanups.

---

## 14. Security controls

| Requirement | Control |
| :--- | :--- |
| File validation | Content checks per kind; non-RAW containers rejected; capture magic bytes |
| Size limits | Per kind, enforced while streaming |
| Path traversal | Content-addressed storage; generated names for extraction; existing quarantine reference check |
| Evidence storage | Under `data/`, read-only, never served |
| Authentication, authorisation | Every new route uses `require_analyst` or `require_admin` |
| Audit logging | `audit_events` |
| Input validation | Pydantic models, bounded pagination and string lengths |
| Restricted execution | Parsers of captures and images run in limited child processes. This is resource containment, **not** a security sandbox: a child runs as the same OS user. |
| Timeouts, resource limits | Section 7 |
| Network isolation for execution | Only in CAPE, with an explicit route. Nothing runs on the MALTRACE host. |
| Temporary file cleanup | Per job and at startup |
| No internal details exposed | No sandbox URL, token, host path or raw error in responses |

Also fixed: the rate limiter trusts `X-Forwarded-For` only when `TRUST_PROXY_HEADERS=true` (default false). `.gitignore` gains `data/evidence/`, `data/work/` and capture and image extensions before any code is copied in.

---

## 15. Frontend

The tab-based layout, styling and existing views stay. Each new view loads its own data, so `App.jsx` only gains navigation entries.

| Section | Change |
| :--- | :--- |
| Overview | Adds job counts per module and recent cases |
| Static analysis | Unchanged |
| Dynamic analysis | Replaces the placeholder: pick a submission, confirm, follow status; shows "sandbox not configured" when it is not |
| Network analysis (new) | Upload a capture, view findings, connections, DNS, HTTP |
| Disk forensics (new) | Upload an image, view partitions, suspicious files, paged listing |
| IOC intelligence | Replaces the threat-intel placeholder and its sample STIX object with real indicators |
| Reports (new) | Cases, their assessment, report generation and download |
| History, Settings | Kept; limits and module status come from the server |

Shared pieces: an evidence upload component (based on `FileDropzone`), a job polling hook, loading, empty and error states, and a paged table. Reuses `Badge` and `apiFetch`. The sidebar status follows `/api/health` instead of always showing "online".

---

## 16. Configuration and dependencies

New settings (all in `backend/config.py` and `.env.example`): `MAX_PCAP_SIZE_BYTES`, `MAX_DISK_IMAGE_SIZE_BYTES`, `JOB_WORKERS`, `NETWORK_MAX_PACKETS`, `NETWORK_TIMEOUT_SECONDS`, `DISK_TIMEOUT_SECONDS`, `WORKER_MEMORY_LIMIT_MB`, `DISK_KEEP_EXTRACTED`, `SANDBOX_MAX_WAIT_SECONDS`, `SANDBOX_MAX_FILE_BYTES`, `SANDBOX_NETWORK_ROUTE`, `SANDBOX_VERIFY_TLS`, `SANDBOX_CA_BUNDLE`, `TRUST_PROXY_HEADERS`. Existing `SANDBOX_*` names are used; the contribution's `CAPE_*` names are not.

New packages: `dpkt` and `pytsk3` only. A root `requirements.txt` will declare these and the platform packages that are currently undeclared.

---

## 17. Testing approach

- Existing tests stay unmodified and run against temporary `DATABASE_PATH` and `UPLOADS_DIR`.
- Synthetic captures and generated disk images; nothing malicious is committed.
- CAPE through a mocked HTTP transport.
- Migration tests on a copy of the current database, including rollback.
- Concurrency: several jobs at once; timeout and crash of a worker; restart recovery.
- Authorisation test over every route.

---

## 18. Delivery order

The database comes before the backend modules that depend on it (as proposed in the audit). Each step ends with a review.

| Step | Content |
| :--- | :--- |
| Phase 4a | `UNIFIED_DATABASE_SCHEMA.md` |
| Phase 4b | Migrations and their tests |
| Phase 3 | Evidence, jobs and audit; then network; disk; dynamic; threat intelligence and reporting |
| Phase 5 | Frontend |
| Phase 6 | End-to-end workflow verification |
| Phases 7-9 | Security review, full testing, documentation |

---

## 19. Choices to check

These were made in this design and were not part of the audit approval:

1. Jobs in SQLite with child processes, no external queue.
2. One `analysis_results` table instead of one table per module.
3. Fix the extension-mismatch defect (section 8.1).
4. Zeek and Suricata are not ported.
5. No numeric risk score.
6. Evidence is removed only by an administrator.
7. Capture upload limit of 200 MB.
8. Files extracted from disk images are deleted after analysis.

---

## 20. Implementation notes

### Phase 3 step 1: evidence, jobs and audit

**Implemented:** `GET /api/modules`, `/api/cases`, `/api/evidence`, `/api/jobs` (with `/{id}/result`) and `/api/audit`; the job dispatcher and limited worker processes; evidence links from the original analysis routes. Only the static module can run. Network, disk and dynamic report "Not implemented yet", and their uploads are stored without a job.

**Not yet:** disk entry, IOC and report routes; the case assessment; `confirm_execution` (arrives with dynamic); the sandbox poller.

**Differences from the design above:**

| Design | Built |
| :--- | :--- |
| `manage_file` flag | Jobs call `analyze_sample` instead |
| Upload middleware enforces the size limit | It also refuses a missing or invalid token before the body is read |
| Purge removes the stored file | It also removes quarantine copies of the same content |
| Rate limiter ignores `X-Forwarded-For` unless trusted | `run_server.py` also turns off uvicorn's own handling of it, which applies to connections from 127.0.0.1. If uvicorn is started by hand, pass `--no-proxy-headers` |
| Original routes record a static job | In the same transaction as the history entry. If linking fails, the history entry is still saved and linked at the next start |

New modules: `backend/errors.py`, `audit.py`, `upload_guard.py`, `routers/`.

**Audit actions:** `login`, `user_created`, `case_created`, `case_deleted`, `evidence_uploaded`, `job_requested`, `analysis_exported`, `investigation_deleted`, `evidence_purged`, `quarantine_cleanup`. Requests refused with 401 or 403 are not recorded.

**Known limits:**

- One server process: the job queue and storage lock are not shared between processes.
- The worker memory limit is tested on Windows and Linux, not on macOS.
- The upload rate limit applies after the file has been received.
- After refusing an oversized upload that declared no length, the server answers 413 and discards whatever the client keeps sending.
- `POST /api/analyze` still reads the body before checking the token (unchanged from before).

### Phase 3 step 2: network

**Implemented:** `backend/analyzers/network/` (`capture.py` reads the file, `collect.py` gathers connections, DNS and HTTP, `assess.py` produces findings, indicators and the verdict). Captures are queued for it automatically on upload. This replaces step 1's note that network is not implemented. dpkt reads only the container, link, IP, TCP and UDP layers; DNS and HTTP request lines are parsed here, because dpkt drops a whole DNS message over common record types and rejects requests whose body spans packets.

**Differences from section 8.2:**

| Design | Built |
| :--- | :--- |
| Findings | At most one of each kind, listing up to 50 items |
| 500,000 packets | Configurable as `NETWORK_MAX_PACKETS`; the time budget is 80% of `NETWORK_TIMEOUT_SECONDS` |
| (not stated) | The result lists the 500 largest connections, 1,000 DNS names and 500 HTTP requests, with totals; indicators are capped at 5,000 addresses per IP version, 5,000 domains and 2,000 URLs; the whole result is kept under 15 MB |
| (not stated) | A DNS message with more than 4 questions is ignored and at most 40 answers are read, so a crafted packet cannot stall the parser |

**Known limits:**

- No TCP reassembly and no TLS inspection (so no server names from TLS).
- DNS is read on port 53 only; mDNS and DNS over HTTPS or TLS are not decoded.
- PCAPNG: only the first interface's link type is used, and Simple Packet Blocks are skipped.
- URLs keep their query strings, which can hold passwords or tokens. They appear in results and in the stored indicators. Cookie, authorisation and other headers are never read out.
- The domain-name heuristic misses dictionary-based generated names and can flag unusual real ones.
- Tested with generated captures and the contributed two-packet sample, not with recorded real traffic.

### Phase 3 step 3: disk forensics

**Implemented:** the contributed package in `static_analysis_engine/analyzer/disk/`, adapted by `backend/analyzers/disk.py`; `GET /api/jobs/{id}/disk-entries`; disk images are queued for it automatically on upload. This replaces step 1's note that disk is not implemented. Changes to the contributed code: the validator and pipeline accept a `declared_name`, and the pipeline also returns every YARA match with its file.

**Where it runs:** wherever `pytsk3` loads. On the Windows machine used for development, Smart App Control blocks its unsigned library, so the module reports itself unavailable there; `requirements.txt` installs it on Linux only. Tested on Linux with Python 3.12 in a container.

**Differences from sections 8.3 and 16:**

| Design | Built |
| :--- | :--- |
| `DISK_KEEP_EXTRACTED` | Not added. Extracted files are always deleted: they may be live malware, and keeping them would need its own access control and purge |
| Findings | At most one of each kind, listing up to 50 files |
| (not stated) | Hashes of files rated medium or higher are stored as indicators; the result lists up to 500 suspicious files and is kept under 15 MB |
| (not stated) | Characters in file names that cannot be printed, including text-direction overrides, are shown as `\uXXXX` escapes |
| (not stated) | Time budget is 80% of `DISK_TIMEOUT_SECONDS`; files over 50 MB, and anything past 5,000 files or 1 GB extracted, are listed but not analysed and the job is `partial` |

**Known limits:**

- RAW images only. Deleted files are listed but not recovered; NTFS alternate data streams, unallocated space and shadow copies are not examined.
- Tested with generated FAT16 and ext4 images (MBR, GPT and no partition table), not with an NTFS image or a real seized disk.
- Analysing a large image needs up to 1 GB of free space in the data directory while it runs.
- `disk_main.py`, the contributed command-line tool, keeps extracted files in `static_analysis_engine/output/` unless run with `--cleanup`. The server does not use it.

### Phase 3 step 4: dynamic analysis

**Implemented:** `backend/analyzers/dynamic/` (CAPE client and report reader), `backend/sandbox.py` (submission and polling), `backend/modules.py` (what can run on this server) and `confirm_execution` on `POST /api/jobs`. This replaces step 1's notes that dynamic, `confirm_execution` and the poller do not exist. The contributed dynamic code was not used: it was rewritten, and its behaviour hints and host process and file monitors were dropped as agreed.

**Not tested against a real CAPE.** There is no CAPE server. Endpoint names, form fields, task states and report keys were checked against the CAPEv2 source and documentation on 2026-12-08, and tests use a stand-in that answers the same way, over a mocked transport and over real HTTPS. A real instance can still differ: its `api.conf` can disable calls or require report permissions, and community signatures can use other severity values.

**Differences from sections 8.4 and 16:**

| Design | Built |
| :--- | :--- |
| Task status | Read from `tasks/view`, which also follows a task CAPE has recovered under another ID |
| Failure states | Include `failed_reporting`, which the contribution missed |
| Verdict | As designed (severity 3 or higher counts as high). If no process ran and nothing was detected it is `not_assessed`, not `no_detections` |
| Report reading | In a limited child process, like captures and images. All reports of one job: 200 MB at most. At most 25 tasks per job |
| (not stated) | Private and local addresses and names, guest machine names, signature raw data and CAPE's version are left out of results |
| (not stated) | A failed or interrupted submission is never sent again. Errors while waiting are retried until `SANDBOX_MAX_WAIT_SECONDS` |
| (not stated) | The CAPE client ignores proxy settings in the environment and follows no redirects, so the token only goes to the configured address |

**Known limits:**

- `SANDBOX_API_URL` may use `http`, which sends the token and samples unencrypted. Use it only on a trusted link.
- With `QUARANTINE_RETAIN_SAMPLES=false` the file is deleted when its automatic analysis finishes, usually before dynamic analysis can be requested.
- One thread submits and polls: a slow sandbox delays other dynamic jobs, not local ones.
- Cancelling a job, and deleting the task or sample on the CAPE host, are not implemented.
- Screenshots, memory dumps, the capture CAPE records and API call arguments are not imported.
- The dashboard had no view for dynamic analysis at this step (added in Phase 5).

### Phase 3 step 5: threat intelligence and reporting

**Implemented:** `backend/intel/` (ATT&CK table and case assessment), `GET /api/iocs` (filters `type`, `q`, `case_id`) and `/{id}`, `assessment` on `GET /api/cases/{id}`, `POST /api/cases/{id}/reports`, `GET /api/reports`, `/{id}` and `/{id}/download?format=json|html`, and the audit actions `report_generated` and `report_downloaded`. This replaces step 1's note that the IOC and report routes and the assessment do not exist.

**As built, beyond sections 9 and 10:**

| Point | Built |
| :--- | :--- |
| Which run counts | For each submission and module, the latest run that produced a result. A later failed run is shown in coverage but does not remove it |
| ATT&CK table | 16 static rules (`capability`), one network finding and 16 CAPE signature names (`observed`). Rules that point to no single technique are left unmapped |
| ATT&CK sources | IDs, names and tactics read from attack.mitre.org on 2026-12-08, signature names from the CAPEv2 community repository. The technique IDs CAPE signatures declare are often retired, so they are not used |
| Mappings of old results | Rebuilt from stored matches and findings at every server start, so history from before this step is covered and table changes apply to it |
| Report size | At most 2,000 findings, 10,000 indicators, 5,000 YARA matches and 2,000 mappings, most severe first; the report says when something was left out |
| Report contents | Findings, not whole module results (no connection, process or file listings). The static engine's error messages are left out because they can quote server paths |
| HTML defanging | Indicators always; in free text, links and IPv4 addresses, and host names in network and sandbox text only, so file names stay readable |

**Known limits:**

- Reports exist for cases. Analyses made through the original routes belong to no case, and there is no route to move one into a case.
- A report is a snapshot: purging evidence or deleting an investigation later does not remove it. Deleting the case does.
- Report generation is not rate limited.
- The CAPE signature mappings have not been seen on a real sandbox.
- `GET /api/jobs/{id}/result` and the original analysis routes still return static engine error messages unchanged, which can include a server path.
- No STIX/TAXII export and no PDF (print the HTML).

### Phase 5: dashboard

**Implemented:** views for network analysis, disk forensics, dynamic analysis (replacing its placeholder), indicators (replacing the threat-intelligence placeholder and its sample STIX object) and cases and reports; module status and job counts on the overview; module status and upload limits in settings; a sidebar status that follows `/api/health`. Shared pieces: `EvidenceUpload`, `JobParts` (status, polling, findings, indicators, warnings), `ui.jsx` (panels, tables, pager, loading, empty and error states) and `hooks/useApi.js`. The static analysis and history views are unchanged. No new packages.

**Server additions:** `/api/health` gains `upload_limits_bytes` (per kind) and `/api/stats` gains `jobs_by_module` and `active_jobs`.

**As built, beyond section 15:**

| Point | Built |
| :--- | :--- |
| Uploads in the network and disk views | Sent with the view's kind, so a capture or image with an unusual name is treated as the analyst intends. The upload area is hidden when the module cannot run |
| Dynamic analysis | The analyst picks a file uploaded for static analysis, ticks a confirmation, then starts the run; the button stays disabled until then |
| Adding evidence to a case | From the case page, with the server choosing the module from the content. Static analysis view uploads still create their own case, as before |
| Values shown that were hardcoded before | Overview module list, sidebar status and rule-file count, settings upload limit and rule files now come from the server. The "pending" count is jobs queued or running |
| Report downloads | Fetched with the session token and saved under the server's own file name |

**Checked:** in a browser against a real server on scratch data: every new view, an upload from the network view, indicator search and sightings, case assessment, report generation and both downloads, a dynamic run against a stand-in sandbox (not CAPE), and the disk view against a Linux server in Docker analysing a generated FAT16 image. Phone-width layout of the new views.

**Known limits:**

- There are no automated frontend tests: the project has no frontend test tooling, and none was added. The views were checked by hand as above.
- On a phone-width screen the existing top header is wider than the screen (the logout button sits past the edge). This predates Phase 5.
- Lists refresh when a job the view started finishes; jobs started elsewhere appear after Refresh.
- Static engine settings shown in Settings other than the upload limit (time budget, entropy threshold and so on) are still fixed text, as before.

### Phase 6: unified workflow

**Module inputs and requirements.** Not every module runs on every upload. The server picks the automatic module from the file's content (captures by their magic bytes, disk images by a `.dd`, `.img` or `.raw` name, everything else is a file), or from the `kind` the client sends.

| Module | Accepts | Runs | Needs | Limits (defaults) |
| :--- | :--- | :--- | :--- | :--- |
| Static | Any file (PE, ELF, PDF, APK, ZIP and others are parsed; anything else gets hashes, strings and YARA) | Automatically for files; on request for any submission | Nothing extra | `MAX_UPLOAD_SIZE_BYTES` 100 MB; the engine's own time budget |
| Network | PCAP or PCAPNG | Automatically for captures; on request for any submission (a file that is not a capture fails its job with a plain message) | `dpkt` | `MAX_PCAP_SIZE_BYTES` 200 MB; `NETWORK_TIMEOUT_SECONDS` 300; `NETWORK_MAX_PACKETS`; child process with `WORKER_MEMORY_LIMIT_MB` |
| Disk | RAW disk images | Automatically for disk images; on request for files too (an image with another name) | `pytsk3` loading on the server (Linux in practice) | `MAX_DISK_IMAGE_SIZE_BYTES` 1 GB; `DISK_TIMEOUT_SECONDS` 1800; child process |
| Dynamic | Ordinary files only, never captures or images | Only on request with `confirm_execution: true`; never automatically | A CAPEv2 server configured with the `SANDBOX_*` settings | `SANDBOX_MAX_FILE_BYTES` 100 MB; `SANDBOX_TIMEOUT_SECONDS` 120 run time; `SANDBOX_MAX_WAIT_SECONDS` 1800 |

**The 15 steps of the requested workflow, as built:**

| Step | How |
| :--- | :--- |
| 1-3 Upload, validate, SHA-256 | `POST /api/evidence`: size limit per kind while streaming, empty files refused, SHA-256, SHA-1 and MD5 computed while storing |
| 4 Case | `case_id` in the upload, or a new case named after the file |
| 5 Store | Content-addressed, read-only, under `data/evidence/`; never served or executed |
| 6 Job | One job per module run, with status, stage, requester and times |
| 7 Static | Automatic for files |
| 8 Dynamic | Explicit request with confirmation. "Or configured" (running every upload in the sandbox automatically) was not built: the approved design requires a person to confirm each run |
| 9 Network | Automatic for captures; traffic seen in the sandbox is imported with the dynamic result |
| 10 Disk | Automatic for disk images where the module is available |
| 11 Normalise and correlate | Every module's output is a `ModuleResult`; indicators, YARA matches and mappings go to shared tables keyed by job, submission and case |
| 12 IOCs | One `iocs` row per indicator, with every sighting. A SHA-256 indicator that equals a stored evidence file is linked to it (`stored_evidence` on `GET /api/iocs/{id}`, added in this phase) |
| 13 ATT&CK | Reviewed table; `capability` for static rules, `observed` for traffic and sandbox findings |
| 14 Explainable risk | The case verdict with its reasons and coverage. No numeric score, as decided in the design |
| 15 Report | `POST /api/cases/{id}/reports`, JSON and HTML |

**Checked:** `tests_phase6_workflow.py` takes one case through the HTTP API: a file, a capture and (on Linux) a generated disk image uploaded into it, a confirmed sandbox run answered by a stand-in for CAPE, then indicators seen by two modules, the hash link, ATT&CK mappings from three modules, the assessment, both report formats and the audit trail. On Windows the disk part is skipped inside the test, because the module is unavailable there. The original upload route is checked to feed the same indicator store.

**Not built in this phase:**

- Requests for network analysis of a file that is not a capture are still accepted and fail as a job, as before (an existing test relies on it).
- Automatic sandbox submission, as above.
- A sandbox run uses the stand-in in tests; it has not run against a real CAPE.

### Phase 7: security review

Each requirement was checked against the code. Five gaps were found and fixed test-first (`tests_phase7_security.py`, and three checks added to the real-server script).

| Requirement | Control | Where it is tested |
| :--- | :--- | :--- |
| File validation | Kind from content (capture magic) or name (disk images); empty files refused; each parser treats input as hostile and returns an error result instead of raising | `tests_phase3_core.py`, `tests_phase3_network.py`, `tests_phase3_disk.py`, `tests_phase3_dynamic.py` |
| File size limits | Per kind while streaming. **Fixed:** the original `/api/analyze` route now also refuses a missing or invalid token, or a declared size over its limit, before reading the body | `tests_phase3_api.py`, `tests_phase7_security.py`, real-server checks |
| Path traversal | Content-addressed storage; generated names for extraction; quarantine references checked for containment | `tests_phase1_1_fixes.py`, `tests_phase3_core.py` |
| Safe evidence storage | Read-only, hash-named, never served; purge by administrators only | `tests_phase3_core.py` |
| Authentication and authorisation | Every route listed and checked for 401 and, where destructive, 403 | `tests_phase1_hardening.py`, `tests_phase3_api.py` |
| Audit logging | Append-only table (update and delete triggers) | `tests_phase3_core.py`, `tests_phase4_migrations.py` |
| API input validation | Pydantic models, bounded pages and string lengths, strict booleans for `confirm_execution` | `tests_phase3_api.py`, `tests_phase3_intel.py` |
| Restricted execution | Parsers of captures, images and sandbox reports run in child processes with memory and time limits; same OS user, so containment only | `tests_phase3_core.py` |
| Timeouts and resource limits | Per module (section 7); packet, connection, entry, report-size and task caps | module tests |
| Network isolation for execution | Nothing runs on the host; CAPE gets an explicit route (`none` by default). **Fixed:** in production the sandbox address must use https | `tests_phase3_dynamic.py`, `tests_phase7_security.py` |
| Safe cleanup | Work folders removed per job and at start-up; extracted files deleted | `tests_phase3_core.py`, `tests_phase3_disk.py` |
| No internal details exposed | **Fixed:** static engine messages could quote the stored file's server path; they are cleaned when written and when older records are read. **Fixed:** protective headers and a Content Security Policy on every response; interactive API documentation is off in production | `tests_phase7_security.py`, `tests_phase3_dynamic.py` |
| Abuse | Login, upload, job request and **(fixed)** report generation are rate limited per client address | `tests_phase1_hardening.py`, `tests_phase7_security.py` |

**Remaining risks (not fixed):**

- The access token is kept in the browser's `localStorage`, as before; a cross-site scripting flaw could read it. The new Content Security Policy and React's escaping reduce that risk; moving to an `HttpOnly` cookie would change the login flow and was not done.
- `GET /api/analyses/{id}` still returns `quarantine_path`, the quarantine copy's own file name without any folder. Existing tests rely on it.
- In development, `SANDBOX_API_URL` may use http, which sends the token and samples unencrypted.
- Network results show URLs as captured, including query strings that can hold sensitive values.
- One server process: the rate limiter and job queue are in memory or in SQLite, not shared across processes.
- Dependencies were not checked against vulnerability databases: that sends the project's dependency list to an outside service and was not run without your approval.
- On a phone-width screen the top header overflows (layout only).
