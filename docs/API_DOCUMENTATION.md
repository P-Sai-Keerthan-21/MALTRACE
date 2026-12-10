# MALTRACE API Documentation

All routes are under `/api` on the same server that serves the dashboard (default `http://127.0.0.1:8000`). This document lists every route the server registers; `tests_phase3_api.py` fails if a new route is added without being added to its authorisation list.

In development, interactive documentation is at `/docs`. It is switched off when `ENVIRONMENT=production`.

## 1. Conventions

**Authentication.** `POST /api/auth/login` returns a JWT. Send it as `Authorization: Bearer <token>`. Tokens last `JWT_ACCESS_TOKEN_EXPIRE_MINUTES` (default 60). Without a valid token a route answers `401`.

**Roles.** `analyst` can use everything below except the routes marked *admin*. `admin` can use all routes. A role that is not allowed gets `403`.

**Lists** of the new routes answer:

```json
{"total": 42, "items": [ ... ], "limit": 50, "offset": 0}
```

`limit` is 1-200 (default 50), `offset` is 0 or more; anything else is `400`.

**Errors** are `{"detail": "..."}`. The message never contains stack traces, server paths, sandbox addresses or tokens.

| Status | Meaning |
| :--- | :--- |
| 400 | Invalid request (bad parameter, missing confirmation, wrong kind of evidence) |
| 401 | Missing, invalid or expired token |
| 403 | Role not allowed |
| 404 | Not found |
| 409 | Module unavailable on this server, job not finished, job already queued, or file no longer stored |
| 413 | Upload or file over the limit |
| 422 | Request body or form fields failed validation |
| 429 | Rate limit reached |
| 500 | Unexpected server error (details only in the server log) |

**IDs** are 32-character hex strings, except indicator IDs (integers) and the original routes' investigation IDs. **Times** are UTC ISO-8601 ending in `Z`; the original routes keep their `+00:00` form.

**Rate limits** (per client address, per minute): login `RATE_LIMIT_AUTH_PER_MINUTE` (20); uploads, job requests, original analyses and report generation `RATE_LIMIT_ANALYZE_PER_MINUTE` (15 each). `X-Forwarded-For` is ignored unless `TRUST_PROXY_HEADERS=true`.

**Response headers.** Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a `Content-Security-Policy`.

**Common objects.** A *verdict* is one of `not_assessed`, `no_detections`, `informational`, `suspicious`, `likely_malicious`. A *severity* is one of `info`, `low`, `medium`, `high`, `critical`. A *module* is one of `static`, `network`, `disk`, `dynamic`. A job *status* is one of `queued`, `running`, `success`, `partial`, `failed`.

## 2. Route index

| Method and path | Role | Section |
| :--- | :--- | :--- |
| `GET /api/health` | none | 3 |
| `POST /api/auth/login` | none | 3 |
| `GET /api/auth/me` | any signed-in user | 3 |
| `GET`, `POST /api/auth/users` | admin | 3 |
| `GET /api/stats` | analyst | 3 |
| `POST /api/analyze` | analyst | 4 |
| `GET /api/samples` | analyst | 4 |
| `POST /api/analyze-sample/{sample_name}` | analyst | 4 |
| `GET /api/analyses` | analyst | 4 |
| `GET /api/analyses/{id}` | analyst | 4 |
| `GET /api/analyses/{id}/strings` | analyst | 4 |
| `GET /api/analyses/{id}/export` | analyst | 4 |
| `DELETE /api/analyses/{id}` | admin | 4 |
| `POST /api/quarantine/cleanup` | admin | 4 |
| `GET /api/modules` | analyst | 5 |
| `GET`, `POST /api/cases` | analyst | 6 |
| `GET /api/cases/{case_id}` | analyst | 6 |
| `DELETE /api/cases/{case_id}` | admin | 6 |
| `POST /api/evidence` | analyst | 7 |
| `GET /api/evidence`, `/api/evidence/{evidence_id}` | analyst | 7 |
| `DELETE /api/evidence/{evidence_id}` | admin | 7 |
| `POST /api/jobs` | analyst | 8 |
| `GET /api/jobs`, `/api/jobs/{job_id}` | analyst | 8 |
| `GET /api/jobs/{job_id}/result` | analyst | 8 |
| `GET /api/jobs/{job_id}/disk-entries` | analyst | 8 |
| `GET /api/iocs`, `/api/iocs/{ioc_id}` | analyst | 9 |
| `POST /api/cases/{case_id}/reports` | analyst | 10 |
| `GET /api/reports`, `/api/reports/{report_id}` | analyst | 10 |
| `GET /api/reports/{report_id}/download` | analyst | 10 |
| `GET /api/audit` | admin | 11 |

No route returns the content of uploaded samples or of files extracted from disk images.

## 3. Platform and accounts

### `GET /api/health`

Public. Server status and limits; no secrets.

```json
{
  "status": "healthy", "platform": "...", "version": "1.1.1", "stage": "...",
  "engine": "Static Analysis Engine v1.0.0", "yara_rules_loaded": 6, "rule_files": ["pe_suspicious.yar", "..."],
  "auth_enabled": true, "sandbox_enabled": false, "quarantine_retention_hours": 168,
  "upload_limits_bytes": {"file": 104857600, "pcap": 209715200, "disk_image": 1073741824},
  "supported_formats": [{"type": "pe", "name": "...", "extensions": [".exe", "..."]}]
}
```

`yara_rules_loaded` counts rule files. `upload_limits_bytes` was added by the integration.

### `POST /api/auth/login`

Body `{"username": "...", "password": "..."}` (1-64 and 1-128 characters). Answers `{"access_token", "token_type": "bearer", "expires_in", "user": {"id", "username", "role"}}`, or `401`. Successes and failures are audited.

### `GET /api/auth/me`

The signed-in user.

### `GET /api/auth/users` (admin), `POST /api/auth/users` (admin)

List accounts as `{"users": [...]}`, or create one: `{"username": 3-64, "password": 8-128, "role": "analyst"|"admin"}` → `201`. `409` if the name exists.

### `GET /api/stats`

Counts from stored results:

```json
{
  "total_samples": 12, "malicious_samples": 4, "clean_samples": 6, "pending_investigations": 0,
  "type_breakdown": {"pe": 5, "pdf": 2}, "recent_investigations": [ ... ],
  "jobs_by_module": {"static": 12, "network": 3, "disk": 1, "dynamic": 0}, "active_jobs": 1
}
```

The first six fields describe static analyses, as before. `pending_investigations` is always `0`, as it always was; use `active_jobs` (queued or running jobs of every module). `jobs_by_module` and `active_jobs` were added by the integration.

## 4. Original static analysis routes

These keep their paths, roles and response shapes. Each analysis is also recorded as a finished static job without a case, so it appears in job lists and the indicator store.

### `POST /api/analyze`

Multipart form with `file`. Runs static analysis synchronously and answers with the engine's full report (`analysis_id`, `hashes`, `file_type`, `strings`, `yara`, `summary`, `errors`, `warnings`, ...). Requests without a valid token, or declaring a body over `MAX_UPLOAD_SIZE_BYTES`, are refused before the body is read (`401`, `413`).

### `GET /api/samples`, `POST /api/analyze-sample/{sample_name}`

The bundled test samples (`[{"name", "size_bytes", "extension"}]`), and a synchronous analysis of one of them. Names outside the samples folder are `404`.

### `GET /api/analyses`

History. Query: `limit` (1-200, default 50), `offset`, `search`, `verdict`, `file_type`. Answers `{"total", "items", "limit", "offset"}`.

### `GET /api/analyses/{id}`

One stored record with its `report`. Error messages and warnings in the report have server paths replaced (`<stored file>`, `<server path>`). `quarantine_path` is the quarantine copy's own file name, without a folder.

### `GET /api/analyses/{id}/strings`

Extracted strings, paged. Query: `limit` (1-500, default 100), `offset`, `search`, `encoding` (`ascii`, `utf16le`).

### `GET /api/analyses/{id}/export`

The report as a JSON attachment. Audited (`analysis_exported`).

### `DELETE /api/analyses/{id}` (admin)

Deletes the history record, its quarantine copy, its job and that job's indicators, matches and mappings. Audited.

### `POST /api/quarantine/cleanup` (admin)

Removes quarantine copies older than `max_age_hours` (default `QUARANTINE_RETENTION_HOURS`). Audited.

## 5. Modules

### `GET /api/modules`

What can run on this server and why not:

```json
[
  {"name": "static", "available": true, "reason": ""},
  {"name": "network", "available": true, "reason": ""},
  {"name": "disk", "available": false, "reason": "The pytsk3 library (The Sleuth Kit) is not installed or could not be loaded."},
  {"name": "dynamic", "available": false, "reason": "No sandbox is configured on this server."}
]
```

| Module | Accepts | Runs |
| :--- | :--- | :--- |
| `static` | Any file | Automatically for files; on request for any submission |
| `network` | PCAP or PCAPNG | Automatically for captures; on request for any submission (a non-capture fails its job) |
| `disk` | RAW disk images | Automatically for disk images; on request for files too |
| `dynamic` | Ordinary files only | Only on request with `confirm_execution: true` |

## 6. Cases

### `GET /api/cases`

Paged list: `{"id", "title", "description", "created_by", "created_at", "submission_count"}`, newest first.

### `POST /api/cases`

Body `{"title": 1-200, "description": up to 5000 or null}` → `201` with the case. Audited (`case_created`).

### `GET /api/cases/{case_id}`

The case with `submissions`, `jobs` and an `assessment`:

```json
{
  "id": "...", "title": "Incident 42", "submissions": [ ... ], "jobs": [ ... ],
  "assessment": {
    "verdict": "likely_malicious", "highest_severity": "high",
    "reasons": [{"job_id": "...", "module": "static", "file_name": "invoice.exe", "verdict": "likely_malicious",
                 "highest_severity": "high", "findings": [{"key", "severity", "title"}], "yara_rules": ["..."]}],
    "coverage": [{"submission_id", "file_name", "kind", "module", "status", "job_id", "result_job_id",
                  "verdict", "highest_severity", "note"}],
    "techniques": [{"job_id", "technique_id", "technique_name", "tactic", "basis", "evidence_key", "detail",
                    "module", "file_name"}]
  }
}
```

- The verdict is the highest verdict among the case's results; there is no numeric score.
- `coverage` has one row per submission and applicable module. `status` is `not_run` when the module never ran, with the reason in `note`. `result_job_id` is the latest run that produced a result, which a later failed run does not replace.
- `basis` is `capability` (a static signature: the file could do this) or `observed` (seen in traffic or in the sandbox).

### `DELETE /api/cases/{case_id}` (admin)

Removes the case and its reports. Evidence, submissions and results remain, without a case. Audited.

## 7. Evidence

### `POST /api/evidence` → `202`

Multipart form: `file` (required), `case_id` (optional; a new case named after the file is created when absent), `kind` (optional: `file`, `pcap`, `disk_image`; detected from the content and name when absent).

```json
{
  "case_id": "...", "evidence_id": "...", "submission_id": "...", "sha256": "...", "kind": "pcap",
  "already_known": false,
  "jobs": [{"id": "...", "module": "network", "status": "queued"}],
  "unavailable": []
}
```

- When the automatic module cannot run here, `jobs` is empty and `unavailable` gives the module and reason; the file is still stored.
- Uploads without a valid token, or declaring more than the largest limit, are refused before the body is read. Each kind's own limit is enforced while streaming (`413`), and empty files are `400`.
- Audited (`evidence_uploaded`).

### `GET /api/evidence`, `GET /api/evidence/{evidence_id}`

Stored files by content: `{"id", "sha256", "sha1", "md5", "size_bytes", "first_seen_at", "purged_at", "purged_by", "stored"}`. The list adds `file_name`, `kind` and `submission_count`; one file adds its `submissions` and `jobs`. Never file contents or server paths.

### `DELETE /api/evidence/{evidence_id}` (admin)

Purges every stored copy of the content (also quarantine copies). Hashes, submissions and results are kept. `409` while a job for it is queued or running. Answers `{"status": "success", "removed_files": n}`. Audited (`evidence_purged`).

## 8. Jobs

### `POST /api/jobs` → `202`

Body `{"submission_id": "...", "module": "network", "confirm_execution": false}`. Runs (or re-runs) a module on something already submitted. Answers the job.

- `400`: unknown module; dynamic analysis without `confirm_execution: true` (a strict boolean); dynamic analysis of a capture or disk image.
- `404`: unknown submission.
- `409`: module unavailable (with its reason), the same module already queued or running for the submission, or the file no longer stored.
- `413`: the file is over that module's limit.
- Audited (`job_requested`; dynamic requests also record the confirmation).

### `GET /api/jobs`

Paged, newest first. Filters: `status`, `module`, `submission_id`, `case_id`.

### `GET /api/jobs/{job_id}`

```json
{
  "id": "...", "submission_id": "...", "evidence_id": "...", "case_id": "...", "file_name": "invoice.exe",
  "sha256": "...", "module": "dynamic", "status": "running", "stage": "sandbox_running",
  "requested_by": "analyst", "created_at": "...", "started_at": "...", "finished_at": null, "error": null,
  "investigation_id": null, "verdict": null, "highest_severity": null
}
```

`stage` while running: `starting`, `analyzing`, `submitting`, `sandbox_running` or `parsing`. `error` is a plain message.

### `GET /api/jobs/{job_id}/result`

The `ModuleResult` of a finished job; `409` while it runs, `404` if it produced none.

```json
{
  "schema_version": "1.0", "module": "network", "status": "success", "verdict": "suspicious",
  "highest_severity": "medium",
  "findings": [{"key": "net.nxdomain_burst", "severity": "medium", "title": "...", "detail": "...", "context": {}}],
  "indicators": [{"type": "domain", "value": "bad.example.com", "severity": "info", "context": "DNS query"}],
  "yara_matches": [{"rule", "namespace", "severity", "category", "description", "target"}],
  "details": {"limitations": ["..."], "...": "module-specific"},
  "warnings": [], "errors": []
}
```

`details` by module:

- **static:** `file_type`.
- **network:** `capture`, `protocols`, `connections` (largest 500), `dns`, `http`, and their counts.
- **disk:** `image`, `hashes`, `partition_table`, `partitions`, `statistics`, `summary`, `suspicious_files`, `entry_count`.
- **dynamic:** `sandbox`, `network_route`, `task_count`, and `tasks` with processes, file and registry changes, commands, mutexes, services, network activity, dropped files and payloads.

### `GET /api/jobs/{job_id}/disk-entries`

The files listed in a disk image, paged: `{"partition_index", "path", "inode", "type", "size", "deleted", "sha256", "severity", "details"}`. `404` for jobs of other modules.

## 9. Indicators

### `GET /api/iocs`

Every indicator once, newest first. Filters: `type` (`url`, `ipv4`, `ipv6`, `domain`, `email`, `windows_path`, `unix_path`, `registry_key`, `sha256`), `q` (case-insensitive text, up to 2048 characters), `case_id`. Items: `{"id", "type", "value", "first_seen_at", "sighting_count", "evidence_count", "highest_severity"}`.

### `GET /api/iocs/{ioc_id}`

One indicator, the stored evidence it is (for a SHA-256 equal to an uploaded file), and a page of sightings:

```json
{
  "id": 17, "type": "sha256", "value": "...", "first_seen_at": "...",
  "stored_evidence": [{"evidence_id": "...", "first_seen_at": "...", "purged_at": null, "file_names": ["invoice.exe"]}],
  "sightings": {"total": 2, "limit": 50, "offset": 0, "items": [
    {"job_id", "module", "seen_at", "submission_id", "case_id", "evidence_id", "file_name", "sha256", "severity", "context"}]}
}
```

## 10. Reports

### `POST /api/cases/{case_id}/reports` → `201`

Body `{"title": 1-200}` (optional; the case title by default). Stores a snapshot of the case and answers `{"id", "case_id", "title", "verdict", "content_sha256", "created_by", "created_at"}`. Rate limited and audited (`report_generated`).

The content (`report_version` `1.0`) holds `title`, `generated_at`, `generated_by`, `case`, `assessment`, `coverage`, `evidence` (names, kinds, sizes, SHA-256, SHA-1, MD5, who and when), `findings`, `indicators` (each with every file it was seen in), `yara_matches`, `attack_techniques`, `analysis_notes`, `limitations` and `truncated` (what was cut to fit: at most 2,000 findings, 10,000 indicators, 5,000 matches and 2,000 mappings, most severe first).

### `GET /api/reports`

Paged metadata, newest first. Filter: `case_id`.

### `GET /api/reports/{report_id}`

Metadata plus `content`.

### `GET /api/reports/{report_id}/download?format=json|html`

An attachment named `maltrace-report-<id>.<format>`, with `nosniff`, `Cache-Control: no-store` and `Content-Security-Policy: sandbox; default-src 'none'`.

- **JSON:** the stored text exactly; its SHA-256 equals `content_sha256`.
- **HTML:** rendered from it, with every value escaped and indicators defanged (`hxxp`, `[.]`).

Audited (`report_downloaded`, with the format).

## 11. Audit

### `GET /api/audit` (admin)

Paged, newest first. Filter: `action`. Items: `{"id", "occurred_at", "actor_id", "actor_name", "action", "object_type", "object_id", "outcome", "source_ip", "details"}`.

Actions:

- **Accounts:** `login`, `user_created`.
- **Cases and evidence:** `case_created`, `case_deleted`, `evidence_uploaded`, `evidence_purged`.
- **Analysis:** `job_requested`, `sandbox_submitted`.
- **Reports and exports:** `report_generated`, `report_downloaded`, `analysis_exported`.
- **Original routes:** `investigation_deleted`, `quarantine_cleanup`.

`outcome` is `success`, `failure` or `denied`. The table is append-only. Requests refused with 401 or 403 are not recorded.

## 12. Example session

PowerShell 7 or later (`-Form` is not available in Windows PowerShell 5.1). The password is read from an environment variable so it does not appear in the command history.

```powershell
$base = "http://127.0.0.1:8000/api"
$login = Invoke-RestMethod "$base/auth/login" -Method Post -ContentType "application/json" `
  -Body (@{ username = "analyst"; password = $env:MALTRACE_PASSWORD } | ConvertTo-Json)
$h = @{ Authorization = "Bearer $($login.access_token)" }
$up = Invoke-RestMethod "$base/evidence" -Method Post -Headers $h -Form @{ file = Get-Item .\capture.pcap }
Invoke-RestMethod "$base/jobs/$($up.jobs[0].id)" -Headers $h
$report = Invoke-RestMethod "$base/cases/$($up.case_id)/reports" -Method Post -Headers $h -ContentType "application/json" -Body "{}"
Invoke-WebRequest "$base/reports/$($report.id)/download?format=html" -Headers $h -OutFile report.html
```
