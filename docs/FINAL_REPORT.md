# MALTRACE Integration: Final Report

**Date:** 2026-12-09
**Branch:** `claude/maltrace-module-integration-888057`. `master` contains the work up to Phase 3 (merged through pull request #2); Phases 5 to 9 are on this branch only.
**Scope:** from the audited base commit `de27eac` to this branch: 94 files, 71 added and 23 changed, none deleted.

MALTRACE is now one application: one server, one dashboard, one database, one sign-in and role system, one evidence store, one job workflow. It joins the original static analysis to network capture analysis, disk image forensics and sandbox-based dynamic analysis, and combines their results into cases, indicators, ATT&CK mappings, an assessment and reports.

## 1. Original functionality preserved

- The static engine is used through its own entry point. Its one change (in `engine.py`, `file_type.py` and `file_info.py`) passes the original file name to it, so a file whose content does not match its extension is now reported. The contributed disk package was added beside it as `analyzer/disk/`.
- Every original route keeps its path, role and response shape: upload, bundled samples, history, strings, export, deletion, quarantine clean-up, accounts and health.
- `/api/health` and `/api/stats` only gained fields.
- The static analysis and history views of the dashboard work as before.
- The existing database is upgraded in place after an automatic backup. All investigations, strings and users are kept, and existing investigations are linked into the new tables.
- Every pre-existing test still passes. None was removed or weakened.

## 2. New functionality

| Area | What exists |
| :--- | :--- |
| Evidence and cases | Uploads of files, captures and disk images; content-addressed, read-only storage; cases grouping evidence |
| Jobs | A persistent job queue, worker threads, child processes with time and memory limits for untrusted parsers, recovery after restart |
| Network | PCAP/PCAPNG: connections, DNS, HTTP, indicators, findings (failed-lookup bursts, unusual ports and domains, HTTP to bare addresses) |
| Disk | RAW images through The Sleuth Kit: partitions, paged file listing, static analysis of contained files, suspicious files (Linux) |
| Dynamic | CAPEv2 submission after explicit confirmation, background polling, import of processes, file and registry changes, network activity, signatures, families, dropped files |
| Threat intelligence | One indicator store across modules, hash indicators linked to stored evidence, a reviewed ATT&CK table (capability or observed), an explainable case assessment |
| Reports | Stored case snapshots, downloadable as JSON (hashed) or escaped and defanged HTML |
| Audit | Append-only record of logins, uploads, jobs, sandbox submissions, reports, exports, deletions and purges |

Each module's accepted inputs and limits are in [INTEGRATION_ARCHITECTURE.md](INTEGRATION_ARCHITECTURE.md), section 20 (Phase 6).

## 3. Database schema changes

- **Migration 1** adds twelve tables: `cases`, `evidence_files`, `evidence_submissions`, `analysis_jobs`, `analysis_results`, `disk_entries`, `iocs`, `ioc_sightings`, `yara_matches`, `mitre_mappings`, `reports`, `audit_events`.
- It also adds a view (`job_outcomes`), append-only triggers on the audit table, and removal of indicators left without sightings.
- **Version and safety:** the schema is versioned with `PRAGMA user_version`, a backup is taken before upgrading, the change is additive, and there is a tested downgrade.
- Details: [UNIFIED_DATABASE_SCHEMA.md](UNIFIED_DATABASE_SCHEMA.md).

## 4. API changes

- **21 new routes:**
  - modules;
  - cases (list, create, read, delete);
  - evidence (upload, list, read, purge);
  - jobs (request, list, read, result, disk listing);
  - indicators (search, detail);
  - reports (generate, list, read, download);
  - audit.
- **Conventions:** paged lists and `{"detail": ...}` errors with fixed status codes.
- **Original routes:** unchanged, apart from added fields and the earlier refusal of unauthenticated or oversized uploads.
- Details: [API_DOCUMENTATION.md](API_DOCUMENTATION.md).

## 5. Frontend changes

- **New views:** Network Analysis, Disk Forensics, and Cases & Reports.
- **Placeholders replaced:** Dynamic Analysis (confirmed sandbox runs) and Threat Intelligence (now IOC Intelligence, with search and sightings).
- **Server data instead of fixed text:** module status, job counts, recent cases and upload limits on the overview and in settings; a sidebar status that follows `/api/health`.
- **Shared pieces:** evidence upload, job polling, result display, and loading, empty and error states.
- No new packages. The existing look, layout and static views are kept.

## 6. Security improvements

- **Access:**
  - authentication and roles on every new route;
  - uploads without a valid token or over the limit refused before reading (both upload routes);
  - per-kind size limits while streaming.
- **Storage:** content-addressed, read-only evidence; generated names for extracted files.
- **Containment:** untrusted parsers in limited child processes. Nothing runs on the host; dynamic analysis runs only in CAPE, after confirmation, with an explicit network route (`none` by default).
- **Sandbox connection:** TLS verification on by default and required in production, with https.
- **No leakage:** no server paths, sandbox addresses, tokens or raw errors in responses.
- **Browser:** security headers and a Content Security Policy.
- **Abuse and audit:** rate limits on login, uploads, jobs and reports; `X-Forwarded-For` ignored unless trusted; an append-only audit trail.
- **Tests:** they no longer touch the real database.
- **Reference:** requirement-by-requirement review in [INTEGRATION_ARCHITECTURE.md](INTEGRATION_ARCHITECTURE.md), section 20 (Phase 7).

## 7. Tests and their actual results

Run on 2026-12-09; full detail in [INTEGRATION_TEST_REPORT.md](INTEGRATION_TEST_REPORT.md).

| Check | Windows 11 | Linux (Debian 13, Docker) |
| :--- | :--- | :--- |
| pytest, all suites | 429 passed, 13 skipped (disk: pytsk3 blocked) | 471 passed |
| Original 12 integration checkpoints | 12/12 | 12/12 |
| Dashboard client tests | 8/8 | not run |
| Dashboard lint | 0 errors, 14 warnings (all in pre-existing files) | not run |
| Dashboard build | succeeds | not run |
| Real-server checks | all passed | all passed |
| Start-up on a copy of the real database | passed | not run |

No test failed.

## 8. Remaining issues

- **Dynamic analysis is unproven:** it has never run against a real CAPEv2 server, and network isolation of the sandbox's guests is the CAPE host's responsibility.
- **Disk analysis:** only works where `pytsk3` loads (Linux here; Windows Smart App Control blocks it).
- **Deployment:** one server process only; the job queue and rate limits are not shared across processes.
- **Browser session:** the access token is kept in `localStorage`.
- **Development-mode settings:** an http sandbox address is allowed, and the fallback account passwords in `config.py` remain (production rejects both).
- **Data shown as captured:** URLs keep their query strings, which can hold sensitive values.
- **Original route field:** `GET /api/analyses/{id}` still returns the quarantine copy's file name, because existing tests rely on it.
- **Dashboard:**
  - the top header overflows on phone-width screens (this predates the integration);
  - there are no component tests;
  - there is no audit-log view.
- **Not checked:** dependencies were not scanned for known vulnerabilities, and the migration has not run on your real database itself, only on copies.

## 9. Features not implemented

- STIX/TAXII export and sharing.
- E01, VMDK, VHD and other image containers.
- A numeric risk score, by decision: the assessment gives the verdict with its reasons.
- Automatic sandbox submission without an analyst's confirmation, by decision.
- Zeek and Suricata integration, host process and file monitoring (dropped from the contribution as agreed), and TCP stream reassembly and TLS inspection for captures.
- Cancelling a running job, and deleting tasks on the CAPE host.
- Importing sandbox screenshots, memory dumps and the capture CAPE records.

## 10. Commands to run the complete application

From the repository root on Windows, in PowerShell:

```powershell
# Install (once)
python -m venv static_analysis_engine\.venv
& "static_analysis_engine\.venv\Scripts\python.exe" -m pip install -r requirements.txt
cd frontend; npm ci; npm run build; cd ..
Copy-Item .env.example .env      # then set JWT_SECRET_KEY and the account passwords

# Run every test (uses a temporary folder, not your data)
.\run_tests.bat

# Start the platform
& "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
# Dashboard: http://127.0.0.1:8000
```

On Linux, the same with `python3 -m venv static_analysis_engine/.venv`, `static_analysis_engine/.venv/bin/python` and the pytest command from `run_tests.bat`. `pytsk3` is installed automatically on Linux, which makes disk analysis available.

To enable dynamic analysis, set `SANDBOX_ENABLED=true`, `SANDBOX_API_URL` (https) and `SANDBOX_API_KEY` in `.env` for your own CAPEv2 server, and restart.
