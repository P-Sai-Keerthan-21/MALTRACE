# Integration Test Report

**Date:** 2026-12-09
**Code:** branch `claude/maltrace-module-integration-888057`, Phase 8 changes on top of commit `1715ae5`
**Result:** every check passed on both platforms. Nothing failed. Skipped tests and unverified areas are listed below.

## 1. Environments

| | Windows | Linux |
| :--- | :--- | :--- |
| System | Windows 11 Home (10.0.26300) | Debian 13 (trixie) in Docker, run with `--network none` |
| Python | 3.12.10 | 3.12.16 |
| Libraries | FastAPI 0.163.1, Pydantic 2.14.3, yara-python 4.5.4, dpkt 1.9.8 | as Windows, plus pytsk3 (The Sleuth Kit 4.15.0) |
| Node.js | 24.18.0 (dashboard checks) | not installed; dashboard checks run on Windows only |
| Disk module | unavailable: Smart App Control blocks pytsk3's native library | available |

Every run used new, empty temporary folders for the database, evidence, uploads and logs.

## 2. Results

| Check | Windows | Linux |
| :--- | :--- | :--- |
| pytest: static engine tests and all platform tests | **429 passed, 13 skipped** | **471 passed** |
| `tests_backend.py` (the original 12 checkpoints) | 12/12 passed | 12/12 passed |
| Dashboard client tests (`npm test`) | 8/8 passed | not run |
| Dashboard lint (`npm run lint`) | 0 errors, 14 warnings | not run |
| Dashboard production build (`npm run build`) | succeeded | not run |
| Real server: platform check (uploads, guards, jobs, restart, integrity) | 0 failed | 0 failed |
| Real server: indicators, ATT&CK, assessment and reports | 16 checks, 0 failed | 16 checks, 0 failed |
| Real server: dynamic analysis, stand-in sandbox over real HTTPS | 0 failed | 0 failed |
| Start-up and migration on a copy of the real database | 0 failed | not run |
| `run_tests.bat` end to end | passed | not applicable |

**Skipped on Windows:** the 13 disk tests that need pytsk3. The same tests pass on Linux.
**Lint warnings:** all 14 are in files that predate the integration (`AnalysisReport.jsx`, `AnalysisProgress.jsx`, `FileDropzone.jsx`, `utils.js`, `api.js`'s original upload function, and `App.jsx`'s original history effect). The new dashboard code has none.

### Commands

```powershell
run_tests.bat
```

That runs the 12 checkpoints, every pytest suite and the dashboard checks against a temporary folder. The Linux suite runs the same pytest files in the Docker image `maltrace-disk-test`. The real-server checks are scripts kept outside the repository; section 5 says what they do.

## 3. Coverage of the required areas

| Area | Tests | Notes |
| :--- | :--- | :--- |
| Existing static analysis | `static_analysis_engine/tests` (52 passed on Windows), `tests_backend.py`, `tests_phase1_*`, `tests_phase2_performance_ui.py` | Unchanged tests, all passing |
| Dynamic analysis | `tests_phase3_dynamic.py` (37), workflow test, real-server script | Against a stand-in that answers like CAPEv2's API, never a real CAPE |
| Network analysis | `tests_phase3_network.py` (49) | Generated captures only |
| Disk forensics | `tests_phase3_disk.py` (16), the engine's disk test file, workflow test | Generated FAT16 and ext4 images; Linux only |
| Database operations | `tests_phase3_core.py` (37), `tests_phase3_intel.py` (21) | |
| Database migrations | `tests_phase4_migrations.py` (27), start-up script on a copy of the real database | Includes rollback and simultaneous upgrades |
| Authentication | `tests_phase1_hardening.py`, `tests_phase3_api.py` | Every route checked for 401, destructive ones for 403 |
| API endpoints | `tests_phase3_api.py` (36), `tests_phase3_intel.py`, `tests_phase7_security.py` | A test fails if a route is added without being listed |
| Frontend integration | `frontend/tests/api.test.js` (8), `tests_phase8_integration.py` contract test | The contract test checks that each of the 28 calls in the dashboard's API client matches a server route and method. The views were checked by hand in a browser (Phase 5) |
| Report generation | `tests_phase3_intel.py`, workflow test | JSON hash, escaping, defanging, size caps, download headers |
| Error handling | Every module's suite has hostile, damaged or oversized input cases | |
| Concurrent jobs | `tests_phase8_integration.py`: 12 simultaneous uploads (6 files, 6 captures) through the running server; duplicate job requests at once; `tests_phase3_core.py`: 4 dispatcher threads | |
| Security | `tests_phase7_security.py` (10) | Headers, unread refusals, path cleaning, sandbox address, rate limits |
| Workflow | `tests_phase6_workflow.py` (4) | One case through every module |

## 4. Database integrity

- `PRAGMA integrity_check` and `PRAGMA foreign_key_check` are clean after 12 concurrent analyses, and after a full workflow followed by purge, deletion and case removal (`tests_phase8_integration.py`).
- After concurrent analyses an indicator found by six jobs is one `iocs` row with six sightings.
- After deletions no sighting points at a missing job and no indicator is left without a sighting.
- The real-server script checks integrity and foreign keys after two server runs with a restart.
- The start-up script upgrades a copy of the real database, keeps the original tables unchanged, and makes backups.

## 5. Real-server checks

These start `run_server.py` as a separate process on a free port and use plain HTTP clients.

- **Platform:** uploads of every kind, refusal of missing tokens and oversized bodies before reading (evidence and original routes), CORS on refusals, a job interrupted by a restart, a queued job resumed after one, a purge, logs free of passwords and tracebacks, protective headers.
- **Indicators and reports:** a file and a capture in one case; indicator search; ATT&CK techniques from two modules; report downloads with their headers; an unchanged report and mappings after a restart; the audit trail.
- **Dynamic:** an untrusted certificate stops submission before anything is sent; with the private CA a confirmed job completes; the token and guest details never appear in answers or logs; a restart resumes a waiting job without resubmitting.

## 6. Problems found during testing

| Problem | Status |
| :--- | :--- |
| `run_tests.bat` ran the tests against the configured database. Importing the app migrates it and seeds accounts, and `tests_backend.py` writes records into it | **Fixed:** the runner now points the database, evidence, uploads and logs at a new temporary folder, and lets a preset `PYTHON_EXE` take priority |
| `run_tests.bat` did not run the newer test files or any dashboard checks | **Fixed** |
| A real-server check script occasionally chose a disk image as its "queued file" and expected static analysis to succeed on it (1 run in 5 on Linux) | **Fixed** in the script (Phase 3), then 20 clean runs |

## 7. Not verified

- **CAPE:** dynamic analysis has never run against a real CAPEv2 server.
- **Samples:** no real malware was used. All samples are generated or inert test files.
- **Disk images:** only on Linux, and only RAW images built by the test factory.
- **Platforms and scale:** macOS was not tested, and neither were several server processes at once or large production-size inputs.
- **Dashboard:** it has no component tests, only the API-client tests, the route contract and manual browser checks. It was checked in the Chromium-based browser pane and Edge (headless); other browsers were not tried.
- **Dependencies:** they were not checked against vulnerability databases.
