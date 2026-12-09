# MALTRACE Integration Audit (Phase 1)

**Date:** 2026-12-08  
**Base commit:** `de27eac` (branch `claude/maltrace-module-integration-888057`)  
**Scope:** Read-only audit. No existing source file was changed. This document is the only file added to the repository.  
**Later status:** this is the audit as written before integration. Section 14 records what became of each finding; the integrated system is described in [INTEGRATION_ARCHITECTURE.md](INTEGRATION_ARCHITECTURE.md).

Contributions audited (extracted to a temporary folder outside the repository, not copied into it):

| Archive | Contents | SHA-256 |
| :--- | :--- | :--- |
| `dynamic and network.zip` | `member2_analysis/`: a standalone FastAPI service | `d33212e2647a31e2a2fe32fd3059ab3971618677c46629fd9fc5c449fd5bce42` |
| `disk_forensics_additions.zip` | `analyzer/disk/` package, CLI, tests, sample images | `6150a0fad669e6df8d318e007e2ea4e48922bdd44d7f0f668f20ce1d865a7e81` |

Neither archive contains path-traversal entries or symlinks.

---

## 1. Summary

| Contribution | Readiness | Recommendation |
| :--- | :--- | :--- |
| Disk forensics (`disk_forensics_additions`) | Written as an extension of the existing engine; imports resolve against it. Not yet run with `pytsk3`. | Adopt, add platform controls around it. |
| Disk forensics (inside `member2_analysis`) | Second, weaker implementation that needs The Sleuth Kit command-line tools. | Do not integrate. |
| Network analysis | Working core (`dpkt` PCAP parser, IOC heuristics). Heuristics produce false positives. | Adopt the parser, fix the heuristics. |
| Dynamic analysis | **No sample is executed by this code.** The only execution path is a CAPEv2 REST client that cannot track its own submissions (§9, D1). | Adopt the CAPE client after fixing it; drop host-monitoring features. |
| Combined report / static adapter | Accepts caller-supplied "static results" and scores them. | Replace; do not integrate. |

Most important facts before any implementation:

1. **None of the contributed endpoints has authentication** (all 31 `/api` routes and `/health`).
2. **CAPE submission is broken:** the client reads `data.task_id`; CAPEv2 returns `data.task_ids`.
3. **Nothing in any codebase implements** cases, analysis jobs, MITRE ATT&CK mapping, audit events, or reports beyond JSON export. These are new work, not integration.
4. **No CAPE instance, Sleuth Kit tools, Zeek or Suricata are present on this machine.** Dynamic execution cannot be validated here without a separate sandbox.

---

## 2. Existing architecture

**Languages and frameworks:** Python 3.12, FastAPI, Pydantic v2, SQLite (stdlib `sqlite3`, no ORM), React 19, Vite 8, Tailwind 4, oxlint.

```
React SPA (frontend/src)
        |  /api/*  (Bearer JWT)
backend/app.py  -- auth.py, rate_limit.py, logging_config.py, config.py
        |
backend/services.py  (quarantine storage, runs engine in a threadpool)
        |                              |
backend/database.py (SQLite WAL)   static_analysis_engine/analyzer.analyze_file()
```

**Entry points and commands**

| Purpose | Command |
| :--- | :--- |
| Run platform | `python run_server.py` (or `start_platform.bat`), serves API and built SPA on `127.0.0.1:8000` |
| Frontend dev | `npm run dev` in `frontend/` (port 5173, proxies `/api`) |
| Frontend build / lint | `npm run build`, `npm run lint` |
| Tests | `run_tests.bat` |
| Engine CLI | `static_analysis_engine/main.py` |

**Existing API**

| Method and path | Access |
| :--- | :--- |
| `GET /api/health` | public |
| `POST /api/auth/login` | public, rate limited |
| `GET /api/auth/me` | any user |
| `GET`, `POST /api/auth/users` | admin |
| `GET /api/stats`, `GET /api/samples` | analyst |
| `POST /api/analyze`, `POST /api/analyze-sample/{name}` | analyst, rate limited |
| `GET /api/analyses`, `/{id}`, `/{id}/strings`, `/{id}/export` | analyst |
| `DELETE /api/analyses/{id}`, `POST /api/quarantine/cleanup` | admin |
| `GET /{path}` | SPA catch-all, registered last |

**Frontend navigation:** no router. `App.jsx` switches on a tab id: `overview`, `static`, `dynamic` (placeholder), `history`, `threat-intel` (placeholder), `settings`.

**Database** (`data/investigations.db`): `investigations`, `investigation_strings` (FK with cascade), `users`. Migrations are additive `ADD COLUMN` calls; `user_version` is 0.

A copy of the current local database was checked: integrity `ok`, no foreign-key violations, 188 investigations covering only 8 distinct SHA-256 values, 1,289 string rows, 2 users. 168 rows reference a quarantine file but only 96 files exist, so some references dangle.

### Existing functionality to preserve

Static analysis (hashes, entropy, file type, PE/ELF/PDF/APK parsers, ASCII/UTF-16LE strings, IOC discovery, YARA), quarantine upload with size limit and filename sanitising, JWT auth with `analyst`/`admin` roles, rate limiting, strict CORS, secret-redacting logs, history with search and filters, paginated strings, JSON export, bundled samples, admin deletion with quarantine cleanup.

---

## 3. New module architecture

### 3.1 `member2_analysis` (dynamic, network, disk, integration)

A separate application with its own `main.py`, SQLite registry, upload folders, logger, CORS settings and `.env`. Its routers import top-level packages named `api`, `utils`, `models`.

| Area | Endpoints | What it really does |
| :--- | :---: | :--- |
| `/api/dynamic` | 15 | `upload` and `analyze` run **string matching on the file** (static, not dynamic). `system/*` report processes, interfaces, connections and directory changes **of the analysis server**, not of a sample. `sandbox/*` call CAPEv2. |
| `/api/network` | 6 | Upload PCAP, parse with `dpkt`, derive IOCs and a 0-100 score; optional Zeek and Suricata subprocess wrappers. |
| `/api/disk` | 6 | Upload RAW image, call `img_stat`, `mmls`, `fsstat`, `fls`, `icat`. |
| `/api/integrate` | 4 | Store posted static results; merge IDs into a combined report with an additive score. |
| `/health` | 1 | Tool availability. |

Database: `disk_images`, `dynamic_samples`, `pcap_files`, `static_results`, `combined_reports`, `sandbox_tasks` (created lazily). The shipped `data/registry.db` is empty and unused by the default path.

### 3.2 `disk_forensics_additions`

A library, not a service. `analyze_disk_image(path, config)` returns one JSON-serialisable dict and does not raise for bad input.

```
validator.py -> hash image -> tsk_reader.py (pytsk3, read-only: partitions, walk)
   -> extractor.py (generated names, size/count limits)
   -> existing analyzer.analyze_file() per extracted file
   -> aggregate suspicious files and IOCs -> re-hash image (integrity check)
```

Supports RAW `.dd`, `.img`, `.raw` with MBR, GPT or no partition table; rejects E01, VMDK, VHD, QCOW and archives. No database, API or UI.

### 3.3 Capability availability

| Capability | Static engine | Dynamic/network | Disk additions |
| :--- | :---: | :---: | :---: |
| Execute a sample in isolation | no | only through an external CAPEv2 | no |
| Network evidence from PCAP | no | yes | no |
| File system analysis | no | via TSK CLI | via `pytsk3` |
| IOC extraction | yes | yes (two more variants) | reuses engine |
| MITRE ATT&CK mapping | no | no | no |
| Report generation | JSON export | JSON merge | JSON |
| UI | yes | no | no |

---

## 4. Duplicated and conflicting implementations

| Concern | Copies | Keep |
| :--- | :--- | :--- |
| SHA-256 | `analyzer/hashing.py`, `services._compute_sha256`, `member2/utils/hashing.py` | `analyzer/hashing.py` |
| String and IOC extraction | `analyzer/strings_extractor.py`, `behavior_hints.py`, `ioc_extractor.py` (network-specific) | engine for files; network logic only for traffic |
| Upload handling | `services.save_uploaded_file` and three copies in member2 routes | platform service |
| Disk forensics | member2 `disk_forensics/` and `analyzer/disk/` | `analyzer/disk/` |
| Combined verdict/score | engine verdict, member2 risk score, disk "highest per-file verdict", CAPE score | one explainable model (Phase 2) |
| Logging | `ps02`, `static_analysis`, member2 `output/app.log` | `ps02`, with engine logs attached |

Existing duplication noticed: `analyzer/engine.py` contains the "Day 2 stage" block twice (harmless redefinition).

---

## 5. File-by-file integration mapping

Target paths are proposals to be fixed in Phase 2.

### Disk additions

| Source | Target | Action |
| :--- | :--- | :--- |
| `analyzer/disk/{__init__,config,validator,tsk_reader,extractor,pipeline}.py` | `static_analysis_engine/analyzer/disk/` | Copy unchanged; configure `extraction_root` and limits from the backend |
| `tests/disk_image_factory.py`, `tests/test_disk_forensics.py` | `static_analysis_engine/tests/` | Copy |
| `disk_main.py`, `integration_disk_example.py` | `static_analysis_engine/` | Copy (CLI and reference) |
| `requirements.txt` | `static_analysis_engine/requirements.txt` | Add `pytsk3` only |
| `samples/disk/*` (about 31 MB) | not committed | Regenerate with the factory |

### member2_analysis

| Source | Target | Action |
| :--- | :--- | :--- |
| `network_analysis/pcap_parser.py`, `ioc_extractor.py` | `backend/analyzers/network/` | Port; fix N1-N4 |
| `network_analysis/zeek_suricata.py` | same | Port only if wanted; remove caller-supplied rules path |
| `dynamic_analysis/cape_client.py`, `sandbox_adapter.py` | `backend/analyzers/dynamic/` | Port; fix D1-D5; use `httpx`; read settings from `backend/config.py` |
| `dynamic_analysis/behavior_hints.py` | none | Drop (duplicates static engine) |
| `dynamic_analysis/process_monitor.py`, `file_monitor.py`, `sandbox_info.py` | none | Drop (monitors the server, not the sample) |
| `disk_forensics/*` | none | Drop |
| `api/network_routes.py`, `dynamic_routes.py` | new routers in `backend/` | Rewrite on platform auth, evidence and jobs; reuse behaviour |
| `api/disk_routes.py`, `integration_routes.py` | none | Replace |
| `models/schemas.py` | `backend/schemas/` | Keep only network and sandbox models |
| `utils/db.py` | none | Replaced by unified schema |
| `utils/hashing.py`, `logger.py`, `main.py`, `.env.example` | none | Use platform equivalents |
| `data/registry.db` | none | Do not commit; no records to migrate |
| `sample_data/generate_test_data.py` | test fixtures | Reuse the synthetic PCAP builder |
| `sample_data/test_*` binaries | none | Regenerate in tests |
| `tests/test_phase2.py` | new network and sandbox tests | Rewrite for authenticated APIs |
| `tests/test_api.py` | none | Covers the dropped disk routes |
| `README.md`, `integration_guide.md` | none | Several documented endpoints do not exist (§10) |

### Existing files that will need changes

`backend/app.py` (register routers before the SPA catch-all), `config.py` (sandbox, per-type size limits), `database.py` (versioned migrations, new tables), `services.py` (evidence store, job runner), `.env.example`, `.gitignore`, `README.md`, `frontend/src/{App.jsx,api.js,components/Sidebar.jsx,components/FileDropzone.jsx,views/*}`.

---

## 6. Dependencies

| Package | Platform | member2 | Disk | Installed in project venv | Note |
| :--- | :---: | :---: | :---: | :---: | :--- |
| fastapi, uvicorn, python-multipart, pydantic, httpx | used | yes | | yes | compatible lower bounds |
| pydantic-settings, PyJWT | used | | | yes | **not declared in any requirements file** |
| pefile, pyelftools, pypdf, yara-python | yes | | yes | yes | |
| python-dotenv | via pydantic-settings | yes | | yes | |
| dpkt | | yes | | **no** | required for network analysis |
| pytsk3 | | | yes | **no** | PyPI lists a Windows cp312 wheel |
| psutil | | yes | | **no** | not needed if host monitoring is dropped |
| requests | | **undeclared** | | **no** | CAPE client imports it; switch to `httpx` |
| pytest-asyncio, anyio | | yes | | anyio only | not needed |

No version conflicts were found. Gaps:

- There is no backend requirements file, and the README install command omits `PyJWT` and `pydantic-settings`, so a fresh install following it would fail at import.
- Only `dpkt` and `pytsk3` need to be added to the venv.

**Naming conflicts:** member2's top-level `main`, `tests`, `api`, `utils`, `models` would collide. `services.py` already puts `static_analysis_engine/` on `sys.path`, which has its own `main.py` and `tests/`. Ported code must live in a namespaced package. The engine can currently be imported as both `analyzer` and `static_analysis_engine.analyzer`; pick one so classes are not loaded twice.

**Configuration conflicts:** `CORS_ORIGINS` vs `ALLOWED_ORIGINS`; `M2_DB_PATH` vs `DATABASE_PATH`; `CAPE_URL`, `CAPE_API_TOKEN`, `CAPE_TIMEOUT` vs the existing unused `SANDBOX_API_URL`, `SANDBOX_API_KEY`, `SANDBOX_TIMEOUT_SECONDS`, `SANDBOX_ENABLED`.

---

## 7. Database conflicts

| Conflict | Detail |
| :--- | :--- |
| Two database files | `data/investigations.db` and member2's `output/registry.db` (with a `/tmp` fallback). |
| Three upload registries | `disk_images`, `dynamic_samples`, `pcap_files` all describe evidence files. |
| Second source of static truth | member2 `static_results` keyed by hash, filled by API callers. |
| No relationships | No foreign keys, no user attribution, no case link. |
| Type mismatch | Epoch `REAL` timestamps and dashed UUIDs vs ISO-8601 text and hex IDs. |
| `sandbox_tasks` | No unique constraint on `cape_task_id`; table created lazily on first use. |

**Risk in the existing code:** `save_investigation` uses `INSERT OR REPLACE`. With foreign keys on, replacing a row deletes its children (confirmed with an in-memory test). Once other tables reference investigations, this must become an upsert (`ON CONFLICT ... DO UPDATE`).

**Migration constraints for Phase 4:** additive only; keep `investigations` and `users`; back up before migrating; version with `PRAGMA user_version`; evidence records deduplicated by SHA-256 while each run stays a separate job (188 existing runs map to 8 hashes).

---

## 8. API integration requirements

1. Mount all new routers in the single app, before the SPA catch-all. No second server, no `/health` duplicate (extend `/api/health`).
2. Every route uses `require_analyst`; deletion and sandbox submission policy use `require_admin` where decided; uploads and submissions are rate limited.
3. One evidence upload path: sanitise, stream, size limit per evidence type, hash, store read-only under `data/`, record once.
4. Analysis becomes a job with status (`queued`, `running`, `success`, `partial`, `failed`) that the UI polls. Disk analysis (budget 30 minutes) and sandbox runs (default 300 s) cannot run inside one request.
5. Keep existing endpoints and response shapes working.
6. One error shape (`{"detail": ...}`), no `str(exception)`, no host paths.
7. Valid inputs per module:

| Module | Input | Trigger | Requirement |
| :--- | :--- | :--- | :--- |
| Static | any file up to 100 MB | automatic on upload | none |
| Network | `.pcap`, `.pcapng`, `.cap`, checked by magic bytes | automatic for captures | `dpkt` |
| Disk | RAW `.dd`, `.img`, `.raw` | automatic for images | `pytsk3` |
| Dynamic | executable or document | explicit request only | configured, reachable CAPEv2 |

---

## 9. Security concerns

### In the contributions (must be fixed or removed before integration)

"Confirmed" means reproduced with a probe against a temporary copy; "code" means established by reading.

| ID | Severity | Issue | Evidence |
| :--- | :--- | :--- | :--- |
| S1 | Critical | No authentication on any route | code |
| S2 | Critical | `GET /api/dynamic/system/file_monitor?directory=` lists any server directory | confirmed |
| S3 | Critical | `GET /api/dynamic/system/processes` and `/baseline` expose server command lines and connections | code |
| S4 | Critical | Disk `extract` writes to the folder holding `app.log` and `registry.db` under a caller-chosen name, so it can overwrite them (needs TSK to be installed) | confirmed name accepted |
| S5 | High | `/suricata?rules_file=` passes an arbitrary server path to Suricata and returns its error output | code |
| S6 | High | Unauthenticated caller can post invented static results and get a "critical, 100/100" report | confirmed |
| S7 | High | TLS verification to CAPE is **off** by default, so the API token can be intercepted (one docstring claims the opposite) | code |
| S8 | Medium | Responses expose absolute host paths | confirmed |
| S9 | Medium | Raw exception text returned to clients | code |
| S10 | Medium | PCAP (up to 500 MB) read fully into memory | code |
| S11 | Medium | Sandbox responses include the internal CAPE URL | code |
| S12 | Medium | Caller-supplied raw `options` and `tags` strings are forwarded to CAPE | code |
| S13 | Medium | Parsed HTTP requests are returned with all headers, which can include cookies and credentials from the capture | code |

### Dynamic and network functional defects

| ID | Defect |
| :--- | :--- |
| D1 | CAPE task ID read from `data.task_id`; current upstream `web/apiv2/views.py` returns `data.task_ids`. A submission would run in CAPE while the platform reports failure and loses the task. |
| D2 | `requests` is missing from requirements, so every CAPE call fails on a clean install. |
| D3 | `file_activity.created` is never filled, although documented. |
| D4 | CAPE settings are read at import time in one module and at call time in another. |
| D5 | `wait_for_completion` blocks the HTTP request for up to the CAPE timeout. |
| D6 | `update_sandbox_task` writes `completed_at`, `report_json` and `error` on every call, so an update that only carries a status replaces the stored report with NULL. |
| N1 | DGA heuristic marks `facebook.com`, `linkedin.com`, `wikipedia.org` as high severity (confirmed, score 61). |
| N2 | API matching is substring based: "sender connected listener" flags `send`, `connect`, `listen` (confirmed; in the module being dropped). |
| N3 | Ethernet and IPv4 only; HTTP only on ports 80, 8080, 8000; no TCP reassembly. |
| N4 | Parsing stops at 10,000 packets without telling the user it truncated. |

CAPE behaviour has never been tested against a live or mocked CAPE; the contributed tests cover only the "not configured" paths.

### Disk module: platform controls still needed

The module's own protections are good (read-only image access, generated file names, extraction limits, integrity re-hash). The platform must add:

- `extraction_root` under `data/`; the default is `static_analysis_engine/output/`, which `.gitignore` does not cover.
- Decide retention: extracted files keep their real extensions (`.exe`), `chmod 0600` does not prevent execution on Windows, and antivirus may remove them.
- Run in a separate worker process: `pytsk3` parses untrusted input in native code, and a crash would take down the API.
- Strip `extraction.directory` from API responses.

### Existing platform (not introduced by this work)

- `get_client_ip` trusts `X-Forwarded-For`, so rate limits can be bypassed.
- Development fallback passwords are committed in `backend/config.py` (production mode rejects them).
- Quarantine retention runs only when an admin calls the cleanup endpoint.
- No audit-event table; actions are only in log files.
- Found during Phase 2 (reproduced): uploads are analysed as `<name>.quarantine`, so the extension-mismatch check never fires for uploaded files.
- Tests write into the configured real database and quarantine folder; set `DATABASE_PATH` and `UPLOADS_DIR` to temporary paths in Phase 8.

---

## 10. Missing and incomplete functionality

**Not implemented anywhere:** cases, analysis job tracking, correlation across modules, consolidated IOC store, MITRE ATT&CK mapping, risk model with explanations, human-readable report, audit events, STIX/TAXII, UI for network, disk, IOC and reports, E01 images.

**Documented by member2 but absent:** `GET /api/disk/{id}/filesystem`, `GET /api/disk/{id}/extract/{inode}` (it is `POST /{id}/extract`), `GET /api/network/{id}/connections`, `GET /api/docs`. The documented JSON body for `/api/integrate/report` is silently ignored (the code reads query parameters; confirmed, it produced "no modules"). Folder names in its README do not match.

**Frontend items to correct during Phase 5:** the sidebar shows "ENGINE ONLINE" regardless of health and falls back to "23 rules"; the dynamic and threat-intel views are roadmap text, including a hard-coded sample STIX object; the 100 MB upload limit is hard-coded in two places.

---

## 11. Integration risks

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| No sandbox available | Dynamic analysis cannot be demonstrated or verified | Ship as "not configured"; test the client against a mocked CAPE API; state it clearly |
| Large disk images vs a 100 MB upload path | Multipart uploads are spooled to a temp file and then copied, needing twice the space | Per-type limits; start with a conservative disk limit |
| Long-running jobs in a single server process | Blocked workers, lost jobs on restart | Persisted job table, bounded worker pool, mark orphaned jobs failed at startup |
| Schema migration on a live database | Loss of history | Backup, additive migrations, migration tests on a copy |
| Concurrent writers to SQLite | Lock errors | Keep WAL and busy timeout; short transactions |
| `pytsk3` build or wheel problems | Disk analysis unavailable | The module already returns a structured error; surface it in health |
| Committing evidence or extracted malware | Repository contamination | Extend `.gitignore` before copying anything |

---

## 12. Baseline test results (before any integration)

Run on 2026-12-08, Windows 11, Python 3.12.10, using the existing project virtual environment.

| Suite | Result |
| :--- | :--- |
| `tests_backend.py` | 12/12 passed after building the frontend (checkpoint 12 failed before the build because `frontend/dist` did not exist) |
| Engine, hardening, fix and performance pytest suites | 80 passed, 1 deprecation warning (`httpx` with Starlette's test client) |
| `npm run lint` | exit 0, 14 warnings |
| `npm run build` | succeeded |
| member2 `tests/` (temporary copy) | 38 passed, **5 failed** because `dpkt` and `psutil` are not installed |
| Engine tests with disk module overlaid (temporary copy) | 52 passed, disk test module **skipped** (no `pytsk3`) |
| `analyze_disk_image` without `pytsk3` | returned `status=error`, `TskUnavailableError`, no crash |

**Not tested:** disk forensics with `pytsk3`, PCAP parsing with `dpkt`, any CAPE interaction, Zeek, Suricata.

---

## 13. Proposed direction and decisions needed

**Order of work after approval:** architecture (Phase 2), then schema design and migrations before the module APIs that depend on them, then network, disk, dynamic, frontend, workflow and reporting.

**Decisions for review:**

| # | Question | Recommendation |
| :--- | :--- | :--- |
| 1 | Do you have, or will you have, a CAPEv2 server? | If not, integrate the client with mocked tests and label dynamic analysis "requires sandbox". |
| 2 | Drop the server process, baseline and file-monitor features? | Yes. They are not malware analysis and expose the host. |
| 3 | Use only the `pytsk3` disk module? | Yes. |
| 4 | Maximum disk image size for web upload? | Start at 1 GB, configurable. |
| 5 | May `dpkt` and `pytsk3` be installed from PyPI into the project venv in Phase 3? | Yes; without them network and disk analysis cannot be tested. |

---

## 14. Outcome of the findings (added after Phase 9)

### Security concerns in the contributions

The contributed service was not merged as a second application: its code was rewritten into the platform, so most findings no longer have code to apply to.

| ID | Outcome |
| :--- | :--- |
| S1 | Every new route requires a token; a test lists all routes and checks 401 and 403 |
| S2, S3 | Host process and file monitors were not ported (agreed in Phase 2) |
| S4 | No extraction route exists. Files from disk images are extracted to the job's work folder under generated names and deleted after analysis |
| S5 | Suricata and Zeek runners were not ported |
| S6 | No route accepts analysis results from callers |
| S7 | TLS verification to CAPE is on by default, cannot be turned off in production, and a private CA can be configured; production also requires https |
| S8, S9, S11 | Server paths, raw exceptions and the sandbox address are kept out of responses (tests check for them) |
| S10 | Captures are read as a stream with packet and connection limits |
| S12 | Callers cannot pass CAPE options or tags; the route is always explicit |
| S13 | Only `Host`, `User-Agent`, `Content-Type` and `Content-Length` are kept from HTTP requests |

### Dynamic and network defects

| ID | Outcome |
| :--- | :--- |
| D1 | `data.task_ids` is read and every task is followed |
| D2 | `httpx` is used and declared in `requirements.txt` |
| D3, D6 | The code they concern was not ported |
| D4 | Sandbox settings are read when used |
| D5 | Submission and polling run in a background thread; requests never wait for the sandbox |
| N1 | A test asserts that `facebook.com`, `linkedin.com`, `wikipedia.org` and others give no finding above `info` |
| N2 | The API-matching module was not ported |
| N3 | Ethernet, Linux cooked and raw IP, IPv4 and IPv6; HTTP on any TCP port. Still no TCP reassembly (stated in results) |
| N4 | Limits produce a `partial` result with a warning |

### Disk module controls

All four were done: extraction under the job's work folder, extracted files deleted after analysis, parsing in a limited child process, and host paths removed from results.

### Existing platform

| Finding | Outcome |
| :--- | :--- |
| `X-Forwarded-For` trusted | Ignored unless `TRUST_PROXY_HEADERS=true` |
| Development fallback passwords in `config.py` | Unchanged; production mode still rejects them |
| Quarantine retention only on an admin call | Unchanged |
| No audit table | `audit_events`, append-only |
| Extension mismatch never reported for uploads | Fixed: the engine is given the original file name |
| Tests write into the real database | Fixed: `run_tests.bat` uses a temporary folder (Phase 8) |

### Missing functionality (section 10)

- **Built:** cases, analysis jobs, correlation across modules, a consolidated indicator store, ATT&CK mapping, an explainable case assessment, JSON and HTML reports, audit events, dashboard views for network, disk, dynamic, indicators and reports.
- **Not built:** STIX/TAXII exchange, E01 and other image containers, and a numeric risk score (left out by design).
- **Dashboard items listed for Phase 5:** all corrected.
