# Automated Malware Analysis & Threat Intelligence Platform (MALTRACE)
### National Cyber Crime Investigation & Forensic Hackathon

A dark-themed Security Operations Centre (SOC) web application for cybercrime investigators and forensic analysts. One server and one dashboard bring together:

- **static analysis** of files (hashes, file type, strings and indicators, YARA),
- **network capture analysis**,
- **disk image forensics**,
- **dynamic analysis** in your own CAPEv2 sandbox,

and combine their results into cases, a shared indicator store, MITRE ATT&CK mappings, an explainable case assessment and downloadable reports. Uploaded files are treated as untrusted and are never executed on the server.

---

## 1. Architecture

```
            Browser: React dashboard (served by the same server)
                                   |
                         HTTPS/HTTP, Bearer token
                                   |
   +---------------------------------------------------------------+
   | FastAPI application                                           |
   |  upload guard, security headers, CORS, rate limits, auth      |
   |  routers: evidence, cases, jobs, modules, iocs, reports, audit|
   |  original static analysis routes (/api/analyze, /api/analyses)|
   +---------------------------------------------------------------+
        |                      |                         |
        v                      v                         v
  Evidence store         Job queue (SQLite)        SQLite database
  data/evidence/         dispatcher threads        data/investigations.db
  read-only, by SHA-256        |                   cases, evidence, jobs,
                               |                   results, indicators,
        +----------------------+------------------+ matches, ATT&CK, reports,
        |                      |                  | audit (append-only)
        v                      v                  v
  Static engine          Child processes      Sandbox poller thread
  (in the server)        with time and        -> your CAPEv2 server
  hashes, strings,       memory limits:       (the file runs only there,
  YARA                   network captures,     after confirmation)
                         disk images,
                         sandbox reports
```

Every module's output is reduced to one shape (a `ModuleResult`), so indicators, YARA matches, ATT&CK mappings, the case assessment and reports work the same for all of them. The design and the reasons behind it are in [docs/INTEGRATION_ARCHITECTURE.md](docs/INTEGRATION_ARCHITECTURE.md).

**Workflow:** upload evidence (optionally into a case) → it is validated, hashed and stored → the module for its kind runs (static for files, network for captures, disk for images) → dynamic analysis runs only when an analyst asks for it and confirms → indicators, matches and mappings are combined → the case shows a verdict with its reasons → a report is generated.

---

## 2. Features

| Feature | Status | Notes |
| :--- | :--- | :--- |
| Static malware analysis | **Working** | Hashes, file type by magic bytes, entropy, PE/ELF/PDF/APK/ZIP parsing, ASCII and UTF-16 strings, indicators, 23 YARA rules in 6 files |
| Original static workflow (upload, bundled samples, history, JSON export) | **Working, unchanged** | |
| Evidence store and cases | **Working** | Content-addressed, read-only storage; every evidence upload belongs to a case (analyses from the original static routes have none) |
| Analysis jobs | **Working** | Queued, run by worker threads, followed in the dashboard, resumed or failed safely after a restart |
| Network capture analysis | **Working** | PCAP and PCAPNG; connections, DNS, unencrypted HTTP, indicators and heuristic findings. No TCP reassembly or TLS inspection |
| Disk image forensics | **Working on Linux** | RAW images (`.dd`, `.img`, `.raw`): partitions, file listing, per-file static analysis. Needs `pytsk3`, which Windows Smart App Control blocks; on such Windows machines the module reports itself unavailable |
| Dynamic sandbox analysis | **Needs your own CAPEv2 server; never tried against a real one** | Tested against a stand-in that answers like CAPE's API. Off until the `SANDBOX_*` settings are filled in |
| Indicator store | **Working** | Each indicator once, with every file and module it was seen in; hashes linked to stored evidence |
| MITRE ATT&CK mapping | **Working** | A reviewed table: static rules give *capability*, traffic and sandbox findings give *observed* |
| Case assessment | **Working** | Highest verdict with its reasons and what ran; no numeric score, by design |
| Reports | **Working** | Stored snapshots of a case as JSON and HTML (escaped, indicators defanged) |
| Audit trail | **Working** | Append-only; administrators can read it through the API (no dashboard view) |
| STIX/TAXII sharing, E01/VMDK images | **Not implemented** | |

---

## 3. Technology stack

| Part | Technology |
| :--- | :--- |
| Server | Python 3.12, FastAPI, Uvicorn, Pydantic v2, PyJWT |
| Database | SQLite (WAL mode), versioned migrations in `backend/migrations/` |
| Static engine | `static_analysis_engine/`: pefile, pyelftools, pypdf, yara-python |
| Network | dpkt |
| Disk | pytsk3 (The Sleuth Kit) |
| Sandbox client | httpx, CAPEv2 REST API (`apiv2`) |
| Dashboard | React 19, Vite, Tailwind CSS 4, lucide-react |
| Tests | pytest, Node's built-in test runner, oxlint |

---

## 4. Directory structure

```
├── backend/
│   ├── app.py                  # FastAPI app, original routes, middleware, dashboard serving
│   ├── config.py               # Settings (read from .env and the environment)
│   ├── routers/                # Cases, evidence, jobs and modules, indicators, reports, audit
│   ├── analyzers/              # Static adapter, network, disk, dynamic (CAPE client and report reader)
│   ├── intel/                  # ATT&CK table and case assessment
│   ├── evidence.py, jobs.py, sandbox.py, worker.py, store.py, reports.py, report_html.py
│   ├── upload_guard.py, security_headers.py, rate_limit.py, auth.py, audit.py
│   └── migrations/             # Schema migrations and their command line
├── frontend/                   # React dashboard (src/, tests/); `npm run build` writes dist/
├── static_analysis_engine/     # The static analysis engine, its rules, samples and tests
├── docs/                       # Audit, architecture, schema, API, test report
├── data/                       # Created at run time: database, evidence, backups (not in git)
├── run_server.py               # Starts the server
├── start_platform.bat          # Windows: starts the server and opens the browser
├── run_tests.bat               # Windows: every test suite against a temporary folder
├── setup_ubuntu.sh             # Ubuntu: one-time setup (Python packages, dashboard, .env)
├── start_platform.sh           # Linux: starts the server and opens the browser
├── run_tests.sh                # Linux: every test suite against a temporary folder
└── tests_*.py                  # Platform tests
```

---

## 5. Installation

**Prerequisites:** Python 3.12 or later, and Node.js 20.19+ or 22.12+ to build the dashboard (`frontend/dist/` is not kept in git).

On **Ubuntu**, follow [Installing on Ubuntu](#installing-on-ubuntu) below instead.

```powershell
# 1. Python packages (into the engine's virtual environment, or any Python 3.12)
python -m venv static_analysis_engine\.venv
& "static_analysis_engine\.venv\Scripts\python.exe" -m pip install -r requirements.txt

# 2. The dashboard
cd frontend
npm ci
npm run build
cd ..

# 3. Settings
Copy-Item .env.example .env
```

`requirements.txt` installs `pytsk3` on Linux only. On Windows the disk module stays unavailable unless you install `pytsk3` yourself and Windows allows it to load.

### Installing on Ubuntu

On Ubuntu every analysis module runs natively, disk forensics included, without Docker. From the project folder:

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-dev build-essential nodejs npm
./setup_ubuntu.sh       # Python environment, dashboard build, and a new .env
./run_tests.sh          # optional: every test suite
./start_platform.sh     # starts the server and opens http://127.0.0.1:8000
```

- `setup_ubuntu.sh` is safe to run again. It creates `.env` only if there is none, with a new random signing key and new passwords for `admin` and `analyst`: read them from `.env`.
- `build-essential` and `python3-dev` compile `yara-python` where no ready-made build exists for your Python version.
- Get the project with `git clone`. A `.venv`, `node_modules`, `data/` or `.env` copied from Windows doesn't belong on the new machine; if a Windows `.venv` or `node_modules` comes along anyway, the script replaces it.
- If your own CAPE sandbox runs on the same machine, give CAPE's web interface another port than 8000 (for example 8090) and set `SANDBOX_API_URL=http://127.0.0.1:8090` in `.env`.

---

## 6. Environment configuration

Settings are read from `.env` (copy `.env.example`) and from environment variables. The most important:

| Setting | Default | Purpose |
| :--- | :--- | :--- |
| `ENVIRONMENT` | `development` | `production` refuses weak or missing secrets, requires https to the sandbox and hides the interactive API docs |
| `HOST`, `PORT` | `127.0.0.1`, `8000` | Where the server listens |
| `JWT_SECRET_KEY` | generated per start in development | Required in production; without it sessions end when the server restarts |
| `DEFAULT_ADMIN_USERNAME`, `DEFAULT_ADMIN_PASSWORD`, `DEFAULT_ANALYST_USERNAME`, `DEFAULT_ANALYST_PASSWORD` | `admin`, `analyst`; development fallback passwords | Accounts created on first start. Set strong passwords; production requires them |
| `ALLOWED_ORIGINS` | local dashboard addresses | CORS origins |
| `DATA_DIR`, `DATABASE_PATH`, `UPLOADS_DIR`, `LOG_DIR` | `data/`, `data/investigations.db`, `data/quarantine_uploads/`, `logs/` | Where data and logs live |
| `MAX_UPLOAD_SIZE_BYTES`, `MAX_PCAP_SIZE_BYTES`, `MAX_DISK_IMAGE_SIZE_BYTES` | 100 MB, 200 MB, 1 GB | Upload limit for each kind |
| `JOB_WORKERS` | 2 | Worker threads for queued jobs |
| `NETWORK_TIMEOUT_SECONDS`, `NETWORK_MAX_PACKETS`, `DISK_TIMEOUT_SECONDS`, `WORKER_MEMORY_LIMIT_MB` | 300, 500,000, 1800, 1024 | Limits for analysis child processes |
| `RATE_LIMIT_ANALYZE_PER_MINUTE`, `RATE_LIMIT_AUTH_PER_MINUTE` | 15, 20 | Per client address |
| `TRUST_PROXY_HEADERS` | `false` | Believe `X-Forwarded-For` only behind your own reverse proxy |
| `QUARANTINE_RETAIN_SAMPLES`, `QUARANTINE_RETENTION_HOURS` | `true`, 168 | Keep stored files after analysis (needed for later dynamic runs); quarantine retention for the original routes |
| `SANDBOX_ENABLED`, `SANDBOX_API_URL`, `SANDBOX_API_KEY` | off | Your CAPEv2 server. Use https |
| `SANDBOX_NETWORK_ROUTE` | `none` | CAPE route for the sample's traffic; `none` gives it no way out |
| `SANDBOX_TIMEOUT_SECONDS`, `SANDBOX_MAX_WAIT_SECONDS`, `SANDBOX_MAX_FILE_BYTES` | 120, 1800, 100 MB | Run time, wait for the report, file limit |
| `SANDBOX_VERIFY_TLS`, `SANDBOX_CA_BUNDLE` | `true`, empty | Certificate checking (cannot be off in production) and a private CA |

The full list with comments is in `.env.example`.

---

## 7. Database setup

There is nothing to create by hand. On start the server opens `DATABASE_PATH` (creating it if needed) and, if the schema is older than the code, **copies the database to a `backups` folder next to it first** (`data/backups/` by default) and then upgrades it. Existing investigations and users are kept and linked into the new tables. Details: [docs/UNIFIED_DATABASE_SCHEMA.md](docs/UNIFIED_DATABASE_SCHEMA.md).

To check or change the schema version yourself:

```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" -m backend.migrations status
& "static_analysis_engine\.venv\Scripts\python.exe" -m backend.migrations upgrade
& "static_analysis_engine\.venv\Scripts\python.exe" -m backend.migrations downgrade
```

`downgrade` removes the new tables and everything held only in them (cases, non-static results, reports, audit events); original investigations, strings and users are kept. Add `--database PATH` to work on another file.

---

## 8. Running

```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
```

Or run `start_platform.bat` on Windows, or `./start_platform.sh` on Linux: both start the same server and open the browser.

- **Dashboard:** http://127.0.0.1:8000 (sign in with the accounts from section 6)
- **API:** http://127.0.0.1:8000/api, documented in [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md)
- **Interactive API docs (development only):** http://127.0.0.1:8000/docs

To work on the dashboard with live reload, keep the server running and start Vite (it forwards `/api` to port 8000):

```powershell
cd frontend
npm run dev
```

Run one server process only: the job queue and rate limits are not shared between processes.

### Running in Docker (Linux, with disk analysis)

On Windows, Smart App Control can block pytsk3's unsigned library, which leaves disk analysis unavailable. The Docker setup runs MALTRACE on Linux, where pytsk3 loads, and serves the same dashboard. It needs Docker Desktop.

```powershell
docker compose up -d --build
```

- **Dashboard:** http://127.0.0.1:8000. It's reachable from this computer only. Stop a Windows run of `run_server.py` first, or use another port: `$env:MALTRACE_PORT=8001; docker compose up -d`.
- **Settings:** read from `.env` if it exists. Inside the container the server always listens on port 8000 and keeps its database, evidence and logs in the `maltrace-data` volume. This is a separate database from the Windows run's `data/` folder.
- **Logs and stopping:** `docker compose logs -f` follows the log. `docker compose down` stops the container and keeps the data; add `-v` to delete it.
- **After code changes:** run `docker compose up -d --build` again.

The container runs as an ordinary user with all Linux capabilities dropped. Uploaded files are never executed in it.

---

## 9. Testing

```powershell
.\run_tests.bat
```

On Linux, `./run_tests.sh` runs the same suites:

- the 12 integration checkpoints,
- every pytest suite (static engine, platform, migrations, modules, workflow, security, concurrency),
- the dashboard's client tests, lint and production build.

It uses a new temporary folder for the database, evidence and logs, so your own `data/` folder is never touched. To use a different interpreter, set `PYTHON_EXE` first.

Do not run `tests_backend.py` or the pytest files without pointing `DATA_DIR`, `DATABASE_PATH`, `UPLOADS_DIR` and `LOG_DIR` at a scratch folder: importing the app migrates the configured database, and some tests write records.

The disk tests need `pytsk3`; on Windows they are skipped and on Linux they run. Latest results, coverage and what is not verified: [docs/INTEGRATION_TEST_REPORT.md](docs/INTEGRATION_TEST_REPORT.md).

---

## 10. Security and safety model

1. **Strict Non-Execution Guarantee**: Uploaded files are never executed, loaded into memory as runnable libraries, or interpreted by the host OS. Dynamic analysis runs a file only in a separately configured CAPEv2 sandbox, only after an analyst confirms it, with outbound traffic routed `none` unless configured otherwise.
2. **Evidence Storage**: Evidence is stored once per SHA-256 under `data/evidence/`, read-only, named only by its hash, and never served back. The original upload route keeps its randomized names in `data/quarantine_uploads/`.
3. **Path Traversal Protection**: Filenames undergo strict sanitization; stored names come from hashes; files extracted from disk images get generated names and are deleted after analysis.
4. **Size Containment**: Per-kind limits (100 MB files, 200 MB captures, 1 GB disk images by default), enforced while streaming; uploads without a valid token or over the limit are refused before the body is read.
5. **Contained Parsing**: Captures, disk images and sandbox reports are parsed in child processes with time and memory limits. This is resource containment, not a security sandbox.
6. **No Internal Detail Leakage**: Server errors are sanitized; server paths are removed from analysis messages; the sandbox address, token and raw errors never reach API clients.
7. **Access Control and Audit**: Every API route except health and login needs a token; destructive and audit routes need an administrator. Logins, uploads, job requests, sandbox submissions, reports, exports, deletions and purges are recorded in an append-only audit table.
8. **Browser Protections**: Every response carries `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a Content Security Policy; the dashboard may load only its own scripts; report downloads are sandboxed attachments.

Remaining risks are listed in [docs/INTEGRATION_ARCHITECTURE.md](docs/INTEGRATION_ARCHITECTURE.md), section 20 (Phase 7).

---

## 11. The static analysis engine

The platform uses the teammate's static analysis engine (`static_analysis_engine/`) through its entry point, `from analyzer import AnalysisConfig, analyze_file`. The one change made to it during integration (in `engine.py`, `file_type.py` and `file_info.py`) passes the original file name to the engine, so it can report a file whose content does not match its extension. The contributed disk forensics package was added as `analyzer/disk/`. What it produces:

- **Hashes**: SHA-256 (primary identifier), SHA-1, MD5.
- **File information**: Shannon entropy with a high-entropy flag (> 7.2) for packed or encrypted content, size and timestamps.
- **File type by magic bytes**: Windows PE, Linux ELF, PDF, Android APK, ZIP archives and generic text.
- **Strings and indicators**: ASCII and UTF-16LE strings with offsets; URLs, IPv4 addresses, domains, email addresses, Windows and Unix paths, registry keys and suspicious Windows API names.
- **YARA**: 23 rules in 6 rule files (`pe_suspicious.yar`, `elf_suspicious.yar`, `pdf_suspicious.yar`, `android_suspicious.yar`, `generic_suspicious.yar`, `test_markers.yar`).
- **Summary**: a verdict and highest severity, separating observations from what static analysis cannot determine.

---

## 12. Documentation

| Document | Contents |
| :--- | :--- |
| [docs/INTEGRATION_AUDIT.md](docs/INTEGRATION_AUDIT.md) | The audit before integration, and what became of each finding |
| [docs/INTEGRATION_ARCHITECTURE.md](docs/INTEGRATION_ARCHITECTURE.md) | Design, module inputs and limits, workflow, security review, notes on each phase |
| [docs/UNIFIED_DATABASE_SCHEMA.md](docs/UNIFIED_DATABASE_SCHEMA.md) | Tables, migration, back-fill and rollback |
| [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) | Every API route |
| [docs/INTEGRATION_TEST_REPORT.md](docs/INTEGRATION_TEST_REPORT.md) | Test results on Windows and Linux |
| [docs/FINAL_REPORT.md](docs/FINAL_REPORT.md) | Summary of the integration |
