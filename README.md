# Automated Malware Analysis & Threat Intelligence Platform
### National Cyber Crime Investigation & Forensic Hackathon — Review Milestone 1

An enterprise-grade, dark-themed Security Operations Centre (SOC) web application built for cybercrime investigators, forensic analysts, and law enforcement teams. The platform automates triage, static binary dissection, cryptographic hash extraction, printable string & IOC identification, and heuristic YARA rule matching in a strictly non-executable quarantine environment.

---

## 1. Architectural Overview

```
                      +---------------------------------------------+
                      |           Browser / Investigator UI         |
                      |  React 19 + Tailwind CSS + Lucide Icons     |
                      +---------------------------------------------+
                                             |
                                  REST API / HTTP (Port 8000)
                                             |
                      +---------------------------------------------+
                      |         FastAPI Backend Application         |
                      |      Quarantine Isolation & Validation      |
                      +---------------------------------------------+
                               |                            |
           (Persist Records)   |                            | (Read-Only Inspection)
                               v                            v
             +-------------------------+      +-------------------------------+
             | SQLite Database Vault   |      | Native Static Analysis Engine |
             | (data/investigations.db)|      | (Teammate's Python Module)    |
             +-------------------------+      +-------------------------------+
                                                            |
                                      +---------------------+---------------------+
                                      |                     |                     |
                                      v                     v                     v
                               [Hashing Engine]    [Parsers: PE/ELF/PDF/APK]  [YARA Scanner]
                               SHA-256/SHA-1/MD5   Entropy, Sections, Symbols 23 Compiled Rules
```

---

## 2. Project Directory Structure

```
Cybercrime project/
├── backend/                             # Python FastAPI Backend Architecture
│   ├── __init__.py
│   ├── app.py                           # REST API Endpoints, Static File Serving, CORS
│   ├── config.py                        # Path configurations & security limits (100MB max)
│   ├── database.py                      # SQLite ORM: persistence, filtering, stats aggregation
│   └── services.py                      # Quarantine isolation, file naming, analysis orchestrator
├── data/
│   ├── investigations.db                # SQLite database storing genuine investigation records
│   └── quarantine_uploads/              # Non-executable staging area for untrusted samples
├── frontend/                            # Modern Dark SOC Dashboard (React 19 + Vite)
│   ├── dist/                            # Production pre-built assets served directly by backend
│   ├── src/
│   │   ├── components/                  # Reusable UI components
│   │   │   ├── AnalysisProgress.jsx     # Multi-stage animated analysis indicator
│   │   │   ├── AnalysisReport.jsx       # Comprehensive report with tabs, tables, copy buttons
│   │   │   ├── Badge.jsx                # Verdict, severity, and file type badges
│   │   │   ├── EvidenceUpload.jsx       # Evidence upload for captures, images and case files
│   │   │   ├── JobParts.jsx             # Job status, polling, findings, indicators, notes
│   │   │   ├── ui.jsx, styles.js        # Panels, tables, pager, loading/empty/error states
│   │   │   ├── FileDropzone.jsx         # Drag-and-drop file upload & format validator
│   │   │   ├── Header.jsx               # Navigation breadcrumb, SOC live status
│   │   │   └── Sidebar.jsx              # Collapsible sidebar with navigation & status pill
│   │   ├── views/                       # Application Views
│   │   │   ├── OverviewView.jsx         # Executive dashboard with genuine stats & quick samples
│   │   │   ├── StaticAnalysisView.jsx   # Core upload, analysis runner & report presentation
│   │   │   ├── NetworkAnalysisView.jsx  # Capture upload, connections, DNS, HTTP, indicators
│   │   │   ├── DiskForensicsView.jsx    # Disk image upload, partitions, suspicious files, listing
│   │   │   ├── DynamicAnalysisView.jsx  # Confirmed sandbox runs and their imported results
│   │   │   ├── HistoryView.jsx          # Searchable, filterable persistent investigation vault
│   │   │   ├── ThreatIntelView.jsx      # Indicator search and where each was seen
│   │   │   ├── ReportsView.jsx          # Cases, assessment, ATT&CK techniques, reports
│   │   │   └── SettingsView.jsx         # Engine parameters, YARA rules repository & health
│   │   ├── hooks/useApi.js              # Data loading and job polling hooks
│   │   ├── api.js                       # API client
│   │   ├── utils.js                     # Byte formatting, hash truncation, clipboard utils
│   │   ├── App.jsx                      # Main state container and view router
│   │   └── index.css                    # Tailwind CSS dark cybersecurity SOC styling
│   ├── package.json
│   └── vite.config.js
├── static_analysis_engine/              # Teammate's Completed Static Malware Analysis Module
│   ├── analyzer/                        # Engine modules
│   │   ├── parsers/                     # PE, ELF, PDF, APK format dissectors
│   │   ├── config.py                    # Analysis configuration & thresholds
│   │   ├── engine.py                    # Central pipeline orchestrator (analyze_file)
│   │   ├── file_info.py                 # Shannon entropy, permissions, timestamps
│   │   ├── file_type.py                 # Magic-byte file type classifier
│   │   ├── hashing.py                   # Streaming SHA-256, SHA-1, MD5
│   │   ├── strings_extractor.py         # ASCII / UTF-16 strings, IOC discovery
│   │   └── yara_scanner.py              # yara-python scanner with isolated compilation
│   ├── rules/                           # 23 YARA rules across 6 rule files
│   ├── samples/                         # Real test samples (PE, ELF, PDF, APK, IOC, Clean)
│   ├── tests/                           # Teammate's 52 unit/integration tests (all passing)
│   ├── integration_example.py           # Teammate's reference integration guide
│   ├── main.py                          # CLI runner
│   └── requirements.txt
├── run_server.py                        # Unified single-command launcher (Backend + Frontend)
├── tests_backend.py                     # Automated 12-stage integration test suite
└── README.md
```

---

## 3. Teammate's Module Integration

The application integrates the teammate's static analysis module directly without modification:

1. **Entry Point Reused**: `from analyzer import AnalysisConfig, analyze_file`
2. **Untrusted Input Protection**: Uploaded files are placed in a quarantined folder (`data/quarantine_uploads/`) under randomized UUID prefixes and opened strictly as data buffers in read-only mode (`rb`).
3. **Never Executed**: The sample is never executed, imported, or executed as code on the host.
4. **All Output Stages Integrated**:
   - **Hashes**: SHA-256 (primary identifier), SHA-1, MD5, and exact bytes hashed with 1-click clipboard copy.
   - **File Info**: Shannon entropy computation, high entropy threshold detection (> 7.2) for packed/encrypted malware, permissions, and UTC timestamps.
   - **Magic-Byte File Identification**: Windows PE (`.exe`, `.dll`, `.sys`), Linux ELF (`.elf`, `.so`), PDF (`.pdf`), Android APK (`.apk`), ZIP archives, and generic text.
   - **Printable Strings & IOCs**: ASCII & UTF-16LE strings with offsets, search filtering, and automated extraction of URLs, IPv4 addresses, domains, email addresses, Windows paths, Unix paths, registry keys, and suspicious Windows API calls.
   - **YARA Detection**: Scans against 23 rules across 6 rule sets (`pe_suspicious.yar`, `elf_suspicious.yar`, `pdf_suspicious.yar`, `android_suspicious.yar`, `generic_suspicious.yar`, `test_markers.yar`).
   - **Evidence-Based Summary**: Distinguishes confirmed observations, suspicious indicators, and undetermined runtime behaviors.

---

## 4. Setup and Running Instructions

### Prerequisites
- Python 3.12 (64-bit recommended)
- Node.js v18+ (only if rebuilding frontend assets; pre-built bundle is already included in `frontend/dist`)

### Step 1: Install Python Dependencies
```powershell
# Using the existing virtual environment:
& "static_analysis_engine\.venv\Scripts\python.exe" -m pip install -r requirements.txt

# Or using your system Python:
python -m pip install -r requirements.txt
```

### Step 2: Run Teammate's Test Suite
To confirm the teammate's static analysis engine passes all internal tests:
```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" -m pytest "static_analysis_engine\tests"
# Output (Windows): 52 passed, 1 skipped (the disk test file needs pytsk3, which Windows blocks)
```

### Step 3: Run Every Test Suite
```powershell
.\run_tests.bat
```
This runs the 12 integration checkpoints, every pytest suite and the dashboard's tests, lint and build. It uses a new temporary folder for the database, evidence and logs, so your own `data/` folder is never touched. Do not run `tests_backend.py` on its own without setting `DATA_DIR` and `DATABASE_PATH` to a scratch folder: it writes test records. Results and coverage are in [docs/INTEGRATION_TEST_REPORT.md](docs/INTEGRATION_TEST_REPORT.md).

### Step 4: Launch Application Server
To start the unified web application on `http://127.0.0.1:8000`:
```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
```

Open your browser to:
- **Application Dashboard**: [http://127.0.0.1:8000](http://127.0.0.1:8000)
- **Interactive REST API Docs (Swagger)**: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

*(Optional) To run the frontend in Vite live hot-reload development mode:*
```powershell
cd frontend
npm run dev
# Vite runs at http://localhost:5173 with API proxy to port 8000
```

---

## 5. Feature Status: Milestone 1 vs. Future Milestones

| Feature / Capability | Status | Description |
| :--- | :---: | :--- |
| **Static Malware Analysis** | **FUNCTIONAL** | Safe disassembly, hashing, metadata, strings, and YARA evaluation |
| **File Drag & Drop Upload** | **FUNCTIONAL** | Client-side size & format validation, safe quarantine upload |
| **1-Click Test Samples** | **FUNCTIONAL** | Bundled PE, ELF, PDF, APK, IOC, and Clean samples for review demos |
| **Shannon Entropy Gauge** | **FUNCTIONAL** | Detects packing and cryptographic obfuscation (> 7.2 threshold) |
| **Strings & IOC Discovery** | **FUNCTIONAL** | Real-time search filter for ASCII/UTF-16LE, URLs, IPs, paths, registry keys |
| **Suspicious API Profiling** | **FUNCTIONAL** | Categorizes APIs by process injection, anti-analysis, persistence, network |
| **YARA Signature Detection** | **FUNCTIONAL** | 23 compiled rules with severity, tags, and string hit offsets |
| **Persistent Investigation Vault** | **FUNCTIONAL** | SQLite-backed history accessible across application restarts |
| **JSON Forensic Report Export** | **FUNCTIONAL** | Full static report downloadable as structured JSON |
| **Network Capture Analysis** | **FUNCTIONAL** | PCAP/PCAPNG connections, DNS and HTTP metadata, indicators and heuristic findings; Network Analysis view |
| **Disk Image Forensics** | **FUNCTIONAL on Linux** | RAW images (`.dd`, `.img`, `.raw`): partitions, file listing, per-file static analysis, indicators; needs `pytsk3`, which Windows Smart App Control blocks; Disk Forensics view |
| **Dynamic Sandbox Analysis** | **Needs your own CAPEv2 server; not yet tried against a real one** | Submits a file to CAPE after explicit confirmation and imports processes, file and registry changes, network activity, signatures and family detections; set the `SANDBOX_*` variables in `.env`; Dynamic Analysis view |
| **Indicators, ATT&CK Mapping & Case Reports** | **FUNCTIONAL** | Searchable indicators across all evidence, techniques mapped from specific rules and behaviour, a case verdict with its reasons, and JSON and HTML reports; IOC Intelligence and Cases & Reports views |
| **STIX/TAXII Sharing** | **ROADMAP (M3)** | OASIS STIX 2.1 object generation and TAXII 2.1 intelligence sharing |

---

## 6. Security & Safety Model

1. **Strict Non-Execution Guarantee**: Uploaded files are never executed, loaded into memory as runnable libraries, or interpreted by the host OS. Dynamic analysis runs a file only in a separately configured CAPEv2 sandbox, only after an analyst confirms it, with outbound traffic routed `none` unless configured otherwise.
2. **Evidence Storage**: Evidence is stored once per SHA-256 under `data/evidence/`, read-only, named only by its hash, and never served back. The original upload route keeps its randomized names in `data/quarantine_uploads/`.
3. **Path Traversal Protection**: Filenames undergo strict sanitization; stored names come from hashes; files extracted from disk images get generated names and are deleted after analysis.
4. **Size Containment**: Per-kind limits (100 MB files, 200 MB captures, 1 GB disk images by default), enforced while streaming; uploads without a valid token or over the limit are refused before the body is read.
5. **Contained Parsing**: Captures, disk images and sandbox reports are parsed in child processes with time and memory limits. This is resource containment, not a security sandbox.
6. **No Internal Detail Leakage**: Server errors are sanitized; server paths are removed from analysis messages; the sandbox address, token and raw errors never reach API clients.
7. **Access Control and Audit**: Every API route except health and login needs a token; destructive and audit routes need an administrator. Logins, uploads, job requests, sandbox submissions, reports, exports, deletions and purges are recorded in an append-only audit table.
8. **Browser Protections**: Every response carries `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a Content Security Policy; the dashboard may load only its own scripts; report downloads are sandboxed attachments.
