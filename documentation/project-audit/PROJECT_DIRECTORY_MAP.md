# Repository Directory & File Inventory Map

**Project**: PS-02: Automated Malware Analysis & Threat Intelligence Platform  
**Audit Timestamp**: November 2026  
**Auditor**: Senior Cybersecurity Architect & Code Auditor  

---

## 1. High-Level Workspace Architecture

```
Cybercrime project/
├── .vscode/                           # IDE Configuration & Path Resolution
├── backend/                           # FastAPI Application & Integration Services
├── data/                              # SQLite Database Vault & Quarantine Storage
├── documentation/                     # Technical Documentation & Audit Reports
│   └── project-audit/                 # Comprehensive Project Audit Deliverables
├── frontend/                          # React 19 + Vite + Tailwind CSS Single-Page App
├── static_analysis_engine/            # Native Static Malware Analysis Module
├── run_server.py                      # Unified Platform Launcher (Backend + SPA)
├── tests_backend.py                   # 12-Stage Automated Integration Test Suite
└── README.md                          # Platform Overview & Setup Guide
```

---

## 2. Detailed Directory & File Breakdown

### Root Directory

| Path | File / Folder | Purpose & Role | Implementation Status |
| :--- | :--- | :--- | :--- |
| `run_server.py` | Python Script | Primary entry point for running the platform. Configures Uvicorn, imports `backend.app:app`, configures system paths for `static_analysis_engine` and `.venv`, and serves HTTP on `127.0.0.1:8000`. | **COMPLETED** |
| `tests_backend.py` | Python Script | Comprehensive automated integration test suite containing 12 verification checkpoints testing health, sample detection, PE analysis, clean analysis, ELF/PDF/APK parsing, database persistence, search/filtering, JSON export, record deletion, and frontend bundle integrity. | **COMPLETED** |
| `README.md` | Markdown | Comprehensive user documentation explaining project architecture, teammate engine verification, setup commands, feature matrix, and security containment model. | **COMPLETED** |
| `.vscode/settings.json` | JSON Config | Workspace settings configuring `python.analysis.extraPaths` for `static_analysis_engine` and setting `css.lint.unknownAtRules: "ignore"` for Tailwind CSS v4 `@import` and `@layer` directives. | **COMPLETED** |

---

### Backend Directory (`backend/`)

| Path | File | Purpose & Role | Key Dependencies | Implementation Status |
| :--- | :--- | :--- | :--- | :--- |
| `backend/app.py` | Python Module | Central FastAPI application. Defines REST API endpoints (`/api/health`, `/api/stats`, `/api/analyze`, `/api/samples`, `/api/analyze-sample/{name}`, `/api/analyses`, `/api/analyses/{id}`, `/api/analyses/{id}/export`), CORS middleware, exception handling, and mounts the pre-built React frontend at `/{full_path:path}` and `/assets`. | `fastapi`, `uvicorn`, `python-multipart` | **COMPLETED** |
| `backend/config.py` | Python Module | Centralized path and security settings. Sets `MAX_UPLOAD_SIZE_BYTES = 100MB`, `ALLOWED_EXTENSIONS`, resolves `DATA_DIR`, `UPLOADS_DIR`, `DATABASE_PATH`, and `FRONTEND_DIST_DIR`. | Standard Library (`pathlib`, `os`) | **COMPLETED** |
| `backend/database.py` | Python Module | Database layer using Python's standard `sqlite3`. Manages SQLite connection, initializes the `investigations` table and indexes (`idx_sha256`, `idx_created_at`), provides query functions (`get_investigations`, `get_investigation_by_id`, `delete_investigation`, `save_investigation`), and aggregates real-time stats (`get_stats`). | Standard Library (`sqlite3`, `json`) | **COMPLETED** |
| `backend/services.py` | Python Module | Core orchestration and security wrapper. Implements `sanitize_filename` (path traversal prevention), `save_uploaded_file` (quarantine isolation with chunked 1MB writes and hard size bounds), and `run_static_analysis` (invokes teammate's `analyze_file` engine, records results in SQLite, and cleans up temporary quarantine files). | `analyzer`, `pathlib`, `uuid` | **COMPLETED** |

---

### Data Directory (`data/`)

| Path | File / Folder | Purpose & Role | Implementation Status |
| :--- | :--- | :--- | :--- |
| `data/investigations.db` | SQLite Database | Persistent relational database storing investigation records, hashes, detection verdicts, YARA hit counts, and full JSON reports. | **COMPLETED** (Dynamically initialized) |
| `data/quarantine_uploads/` | File Directory | Safe, non-executable holding directory for incoming untrusted sample uploads. Files are given randomized UUID prefixes and read as raw bytes before immediate post-analysis cleanup. | **COMPLETED** |

---

### Frontend Directory (`frontend/`)

| Path | File | Purpose & Role | Key Dependencies | Implementation Status |
| :--- | :--- | :--- | :--- | :--- |
| `frontend/package.json` | JSON Config | Node package manifest defining project dependencies (`react`, `react-dom`, `lucide-react`, `clsx`, `tailwindcss`, `@tailwindcss/vite`, `vite`). | `npm` | **COMPLETED** |
| `frontend/vite.config.js` | JS Config | Vite 8 configuration with `@tailwindcss/vite` plugin and `/api` proxy target directed to `http://127.0.0.1:8000`. | `@tailwindcss/vite`, `@vitejs/plugin-react` | **COMPLETED** |
| `frontend/index.html` | HTML Entry | Single-page application root HTML shell with viewport definitions and application title: *"Malware Investigation Centre | Automated Malware Analysis & Threat Intelligence Platform"*. | Browser DOM | **COMPLETED** |
| `frontend/src/main.jsx` | React Entry | React 19 application bootstrapping and DOM rendering into `#root`. | `react`, `react-dom/client` | **COMPLETED** |
| `frontend/src/index.css` | CSS Stylesheet | Tailwind CSS v4 `@import "tailwindcss";` root stylesheet, custom scrollbar styling, and SOC dark color variables. | Tailwind CSS v4 | **COMPLETED** |
| `frontend/src/api.js` | JS Module | Frontend HTTP client interfacing with backend REST API endpoints (`fetchHealth`, `fetchStats`, `uploadAndAnalyze`, `fetchAnalyses`, `fetchAnalysisById`, `deleteAnalysisById`, `fetchBundledSamples`, `analyzeBundledSample`). | Standard `fetch` | **COMPLETED** |
| `frontend/src/utils.js` | JS Module | Formatting and presentation helpers: `formatBytes`, `formatDate`, `truncateHash`, `copyToClipboard`, `getVerdictConfig`, and `getSeverityConfig`. | Browser APIs | **COMPLETED** |
| `frontend/src/App.jsx` | React Component | Root component managing global application state, navigation tabs (`overview`, `static`, `dynamic`, `history`, `threat-intel`, `settings`), sidebar collapsing, background polling, and modal interactions. | React 19 | **COMPLETED** |
| `frontend/src/components/Sidebar.jsx` | React Component | Collapsible sidebar with navigation items, "Coming Soon" badges for future milestones, and real-time backend engine status pill. | `lucide-react` | **COMPLETED** |
| `frontend/src/components/Header.jsx` | React Component | Top navigation header with dynamic breadcrumbs, live SOC indicator, and "New Analysis" quick-action button. | `lucide-react` | **COMPLETED** |
| `frontend/src/components/Badge.jsx` | React Component | Reusable forensic badges: `VerdictBadge` (Likely Malicious, Suspicious, No Detections, Informational), `SeverityBadge` (Critical, High, Medium, Low), and `FileTypeBadge` (PE, ELF, PDF, APK, ZIP). | `lucide-react` | **COMPLETED** |
| `frontend/src/components/FileDropzone.jsx` | React Component | Large drag-and-drop file upload area with file browser picker, size & format validation, remove/replace options, and 100MB limit enforcement. | `lucide-react` | **COMPLETED** |
| `frontend/src/components/AnalysisProgress.jsx` | React Component | Multi-stage animated execution indicator displaying progress through Quarantine, Hashing, Entropy, Disassembly, String/IOC Scanning, and YARA Matching. | `lucide-react` | **COMPLETED** |
| `frontend/src/components/AnalysisReport.jsx` | React Component | Comprehensive forensic report dashboard with 6 structured tabs (Summary & Overview, Hashes & File Details, Strings & IOCs with live search, YARA Detections with hit offsets, Format Forensics, and Raw JSON with 1-click export). | `lucide-react` | **COMPLETED** |
| `frontend/src/views/OverviewView.jsx` | React Component | SOC overview dashboard presenting live statistics from SQLite, 1-click bundled sample launcher, recent analyses table, and zero-data empty state. | `lucide-react` | **COMPLETED** |
| `frontend/src/views/StaticAnalysisView.jsx` | React Component | Main Milestone 1 view managing sample uploads, quick sample triggers, execution progress, and forensic report presentation. | `lucide-react` | **COMPLETED** |
| `frontend/src/views/DynamicAnalysisView.jsx` | React Component | Milestone 2 roadmap view presenting planned sandbox capabilities (CAPE, QEMU/KVM, kernel hooking, network PCAP) and execution lifecycle diagram. Marked "Under Development". | `lucide-react` | **COMPLETED** |
| `frontend/src/views/HistoryView.jsx` | React Component | Persistent forensic records vault with search, filtering by verdict and file type, report view, JSON export, and record deletion with confirmation modal. | `lucide-react` | **COMPLETED** |
| `frontend/src/views/ThreatIntelView.jsx` | React Component | Milestone 3 roadmap view presenting planned threat intelligence sharing capabilities (STIX 2.1, TAXII 2.1, MITRE ATT&CK, C2 profile). Marked "Under Development". | `lucide-react` | **COMPLETED** |
| `frontend/src/views/SettingsView.jsx` | React Component | Engine parameters, YARA rules repository status, database diagnostics, and security containment policy. | `lucide-react` | **COMPLETED** |
| `frontend/dist/` | Production Bundle | Production-compiled static assets (`index.html`, `index-Cnt_HjSb.css`, `index-CudIwLAf.js`) generated by Vite and served directly by FastAPI. | Static Web Files | **COMPLETED** |

---

### Static Analysis Engine Directory (`static_analysis_engine/`)

| Path | File / Folder | Purpose & Role | Key Dependencies | Implementation Status |
| :--- | :--- | :--- | :--- | :--- |
| `main.py` | Python Script | CLI runner for the static analysis engine supporting `-o` (output file), `--only` (sections), `--compact`, and custom rules directory options. | Standard Library | **COMPLETED** |
| `integration_example.py` | Python Script | Reference integration guide written by the teammate illustrating how the backend should invoke `analyze_file` safely. | `concurrent.futures` | **COMPLETED** |
| `requirements.txt` | Dependency File | Engine dependencies: `pefile>=2023.2.7`, `pyelftools>=0.30`, `pypdf>=4.0.0`, `pytest>=7.4`, `yara-python>=4.3.0`. | `pip` | **COMPLETED** |
| `analyzer/__init__.py` | Python Module | Engine exports: `AnalysisConfig`, `analyze_file`, `analyze_to_json`. | Internal | **COMPLETED** |
| `analyzer/config.py` | Python Module | Centralized configuration dataclass (`AnalysisConfig`) setting input limits, timeout budgets (300s), entropy threshold (7.2), string limits, and YARA paths. | `dataclasses`, `pathlib` | **COMPLETED** |
| `analyzer/engine.py` | Python Module | Core orchestrator executing the 6-stage analysis pipeline (`hashes`, `file_type`, `file_info`, `metadata`, `strings`, `yara`) and generating the standardized schema 1.0 JSON report. | Internal modules | **COMPLETED** |
| `analyzer/file_type.py` | Python Module | Magic-byte file format classifier detecting Windows PE (`MZ`/`PE`), Linux ELF (`\x7fELF`), PDF (`%PDF-`), Android APK (`PK` with manifest & DEX), and ZIP archives. Checks for extension mismatches. | `struct`, `zipfile` | **COMPLETED** |
| `analyzer/file_info.py` | Python Module | File system metadata extractor computing file size, timestamps, permissions, and whole-file Shannon entropy with packing indicator. | `math`, `stat`, `os` | **COMPLETED** |
| `analyzer/hashing.py` | Python Module | Constant-memory streaming hasher computing SHA-256, SHA-1, MD5, and hashed byte counts in 1MB chunks. | `hashlib` | **COMPLETED** |
| `analyzer/strings_extractor.py` | Python Module | Memory-mapped (`mmap`) string extractor collecting printable ASCII & UTF-16LE strings. Runs regex classifiers for URLs, IPv4, domains, emails, Windows paths, Unix paths, registry keys, and categorizes suspicious APIs (`process_injection`, `anti_analysis`, `persistence`, `network`). | `mmap`, `re`, `ipaddress` | **COMPLETED** |
| `analyzer/yara_scanner.py` | Python Module | YARA scanner using `yara-python`. Compiles rule files independently to isolate syntax errors, scans memory buffers and APK internal members (`AndroidManifest.xml`, `classes.dex`), and records matched strings with offsets. | `yara-python`, `zipfile` | **COMPLETED** |
| `analyzer/logger.py` | Python Module | Custom logging setup configuring log levels, formatting, and file outputs. | `logging` | **COMPLETED** |
| `analyzer/validators.py` | Python Module | Pre-flight validation ensuring input paths exist, are regular files (not directories or symlinks), and conform to size caps. | `pathlib` | **COMPLETED** |
| `analyzer/exceptions.py` | Python Module | Custom exception hierarchy: `AnalysisError`, `ValidationError`, `ParserError`, `RuleLoadError`. | Standard Library | **COMPLETED** |
| `analyzer/utils.py` | Python Module | Utility functions: `shannon_entropy`, `safe_read_zip_member`, `utc_now_iso`, `to_jsonable`. | Standard Library | **COMPLETED** |
| `analyzer/parsers/__init__.py` | Python Module | Router function `parse_by_type` delegating formats (`pe`, `elf`, `pdf`, `apk`) to their respective parsers. | Internal | **COMPLETED** |
| `analyzer/parsers/pe_parser.py` | Python Module | Windows Portable Executable parser using `pefile`. Inspects DOS/PE headers, COFF machine, subsystem, compile timestamps, section headers (virtual address, raw size, entropy, R/W/X flags), import table (DLLs and functions), export table, imphash, overlay data, and Authenticode signature block. | `pefile` | **COMPLETED** |
| `analyzer/parsers/elf_parser.py` | Python Module | Linux Executable and Linkable Format parser using `pyelftools`. Inspects program headers/segments, executable stack flag (`PT_GNU_STACK`), section headers & entropy, dynamic tags (`DT_NEEDED`, `DT_SONAME`, `DT_RPATH`), and symbol tables (`.symtab`, `.dynsym`). | `pyelftools` | **COMPLETED** |
| `analyzer/parsers/pdf_parser.py` | Python Module | PDF document dissector using `pypdf` and regex. Scans 15 suspicious keywords (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, etc.), extracts URIs, evaluates trailing data after `%%EOF`, page count, encryption, and object stream anomalies. | `pypdf`, `re` | **COMPLETED** |
| `analyzer/parsers/apk_parser.py` | Python Module | Android application package analyzer using `zipfile`. Enforces zip-bomb protection limits, extracts `AndroidManifest.xml` (binary XML decoding, permission extraction, sensitive permission auditing), scans `classes.dex` files for valid DEX magic, identifies native library ABIs, and checks signature blocks. | `zipfile`, `hashlib`, `re` | **COMPLETED** |

---

### YARA Rules Directory (`static_analysis_engine/rules/`)

| Rule File | Size | Rule Count | Description & Target Heuristics | Implementation Status |
| :--- | :--- | :--- | :--- | :--- |
| `pe_suspicious.yar` | 2,775 B | 5 Rules | Targets Windows PE malware: Process injection API chains (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`), suspicious executable sections (`.vmp`, `.upx`, `.themida`), and uncommonly high entropy sections. | **COMPLETED** |
| `elf_suspicious.yar` | 1,541 B | 4 Rules | Targets Linux malware: Executable stack anomalies, anti-debugging tricks (`ptrace(PTRACE_TRACEME)`), and typical Linux backdoor/reverse shell patterns. | **COMPLETED** |
| `pdf_suspicious.yar` | 1,139 B | 4 Rules | Targets malicious PDF exploits: Embedded JavaScript streams, automated execution (`/OpenAction`, `/AA`), and `/Launch` actions executing external commands. | **COMPLETED** |
| `android_suspicious.yar` | 2,063 B | 5 Rules | Targets Android malware: High-risk permission combinations (SMS interception, background audio recording, device administrator abuse) and suspicious native libraries. | **COMPLETED** |
| `generic_suspicious.yar` | 1,366 B | 4 Rules | Targets cross-platform malware: Hardcoded command-and-control strings, base64-encoded shellcode patterns, and known ransomware ransom note strings. | **COMPLETED** |
| `test_markers.yar` | 632 B | 1 Rule | Harmless marker rule (`Static_Engine_Test_Marker`) matching `STATIC_ENGINE_TEST_MARKER_7F3A9C` to verify scanner execution end-to-end. | **COMPLETED** |

---

### Test Samples Directory (`static_analysis_engine/samples/`)

| Sample File | Size | Format | Testing Purpose | Implementation Status |
| :--- | :--- | :--- | :--- | :--- |
| `sample_pe.exe` | 1,024 B | PE (x86) | Synthetic Windows executable embedding test marker, process injection API strings, and a sample C2 URL. Triggers `likely_malicious` verdict and 2 YARA matches. | **VERIFIED** |
| `sample_clean.txt` | 34 B | Plain Text | Benign text sample with zero malicious markers. Triggers `no_detections` verdict and confirms zero false positives on benign input. | **VERIFIED** |
| `sample_elf.elf` | 377 B | ELF32 | Synthetic Linux binary testing ELF header and section parsing. | **VERIFIED** |
| `sample_js.pdf` | 648 B | PDF 1.4 | PDF document containing `/JavaScript` and `/OpenAction` streams testing PDF anomaly detection. | **VERIFIED** |
| `sample_synthetic.apk`| 760 B | APK (ZIP) | Android APK container containing `AndroidManifest.xml` and `classes.dex` testing permission extraction and archive safety limits. | **VERIFIED** |
| `sample_iocs.txt` | 398 B | Plain Text | Comprehensive text file embedding sample URLs, IPv4 addresses, domains, Windows paths, Unix paths, and registry keys testing regex extraction. | **VERIFIED** |

---

### Engine Unit Tests Directory (`static_analysis_engine/tests/`)

| Test File | Test Count | Scope Tested | Test Result |
| :--- | :--- | :--- | :--- |
| `test_day1_hash_metadata.py` | 14 Tests | Streaming hash computation (SHA-256, SHA-1, MD5), magic-byte file classification, extension mismatch checks, and Shannon entropy. | **14 PASSED** |
| `test_day2_strings.py` | 6 Tests | Memory-mapped ASCII and UTF-16LE string extraction, IOC regex pattern matching, and suspicious API categorization. | **6 PASSED** |
| `test_day3_yara.py` | 8 Tests | YARA rule compilation, single-file isolation, string hit preview and offset extraction, and APK member scanning. | **8 PASSED** |
| `test_day4_integration.py` | 24 Tests | End-to-end `analyze_file` pipeline execution on synthetic samples (PE, ELF, PDF, APK, text), error handling, and JSON report schema verification. | **24 PASSED** |
| **Total Engine Tests** | **52 Tests** | Complete native static analysis module verification. | **52 PASSED (1.70s)** |
