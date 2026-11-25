# Platform Execution & Demonstration Guide
## PS-02: Automated Malware Analysis & Threat Intelligence Platform

**National Cyber Crime Investigation & Forensic Hackathon**  
**Document**: Quick Start & Operations Guide  
**Location**: `documentation/project-audit/HOW_TO_RUN.md`  

---

## 1. Quick Start (Single-Command Launch)

The platform is designed for zero-friction evaluation. You can start the complete application (FastAPI backend + React 19 SOC dashboard) with a single command:

### Option A: Using the Provided Virtual Environment (Recommended)
From the project root in PowerShell:
```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
```

### Option B: Using System Python
```powershell
python run_server.py
```

### Option C: One-Click Windows Batch Launcher
Double-click `start_platform.bat` located in the root directory.

---

## 2. Accessing the Running Platform

Once the launcher displays `Uvicorn running on http://127.0.0.1:8000`, open your web browser:

| Interface | URL | Description |
| :--- | :--- | :--- |
| **Investigation Web Dashboard** | **[http://127.0.0.1:8000](http://127.0.0.1:8000)** | Full SOC dark-theme user interface (Overview, Static Analysis, History, Settings). |
| **Interactive REST API Docs (Swagger)** | **[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)** | Interactive Swagger UI for testing API endpoints directly in browser. |
| **Alternative API Reference (ReDoc)** | **[http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)** | Clean technical endpoint documentation and schema models. |

---

## 3. Reviewer Demonstration Walkthrough

Follow these steps during an evaluation or hackathon demonstration:

### Step 1: Open Overview Dashboard
1. Navigate to **[http://127.0.0.1:8000](http://127.0.0.1:8000)**.
2. Observe the live metric cards (**Total Samples**, **Malicious Detected**, **Clean Samples**, **Pending Triage**).
3. Notice that counts reflect actual records in `data/investigations.db` (zero when empty, no fabricated stats).

### Step 2: 1-Click Verification using Bundled Samples
1. In the **Quick Evaluation Samples** section on the Overview or Static Analysis page, click **`sample_pe.exe`**.
2. Watch the multi-stage progress animation transition through Quarantine, Hashing, Entropy, Disassembly, String/IOC scanning, and YARA rule evaluation.
3. Observe the generated forensic report:
   * **Verdict**: `Likely Malicious` (High Severity).
   * **YARA Rule Matches**: Triggered `PE_Process_Injection_APIs` and `Static_Engine_Test_Marker`.
   * **Hashes Tab**: View SHA-256 (`901404a30ffb...`), SHA-1, MD5 with 1-click copy buttons.
   * **Strings & IOCs Tab**: Filter strings, view extracted C2 URLs (`http://example.com/payload.bin`), and suspicious process injection APIs (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`).
   * **Format Forensics Tab**: View PE binary section headers (`.text`), raw sizes, virtual addresses, and section entropy.
   * **Export Report**: Click **Export JSON** to download the structured Schema 1.0 JSON report.

### Step 3: Verify Zero False Positives on Clean Benign Input
1. Return to the Static Analysis page.
2. Click the **`sample_clean.txt`** test button.
3. Confirm the verdict is **`No YARA Detections`** with `0 YARA Matches`, demonstrating that benign files are not falsely flagged as malicious.

### Step 4: Test Custom Drag-and-Drop Upload
1. Drag and drop any executable (`.exe`, `.dll`), document (`.pdf`), Linux binary (`.elf`, `.so`), Android package (`.apk`), or archive (`.zip`) from your computer into the upload dropzone.
2. Click **Analyse File Now**.
3. View the generated report.

### Step 5: Query Investigation History Vault
1. Click **Investigation History** on the sidebar.
2. Observe all previously analyzed samples persisted in the table.
3. Test the search bar: type `sample_pe` or part of a SHA-256 hash.
4. Filter by verdict (`Likely Malicious`, `No Detections`) or format (`PE`, `ELF`, `PDF`, `APK`).
5. Click **View Report** on any row to instantly re-open the complete investigation findings.
6. Click the trash icon to test record deletion with safety confirmation modal.

### Step 6: Review Future Roadmap Modules
1. Click **Dynamic Analysis** in the sidebar: review the planned CAPE sandbox detonation lifecycle diagram and virtualization architecture (Milestone 2).
2. Click **Threat Intelligence** in the sidebar: review the OASIS STIX 2.1 schema preview and TAXII sharing blueprint (Milestone 3).

---

## 4. Running the Test Suites

To verify platform integrity and ensure no regressions exist:

### 1. Run Automated Backend & REST API Tests (12 Checkpoints)
```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" tests_backend.py
```
*Expected output*: `ALL 12 VERIFICATION & INTEGRATION TESTS PASSED!`

### 2. Run Teammate's Native Static Analysis Test Suite (52 Tests)
```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" -m pytest "static_analysis_engine\tests"
```
*Expected output*: `52 passed in ~1.70s`

---

## 5. Development Mode (Frontend Live Hot-Reload)

If you wish to modify React components with live hot-reloading:

1. Open a terminal and ensure the backend server is running on port 8000:
   ```powershell
   & "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
   ```
2. Open a second terminal, navigate to the `frontend/` directory, and start the Vite development server:
   ```powershell
   cd frontend
   npm run dev
   ```
3. Open **[http://localhost:5173](http://localhost:5173)** in your browser. Any edits made in `frontend/src/` will hot-reload immediately while proxying API requests to the FastAPI backend.

### Rebuilding Frontend Production Assets
If you modify frontend files and want to update the production bundle served by FastAPI:
```powershell
cd frontend
npm run build
```
*This compiles assets into `frontend/dist/` in under 1 second.*

---

## 6. Environment Configuration & Troubleshooting

### Specifying a Custom Port or Host
By default, the server binds to `127.0.0.1:8000`. You can configure environment variables to bind to a different port:
```powershell
$env:PORT = "8080"
$env:HOST = "0.0.0.0"
& "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
```

### Port 8000 Already in Use
If port 8000 is occupied by another process:
```powershell
# Find process using port 8000
netstat -ano | findstr :8000
# Kill process by PID
taskkill /F /PID <PID>
```

### Resetting the Database to Clean State
If you wish to wipe the investigation history and start with zero samples before a presentation:
```powershell
Remove-Item -Path "data\investigations.db" -Force -ErrorAction SilentlyContinue
```
*The database and its indexes will automatically re-initialize in a clean empty state upon the next API request.*
