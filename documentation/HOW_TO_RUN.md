# Platform Execution & Demonstration Guide
## PS-02: Automated Malware Analysis & Threat Intelligence Platform

**National Cyber Crime Investigation & Forensic Hackathon**  
**Classification**: Official Operations & Demonstration Documentation  
**File Location**: `documentation/HOW_TO_RUN.md`  

---

## 1. Quick Start (Zero-Friction Launch)

You can launch the complete end-to-end platform (FastAPI backend + React 19 SOC Dark Dashboard) using any of the following methods:

### Method 1: One-Click Windows Batch Launcher (Easiest)
In Windows File Explorer, double-click:
```
start_platform.bat
```
*(Located in the project root directory. It automatically locates the virtual environment, launches your web browser to `http://127.0.0.1:8000`, and starts the Uvicorn server.)*

---

### Method 2: PowerShell Terminal
From the project root folder:
```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
```
*Or if you have Python on your system PATH:*
```powershell
python run_server.py
```

---

### Method 3: Windows Command Prompt (`cmd.exe`)
From the project root folder:
```cmd
static_analysis_engine\.venv\Scripts\python.exe run_server.py
```

---

## 2. Accessing the Running Platform

Once the console outputs `Uvicorn running on http://127.0.0.1:8000`, open your web browser:

| Interface | URL | Description |
| :--- | :--- | :--- |
| **SOC Investigation Dashboard** | **[http://127.0.0.1:8000](http://127.0.0.1:8000)** | Full dark-theme forensic interface (Overview, Static Analysis, History, Settings). |
| **Interactive API Documentation** | **[http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)** | Swagger UI for executing and testing REST endpoints interactively. |
| **Alternative OpenAPI Reference** | **[http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)** | ReDoc clean technical specification and data models. |

---

## 3. Step-by-Step Demonstration Walkthrough for Hackathon Judges

Follow this workflow to demonstrate the system's capabilities during an evaluation or hackathon presentation:

### Step 1: Platform Overview & Metrics
1. Open **`http://127.0.0.1:8000`** in your browser.
2. Note the SOC dark interface designed with slate/charcoal tones, cyan forensic accents, and Lucide iconography.
3. Review the 4 top-level KPI cards:
   - **Total Samples Analyzed**
   - **Malicious Detected**
   - **Clean Samples**
   - **Pending Triage**
4. *Key Note for Judges*: These statistics reflect live records stored in `data/investigations.db`. No metrics or security findings are fabricated or hardcoded.

### Step 2: 1-Click Verification using Pre-Packaged Forensic Samples
1. On either the **Overview** or **Static Analysis** page, locate the **Quick Evaluation Samples** bar.
2. Click **`sample_pe.exe`** (a built-in test PE binary).
3. Observe the multi-stage analysis progress animation:
   - `Quarantining & Validating`
   - `Computing Cryptographic Hashes`
   - `Calculating Shannon Entropy`
   - `Disassembling Headers (PE/ELF/PDF)`
   - `Extracting Strings & Network IOCs`
   - `Matching Heuristic YARA Rules`
4. Review the generated Forensic Report:
   - **Verdict Banner**: Flags `Likely Malicious` (High Severity).
   - **Triggered YARA Rules**: Shows matches such as `PE_Process_Injection_APIs` and `Static_Engine_Test_Marker`.
   - **Hashes Tab**: Cryptographic verification (`SHA-256`, `SHA-1`, `MD5`) with 1-click clipboard copy buttons.
   - **Strings & IOCs Tab**: Real-time filtering, regex-detected C2 URLs (`http://example.com/payload.bin`), and suspicious process injection APIs (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`).
   - **Format Forensics Tab**: Disassembled PE section table (`.text`), raw sizes, virtual addresses, and entropy values.
   - **Raw JSON Tab**: Complete structured Schema 1.0 output.
5. Click **Export JSON** to download the analysis report file for evidence archival.

### Step 3: Zero-False-Positive Clean Sample Verification
1. Return to the **Static Analysis** page.
2. Click **`sample_clean.txt`**.
3. Confirm the verdict is **`No YARA Detections`** with `0 YARA Matches`, demonstrating that benign files are not falsely flagged.

### Step 4: Custom File Drag-and-Drop Analysis
1. Drag and drop any executable (`.exe`, `.dll`), document (`.pdf`), Linux binary (`.elf`, `.so`), Android package (`.apk`), or archive (`.zip`) into the upload zone.
2. Click **Analyse File Now** to execute native static analysis.

### Step 5: Investigation History Vault
1. Click **Investigation History** on the left sidebar.
2. Observe all past investigations stored persistently.
3. Use the search bar to query by file name or SHA-256 hash.
4. Filter records by verdict or format.
5. Click **View Report** on any row to instantly reload its forensic investigation.
6. Click the trash icon to test deletion with modal safety confirmation.

### Step 6: Future Roadmap Preview
1. Click **Dynamic Analysis** in the sidebar: View the Milestone 2 architecture diagram for automated guest VM detonation (CAPE Sandbox / QEMU).
2. Click **Threat Intelligence** in the sidebar: View the Milestone 3 STIX 2.1 JSON schema preview and TAXII sharing protocol.

---

## 4. Running the Verification & Test Suites

To verify that all backend services and the teammate's static analysis engine operate at 100% integrity:

### One-Click Test Runner (Batch)
Double-click:
```
run_tests.bat
```

### Manual Test Execution (PowerShell)
```powershell
# 1. Run Backend & REST API Verification Tests (12 Checkpoints)
& "static_analysis_engine\.venv\Scripts\python.exe" tests_backend.py

# 2. Run Teammate's Static Analysis Engine Unit Tests (52 Tests)
& "static_analysis_engine\.venv\Scripts\python.exe" -m pytest "static_analysis_engine\tests"
```
*Expected Result*: **All 64/64 tests pass with 0 failures.**

---

## 5. Development Mode (Frontend Live Hot-Reloading)

If you wish to edit React components with instant hot-reloading:

1. Ensure the backend server is running in one terminal:
   ```powershell
   & "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
   ```
2. In a second terminal, start the Vite development server:
   ```powershell
   cd frontend
   npm run dev
   ```
3. Open **`http://localhost:5173`** in your browser.

To rebuild the production bundle served directly by FastAPI:
```powershell
cd frontend
npm run build
```

---

## 6. Troubleshooting & Operational Tips

### Port 8000 Already in Use
If port 8000 is occupied by a previous process:
```powershell
netstat -ano | findstr :8000
taskkill /F /PID <PID>
```

### Custom Host and Port
To run the server on a different port (e.g., 8080):
```powershell
$env:PORT = "8080"
& "static_analysis_engine\.venv\Scripts\python.exe" run_server.py
```

### Resetting the Database to a Clean State
To wipe investigation history and reset metrics to zero before a demo:
```powershell
Remove-Item -Path "data\investigations.db" -Force -ErrorAction SilentlyContinue
```
*(The database will automatically re-create itself cleanly upon the next request.)*
