# Module Availability Report

**Date:** 2026-12-09
**Branch:** `claude/maltrace-module-integration-888057` (not `master`)
**Machine checked:** Windows 11, MALTRACE run from `static_analysis_engine\.venv` (Python 3.12.10, 64-bit)

Two dashboard warnings were investigated:

- "Dynamic analysis is not available: no sandbox is set up for this server."
- "The pytsk3 library (The Sleuth Kit) is not installed or could not be loaded."

**Both warnings were true.** Neither module was faked or forced to show as available. Three status checks were made more accurate.

## 1. Dynamic analysis

### Root cause

**The integration is implemented, but nothing is configured on this machine:**

- **No settings:** there is no `.env` file, so `SANDBOX_ENABLED` is `false`, `SANDBOX_API_URL` is empty and no API key is set.
- **No sandbox:** there is no CAPEv2 server on this machine. WSL Ubuntu is stopped, and Docker runs only unrelated containers.

**What exists and is tested** (against a stand-in that answers like CAPE's API, never a real CAPE):

- **Requests:** submission (`/apiv2/tasks/create/file/`), status (`/apiv2/tasks/view/{id}/`) and report download (`/apiv2/tasks/get/report/{id}/`).
- **Polling:** a background thread with a time limit, and resumption after a restart.
- **Reports:** read in a limited child process.
- **Safety:** analyst confirmation before any run, an explicit network route (`none` by default), and TLS verification.
- **Error handling:** errors never reveal the sandbox address or token.

**Gap found and fixed:** availability only checked that settings were filled in. A configured but stopped or unreachable sandbox showed as available, and jobs then failed later.

### Required configuration

The sandbox must run on a **separate machine or VM**, not this Windows host. Samples execute only inside CAPE's guest VMs.

1. Install CAPEv2 on a Linux host by following its own documentation. Create at least one analysis guest (for example Windows 10 under KVM), and give the guests a host-only network with no route to your LAN or the internet.
2. In CAPE's `conf/api.conf`, enable the API calls MALTRACE uses:
   - `filecreate` (submission),
   - `taskview` (status),
   - `taskreport` (report download),
   - and optionally `cuckoostatus`, which lets MALTRACE also check that machines exist.

   Require token authentication and create a token for MALTRACE.
3. Serve CAPE's web/API over **https**. CAPE's web interface also defaults to port 8000, so it cannot share a machine with MALTRACE on that port.
4. In MALTRACE, copy `.env.example` to `.env` and set:

   ```ini
   SANDBOX_ENABLED=true
   SANDBOX_PROVIDER=cape
   SANDBOX_API_URL=https://cape.example.internal
   SANDBOX_API_KEY=<the CAPE API token>
   SANDBOX_NETWORK_ROUTE=none
   SANDBOX_VERIFY_TLS=true
   # only for a certificate from your own authority:
   SANDBOX_CA_BUNDLE=C:\path\to\ca.pem
   ```

5. Restart MALTRACE. The Overview's module list now reflects whether CAPE actually answers (section 3).

**Safety notes:**

- `SANDBOX_NETWORK_ROUTE=none` gives samples no way out. Only choose `internet` on a deliberately isolated egress network.
- MALTRACE cannot check how CAPE's guests are isolated; that is the CAPE host's job.
- In production, an http address or turned-off TLS checking is refused.

## 2. Disk forensics

### Root cause

**This is a missing dependency, not missing code:**

- `pytsk3` is not installed in MALTRACE's environment (`pip show pytsk3`: not found). `requirements.txt` installs it on Linux only.
- PyPI does have a Windows build for this Python: `pytsk3-20260715-cp312-cp312-win_amd64.whl`. It bundles The Sleuth Kit, so **no separate Sleuth Kit install is needed**.
- **A further obstacle:** Smart App Control is in *enforce* mode on this PC (`VerifiedAndReputablePolicyState = 1`). It blocked pytsk3's unsigned native library in earlier work on this machine. It was not turned off or worked around.

The disk implementation (RAW validation, partition detection, filesystem walk, file extraction and per-file static analysis) is complete. It passes all its tests on Linux with pytsk3 4.15.0 (section 5).

### Installation commands

**On this Windows machine, into MALTRACE's own environment** (run from the project folder):

```powershell
& "static_analysis_engine\.venv\Scripts\python.exe" -m pip install pytsk3==20260715
& "static_analysis_engine\.venv\Scripts\python.exe" -c "import pytsk3; print(pytsk3.TSK_VERSION_STR)"
```

If the second command fails with a "DLL load failed" or "Application Control policy" error, Windows has blocked the library. The Overview then says so (section 3), and disk analysis stays unavailable on this machine. Do not turn off Smart App Control for this. Use Linux instead:

**On Linux (or WSL), where it works:**

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -r requirements.txt        # installs pytsk3 on Linux
python run_server.py
```

## 3. Module status

**How it works:** the Overview, Settings and Sidebar read `GET /api/modules`. That calls `backend.modules.availability`.

| Module | Before | Now |
| :--- | :--- | :--- |
| Static | Always "available" | Available only if the engine's parser libraries load (`pefile`, `pyelftools`, `pypdf`). Without `yara-python` it is still available, with the note "YARA rules are not checked" |
| Network | Available if `dpkt` is installed | Unchanged (accurate) |
| Disk | Imports `pytsk3`; one message for every failure | Separate messages for "not installed" and "installed but could not be loaded" (Windows application control or antivirus). The raw error goes to the log |
| Dynamic | Available if the settings are filled in | Also asks the sandbox (`/apiv2/cuckoo/status/`, 5-second timeout, remembered for 60 seconds) |

**What the dynamic check reports:**

- *"The sandbox could not be reached."* (includes an untrusted certificate)
- *"The sandbox refused the server's credentials."*
- *"The sandbox returned an unexpected answer."*
- *"The sandbox reports no analysis machines."*

**If CAPE answers but has its status call switched off, it counts as available.** It answered, but its machines can't be known; this is logged.

**Where the check is used:** for module status and new dynamic job requests. Jobs already waiting on CAPE keep the settings-only check, so a short outage does not fail them.

**Current state on this machine:** static available, network available, disk "not installed", dynamic "No sandbox is configured on this server."

## 4. Database

- **Integrity:** the existing database (`data/investigations.db`) passes `integrity_check` with no foreign-key violations and is on schema version 1. It holds 1 static analysis, 2 users, 1 evidence file, 1 job and 4 audit events, unchanged by this work.
- **No dynamic or disk results exist yet,** since neither module could run here.
- **Where those results go when they run:**
  - **Job:** `analysis_jobs` holds module, status, stage, requester, `created_at`, `started_at`, `finished_at` and `error_message`. For dynamic jobs it also holds the CAPE task IDs (`external_ref`, never URLs or tokens).
  - **Evidence:** the job is linked through `evidence_submissions` to `evidence_files`, which holds the SHA-256, SHA-1 and MD5.
  - **Results:** `analysis_results` stores the normalised result, with its verdict and severity.
  - **Disk file listing:** `disk_entries`.
  - **Shared stores:** indicators, YARA matches and ATT&CK mappings go to `iocs`, `ioc_sightings`, `yara_matches` and `mitre_mappings`.
  - **Failures:** a failed job keeps its plain error message.
- **History page:** it lists static analyses only. Dynamic, network and disk results appear in their own views, in job lists and in cases.

## 5. Changes made

| File | Change |
| :--- | :--- |
| `backend/analyzers/dynamic/client.py` | `server_status()`: asks CAPE's status call; a missing or switched-off call is not an error |
| `backend/sandbox.py` | `_client()` takes a timeout |
| `backend/modules.py` | `availability(name, check_connection=False)`, the remembered connection check, `forget_sandbox_status()` |
| `backend/routers/jobs.py`, `backend/jobs.py` | Module status and new job requests check the connection |
| `backend/analyzers/static.py` | Static checks its engine libraries and YARA |
| `backend/analyzers/disk.py` | Separate "not installed" and "blocked" messages |
| `tests_module_availability.py` | 21 new tests (written first; 19 failed before the change) |
| `run_tests.bat` | Runs the new tests |

No dependency was installed, no setting was changed and no database record was touched. The dashboard was not changed: it already shows the server's reasons.

## 6. Tests performed (2026-12-09)

| Check | Windows 11 | Linux (Debian 13, Docker, `--network none`) |
| :--- | :--- | :--- |
| All pytest suites, including the 21 new tests | **450 passed, 13 skipped** (disk: pytsk3 not installed) | **492 passed** |
| Original 12 integration checkpoints | 12/12 | 12/12 |
| Dashboard client tests | 8/8 | not run |
| Dashboard lint | 0 errors, 14 warnings (all in files predating the integration) | not run |
| Dashboard production build | succeeds | not run |
| Real server: platform check | 0 failed; module list "network, static" | 0 failed; module list "disk, network, static" |
| Real server: dynamic, stand-in CAPE over real HTTPS | 17 checks, 0 failed | 0 failed |
| Real disk image through the API | not possible (no pytsk3) | a generated RAW image (MBR, FAT16) analysed with The Sleuth Kit 4.15.0: success, 31 files listed, findings stored, nothing left extracted |
| Integrity of your database (read-only) | ok, no foreign-key violations | |

**Updated real-server check:** its second scenario (a sandbox whose certificate is not trusted) now expects the module to be listed as unreachable and the job refused. Before, the module was listed as available and the job failed later. The script lives outside the repository.

## 7. Remaining limitations

- **Dynamic analysis has never run against a real CAPEv2 server.** It cannot be called working until a connectivity check against your CAPE succeeds and a sample completes.
- **Disk analysis on this Windows machine** depends on whether Smart App Control allows pytsk3's library. It works on Linux.
- **The connection result is remembered for 60 seconds,** so the dashboard can lag a minute behind a sandbox going up or down.
- **The disk test images are generated** (FAT16 and ext4). No real seized image was used.
- **A Windows venv inside the project breaks Linux runs:** `run_server.py` adds `static_analysis_engine\.venv\Lib\site-packages` to the path whenever that folder exists. On Linux, use a virtual environment outside the project folder, or delete the Windows one.
