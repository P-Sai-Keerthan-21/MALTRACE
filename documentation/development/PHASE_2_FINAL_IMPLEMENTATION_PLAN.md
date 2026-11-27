# Phase 2 Final Implementation Plan
## Frontend UI/UX Modernization & Report Performance (`PERF-03` / `PERF-04`)

**Date**: November 25, 2026  
**Baseline Commit**: `42a587d23b1ed2be8d275d77e5097f0b0d083da3` (Phase 1.1)  
**Git Policy**: Working-directory development only; no commits/pushes until all phases are complete and explicitly approved.

---

## 1. Final Phase 2 Objectives

1. **Frontend UI/UX Modernization**: Polish and modernize the existing dark SOC dashboard (Overview, Sidebar/Header, Static Analysis, Analysis Reports, History, Settings & Auth UX, and Threat Intelligence / Dynamic Analysis preparation views) with responsive layout and accessibility improvements while preserving React 19 + Vite + Tailwind CSS v4.
2. **Report Performance (`PERF-03` & `PERF-04`)**: Normalize extracted strings into a dedicated SQLite table (`investigation_strings`) with server-side pagination, search, and encoding filtering, paired with efficient paginated/virtualized rendering in `AnalysisReport.jsx`.
3. **Strict Real-Data Integration**: Ensure every UI component consumes genuine backend API data with zero fabricated metrics, simulated analyses, or fake STIX/sandbox exports.

---

## 2. Detailed Task Breakdown

### Task 2.1: Normalized Strings Storage & API (`PERF-03`)
- **2.1.1**: Add `investigation_strings` table to `backend/database.py`:
  - `id INTEGER PRIMARY KEY AUTOINCREMENT`
  - `investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE`
  - `offset INTEGER`
  - `encoding TEXT`
  - `value TEXT NOT NULL`
  - Indexes on `(investigation_id, encoding)` and `investigation_id`.
- **2.1.2**: Update `save_investigation()` in `backend/database.py` to persist extracted strings into `investigation_strings` (replacing any prior rows for that `investigation_id`) while retaining `strings.summary`, `strings.iocs`, and `strings.suspicious_apis` in `report_json`.
- **2.1.3**: Implement `get_investigation_strings(investigation_id, limit=100, offset=0, search=None, encoding=None)` in `backend/database.py`, with automatic backward-compatible fallback to `report_json` for legacy records created prior to Phase 2.
- **2.1.4**: Expose `GET /api/analyses/{analysis_id}/strings` in `backend/app.py` (protected by `require_analyst`, with `limit` 1–500, `offset >= 0`, `search`, `encoding`).

### Task 2.2: Report Strings Explorer Performance (`PERF-04`)
- **2.2.1**: Add `fetchInvestigationStrings(id, params)` in `frontend/src/api.js`.
- **2.2.2**: Update `AnalysisReport.jsx` Strings Explorer to query `/api/analyses/{id}/strings` with debounced search, encoding filter (`all`, `ascii`, `utf16`), and clean pagination/windowed rendering (eliminating 500-node DOM dumps), falling back gracefully if `analysis_id` is absent.

### Task 2.3: Frontend UI/UX Modernization & Accessibility
- **2.3.1**: Refine **Overview**, **Sidebar**, and **Header** for responsive viewports (including mobile/narrow-screen drawer behavior and keyboard/ARIA accessibility).
- **2.3.2**: Enhance **Static Analysis**, **Analysis Report**, **Investigation History**, and **Settings / Auth** UX (e.g., role-aware delete button visibility/tooltip for `analyst` vs `admin`, clear feedback states, accessible focus rings, and removal of unused `frontend/src/App.css` if confirmed dead).
- **2.3.3**: Prepare **Threat Intelligence** (`ThreatIntelView.jsx`) and **Dynamic Analysis** (`DynamicAnalysisView.jsx`) UI views with accurate Phase 4/5 roadmap status notices—no fake working STIX export or simulated detonation.

---

## 3. Files Expected to Change

- **Backend**:
  - `backend/database.py`
  - `backend/services.py` (if string extraction handoff adjustment is needed)
  - `backend/app.py`
- **Frontend**:
  - `frontend/src/api.js`
  - `frontend/src/App.jsx`
  - `frontend/src/components/Sidebar.jsx`
  - `frontend/src/components/Header.jsx`
  - `frontend/src/components/LoginModal.jsx`
  - `frontend/src/components/FileDropzone.jsx`
  - `frontend/src/components/AnalysisReport.jsx`
  - `frontend/src/views/OverviewView.jsx`
  - `frontend/src/views/StaticAnalysisView.jsx`
  - `frontend/src/views/HistoryView.jsx`
  - `frontend/src/views/SettingsView.jsx`
  - `frontend/src/views/ThreatIntelView.jsx`
  - `frontend/src/views/DynamicAnalysisView.jsx`
- **Tests & Docs**:
  - `tests_phase2_performance_ui.py` (new)
  - `run_tests.bat`
  - `documentation/project-audit/IMPLEMENTATION_TRACKER.md`
  - `documentation/project-audit/BUG_AND_SECURITY_AUDIT.md`
  - `documentation/development/PHASE_2_IMPLEMENTATION_REPORT.md` (new, at completion)

*(Protected `static_analysis_engine/` will NOT be modified.)*

---

## 4. Database Migration Strategy

- Additive `CREATE TABLE IF NOT EXISTS investigation_strings` + indexes in `init_db()`.
- Zero destructive schema changes; all existing `investigations` and `users` records remain 100% intact.
- Legacy `investigations` rows without entries in `investigation_strings` fall back cleanly to reading `report_json.strings.items` on demand.

---

## 5. Frontend Design Strategy

- Preserve the dark SOC slate/charcoal palette (`#080c14`, `#0b101b`), cyan forensic accents, and Lucide iconography.
- Improve spacing, responsive breakpoints, ARIA labels, keyboard navigation, and role-aware controls (`admin` vs `analyst`) without altering existing functional workflows.

---

## 6. Performance Optimization Strategy

- Offload large string arrays from `report_json` into indexed `investigation_strings` rows (`PERF-03`).
- Query strings on demand via `GET /api/analyses/{id}/strings` with bounded `limit`/`offset` (`PERF-04`), keeping initial report payloads small and UI rendering fast.

---

## 7. Security Requirements

- `GET /api/analyses/{id}/strings` enforces `Depends(require_analyst)`.
- All SQL filters (`search`, `encoding`) use parameterized queries (`?`).
- React JSX text escaping maintained everywhere (no `dangerouslySetInnerHTML`).
- Preserve existing JWT auth, RBAC, strict CORS, rate limiting, and quarantine security from Phase 1/1.1.

---

## 8. Testing Strategy

- **New Phase 2 Tests (`tests_phase2_performance_ui.py`)**:
  - Normalized `investigation_strings` storage on new analysis.
  - Server-side `search`, `encoding`, and `limit`/`offset` pagination.
  - Backward-compatible fallback on legacy records.
  - Cascade deletion of `investigation_strings` when `DELETE /api/analyses/{id}` is called.
  - `401` enforcement on unauthenticated `/api/analyses/{id}/strings` requests.
- **Full Regression Suite**:
  - `pytest static_analysis_engine/tests -v` (52/52)
  - `pytest tests_phase1_hardening.py -v` (13/13)
  - `pytest tests_phase1_1_fixes.py -v` (11/11)
  - `python tests_backend.py` (12/12)
  - `cd frontend && npm run build`
  - SQLite `PRAGMA integrity_check`

---

## 9. Acceptance Criteria

1. `PERF-03` and `PERF-04` resolved and verified.
2. Existing database records and user accounts preserved intact.
3. All UI views responsive, accessible, and backed strictly by real API data.
4. No STIX 2.1 backend generation, TAXII, or MITRE features implemented in Phase 2.
5. All regression and new Phase 2 tests pass; frontend production build succeeds.

---

## 10. Risks & Rollback Strategy

- **Risks**: Legacy `report_json` compatibility or SQLite foreign-key cascade edge cases. Mitigated by fallback query logic and explicit cascade tests.
- **Rollback**: All changes remain uncommitted in the working directory on top of clean baseline commit `42a587d23b1ed2be8d275d77e5097f0b0d083da3`, with `data/investigations.db.bak` preserved.

---

## 11. Explicitly Deferred Phase 5 Features

The following features are **explicitly excluded from Phase 2** and moved to **Phase 5**:
- Native STIX 2.1 bundle generation (`backend/stix_exporter.py`).
- `GET /api/analyses/{id}/stix` endpoint and STIX export functionality.
- TAXII 2.1 server/client integration.
- MITRE ATT&CK automated technique mapping.
