# MALTRACE Unified Database Schema (Phase 4)

**Date:** 2026-12-08  
**Status:** Migration 1 is implemented in `backend/migrations/` (Phase 4b) and every new table is used by the application (Phase 3). The migration has run on copies of your database and in the Windows and Linux test suites; your real database is upgraded, after a backup, the first time the integrated server starts against it.  
**Builds on:** [INTEGRATION_ARCHITECTURE.md](INTEGRATION_ARCHITECTURE.md), section 11.

One SQLite database (`data/investigations.db`), as today. Sample and evidence files stay on disk; the database holds metadata, hashes and results.

---

## 1. What changes

| | |
| :--- | :--- |
| **Unchanged** | `users`, `investigations`, `investigation_strings`: no column is added, altered or removed, and no row is modified |
| **Added tables** | `cases`, `evidence_files`, `evidence_submissions`, `analysis_jobs`, `analysis_results`, `disk_entries`, `iocs`, `ioc_sightings`, `yara_matches`, `mitre_mappings`, `reports`, `audit_events` |
| **Added view and triggers** | `job_outcomes`; orphan-indicator cleanup; append-only audit |
| **Back-filled** | Existing investigations get evidence, submission, job, YARA match and indicator rows |

---

## 2. Entity relationships

```mermaid
erDiagram
    users ||--o{ cases : creates
    users ||--o{ evidence_submissions : submits
    users ||--o{ analysis_jobs : requests
    users ||--o{ reports : generates
    cases ||--o{ evidence_submissions : contains
    cases ||--o{ reports : has
    evidence_files ||--o{ evidence_submissions : "submitted as"
    evidence_submissions ||--o{ analysis_jobs : "analysed by"
    analysis_jobs |o--o| investigations : "static result"
    analysis_jobs ||--o| analysis_results : "other result"
    analysis_jobs ||--o{ disk_entries : lists
    analysis_jobs ||--o{ yara_matches : produces
    analysis_jobs ||--o{ mitre_mappings : produces
    analysis_jobs ||--o{ ioc_sightings : produces
    iocs ||--|{ ioc_sightings : "seen in"
    investigations ||--o{ investigation_strings : has

    users {
        text id PK
        text username UK
        text role
    }
    cases {
        text id PK
        text title
        text created_by FK
    }
    evidence_files {
        text id PK
        text sha256 UK
        int size_bytes
        text stored_path
        text purged_at
    }
    evidence_submissions {
        text id PK
        text evidence_id FK
        text case_id FK
        text original_name
        text kind
    }
    analysis_jobs {
        text id PK
        text submission_id FK
        text module
        text status
        text investigation_id FK
    }
    analysis_results {
        text job_id PK
        text verdict
        text result_json
    }
    investigations {
        text id PK
        text sha256
        text verdict
        text report_json
    }
    iocs {
        int id PK
        text type
        text value
    }
    reports {
        text id PK
        text case_id FK
        text content_json
    }
    audit_events {
        int id PK
        text actor_id
        text action
    }
```

`audit_events` deliberately has no foreign keys: history must survive whatever it refers to.

### Suggested tables and where they live

| Suggested | Here |
| :--- | :--- |
| `users`, `cases`, `evidence_files`, `analysis_jobs`, `iocs`, `yara_matches`, `mitre_mappings`, `reports`, `audit_events` | Same names |
| `static_results` | Existing `investigations` |
| `dynamic_results`, `network_results`, `disk_forensic_results` | `analysis_results`, told apart by the job's `module`; disk file listings in `disk_entries` |
| `sample_iocs` | `ioc_sightings` |
| (new) | `evidence_submissions`: one row per upload, so identical files are stored once but every upload is recorded |

---

## 3. Schema

IDs are 32-character hex text and times are UTC ISO-8601 ending in `Z`. `*_by_name` columns keep the username as it was at the time.

<!-- sql:schema -->
```sql
CREATE TABLE cases (
    id              TEXT PRIMARY KEY,
    title           TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
    description     TEXT,
    created_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_by_name TEXT,
    created_at      TEXT NOT NULL
);

CREATE TABLE evidence_files (
    id            TEXT PRIMARY KEY,
    sha256        TEXT NOT NULL UNIQUE
                  CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
    sha1          TEXT,
    md5           TEXT,
    size_bytes    INTEGER NOT NULL CHECK (size_bytes >= 0),
    stored_path   TEXT,          -- relative to data/evidence; NULL if no copy is held there
    first_seen_at TEXT NOT NULL,
    purged_at     TEXT,
    purged_by_name TEXT
);

CREATE TABLE evidence_submissions (
    id                TEXT PRIMARY KEY,
    evidence_id       TEXT NOT NULL REFERENCES evidence_files(id) ON DELETE RESTRICT,
    case_id           TEXT REFERENCES cases(id) ON DELETE SET NULL,
    original_name     TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('file', 'pcap', 'disk_image')),
    submitted_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    submitted_by_name TEXT,
    submitted_at      TEXT NOT NULL
);
CREATE INDEX idx_submissions_evidence ON evidence_submissions(evidence_id);
CREATE INDEX idx_submissions_case     ON evidence_submissions(case_id);
CREATE INDEX idx_submissions_time     ON evidence_submissions(submitted_at DESC);

CREATE TABLE analysis_jobs (
    id                TEXT PRIMARY KEY,
    submission_id     TEXT NOT NULL REFERENCES evidence_submissions(id) ON DELETE CASCADE,
    module            TEXT NOT NULL CHECK (module IN ('static', 'network', 'disk', 'dynamic')),
    status            TEXT NOT NULL CHECK (status IN ('queued', 'running', 'success', 'partial', 'failed')),
    stage             TEXT,
    requested_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    requested_by_name TEXT,
    options_json      TEXT,
    external_ref      TEXT,      -- sandbox task IDs (JSON); never contains URLs or tokens
    error_message     TEXT,
    created_at        TEXT NOT NULL,
    started_at        TEXT,
    finished_at       TEXT,
    investigation_id  TEXT UNIQUE REFERENCES investigations(id) ON DELETE CASCADE,
    CHECK (investigation_id IS NULL OR module = 'static')
);
CREATE INDEX idx_jobs_submission ON analysis_jobs(submission_id);
CREATE INDEX idx_jobs_queue      ON analysis_jobs(status, created_at);
-- one active run per submission and module, so a double click cannot start two
CREATE UNIQUE INDEX uq_jobs_active ON analysis_jobs(submission_id, module)
    WHERE status IN ('queued', 'running');

CREATE TABLE analysis_results (
    job_id           TEXT PRIMARY KEY REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    schema_version   TEXT NOT NULL,
    verdict          TEXT NOT NULL CHECK (verdict IN
                     ('not_assessed', 'no_detections', 'informational', 'suspicious', 'likely_malicious')),
    highest_severity TEXT CHECK (highest_severity IN ('info', 'low', 'medium', 'high', 'critical')),
    result_json      TEXT NOT NULL CHECK (json_valid(result_json)),
    created_at       TEXT NOT NULL
);

CREATE TABLE disk_entries (
    id              INTEGER PRIMARY KEY,
    job_id          TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    partition_index INTEGER NOT NULL,
    path            TEXT NOT NULL,      -- path inside the image, for display only
    inode           INTEGER,
    entry_type      TEXT NOT NULL,
    size_bytes      INTEGER,
    deleted         INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
    sha256          TEXT,
    severity        TEXT,
    details_json    TEXT
);
CREATE INDEX idx_disk_entries_job      ON disk_entries(job_id, id);
CREATE INDEX idx_disk_entries_severity ON disk_entries(job_id, severity);

CREATE TABLE iocs (
    id            INTEGER PRIMARY KEY,
    type          TEXT NOT NULL CHECK (type IN ('url', 'ipv4', 'ipv6', 'domain', 'email',
                  'windows_path', 'unix_path', 'registry_key', 'sha256')),
    value         TEXT NOT NULL CHECK (length(value) > 0),
    first_seen_at TEXT NOT NULL,
    UNIQUE (type, value)
);

CREATE TABLE ioc_sightings (
    id       INTEGER PRIMARY KEY,
    ioc_id   INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
    job_id   TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    severity TEXT NOT NULL DEFAULT 'info',
    context  TEXT,
    UNIQUE (ioc_id, job_id)
);
CREATE INDEX idx_sightings_job ON ioc_sightings(job_id);

CREATE TABLE yara_matches (
    id          INTEGER PRIMARY KEY,
    job_id      TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    rule        TEXT NOT NULL,
    namespace   TEXT,
    severity    TEXT,
    category    TEXT,
    description TEXT,
    target      TEXT NOT NULL DEFAULT 'file',  -- 'file', archive member, or path inside a disk image
    UNIQUE (job_id, rule, target)
);
CREATE INDEX idx_yara_rule ON yara_matches(rule);

CREATE TABLE mitre_mappings (
    id             INTEGER PRIMARY KEY,
    job_id         TEXT NOT NULL REFERENCES analysis_jobs(id) ON DELETE CASCADE,
    technique_id   TEXT NOT NULL,
    technique_name TEXT NOT NULL,
    tactic         TEXT,
    basis          TEXT NOT NULL CHECK (basis IN ('capability', 'observed')),
    evidence_key   TEXT NOT NULL,   -- the YARA rule or finding that justifies the mapping
    detail         TEXT,
    UNIQUE (job_id, technique_id, evidence_key)
);
CREATE INDEX idx_mitre_technique ON mitre_mappings(technique_id);

CREATE TABLE reports (
    id              TEXT PRIMARY KEY,
    case_id         TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    title           TEXT NOT NULL,
    verdict         TEXT NOT NULL,
    content_json    TEXT NOT NULL CHECK (json_valid(content_json)),
    content_sha256  TEXT NOT NULL,
    created_by      TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_by_name TEXT,
    created_at      TEXT NOT NULL
);
CREATE INDEX idx_reports_case ON reports(case_id);

CREATE TABLE audit_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at  TEXT NOT NULL,
    actor_id     TEXT,
    actor_name   TEXT,
    action       TEXT NOT NULL,
    object_type  TEXT,
    object_id    TEXT,
    outcome      TEXT NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
    source_ip    TEXT,
    details_json TEXT
);
CREATE INDEX idx_audit_time   ON audit_events(occurred_at DESC);
CREATE INDEX idx_audit_object ON audit_events(object_type, object_id);

CREATE TRIGGER trg_audit_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER trg_audit_no_delete BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;

CREATE TRIGGER trg_ioc_orphan AFTER DELETE ON ioc_sightings
WHEN NOT EXISTS (SELECT 1 FROM ioc_sightings WHERE ioc_id = OLD.ioc_id)
BEGIN
    DELETE FROM iocs WHERE id = OLD.ioc_id;
END;

CREATE VIEW job_outcomes AS
SELECT j.id AS job_id, j.submission_id, s.evidence_id, s.case_id, j.module, j.status,
       CASE WHEN j.module = 'static' THEN i.verdict ELSE r.verdict END AS verdict,
       CASE WHEN j.module = 'static' THEN i.highest_severity ELSE r.highest_severity END AS highest_severity,
       j.created_at, j.finished_at
FROM analysis_jobs j
JOIN evidence_submissions s ON s.id = j.submission_id
LEFT JOIN investigations i   ON i.id = j.investigation_id
LEFT JOIN analysis_results r ON r.job_id = j.id;
```

---

## 4. Integrity rules

| Action | Effect |
| :--- | :--- |
| Delete an investigation (existing route) | Its job, YARA matches, sightings and mappings are removed; indicators with no other sighting go too. The evidence and submission records remain. |
| Delete a case | Its reports are removed. Submissions, jobs and results remain, without a case. |
| Purge evidence | Refused by the application while a job for it is queued or running. Otherwise the file is deleted, `stored_path` is cleared and `purged_at` set. No rows are removed. |
| Delete an evidence row | Refused while submissions refer to it |
| Edit or delete an audit event | Refused by trigger. This guards against application bugs, not against someone with access to the database file. |

**Required code change (done):** `save_investigation` used `INSERT OR REPLACE`. With these foreign keys, re-saving an investigation would delete its job and everything derived from it (reproduced, section 9). It is now `INSERT ... ON CONFLICT(id) DO UPDATE`.

---

## 5. Transactions and concurrent jobs

WAL mode, the 30-second busy timeout and `db_session()` stay as they are.

- A job's results, matches, indicators, mappings and final status are written in one transaction.
- Statements that must not race are single statements, so they need no read-then-write.

**Claiming a job** (parameter: start time). The sandbox poller claims dynamic jobs the same way, with `module = 'dynamic'`:

<!-- sql:claim -->
```sql
UPDATE analysis_jobs SET status = 'running', started_at = :now, stage = 'starting'
WHERE id = (SELECT id FROM analysis_jobs
            WHERE status = 'queued' AND module IN ('static', 'network', 'disk')
            ORDER BY created_at, id LIMIT 1)
  AND status = 'queued'
RETURNING id
```

**Recording evidence without duplicates.** A repeat upload returns the existing row, and an upload that brings the file back clears the purge mark:

<!-- sql:evidence_upsert -->
```sql
INSERT INTO evidence_files (id, sha256, size_bytes, stored_path, first_seen_at)
VALUES (:id, :sha256, :size, :path, :now)
ON CONFLICT (sha256) DO UPDATE SET
    stored_path = COALESCE(excluded.stored_path, evidence_files.stored_path),
    purged_at = CASE WHEN excluded.stored_path IS NULL THEN evidence_files.purged_at END,
    purged_by_name = CASE WHEN excluded.stored_path IS NULL THEN evidence_files.purged_by_name END
RETURNING id
```

---

## 6. Migration procedure

Migrations are Python modules in `backend/migrations/`, applied by `init_db()` after its current statements. `PRAGMA user_version` records the level (0 before this migration, 1 after). They can also be run by hand:

```
python -m backend.migrations status|upgrade|downgrade [--database PATH]
```

1. If a migration is pending and the database has data, copy it with SQLite's backup API to `data/backups/investigations-v0-<time>.db`. If the backup fails, stop.
2. `BEGIN IMMEDIATE`, then re-read `user_version` so two starting processes cannot both apply it.
3. Run the schema and back-fill statements one at a time (`executescript` would commit early).
4. Run `PRAGMA foreign_key_check` on each new table (so an old orphan row elsewhere cannot block the upgrade), and compare row counts of the three existing tables with their counts before.
5. Set `user_version = 1` and commit. Any failure rolls back everything and the server does not start. A database with a newer `user_version` than the code knows is refused.

`data/backups/` is in `.gitignore`. Backups are full copies, including password hashes, and are never deleted automatically.

The back-fill below only touches investigations that have no job, so the application also runs it at startup. That picks up investigations written if an older version of the code is run against an upgraded database. The original analysis routes now record these rows themselves; if that ever fails, the next start does it.

---

## 7. Back-fill

Investigations without a valid SHA-256 (recorded when hashing itself failed) stay visible in history but get no evidence rows. Backfilled submissions and jobs reuse the investigation's ID. ATT&CK mappings are derived by application code in Phase 3, not here.

<!-- sql:backfill -->
```sql
CREATE TEMP TABLE backfill_ids AS
SELECT i.id FROM investigations i
WHERE length(i.sha256) = 64 AND i.sha256 NOT GLOB '*[^0-9A-Fa-f]*'
  AND NOT EXISTS (SELECT 1 FROM analysis_jobs j WHERE j.investigation_id = i.id);

INSERT OR IGNORE INTO evidence_files (id, sha256, sha1, md5, size_bytes, first_seen_at)
SELECT lower(hex(randomblob(16))), lower(i.sha256), MAX(i.sha1), MAX(i.md5),
       COALESCE(MAX(i.file_size), 0), replace(MIN(i.created_at), '+00:00', 'Z')
FROM investigations i JOIN backfill_ids b ON b.id = i.id
GROUP BY lower(i.sha256);

INSERT OR IGNORE INTO evidence_submissions
    (id, evidence_id, original_name, kind, submitted_by, submitted_by_name, submitted_at)
SELECT i.id, e.id, i.filename, 'file', u.id, i.submitted_by, replace(i.created_at, '+00:00', 'Z')
FROM investigations i
JOIN backfill_ids b     ON b.id = i.id
JOIN evidence_files e   ON e.sha256 = lower(i.sha256)
LEFT JOIN users u       ON u.username = i.submitted_by;

INSERT OR IGNORE INTO analysis_jobs
    (id, submission_id, module, status, requested_by, requested_by_name,
     error_message, created_at, started_at, finished_at, investigation_id)
SELECT i.id, s.id, 'static',
       CASE i.status WHEN 'success' THEN 'success' WHEN 'partial' THEN 'partial' ELSE 'failed' END,
       s.submitted_by, s.submitted_by_name, i.error_message,
       s.submitted_at, s.submitted_at, s.submitted_at, i.id
FROM investigations i
JOIN backfill_ids b          ON b.id = i.id
JOIN evidence_submissions s  ON s.id = i.id;

INSERT OR IGNORE INTO yara_matches (job_id, rule, namespace, severity, category, description, target)
SELECT i.id,
       json_extract(m.value, '$.rule'), json_extract(m.value, '$.namespace'),
       json_extract(m.value, '$.severity'), json_extract(m.value, '$.category'),
       json_extract(m.value, '$.description'), COALESCE(json_extract(m.value, '$.target'), 'file')
FROM investigations i
JOIN backfill_ids b ON b.id = i.id,
     json_each(CASE WHEN json_valid(i.report_json) THEN i.report_json ELSE '{}' END, '$.yara.matches') m
WHERE m.type = 'object';

CREATE TEMP TABLE backfill_iocs AS
WITH blocks (job_id, created_at, iocs) AS (
    -- indicators of the file itself
    SELECT i.id, i.created_at,
           CASE WHEN json_valid(i.report_json) THEN
                CASE WHEN json_type(i.report_json, '$.strings.iocs') = 'object'
                     THEN json_extract(i.report_json, '$.strings.iocs') ELSE '{}' END
           ELSE '{}' END
    FROM investigations i
    JOIN backfill_ids b ON b.id = i.id
    UNION ALL
    -- indicators found inside APK members (manifest, DEX)
    SELECT i.id, i.created_at,
           CASE WHEN m.type = 'object' THEN
                CASE WHEN json_type(m.value, '$.iocs') = 'object'
                     THEN json_extract(m.value, '$.iocs') ELSE '{}' END
           ELSE '{}' END
    FROM investigations i
    JOIN backfill_ids b ON b.id = i.id,
         json_each(CASE WHEN json_valid(i.report_json) THEN i.report_json ELSE '{}' END,
                   '$.strings.apk_members') m
)
SELECT t.job_id,
       CASE k.key WHEN 'urls' THEN 'url' WHEN 'ipv4' THEN 'ipv4' WHEN 'domains' THEN 'domain'
                  WHEN 'emails' THEN 'email' WHEN 'windows_paths' THEN 'windows_path'
                  WHEN 'unix_paths' THEN 'unix_path' WHEN 'registry_keys' THEN 'registry_key' END AS type,
       CASE WHEN k.key = 'domains' THEN lower(rtrim(json_extract(x.value, '$.value'), '.'))
            ELSE json_extract(x.value, '$.value') END AS value,
       replace(t.created_at, '+00:00', 'Z') AS seen_at
FROM blocks t,
     json_each(t.iocs) k,
     json_each(CASE WHEN k.type = 'array' THEN k.value ELSE '[]' END) x
WHERE x.type = 'object';

INSERT OR IGNORE INTO iocs (type, value, first_seen_at)
SELECT type, value, MIN(seen_at) FROM backfill_iocs
WHERE type IS NOT NULL AND value <> ''
GROUP BY type, value;

INSERT OR IGNORE INTO ioc_sightings (ioc_id, job_id, severity, context)
SELECT c.id, t.job_id, 'info', 'static strings'
FROM backfill_iocs t
JOIN iocs c ON c.type = t.type AND c.value = t.value;

DROP TABLE temp.backfill_iocs;
DROP TABLE temp.backfill_ids;
```

---

## 8. Rollback

<!-- sql:rollback -->
```sql
DROP VIEW job_outcomes;
DROP TRIGGER trg_ioc_orphan;
DROP TRIGGER trg_audit_no_update;
DROP TRIGGER trg_audit_no_delete;
DROP TABLE audit_events;
DROP TABLE reports;
DROP TABLE mitre_mappings;
DROP TABLE yara_matches;
DROP TABLE ioc_sightings;
DROP TABLE iocs;
DROP TABLE disk_entries;
DROP TABLE analysis_results;
DROP TABLE analysis_jobs;
DROP TABLE evidence_submissions;
DROP TABLE evidence_files;
DROP TABLE cases;
PRAGMA user_version = 0;
```

Run with `python -m backend.migrations downgrade` while the server is stopped; it uses the same backup-then-transaction procedure. Then start the older application code: the current code would upgrade the database again.

**What rollback loses:** everything held only in the new tables, namely cases, non-static results, reports and audit events. Investigations (including those created through jobs), strings and users are kept. Files under `data/evidence/` stay on disk with nothing referring to them. The backup taken before rolling back holds the removed data.

---

## 9. Verification

Run on 2026-12-08 with SQLite 3.49.1 and Python 3.12. The local database was only ever opened read-only; every check ran on copies or temporary files.

**The SQL in this document** (29 of 29 scripted checks):

| Check | Result |
| :--- | :--- |
| Upgrade and back-fill | 188 investigations → 8 evidence files, 188 submissions, 188 jobs, 85 YARA matches, 19 indicators, 77 sightings; matches an independent calculation |
| Existing `users`, `investigations`, `investigation_strings` | Content identical before and after upgrade, and after rollback |
| `integrity_check`, `foreign_key_check` | Clean |
| Repeated and catch-up back-fill | No duplicates; a later investigation is picked up; one without a hash is skipped |
| Deletion rules, constraints, audit triggers, evidence upsert | As described |
| `INSERT OR REPLACE` against the new keys | Deletes the job; the upsert keeps it |
| 8 threads claiming 60 jobs | Each claimed exactly once, no lock errors |
| Statement failure inside the migration | Everything rolled back, `user_version` still 0 |
| Rollback, then upgrade again | Original schema restored, then upgraded with the same counts |

**The migration code:**

| Check | Result |
| :--- | :--- |
| `tests_phase4_migrations.py` | 33 tests pass |
| Tests that predate the migration | 80 pytest tests and 12 backend checkpoints pass |
| Real server started on a copy of the local database | Upgraded after writing a backup; the three existing tables unchanged; all 188 old investigations and their strings load over HTTP; a new sample analysis works |
| Restart, delete, command line | No second backup; the new analysis is linked once; deleting it removes its job and matches; `downgrade` and `upgrade` leave existing tables unchanged |

Writing the tests found one fault in the proposed back-fill: a stored report whose indicator list was not an array stopped the whole upgrade (`malformed JSON`). Section 7 now skips such values.

Writing the Phase 3 code found a second one: indicators found inside APK members were not back-filled. Section 7 now includes them.

**Not covered yet:** the migration has not run on your real database itself (only on copies) or on macOS. It has run on Linux in the test suite. The diagram above has not been rendered here.

---

## 10. Choices to check

1. **Your existing database upgrades automatically** the first time the new code starts against it, after taking a backup.
2. Existing investigations are back-filled without a case. Cases start empty.
3. Cases have a title and description only, with no open/closed status.
4. Audit events cannot be edited or deleted by the application, so they grow indefinitely.
