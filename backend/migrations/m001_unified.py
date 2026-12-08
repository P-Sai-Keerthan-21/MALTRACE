"""Migration 1: the unified schema.

The SQL is specified and explained in docs/UNIFIED_DATABASE_SCHEMA.md (sections 3, 7 and 8).
"""

VERSION = 1

NEW_TABLES = (
    "cases",
    "evidence_files",
    "evidence_submissions",
    "analysis_jobs",
    "analysis_results",
    "disk_entries",
    "iocs",
    "ioc_sightings",
    "yara_matches",
    "mitre_mappings",
    "reports",
    "audit_events",
)

UPGRADE = """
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
"""

BACKFILL = """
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
"""

DOWNGRADE = """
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
"""
