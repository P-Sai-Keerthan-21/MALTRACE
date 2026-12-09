"""
Phase 4 database migration tests (docs/UNIFIED_DATABASE_SCHEMA.md).

Every test works on its own temporary database; none of them touches data/investigations.db.
"""
import json
import sqlite3
import threading

import pytest

# The schema as it existed before any versioned migration (user_version 0).
LEGACY_SCHEMA = """
CREATE TABLE investigations (
    id TEXT PRIMARY KEY, filename TEXT NOT NULL, sha256 TEXT NOT NULL, sha1 TEXT, md5 TEXT,
    file_size INTEGER, file_type TEXT, verdict TEXT, highest_severity TEXT,
    yara_match_count INTEGER DEFAULT 0, iocs_count INTEGER DEFAULT 0, status TEXT, duration_ms REAL,
    created_at TEXT NOT NULL, report_json TEXT NOT NULL,
    submitted_by TEXT, quarantine_path TEXT, error_message TEXT
);
CREATE TABLE users (
    id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('analyst', 'admin')), is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE investigation_strings (
    id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id TEXT NOT NULL, offset INTEGER,
    encoding TEXT NOT NULL, value TEXT NOT NULL,
    FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
);
"""

NEW_TABLES = {
    "cases", "evidence_files", "evidence_submissions", "analysis_jobs", "analysis_results", "disk_entries",
    "iocs", "ioc_sightings", "yara_matches", "mitre_mappings", "reports", "audit_events",
}
SHA_A, SHA_B = "a" * 64, "b" * 64
NOW = "2026-12-08T10:00:00Z"

REPORT = {
    "yara": {"matches": [
        {"rule": "PE_UPX_Packed", "namespace": "default", "severity": "low", "category": "packer",
         "description": "UPX", "target": "file"},
    ]},
    "strings": {"iocs": {
        "domains": [{"value": "Evil.Example.", "offset": 1, "encoding": "ASCII"},
                    {"value": "evil.example", "offset": 9, "encoding": "UTF-16LE"}],
        "urls": [{"value": "http://evil.example/A", "offset": 3, "encoding": "ASCII"}],
    }},
}


@pytest.fixture
def mig():
    from backend import migrations
    return migrations


def connect(path):
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def query(path, sql, *args):
    conn = connect(path)
    try:
        return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def run(path, sql, *args):
    query(path, sql, *args)


def count(path, table):
    return query(path, f"SELECT COUNT(*) FROM {table}")[0][0]


def tables(path):
    return {r[0] for r in query(path, "SELECT name FROM sqlite_master WHERE type='table'")}


def add_investigation(path, inv_id, sha256=SHA_A, report=REPORT, status="success", user="analyst"):
    run(path,
        "INSERT INTO investigations (id, filename, sha256, file_size, status, verdict, created_at, "
        "report_json, submitted_by) VALUES (?,?,?,?,?,?,?,?,?)",
        inv_id, f"{inv_id}.bin", sha256, 10, status, "suspicious", "2026-11-20T08:00:00.5+00:00",
        report if isinstance(report, str) else json.dumps(report), user)


def existing_rows(path):
    return [query(path, f"SELECT * FROM {t} ORDER BY 1") for t in ("users", "investigations", "investigation_strings")]


def schema(path):
    return query(path, "SELECT type, name, sql FROM sqlite_master ORDER BY name")


@pytest.fixture
def empty_db(tmp_path):
    path = tmp_path / "investigations.db"
    conn = sqlite3.connect(path)
    conn.executescript(LEGACY_SCHEMA)
    conn.close()
    return path


@pytest.fixture
def legacy_db(empty_db):
    run(empty_db, "INSERT INTO users VALUES ('usr_1','analyst','scrypt$x','analyst',1,?)", NOW)
    add_investigation(empty_db, "inv1")
    add_investigation(empty_db, "inv2")
    add_investigation(empty_db, "inv3", sha256=SHA_B, report={})
    run(empty_db, "INSERT INTO investigation_strings (investigation_id, offset, encoding, value) "
                  "VALUES ('inv1', 0, 'ASCII', 'hello')")
    return empty_db


# --- upgrade ---

def test_upgrade_creates_unified_tables_and_sets_version(mig, legacy_db):
    result = mig.upgrade(legacy_db)

    assert (result.from_version, result.to_version) == (0, 1)
    assert NEW_TABLES <= tables(legacy_db)
    assert mig.current_version(legacy_db) == 1


def test_upgrade_leaves_existing_rows_unchanged(mig, legacy_db):
    before = existing_rows(legacy_db)

    mig.upgrade(legacy_db)

    assert existing_rows(legacy_db) == before


def test_upgrade_backfills_evidence_submissions_and_jobs(mig, legacy_db):
    mig.upgrade(legacy_db)

    assert count(legacy_db, "evidence_files") == 2          # two distinct hashes
    assert count(legacy_db, "evidence_submissions") == 3    # three uploads
    rows = query(legacy_db, "SELECT j.investigation_id, j.module, j.status, j.requested_by, s.case_id, s.submitted_at "
                            "FROM analysis_jobs j JOIN evidence_submissions s ON s.id=j.submission_id ORDER BY 1")
    assert rows[0] == ("inv1", "static", "success", "usr_1", None, "2026-11-20T08:00:00.5Z")
    assert [r[0] for r in rows] == ["inv1", "inv2", "inv3"]


def test_upgrade_backfills_yara_matches_and_normalised_indicators(mig, legacy_db):
    mig.upgrade(legacy_db)

    assert query(legacy_db, "SELECT type, value FROM iocs ORDER BY type") == [
        ("domain", "evil.example"), ("url", "http://evil.example/A")]
    assert count(legacy_db, "ioc_sightings") == 4           # two indicators in each of two reports
    assert query(legacy_db, "SELECT job_id, rule, severity FROM yara_matches ORDER BY job_id") == [
        ("inv1", "PE_UPX_Packed", "low"), ("inv2", "PE_UPX_Packed", "low")]


def test_upgrade_backfills_indicators_found_inside_apk_members(mig, empty_db):
    add_investigation(empty_db, "apk", report={"strings": {
        "iocs": {"urls": [{"value": "http://evil.example/A"}]},
        "apk_members": {
            "classes.dex": {"iocs": {"ipv4": [{"value": "203.0.113.7"}],
                                     "urls": [{"value": "http://evil.example/A"}]}},
            "AndroidManifest.xml": {"error": "total read budget exhausted"},
            "odd.dex": "not an object",
        },
    }})

    mig.upgrade(empty_db)

    assert query(empty_db, "SELECT type, value FROM iocs ORDER BY type") == [
        ("ipv4", "203.0.113.7"), ("url", "http://evil.example/A")]
    assert count(empty_db, "ioc_sightings") == 2            # the repeated URL is one sighting


def test_investigation_without_a_valid_hash_gets_no_evidence(mig, empty_db):
    add_investigation(empty_db, "nohash", sha256="N/A", status="error", report={})

    mig.upgrade(empty_db)

    assert count(empty_db, "investigations") == 1
    assert count(empty_db, "evidence_files") == 0
    assert count(empty_db, "analysis_jobs") == 0


@pytest.mark.parametrize("report", [
    "not json at all",
    {"strings": {"iocs": "oops"}},
    {"strings": {"iocs": {"urls": "http://not-a-list"}}},
    {"strings": {"iocs": {"urls": ["bare string", {"offset": 1}]}}, "yara": {"matches": "none"}},
    {"strings": {"iocs": ["a", "b"]}, "yara": {"matches": [{"severity": "high"}]}},
    ["a", "list"],
])
def test_unexpected_report_shapes_do_not_block_the_upgrade(mig, empty_db, report):
    add_investigation(empty_db, "odd", report=report)

    mig.upgrade(empty_db)

    assert count(empty_db, "analysis_jobs") == 1
    assert count(empty_db, "iocs") == 0
    assert count(empty_db, "yara_matches") == 0


# --- safety of the upgrade itself ---

def test_upgrade_backs_up_a_database_that_has_data(mig, legacy_db):
    before = existing_rows(legacy_db)

    result = mig.upgrade(legacy_db)

    assert result.backup.parent == legacy_db.parent / "backups"
    assert mig.current_version(result.backup) == 0
    assert existing_rows(result.backup) == before


def test_upgrade_of_an_empty_database_makes_no_backup(mig, empty_db):
    result = mig.upgrade(empty_db)

    assert result.backup is None
    assert not (empty_db.parent / "backups").exists()


def test_second_upgrade_does_nothing(mig, legacy_db):
    mig.upgrade(legacy_db)

    result = mig.upgrade(legacy_db)

    assert (result.from_version, result.to_version, result.backup) == (1, 1, None)
    assert count(legacy_db, "analysis_jobs") == 3


def test_failed_upgrade_changes_nothing(mig, legacy_db):
    run(legacy_db, "CREATE TABLE reports (something TEXT)")   # collides part-way through the schema
    before_schema, before_rows = schema(legacy_db), existing_rows(legacy_db)

    with pytest.raises(mig.MigrationError):
        mig.upgrade(legacy_db)

    assert schema(legacy_db) == before_schema
    assert existing_rows(legacy_db) == before_rows
    assert mig.current_version(legacy_db) == 0


def test_upgrade_stops_when_the_backup_cannot_be_written(mig, legacy_db):
    blocker = legacy_db.parent / "not-a-folder"
    blocker.write_text("x")

    with pytest.raises(mig.MigrationError):
        mig.upgrade(legacy_db, backup_dir=blocker)

    assert mig.current_version(legacy_db) == 0
    assert "cases" not in tables(legacy_db)


def test_database_from_a_newer_application_is_refused(mig, legacy_db):
    run(legacy_db, "PRAGMA user_version = 99")

    with pytest.raises(mig.MigrationError):
        mig.upgrade(legacy_db)


def test_simultaneous_upgrades_apply_once(mig, legacy_db):
    results, errors = [], []

    def attempt():
        try:
            results.append(mig.upgrade(legacy_db))
        except Exception as exc:  # collected for the assertion
            errors.append(exc)

    threads = [threading.Thread(target=attempt) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert sum(r.from_version == 0 for r in results) == 1
    assert count(legacy_db, "analysis_jobs") == 3


# --- catch-up ---

def test_catch_up_links_investigations_saved_after_the_upgrade(mig, legacy_db):
    mig.upgrade(legacy_db)
    add_investigation(legacy_db, "late")

    assert mig.catch_up(legacy_db) == 1
    assert mig.catch_up(legacy_db) == 0
    assert count(legacy_db, "analysis_jobs") == 4
    assert count(legacy_db, "evidence_files") == 2


def test_catch_up_before_the_upgrade_does_nothing(mig, legacy_db):
    assert mig.catch_up(legacy_db) == 0
    assert "analysis_jobs" not in tables(legacy_db)


# --- rollback ---

def test_downgrade_restores_the_original_schema_and_keeps_data(mig, legacy_db):
    before_schema, before_rows = schema(legacy_db), existing_rows(legacy_db)
    mig.upgrade(legacy_db)
    run(legacy_db, "INSERT INTO cases (id, title, created_at) VALUES ('c1', 'kept in backup', ?)", NOW)

    result = mig.downgrade(legacy_db)

    assert (result.from_version, result.to_version) == (1, 0)
    assert schema(legacy_db) == before_schema
    assert existing_rows(legacy_db) == before_rows
    assert query(result.backup, "SELECT title FROM cases") == [("kept in backup",)]


def test_upgrade_works_again_after_a_downgrade(mig, legacy_db):
    mig.upgrade(legacy_db)
    mig.downgrade(legacy_db)

    mig.upgrade(legacy_db)

    assert count(legacy_db, "analysis_jobs") == 3


def test_downgrade_of_an_unmigrated_database_does_nothing(mig, legacy_db):
    result = mig.downgrade(legacy_db)

    assert (result.from_version, result.to_version, result.backup) == (0, 0, None)


# --- integrity rules of the new schema ---

def test_deleting_an_investigation_removes_what_was_derived_from_it(mig, legacy_db):
    mig.upgrade(legacy_db)

    run(legacy_db, "DELETE FROM investigations WHERE id IN ('inv1','inv2')")

    assert query(legacy_db, "SELECT investigation_id FROM analysis_jobs") == [("inv3",)]
    assert count(legacy_db, "yara_matches") == 0
    assert count(legacy_db, "iocs") == 0                    # no sighting left anywhere
    assert count(legacy_db, "evidence_submissions") == 3    # custody history stays


def test_only_one_active_job_per_submission_and_module(mig, legacy_db):
    mig.upgrade(legacy_db)
    insert = ("INSERT INTO analysis_jobs (id, submission_id, module, status, created_at) "
              "VALUES (?, 'inv1', 'network', 'queued', ?)")
    run(legacy_db, insert, "j1", NOW)

    with pytest.raises(sqlite3.IntegrityError):
        run(legacy_db, insert, "j2", NOW)


@pytest.mark.parametrize("statement", ["UPDATE audit_events SET action='x'", "DELETE FROM audit_events"])
def test_audit_events_are_append_only(mig, legacy_db, statement):
    mig.upgrade(legacy_db)
    run(legacy_db, "INSERT INTO audit_events (occurred_at, action, outcome) VALUES (?, 'login', 'success')", NOW)

    with pytest.raises(sqlite3.IntegrityError):
        run(legacy_db, statement)


# --- command line ---

def test_command_line_upgrades_reports_status_and_downgrades(mig, legacy_db, capsys):
    from backend.migrations.__main__ import main

    assert main(["upgrade", "--database", str(legacy_db)]) == 0
    assert main(["status", "--database", str(legacy_db)]) == 0
    assert "version 1" in capsys.readouterr().out
    assert main(["downgrade", "--database", str(legacy_db)]) == 0
    assert mig.current_version(legacy_db) == 0


def test_command_line_refuses_a_missing_database(mig, tmp_path):
    from backend.migrations.__main__ import main

    assert main(["upgrade", "--database", str(tmp_path / "typo.db")]) == 1
    assert not (tmp_path / "typo.db").exists()


# --- application wiring ---

@pytest.fixture
def app_db(tmp_path, monkeypatch):
    from backend import database
    path = tmp_path / "investigations.db"
    monkeypatch.setattr(database, "DATABASE_PATH", path)
    return path


def make_record(inv_id, verdict="no_detections"):
    return {"id": inv_id, "filename": "x.bin", "sha256": SHA_A, "status": "success", "verdict": verdict,
            "created_at": NOW, "report": dict(REPORT)}


def test_init_db_brings_a_new_install_to_the_latest_version(mig, app_db):
    from backend.database import init_db

    init_db()
    init_db()

    assert mig.current_version(app_db) == 1
    assert NEW_TABLES <= tables(app_db)


def test_init_db_links_investigations_that_have_no_job(mig, app_db):
    from backend.database import init_db, save_investigation

    init_db()
    save_investigation(make_record("saved1"))
    init_db()

    assert query(app_db, "SELECT investigation_id FROM analysis_jobs") == [("saved1",)]


def test_saving_an_investigation_again_keeps_its_job_and_matches(mig, app_db):
    from backend.database import init_db, save_investigation

    init_db()
    save_investigation(make_record("again"))
    mig.catch_up(app_db)

    save_investigation(make_record("again", verdict="suspicious"))

    assert query(app_db, "SELECT verdict FROM investigations") == [("suspicious",)]
    assert count(app_db, "analysis_jobs") == 1
    assert count(app_db, "yara_matches") == 1
