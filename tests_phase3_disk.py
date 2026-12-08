"""Disk image analysis through the platform. Every image is generated here and holds only inert data.

Tests that need The Sleuth Kit are skipped where pytsk3 cannot be loaded (for example Windows with
application control). The job, storage and API tests run everywhere.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest

from backend import analyzers, config, errors, jobs
from backend.analyzers import disk as disk_module
from backend.analyzers import result as module_result
from backend.analyzers.disk import DiskAnalyzer
from backend.config import settings
from static_analysis_engine.tests import disk_image_factory as factory
from tests_phase3_api import api  # noqa: F401 - a fixture
from tests_phase3_core import _only_job, platform  # noqa: F401 - platform is a fixture

try:
    import pytsk3  # noqa: F401
    HAS_TSK = True
except ImportError:
    HAS_TSK = False
needs_tsk = pytest.mark.skipif(not HAS_TSK, reason="pytsk3 cannot be loaded here")

BLANK_IMAGE = b"\x00" * 1024


# ------------------------------------------------------------------ availability

def test_module_says_it_is_unavailable_when_the_sleuth_kit_cannot_load(monkeypatch):
    monkeypatch.setitem(sys.modules, "pytsk3", None)      # makes the import fail

    available, reason = DiskAnalyzer().availability()

    assert available is False and "pytsk3" in reason


@needs_tsk
def test_module_is_available_with_the_sleuth_kit():
    assert analyzers.availability("disk") == (True, "")


# ------------------------------------------------------- jobs, storage and API

@pytest.fixture
def fake_disk(monkeypatch):
    monkeypatch.setitem(analyzers.REGISTRY, "disk", "tests_phase3_fakes:DiskListing")


def test_file_listing_goes_to_its_own_table(platform, fake_disk):
    platform.ingest(BLANK_IMAGE, "disk.dd")

    jobs.run_pending()

    job = _only_job(platform)
    assert (job["status"], job["error"]) == ("success", None)
    assert platform.query(
        "SELECT path, entry_type, size_bytes, deleted, severity FROM disk_entries ORDER BY id"
    ) == [("/a.txt", "file", 5, 0, None), ("/gone.exe", "file", 9, 1, "medium")]
    assert "entries" not in jobs.get_result(job["id"])["details"]


def test_disk_jobs_get_the_configured_limits(platform, fake_disk, monkeypatch):
    monkeypatch.setattr(settings, "MAX_DISK_IMAGE_SIZE_BYTES", 5000)
    monkeypatch.setattr(settings, "DISK_TIMEOUT_SECONDS", 100)
    platform.ingest(BLANK_IMAGE, "disk.dd")

    jobs.run_pending()

    options = jobs.get_result(_only_job(platform)["id"])["details"]["options"]
    assert options == {"max_image_size_bytes": 5000, "time_budget_seconds": 80.0}


def test_image_over_the_limit_cannot_be_queued(platform, fake_disk, monkeypatch):
    uploaded = platform.ingest(BLANK_IMAGE, "disk.dd")
    jobs.run_pending()
    monkeypatch.setattr(settings, "MAX_DISK_IMAGE_SIZE_BYTES", 100)

    with pytest.raises(errors.TooLarge):
        jobs.request_job(uploaded["submission_id"], "disk", platform.analyst)


def test_file_listing_is_served_in_pages(api, fake_disk):
    (job,) = api.upload(BLANK_IMAGE, "disk.dd").json()["jobs"]
    url = f"/api/jobs/{job['id']}/disk-entries"
    assert api.get(url).status_code == 409

    jobs.run_pending()

    body = api.get(url + "?limit=1&offset=1").json()
    assert (body["total"], body["limit"], body["offset"]) == (2, 1, 1)
    assert body["items"] == [{
        "partition_index": 0, "path": "/gone.exe", "inode": 5, "type": "file", "size": 9, "deleted": True,
        "sha256": "ab" * 32, "severity": "medium", "details": {},
    }]
    assert api.get(url + "?limit=201").status_code == 400


def test_only_disk_jobs_have_a_file_listing(api):
    (job,) = api.upload().json()["jobs"]
    jobs.run_pending()

    assert api.get(f"/api/jobs/{job['id']}/disk-entries").status_code == 404
    assert api.get("/api/jobs/unknown/disk-entries").status_code == 404


# ---------------------------------------------------------------- real analysis

@pytest.fixture(scope="module")
def images(tmp_path_factory):
    return factory.build_all(tmp_path_factory.mktemp("images"))


def analyze(tmp_path, image, name="disk.dd", **options):
    """Analyse a copy named the way the evidence store names files."""
    stored = tmp_path / ("ab" * 32 + ".quarantine")
    shutil.copyfile(image, stored)
    result = DiskAnalyzer().run(stored, name, options)
    module_result.validate(result, "disk")                 # whatever the input, the shape holds
    text = json.dumps(result)
    for private in (str(tmp_path), os.path.join(tempfile.gettempdir(), "disk-"), stored.name):
        assert json.dumps(private)[1:-1] not in text       # no server paths or storage names
    return result


def entry(result, path):
    (found,) = [e for e in result["details"]["entries"] if e["path"] == path and e["type"] == "file"]
    return found


@needs_tsk
def test_stored_evidence_is_analysed_under_its_declared_name(tmp_path, images):
    result = analyze(tmp_path, images["clean"], "holiday.dd")

    assert (result["status"], result["verdict"], result["highest_severity"]) == ("success", "no_detections", None)
    assert result["findings"] == [] and result["yara_matches"] == []
    assert result["details"]["image"]["name"] == "holiday.dd"
    assert result["details"]["image"]["integrity"]["unchanged"] is True
    assert entry(result, "/DOCS/MEMO.TXT")["sha256"]
    assert result["details"]["entry_count"] == len(result["details"]["entries"])
    assert result["details"]["limitations"]


@needs_tsk
def test_suspicious_image_produces_findings_matches_and_indicators(tmp_path, images):
    result = analyze(tmp_path, images["suspicious"])

    assert result["verdict"] == "likely_malicious" and result["highest_severity"] in ("medium", "high", "critical")
    findings = {f["key"]: f for f in result["findings"]}
    assert {"disk.yara_match", "disk.extension_mismatch"} <= set(findings)
    mismatched = [item["path"] for item in findings["disk.extension_mismatch"]["context"]["files"]]
    assert any(path.endswith(":/TOOLS/INVOICE.PDF") for path in mismatched)
    assert any(m["target"].endswith(":/TOOLS/NOTES.TXT") and m["rule"] for m in result["yara_matches"])
    values = {(i["type"], i["value"]) for i in result["indicators"]}
    assert {("url", "http://example.com/gate.php"), ("ipv4", "203.0.113.45")} <= values
    assert len(values) == len(result["indicators"])        # identical files give one indicator
    disguised = entry(result, "/TOOLS/INVOICE.PDF")
    assert disguised["severity"] and ("sha256", disguised["sha256"]) in values
    deleted = [e for e in result["details"]["entries"] if e["deleted"] and e["path"].endswith("LD.EXE")]
    assert deleted and deleted[0]["sha256"] is None
    assert any(f["path"] == "/TOOLS/INVOICE.PDF" for f in result["details"]["suspicious_files"])


@needs_tsk
def test_files_left_out_by_a_limit_make_the_result_partial(tmp_path, images):
    result = analyze(tmp_path, images["suspicious"], max_file_size_bytes=100_000)

    assert result["status"] == "partial"
    assert any("not analysed" in w for w in result["warnings"])
    assert entry(result, "/BIG.BIN")["sha256"] is None


@needs_tsk
def test_an_incomplete_listing_makes_the_result_partial(tmp_path, images):
    result = analyze(tmp_path, images["suspicious"], max_entries_enumerated=3)

    assert result["status"] == "partial" and any("incomplete" in w for w in result["warnings"])


@needs_tsk
def test_time_budget_is_honoured(tmp_path, images):
    result = analyze(tmp_path, images["suspicious"], time_budget_seconds=0)

    assert result["status"] != "success" and any("time budget" in w for w in result["warnings"])


@needs_tsk
@pytest.mark.parametrize("key, name, expected", [
    ("not_a_disk", "disk.dd", "filesystem"),
    ("vmdk", "disk.dd", "VMDK"),
    ("clean", "notes.txt", ".txt"),
])
def test_unusable_input_is_an_error_result(tmp_path, images, key, name, expected):
    result = analyze(tmp_path, images[key], name)

    assert (result["status"], result["verdict"]) == ("error", "not_assessed")
    assert any(expected in message for message in result["errors"])


@needs_tsk
def test_an_oversized_result_is_trimmed(tmp_path, images, monkeypatch):
    monkeypatch.setattr(disk_module, "MAX_RESULT_BYTES", 12000)

    result = analyze(tmp_path, images["suspicious"])

    assert len(json.dumps(result)) <= 12000
    assert result["status"] == "partial" and any("too large" in w for w in result["warnings"])
    assert result["details"]["entry_count"] == len(result["details"]["entries"])


@needs_tsk
@pytest.mark.skipif(not shutil.which("mke2fs"), reason="mke2fs builds the ext4 image")
def test_deceptive_characters_in_file_names_are_shown_escaped(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "invoice‮gpj.exe").write_text("harmless text")      # right-to-left override
    image = tmp_path / "names.img"
    subprocess.run([shutil.which("mke2fs"), "-q", "-F", "-t", "ext4", "-d", str(source), str(image), "4M"],
                   check=True, capture_output=True)

    result = analyze(tmp_path, image, "names.img")

    assert "‮" not in json.dumps(result, ensure_ascii=False)
    assert entry(result, "/invoice\\u202egpj.exe")["sha256"]


@needs_tsk
def test_uploaded_image_is_analysed_by_a_worker_process(platform, images):
    data = images["suspicious"].read_bytes()
    platform.ingest(data, "case.dd")

    jobs.run_pending()

    job = _only_job(platform)
    assert (job["module"], job["status"], job["error"]) == ("disk", "success", None)
    assert platform.query("SELECT COUNT(*) FROM disk_entries WHERE job_id = ?", job["id"])[0][0] > 10
    assert ("http://example.com/gate.php",) in platform.query("SELECT value FROM iocs WHERE type = 'url'")
    assert platform.query("SELECT COUNT(*) FROM yara_matches WHERE target LIKE '%/TOOLS/NOTES.TXT'")[0][0] >= 1
    assert not (config.WORK_DIR / "jobs" / job["id"]).exists()          # extracted files are gone
    (stored,) = platform.stored_files()
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == hashlib.sha256(data).hexdigest()
