"""Disk image forensics tests. Every image is built by tests/disk_image_factory.py; nothing is mocked
except where a test deliberately simulates a missing dependency or a hostile filename."""
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

# Skip when pytsk3 is missing, and also when it is installed but cannot load (for example
# when Windows Smart App Control blocks its native library). importorskip skips only the first.
try:
    import pytsk3  # noqa: F401
except ImportError as exc:
    pytest.skip(f"pytsk3 is required for disk forensics tests ({type(exc).__name__})", allow_module_level=True)

from analyzer.disk import DiskAnalysisConfig, analyze_disk_image  # noqa: E402
from analyzer.disk import tsk_reader  # noqa: E402
from analyzer.disk.extractor import Extractor, safe_local_name  # noqa: E402
from tests.disk_image_factory import MARKER, build_all, build_pe  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REQUIRED_KEYS = {"schema_version", "module", "module_version", "analysis_id", "status", "analyzed_at_utc",
                 "analysis_duration_ms", "stage_timings_ms", "image", "hashes", "partition_table", "partitions",
                 "files", "files_truncated", "suspicious_files", "iocs", "extraction", "statistics", "summary",
                 "errors", "warnings"}


@pytest.fixture(scope="session")
def disks(tmp_path_factory):
    return build_all(tmp_path_factory.mktemp("disks"))


@pytest.fixture
def cfg(tmp_path):
    return DiskAnalysisConfig(extraction_root=tmp_path / "extracted")


def by_path(result, path, partition=None):
    for rec in result["files"]:
        if rec["path"] == path and (partition is None or rec["partition"] == partition):
            return rec
    raise AssertionError(f"{path} not listed")


# ------------------------------------------------------------- validation
def test_rejects_bad_inputs(tmp_path, cfg):
    txt = tmp_path / "a.txt"
    txt.write_bytes(b"x" * 2048)
    tiny = tmp_path / "tiny.dd"
    tiny.write_bytes(b"x" * 10)
    for bad in (None, 123, "", tmp_path / "missing.dd", tmp_path, txt, tiny):
        r = analyze_disk_image(bad, cfg)
        assert r["status"] == "error" and r["errors"][0]["stage"] == "validation"
        assert r["hashes"] is None
        json.dumps(r)


def test_rejects_non_raw_container(disks, cfg):
    r = analyze_disk_image(disks["vmdk"], cfg)
    assert r["status"] == "error" and "VMDK" in r["errors"][0]["message"]


def test_rejects_symlink(disks, tmp_path, cfg):
    link = tmp_path / "link.dd"
    try:
        link.symlink_to(disks["clean"])
    except OSError:
        pytest.skip("symlinks not permitted here")
    assert analyze_disk_image(link, cfg)["errors"][0]["error_type"] == "DiskImageError"


def test_oversized_image_rejected(disks, tmp_path):
    r = analyze_disk_image(disks["clean"], DiskAnalysisConfig(max_image_size_bytes=1000, extraction_root=tmp_path))
    assert r["errors"][0]["error_type"] == "FileTooLargeError"


def test_image_sha256_matches_hashlib(disks, cfg):
    r = analyze_disk_image(disks["clean"], cfg)
    assert r["hashes"]["sha256"] == hashlib.sha256(disks["clean"].read_bytes()).hexdigest()
    assert r["image"]["integrity"] == {"verified": True, "sha256_before": r["hashes"]["sha256"],
                                       "sha256_after": r["hashes"]["sha256"], "unchanged": True}


# ----------------------------------------------- partitions and filesystems
def test_mbr_two_partitions(disks, cfg):
    r = analyze_disk_image(disks["suspicious"], cfg)
    assert REQUIRED_KEYS <= r.keys() and r["status"] == "success", r["errors"]
    assert r["partition_table"]["type"] == "dos"
    analyzed = [p for p in r["partitions"] if p["status"] == "analyzed"]
    assert [p["filesystem"]["type"] for p in analyzed] == ["fat16", "fat16"]
    assert [p["offset_bytes"] for p in analyzed] == [2048 * 512, (2048 + 8400) * 512]
    assert any(p["status"] == "skipped_unallocated" for p in r["partitions"])
    assert json.loads(json.dumps(r)) == r


def test_gpt_partition(disks, cfg):
    r = analyze_disk_image(disks["gpt"], cfg)
    assert r["status"] == "success", r["errors"]
    assert r["partition_table"]["type"] == "gpt"
    assert r["summary"]["filesystems"] == ["fat16"]


def test_filesystem_without_partition_table(disks, cfg):
    r = analyze_disk_image(disks["superfloppy"], cfg)
    assert r["status"] == "success" and r["partition_table"] is None
    assert r["summary"]["filesystems"] == ["fat16"]
    assert any("No partition table" in w for w in r["warnings"])


@pytest.mark.skipif(shutil.which("mke2fs") is None, reason="mke2fs not installed (ext4 sample not built)")
def test_ext4_image(disks, cfg):
    r = analyze_disk_image(disks["ext4"], cfg)
    assert r["status"] == "success", r["errors"]
    assert r["summary"]["filesystems"] == ["ext4"]
    assert by_path(r, "/link_to_readme")["skip_reason"].startswith("not_a_regular_file")
    assert by_path(r, "/docs/notes.txt")["extraction"]["extracted"]


# ----------------------------------------------------------- enumeration
def test_enumeration_paths_and_types(disks, cfg):
    r = analyze_disk_image(disks["suspicious"], cfg)
    paths = {(f["partition"], f["path"]): f for f in r["files"]}
    for p in ("/README.TXT", "/TOOLS/MALWARE.EXE", "/DEEP/A/B/C/DEEP.TXT", "/DOCS/REPORT.PDF"):
        assert (2, p) in paths and paths[(2, p)]["type"] == "file"
    assert paths[(2, "/DEEP/A/B")]["type"] == "dir"
    assert (3, "/NOTES/TODO.TXT") in paths
    assert paths[(2, "/README.TXT")]["size"] == len(b"Holiday photos and receipts.\n")
    assert paths[(2, "/README.TXT")]["timestamps"]["modified"][:10] in ("2024-01-14", "2024-01-15", "2024-01-16")
    assert r["statistics"]["deleted_entries"] == 1


def test_deleted_file_listed_but_not_extracted_by_default(disks, cfg):
    r = analyze_disk_image(disks["suspicious"], cfg)
    deleted = [f for f in r["files"] if f["deleted"]]
    assert len(deleted) == 1 and deleted[0]["skip_reason"] == "deleted_not_extracted"
    assert deleted[0]["size"] == len(build_pe())
    gone = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(include_deleted=False,
                                                                       extraction_root=cfg.extraction_root))
    assert not any(f["deleted"] for f in gone["files"])


def test_extract_deleted_recovers_exact_content(disks, tmp_path):
    cfg = DiskAnalysisConfig(extract_deleted=True, extraction_root=tmp_path / "x")
    r = analyze_disk_image(disks["suspicious"], cfg)
    rec = next(f for f in r["files"] if f["deleted"])
    assert rec["sha256"] == hashlib.sha256(build_pe()).hexdigest()
    sus = next(s for s in r["suspicious_files"] if s["deleted"])
    assert any(x["type"] == "deleted_executable" for x in sus["reasons"])


def test_enumeration_only_mode(disks, tmp_path):
    root = tmp_path / "none"
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(extract_files=False, extraction_root=root))
    assert r["status"] == "success" and r["statistics"]["files_extracted"] == 0
    assert not root.exists() and r["extraction"]["directory"] is None
    assert by_path(r, "/README.TXT", 2)["skip_reason"] == "extraction_disabled"


# ------------------------------------------------------------ extraction
def test_extraction_is_exact_and_contained(disks, cfg):
    r = analyze_disk_image(disks["suspicious"], cfg)
    root = Path(r["extraction"]["directory"]).resolve()
    assert root.is_dir() and root.parent == cfg.extraction_root.resolve()
    rec = by_path(r, "/TOOLS/MALWARE.EXE", 2)
    local = (root / rec["extraction"]["local_path"]).resolve()
    assert root in local.parents and local.read_bytes() == build_pe()
    assert rec["sha256"] == hashlib.sha256(build_pe()).hexdigest()
    for f in root.rglob("*"):
        if f.is_file() and os.name == "posix":
            assert not (f.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
    assert r["extraction"]["files_extracted"] == sum(1 for f in root.rglob("*") if f.is_file())


def test_cleanup_removes_extracted_files(disks, tmp_path):
    cfg = DiskAnalysisConfig(keep_extracted_files=False, extraction_root=tmp_path / "x")
    r = analyze_disk_image(disks["clean"], cfg)
    assert not Path(r["extraction"]["directory"]).exists() and r["extraction"]["kept"] is False
    extracted = [f for f in r["files"] if f.get("extraction")]
    assert extracted and all(f["extraction"]["local_path"] is None for f in extracted)


def test_size_and_count_limits(disks, tmp_path):
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(max_file_size_bytes=100_000,
                                                                   extraction_root=tmp_path / "a"))
    assert by_path(r, "/BIG.BIN", 2)["skip_reason"].startswith("exceeds_max_file_size")
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(max_files_extracted=2, extraction_root=tmp_path / "b"))
    assert r["statistics"]["files_extracted"] == 2
    assert r["statistics"]["files_skipped_by_reason"]["max_files_extracted_reached"] >= 1
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(max_total_extract_bytes=2000, extraction_root=tmp_path / "c"))
    assert r["statistics"]["bytes_extracted"] <= 2000


def test_hostile_names_cannot_escape(tmp_path):
    for hostile in ("..\\..\\evil.exe", "../../etc/passwd", "C:\\Windows\\x.dll", "CON", "NUL.txt", "a\x00b.exe",
                    "\u202egpj.exe", "x" * 500 + ".exe", "...", "", "/abs/path.sh"):
        name = safe_local_name(7, 99, hostile)
        assert "/" not in name and "\\" not in name and ".." not in name and ":" not in name and "\x00" not in name
        assert len(name) < 100 and not name.upper().split("_")[2:3] == ["CON"]
    assert safe_local_name(1, 2, "evil.exe", neutralize=True).endswith(".quarantine")

    class Stub:  # a file entry whose in-image path is hostile
        path, name, inode, size = "/../../evil.exe", "..\\..\\evil.exe", 5, 4

        class file:
            @staticmethod
            def read_random(offset, length):
                return b"data"[offset:offset + length]

    ex = Extractor(DiskAnalysisConfig(extraction_root=tmp_path / "root"), "abc")
    res = ex.extract(0, Stub)
    assert ex.root in res.path.resolve().parents and res.path.read_bytes() == b"data"
    assert not (tmp_path / "evil.exe").exists()


# --------------------------------------------- reuse of the static engine
def test_per_file_analysis_comes_from_existing_engine(disks, cfg):
    r = analyze_disk_image(disks["suspicious"], cfg)
    mal = by_path(r, "/TOOLS/MALWARE.EXE", 2)["analysis"]
    assert mal["file_type"] == "pe" and mal["verdict"] == "likely_malicious"
    assert len(mal["hashes"]["sha256"]) == 64 and mal["yara_matches"]
    notes = by_path(r, "/TOOLS/NOTES.TXT", 2)["analysis"]
    assert any(i["value"] == "203.0.113.45" for i in notes["iocs"]["ipv4"])
    assert notes["verdict"] == "suspicious"
    assert by_path(r, "/DEEP/A/B/C/DEEP.TXT", 2)["analysis"]["yara_matches"][0]["rule"] == "Static_Engine_Test_Marker"


def test_suspicious_findings_and_reasons(disks, cfg):
    r = analyze_disk_image(disks["suspicious"], cfg)
    sus = {s["path"]: s for s in r["suspicious_files"]}
    assert {"/TOOLS/MALWARE.EXE", "/TOOLS/INVOICE.PDF", "/TOOLS/RUN.EXE", "/TOOLS/NOTES.TXT", "/BIG.BIN"} <= sus.keys()
    assert any(x["type"] == "extension_mismatch" for x in sus["/TOOLS/INVOICE.PDF"]["reasons"])
    assert any(x["type"] == "extension_mismatch" for x in sus["/TOOLS/RUN.EXE"]["reasons"])
    assert any(x["type"] == "high_entropy" for x in sus["/BIG.BIN"]["reasons"])
    assert sus["/BIG.BIN"]["severity"] == "low"
    assert "/README.TXT" not in sus and "/DEEP/A/B/C/DEEP.TXT" not in sus     # info-only: not suspicious
    severities = [s["severity"] for s in r["suspicious_files"]]
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    assert severities == sorted(severities, key=lambda s: -order[s])
    assert r["summary"]["verdict"] == "likely_malicious" and r["summary"]["suspicious_file_count"] == len(sus)


def test_image_level_iocs_are_aggregated(disks, cfg):
    r = analyze_disk_image(disks["suspicious"], cfg)
    ips = {i["value"]: i for i in r["iocs"]["ipv4"]}
    assert "203.0.113.45" in ips and ips["203.0.113.45"]["files"] == ["partition_2:/TOOLS/NOTES.TXT"]
    assert any(i["value"] == "analyst@example.com" for i in r["iocs"]["emails"])


def test_clean_image_has_no_findings(disks, cfg):
    r = analyze_disk_image(disks["clean"], cfg)
    assert r["status"] == "success" and r["suspicious_files"] == [] and r["iocs"] == {}
    assert r["summary"]["verdict"] == "no_detections"


def test_full_reports_optional(disks, tmp_path):
    r = analyze_disk_image(disks["clean"], DiskAnalysisConfig(include_full_reports=True, extraction_root=tmp_path))
    full = by_path(r, "/README.TXT")["full_report"]
    assert full["module"] == "static_analysis_engine" and full["status"] == "success"


# ------------------------------------------------- robustness and safety
def test_image_is_never_modified_even_if_read_only(disks, tmp_path):
    img = tmp_path / "ro.dd"
    img.write_bytes(disks["suspicious"].read_bytes())
    before = hashlib.sha256(img.read_bytes()).hexdigest()
    os.chmod(img, 0o444)
    try:
        r = analyze_disk_image(img, DiskAnalysisConfig(extraction_root=tmp_path / "x"))
    finally:
        os.chmod(img, 0o644)
    assert r["status"] == "success" and hashlib.sha256(img.read_bytes()).hexdigest() == before


def test_garbage_and_truncated_images_fail_cleanly(disks, cfg):
    for key in ("not_a_disk", "truncated"):
        r = analyze_disk_image(disks[key], cfg)
        assert r["status"] == "error" and r["hashes"]["sha256"] and r["errors"]
        json.dumps(r)


def test_limits_on_walk(disks, tmp_path):
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(max_entries_enumerated=5, extraction_root=tmp_path / "a"))
    assert any("entry limit" in w for w in r["warnings"]) and r["statistics"]["entries_enumerated"] == 5
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(max_directory_depth=1, extraction_root=tmp_path / "b"))
    assert any(e["error_type"] == "DepthLimit" for e in r["errors"]) and r["status"] == "partial"
    assert not any(f["path"] == "/DEEP/A/B" for f in r["files"])


def test_time_budget(disks, tmp_path):
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(max_total_seconds=0, extraction_root=tmp_path))
    assert r["summary"]["incomplete"] is True and r["status"] == "error"


def test_listing_limit_keeps_counts_exact(disks, tmp_path):
    r = analyze_disk_image(disks["suspicious"], DiskAnalysisConfig(file_listing_limit=3, extraction_root=tmp_path))
    assert len(r["files"]) == 3 and r["files_truncated"] is True and r["statistics"]["files_analyzed"] > 3


def test_missing_pytsk3_reports_structured_error(disks, cfg, monkeypatch):
    monkeypatch.setattr(tsk_reader, "pytsk3", None)
    r = analyze_disk_image(disks["clean"], cfg)
    assert r["status"] == "error" and r["hashes"]["sha256"]
    assert r["errors"][0]["error_type"] == "TskUnavailableError"


def test_concurrent_analyses_use_separate_directories(disks, cfg):
    with ThreadPoolExecutor(2) as pool:
        a, b = pool.map(lambda k: analyze_disk_image(disks[k], cfg), ["clean", "suspicious"])
    assert a["status"] == b["status"] == "success"
    assert a["extraction"]["directory"] != b["extraction"]["directory"]


def test_cli_exit_codes_and_json(disks, tmp_path):
    out = tmp_path / "report.json"
    cmd = [sys.executable, str(PROJECT_ROOT / "disk_main.py"), str(disks["suspicious"]),
           "--extract-dir", str(tmp_path / "x"), "-o", str(out)]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    assert json.loads(out.read_text())["summary"]["verdict"] == "likely_malicious"
    bad = subprocess.run([sys.executable, str(PROJECT_ROOT / "disk_main.py"), str(disks["vmdk"])],
                         capture_output=True, text=True)
    assert bad.returncode == 2 and json.loads(bad.stdout)["status"] == "error"
