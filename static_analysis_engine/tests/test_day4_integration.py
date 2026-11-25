import json
import random
import re
import subprocess
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from analyzer import AnalysisConfig, analyze_file, analyze_to_json

PROJECT_ROOT = Path(__file__).resolve().parent.parent
REQUIRED_KEYS = {"schema_version", "module", "module_version", "analysis_id", "status", "analyzed_at_utc",
                 "analysis_duration_ms", "stage_timings_ms", "file", "hashes", "file_type", "file_info",
                 "metadata", "strings", "yara", "summary", "errors", "warnings"}


@pytest.mark.parametrize("key", ["pe", "elf", "pdf", "apk", "text", "clean"])
def test_full_pipeline_output_contract(samples, key):
    result = analyze_file(samples[key])
    assert REQUIRED_KEYS <= result.keys()
    assert result["status"] == "success", result["errors"]
    assert json.loads(json.dumps(result)) == result
    assert len(result["hashes"]["sha256"]) == 64


def test_sha256_matches_hashlib(samples):
    import hashlib
    result = analyze_file(samples["pe"])
    assert result["hashes"]["sha256"] == hashlib.sha256(samples["pe"].read_bytes()).hexdigest()


@pytest.mark.parametrize("key,verdict", [("pe", "likely_malicious"), ("pdf", "likely_malicious"),
                                         ("apk", "suspicious"), ("text", "suspicious"),
                                         ("clean", "no_detections")])
def test_verdicts(samples, key, verdict):
    assert analyze_file(samples[key])["summary"]["verdict"] == verdict


def test_error_reports_are_structured(tmp_path):
    for bad in (tmp_path / "missing.bin", None, 123, ""):
        r = analyze_file(bad)
        assert r["status"] == "error" and r["errors"][0]["stage"] == "validation"
        json.dumps(r)


def test_oversized_file_rejected(samples):
    r = analyze_file(samples["pe"], AnalysisConfig(max_file_size_bytes=100))
    assert r["status"] == "error" and r["errors"][0]["error_type"] == "FileTooLargeError"


@pytest.mark.parametrize("key,cut", [("pe", 600), ("elf", 40), ("pdf", 120), ("apk", 60)])
def test_truncated_files_do_not_crash(samples, tmp_path, key, cut):
    broken = tmp_path / f"broken_{key}.bin"
    broken.write_bytes(samples[key].read_bytes()[:cut])
    r = analyze_file(broken)
    assert r["status"] in ("success", "partial") and r["hashes"]["sha256"]
    json.dumps(r)


def test_mutation_fuzz_never_raises(samples, tmp_path):
    rng = random.Random(1234)
    cfg = AnalysisConfig(yara_timeout_seconds=10)
    for key in ("pe", "elf", "pdf", "apk"):
        original = samples[key].read_bytes()
        for i in range(10):
            data = bytearray(original)
            for _ in range(rng.randint(1, 20)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            f = tmp_path / f"fuzz_{key}_{i}.bin"
            f.write_bytes(bytes(data))
            r = analyze_file(f, cfg)
            assert r["status"] in ("success", "partial")
            json.dumps(r)


def test_apk_member_limits_enforced(tmp_path):
    apk = tmp_path / "bomb.apk"
    with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest/>")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * (5 * 1024 * 1024))
    r = analyze_file(apk, AnalysisConfig(zip_max_member_bytes=1024 * 1024))
    assert r["file_type"]["type"] == "apk"
    errors = r["metadata"]["component_errors"]
    assert any("classes.dex" in e["member"] and "limit" in e["error"] for e in errors)
    assert any("compression ratio" in a for a in r["metadata"]["anomalies"])


def test_concurrent_analysis(samples):
    keys = ["pe", "elf", "pdf", "apk"] * 3
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda k: analyze_file(samples[k]), keys))
    assert all(r["status"] == "success" for r in results)


def test_analyze_to_json_roundtrip(samples):
    assert json.loads(analyze_to_json(samples["pdf"]))["file_type"]["type"] == "pdf"


FORBIDDEN = re.compile(r"\b(subprocess|ctypes)\b|os\.(system|popen|spawn\w*|exec\w*)|\b(eval|exec)\(|__import__")


def test_package_contains_no_code_execution_primitives():
    offenders = []
    for py in (PROJECT_ROOT / "analyzer").rglob("*.py"):
        for number, line in enumerate(py.read_text(encoding="utf-8").splitlines(), 1):
            if FORBIDDEN.search(line):
                offenders.append(f"{py.name}:{number}: {line.strip()}")
    assert not offenders, offenders


def test_cli_emits_valid_json_and_exit_code(samples):
    proc = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "main.py"), str(samples["pe"]), "--only", "hashes,summary", "--compact"],
        capture_output=True, text=True, cwd=PROJECT_ROOT, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert len(json.loads(proc.stdout)["hashes"]["sha256"]) == 64