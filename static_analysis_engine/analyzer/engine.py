"""Orchestrator: runs every analysis stage and returns ONE JSON-serialisable dict.

analyze_file() never raises for bad input. Failures become entries in result["errors"].
The analysed file is only ever read, never executed or imported.
"""
import json
import os
import time
import uuid
from dataclasses import dataclass, replace

from .config import SEVERITY_ORDER, AnalysisConfig
from .exceptions import AnalysisError, ValidationError
from .file_info import collect_file_info
from .file_type import detect_file_type
from .hashing import compute_hashes
from .logger import get_logger
from .parsers import parse_by_type
from .utils import to_jsonable, utc_now_iso
from .validators import ValidatedFile, validate_input_file

log = get_logger("engine")

SCHEMA_VERSION = "1.0"
MODULE_NAME = "static_analysis_engine"
MODULE_VERSION = "1.0.0"

_VERDICT_BY_SEVERITY = {
    "info": "informational", "low": "suspicious", "medium": "suspicious",
    "high": "likely_malicious", "critical": "likely_malicious",
}


@dataclass
class _Context:
    vf: ValidatedFile
    config: AnalysisConfig
    result: dict


def _new_result(display_name) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "module": MODULE_NAME,
        "module_version": MODULE_VERSION,
        "analysis_id": uuid.uuid4().hex,
        "status": "error",
        "analyzed_at_utc": utc_now_iso(),
        "analysis_duration_ms": 0,
        "stage_timings_ms": {},
        "file": {"name": display_name, "size_bytes": None},
        "hashes": None,
        "file_type": None,
        "file_info": None,
        "metadata": None,
        "strings": None,
        "yara": None,
        "summary": None,
        "errors": [],
        "warnings": [],
    }


# ----------------------------------------------------------------- stages
def _stage_hashes(ctx: _Context) -> dict:
    hashes = compute_hashes(ctx.vf.path, ctx.config.hash_chunk_size)
    if hashes["bytes_hashed"] != ctx.vf.size:
        ctx.result["warnings"].append(
            "File size changed between validation and hashing; the file may have been modified during analysis."
        )
    return hashes


def _stage_file_type(ctx: _Context) -> dict:
    return detect_file_type(ctx.vf.path, ctx.vf.size, ctx.vf.name)


def _stage_file_info(ctx: _Context) -> dict:
    return collect_file_info(ctx.vf, ctx.config.high_entropy_threshold)


def _stage_metadata(ctx: _Context) -> dict:
    file_type = ctx.result.get("file_type")
    if not file_type:
        raise AnalysisError("File type detection failed; format-specific metadata skipped.")
    details = parse_by_type(file_type["type"], ctx.vf.path, ctx.config)
    if details is None:
        return {"format": file_type["type"], "note": "No format-specific parser for this file type."}
    return details


# ---------------------------------------------------------------- public API
def analyze_file(path, config: AnalysisConfig = None, declared_name: str = None) -> dict:
    """declared_name: the file's original name, when it is stored under another one."""
    config = config or AnalysisConfig()
    started = time.perf_counter()
    try:
        display_name = os.path.basename(os.fspath(path))
        if isinstance(display_name, bytes):
            display_name = os.fsdecode(display_name)
    except TypeError:
        display_name = None
    if declared_name:
        display_name = os.path.basename(declared_name)
    result = _new_result(display_name)

    try:
        vf = validate_input_file(path, config.max_file_size_bytes)
    except ValidationError as exc:
        log.warning("Validation failed: %s", exc)
        result["errors"].append({"stage": "validation", "error_type": type(exc).__name__, "message": str(exc)})
        return _finalize(result, started)

    if declared_name:
        vf = replace(vf, name=display_name)
    result["file"] = {"name": vf.name, "size_bytes": vf.size}
    ctx = _Context(vf=vf, config=config, result=result)
    log.info("Starting analysis: name=%s size=%d", vf.name, vf.size)

    for stage, runner in PIPELINE:
        if time.perf_counter() - started > config.max_analysis_seconds:
            result["warnings"].append(f"Time budget exceeded; stage '{stage}' skipped.")
            continue
        stage_start = time.perf_counter()
        try:
            result[stage] = runner(ctx)
        except Exception as exc:  # noqa: BLE001 - one failing stage must not abort the report
            log.error("Stage '%s' failed: %s: %s", stage, type(exc).__name__, exc)
            log.debug("Traceback for stage '%s'", stage, exc_info=True)
            result["errors"].append({"stage": stage, "error_type": type(exc).__name__, "message": str(exc)[:500]})
        finally:
            result["stage_timings_ms"][stage] = round((time.perf_counter() - stage_start) * 1000, 2)
    return _finalize(result, started)


def analyze_to_json(path, config: AnalysisConfig = None, indent: int = 2) -> str:
    return json.dumps(analyze_file(path, config), indent=indent, ensure_ascii=True)


# ------------------------------------------------------------------ helpers
def _finalize(result: dict, started: float) -> dict:
    if result["hashes"] is None:
        result["status"] = "error"
    elif result["errors"]:
        result["status"] = "partial"
    else:
        result["status"] = "success"
    result["summary"] = _build_summary(result)
    result["analysis_duration_ms"] = round((time.perf_counter() - started) * 1000, 2)
    log.info("Finished: status=%s sha256=%s verdict=%s duration_ms=%s",
             result["status"], (result["hashes"] or {}).get("sha256"),
             result["summary"]["verdict"], result["analysis_duration_ms"])
    return to_jsonable(result)


def _build_summary(result: dict) -> dict:
    file_type = result.get("file_type") or {}
    hashes = result.get("hashes") or {}
    metadata = result.get("metadata") or {}
    strings = result.get("strings") or {}
    yara_res = result.get("yara") or {}
    file_info = result.get("file_info") or {}

    anomalies = []
    if file_type.get("extension_mismatch"):
        anomalies.append(
            f"Extension '{file_type.get('declared_extension')}' does not match detected type '{file_type.get('type')}'."
        )
    if file_info.get("high_entropy"):
        anomalies.append(
            f"Whole-file entropy {file_info.get('entropy')} is high (packed, encrypted or compressed content)."
        )
    anomalies.extend(metadata.get("anomalies", []))

    ioc_counts, api_categories = {}, set()
    for block in [strings] + list((strings.get("apk_members") or {}).values()):
        for kind, items in (block.get("iocs") or {}).items():
            ioc_counts[kind] = ioc_counts.get(kind, 0) + len(items)
        api_categories.update(((block.get("suspicious") or {}).get("apis") or {}).keys())

    assessed = result.get("yara") is not None and yara_res.get("enabled", True)
    matches = yara_res.get("matches") or []
    highest = None
    for match in matches:
        severity = match.get("severity", "medium")
        if highest is None or SEVERITY_ORDER.get(severity, 2) > SEVERITY_ORDER.get(highest, 2):
            highest = severity
    if not assessed:
        verdict = "not_assessed"
    elif not matches:
        verdict = "no_detections"
    else:
        verdict = _VERDICT_BY_SEVERITY.get(highest, "suspicious")

    return {
        "sha256": hashes.get("sha256"),
        "file_type": file_type.get("type"),
        "verdict": verdict,
        "verdict_basis": "yara_rule_severity",
        "verdict_note": "Static signature result only. 'no_detections' does not prove a file is benign.",
        "highest_severity": highest,
        "yara_match_count": len(matches),
        "matched_rules": sorted({m.get("rule") for m in matches}),
        "anomalies": anomalies,
        "ioc_counts": ioc_counts,
        "suspicious_api_categories": sorted(api_categories),
    }


# ===== Day 2 stage =====
from .strings_extractor import extract_apk_member_strings, extract_strings  # noqa: E402


def _stage_strings(ctx: _Context) -> dict:
    if not ctx.config.enable_strings:
        return {"enabled": False}
    data = extract_strings(ctx.vf.path, ctx.config)
    data["enabled"] = True
    if (ctx.result.get("file_type") or {}).get("type") == "apk":
        members = extract_apk_member_strings(ctx.vf.path, ctx.config)
        for name, info in members.items():
            if "error" in info:
                ctx.result["warnings"].append(f"APK member '{name}' strings skipped: {info['error']}")
        data["apk_members"] = members
    return data


# ===== Day 2 stage =====
from .strings_extractor import extract_apk_member_strings, extract_strings  # noqa: E402


def _stage_strings(ctx: _Context) -> dict:
    if not ctx.config.enable_strings:
        return {"enabled": False}
    data = extract_strings(ctx.vf.path, ctx.config)
    data["enabled"] = True
    if (ctx.result.get("file_type") or {}).get("type") == "apk":
        members = extract_apk_member_strings(ctx.vf.path, ctx.config)
        for name, info in members.items():
            if "error" in info:
                ctx.result["warnings"].append(f"APK member '{name}' strings skipped: {info['error']}")
        data["apk_members"] = members
    return data


# ===== Day 3 stage =====
from .yara_scanner import run_yara_scan  # noqa: E402


def _stage_yara(ctx: _Context) -> dict:
    if not ctx.config.enable_yara:
        return {"enabled": False}
    file_type = (ctx.result.get("file_type") or {}).get("type")
    data = run_yara_scan(ctx.vf.path, file_type, ctx.config)
    data["enabled"] = True
    for err in data["load_errors"]:
        ctx.result["warnings"].append(f"YARA rule file '{err['rule_file']}' not loaded: {err['error']}")
    for err in data["scan_errors"]:
        ctx.result["warnings"].append(f"YARA scan problem on '{err.get('target')}': {err['error']}")
    return data


# ===== PIPELINE (final) =====
PIPELINE = [
    ("hashes", _stage_hashes),
    ("file_type", _stage_file_type),
    ("file_info", _stage_file_info),
    ("metadata", _stage_metadata),
    ("strings", _stage_strings),
    ("yara", _stage_yara),
]