"""Disk image forensics orchestrator.

analyze_disk_image() never raises for bad input. Failures become entries in result["errors"].
The image is opened read-only and nothing extracted from it is ever executed.

Per-file work is delegated to the existing engine (analyzer.analyze_file): SHA-256/MD5/SHA-1,
file type, filesystem metadata and entropy, strings, IOC discovery and YARA are NOT re-implemented here.
"""
import json
import os
import shutil
import time
import uuid
from collections import Counter

from ..config import SEVERITY_ORDER, AnalysisConfig
from ..engine import analyze_file
from ..exceptions import ValidationError
from ..hashing import compute_hashes
from ..logger import get_logger
from ..utils import to_jsonable, utc_now_iso
from . import tsk_reader
from .config import DiskAnalysisConfig
from .extractor import Extractor
from .validator import validate_disk_image

log = get_logger("disk.pipeline")

SCHEMA_VERSION = "1.0"
MODULE_NAME = "disk_forensics"
MODULE_VERSION = "1.0.0"

_EXECUTABLE_TYPES = {"pe", "elf", "dos_mz", "apk"}
_IOC_REASON_TYPES = ("urls", "ipv4", "registry_keys")
_VERDICT_RANK = {"not_assessed": 0, "no_detections": 1, "informational": 2, "suspicious": 3, "likely_malicious": 4}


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
        "image": {"name": display_name, "size_bytes": None},
        "hashes": None,
        "partition_table": None,
        "partitions": [],
        "files": [],
        "files_truncated": False,
        "suspicious_files": [],
        "yara_matches": [],
        "iocs": {},
        "extraction": None,
        "statistics": None,
        "summary": None,
        "errors": [],
        "warnings": [],
    }


# ------------------------------------------------------------ per-file results
def _condense(report: dict) -> dict:
    """Keep the fields Member 3 needs from the engine's full report."""
    file_type = report.get("file_type") or {}
    info = report.get("file_info") or {}
    summary = report.get("summary") or {}
    strings = report.get("strings") or {}
    suspicious = strings.get("suspicious") or {}
    yara_res = report.get("yara") or {}
    return {
        "status": report.get("status"),
        "hashes": report.get("hashes"),
        "file_type": file_type.get("type"),
        "mime": file_type.get("mime"),
        "extension_mismatch": bool(file_type.get("extension_mismatch")),
        "entropy": info.get("entropy"),
        "high_entropy": bool(info.get("high_entropy")),
        "verdict": summary.get("verdict"),
        "highest_severity": summary.get("highest_severity"),
        "yara_matches": [
            {"rule": m.get("rule"), "severity": m.get("severity"), "category": m.get("category"),
             "description": m.get("description")}
            for m in (yara_res.get("matches") or [])
        ],
        "anomalies": summary.get("anomalies") or [],
        "ioc_counts": summary.get("ioc_counts") or {},
        "iocs": strings.get("iocs") or {},
        "suspicious_api_categories": summary.get("suspicious_api_categories") or [],
        "suspicious_commands": [c.get("value") for c in (suspicious.get("commands") or [])],
        "analysis_duration_ms": report.get("analysis_duration_ms"),
        "errors": report.get("errors") or [],
        "warnings": report.get("warnings") or [],
    }


def assess_file(analysis: dict, deleted: bool) -> dict:
    """Turn one engine result into a list of explained findings. 'suspicious' means severity >= low."""
    reasons = []

    def add(severity, kind, detail):
        reasons.append({"severity": severity, "type": kind, "detail": detail})

    for m in analysis["yara_matches"]:
        add(m.get("severity") or "medium", "yara_match", f"{m.get('rule')}: {m.get('description')}")
    if analysis["extension_mismatch"]:
        add("medium", "extension_mismatch",
            f"Content is '{analysis['file_type']}' but the file extension says otherwise.")
    if analysis["high_entropy"]:
        add("low", "high_entropy", f"Entropy {analysis['entropy']} (packed, encrypted or compressed content).")
    for text in analysis["anomalies"]:
        if "entropy" in text.lower() or "extension" in text.lower():
            continue  # already reported above
        add("low", "parser_anomaly", text)
    if analysis["suspicious_api_categories"]:
        add("low", "suspicious_apis", ", ".join(analysis["suspicious_api_categories"]))
    ioc_hits = {k: v for k, v in analysis["ioc_counts"].items() if k in _IOC_REASON_TYPES and v}
    if ioc_hits:
        add("low", "iocs_present", ", ".join(f"{k}={v}" for k, v in sorted(ioc_hits.items())))
    if analysis["suspicious_commands"]:
        add("low", "suspicious_commands", ", ".join(sorted(set(analysis["suspicious_commands"]))[:10]))
    if analysis["file_type"] in _EXECUTABLE_TYPES:
        add("info", "executable_content", f"Executable file type: {analysis['file_type']}.")
        if deleted:
            add("low", "deleted_executable", "A deleted entry whose content is executable.")

    highest = None
    for r in reasons:
        if highest is None or SEVERITY_ORDER.get(r["severity"], 2) > SEVERITY_ORDER.get(highest, 2):
            highest = r["severity"]
    return {
        "suspicious": bool(highest) and SEVERITY_ORDER.get(highest, 2) >= SEVERITY_ORDER["low"],
        "severity": highest,
        "reasons": reasons,
    }


# ---------------------------------------------------------------- orchestration
class _Run:
    """Mutable state shared by the stages of one analysis."""

    def __init__(self, result, config, static_config, extractor, deadline):
        self.result = result
        self.config = config
        self.static_config = static_config
        self.extractor = extractor
        self.deadline = deadline
        self.stats = Counter()
        self.skip_reasons = Counter()
        self.types = Counter()
        self.ioc_index = {}          # (type, value) -> {"files": [...], "count": n}
        self.verdicts = []
        self.stopped_early = False

    def error(self, stage, message, error_type="Error", **extra):
        self.result["errors"].append({"stage": stage, "error_type": error_type, "message": str(message)[:500], **extra})


def _skip_reason(run: _Run, entry, seen_inodes: dict):
    cfg = run.config
    if entry.fs_metadata and cfg.skip_fs_metadata_files:
        return "filesystem_metadata"
    if entry.kind != "file":
        return f"not_a_regular_file ({entry.kind})"
    if entry.deleted and not cfg.extract_deleted:
        return "deleted_not_extracted"
    if entry.size is None:
        return "no_metadata"
    if entry.size == 0:
        return "empty_file"
    if not entry.deleted and entry.inode in seen_inodes:
        return f"hardlink_duplicate_of {seen_inodes[entry.inode]}"
    return run.extractor.budget.skip_reason(entry.size)


def _record_iocs(run: _Run, partition_index: int, path: str, iocs: dict) -> None:
    label = f"partition_{partition_index}:{path}"
    for kind, items in iocs.items():
        for item in items:
            slot = run.ioc_index.setdefault((kind, item.get("value")), {"count": 0, "files": []})
            if label not in slot["files"]:
                slot["count"] += 1
                if len(slot["files"]) < run.config.max_files_per_ioc:
                    slot["files"].append(label)


def _process_file(run: _Run, partition_index: int, entry, record: dict, seen_inodes: dict) -> None:
    extracted = run.extractor.extract(partition_index, entry)
    record["extraction"] = {
        "extracted": extracted.bytes_written > 0,
        "complete": extracted.complete,
        "bytes_written": extracted.bytes_written,
        "local_path": run.extractor.relative(extracted.path),
    }
    if not entry.deleted and entry.inode is not None:
        seen_inodes[entry.inode] = entry.path
    run.stats["files_extracted"] += 1
    run.stats["bytes_extracted"] += extracted.bytes_written
    if extracted.error:
        run.error("extraction", extracted.error, "ExtractionError", partition=partition_index, path=entry.path)
    if extracted.bytes_written == 0:
        record["skip_reason"] = "nothing_extracted"
        run.stats["files_extracted"] -= 1
        extracted.path.unlink(missing_ok=True)
        return

    report = analyze_file(extracted.path, run.static_config)       # <-- existing static analysis engine
    run.stats["files_analyzed"] += 1
    analysis = _condense(report)
    record["sha256"] = (analysis["hashes"] or {}).get("sha256")
    record["analysis"] = analysis
    if run.config.include_full_reports:
        record["full_report"] = report
    for err in analysis["errors"]:
        run.error("static_analysis", f"{err.get('stage')}: {err.get('message')}", err.get("error_type", "Error"),
                  partition=partition_index, path=entry.path)

    risk = assess_file(analysis, entry.deleted)
    record["risk"] = risk
    run.types[analysis["file_type"] or "unknown"] += 1
    if analysis["verdict"]:
        run.verdicts.append(analysis["verdict"])
    _record_iocs(run, partition_index, entry.path, analysis["iocs"])
    run.result["yara_matches"].extend(
        {**match, "partition": partition_index, "path": entry.path} for match in analysis["yara_matches"])
    if risk["suspicious"]:
        run.result["suspicious_files"].append({
            "partition": partition_index, "path": entry.path, "inode": entry.inode, "deleted": entry.deleted,
            "size": entry.size, "sha256": record["sha256"], "file_type": analysis["file_type"],
            "severity": risk["severity"], "verdict": analysis["verdict"],
            "matched_rules": sorted({m["rule"] for m in analysis["yara_matches"]}),
            "ioc_counts": {k: v for k, v in analysis["ioc_counts"].items() if v},
            "reasons": risk["reasons"], "extracted_path": record["extraction"]["local_path"],
        })


def _scan_filesystem(run: _Run, img, part: dict) -> bool:
    """Enumerate, extract and analyse one filesystem. Returns True if the filesystem could be opened."""
    index = part["index"]
    try:
        fs, fs_info = tsk_reader.open_filesystem(img, part["offset_bytes"])
    except IOError as exc:
        part["status"] = "no_supported_filesystem"
        part["error"] = str(exc)[:300]
        return False
    part["filesystem"] = fs_info
    part["status"] = "analyzed"
    log.info("Partition %d: filesystem=%s offset=%d", index, fs_info["type"], part["offset_bytes"])

    state = tsk_reader.WalkState(run.stats["entries"])
    counts = Counter()
    seen_inodes = {}
    for entry in tsk_reader.walk_filesystem(fs, fs_info, run.config, run.deadline, state):
        counts["entries"] += 1
        counts[f"{entry.kind}s" if entry.kind != "dir" else "directories"] += 1
        if entry.deleted:
            counts["deleted"] += 1
        record = entry.record()
        record["partition"] = index
        record["skip_reason"] = None
        listed = len(run.result["files"]) < run.config.file_listing_limit
        if listed:
            run.result["files"].append(record)
        else:
            run.result["files_truncated"] = True

        if entry.kind == "dir":
            continue
        reason = _skip_reason(run, entry, seen_inodes) if run.config.extract_files else "extraction_disabled"
        if reason:
            record["skip_reason"] = reason
            run.skip_reasons[reason.split(" ")[0]] += 1
            continue
        try:
            _process_file(run, index, entry, record, seen_inodes)
        except Exception as exc:  # noqa: BLE001 - one bad file must not abort the whole image
            log.error("File failed: %s: %s: %s", entry.path, type(exc).__name__, exc)
            log.debug("Traceback", exc_info=True)
            run.error("file_analysis", exc, type(exc).__name__, partition=index, path=entry.path)

    for err in state.errors:
        run.error(err["stage"], err["message"], err["error_type"], partition=index, path=err.get("path"))
    if state.truncated:
        run.result["warnings"].append(
            f"Partition {index}: entry limit {run.config.max_entries_enumerated} reached; enumeration is incomplete.")
    if state.timed_out:
        run.stopped_early = True
        run.result["warnings"].append(f"Partition {index}: time budget exhausted; enumeration is incomplete.")
    part["entry_counts"] = dict(counts)
    for key, value in counts.items():
        run.stats[key] += value
    return True


def _scan_image(run: _Run, img) -> None:
    result = run.result
    table, partitions = tsk_reader.read_partition_table(img, run.config)
    result["partition_table"] = table
    result["partitions"] = partitions
    analyzed = 0

    if table is None:
        result["warnings"].append("No partition table recognised; trying a filesystem at offset 0 (whole image).")
        whole = {"index": 0, "tsk_addr": None, "description": "Whole image (no partition table)",
                 "start_sector": 0, "length_sectors": None, "offset_bytes": 0, "length_bytes": result["image"]["size_bytes"],
                 "allocated": True, "unallocated": False, "volume_metadata": False}
        partitions.append(whole)

    for part in list(partitions):
        part.setdefault("filesystem", None)
        part.setdefault("status", None)
        if run.stopped_early or time.monotonic() > run.deadline:
            part["status"] = "not_scanned_time_budget"
            run.stopped_early = True
            continue
        if part["unallocated"] or part["volume_metadata"]:
            part["status"] = "skipped_unallocated" if part["unallocated"] else "skipped_partition_table_metadata"
            continue
        if _scan_filesystem(run, img, part):
            analyzed += 1
        else:
            run.error("filesystem_open", f"Partition {part['index']} ({part['description']}): {part.get('error')}",
                      "FilesystemError", partition=part["index"])

    if analyzed == 0 and table is not None and not run.stopped_early:   # e.g. a filesystem whose boot sector looks like an MBR
        whole = {"index": len(partitions), "tsk_addr": None, "description": "Whole image (fallback)",
                 "start_sector": 0, "length_sectors": None, "offset_bytes": 0, "length_bytes": result["image"]["size_bytes"],
                 "allocated": True, "unallocated": False, "volume_metadata": False, "filesystem": None, "status": None}
        if _scan_filesystem(run, img, whole):
            partitions.append(whole)
            analyzed += 1
    run.stats["partitions_analyzed"] = analyzed
    if analyzed == 0:
        run.error("filesystem_open", "No supported filesystem could be opened in this image.", "NoFilesystem")


def analyze_disk_image(path, config: DiskAnalysisConfig = None, static_config: AnalysisConfig = None,
                       declared_name: str = None) -> dict:
    config = config or DiskAnalysisConfig()
    started = time.perf_counter()
    try:
        display_name = os.path.basename(declared_name or os.fspath(path))
        if isinstance(display_name, bytes):
            display_name = os.fsdecode(display_name)
    except TypeError:
        display_name = None
    result = _new_result(display_name)
    timings = result["stage_timings_ms"]

    def timed(stage, t0):
        timings[stage] = round((time.perf_counter() - t0) * 1000, 2)

    # 1. validation
    t0 = time.perf_counter()
    try:
        vimg = validate_disk_image(path, config, declared_name)
    except ValidationError as exc:
        log.warning("Disk image validation failed: %s", exc)
        result["errors"].append({"stage": "validation", "error_type": type(exc).__name__, "message": str(exc)})
        timed("validation", t0)
        return _finalize(result, None, started)
    timed("validation", t0)
    result["image"] = {"name": vimg.name, "size_bytes": vimg.size, "extension": vimg.extension, "format": "raw",
                       "structure_hints": list(vimg.structure_hints)}
    result["warnings"].extend(vimg.warnings)
    log.info("Disk image accepted: name=%s size=%d", vimg.name, vimg.size)

    # 2. image hash (existing hashing module)
    t0 = time.perf_counter()
    try:
        result["hashes"] = compute_hashes(vimg.path)
        if result["hashes"]["bytes_hashed"] != vimg.size:
            result["warnings"].append("Image size changed between validation and hashing.")
    except OSError as exc:
        result["errors"].append({"stage": "image_hashing", "error_type": type(exc).__name__, "message": str(exc)})
        timed("image_hashing", t0)
        return _finalize(result, None, started)
    timed("image_hashing", t0)

    # 3. partitions, filesystems, enumeration, extraction, per-file analysis
    static_config = static_config or AnalysisConfig(max_file_size_bytes=config.max_file_size_bytes)
    extractor = Extractor(config, result["analysis_id"])
    deadline = time.monotonic() + config.max_total_seconds
    run = _Run(result, config, static_config, extractor, deadline)
    t0 = time.perf_counter()
    try:
        if config.extract_files:
            extractor.prepare()
        img = tsk_reader.open_image(vimg.path)
        result["image"]["tsk_version"] = tsk_reader.tsk_version()
        _scan_image(run, img)
    except tsk_reader.TskUnavailableError as exc:
        run.error("setup", exc, "TskUnavailableError")
    except Exception as exc:  # noqa: BLE001
        log.error("Disk analysis failed: %s: %s", type(exc).__name__, exc)
        log.debug("Traceback", exc_info=True)
        run.error("disk_analysis", exc, type(exc).__name__)
    timed("filesystem_analysis", t0)

    # 4. forensic integrity check: the image must be bit-for-bit unchanged
    t0 = time.perf_counter()
    result["image"]["integrity"] = _verify_integrity(run, vimg)
    timed("integrity_check", t0)

    # 5. extraction directory bookkeeping
    result["extraction"] = {
        "enabled": config.extract_files,
        "directory": str(extractor.root) if config.extract_files else None,
        "kept": bool(config.extract_files and config.keep_extracted_files),
        "files_extracted": run.stats["files_extracted"],
        "bytes_extracted": run.stats["bytes_extracted"],
        "limits": {"max_file_size_bytes": config.max_file_size_bytes,
                   "max_total_extract_bytes": config.max_total_extract_bytes,
                   "max_files_extracted": config.max_files_extracted,
                   "extract_deleted": config.extract_deleted},
    }
    if config.extract_files and not config.keep_extracted_files:
        shutil.rmtree(extractor.root, ignore_errors=True)
        for rec in result["files"]:
            if rec.get("extraction"):
                rec["extraction"]["local_path"] = None
        for rec in result["suspicious_files"]:
            rec["extracted_path"] = None
    return _finalize(result, run, started)


def _verify_integrity(run: _Run, vimg) -> dict:
    before = run.result["hashes"]["sha256"]
    out = {"verified": False, "sha256_before": before, "sha256_after": None, "unchanged": None}
    try:
        st = vimg.path.stat()
        metadata_same = st.st_size == vimg.size and st.st_mtime_ns == vimg.mtime_ns
        if not run.config.verify_image_unchanged:
            out["unchanged"] = metadata_same
            out["note"] = "Hash re-verification disabled; only size and modification time were compared."
            return out
        after = compute_hashes(vimg.path)["sha256"]
        out.update(verified=True, sha256_after=after, unchanged=(after == before and metadata_same))
        if not out["unchanged"]:
            run.error("integrity", "The disk image changed while it was being analysed.", "IntegrityError")
    except OSError as exc:
        run.error("integrity", f"Integrity check failed: {exc}", type(exc).__name__)
    return out


def _finalize(result: dict, run, started: float) -> dict:
    if run is not None:
        stats = run.stats
        stats_out = {
            "partitions_found": len(result["partitions"]),
            "partitions_analyzed": stats["partitions_analyzed"],
            "entries_enumerated": stats["entries"],
            "directories": stats["directories"],
            "files": stats["files"],
            "other_entries": stats["others"] + stats["symlinks"],
            "deleted_entries": stats["deleted"],
            "files_extracted": stats["files_extracted"],
            "files_analyzed": stats["files_analyzed"],
            "bytes_extracted": stats["bytes_extracted"],
            "files_skipped_by_reason": dict(run.skip_reasons),
            "analyzed_files_by_type": dict(run.types),
            "suspicious_files": len(result["suspicious_files"]),
        }
        result["statistics"] = stats_out
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        result["suspicious_files"].sort(key=lambda f: (-order.get(f["severity"], 2), f["path"]))

        cap = run.config.max_iocs_reported_per_type
        iocs = {}
        for (kind, value), slot in sorted(run.ioc_index.items(), key=lambda kv: (-kv[1]["count"], kv[0][1] or "")):
            bucket = iocs.setdefault(kind, [])
            if len(bucket) < cap:
                bucket.append({"value": value, "file_count": slot["count"], "files": slot["files"]})
        result["iocs"] = iocs

        if run.verdicts:
            verdict = max(run.verdicts, key=lambda v: _VERDICT_RANK.get(v, 0))
        else:
            verdict = "not_assessed"
        result["summary"] = {
            "sha256": (result["hashes"] or {}).get("sha256"),
            "verdict": verdict,
            "verdict_basis": "highest_per_file_engine_verdict",
            "verdict_note": "Static signature result only. 'no_detections' does not prove an image is benign.",
            "suspicious_file_count": len(result["suspicious_files"]),
            "ioc_counts": {k: len(v) for k, v in iocs.items()},
            "filesystems": [p["filesystem"]["type"] for p in result["partitions"] if p.get("filesystem")],
            "incomplete": bool(run.stopped_early),
        }
        if run.stopped_early:
            result["warnings"].append("Analysis stopped early because the time budget was exhausted.")

    if result["hashes"] is None or (run is not None and run.stats["partitions_analyzed"] == 0):
        result["status"] = "error"
    elif result["errors"]:
        result["status"] = "partial"
    else:
        result["status"] = "success"
    if result["summary"] is None:
        result["summary"] = {"sha256": (result["hashes"] or {}).get("sha256"), "verdict": "not_assessed",
                             "suspicious_file_count": 0, "ioc_counts": {}, "filesystems": [], "incomplete": True}
    result["analysis_duration_ms"] = round((time.perf_counter() - started) * 1000, 2)
    log.info("Disk analysis finished: status=%s sha256=%s verdict=%s suspicious=%d duration_ms=%s",
             result["status"], result["summary"]["sha256"], result["summary"]["verdict"],
             len(result["suspicious_files"]), result["analysis_duration_ms"])
    return to_jsonable(result)


def analyze_disk_to_json(path, config: DiskAnalysisConfig = None, static_config: AnalysisConfig = None,
                         indent: int = 2) -> str:
    return json.dumps(analyze_disk_image(path, config, static_config), indent=indent, ensure_ascii=True)
