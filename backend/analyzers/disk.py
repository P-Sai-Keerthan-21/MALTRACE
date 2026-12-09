"""Forensics of a RAW disk image. The image is only read; nothing taken from it is ever executed.

This adapts ``static_analysis_engine/analyzer/disk`` to the platform. The Sleuth Kit (pytsk3) is
native code, so the engine is imported when a job runs, and the module reports itself unavailable
where the library cannot be loaded (for example when Windows application control blocks it).

Files are copied out of the image into a temporary folder, analysed and deleted with it. In a worker
process that folder is inside the job's work directory, which the server removes even if the worker dies.
"""
import importlib
import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .result import SCHEMA_VERSION, SEVERITIES, VERDICTS, fit, shown as _shown
from .static import IOC_KEYS

MAX_RESULT_BYTES = 15 * 1024 * 1024           # below what the worker process may return
_LISTED = 50
_MAX_SUSPICIOUS_FILES = 500
_MAX_YARA_MATCHES = 5000
_MAX_ERRORS = 100

# job option -> engine setting
_OPTIONS = {
    "max_image_size_bytes": "max_image_size_bytes",
    "time_budget_seconds": "max_total_seconds",
    "max_file_size_bytes": "max_file_size_bytes",
    "max_entries_enumerated": "max_entries_enumerated",
}
_LIMIT_SKIPS = ("exceeds_max_file_size", "max_files_extracted_reached", "max_total_extract_bytes_reached")
_TITLES = {
    "yara_match": "Files matching YARA rules",
    "extension_mismatch": "Files whose content does not match their extension",
    "high_entropy": "Files with high entropy (packed, encrypted or compressed)",
    "parser_anomaly": "Files with structural anomalies",
    "suspicious_apis": "Files referring to sensitive system functions",
    "iocs_present": "Files containing network or registry indicators",
    "suspicious_commands": "Files containing suspicious commands",
}

LIMITATIONS = [
    "Only RAW images are read (.dd, .img, .raw); E01, VMDK, VHD and other containers must be converted first.",
    "Deleted files are listed, but their content is not recovered or analysed.",
    "Only each file's main data stream is read; NTFS alternate data streams are not examined.",
    "Unallocated space, slack space and volume shadow copies are not examined.",
    "Encrypted volumes are not opened.",
]


class DiskAnalyzer:
    name = "disk"

    def availability(self) -> Tuple[bool, str]:
        try:                                    # installed is not enough: the library has to load
            importlib.import_module("pytsk3")
        except ModuleNotFoundError:
            return False, "The pytsk3 library (The Sleuth Kit) is not installed."
        except (ImportError, OSError) as exc:
            # Its native library is there but was refused, e.g. by Windows application control
            logging.getLogger("ps02").warning("pytsk3 could not be loaded: %s", type(exc).__name__)
            return False, ("The pytsk3 library is installed but could not be loaded. On Windows, Smart App "
                           "Control or antivirus software can block its native library.")
        return True, ""

    def run(self, path: Path, declared_name: str, options: Dict[str, Any]) -> Dict[str, Any]:
        from static_analysis_engine.analyzer.disk.config import DiskAnalysisConfig
        from static_analysis_engine.analyzer.disk.pipeline import analyze_disk_image

        limits = {setting: options[name] for name, setting in _OPTIONS.items() if name in options}
        with tempfile.TemporaryDirectory(prefix="disk-", ignore_cleanup_errors=True) as scratch:
            settings = DiskAnalysisConfig(extraction_root=Path(scratch), keep_extracted_files=False, **limits)
            report = analyze_disk_image(path, settings, declared_name=declared_name)
            private = _private_strings(path, scratch, declared_name)
        result = _without(_to_module_result(report, settings.max_iocs_reported_per_type), private)
        fit(result, MAX_RESULT_BYTES, ("entries", "suspicious_files"), ("indicators", "yara_matches", "findings"))
        result["details"]["entry_count"] = len(result["details"]["entries"])
        return result


# ------------------------------------------------------------ keeping paths private

def _private_strings(path: Path, scratch: str, declared_name: str) -> List[Tuple[str, str]]:
    """Server locations that library error messages may quote, longest first."""
    pairs = [(scratch, "<work folder>"), (os.path.realpath(scratch), "<work folder>")]
    for location in (str(path), os.path.realpath(path)):
        pairs += [(location, declared_name), (os.path.dirname(location), "<evidence folder>")]
    pairs.append((path.name, declared_name))                    # the storage name
    # OSError messages show Windows paths with doubled backslashes
    pairs += [(old.replace("\\", "\\\\"), new) for old, new in pairs if "\\" in old]
    return sorted((pair for pair in pairs if len(pair[0]) > 3), key=lambda pair: -len(pair[0]))


def _without(value: Any, private: List[Tuple[str, str]]) -> Any:
    if isinstance(value, dict):
        return {key: _without(item, private) for key, item in value.items()}
    if isinstance(value, list):
        return [_without(item, private) for item in value]
    if isinstance(value, str):
        for old, new in private:
            value = value.replace(old, new)
    return value


# ------------------------------------------------------------------- mapping

def _label(partition: Any, path: str) -> str:
    return f"partition_{partition}:{_shown(path)}"


def _severity(value: Any) -> str:
    return value if value in SEVERITIES else "medium"


def _highest(severities) -> Optional[str]:
    return max(severities, key=SEVERITIES.index, default=None)


def _entry(record: Dict[str, Any]) -> Dict[str, Any]:
    severity = (record.get("risk") or {}).get("severity")
    skip_reason = record.get("skip_reason")
    return {
        "partition_index": record["partition"], "path": _shown(record["path"]), "inode": record["inode"],
        "type": record["type"], "size": record["size"], "deleted": record["deleted"],
        "sha256": record.get("sha256"), "severity": _severity(severity) if severity else None,
        "details": {
            "timestamps": record["timestamps"],
            "skip_reason": _shown(skip_reason) if skip_reason else None,
            "file_type": (record.get("analysis") or {}).get("file_type"),
        },
    }


def _suspicious_file(item: Dict[str, Any]) -> Dict[str, Any]:
    kept = ("partition", "inode", "deleted", "size", "sha256", "file_type", "severity", "verdict",
            "matched_rules", "ioc_counts")
    return {
        **{key: item[key] for key in kept}, "path": _shown(item["path"]),
        "reasons": [{**reason, "detail": _shown(reason["detail"])} for reason in item["reasons"]],
    }


def _findings(suspicious: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One finding for each kind of reason, listing the files it applies to."""
    by_kind: Dict[str, list] = {}
    for item in suspicious:
        label = _label(item["partition"], item["path"])
        for reason in item["reasons"]:
            if reason["type"] in _TITLES:
                by_kind.setdefault(reason["type"], []).append((label, reason))

    findings = []
    for kind, hits in by_kind.items():
        paths = list(dict.fromkeys(label for label, _ in hits))
        more = f" and {len(paths) - 5} more" if len(paths) > 5 else ""
        findings.append({
            "key": f"disk.{kind}", "severity": _highest(_severity(r["severity"]) for _, r in hits),
            "title": _TITLES[kind], "detail": ", ".join(paths[:5]) + more,
            "context": {"count": len(paths), "files": [
                {"path": label, "detail": _shown(reason["detail"])} for label, reason in hits[:_LISTED]]},
        })
    return sorted(findings, key=lambda finding: -SEVERITIES.index(finding["severity"]))


def _indicators(report: Dict[str, Any]) -> List[Dict[str, str]]:
    indicators = []
    for key, items in report["iocs"].items():
        if key not in IOC_KEYS:
            continue
        for item in items:
            others = item["file_count"] - 1
            context = _shown(item["files"][0]) + (f" and {others} more" if others else "")
            indicators.append({"type": IOC_KEYS[key], "value": item["value"], "severity": "info",
                               "context": context})
    # Suspicious files themselves. The list is ordered by severity, and copies share one hash
    copies: Dict[str, list] = {}
    for item in report["suspicious_files"]:
        severity = _severity(item["severity"])
        if item["sha256"] and SEVERITIES.index(severity) >= SEVERITIES.index("medium"):
            copies.setdefault(item["sha256"], []).append((severity, _label(item["partition"], item["path"])))
    for sha256, found in copies.items():
        others = f" and {len(found) - 1} more" if len(found) > 1 else ""
        indicators.append({"type": "sha256", "value": sha256, "severity": found[0][0],
                           "context": found[0][1] + others})
    return indicators


def _to_module_result(report: Dict[str, Any], ioc_cap: int) -> Dict[str, Any]:
    statistics = report.get("statistics") or {}
    summary = report["summary"]
    suspicious = report["suspicious_files"]
    matches = [m for m in report["yara_matches"] if m.get("rule")]
    entries = [_entry(record) for record in report["files"]]
    warnings = list(report["warnings"])

    incomplete = summary.get("incomplete") or any("incomplete" in warning for warning in warnings)
    left_out = sum(count for reason, count in statistics.get("files_skipped_by_reason", {}).items()
                   if reason in _LIMIT_SKIPS)
    if left_out:
        warnings.append(f"{left_out} file(s) were not analysed because of the size or count limits.")
    if report["files_truncated"]:
        warnings.append(f"Only the first {len(entries)} entries are listed.")
    if len(suspicious) > _MAX_SUSPICIOUS_FILES:
        warnings.append(f"Only the {_MAX_SUSPICIOUS_FILES} most severe suspicious files are listed.")
    if len(matches) > _MAX_YARA_MATCHES:
        warnings.append(f"Only the first {_MAX_YARA_MATCHES} YARA matches are kept.")
    if any(len(items) >= ioc_cap for items in report["iocs"].values()):
        warnings.append(f"Only the {ioc_cap} most widespread indicators of each kind are kept.")

    status = report["status"]
    if status == "success" and (incomplete or left_out or report["files_truncated"]):
        status = "partial"
    verdict = summary.get("verdict")
    if status == "error" or verdict not in VERDICTS:
        verdict = "not_assessed"

    errors = []
    for item in report["errors"][:_MAX_ERRORS]:
        where = f" [{_label(item.get('partition'), item['path'])}]" if item.get("path") else ""
        errors.append(f"{item['stage']}: {item['message']}{where}")
    if len(report["errors"]) > _MAX_ERRORS:
        errors.append(f"{len(report['errors']) - _MAX_ERRORS} more errors are not shown.")

    findings = _findings(suspicious)
    return {
        "schema_version": SCHEMA_VERSION, "module": "disk", "status": status, "verdict": verdict,
        "highest_severity": _highest(finding["severity"] for finding in findings),
        "findings": findings,
        "indicators": _indicators(report),
        "yara_matches": [
            {"rule": m["rule"], "severity": _severity(m.get("severity")), "category": m.get("category"),
             "description": m.get("description"), "target": _label(m["partition"], m["path"])}
            for m in matches[:_MAX_YARA_MATCHES]
        ],
        "details": {
            "image": report["image"], "hashes": report["hashes"], "partition_table": report["partition_table"],
            "partitions": report["partitions"], "statistics": report.get("statistics"), "summary": summary,
            "suspicious_file_count": len(suspicious),
            "suspicious_files": [_suspicious_file(item) for item in suspicious[:_MAX_SUSPICIOUS_FILES]],
            "entry_count": len(entries), "entries": entries,
            "limitations": LIMITATIONS,
        },
        "warnings": warnings,
        "errors": errors,
    }
