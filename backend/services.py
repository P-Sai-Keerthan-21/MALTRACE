import os
import re
import sys
import stat
import uuid
import shutil
import time
import hashlib
from pathlib import Path
from typing import Tuple, Dict, Any, Optional

from .config import (
    settings,
    UPLOADS_DIR,
    MAX_UPLOAD_SIZE_BYTES,
    STATIC_ENGINE_DIR,
)
from .database import save_investigation, utc_now_iso
from .logging_config import logger

# Ensure static_analysis_engine is accessible
if str(STATIC_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(STATIC_ENGINE_DIR))

try:
    from static_analysis_engine.analyzer import AnalysisConfig, analyze_file
    from static_analysis_engine.analyzer.config import DEFAULT_RULES_DIR
except ImportError:
    from analyzer import AnalysisConfig, analyze_file
    from analyzer.config import DEFAULT_RULES_DIR


def sanitize_filename(filename: str) -> str:
    """Sanitize filename to prevent path traversal, null-byte, and shell injection."""
    base = os.path.basename(filename or "")
    # Remove null bytes and non-printable control characters
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", base)
    # Replace dangerous path/shell characters
    cleaned = re.sub(r'[\\/:*?"<>|]', "_", cleaned)
    # Strip leading dots/spaces to prevent hidden files or relative segments
    cleaned = cleaned.lstrip(". ").strip()
    if not cleaned:
        return f"sample_{uuid.uuid4().hex[:8]}.bin"
    if len(cleaned) > 180:
        stem, ext = os.path.splitext(cleaned)
        cleaned = f"{stem[:180 - len(ext)]}{ext}"
    return cleaned


def _set_readonly(path: Path) -> None:
    """Set restrictive read-only permissions so quarantined artifacts are non-executable."""
    try:
        os.chmod(path, stat.S_IREAD)
    except OSError as exc:
        logger.warning("Could not set read-only permissions on %s: %s", path.name, exc)


def _safe_unlink(path: Path) -> bool:
    """Safely remove a quarantined/temporary file even if marked read-only."""
    try:
        if path.exists():
            try:
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            path.unlink()
            return True
    except OSError as exc:
        logger.warning("Failed to remove temporary file %s: %s", path.name, exc)
    return False


def _quarantine_target_path(safe_name: str) -> Path:
    """Generate a non-executable .quarantine path strictly inside UPLOADS_DIR."""
    unique_prefix = uuid.uuid4().hex
    quarantined_name = f"{unique_prefix}_{safe_name}.quarantine"
    target_path = (UPLOADS_DIR / quarantined_name).resolve()
    uploads_root = UPLOADS_DIR.resolve()
    if uploads_root not in target_path.parents:
        raise ValueError("Invalid quarantine storage path.")
    return target_path


async def save_uploaded_file(file, filename: str) -> Tuple[Path, str, int]:
    """
    Safely writes uploaded bytes to quarantine storage.
    Enforces non-empty validation, maximum size limits, and non-executable read-only storage.
    """
    safe_name = sanitize_filename(filename)
    target_path = _quarantine_target_path(safe_name)

    total_bytes = 0
    chunk_size = 1024 * 1024  # 1MB chunks

    try:
        with open(target_path, "wb") as destination:
            while True:
                chunk = await file.read(chunk_size)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > MAX_UPLOAD_SIZE_BYTES:
                    destination.close()
                    _safe_unlink(target_path)
                    raise ValueError(
                        f"File size exceeds maximum allowed limit of {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)}MB."
                    )
                destination.write(chunk)

        if total_bytes == 0:
            _safe_unlink(target_path)
            raise ValueError("Uploaded file is empty (0 bytes).")

        _set_readonly(target_path)
        return target_path, safe_name, total_bytes
    except ValueError:
        raise
    except Exception:
        _safe_unlink(target_path)
        raise


def stage_bundled_sample(sample_path: Path, base_name: str) -> Tuple[Path, str]:
    """Copy a bundled test sample into non-executable quarantine storage."""
    safe_name = sanitize_filename(base_name)
    target_path = _quarantine_target_path(safe_name)
    shutil.copyfile(sample_path, target_path)
    _set_readonly(target_path)
    return target_path, safe_name


def _compute_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_static_analysis(
    file_path: Path,
    original_filename: str,
    submitted_by: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes the teammate's static analysis engine on the quarantined sample.
    Saves the investigation (or failure record) to SQLite and enforces retention policy.
    """
    config = AnalysisConfig(
        max_file_size_bytes=MAX_UPLOAD_SIZE_BYTES,
        min_string_length=4,
        max_strings_returned=1000,
        yara_rules_dir=DEFAULT_RULES_DIR,
        enable_strings=True,
        enable_yara=True,
    )

    retain_sample = settings.QUARANTINE_RETAIN_SAMPLES
    quarantine_ref = file_path.name if retain_sample else None

    try:
        report = analyze_file(str(file_path), config)
    except Exception as exc:
        logger.error("Static analysis failed for %s: %s", original_filename, type(exc).__name__)
        # Record failed analysis for auditability without leaking internal paths
        fail_id = uuid.uuid4().hex
        try:
            sha256 = _compute_sha256(file_path) if file_path.exists() else "N/A"
            size_bytes = file_path.stat().st_size if file_path.exists() else 0
        except OSError:
            sha256, size_bytes = "N/A", 0

        error_msg = "Static analysis engine encountered an error while parsing the sample."
        fail_report = {
            "analysis_id": fail_id,
            "status": "error",
            "analyzed_at_utc": utc_now_iso(),
            "analysis_duration_ms": 0.0,
            "file": {"name": original_filename, "size_bytes": size_bytes},
            "hashes": {"sha256": sha256},
            "file_type": {"type": "unknown"},
            "summary": {"verdict": "analysis_failed", "highest_severity": "info", "yara_match_count": 0},
            "error": error_msg,
        }
        save_investigation({
            "id": fail_id,
            "filename": original_filename,
            "sha256": sha256,
            "file_size": size_bytes,
            "file_type": "unknown",
            "verdict": "analysis_failed",
            "highest_severity": "info",
            "yara_match_count": 0,
            "iocs_count": 0,
            "status": "error",
            "duration_ms": 0.0,
            "created_at": fail_report["analyzed_at_utc"],
            "report": fail_report,
            "submitted_by": submitted_by,
            "quarantine_path": None,
            "error_message": error_msg,
        })
        _safe_unlink(file_path)
        raise RuntimeError(error_msg) from exc

    # Ensure display name is the investigator's original filename, not the quarantine path
    if isinstance(report.get("file"), dict):
        report["file"]["name"] = original_filename
        report["file"].pop("path", None)

    iocs_data = (report.get("strings") or {}).get("iocs") or {}
    total_iocs = sum(len(v) for v in iocs_data.values() if isinstance(v, list))

    hashes = report.get("hashes") or {}
    summary = report.get("summary") or {}
    file_type = (report.get("file_type") or {}).get("type") or "unknown"

    record = {
        "id": report.get("analysis_id") or uuid.uuid4().hex,
        "filename": original_filename,
        "sha256": hashes.get("sha256") or "N/A",
        "sha1": hashes.get("sha1"),
        "md5": hashes.get("md5"),
        "file_size": report.get("file", {}).get("size_bytes", 0),
        "file_type": file_type,
        "verdict": summary.get("verdict") or "not_assessed",
        "highest_severity": summary.get("highest_severity"),
        "yara_match_count": summary.get("yara_match_count", 0),
        "iocs_count": total_iocs,
        "status": report.get("status", "unknown"),
        "duration_ms": report.get("analysis_duration_ms", 0.0),
        "created_at": report.get("analyzed_at_utc"),
        "report": report,
        "submitted_by": submitted_by,
        "quarantine_path": quarantine_ref,
        "error_message": None,
    }

    save_investigation(record)

    if not retain_sample:
        _safe_unlink(file_path)

    logger.info(
        "Analysis complete: id=%s file=%s type=%s verdict=%s user=%s",
        record["id"][:8],
        original_filename,
        file_type,
        record["verdict"],
        submitted_by or "system",
    )
    return report


def cleanup_expired_quarantine(max_age_hours: Optional[int] = None) -> Dict[str, int]:
    """Remove quarantined artifacts older than retention threshold."""
    hours = settings.QUARANTINE_RETENTION_HOURS if max_age_hours is None else max_age_hours
    cutoff = time.time() - (hours * 3600)
    removed_files = 0
    freed_bytes = 0

    if not UPLOADS_DIR.exists():
        return {"removed_files": 0, "freed_bytes": 0}

    for entry in UPLOADS_DIR.iterdir():
        if not entry.is_file() or entry.name == ".gitkeep":
            continue
        try:
            st = entry.stat()
            if st.st_mtime <= cutoff:
                size = st.st_size
                if _safe_unlink(entry):
                    removed_files += 1
                    freed_bytes += size
        except OSError:
            continue

    logger.info("Quarantine cleanup: removed=%d freed_bytes=%d", removed_files, freed_bytes)
    return {"removed_files": removed_files, "freed_bytes": freed_bytes}


def validate_quarantine_ref(quarantine_ref: str) -> Path:
    """
    Validate that a stored quarantine reference is a safe, non-traversing
    `.quarantine` filename strictly inside UPLOADS_DIR.
    """
    if not quarantine_ref or not isinstance(quarantine_ref, str):
        raise ValueError("Invalid quarantine reference.")
    if "\x00" in quarantine_ref or "/" in quarantine_ref or "\\" in quarantine_ref or ".." in quarantine_ref:
        raise ValueError("Path traversal detected in quarantine reference.")
    if os.path.basename(quarantine_ref) != quarantine_ref:
        raise ValueError("Invalid quarantine filename.")
    if not quarantine_ref.endswith(".quarantine"):
        raise ValueError("Quarantine reference must target a .quarantine artifact.")

    uploads_root = UPLOADS_DIR.resolve()
    target = (UPLOADS_DIR / quarantine_ref).resolve()
    if uploads_root not in target.parents:
        raise ValueError("Quarantine path escapes quarantine directory.")
    return target


def delete_quarantined_sample(quarantine_ref: str) -> Dict[str, Any]:
    """
    Safely delete a single quarantined sample by validated reference.
    Handles missing files and OS errors without exposing internal paths.
    """
    target = validate_quarantine_ref(quarantine_ref)
    if not target.exists():
        logger.info("Quarantine artifact already missing: %s", target.name)
        return {"status": "missing", "deleted": False}
    if not target.is_file():
        raise ValueError("Quarantine target is not a regular file.")

    try:
        try:
            os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass
        target.unlink()
        logger.info("Quarantine artifact removed: %s", target.name)
        return {"status": "removed", "deleted": True}
    except OSError as exc:
        logger.error("Failed to remove quarantine artifact %s: %s", target.name, type(exc).__name__)
        return {"status": "error", "deleted": False}
