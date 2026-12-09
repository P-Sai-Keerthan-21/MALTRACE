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
from . import store
from .analyzers.result import hide_report_paths
from .analyzers.static import to_module_result
from .database import db_session, get_user_by_username, save_investigation, utc_now_iso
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


ENGINE_ERROR_MESSAGE = "Static analysis engine encountered an error while parsing the sample."


def analyze_sample(file_path: Path, original_filename: str) -> Dict[str, Any]:
    """Run the static engine on a stored file. Only reads the file; never removes it."""
    config = AnalysisConfig(
        max_file_size_bytes=MAX_UPLOAD_SIZE_BYTES,
        min_string_length=4,
        max_strings_returned=1000,
        yara_rules_dir=DEFAULT_RULES_DIR,
        enable_strings=True,
        enable_yara=True,
    )
    report = analyze_file(str(file_path), config, declared_name=original_filename)
    stored = [str(file_path), str(Path(file_path).resolve())]
    hide_report_paths(report, [(location, "<stored file>") for location in stored]
                      + [(location.replace("\\", "\\\\"), "<stored file>") for location in stored])
    # Ensure display name is the investigator's original filename, not the storage path
    if isinstance(report.get("file"), dict):
        report["file"]["name"] = original_filename
        report["file"].pop("path", None)
    return report


def failure_record(sha256: str, size_bytes: int, original_filename: str,
                   submitted_by: Optional[str]) -> Dict[str, Any]:
    """History entry for an analysis the engine could not complete."""
    fail_id = uuid.uuid4().hex
    fail_report = {
        "analysis_id": fail_id,
        "status": "error",
        "analyzed_at_utc": utc_now_iso(),
        "analysis_duration_ms": 0.0,
        "file": {"name": original_filename, "size_bytes": size_bytes},
        "hashes": {"sha256": sha256},
        "file_type": {"type": "unknown"},
        "summary": {"verdict": "analysis_failed", "highest_severity": "info", "yara_match_count": 0},
        "error": ENGINE_ERROR_MESSAGE,
    }
    return {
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
        "error_message": ENGINE_ERROR_MESSAGE,
    }


def build_record(report: Dict[str, Any], original_filename: str, submitted_by: Optional[str],
                 quarantine_ref: Optional[str] = None) -> Dict[str, Any]:
    """The ``investigations`` row for an engine report."""
    iocs_data = (report.get("strings") or {}).get("iocs") or {}
    total_iocs = sum(len(v) for v in iocs_data.values() if isinstance(v, list))

    hashes = report.get("hashes") or {}
    summary = report.get("summary") or {}
    file_type = (report.get("file_type") or {}).get("type") or "unknown"

    return {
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


def _link(conn, record: Dict[str, Any], report: Optional[Dict[str, Any]], user_id: Optional[str]) -> None:
    """Evidence, submission, job and findings for a history entry, as the migration links older ones."""
    sha256 = (record["sha256"] or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        return
    user = {"id": user_id, "username": record["submitted_by"]}
    evidence_id, _known = store.upsert_evidence(
        conn, sha256, record.get("sha1"), record.get("md5"), record.get("file_size") or 0, None)
    if record.get("quarantine_path"):
        store.clear_purge_mark(conn, evidence_id)
    store.add_submission(conn, evidence_id, None, record["filename"], "file", user, submission_id=record["id"])
    store.create_job(conn, record["id"], "static", user, status="running", job_id=record["id"])
    if report is not None:
        store.write_findings(conn, record["id"], to_module_result(report))
    status = record["status"] if record["status"] in ("success", "partial") else "failed"
    store.finish_job(conn, record["id"], status,
                     ENGINE_ERROR_MESSAGE if status == "failed" else None, record["id"])


def _save_and_link(record: Dict[str, Any], report: Optional[Dict[str, Any]] = None) -> None:
    """Save a history entry from the original routes together with the shared records.

    If linking fails the history entry is still saved, and the next server start links it.
    """
    try:
        user = get_user_by_username(record["submitted_by"]) if record["submitted_by"] else None
        with db_session() as conn:
            save_investigation(record, conn)
            _link(conn, record, report, user["id"] if user else None)
    except Exception as exc:
        logger.error("Could not link investigation %s: %s", record["id"][:8], type(exc).__name__)
        save_investigation(record)


def run_static_analysis(
    file_path: Path,
    original_filename: str,
    submitted_by: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes the teammate's static analysis engine on the quarantined sample.
    Saves the investigation (or failure record) to SQLite and enforces retention policy.
    """
    retain_sample = settings.QUARANTINE_RETAIN_SAMPLES

    try:
        report = analyze_sample(file_path, original_filename)
    except Exception as exc:
        logger.error("Static analysis failed for %s: %s", original_filename, type(exc).__name__)
        # Record failed analysis for auditability without leaking internal paths
        try:
            sha256 = _compute_sha256(file_path) if file_path.exists() else "N/A"
            size_bytes = file_path.stat().st_size if file_path.exists() else 0
        except OSError:
            sha256, size_bytes = "N/A", 0
        _save_and_link(failure_record(sha256, size_bytes, original_filename, submitted_by))
        _safe_unlink(file_path)
        raise RuntimeError(ENGINE_ERROR_MESSAGE) from exc

    record = build_record(report, original_filename, submitted_by,
                          file_path.name if retain_sample else None)
    _save_and_link(record, report)

    if not retain_sample:
        _safe_unlink(file_path)

    logger.info(
        "Analysis complete: id=%s file=%s type=%s verdict=%s user=%s",
        record["id"][:8],
        original_filename,
        record["file_type"],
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
