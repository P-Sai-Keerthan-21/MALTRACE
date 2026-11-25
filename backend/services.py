import os
import re
import sys
import uuid
from pathlib import Path
from typing import Tuple, Dict, Any

from .config import (
    UPLOADS_DIR,
    MAX_UPLOAD_SIZE_BYTES,
    STATIC_ENGINE_DIR
)
from .database import save_investigation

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
    """Sanitize filename to prevent path traversal and shell injection."""
    base = os.path.basename(filename)
    # Remove null bytes and non-printable characters
    cleaned = re.sub(r'[\x00-\x1f\x7f]', '', base)
    # Replace dangerous path characters
    cleaned = re.sub(r'[\\/:*?"<>|]', '_', cleaned)
    # If empty after cleanup, assign fallback
    return cleaned.strip() or f"sample_{uuid.uuid4().hex[:8]}.bin"


async def save_uploaded_file(file, filename: str) -> Tuple[Path, str, int]:
    """
    Safely writes uploaded bytes to quarantine storage.
    Enforces maximum size limits and non-executable storage.
    """
    safe_name = sanitize_filename(filename)
    unique_prefix = uuid.uuid4().hex
    quarantined_name = f"{unique_prefix}_{safe_name}"
    target_path = UPLOADS_DIR / quarantined_name

    total_bytes = 0
    chunk_size = 1024 * 1024  # 1MB chunks

    with open(target_path, "wb") as destination:
        while True:
            chunk = await file.read(chunk_size)
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > MAX_UPLOAD_SIZE_BYTES:
                destination.close()
                if target_path.exists():
                    target_path.unlink()
                raise ValueError(f"File size exceeds maximum allowed limit of {MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)}MB.")
            destination.write(chunk)

    return target_path, safe_name, total_bytes


def run_static_analysis(file_path: Path, original_filename: str) -> Dict[str, Any]:
    """
    Executes the teammate's static analysis engine on the quarantined sample.
    Saves the investigation to the SQLite database and returns the result.
    """
    config = AnalysisConfig(
        max_file_size_bytes=MAX_UPLOAD_SIZE_BYTES,
        min_string_length=4,
        max_strings_returned=1000,
        yara_rules_dir=DEFAULT_RULES_DIR,
        enable_strings=True,
        enable_yara=True
    )

    # Execute teammate's existing static analysis
    report = analyze_file(str(file_path), config)

    # Ensure display name is the investigator's original filename, not the quarantine path
    report["file"]["name"] = original_filename

    # Count total extracted IOCs
    iocs_data = (report.get("strings") or {}).get("iocs") or {}
    total_iocs = sum(len(v) for v in iocs_data.values() if isinstance(v, list))

    # Prepare database record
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
        "report": report
    }

    # Persist in SQLite
    save_investigation(record)

    # Safe file cleanup or quarantine retention
    # In sandbox/investigation environment, we remove temporary upload after analysis to save disk
    try:
        if file_path.exists():
            file_path.unlink()
    except Exception:
        pass

    return report
