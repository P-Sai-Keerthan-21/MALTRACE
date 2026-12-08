"""Evidence intake and storage.

Uploaded content is untrusted. It is stored once per SHA-256, under a name derived only
from that hash, read-only, and is never served back or executed.
"""
import hashlib
import os
import re
import threading
import uuid
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from . import analyzers, config, modules, services, store
from .config import settings
from .database import db_session
from .errors import Conflict, InvalidRequest, NotFound, TooLarge
from .logging_config import logger

KINDS = ("file", "pcap", "disk_image")
_PCAP_MAGIC = (
    b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",      # pcap, either byte order
    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",      # pcap with nanosecond times
    b"\x0a\x0d\x0d\x0a",                           # pcapng
)
_DISK_EXTENSIONS = (".dd", ".img", ".raw")
_STORED_PATH = re.compile(r"[0-9a-f]{2}/[0-9a-f]{64}\.quarantine")
_CHUNK = 1024 * 1024

# Held while evidence files are added, removed or committed to a job, so that a purge
# cannot delete a file another request is about to rely on (single server process).
storage_lock = threading.RLock()


def detect_kind(head: bytes, name: str) -> str:
    if head[:4] in _PCAP_MAGIC:
        return "pcap"
    if name.lower().endswith(_DISK_EXTENSIONS):
        return "disk_image"
    return "file"


def size_limit(kind: str) -> int:
    return {
        "file": settings.MAX_UPLOAD_SIZE_BYTES,
        "pcap": settings.MAX_PCAP_SIZE_BYTES,
        "disk_image": settings.MAX_DISK_IMAGE_SIZE_BYTES,
    }[kind]


def largest_size_limit() -> int:
    return max(size_limit(kind) for kind in KINDS)


def _receive(source: BinaryIO, name: str, kind: Optional[str], target: Path) -> Dict[str, Any]:
    """Copy the upload to ``target`` while hashing it and enforcing the limit for its kind."""
    hashes = (hashlib.sha256(), hashlib.sha1(), hashlib.md5())
    size = 0
    with open(target, "wb") as out:
        chunk = source.read(_CHUNK)
        kind = kind or detect_kind(chunk, name)
        limit = size_limit(kind)
        while chunk:
            size += len(chunk)
            if size > limit:
                raise TooLarge(f"File exceeds the {limit // (1024 * 1024)} MB limit for {kind} uploads.")
            for h in hashes:
                h.update(chunk)
            out.write(chunk)
            chunk = source.read(_CHUNK)
    if size == 0:
        raise InvalidRequest("Uploaded file is empty (0 bytes).")
    sha256, sha1, md5 = (h.hexdigest() for h in hashes)
    return {"kind": kind, "size": size, "sha256": sha256, "sha1": sha1, "md5": md5}


def _store(incoming: Path, sha256: str) -> str:
    """Move a received file into the content-addressed store. Returns its relative path."""
    relative = f"{sha256[:2]}/{sha256}.quarantine"
    target = config.EVIDENCE_DIR / relative
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        os.replace(incoming, target)
        services._set_readonly(target)
    return relative


def ingest(source: BinaryIO, filename: str, user: Dict[str, Any],
           case_id: Optional[str] = None, kind: Optional[str] = None) -> Dict[str, Any]:
    """Store an upload, record who submitted it, and queue the module for its kind."""
    if kind is not None and kind not in KINDS:
        raise InvalidRequest(f"kind must be one of: {', '.join(KINDS)}.")
    name = services.sanitize_filename(filename)
    incoming_dir = config.WORK_DIR / "incoming"
    incoming_dir.mkdir(parents=True, exist_ok=True)
    incoming = incoming_dir / f"{uuid.uuid4().hex}.part"

    try:
        received = _receive(source, name, kind, incoming)
        with storage_lock:
            if case_id is not None:
                with db_session() as conn:
                    if not store.case_exists(conn, case_id):
                        raise NotFound("Case not found.")
            relative = _store(incoming, received["sha256"])
            module = analyzers.AUTOMATIC_MODULE[received["kind"]]
            available, reason = modules.availability(module)

            with db_session() as conn:
                case_id = case_id or store.create_case(conn, name[:200], None, user)
                evidence_id, known = store.upsert_evidence(
                    conn, received["sha256"], received["sha1"], received["md5"], received["size"], relative)
                submission_id = store.add_submission(conn, evidence_id, case_id, name, received["kind"], user)
                jobs = []
                if available:
                    job_id = store.create_job(conn, submission_id, module, user)
                    jobs.append({"id": job_id, "module": module, "status": "queued"})
    finally:
        if incoming.exists():
            incoming.unlink()
    if not jobs:
        release_if_not_retained(evidence_id)

    logger.info("Evidence received: submission=%s kind=%s size=%d", submission_id[:8], received["kind"],
                received["size"])
    return {
        "case_id": case_id,
        "evidence_id": evidence_id,
        "submission_id": submission_id,
        "sha256": received["sha256"],
        "kind": received["kind"],
        "already_known": known,
        "jobs": jobs,
        "unavailable": [] if available else [{"module": module, "reason": reason}],
    }


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_stored(row: Dict[str, Any], refs) -> bool:
    """Whether a copy is on disk. Cheap: contents are verified only when a job uses it."""
    if row["stored_path"] and _STORED_PATH.fullmatch(row["stored_path"]):
        if (config.EVIDENCE_DIR / row["stored_path"]).is_file():
            return True
    for ref in refs:
        try:
            if services.validate_quarantine_ref(ref).is_file():
                return True
        except ValueError:
            continue
    return False


def _public(row: Dict[str, Any], refs) -> Dict[str, Any]:
    """What the API says about a file. Server paths are never included."""
    return {
        "id": row["id"], "sha256": row["sha256"], "sha1": row["sha1"], "md5": row["md5"],
        "size_bytes": row["size_bytes"], "first_seen_at": row["first_seen_at"], "purged_at": row["purged_at"],
        "purged_by": row["purged_by_name"], "stored": _is_stored(row, refs),
    }


def list_files(limit: int, offset: int) -> Tuple[int, List[Dict[str, Any]]]:
    with db_session() as conn:
        total, rows = store.list_evidence(conn, limit, offset)
        items = [{**_public(row, store.quarantine_refs(conn, row["sha256"])), "file_name": row["file_name"],
                  "kind": row["kind"], "submission_count": row["submission_count"]} for row in rows]
    return total, items


def describe(evidence_id: str) -> Dict[str, Any]:
    """One file with everyone who submitted it."""
    with db_session() as conn:
        row = store.get_evidence_row(conn, evidence_id)
        if not row:
            raise NotFound("Evidence not found.")
        return {**_public(row, store.quarantine_refs(conn, row["sha256"])),
                "submissions": store.list_submissions(conn, "evidence_id", evidence_id)}


def locate(evidence_id: str) -> Optional[Path]:
    """The file for this evidence: the stored copy, else a verified quarantine copy, else None."""
    with db_session() as conn:
        row = store.get_evidence_row(conn, evidence_id)
        if not row:
            return None
        refs = store.quarantine_refs(conn, row["sha256"])

    if row["stored_path"] and _STORED_PATH.fullmatch(row["stored_path"]):
        path = config.EVIDENCE_DIR / row["stored_path"]
        if path.is_file():
            return path
    for ref in refs:
        try:
            path = services.validate_quarantine_ref(ref)
        except ValueError:
            continue
        if path.is_file() and _hash_file(path) == row["sha256"]:
            return path
    return None


def _remove_copies(row: Dict[str, Any], refs) -> int:
    """Delete the stored file and any quarantine copies. Returns how many were removed."""
    paths = []
    if row["stored_path"] and _STORED_PATH.fullmatch(row["stored_path"]):
        paths.append(config.EVIDENCE_DIR / row["stored_path"])
    for ref in refs:
        try:
            paths.append(services.validate_quarantine_ref(ref))
        except ValueError:
            logger.warning("Ignoring invalid quarantine reference during removal")

    removed = 0
    for path in paths:
        if path.is_file():
            if not services._safe_unlink(path):
                raise Conflict("A stored copy of this evidence could not be removed; try again.")
            removed += 1
    return removed


def purge(evidence_id: str, actor: Dict[str, Any]) -> Dict[str, int]:
    """Remove every stored copy of the content. Hashes, submissions and results are kept."""
    with storage_lock:
        with db_session() as conn:
            row = store.get_evidence_row(conn, evidence_id)
            if not row:
                raise NotFound("Evidence not found.")
            if store.has_active_jobs(conn, evidence_id):
                raise Conflict("Analysis of this evidence is still queued or running.")
            refs = store.quarantine_refs(conn, row["sha256"])
        removed = _remove_copies(row, refs)
        with db_session() as conn:
            store.mark_purged(conn, evidence_id, actor["username"])
            store.forget_quarantine_copies(conn, row["sha256"])
    logger.info("Evidence purged: id=%s files=%d by=%s", evidence_id[:8], removed, actor["username"])
    return {"removed_files": removed}


def release_if_not_retained(evidence_id: str) -> None:
    """With QUARANTINE_RETAIN_SAMPLES off, drop the stored file once no job needs it."""
    if settings.QUARANTINE_RETAIN_SAMPLES:
        return
    with storage_lock:
        with db_session() as conn:
            row = store.get_evidence_row(conn, evidence_id)
            if not row or not row["stored_path"] or store.has_active_jobs(conn, evidence_id):
                return
        _remove_copies(row, [])
        with db_session() as conn:
            store.mark_purged(conn, evidence_id, "retention")
