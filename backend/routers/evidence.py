"""Evidence upload, history and removal. Stored files are never served back."""
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile, status
from fastapi.concurrency import run_in_threadpool

from . import page, page_params
from .. import audit, evidence, jobs
from ..auth import require_admin, require_analyst
from ..config import settings
from ..errors import InvalidRequest
from ..rate_limit import get_client_ip, rate_limiter

router = APIRouter(prefix="/api/evidence", tags=["evidence"])


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def upload_evidence(
    request: Request,
    file: UploadFile = File(...),
    case_id: Optional[str] = Form(default=None),
    kind: Optional[str] = Form(default=None),
    user: dict = Depends(require_analyst),
):
    """Store the file and queue the analysis for its kind. Poll the returned job."""
    rate_limiter.check(get_client_ip(request), "evidence_upload", settings.RATE_LIMIT_ANALYZE_PER_MINUTE)
    if not file.filename:
        raise InvalidRequest("No file selected for analysis.")

    received = await run_in_threadpool(evidence.ingest, file.file, file.filename, user,
                                       case_id or None, kind or None)
    jobs.notify()
    await run_in_threadpool(
        audit.record, "evidence_uploaded", user, "success", request, "submission", received["submission_id"],
        {"sha256": received["sha256"], "kind": received["kind"]},
    )
    return received


@router.get("")
def list_evidence(_user: dict = Depends(require_analyst), bounds: tuple = Depends(page_params)):
    return page(*evidence.list_files(*bounds), bounds)


@router.get("/{evidence_id}")
def get_evidence(evidence_id: str, _user: dict = Depends(require_analyst)):
    return {**evidence.describe(evidence_id), "jobs": jobs.list_jobs(evidence_id=evidence_id)[1]}


@router.delete("/{evidence_id}")
def purge_evidence(evidence_id: str, request: Request, user: dict = Depends(require_admin)):
    """Delete every stored copy of the content. Hashes and results are kept."""
    removed = evidence.purge(evidence_id, user)
    audit.record("evidence_purged", user, request=request, object_type="evidence", object_id=evidence_id,
                 details=removed)
    return {"status": "success", **removed}
