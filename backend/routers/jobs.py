"""Analysis jobs and which modules can run."""
from typing import Optional

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field, StrictBool

from . import page, page_params
from .. import analyzers, audit, jobs, modules
from ..auth import require_analyst
from ..config import settings
from ..rate_limit import get_client_ip, rate_limiter

router = APIRouter(prefix="/api", tags=["jobs"])


class CreateJobRequest(BaseModel):
    submission_id: str = Field(..., min_length=1, max_length=64)
    module: str = Field(..., min_length=1, max_length=32)
    confirm_execution: StrictBool = False       # required for dynamic analysis


@router.get("/modules")
def list_modules(_user: dict = Depends(require_analyst)):
    listed = []
    for name in analyzers.MODULES:
        available, reason = modules.availability(name, check_connection=True)
        listed.append({"name": name, "available": available, "reason": reason})
    return listed


@router.post("/jobs", status_code=status.HTTP_202_ACCEPTED)
def create_job(payload: CreateJobRequest, request: Request, user: dict = Depends(require_analyst)):
    """Run (or re-run) a module on something already submitted."""
    rate_limiter.check(get_client_ip(request), "job_request", settings.RATE_LIMIT_ANALYZE_PER_MINUTE)
    job = jobs.request_job(payload.submission_id, payload.module, user,
                           confirm_execution=payload.confirm_execution)
    details = {"module": job["module"], "submission_id": job["submission_id"]}
    if job["module"] == "dynamic":
        details["confirm_execution"] = True
    audit.record("job_requested", user, request=request, object_type="job", object_id=job["id"], details=details)
    return job


@router.get("/jobs")
def list_jobs(
    _user: dict = Depends(require_analyst),
    bounds: tuple = Depends(page_params),
    status: Optional[str] = None,
    module: Optional[str] = None,
    submission_id: Optional[str] = None,
    case_id: Optional[str] = None,
):
    total, items = jobs.list_jobs(*bounds, status=status, module=module, submission_id=submission_id,
                                  case_id=case_id)
    return page(total, items, bounds)


@router.get("/jobs/{job_id}")
def get_job(job_id: str, _user: dict = Depends(require_analyst)):
    return jobs.get_job(job_id)


@router.get("/jobs/{job_id}/result")
def get_job_result(job_id: str, _user: dict = Depends(require_analyst)):
    return jobs.get_result(job_id)


@router.get("/jobs/{job_id}/disk-entries")
def list_disk_entries(job_id: str, _user: dict = Depends(require_analyst), bounds: tuple = Depends(page_params)):
    """The files found in a disk image, in the order they were read."""
    total, items = jobs.list_disk_entries(job_id, *bounds)
    return page(total, items, bounds)
