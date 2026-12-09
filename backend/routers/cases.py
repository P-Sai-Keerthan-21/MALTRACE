"""Cases group the evidence of one investigation."""
from typing import Optional

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, ConfigDict, Field

from . import page, page_params
from .. import audit, jobs, store
from ..auth import require_admin, require_analyst
from ..database import db_session
from ..errors import NotFound
from ..intel import assessment

router = APIRouter(prefix="/api/cases", tags=["cases"])


class CreateCaseRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    title: str = Field(..., min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, max_length=5000)


def _get(case_id: str) -> dict:
    with db_session() as conn:
        case = store.get_case(conn, case_id)
    if not case:
        raise NotFound("Case not found.")
    return case


@router.get("")
def list_cases(_user: dict = Depends(require_analyst), bounds: tuple = Depends(page_params)):
    with db_session() as conn:
        total, items = store.list_cases(conn, *bounds)
    return page(total, items, bounds)


@router.post("", status_code=status.HTTP_201_CREATED)
def create_case(payload: CreateCaseRequest, request: Request, user: dict = Depends(require_analyst)):
    with db_session() as conn:
        case_id = store.create_case(conn, payload.title, payload.description, user)
    audit.record("case_created", user, request=request, object_type="case", object_id=case_id)
    return _get(case_id)


@router.get("/{case_id}")
def get_case(case_id: str, _user: dict = Depends(require_analyst)):
    case = _get(case_id)
    with db_session() as conn:
        submissions = store.list_submissions(conn, "case_id", case_id)
    return {**case, "submissions": submissions, "jobs": jobs.list_jobs(case_id=case_id)[1],
            "assessment": assessment.assess(case_id)}


@router.delete("/{case_id}")
def delete_case(case_id: str, request: Request, user: dict = Depends(require_admin)):
    """Evidence and analysis history are kept."""
    with db_session() as conn:
        if not store.delete_case(conn, case_id):
            raise NotFound("Case not found.")
    audit.record("case_deleted", user, request=request, object_type="case", object_id=case_id)
    return {"status": "success"}
