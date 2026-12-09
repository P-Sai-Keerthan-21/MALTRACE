"""Generating, reading and downloading case reports."""
import json
from typing import Optional

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field

from . import page, page_params
from .. import audit, report_html, reports, store
from ..auth import require_analyst
from ..database import db_session
from ..config import settings
from ..errors import InvalidRequest
from ..rate_limit import get_client_ip, rate_limiter

router = APIRouter(tags=["reports"])

_FORMATS = {"json": "application/json", "html": "text/html"}


class CreateReportRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    title: Optional[str] = Field(default=None, min_length=1, max_length=200)


@router.post("/api/cases/{case_id}/reports", status_code=status.HTTP_201_CREATED)
def create_report(case_id: str, payload: CreateReportRequest, request: Request,
                  user: dict = Depends(require_analyst)):
    rate_limiter.check(get_client_ip(request), "report_generate", settings.RATE_LIMIT_ANALYZE_PER_MINUTE)
    made = reports.generate(case_id, payload.title, user)
    audit.record("report_generated", user, request=request, object_type="report", object_id=made["id"],
                 details={"case_id": case_id})
    return made


@router.get("/api/reports")
def list_reports(_user: dict = Depends(require_analyst), bounds: tuple = Depends(page_params),
                 case_id: Optional[str] = None):
    with db_session() as conn:
        total, items = store.list_reports(conn, case_id, *bounds)
    return page(total, items, bounds)


@router.get("/api/reports/{report_id}")
def get_report(report_id: str, _user: dict = Depends(require_analyst)):
    return reports.read(report_id)


@router.get("/api/reports/{report_id}/download")
def download_report(report_id: str, request: Request, format: str = "json", user: dict = Depends(require_analyst)):
    if format not in _FORMATS:
        raise InvalidRequest("format must be json or html.")
    row = reports.stored(report_id)
    text = row["content_json"] if format == "json" else report_html.render(json.loads(row["content_json"]))
    audit.record("report_downloaded", user, request=request, object_type="report", object_id=row["id"],
                 details={"format": format})
    style = "; style-src 'unsafe-inline'" if format == "html" else ""
    return Response(content=text.encode(), media_type=_FORMATS[format], headers={
        # The name is made from the report's own ID: nothing in it comes from the request or the evidence
        "Content-Disposition": f'attachment; filename="maltrace-report-{row["id"]}.{format}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": f"sandbox; default-src 'none'{style}",
        "Cache-Control": "no-store",
    })
