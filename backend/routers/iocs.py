"""Indicators of compromise, and which evidence each was seen in."""
from typing import Optional

from fastapi import APIRouter, Depends

from . import page, page_params
from .. import store
from ..analyzers.result import IOC_TYPES
from ..auth import require_analyst
from ..database import db_session
from ..errors import InvalidRequest, NotFound

router = APIRouter(prefix="/api/iocs", tags=["indicators"])


@router.get("")
def list_iocs(_user: dict = Depends(require_analyst), bounds: tuple = Depends(page_params),
              type: Optional[str] = None, q: Optional[str] = None, case_id: Optional[str] = None):
    if type is not None and type not in IOC_TYPES:
        raise InvalidRequest(f"type must be one of: {', '.join(IOC_TYPES)}.")
    if q is not None and len(q) > 2048:
        raise InvalidRequest("q is too long.")
    with db_session() as conn:
        total, items = store.list_iocs(conn, type, q, case_id, *bounds)
    return page(total, items, bounds)


@router.get("/{ioc_id}")
def get_ioc(ioc_id: str, _user: dict = Depends(require_analyst), bounds: tuple = Depends(page_params)):
    """One indicator and a page of its sightings."""
    with db_session() as conn:
        # SQLite row ids: digits only, within 64 bits
        ioc = store.get_ioc(conn, int(ioc_id)) if ioc_id.isascii() and ioc_id.isdigit() and len(ioc_id) < 19 else None
        if not ioc:
            raise NotFound("Indicator not found.")
        total, items = store.list_sightings(conn, ioc["id"], *bounds)
        stored = store.stored_evidence_for(conn, ioc)
    return {**ioc, "stored_evidence": stored, "sightings": page(total, items, bounds)}
