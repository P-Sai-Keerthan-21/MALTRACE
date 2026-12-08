"""Reading the audit trail (admin only). There is no way to change it through the API."""
from typing import Optional

from fastapi import APIRouter, Depends

from . import page, page_params
from .. import store
from ..auth import require_admin
from ..database import db_session

router = APIRouter(prefix="/api/audit", tags=["audit"])


@router.get("")
def list_events(_admin: dict = Depends(require_admin), bounds: tuple = Depends(page_params),
                action: Optional[str] = None):
    with db_session() as conn:
        total, items = store.list_audit_events(conn, action, *bounds)
    return page(total, items, bounds)
