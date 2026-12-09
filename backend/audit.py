"""Append-only record of who did what. Never pass passwords or tokens in ``details``."""
import sqlite3
from typing import Any, Dict, Optional

from fastapi import Request

from . import store
from .database import db_session
from .logging_config import logger
from .rate_limit import get_client_ip


def record(action: str, user: Optional[Dict[str, Any]] = None, outcome: str = "success",
           request: Optional[Request] = None, object_type: Optional[str] = None,
           object_id: Optional[str] = None, details: Optional[Dict[str, Any]] = None) -> None:
    """Write one audit event. A failure is logged rather than raised: the action has already happened."""
    user = user or {}
    try:
        with db_session() as conn:
            store.add_audit_event(conn, action, user.get("id"), user.get("username"), outcome, object_type,
                                  object_id, get_client_ip(request) if request else None, details)
    except sqlite3.Error as exc:
        logger.error("Audit event %s could not be recorded: %s", action, type(exc).__name__)
