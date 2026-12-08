"""API routes for cases, evidence, jobs, indicators, reports and the audit trail.

Lists are ``{"total", "items", "limit", "offset"}``. Errors are ``{"detail": ...}``.
"""
from typing import Any, Dict, List, Tuple

from ..errors import InvalidRequest


def page_params(limit: int = 50, offset: int = 0) -> Tuple[int, int]:
    if not 1 <= limit <= 200:
        raise InvalidRequest("limit must be between 1 and 200.")
    if offset < 0:
        raise InvalidRequest("offset must be non-negative.")
    return limit, offset


def page(total: int, items: List[Dict[str, Any]], bounds: Tuple[int, int]) -> Dict[str, Any]:
    return {"total": total, "items": items, "limit": bounds[0], "offset": bounds[1]}
