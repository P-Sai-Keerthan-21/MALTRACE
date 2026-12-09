"""Refuse unauthenticated or oversized evidence uploads before the body is read.

The framework parses a multipart body to disk before a route's own checks run, so
these two checks happen in front of it.
"""
from fastapi import HTTPException
from starlette.datastructures import Headers
from starlette.responses import JSONResponse

from . import evidence
from .auth import decode_access_token
from .config import settings

UPLOAD_PATH = "/api/evidence"
ORIGINAL_UPLOAD_PATH = "/api/analyze"           # the static analysis route the dashboard has always used
_MULTIPART_OVERHEAD = 64 * 1024
_TOO_LARGE = "The upload is larger than any evidence type allows."


class UploadGuard:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] not in (
                UPLOAD_PATH, ORIGINAL_UPLOAD_PATH):
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        scheme, _, token = headers.get("authorization", "").partition(" ")
        try:
            if scheme.lower() != "bearer" or not token:
                raise HTTPException(status_code=401, detail="Authentication required.")
            decode_access_token(token)
        except HTTPException as exc:
            await JSONResponse({"detail": exc.detail}, status_code=401,
                               headers={"WWW-Authenticate": "Bearer"})(scope, receive, send)
            return

        largest = evidence.largest_size_limit() if scope["path"] == UPLOAD_PATH else settings.MAX_UPLOAD_SIZE_BYTES
        limit = largest + _MULTIPART_OVERHEAD
        declared = headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            await JSONResponse({"detail": _TOO_LARGE}, status_code=413)(scope, receive, send)
            return

        received = 0

        async def limited_receive():
            nonlocal received
            message = await receive()
            received += len(message.get("body", b""))
            if received > limit:                     # a missing or false Content-Length
                raise HTTPException(status_code=413, detail=_TOO_LARGE)
            return message

        await self.app(scope, limited_receive, send)
