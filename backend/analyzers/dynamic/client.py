"""The few CAPEv2 ``apiv2`` calls the platform needs.

Error messages raised here are shown to API clients, so they never contain the sandbox's
address, the token or anything the sandbox said. That detail goes to the server log.
"""
import json
import logging
from pathlib import Path
from typing import Any, List, Optional

import httpx

log = logging.getLogger("ps02.sandbox")

SUCCESS_STATE = "reported"
FAILED_STATES = frozenset({"banned", "failed_analysis", "failed_processing", "failed_reporting"})

_MAX_ANSWER_BYTES = 1024 * 1024          # for everything except reports


class SandboxError(Exception):
    """``permanent``: asking again cannot help."""

    def __init__(self, message: str, permanent: bool = False) -> None:
        super().__init__(message)
        self.permanent = permanent


class CapeClient:
    def __init__(self, base_url: str, token: str = "", verify: Any = True, timeout: float = 60.0,
                 transport: Optional[httpx.BaseTransport] = None) -> None:
        headers = {"Authorization": f"Token {token}"} if token else {}
        # No redirects and no proxy taken from the environment: the token goes to the sandbox only
        self._http = httpx.Client(base_url=base_url.rstrip("/"), headers=headers, verify=verify, timeout=timeout,
                                  follow_redirects=False, trust_env=False, transport=transport)

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "CapeClient":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    # ---------------------------------------------------------------- requests

    def submit(self, path: Path, filename: str, *, timeout: int, route: str, machine: str = "") -> List[int]:
        """Send a file for execution. Never retried: that could run the sample twice."""
        # The route is always sent: without one CAPE may choose an outbound route by itself
        form = {"timeout": str(timeout), "route": route}
        if machine:
            form["machine"] = machine
        with open(path, "rb") as handle:
            data = self._json("POST", "/apiv2/tasks/create/file/", data=form,
                              files={"file": (filename, handle, "application/octet-stream")})
        task_ids = data.get("task_ids") if isinstance(data, dict) else None
        if not isinstance(task_ids, list) or not task_ids or not all(type(i) is int and i > 0 for i in task_ids):
            log.error("Sandbox accepted a submission but returned no usable task IDs")
            raise SandboxError("The sandbox did not accept the file.")
        return task_ids

    def status(self, task_id: int) -> str:
        data = self._json("GET", f"/apiv2/tasks/view/{int(task_id)}/")
        state = data.get("status") if isinstance(data, dict) else None
        if not isinstance(state, str):
            raise SandboxError("The sandbox returned an unexpected answer.")
        return state

    def download_report(self, task_id: int, destination: Path, max_bytes: int) -> None:
        """Stream the JSON report to ``destination``; nothing is left behind on failure."""
        complete = False
        try:
            with self._http.stream("GET", f"/apiv2/tasks/get/report/{int(task_id)}/") as response:
                self._check(response)
                if "json" not in response.headers.get("content-type", ""):
                    raise SandboxError("The sandbox did not return a report.")
                size = 0
                with open(destination, "wb") as out:
                    for chunk in response.iter_bytes():
                        size += len(chunk)
                        if size > max_bytes:
                            raise SandboxError("The sandbox report is too large to import.", permanent=True)
                        out.write(chunk)
            # Refusals arrive as a small JSON object with HTTP 200
            if size <= _MAX_ANSWER_BYTES:
                self._refusal(self._decode(destination.read_bytes()))
            complete = True
        except httpx.HTTPError as exc:
            raise self._unreachable(exc) from None
        finally:
            if not complete:
                destination.unlink(missing_ok=True)

    def server_status(self) -> Optional[dict]:
        """CAPE's own status: version, machines, tasks. ``None`` when the sandbox answers but does not
        offer this call (switched off in its api.conf, or an older version)."""
        try:
            response = self._http.get("/apiv2/cuckoo/status/")
        except httpx.HTTPError as exc:
            raise self._unreachable(exc) from None
        if response.status_code == 404:
            return None
        self._check(response)
        body = self._decode(response.content)
        if body.get("error"):
            return None
        data = body.get("data")
        return data if isinstance(data, dict) else None

    # ----------------------------------------------------------------- answers

    def _json(self, method: str, url: str, **kwargs) -> Any:
        try:
            response = self._http.request(method, url, **kwargs)
        except httpx.HTTPError as exc:
            raise self._unreachable(exc) from None
        self._check(response)
        body = self._decode(response.content)
        self._refusal(body)
        return body.get("data")

    @staticmethod
    def _unreachable(exc: Exception) -> SandboxError:
        log.warning("Sandbox request failed: %s", type(exc).__name__)
        return SandboxError("The sandbox could not be reached.")

    @staticmethod
    def _check(response: httpx.Response) -> None:
        if response.status_code in (401, 403):
            log.error("Sandbox refused the credentials (HTTP %s)", response.status_code)
            raise SandboxError("The sandbox refused the server's credentials.")
        if response.status_code != 200:
            log.error("Sandbox answered HTTP %s", response.status_code)
            raise SandboxError("The sandbox returned an unexpected answer.")

    @staticmethod
    def _decode(raw: bytes) -> dict:
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            raise SandboxError("The sandbox returned an unexpected answer.")
        return body

    @staticmethod
    def _refusal(body: dict) -> None:
        # CAPE reports success as "error": false or "error": []
        if body.get("error") and "error_value" in body:
            log.error("Sandbox refused the request: %.200r", body["error_value"])
            raise SandboxError("The sandbox refused the request.")
