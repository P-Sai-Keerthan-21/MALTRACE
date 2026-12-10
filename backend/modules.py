"""Which analysis modules can run on this server, given what is installed and configured."""
import hashlib
import threading
import time
from pathlib import Path
from typing import Dict, Tuple
from urllib.parse import urlsplit

from . import analyzers
from .config import settings
from .logging_config import logger

NO_SANDBOX = "No sandbox is configured on this server."
STATUS_SECONDS = 60.0           # how long a sandbox connection result is remembered
STATUS_TIMEOUT_SECONDS = 5.0    # how long the connection check waits for the sandbox

_status: Dict[str, Tuple[float, Tuple[bool, str]]] = {}
_status_lock = threading.Lock()


def availability(name: str, check_connection: bool = False) -> Tuple[bool, str]:
    """``check_connection``: for dynamic analysis, also ask the sandbox whether it can run samples.

    Module status and new job requests check the connection. Jobs already waiting on the
    sandbox do not, so that a short outage does not fail them.
    """
    if name != "dynamic":
        return analyzers.availability(name)
    available, reason = _sandbox()
    if not available or not check_connection:
        return available, reason
    return _connection()


def _sandbox() -> Tuple[bool, str]:
    """The reasons are shown to API clients: they never repeat the settings themselves."""
    if not settings.SANDBOX_ENABLED or not settings.SANDBOX_API_URL.strip():
        return False, NO_SANDBOX
    if settings.SANDBOX_PROVIDER.strip().lower() != "cape":
        return False, "Only the CAPE sandbox is supported."
    try:
        url = urlsplit(settings.SANDBOX_API_URL.strip())
        usable = url.scheme in ("http", "https") and bool(url.hostname) and not (url.username or url.password)
    except ValueError:
        usable = False
    if not usable or (settings.SANDBOX_CA_BUNDLE and not Path(settings.SANDBOX_CA_BUNDLE).is_file()):
        return False, "The sandbox settings are invalid."
    if url.scheme != "https" and settings.ENVIRONMENT.strip().lower() == "production":
        return False, "In production the sandbox address must use https: the token and samples are sent to it."
    return True, ""


def _settings_key() -> str:
    """Changes whenever a setting that affects the connection changes. Not reversible."""
    parts = (settings.SANDBOX_API_URL.strip(), settings.SANDBOX_API_KEY.get_secret_value(),
             str(settings.SANDBOX_VERIFY_TLS), settings.SANDBOX_CA_BUNDLE)
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def _connection() -> Tuple[bool, str]:
    key = _settings_key()
    with _status_lock:
        known = _status.get(key)
        if known and time.monotonic() - known[0] < STATUS_SECONDS:
            return known[1]
    answer = _ask_sandbox()
    with _status_lock:
        _status.clear()                 # only the current settings matter
        _status[key] = (time.monotonic(), answer)
    return answer


def _ask_sandbox() -> Tuple[bool, str]:
    from . import sandbox               # imported here: sandbox imports this module
    from .analyzers.dynamic.client import SandboxError

    try:
        with sandbox._client(timeout=STATUS_TIMEOUT_SECONDS) as client:
            status = client.server_status()
    except SandboxError as exc:         # its messages never contain the address or the token
        return False, str(exc)
    machines = status.get("machines") if isinstance(status, dict) else None
    if isinstance(machines, dict) and machines.get("total") == 0:
        return False, "The sandbox reports no analysis machines."
    if status is None:
        logger.info("Sandbox answered; its status call is not offered, so its machines are not known")
    return True, ""


def forget_sandbox_status() -> None:
    """Drop the remembered sandbox connection result."""
    with _status_lock:
        _status.clear()
