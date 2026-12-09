"""Which analysis modules can run on this server, given what is installed and configured."""
from pathlib import Path
from typing import Tuple
from urllib.parse import urlsplit

from . import analyzers
from .config import settings

NO_SANDBOX = "No sandbox is configured on this server."


def availability(name: str) -> Tuple[bool, str]:
    return _sandbox() if name == "dynamic" else analyzers.availability(name)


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
