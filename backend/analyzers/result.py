"""The ModuleResult every analysis module is reduced to (INTEGRATION_ARCHITECTURE.md, section 5)."""
from typing import Any, Dict, Iterator, Tuple

SCHEMA_VERSION = "1.0"
STATUSES = ("success", "partial", "error")
VERDICTS = ("not_assessed", "no_detections", "informational", "suspicious", "likely_malicious")
SEVERITIES = ("info", "low", "medium", "high", "critical")
IOC_TYPES = ("url", "ipv4", "ipv6", "domain", "email", "windows_path", "unix_path", "registry_key", "sha256")
_LISTS = ("findings", "indicators", "yara_matches", "warnings", "errors")


class InvalidResult(ValueError):
    pass


def validate(result: Any, module: str) -> Dict[str, Any]:
    """Check an analyzer's output before it is stored."""
    if not isinstance(result, dict):
        raise InvalidResult("result is not an object")
    if result.get("status") not in STATUSES:
        raise InvalidResult("unknown status")
    if result.get("verdict") not in VERDICTS:
        raise InvalidResult("unknown verdict")
    if result.get("highest_severity") not in SEVERITIES + (None,):
        raise InvalidResult("unknown severity")
    if any(not isinstance(result.get(key, []), list) for key in _LISTS):
        raise InvalidResult("a list field is not a list")
    if not isinstance(result.get("details", {}), dict):
        raise InvalidResult("details is not an object")
    cleaned = {key: result.get(key, []) for key in _LISTS}
    cleaned.update(
        schema_version=SCHEMA_VERSION, module=module, status=result["status"], verdict=result["verdict"],
        highest_severity=result.get("highest_severity"), details=result.get("details", {}),
    )
    return cleaned


def indicators(result: Dict[str, Any]) -> Iterator[Tuple[str, str, str, str]]:
    """Unique (type, value, severity, context); unknown types and empty values are dropped."""
    unique: Dict[Tuple[str, str], Tuple[str, str]] = {}
    for item in result.get("indicators", []):
        if not isinstance(item, dict):
            continue
        kind, value = item.get("type"), item.get("value")
        if kind not in IOC_TYPES or not isinstance(value, str):
            continue
        if kind == "domain":
            value = value.rstrip(".").lower()
        if not value:
            continue
        severity = item.get("severity") if item.get("severity") in SEVERITIES else "info"
        known = unique.get((kind, value))
        if known is None or SEVERITIES.index(severity) > SEVERITIES.index(known[0]):
            unique[(kind, value)] = (severity, item.get("context"))
    for (kind, value), (severity, context) in unique.items():
        yield kind, value, severity, context
