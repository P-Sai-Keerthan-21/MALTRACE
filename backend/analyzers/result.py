"""The ModuleResult every analysis module is reduced to (INTEGRATION_ARCHITECTURE.md, section 5)."""
import json
import re
from typing import Any, Dict, Iterable, Iterator, Tuple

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


def shown(text: Any, limit: int = 1024) -> str:
    """Untrusted text for display: control and direction-override characters become escapes."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(text)[:limit])


_STORED_FILE = re.compile(r"(?:[A-Za-z]:[\\/]|(?<![\w.:/])/)[^\s'\"]*\.quarantine\b")
_WINDOWS_PATH = re.compile(r"[A-Za-z]:[\\/][^\s'\"]*")
_POSIX_PATH = re.compile(r"(?<![\w.:/])/(?:[^\s'\"/]+/)+[^\s'\"]*")


def hide_paths(text: str, exact: Iterable[Tuple[str, str]] = ()) -> str:
    """Replace server locations in a message: the given (location, label) pairs first, then anything shaped
    like an absolute path. Stored evidence and quarantine files become "<stored file>"."""
    for location, label in exact:
        if location:
            text = text.replace(location, label)
    text = _STORED_FILE.sub("<stored file>", text)
    text = _WINDOWS_PATH.sub("<server path>", text)
    return _POSIX_PATH.sub("<server path>", text)


def hide_report_paths(report: Any, exact: Iterable[Tuple[str, str]] = ()) -> Any:
    """The static engine's error messages and warnings, without server paths. Changes ``report`` in place."""
    if not isinstance(report, dict):
        return report
    exact = list(exact)
    for item in report.get("errors") or []:
        if isinstance(item, dict) and isinstance(item.get("message"), str):
            item["message"] = hide_paths(item["message"], exact)
    if isinstance(report.get("warnings"), list):
        report["warnings"] = [hide_paths(w, exact) if isinstance(w, str) else w for w in report["warnings"]]
    return report


def fit(result: Dict[str, Any], limit: int, detail_keys: Tuple[str, ...],
        top_keys: Tuple[str, ...], nested=()) -> Dict[str, Any]:
    """Shorten the longest of the named lists until the result is small enough to return and store.

    ``nested`` names further lists as (dictionary inside the result, key) pairs.
    """
    if len(json.dumps(result)) <= limit:
        return result
    result["status"] = "partial" if result["status"] == "success" else result["status"]
    result["warnings"].append("The result was too large to keep everything; some entries were left out.")
    lists = [(result["details"], key) for key in detail_keys] + [(result, key) for key in top_keys]
    lists += list(nested)
    while len(json.dumps(result)) > limit:
        holder, key = max(lists, key=lambda item: len(json.dumps(item[0][item[1]])))
        if not holder[key]:
            break
        holder[key] = holder[key][:len(holder[key]) // 2]
    return result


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
