"""The existing static analysis engine, seen as a platform module.

It runs inside the server (not in a child process) and keeps its own report format,
which is stored in the ``investigations`` table as before. ``to_module_result`` derives
the common view used for indicators, matches and correlation.
"""
from typing import Any, Dict, Tuple

from .result import SCHEMA_VERSION, SEVERITIES, VERDICTS

IOC_KEYS = {          # the engine's name -> the platform's indicator type
    "urls": "url", "ipv4": "ipv4", "domains": "domain", "emails": "email",
    "windows_paths": "windows_path", "unix_paths": "unix_path", "registry_keys": "registry_key",
}


class StaticAnalyzer:
    name = "static"

    def availability(self) -> Tuple[bool, str]:
        return True, ""


def _mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def to_module_result(report: Dict[str, Any]) -> Dict[str, Any]:
    summary = _mapping(report.get("summary"))
    strings = _mapping(report.get("strings"))

    indicators = []
    for block in [strings] + list(_mapping(strings.get("apk_members")).values()):
        for key, items in _mapping(_mapping(block).get("iocs")).items():
            for item in _list(items):
                if key in IOC_KEYS and isinstance(item, dict):
                    indicators.append({"type": IOC_KEYS[key], "value": item.get("value"),
                                       "severity": "info", "context": "static strings"})

    verdict = summary.get("verdict")
    severity = summary.get("highest_severity")
    status = report.get("status")
    return {
        "schema_version": SCHEMA_VERSION,
        "module": "static",
        "status": status if status in ("success", "partial") else "error",
        "verdict": verdict if verdict in VERDICTS else "not_assessed",
        "highest_severity": severity if severity in SEVERITIES else None,
        "findings": [{"key": "static.anomaly", "severity": "info", "title": text, "detail": text, "context": {}}
                     for text in _list(summary.get("anomalies"))],
        "indicators": indicators,
        "yara_matches": [m for m in _list(_mapping(report.get("yara")).get("matches"))
                         if isinstance(m, dict) and m.get("rule")],
        "details": {"file_type": _mapping(report.get("file_type")).get("type")},
        "warnings": _list(report.get("warnings")),
        "errors": _list(report.get("errors")),
    }
