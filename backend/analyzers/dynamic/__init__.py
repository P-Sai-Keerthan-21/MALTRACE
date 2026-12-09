"""Dynamic analysis in an external CAPE sandbox. Nothing is ever executed on this machine.

``client`` talks to the sandbox. ``DynamicAnalyzer`` turns the reports it produced into a
ModuleResult; like the other parsers of untrusted data it runs in a limited child process.
Whether a sandbox is configured is the platform's business (``backend.sandbox``).
"""
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import report
from ..result import SCHEMA_VERSION, SEVERITIES, fit, shown

MAX_RESULT_BYTES = 15 * 1024 * 1024           # below what the worker process may return
_MAX_SIGNATURES = 100
_MAX_INDICATORS = 5000                        # of each type

LIMITATIONS = [
    "Results show what the sample did in one run of the sandbox. Malware can stay quiet when it detects a virtual "
    "machine, waits for a trigger or cannot reach its server.",
    "Network isolation of the virtual machine is set up on the sandbox host; the platform cannot check it.",
    "Traffic and files created by the guest operating system itself may appear among the indicators.",
    "Private and local network addresses and names are left out.",
]


class DynamicAnalyzer:
    name = "dynamic"

    def availability(self) -> Tuple[bool, str]:
        return True, ""

    def run(self, path: Path, declared_name: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """``path`` is a folder holding one ``report_<n>.json`` for each sandbox task that finished."""
        reports, errors = [], []
        for file in sorted(path.glob("report_*.json")):
            try:
                reports.append(report.read(file))
            except report.InvalidReport:
                errors.append("A sandbox report could not be read.")
        result = _combine(reports, errors, options)
        nested = [(task, key) for task in result["details"]["tasks"]
                  for key, value in task.items() if isinstance(value, list)]
        return fit(result, MAX_RESULT_BYTES, (), ("indicators", "findings", "yara_matches"), nested)


def _highest(severities):
    return max(severities, key=SEVERITIES.index, default=None)


def _level(severity: int) -> str:
    """CAPE signature severity runs from 1 to 3."""
    return "high" if severity >= 3 else {2: "medium", 1: "low"}.get(severity, "info")


def _findings(reports: List[dict], warnings: List[str]) -> List[Dict[str, Any]]:
    families: Dict[str, dict] = {}
    signatures: Dict[str, dict] = {}
    for item in reports:
        for name, sources in item["families"].items():
            families.setdefault(name, {}).update(sources)
        for signature in item["signatures"]:
            known = signatures.get(signature["name"])
            if known is None or signature["severity"] > known["severity"]:
                signatures[signature["name"]] = signature

    findings = []
    if families:
        sources = ", ".join(dict.fromkeys(source for found in families.values() for source in found))
        findings.append({
            "key": "dynamic.family", "severity": "high",
            "title": f"Malware family detected: {', '.join(list(families)[:5])}",
            "detail": f"Detected by: {sources}" if sources else "Detected by the sandbox",
            "context": {"families": list(families)[:50]},
        })
    ordered = sorted(signatures.values(), key=lambda s: -s["severity"])
    if len(ordered) > _MAX_SIGNATURES:
        warnings.append(f"Only the {_MAX_SIGNATURES} most severe sandbox signatures are listed.")
    for signature in ordered[:_MAX_SIGNATURES]:
        findings.append({
            "key": f"dynamic.signature.{signature['name']}", "severity": _level(signature["severity"]),
            "title": signature["description"] or signature["name"], "detail": signature["name"],
            "context": {"sandbox_severity": signature["severity"]},
        })
    return findings


def _indicators(reports: List[dict], warnings: List[str]) -> List[Dict[str, str]]:
    found: Dict[Tuple[str, str], Tuple[str, str]] = {}
    counts: Counter = Counter()
    capped = set()

    def add(kind: str, value: str, context: str, severity: str = "info") -> None:
        if not value:
            return
        known = found.get((kind, value))
        if known is None:
            if counts[kind] >= _MAX_INDICATORS:
                capped.add(kind)
                return
            counts[kind] += 1
        elif SEVERITIES.index(severity) <= SEVERITIES.index(known[0]):
            return
        found[(kind, value)] = (severity, context)

    for item in reports:
        network, task = item["network"], item["task"]
        for address in network["addresses"]:
            add("ipv6" if ":" in address else "ipv4", address, "contacted in the sandbox")
        for domain in network["domains"]:
            add("domain", domain, "looked up in the sandbox")
        for url in network["urls"]:
            add("url", url, "requested in the sandbox")
        for entry in task["dropped_files"]:
            add("sha256", entry["sha256"], "file written in the sandbox")
        for entry in task["payloads"]:
            add("sha256", entry["sha256"], "payload extracted in the sandbox", "medium")
    if capped:
        warnings.append(f"Only the first {_MAX_INDICATORS} indicators of each kind are kept.")
    return [{"type": kind, "value": value, "severity": severity, "context": context}
            for (kind, value), (severity, context) in found.items()]


def _yara(reports: List[dict]) -> List[Dict[str, Any]]:
    matches = {}
    for item in reports:
        for payload in item["task"]["payloads"]:
            for rule in payload["yara"]:
                matches[(rule, payload["sha256"])] = {
                    "rule": rule, "severity": "medium", "category": "sandbox_payload", "description": None,
                    "target": f"payload:{payload['sha256']}",
                }
    return list(matches.values())[:1000]


def _combine(reports: List[dict], errors: List[str], options: Dict[str, Any]) -> Dict[str, Any]:
    failed = options.get("failed_tasks") or 0
    unfinished = failed + len(errors)
    total = len(reports) + unfinished
    warnings: List[str] = []
    if reports and unfinished:
        warnings.append(f"{unfinished} of {total} sandbox tasks produced no usable report.")
    quiet = sum(1 for item in reports if not item["task"]["process_count"])
    if quiet:
        warnings.append("No process activity was recorded for a sandbox task; the file may not have run.")
    if any(item["had_errors"] for item in reports):
        warnings.append("The sandbox logged errors while analysing this file; results may be incomplete.")

    findings = _findings(reports, warnings)
    highest = _highest(finding["severity"] for finding in findings)
    if any(item["families"] for item in reports):
        verdict = "likely_malicious"
    elif highest == "high":
        verdict = "suspicious"
    elif findings:
        verdict = "informational"
    elif len(reports) > quiet:
        verdict = "no_detections"
    else:
        verdict = "not_assessed"

    status = "error" if not reports else "partial" if unfinished or quiet else "success"
    return {
        "schema_version": SCHEMA_VERSION, "module": "dynamic", "status": status, "verdict": verdict,
        "highest_severity": highest, "findings": findings, "indicators": _indicators(reports, warnings),
        "yara_matches": _yara(reports),
        "details": {
            "sandbox": "CAPE", "network_route": shown(options.get("network_route", ""), 64), "task_count": total,
            "tasks": [item["task"] for item in reports], "limitations": LIMITATIONS,
        },
        "warnings": warnings,
        "errors": errors if reports else errors or ["The sandbox produced no report."],
    }
