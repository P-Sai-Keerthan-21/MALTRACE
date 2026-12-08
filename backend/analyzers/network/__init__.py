"""Network analysis of a capture file. Packets are only read, never replayed or executed.

The capture and collection modules need dpkt, so they are imported when a job runs:
the server must start without it and report the module as unavailable.
"""
import importlib.util
import json
import time
from pathlib import Path
from typing import Any, Dict, Tuple

from ..result import SCHEMA_VERSION

MAX_RESULT_BYTES = 15 * 1024 * 1024           # below what the worker process may return

LIMITATIONS = [
    "No TCP stream reassembly: HTTP and DNS over TCP are read from single packets.",
    "TLS traffic is not decrypted or inspected.",
    "Only DNS on port 53 and unencrypted HTTP/1.x requests are decoded.",
    "In PCAPNG files only the first interface's link type is used, and Simple Packet Blocks are skipped.",
    "URLs are shown as captured, including query strings, which can hold sensitive values.",
]


class NetworkAnalyzer:
    name = "network"

    def availability(self) -> Tuple[bool, str]:
        if importlib.util.find_spec("dpkt") is None:
            return False, "The dpkt package is not installed."
        return True, ""

    def run(self, path: Path, declared_name: str, options: Dict[str, Any]) -> Dict[str, Any]:
        from .capture import Capture, CaptureError

        with open(path, "rb") as fh:
            try:
                capture = Capture(fh)
            except CaptureError as exc:
                return _result("error", "not_assessed", errors=[str(exc)])
            return _analyze(capture, options)


def _analyze(capture, options: Dict[str, Any]) -> Dict[str, Any]:
    from . import assess
    from .capture import decode
    from .collect import Collector, iso_time

    max_packets = int(options.get("max_packets", 500_000))
    deadline = time.monotonic() + float(options.get("time_budget_seconds", 240))
    collector = Collector(int(options.get("max_connections", 100_000)))
    packets = total_bytes = ip_packets = 0
    first = last = None
    warnings = []

    for timestamp, frame in capture.packets():
        if packets >= max_packets:
            warnings.append(f"Stopped after the limit of {max_packets} packets; the rest was not analysed.")
            break
        if packets and time.monotonic() >= deadline:
            warnings.append(f"Stopped after {packets} packets: the time budget ran out.")
            break
        packets += 1
        total_bytes += len(frame)
        first = timestamp if first is None else min(first, timestamp)
        last = timestamp if last is None else max(last, timestamp)
        packet, reason = decode(capture.link_type, frame)
        if packet is None:
            collector.count(reason)
            continue
        ip_packets += 1
        try:
            collector.add(timestamp, len(frame), packet)
        except Exception:                         # untrusted input: one bad packet is only that
            collector.count("malformed")

    if capture.damaged:
        warnings.append(f"The capture is truncated or damaged; analysis stopped after {packets} packets.")
    for table in sorted(collector.dropped):
        warnings.append(f"Too many {table} to track them all; the rest were left out.")
    indicators, indicator_warnings = assess.indicators(collector)
    warnings += indicator_warnings
    findings = assess.findings(collector)
    verdict, highest_severity = assess.verdict(findings, ip_packets > 0)

    details = {
        "capture": {
            "format": capture.format, "link_type": capture.link_type, "packets": packets, "bytes": total_bytes,
            "first_seen": iso_time(first), "last_seen": iso_time(last),
        },
        "protocols": collector.protocols,
        "connection_count": len(collector.connections),
        "connections": collector.connection_list(),
        "dns_count": len(collector.dns),
        "dns": collector.dns_list(),
        "http_request_count": collector.http_total,
        "http": collector.http_list(),
        "limitations": LIMITATIONS,
    }
    return _fit(_result("partial" if warnings else "success", verdict, highest_severity=highest_severity,
                        findings=findings, indicators=indicators, details=details, warnings=warnings))


def _fit(result: Dict[str, Any]) -> Dict[str, Any]:
    """Shorten the longest lists until the result is small enough to return and store."""
    if len(json.dumps(result)) <= MAX_RESULT_BYTES:
        return result
    result["status"] = "partial"
    result["warnings"].append("The result was too large to keep everything; some entries were left out.")
    lists = [(result["details"], key) for key in ("connections", "dns", "http")] + [(result, "indicators")]
    while len(json.dumps(result)) > MAX_RESULT_BYTES:
        holder, key = max(lists, key=lambda item: len(json.dumps(item[0][item[1]])))
        if not holder[key]:
            break
        holder[key] = holder[key][:len(holder[key]) // 2]
    return result


def _result(status: str, verdict: str, **fields: Any) -> Dict[str, Any]:
    result = {
        "schema_version": SCHEMA_VERSION, "module": "network", "status": status, "verdict": verdict,
        "highest_severity": None, "findings": [], "indicators": [], "yara_matches": [], "details": {},
        "warnings": [], "errors": [],
    }
    result.update(fields)
    return result
