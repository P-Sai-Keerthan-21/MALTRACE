"""Reduce a CAPE ``report.json`` to what the platform shows.

Everything in a report is untrusted: the sample controls names, paths, command lines and
traffic, so every value is type-checked, escaped and capped. Addresses and names of the
sandbox's own network and virtual machines are left out.
"""
import ipaddress
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from ..result import shown

LISTED = 200                       # entries kept in each list of a task
_MAX_INDICATOR = 2048
_DOMAIN = re.compile(r"(?:[A-Za-z0-9_-]{1,63}\.)+[A-Za-z0-9_-]{2,63}\.?")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_LOCAL_SUFFIXES = (".local", ".localdomain", ".lan", ".internal", ".home", ".arpa")


class InvalidReport(ValueError):
    pass


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _dicts(value: Any) -> List[dict]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _text(value: Any) -> Optional[str]:
    return shown(value) if isinstance(value, str) and value else None


def _texts(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [shown(item) for item in value if isinstance(item, str) and item][:LISTED]


def _number(value: Any):
    return value if type(value) in (int, float) and -1e15 < value < 1e15 else None


def public_address(value: Any) -> Optional[str]:
    """The address, if it is one on the public internet."""
    if not isinstance(value, str):
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    return str(address) if address.is_global and not address.is_multicast else None


def public_domain(value: Any) -> Optional[str]:
    if not isinstance(value, str) or len(value) > 253 or not _DOMAIN.fullmatch(value):
        return None
    name = value.rstrip(".").lower()
    if name.endswith(_LOCAL_SUFFIXES) or name.rsplit(".", 1)[-1].isdigit():
        return None
    return name


def _public_url(value: Any) -> Optional[str]:
    if not isinstance(value, str) or len(value) > _MAX_INDICATOR or not value.isprintable() or " " in value:
        return None
    try:
        parts = urlsplit(value)
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not (public_address(host) or public_domain(host)):
        return None
    return value


def sha256_of(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and _SHA256.fullmatch(value) else None


def _processes(behavior: dict) -> List[dict]:
    processes = _dicts(behavior.get("processes"))
    return [
        {
            "pid": _number(p.get("process_id")), "parent_pid": _number(p.get("parent_id")),
            "name": _text(p.get("process_name")), "command_line": _text(_dict(p.get("environ")).get("CommandLine")),
            "first_seen": _text(p.get("first_seen")),
            "api_calls": len(p["calls"]) if isinstance(p.get("calls"), list) else 0,
        }
        for p in processes[:LISTED]
    ]


def _network(network: dict) -> Dict[str, list]:
    domains, addresses, urls = {}, {}, {}          # dicts keep order and drop repeats
    dns, http, connections = [], [], {}

    for entry in _dicts(network.get("hosts")):
        if address := public_address(entry.get("ip")):
            addresses[address] = None
    for entry in _dicts(network.get("domains")):
        if name := public_domain(entry.get("domain")):
            domains[name] = None
    for entry in _dicts(network.get("dns")):
        if not (name := public_domain(entry.get("request"))):
            continue
        domains[name] = None
        answers = [public_address(a.get("data")) or public_domain(a.get("data"))
                   for a in _dicts(entry.get("answers"))[:LISTED]]
        dns.append({"request": name, "type": _text(entry.get("type")), "answers": [a for a in answers if a]})
    for entry in _dicts(network.get("http")):
        if url := _public_url(entry.get("uri")):
            urls[url] = None
            http.append({"method": _text(entry.get("method")), "url": url,
                         "user_agent": _text(entry.get("user-agent"))})
    for protocol in ("tcp", "udp"):
        for entry in _dicts(network.get(protocol)):
            address, port = public_address(entry.get("dst")), _number(entry.get("dport"))
            if address:
                addresses[address] = None
                connections[(protocol, address, port)] = None

    return {
        "domains": list(domains), "addresses": list(addresses), "urls": list(urls), "dns": dns[:LISTED],
        "http": http[:LISTED],
        "connections": [{"protocol": p, "address": a, "port": port} for p, a, port in list(connections)[:LISTED]],
    }


def _dropped(items: Any) -> List[dict]:
    files = []
    for item in _dicts(items)[:LISTED]:
        name = item.get("name")
        if isinstance(name, list):                  # CAPE lists every name a file was written under
            name = name[0] if name else None
        files.append({"name": _text(name), "size": _number(item.get("size")),
                      "sha256": sha256_of(item.get("sha256")), "type": _text(item.get("type"))})
    return files


def _payloads(cape: dict) -> List[dict]:
    return [
        {"type": _text(item.get("cape_type")), "size": _number(item.get("size")),
         "sha256": sha256_of(item.get("sha256")),
         "yara": [shown(y["name"], 200) for y in _dicts(item.get("cape_yara"))[:20] if _text(y.get("name"))]}
        for item in _dicts(cape.get("payloads"))[:LISTED]
    ]


def read(path: Path) -> Dict[str, Any]:
    """One task's report: ``task`` for the result, plus its signatures, families and network indicators."""
    try:
        with open(path, "rb") as handle:
            report = json.load(handle)
    except (ValueError, RecursionError):
        raise InvalidReport("not JSON") from None
    if not isinstance(report, dict) or not isinstance(report.get("info"), dict):
        raise InvalidReport("not a CAPE report")

    info, behavior, cape = report["info"], _dict(report.get("behavior")), _dict(report.get("CAPE"))
    summary, network = _dict(behavior.get("summary")), _network(_dict(report.get("network")))

    families: Dict[str, dict] = {}
    for item in _dicts(report.get("detections"))[:LISTED]:
        if name := _text(item.get("family")):
            found = families.setdefault(name, {})
            for detail in _dicts(item.get("details"))[:LISTED]:
                found.update((shown(source, 50), None) for source in list(detail)[:20])

    signatures = [
        {"name": shown(s["name"], 100), "description": _text(s.get("description")),
         "severity": s.get("severity") if type(s.get("severity")) is int else 0}
        for s in _dicts(report.get("signatures")) if _text(s.get("name"))
    ]
    configs = [key for config in _dicts(cape.get("configs"))[:LISTED] for key in config if not key.startswith("_")]

    task = {
        "sandbox_score": _number(report.get("malscore")),
        "package": _text(info.get("package")), "platform": _text(_dict(info.get("machine")).get("platform")),
        "started": _text(info.get("started")), "ended": _text(info.get("ended")),
        "duration_seconds": _number(info.get("duration")),
        "families": list(families), "signature_count": len(signatures),
        "process_count": len(_dicts(behavior.get("processes"))), "processes": _processes(behavior),
        "files_written": _texts(summary.get("write_files")), "files_deleted": _texts(summary.get("delete_files")),
        "registry_written": _texts(summary.get("write_keys")), "registry_deleted": _texts(summary.get("delete_keys")),
        "commands": _texts(summary.get("executed_commands")), "mutexes": _texts(summary.get("mutexes")),
        "services_created": _texts(summary.get("created_services")),
        "services_started": _texts(summary.get("started_services")),
        "domains": network["domains"][:LISTED], "dns": network["dns"], "http": network["http"],
        "connections": network["connections"],
        "dropped_files": _dropped(report.get("dropped")), "payloads": _payloads(cape),
        "config_families": list(dict.fromkeys(shown(name, 100) for name in configs))[:LISTED],
    }
    debug_errors = _dict(report.get("debug")).get("errors")
    return {"task": task, "signatures": signatures, "families": families, "network": network,
            "had_errors": bool(debug_errors)}
