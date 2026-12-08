"""Turn what was collected into findings, indicators and a verdict.

These are heuristics over traffic metadata, so the verdict never goes above
"suspicious". Talking to an external address is normal and is not a finding.
"""
import ipaddress
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .collect import MAX_FAILED_PER_HOST

MAX_INDICATORS = {"ipv4": 5000, "ipv6": 5000, "domain": 5000, "url": 2000}
_LISTED = 50                                    # items named in one finding
NXDOMAIN_BURST = 15                             # different failed names from one host
UNUSUAL_PORTS = frozenset((1337, 4444, 4545, 5555, 6666, 6667, 9001, 9030, 31337))

_LOCAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "255.255.255.255/32", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
))
_LOCAL_SUFFIXES = (".arpa", ".local", ".localdomain", ".lan", ".home", ".internal")
_DOMAIN = re.compile(r"^(?=.{1,253}$)[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*\.([a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_SECOND_LEVEL = frozenset(("ac", "co", "com", "edu", "gov", "net", "org"))        # as in example.co.uk
_CONSONANT_RUN = re.compile(r"[bcdfghjklmnpqrstvwxz]{6}")


def _ip(value: str):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _is_local(address) -> bool:
    return any(address in network for network in _LOCAL_NETWORKS)


def _host_address(host: str):
    """The IP address a Host value names, if it names one."""
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    elif host.count(":") == 1:
        host = host.partition(":")[0]
    return _ip(host)


def _public_name(value: str) -> Optional[str]:
    """A DNS name that means something outside the local network, else None."""
    name = value.lower().rstrip(".")
    if name.count(":") == 1:
        name = name.partition(":")[0]
    if not _DOMAIN.match(name) or "." not in name or name.endswith(_LOCAL_SUFFIXES):
        return None
    return name


def looks_generated(name: str) -> bool:
    """Whether a public name looks machine-made. A hint only: it is often wrong either way."""
    parts = name.split(".")
    if any(len(part) >= 40 for part in parts):
        return True
    index = -3 if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL else -2
    label = parts[index]
    if label.startswith("xn--"):
        return False
    label = label.replace("-", "")
    if len(label) < 12:
        return False
    digits = sum(c.isdigit() for c in label)
    vowels = sum(c in "aeiouy" for c in label)
    return (vowels / len(label) < 0.2
            or (digits / len(label) >= 0.3 and digits < len(label))
            or _CONSONANT_RUN.search(label) is not None)


def _observed(collector) -> Iterator[Tuple[str, str]]:
    """Every (value, where it was seen), addresses and names mixed."""
    for connection in collector.connections.values():
        yield connection["src"], "network connection"
        yield connection["dst"], "network connection"
    for (name, _qtype), entry in collector.dns.items():
        yield name, "DNS query"
        for value in entry["answers"]:
            yield value, "DNS answer"
    for host in collector.hosts:
        address = _host_address(host)
        yield str(address) if address else host, "HTTP host"


def indicators(collector) -> Tuple[List[Dict[str, str]], List[str]]:
    """(indicators, warnings)."""
    found: Dict[str, Dict[str, str]] = {kind: {} for kind in MAX_INDICATORS}
    full = set()

    def add(kind: str, value: str, context: str) -> None:
        values = found[kind]
        if value in values:
            return
        if len(values) >= MAX_INDICATORS[kind]:
            full.add(kind)
        else:
            values[value] = context

    for value, context in _observed(collector):
        address = _ip(value)
        if address is None:
            name = _public_name(value)
            if name:
                add("domain", name, context)
        elif not _is_local(address):
            add(f"ipv{address.version}", str(address), context)
    for url in collector.urls:
        add("url", url, "HTTP request")

    items = [{"type": kind, "value": value, "severity": "info", "context": context}
             for kind, values in found.items() for value, context in values.items()]
    warnings = [f"More than {MAX_INDICATORS[kind]} {kind} indicators; the rest were left out."
                for kind in sorted(full)]
    return items, warnings


def _some(values: List[str], limit: int = 5) -> str:
    more = f" and {len(values) - limit} more" if len(values) > limit else ""
    return ", ".join(values[:limit]) + more


def findings(collector) -> List[Dict[str, Any]]:
    """At most one finding of each kind, so a noisy capture stays readable."""
    result: List[Dict[str, Any]] = []

    def add(key: str, severity: str, title: str, detail: str, context: Dict[str, Any]) -> None:
        result.append({"key": key, "severity": severity, "title": title, "detail": detail, "context": context})

    failing = {client: len(public) for client, names in collector.failed_lookups.items()
               if len(public := [n for n in names if _public_name(n)]) >= NXDOMAIN_BURST}
    if failing:
        add("net.nxdomain_burst", "medium", "Many lookups for names that do not exist",
            f"Failed lookups for {NXDOMAIN_BURST} or more different names: "
            + _some([f"{host} ({count}{' or more' if count >= MAX_FAILED_PER_HOST else ''})"
                     for host, count in failing.items()])
            + ". Malware that generates domain names does this; so can misconfigured software.",
            {"hosts": dict(list(failing.items())[:_LISTED])})

    ports: Dict[int, Dict[str, None]] = {}
    for connection in collector.connections.values():
        if connection["dport"] in UNUSUAL_PORTS:
            ports.setdefault(connection["dport"], {})[connection["dst"]] = None
    if ports:
        add("net.unusual_port", "low", "Traffic to an unusual port",
            "; ".join(f"port {port}: {_some(list(ports[port]))}" for port in sorted(ports))
            + ". These ports are often used by remote access tools, but also by ordinary services.",
            {"ports": sorted(ports)})

    generated = {}
    for (name, _qtype) in collector.dns:
        public = _public_name(name)
        if public and looks_generated(public):
            generated[public] = None
    for host in collector.hosts:
        public = _public_name(host)
        if public and looks_generated(public):
            generated[public] = None
    if generated:
        names = list(generated)
        add("net.unusual_domain", "low", "Domain names that look machine generated", _some(names),
            {"domains": names[:_LISTED], "count": len(names)})

    bare = [host for host in collector.hosts
            if (address := _host_address(host)) is not None and not _is_local(address)]
    if bare:
        add("net.http_ip_literal", "low", "HTTP requests to a bare IP address", _some(bare),
            {"hosts": bare[:_LISTED]})
    return result


def verdict(found: List[Dict[str, Any]], assessed: bool) -> Tuple[str, Optional[str]]:
    """(verdict, highest severity)."""
    if not assessed:
        return "not_assessed", None
    severities = {finding["severity"] for finding in found}
    if "medium" in severities:
        return "suspicious", "medium"
    if "low" in severities:
        return "informational", "low"
    return "no_detections", None
