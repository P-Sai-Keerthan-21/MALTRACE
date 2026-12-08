"""Gather connections, DNS and HTTP from decoded packets. Every table has a size limit."""
import re
import socket
import struct
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

import dpkt

MAX_DNS_NAMES = 50_000
MAX_URLS = 2_000
MAX_HOSTS = 5_000
MAX_FAILED_PER_HOST = 100
_PER_ENTRY = 20                      # clients or answers kept for one name
_MAX_TEXT = 512
_MAX_URL = 2048
# Real messages stay far below these; a crafted one would otherwise take seconds to parse
_MAX_QUESTIONS = 4
_MAX_ANSWERS = 40

_NOT_PRINTABLE = re.compile(r"[^ -~]")
_URL_SAFE = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
              65: "HTTPS", 255: "ANY"}
_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
_REQUEST_LINE = re.compile(
    rb"^(GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND) ([^ \r\n]{1,8192}) HTTP/1\.[01]\r?\n")
# Everything else, notably cookies and credentials, is never read out of the capture
_KEPT_HEADERS = ("host", "user-agent", "content-type", "content-length")


def iso_time(timestamp: Optional[float]) -> Optional[str]:
    try:
        return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _text(value: str, limit: int = _MAX_TEXT) -> str:
    """Printable ASCII only, so a hostile capture cannot inflate the stored result."""
    return _NOT_PRINTABLE.sub("?", value[:limit])


def _url_text(url: str) -> str:
    """The URL with other bytes percent-encoded, as they were on the wire."""
    return quote(url, safe=_URL_SAFE, encoding="latin-1", errors="replace")[:_MAX_URL]


def _address(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)


def _from_service(flags: Optional[int], sport: int, dport: int) -> bool:
    """Whether the first packet seen of a connection came from the server side."""
    if flags is not None and flags & dpkt.tcp.TH_SYN:
        return bool(flags & dpkt.tcp.TH_ACK)
    return sport < 1024 <= dport or sport < 32768 <= dport


def parse_dns(data: bytes):
    """(is_response, rcode, [(name, type)], [answer]) of a standard query, else None.

    Only A, AAAA and CNAME answers are decoded; other record types are stepped over.
    """
    _ident, flags, questions_count, answer_count, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    if (flags >> 11) & 0xF or questions_count > _MAX_QUESTIONS:
        return None
    offset, questions, answers = 12, [], []
    for _ in range(questions_count):
        name, offset = dpkt.dns.unpack_name(data, offset)
        qtype, _qclass = struct.unpack(">HH", data[offset:offset + 4])
        offset += 4
        questions.append((_text(name.rstrip(".").lower(), 255), qtype))
    try:
        for _ in range(min(answer_count, _MAX_ANSWERS)):
            _name, offset = dpkt.dns.unpack_name(data, offset)
            rtype, _class, _ttl, length = struct.unpack(">HHIH", data[offset:offset + 10])
            offset += 10
            value = data[offset:offset + length]
            if (rtype, len(value)) in ((1, 4), (28, 16)):
                answers.append(_address(value))
            elif rtype == 5:
                answers.append(_text(dpkt.dns.unpack_name(data, offset)[0].rstrip(".").lower(), 255))
            offset += length
    except Exception:
        pass                          # a cut-off answer section still leaves the question
    return bool(flags & 0x8000), flags & 0xF, questions, answers


def parse_http_request(payload: bytes) -> Optional[Dict[str, Any]]:
    """Request line and a few headers from the first packet of a request, else None."""
    match = _REQUEST_LINE.match(payload)
    if not match:
        return None
    headers: Dict[str, str] = {}
    for line in payload[match.end():match.end() + 16384].split(b"\n"):
        line = line.strip()
        if not line:
            break
        key, _, value = line.partition(b":")
        key = key.decode("latin-1").strip().lower()
        if key in _KEPT_HEADERS and key not in headers:
            headers[key] = _text(value.decode("latin-1").strip())
    return {"method": match.group(1).decode(), "target": match.group(2).decode("latin-1"), "headers": headers}


def _host_and_url(request: Dict[str, Any], dst: str, dport: int):
    """(host as addressed, URL) with any user name or password removed."""
    target = request["target"]
    header = request["headers"].get("host", "").rpartition("@")[2]
    if request["method"] == "CONNECT":
        return target.rpartition("@")[2], None
    if target.lower().startswith(("http://", "https://")):
        try:
            parts = urlsplit(target)
        except ValueError:
            return header or dst, None
        netloc = parts.netloc.rpartition("@")[2]
        query = f"?{parts.query}" if parts.query else ""
        return netloc, f"{parts.scheme}://{netloc}{parts.path}{query}"
    address = f"[{dst}]" if ":" in dst else dst
    host = header or address
    if not target.startswith("/"):
        return host, None
    has_port = re.search(r":\d+$", host) is not None
    return host, f"http://{host}{'' if has_port or dport == 80 else f':{dport}'}{target}"


class Collector:
    def __init__(self, max_connections: int, max_http: int = 500) -> None:
        self.max_connections = max_connections
        self.max_http = max_http
        self.protocols: Dict[str, int] = {}
        self.connections: Dict[tuple, Dict[str, Any]] = {}
        self.dns: Dict[tuple, Dict[str, Any]] = {}
        self.failed_lookups: Dict[str, set] = {}          # client -> names answered NXDOMAIN
        self.http: List[Dict[str, Any]] = []
        self.http_total = 0
        self.urls: Dict[str, None] = {}                   # insertion-ordered set
        self.hosts: Dict[str, None] = {}
        self.dropped: set = set()                         # which limits were reached

    def count(self, protocol: str) -> None:
        self.protocols[protocol] = self.protocols.get(protocol, 0) + 1

    def add(self, timestamp: float, length: int, packet) -> None:
        number = packet.p
        self.count(_PROTOCOLS.get(number, f"IP-{number}"))
        src, dst = _address(packet.src), _address(packet.dst)
        segment = packet.data
        if number == 6 and isinstance(segment, dpkt.tcp.TCP):
            sport, dport, flags, payload = segment.sport, segment.dport, segment.flags, segment.data
        elif number == 17 and isinstance(segment, dpkt.udp.UDP):
            sport, dport, flags, payload = segment.sport, segment.dport, None, segment.data
        else:
            return
        protocol = _PROTOCOLS[number]
        self._connection(timestamp, length, protocol, (src, sport), (dst, dport), flags)

        payload = bytes(payload)
        if not payload:
            return
        # HTTP is recognised on every TCP port, the DNS one included
        if protocol == "TCP" and self._http(timestamp, payload, src, dst, dport):
            return
        if 53 in (sport, dport):
            if protocol == "TCP":
                if len(payload) < 2 or int.from_bytes(payload[:2], "big") > len(payload) - 2:
                    return
                payload = payload[2:]
            self._dns(payload, src, dst)

    def _connection(self, timestamp, length, protocol, source, destination, flags) -> None:
        key = (protocol,) + tuple(sorted((source, destination)))
        entry = self.connections.get(key)
        if entry is None:
            if len(self.connections) >= self.max_connections:
                self.dropped.add("connections")
                return
            if _from_service(flags, source[1], destination[1]):
                source, destination = destination, source
            entry = self.connections[key] = {
                "protocol": protocol, "src": source[0], "sport": source[1], "dst": destination[0],
                "dport": destination[1], "packets": 0, "bytes": 0, "first_seen": timestamp, "last_seen": timestamp,
            }
        entry["packets"] += 1
        entry["bytes"] += length
        entry["last_seen"] = timestamp

    def _dns(self, payload: bytes, src: str, dst: str) -> None:
        try:
            message = parse_dns(payload)
        except Exception:
            return
        if message is None:
            return
        is_response, rcode, questions, answers = message
        client = dst if is_response else src
        for name, qtype in questions:
            if not name:
                continue
            entry = self.dns.get((name, qtype))
            if entry is None:
                if len(self.dns) >= MAX_DNS_NAMES:
                    self.dropped.add("DNS names")
                    continue
                entry = self.dns[(name, qtype)] = {"queries": 0, "clients": {}, "rcodes": {}, "answers": {}}
            if len(entry["clients"]) < _PER_ENTRY:
                entry["clients"][client] = None
            if not is_response:
                entry["queries"] += 1
                continue
            entry["rcodes"][_RCODES.get(rcode, str(rcode))] = None
            for value in answers:
                if len(entry["answers"]) < _PER_ENTRY:
                    entry["answers"][value] = None
            if rcode == 3 and (client in self.failed_lookups or len(self.failed_lookups) < MAX_HOSTS):
                names = self.failed_lookups.setdefault(client, set())
                if len(names) < MAX_FAILED_PER_HOST:
                    names.add(name)

    def _http(self, timestamp, payload: bytes, src: str, dst: str, dport: int) -> bool:
        """Record the payload if it starts an HTTP request, and say whether it did."""
        request = parse_http_request(payload)
        if request is None:
            return False
        self.http_total += 1
        host, url = _host_and_url(request, dst, dport)
        host, url = _text(host), _url_text(url) if url else None
        if url and (url in self.urls or len(self.urls) < MAX_URLS):
            self.urls[url] = None
        if host and (host in self.hosts or len(self.hosts) < MAX_HOSTS):
            self.hosts[host] = None
        if len(self.http) >= self.max_http:
            return True
        length = request["headers"].get("content-length", "")
        self.http.append({
            "time": timestamp, "src": src, "dst": dst, "dport": dport, "method": request["method"], "host": host,
            "url": url, "user_agent": request["headers"].get("user-agent"),
            "content_type": request["headers"].get("content-type"),
            "content_length": int(length) if length.isdigit() and len(length) < 16 else None,
        })
        return True

    # ------------------------------------------------------------------- output

    def connection_list(self, limit: int = 500) -> List[Dict[str, Any]]:
        """The largest connections first."""
        largest = sorted(self.connections.values(), key=lambda c: -c["bytes"])[:limit]
        return [{**c, "first_seen": iso_time(c["first_seen"]), "last_seen": iso_time(c["last_seen"])}
                for c in largest]

    def dns_list(self, limit: int = 1000) -> List[Dict[str, Any]]:
        return [{"name": name, "type": _DNS_TYPES.get(qtype, f"TYPE{qtype}"), "queries": entry["queries"],
                 "clients": list(entry["clients"]), "rcodes": list(entry["rcodes"]),
                 "answers": list(entry["answers"])}
                for (name, qtype), entry in list(self.dns.items())[:limit]]

    def http_list(self) -> List[Dict[str, Any]]:
        return [{**request, "time": iso_time(request["time"])} for request in self.http]
