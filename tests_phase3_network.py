"""Network capture analysis. Every capture is generated here; nothing is recorded traffic."""
import json
import random
import socket
import struct
import time

import dpkt
import pytest

from backend import errors, jobs, worker
from backend.analyzers import result as module_result
from backend.analyzers.network import NetworkAnalyzer
from backend.config import settings
from tests_phase3_core import platform  # noqa: F401 - a fixture

CLIENT, RESOLVER, SERVER = "192.168.1.10", "192.168.1.1", "203.0.113.50"
A, CNAME, TXT, AAAA, HTTPS = 1, 5, 16, 28, 65
SYN, SYNACK, ACK = dpkt.tcp.TH_SYN, dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, dpkt.tcp.TH_ACK


# ---------------------------------------------------------------- packet builders

def ip4(src, dst, proto, payload):
    packet = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=payload)
    packet.len = 20 + len(payload)
    return bytes(packet)


def ip6(src, dst, proto, payload):
    return bytes(dpkt.ip6.IP6(src=socket.inet_pton(socket.AF_INET6, src), dst=socket.inet_pton(socket.AF_INET6, dst),
                              nxt=proto, hlim=64, plen=len(payload), data=payload))


def ether(ip_packet, ethtype=0x0800):
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack(">H", ethtype) + ip_packet


def tcp(src, dst, sport, dport, data=b"", flags=ACK):
    return ether(ip4(src, dst, 6, bytes(dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, data=data))))


def udp_segment(sport, dport, data):
    return struct.pack(">HHHH", sport, dport, 8 + len(data), 0) + data


def udp(src, dst, sport, dport, data=b""):
    return ether(ip4(src, dst, 17, udp_segment(sport, dport, data)))


def labels(name):
    return b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00"


def dns(name, qtype=A, response=False, rcode=0, answers=()):
    flags = (0x8180 | rcode) if response else 0x0100
    message = struct.pack(">HHHHHH", 7, flags, 1, len(answers), 0, 0) + labels(name) + struct.pack(">HH", qtype, 1)
    for rtype, rdata in answers:
        message += b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 60, len(rdata)) + rdata
    return message


def query(name, client=CLIENT, qtype=A):
    return udp(client, RESOLVER, 50000, 53, dns(name, qtype))


def answer(name, client=CLIENT, rcode=0, answers=(), qtype=A):
    return udp(RESOLVER, client, 53, 50000, dns(name, qtype, True, rcode, answers))


def http(method="GET", path="/", headers=(("Host", "example.org"),), body=b""):
    lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def save(tmp_path, packets, linktype=1, writer="pcap", name="capture.quarantine"):
    path = tmp_path / name
    with open(path, "wb") as fh:
        out = (dpkt.pcapng.Writer if writer == "pcapng" else dpkt.pcap.Writer)(fh, linktype=linktype)
        for index, packet in enumerate(packets):
            out.writepkt(packet, ts=1_700_000_000 + index)
    return path


def analyze(path, **options):
    result = NetworkAnalyzer().run(path, "traffic.pcap", options)
    module_result.validate(result, "network")          # whatever the input, the shape holds
    return result


def run(tmp_path, packets, **options):
    return analyze(save(tmp_path, packets), **options)


# ----------------------------------------------------------- formats and layers

@pytest.mark.parametrize("writer", ["pcap", "pcapng"])
def test_reads_both_capture_formats(tmp_path, writer):
    result = analyze(save(tmp_path, [tcp(CLIENT, SERVER, 40000, 443, flags=SYN)], writer=writer))

    capture = result["details"]["capture"]
    assert result["status"] == "success"
    assert (capture["format"], capture["link_type"], capture["packets"]) == (writer, "ethernet", 1)
    assert capture["first_seen"] == "2023-11-14T22:13:20Z"


SYN_PACKET = ip4(CLIENT, SERVER, 6, bytes(dpkt.tcp.TCP(sport=40000, dport=443, flags=SYN)))


@pytest.mark.parametrize("linktype, frame, name", [
    (1, ether(SYN_PACKET), "ethernet"),
    (1, b"\x02" * 12 + struct.pack(">HHH", 0x8100, 7, 0x0800) + SYN_PACKET, "ethernet"),      # VLAN tag
    (113, struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 8, 0x0800) + SYN_PACKET, "linux_sll"),
    (276, struct.pack(">HHiHBB8s", 0x0800, 0, 1, 1, 0, 6, b"\x02" * 8) + SYN_PACKET, "linux_sll2"),
    (101, SYN_PACKET, "raw_ip"),
    (228, SYN_PACKET, "raw_ip"),
])
def test_link_layers(tmp_path, linktype, frame, name):
    result = analyze(save(tmp_path, [frame], linktype=linktype))

    assert result["details"]["capture"]["link_type"] == name
    (connection,) = result["details"]["connections"]
    assert (connection["src"], connection["dst"], connection["dport"]) == (CLIENT, SERVER, 443)


def test_ipv6_traffic(tmp_path):
    segment = bytes(dpkt.tcp.TCP(sport=40000, dport=443, flags=SYN))
    packet = ether(ip6("fd00::10", "2001:db8::50", 6, segment), 0x86DD)

    (connection,) = run(tmp_path, [packet])["details"]["connections"]

    assert (connection["src"], connection["dst"], connection["protocol"]) == ("fd00::10", "2001:db8::50", "TCP")


def test_other_protocols_are_counted(tmp_path):
    icmp = ether(ip4(CLIENT, SERVER, 1, b"\x08\x00" + bytes(6)))
    arp = ether(bytes(28), 0x0806)

    protocols = run(tmp_path, [icmp, arp, udp(CLIENT, SERVER, 1000, 2000)])["details"]["protocols"]

    assert protocols == {"ICMP": 1, "non_ip": 1, "UDP": 1}


# ------------------------------------------------------------------ connections

def test_both_directions_are_one_connection(tmp_path):
    packets = [tcp(CLIENT, SERVER, 40000, 443, flags=SYN), tcp(SERVER, CLIENT, 443, 40000, flags=SYNACK),
               tcp(CLIENT, SERVER, 40000, 443, b"x" * 100)]

    details = run(tmp_path, packets)["details"]

    (connection,) = details["connections"]
    assert (connection["src"], connection["sport"], connection["dst"], connection["dport"]) == (
        CLIENT, 40000, SERVER, 443)
    assert connection["packets"] == 3 and connection["bytes"] == sum(len(p) for p in packets)
    assert details["connection_count"] == 1


@pytest.mark.parametrize("first", [
    tcp(SERVER, CLIENT, 443, 40000, flags=SYNACK),             # the SYN was not captured
    tcp(SERVER, CLIENT, 443, 40000, b"data"),                  # capture started mid-connection
])
def test_the_service_side_is_the_destination(tmp_path, first):
    (connection,) = run(tmp_path, [first])["details"]["connections"]

    assert (connection["src"], connection["dst"], connection["dport"]) == (CLIENT, SERVER, 443)


# -------------------------------------------------------------------------- DNS

def test_dns_queries_and_answers(tmp_path):
    packets = [query("www.example.org"),
               answer("www.example.org", answers=[(CNAME, labels("edge.example.net")),
                                                  (A, socket.inet_aton(SERVER)),
                                                  (AAAA, socket.inet_pton(socket.AF_INET6, "2001:db8::7"))])]

    (entry,) = run(tmp_path, packets)["details"]["dns"]

    assert entry["name"] == "www.example.org" and entry["type"] == "A" and entry["queries"] == 1
    assert entry["clients"] == [CLIENT] and entry["rcodes"] == ["NOERROR"]
    assert entry["answers"] == ["edge.example.net", SERVER, "2001:db8::7"]


def test_record_types_the_parser_does_not_decode_lose_nothing(tmp_path):
    packets = [query("a.example.org", qtype=HTTPS),
               answer("a.example.org", qtype=HTTPS,
                      answers=[(HTTPS, b"\x00\x01\x00"), (A, socket.inet_aton(SERVER))])]

    (entry,) = run(tmp_path, packets)["details"]["dns"]

    assert entry["type"] == "HTTPS" and entry["answers"] == [SERVER]


def test_dns_over_tcp(tmp_path):
    message = dns("tcp.example.org")

    result = run(tmp_path, [tcp(CLIENT, RESOLVER, 40000, 53, struct.pack(">H", len(message)) + message)])

    assert [e["name"] for e in result["details"]["dns"]] == ["tcp.example.org"]


# ------------------------------------------------------------------------- HTTP

@pytest.mark.parametrize("port", [80, 8080, 4444])
def test_http_requests_on_any_port(tmp_path, port):
    request = http(path="/a?b=1", headers=[("Host", "files.example.org"), ("User-Agent", "agent/1")])

    (entry,) = run(tmp_path, [tcp(CLIENT, SERVER, 40000, port, request)])["details"]["http"]

    netloc = "files.example.org" + ("" if port == 80 else f":{port}")
    assert entry["url"] == f"http://{netloc}/a?b=1"
    assert (entry["method"], entry["user_agent"], entry["dst"], entry["dport"]) == ("GET", "agent/1", SERVER, port)


def test_credentials_and_cookies_are_never_stored(tmp_path):
    request = http("POST", "http://user:hunter2@example.org/login",
                   [("Host", "example.org"), ("Authorization", "Basic c2VjcmV0"), ("Cookie", "session=SECRET"),
                    ("X-Api-Key", "k-123"), ("Content-Type", "text/plain"), ("Content-Length", "5000")],
                   b"password=hunter2")                       # body continues in later packets

    result = run(tmp_path, [tcp(CLIENT, SERVER, 40000, 80, request)])

    (entry,) = result["details"]["http"]
    assert (entry["content_type"], entry["content_length"]) == ("text/plain", 5000)
    assert entry["url"] == "http://example.org/login"
    for secret in ("hunter2", "SECRET", "c2VjcmV0", "k-123"):
        assert secret not in str(result)


def test_payload_that_is_not_http_is_ignored(tmp_path):
    packets = [tcp(CLIENT, SERVER, 40000, 80, b"GETTING STARTED\r\n"), tcp(CLIENT, SERVER, 40000, 80, b"\x16\x03\x01")]

    assert run(tmp_path, packets)["details"]["http"] == []


# ----------------------------------------------------------- limits and damage

def test_packet_limit_gives_a_partial_result_that_says_so(tmp_path):
    result = run(tmp_path, [udp(CLIENT, SERVER, 1000, 2000)] * 5, max_packets=3)

    assert result["status"] == "partial"
    assert result["details"]["capture"]["packets"] == 3
    assert any("3 packets" in warning for warning in result["warnings"])


def test_connection_limit(tmp_path):
    packets = [udp(CLIENT, SERVER, 1000 + i, 2000) for i in range(5)]

    result = run(tmp_path, packets, max_connections=2)

    assert result["status"] == "partial" and result["details"]["connection_count"] == 2
    assert result["details"]["capture"]["packets"] == 5
    assert any("connections" in warning for warning in result["warnings"])


def test_time_budget(tmp_path):
    result = run(tmp_path, [udp(CLIENT, SERVER, 1000, 2000)] * 5000, time_budget_seconds=0)

    assert result["status"] == "partial" and result["details"]["capture"]["packets"] < 5000
    assert any("time" in warning for warning in result["warnings"])


def test_truncated_capture_keeps_what_was_read(tmp_path):
    path = save(tmp_path, [udp(CLIENT, SERVER, 1000, 2000)] * 3)
    path.write_bytes(path.read_bytes()[:-20])

    result = analyze(path)

    assert result["status"] == "partial" and result["details"]["capture"]["packets"] >= 2
    assert any("truncated" in warning for warning in result["warnings"])


def test_a_record_claiming_an_enormous_size_is_not_allocated(tmp_path):
    path = save(tmp_path, [udp(CLIENT, SERVER, 1000, 2000)])
    with open(path, "ab") as fh:
        fh.write(struct.pack("<IIII", 1_700_000_001, 0, 0xFFFFFFF0, 0xFFFFFFF0))

    result = analyze(path)

    assert result["status"] == "partial" and result["details"]["capture"]["packets"] == 1


@pytest.mark.parametrize("content", [
    b"this is not a capture", b"\xd4\xc3\xb2\xa1" + b"\x00" * 3, b"\x0a\x0d\x0d\x0a" + b"\xff" * 40, b"",
])
def test_not_a_capture(tmp_path, content):
    path = tmp_path / "x.quarantine"
    path.write_bytes(content)

    result = analyze(path)

    assert (result["status"], result["verdict"]) == ("error", "not_assessed")
    assert result["errors"] and str(tmp_path) not in str(result)


def test_unsupported_link_layer(tmp_path):
    result = analyze(save(tmp_path, [bytes(60)], linktype=105))          # 802.11

    assert result["status"] == "error" and "link type 105" in result["errors"][0]


@pytest.mark.parametrize("seed", range(25))
def test_damaged_packets_never_break_the_analyzer(tmp_path, seed):
    rng = random.Random(seed)
    good = [query("a.example.org"), answer("a.example.org", answers=[(A, socket.inet_aton(SERVER))]),
            tcp(CLIENT, SERVER, 40000, 80, http()),
            ether(ip6("fd00::1", "fd00::2", 0, bytes([6, 0]) + bytes(30)), 0x86DD)]
    packets = []
    for _ in range(200):
        data = bytearray(rng.choice(good))
        for _ in range(rng.randint(1, 12)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        packets.append(bytes(data[:rng.randint(0, len(data))]) if rng.random() < 0.3 else bytes(data))

    result = run(tmp_path, packets)

    assert result["status"] in ("success", "partial")
    assert result["details"]["capture"]["packets"] == 200


def test_limitations_are_stated(tmp_path):
    limitations = " ".join(run(tmp_path, [udp(CLIENT, SERVER, 1, 2)])["details"]["limitations"])

    assert "reassembl" in limitations and "TLS" in limitations and "PCAPNG" in limitations


# --------------------------------------------------------- findings and verdict

def findings(result):
    return {finding["key"]: finding for finding in result["findings"]}


def indicator_set(result):
    return {(item["type"], item["value"]) for item in result["indicators"]}


def lookups(names, client=CLIENT, rcode=3):
    return [answer(name, client=client, rcode=rcode) for name in names]


def test_ordinary_browsing_is_not_flagged(tmp_path):
    packets = []
    for name in ("facebook.com", "www.linkedin.com", "en.wikipedia.org", "lh3.googleusercontent.com",
                 "pagead2.googlesyndication.com", "www.msftconnecttest.com", "d1a2b3c4d5e6f7.cloudfront.net",
                 "news.bbc.co.uk", "xn--bcher-kva.example", "stackoverflow.com"):
        packets += [query(name), answer(name, answers=[(A, socket.inet_aton(SERVER))]),
                    tcp(CLIENT, SERVER, 40000, 443, flags=SYN),
                    tcp(CLIENT, SERVER, 40001, 80, http(headers=[("Host", name)]))]

    result = run(tmp_path, packets)

    assert result["findings"] == [] and result["highest_severity"] is None
    assert result["verdict"] == "no_detections"
    assert {item["severity"] for item in result["indicators"]} == {"info"}


def test_external_addresses_domains_and_urls_are_indicators(tmp_path):
    packets = [query("Files.Example.ORG"),
               answer("files.example.org", answers=[(CNAME, labels("edge.example.net")),
                                                    (A, socket.inet_aton("198.51.100.9")),
                                                    (A, socket.inet_aton("10.0.0.9"))]),
               tcp(CLIENT, SERVER, 40000, 8080, http(path="/x", headers=[("Host", "web.example.org:8080")])),
               tcp(CLIENT, SERVER, 40001, 80, http(headers=[("Host", "printer.local")])),
               query("wpad"), query("10.1.168.192.in-addr.arpa"),
               udp(CLIENT, "224.0.0.251", 5353, 5353)]

    found = indicator_set(run(tmp_path, packets))

    assert {("ipv4", SERVER), ("ipv4", "198.51.100.9"), ("domain", "files.example.org"),
            ("domain", "edge.example.net"), ("domain", "web.example.org"),
            ("url", "http://web.example.org:8080/x")} <= found
    assert {value for kind, value in found if kind == "ipv4"} == {SERVER, "198.51.100.9"}
    assert {value for kind, value in found if kind == "domain"} == {
        "files.example.org", "edge.example.net", "web.example.org"}


def test_ipv6_indicators(tmp_path):
    segment = bytes(dpkt.tcp.TCP(sport=40000, dport=443, flags=SYN))
    packet = ether(ip6("fe80::10", "2001:db8::50", 6, segment), 0x86DD)

    assert indicator_set(run(tmp_path, [packet])) == {("ipv6", "2001:db8::50")}


def test_unusual_destination_port(tmp_path):
    packets = [tcp(CLIENT, SERVER, 40000, 4444, flags=SYN), tcp(CLIENT, "198.51.100.9", 40001, 4444, flags=SYN),
               tcp(CLIENT, SERVER, 40002, 31337, flags=SYN)]

    result = run(tmp_path, packets)

    (finding,) = result["findings"]
    assert (finding["key"], finding["severity"]) == ("net.unusual_port", "low")
    assert finding["context"]["ports"] == [4444, 31337]
    assert "4444" in finding["detail"] and SERVER in finding["detail"]
    assert (result["verdict"], result["highest_severity"]) == ("informational", "low")


def test_a_client_port_on_the_list_is_not_unusual(tmp_path):
    result = run(tmp_path, [tcp(SERVER, CLIENT, 443, 4444, b"data"), tcp(CLIENT, SERVER, 5555, 443, flags=SYN)])

    assert result["findings"] == []


@pytest.mark.parametrize("name", [
    "xj4k9qz7vbn2m.com", "qkzjxvbnmwrt.net", "a1b2c3d4e5f6.org", "cdn.qkzjxvbnmwrt.co.uk",
    "m" * 20 + "a" * 20 + ".example.org",
])
def test_unusual_looking_domain(tmp_path, name):
    result = run(tmp_path, [query(name)])

    (finding,) = result["findings"]
    assert (finding["key"], finding["severity"]) == ("net.unusual_domain", "low")
    assert finding["context"]["domains"] == [name]
    assert result["verdict"] == "informational"


def test_many_unusual_domains_are_one_finding(tmp_path):
    result = run(tmp_path, [query(f"qkzjxvbnmw{i:03d}.net") for i in range(80)])

    (finding,) = result["findings"]
    assert finding["context"]["count"] == 80 and len(finding["context"]["domains"]) == 50


def test_many_failed_lookups_from_one_host(tmp_path):
    result = run(tmp_path, lookups(f"missing{i}.example.org" for i in range(15)))

    (finding,) = result["findings"]
    assert (finding["key"], finding["severity"]) == ("net.nxdomain_burst", "medium")
    assert finding["context"]["hosts"] == {CLIENT: 15}
    assert (result["verdict"], result["highest_severity"]) == ("suspicious", "medium")


@pytest.mark.parametrize("packets", [
    lookups(f"missing{i}.example.org" for i in range(14)),                       # below the threshold
    lookups(["missing.example.org"] * 30),                                       # one name, retried
    lookups(f"randomprobe{i}" for i in range(30)),                               # browser probes
    lookups(f"device{i}.local" for i in range(30)),
    [p for i in range(30) for p in lookups([f"m{i}.example.org"], client=f"10.0.0.{i + 1}")],   # many hosts
    lookups((f"ok{i}.example.org" for i in range(30)), rcode=0),
])
def test_ordinary_lookup_failures_are_not_flagged(tmp_path, packets):
    assert run(tmp_path, packets)["findings"] == []


@pytest.mark.parametrize("host", [SERVER, f"{SERVER}:8080", "[2001:db8::7]:81"])
def test_http_to_a_bare_external_address(tmp_path, host):
    result = run(tmp_path, [tcp(CLIENT, SERVER, 40000, 80, http(path="/p", headers=[("Host", host)]))])

    (finding,) = result["findings"]
    assert (finding["key"], finding["severity"]) == ("net.http_ip_literal", "low")
    assert finding["context"]["hosts"] == [host]
    assert not [value for kind, value in indicator_set(result) if kind == "domain"]


def test_http_without_a_host_header_uses_the_address(tmp_path):
    result = run(tmp_path, [tcp(CLIENT, SERVER, 40000, 80, http(headers=[]))])

    assert list(findings(result)) == ["net.http_ip_literal"]


def test_http_to_a_local_address_is_not_flagged(tmp_path):
    packet = tcp(CLIENT, RESOLVER, 40000, 80, http(headers=[("Host", RESOLVER)]))

    assert run(tmp_path, [packet])["findings"] == []


def test_heuristics_together_never_exceed_suspicious(tmp_path):
    packets = lookups(f"qkzjxvbnmw{i:03d}.net" for i in range(100)) + [
        tcp(CLIENT, SERVER, 40000, 4444, http(headers=[("Host", SERVER)]), flags=SYN)]

    result = run(tmp_path, packets)

    assert set(findings(result)) == {"net.unusual_port", "net.unusual_domain", "net.nxdomain_burst",
                                     "net.http_ip_literal"}
    assert (result["verdict"], result["highest_severity"]) == ("suspicious", "medium")


@pytest.mark.parametrize("packets", [[], [ether(bytes(28), 0x0806)]])
def test_nothing_to_assess(tmp_path, packets):
    assert run(tmp_path, packets)["verdict"] == "not_assessed"


def test_indicator_limit_is_reported(tmp_path, monkeypatch):
    from backend.analyzers.network import assess

    monkeypatch.setitem(assess.MAX_INDICATORS, "domain", 3)

    result = run(tmp_path, [query(f"host{i}.example.org") for i in range(5)])

    assert len([kind for kind, _ in indicator_set(result) if kind == "domain"]) == 3
    assert result["status"] == "partial" and any("domain" in warning for warning in result["warnings"])


# -------------------------------------------------------------- hostile results

def test_text_from_the_capture_is_plain_ascii(tmp_path):
    request = b"GET /caf\xe9/\x01 HTTP/1.1\r\nHost: h\xe9.example.org\r\nUser-Agent: \xff\xfe\r\n\r\n"

    (entry,) = run(tmp_path, [tcp(CLIENT, SERVER, 40000, 80, request)])["details"]["http"]

    assert entry["url"] == "http://h?.example.org/caf%E9/%01"
    assert entry["user_agent"] == "??"


def test_a_result_too_big_to_return_is_trimmed_and_says_so(tmp_path, monkeypatch):
    import backend.analyzers.network as network

    monkeypatch.setattr(network, "MAX_RESULT_BYTES", 20_000)
    packets = [tcp(CLIENT, SERVER, 40000, 80, http(path=f"/{i}/" + "a" * 600)) for i in range(60)]
    packets += [query(f"host{i}.example.org") for i in range(200)]

    result = run(tmp_path, packets)

    assert len(json.dumps(result)) <= 20_000
    assert result["status"] == "partial" and any("too large" in warning for warning in result["warnings"])
    assert result["details"]["http_request_count"] == 60 and result["details"]["capture"]["packets"] == 260
    assert result["details"]["http"] and result["details"]["dns"] and result["indicators"]


def test_the_result_budget_fits_the_worker_limit():
    import backend.analyzers.network as network

    assert network.MAX_RESULT_BYTES < worker.MAX_RESULT_BYTES


def test_remembered_failed_lookups_are_bounded(tmp_path):
    result = run(tmp_path, lookups(f"missing{i}.example.org" for i in range(150)))

    (finding,) = result["findings"]
    assert finding["context"]["hosts"] == {CLIENT: 100}
    assert "100 or more" in finding["detail"]


# ------------------------------------------------------------------ in the platform

CAPTURE_PACKETS = [query("beacon.example.org"), tcp(CLIENT, SERVER, 40000, 4444, flags=SYN),
                   udp(CLIENT, SERVER, 1000, 2000), udp(CLIENT, SERVER, 1001, 2000)]


def capture_bytes(tmp_path, packets=CAPTURE_PACKETS):
    return save(tmp_path, packets, name="source.pcap").read_bytes()


def test_uploading_a_capture_runs_network_analysis_in_a_worker(platform, tmp_path):
    uploaded = platform.ingest(capture_bytes(tmp_path), "traffic.pcap")
    assert [(j["module"], j["status"]) for j in uploaded["jobs"]] == [("network", "queued")]
    assert uploaded["unavailable"] == []

    jobs.run_pending()

    job = jobs.get_job(uploaded["jobs"][0]["id"])
    assert (job["status"], job["error"], job["verdict"], job["highest_severity"]) == (
        "success", None, "informational", "low")
    result = jobs.get_result(job["id"])
    assert result["details"]["capture"]["packets"] == 4
    assert platform.query("SELECT type, value FROM iocs ORDER BY type") == [
        ("domain", "beacon.example.org"), ("ipv4", SERVER)]


def test_server_limits_reach_the_analyzer(platform, tmp_path, monkeypatch):
    calls = []
    real = worker.run_in_child

    def recording(spec, path, name, options, work_dir, timeout, memory):
        calls.append((options, timeout))
        return real(spec, path, name, options, work_dir, timeout, memory)

    monkeypatch.setattr(worker, "run_in_child", recording)
    monkeypatch.setattr(settings, "NETWORK_MAX_PACKETS", 3)
    uploaded = platform.ingest(capture_bytes(tmp_path), "traffic.pcap")

    jobs.run_pending()

    ((options, timeout),) = calls
    assert options["max_packets"] == 3 and 0 < options["time_budget_seconds"] < timeout
    assert jobs.get_job(uploaded["jobs"][0]["id"])["status"] == "partial"


def test_asking_for_network_analysis_of_something_else_fails_cleanly(platform):
    uploaded = platform.ingest(b"just some text", "notes.txt")
    job = jobs.request_job(uploaded["submission_id"], "network", platform.analyst)

    jobs.run_pending()

    job = jobs.get_job(job["id"])
    assert job["status"] == "failed" and job["error"] == "The analyzer could not process this evidence."
    assert jobs.get_result(job["id"])["errors"] == ["This is not a readable PCAP or PCAPNG file."]


def test_network_analysis_has_its_size_limit_however_it_is_requested(platform, monkeypatch):
    uploaded = platform.ingest(b"x" * 200, "big.bin")
    monkeypatch.setattr(settings, "MAX_PCAP_SIZE_BYTES", 100)

    with pytest.raises(errors.TooLarge):
        jobs.request_job(uploaded["submission_id"], "network", platform.analyst)


# ----------------------------------------------------------------- crafted input

def test_http_on_the_dns_port_is_still_read(tmp_path):
    result = run(tmp_path, [tcp(CLIENT, SERVER, 40000, 53, http(path="/c2"))])

    assert [entry["url"] for entry in result["details"]["http"]] == ["http://example.org:53/c2"]


def test_a_message_claiming_many_questions_is_not_taken_as_dns(tmp_path):
    message = struct.pack(">HHHHHH", 7, 0x0100, 500, 0, 0, 0) + (labels("a.example.org") + b"\x00\x01\x00\x01") * 500

    assert run(tmp_path, [udp(CLIENT, RESOLVER, 50000, 53, message)])["details"]["dns"] == []


def pointer_chain_response(chain, answers):
    """Answers whose names all walk a long chain of compression pointers."""
    message = struct.pack(">HHHHHH", 7, 0x8180, 1, answers + 1, 0, 0) + labels("a.example.org") + b"\x00\x01\x00\x01"
    start = len(message) + 12
    pointers = struct.pack(">H", 0xC00C) + b"".join(
        struct.pack(">H", 0xC000 | (start + 2 * i)) for i in range(chain - 1))
    message += b"\xc0\x0c" + struct.pack(">HHIH", TXT, 1, 60, len(pointers)) + pointers
    end = struct.pack(">H", 0xC000 | (start + 2 * (chain - 1)))
    message += (end + struct.pack(">HHIH", A, 1, 60, 4) + bytes(4)) * answers
    return udp(RESOLVER, CLIENT, 53, 50000, message)


def test_a_packet_built_to_be_slow_to_parse_is_not(tmp_path):
    path = save(tmp_path, [pointer_chain_response(8000, 2000)])
    started = time.perf_counter()

    result = analyze(path)

    assert time.perf_counter() - started < 1.5
    assert [e["name"] for e in result["details"]["dns"]] == ["a.example.org"]


def test_the_time_budget_holds_when_every_packet_is_slow(tmp_path, monkeypatch):
    from backend.analyzers.network import collect

    monkeypatch.setattr(collect.Collector, "add", lambda *args: time.sleep(0.05))

    result = run(tmp_path, [udp(CLIENT, SERVER, 1000, 2000)] * 100, time_budget_seconds=0.2)

    assert result["status"] == "partial" and result["details"]["capture"]["packets"] < 20


def test_a_shortened_list_still_reports_its_total(tmp_path):
    details = run(tmp_path, [query(f"host{i}.example.org") for i in range(1005)])["details"]

    assert details["dns_count"] == 1005 and len(details["dns"]) == 1000
