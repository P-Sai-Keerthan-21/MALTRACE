
"""Day 2: printable string extraction (ASCII + UTF-16LE) and indicator discovery.

Uses a memory-mapped file (or an in-memory buffer), so large files do not blow up memory.
The sample is read as bytes only and never executed.
"""

import ipaddress
import mmap
import re
import zipfile
from pathlib import Path

from .config import AnalysisConfig
from .exceptions import ParserError
from .logger import get_logger
from .utils import safe_read_zip_member

log = get_logger("strings")

# ---- indicator patterns (applied to decoded strings) ----
_TLDS = (
    "com", "net", "org", "info", "biz", "ru", "cn", "su", "tk", "top", "xyz", "club",
    "online", "site", "pw", "onion"
)

_URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\^`{|}]{3,}", re.IGNORECASE)
_URL_TRAIL = ".,;:)]'\""

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24}\b"
)

_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")

# Lowercase only on purpose: avoids .NET namespaces such as "System.Net" or "ASP.NET".
_DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:"
    + "|".join(_TLDS)
    + r")\b"
)

_WINPATH_RE = re.compile(
    r"\b[A-Za-z]:\\(?:[^\\/:\*?\"<>|\r\n]{1,100}\\)*[^\\/:\*?\"<>|\r\n]{0,100}"
)


_UNIXPATH_RE = re.compile(
    r"(?<![\w./\\-])/(?:etc|bin|sbin|usr|tmp|var|dev|proc|home|root|opt|lib|sys)/[\w./-]{2,100}"
)


_REGISTRY_RE = re.compile(
    r"\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU)\\[\w\\ .\-{}]{2,200}"
    r"|\bSoftware\\Microsoft\\Windows(?: NT)?\\CurrentVersion\\[\w\\ .\-]{2,150}",
    re.IGNORECASE,
)

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+")

IOC_TYPES = (
    "urls",
    "ipv4",
    "domains",
    "emails",
    "windows_paths",
    "unix_paths",
    "registry_keys",
)

_API_CATEGORIES = {
    "process_injection": (
        "VirtualAllocEx",
        "WriteProcessMemory",
        "CreateRemoteThread",
        "NtUnmapViewOfSection",
        "SetThreadContext",
        "QueueUserAPC",
        "NtCreateThreadEx",
        "RtlCreateUserThread",
    ),
    "anti_analysis": (
        "IsDebuggerPresent",
        "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess",
        "NtSetInformationThread",
    ),
    "persistence": (
        "RegSetValueExA",
        "RegSetValueExW",
        "CreateServiceA",
        "CreateServiceW",
        "RegCreateKeyExA",
        "RegCreateKeyExW",
    ),
    "network": (
        "InternetOpenUrlA",
        "InternetOpenUrlW",
        "InternetReadFile",
        "URLDownloadToFileA",
        "URLDownloadToFileW",
        "WinHttpOpen",
        "HttpSendRequestA",
        "HttpSendRequestW",
    ),
    "execution": (
        "WinExec",
        "ShellExecuteA",
        "ShellExecuteW",
        "ShellExecuteExA",
        "ShellExecuteExW",
        "CreateProcessA",
        "CreateProcessW",
    ),
    "keylogging": (
        "SetWindowsHookExA",
        "SetWindowsHookExW",
        "GetAsyncKeyState",
        "GetKeyboardState",
    ),
    "privilege_and_crypto": (
        "AdjustTokenPrivileges",
        "LookupPrivilegeValueA",
        "LookupPrivilegeValueW",
        "CryptEncrypt",
        "CryptDecrypt",
        "CryptAcquireContextA",
        "CryptAcquireContextW",
    ),
    "linux_process_control": (
        "ptrace",
        "mprotect",
        "dup2",
        "execve",
        "setuid",
    ),
}

_API_TO_CATEGORY = {
    api: cat
    for cat, apis in _API_CATEGORIES.items()
    for api in apis
}

_COMMANDS = (
    "powershell",
    "cmd.exe /c",
    "cmd /c",
    "/bin/sh",
    "/bin/bash",
    "wget ",
    "curl ",
    "chmod +x",
    "base64 -d",
    "frombase64string",
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "certutil -urlcache",
    "bitsadmin",
    "schtasks /create",
    "vssadmin delete shadows",
    "mshta",
    "rundll32",
    "regsvr32",
    "nc -e",
    "bash -i",
)

_APK_MEMBER_RE = re.compile(r"^(AndroidManifest\.xml|classes\d*\.dex)$")


def _build_patterns(min_len: int):
    n = str(min_len).encode()
    ascii_re = re.compile(rb"[\x20-\x7e]{" + n + rb",}")
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){" + n + rb",}")
    return ascii_re, utf16_re


class _IndicatorCollector:
    def __init__(self, config: AnalysisConfig):
        self.ioc_cap = config.max_iocs_per_type
        self.indicator_cap = config.max_indicators_per_category
        self.iocs = {kind: {} for kind in IOC_TYPES}
        self.apis = {}
        self.commands = {}

    @staticmethod
    def _add(bucket: dict, value: str, offset: int, encoding: str, cap: int) -> None:
        if value and value not in bucket and len(bucket) < cap:
            bucket[value] = {
                "value": value,
                "offset": offset,
                "encoding": encoding,
            }

    def inspect(self, text: str, offset: int, encoding: str) -> None:
        t = text[:4096]

        if "://" in t:
            for m in _URL_RE.finditer(t):
                self._add(
                    self.iocs["urls"],
                    m.group().rstrip(_URL_TRAIL),
                    offset,
                    encoding,
                    self.ioc_cap,
                )

        if "@" in t:
            for m in _EMAIL_RE.finditer(t):
                self._add(
                    self.iocs["emails"],
                    m.group(),
                    offset,
                    encoding,
                    self.ioc_cap,
                )

        if "." in t:
            for m in _IPV4_RE.finditer(t):
                try:
                    ip = ipaddress.IPv4Address(m.group())
                except ValueError:
                    continue

                if not ip.is_unspecified:
                    self._add(
                        self.iocs["ipv4"],
                        m.group(),
                        offset,
                        encoding,
                        self.ioc_cap,
                    )

            for m in _DOMAIN_RE.finditer(t):
                self._add(
                    self.iocs["domains"],
                    m.group(),
                    offset,
                    encoding,
                    self.ioc_cap,
                )

        if ":\\" in t:
            for m in _WINPATH_RE.finditer(t):
                self._add(
                    self.iocs["windows_paths"],
                    m.group().rstrip(),
                    offset,
                    encoding,
                    self.ioc_cap,
                )

        if "/" in t:
            for m in _UNIXPATH_RE.finditer(t):
                self._add(
                    self.iocs["unix_paths"],
                    m.group(),
                    offset,
                    encoding,
                    self.ioc_cap,
                )

        if "\\" in t:
            for m in _REGISTRY_RE.finditer(t):
                self._add(
                    self.iocs["registry_keys"],
                    m.group().rstrip(),
                    offset,
                    encoding,
                    self.ioc_cap,
                )

        for token in _TOKEN_RE.findall(t):
            category = _API_TO_CATEGORY.get(token)
            if category:
                self._add(
                    self.apis.setdefault(category, {}),
                    token,
                    offset,
                    encoding,
                    self.indicator_cap,
                )

        lowered = t.lower()
        for command in _COMMANDS:
            if command in lowered:
                self._add(
                    self.commands,
                    command.strip(),
                    offset,
                    encoding,
                    self.indicator_cap,
                )

    def result(self) -> dict:
        return {
            "iocs": {
                kind: list(bucket.values())
                for kind, bucket in self.iocs.items()
            },
            "suspicious": {
                "note": "String-level observations only; they are not proof of behaviour.",
                "apis": {
                    cat: list(b.values())
                    for cat, b in sorted(self.apis.items())
                },
                "commands": list(self.commands.values()),
            },
        }


def analyze_buffer(buf, config: AnalysisConfig, max_returned: int = None) -> dict:
    """Extract strings from bytes or an mmap. Returns counts, capped string lists, IOCs and indicators."""

    limit = config.max_strings_returned if max_returned is None else max_returned
    ascii_re, utf16_re = _build_patterns(config.min_string_length)
    collector = _IndicatorCollector(config)

    counts = {"ascii": 0, "utf16le": 0}
    returned = {"ascii": [], "utf16le": []}
    scanned, truncated = 0, False

    for encoding, pattern, codec in (
        ("ascii", ascii_re, "ascii"),
        ("utf16le", utf16_re, "utf-16-le"),
    ):
        for match in pattern.finditer(buf):
            if scanned >= config.max_strings_scanned:
                truncated = True
                break

            scanned += 1
            text = match.group().decode(codec)
            offset = match.start()
            counts[encoding] += 1

            if len(returned[encoding]) < limit:
                returned[encoding].append({
                    "offset": offset,
                    "value": text[:config.max_string_value_length],
                })

            collector.inspect(text, offset, encoding)

        if truncated:
            break

    out = {
        "min_length": config.min_string_length,
        "counts": {
            **counts,
            "total": counts["ascii"] + counts["utf16le"],
        },
        "scan_truncated": truncated,
        "returned_limit": limit,
        "ascii": returned["ascii"],
        "utf16le": returned["utf16le"],
    }

    out.update(collector.result())
    return out


def extract_strings(path, config: AnalysisConfig) -> dict:
    with open(Path(path), "rb") as fh:
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            return analyze_buffer(mapped, config)


def extract_apk_member_strings(path, config: AnalysisConfig) -> dict:
    """APK contents are deflated, so strings of the container are mostly noise.
    Decompress the manifest and DEX files in memory (size-capped) and analyse those instead.
    """

    members = {}
    budget = config.zip_max_total_read_bytes

    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist()[:config.zip_max_entries]:
                name = info.filename

                if not _APK_MEMBER_RE.match(name) or name in members:
                    continue

                if budget <= 0:
                    members[name] = {"error": "total read budget exhausted"}
                    continue

                try:
                    data = safe_read_zip_member(
                        zf,
                        info,
                        config.zip_max_member_bytes,
                    )
                except ParserError as exc:
                    members[name] = {"error": str(exc)}
                    continue

                budget -= len(data)
                members[name] = analyze_buffer(
                    data,
                    config,
                    max_returned=200,
                )

    except (zipfile.BadZipFile, OSError) as exc:
        members["_container"] = {
            "error": f"Cannot open ZIP container: {exc}"
        }

    return members
