"""A report as one self-contained HTML page, for reading and printing.

Almost everything in a report came from untrusted files, so every value is escaped, no
links are made, and addresses are "defanged" (hxxp, [.]) so they cannot be followed by
accident. The JSON download keeps the exact values.
"""
import re
from html import escape
from typing import Any, Dict, Iterable, List

from .analyzers.result import shown

_SCHEME = re.compile(r"(?i)\b(https?|ftps?)://")
_SAFE_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "ftps": "fxps"}
_URL = re.compile(r"([^:/?#]+://)([^/?#]*)(.*)", re.S)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
_NAME = re.compile(r"(?i)(?<![\w.-])(?:[a-z0-9_-]+\.)+[a-z]{2,63}(?![\w-])")
_NETWORK_MODULES = ("network", "dynamic")       # their text names hosts; elsewhere a dot is mostly a file name

_STYLE = """
body { font: 14px/1.45 system-ui, sans-serif; color: #111; margin: 2em auto; max-width: 70em; padding: 0 1em; }
h1 { font-size: 1.5em; } h2 { font-size: 1.15em; margin-top: 2em; border-bottom: 1px solid #999; }
table { border-collapse: collapse; width: 100%; } th, td { border: 1px solid #ccc; padding: 4px 6px; }
th { text-align: left; background: #eee; } td { vertical-align: top; overflow-wrap: anywhere; }
@media print { body { margin: 0; max-width: none; } tr { break-inside: avoid; } }
"""


def _dots(text: str) -> str:
    return text.replace(".", "[.]")


def _schemes(text: str) -> str:
    return _SCHEME.sub(lambda m: _SAFE_SCHEMES[m[1].lower()] + "://", text)


def _prose(text: Any, module: str = "") -> str:
    """Free text that may mention addresses."""
    text = _schemes(str(text or ""))
    text = _IPV4.sub(lambda m: _dots(m[0]), text)
    if module in _NETWORK_MODULES:
        text = _NAME.sub(lambda m: _dots(m[0]), text)
    return text


def _indicator(kind: str, value: str) -> str:
    if kind in ("domain", "ipv4"):
        return _dots(value)
    if kind == "ipv6":
        return value.replace(":", "[:]")
    if kind == "email":
        return _dots(value.replace("@", "[@]"))
    if kind == "url" and (parts := _URL.match(value)):
        return _schemes(parts[1] + _dots(parts[2]) + parts[3])
    return _schemes(value)


def _text(value: Any) -> str:
    """Safe HTML for a value: control and direction-override characters show as escapes."""
    if value is None or value == "":
        return "-"
    return "<br>".join(escape(shown(line, 4000)) for line in str(value).split("\n"))


def _table(headings: Iterable[str], rows: List[list]) -> str:
    if not rows:
        return "<p>None.</p>"
    head = "".join(f"<th>{escape(h)}</th>" for h in headings)
    body = "".join("<tr>" + "".join(f"<td>{_text(cell)}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _list(items: List[str]) -> str:
    return "<ul>" + "".join(f"<li>{_text(item)}</li>" for item in items) + "</ul>" if items else "<p>None.</p>"


def render(content: Dict[str, Any]) -> str:
    case, verdict = content["case"], content["assessment"]
    reasons = [
        [r["file_name"], r["module"], r["verdict"],
         "\n".join(_prose(f"{f['severity']}: {f['title']}", r["module"]) for f in r["findings"]),
         ", ".join(r["yara_rules"])]
        for r in verdict["reasons"]
    ]
    sections = [
        ("Why this verdict", _table(("File", "Module", "Verdict", "Findings", "YARA rules"), reasons)),
        ("What was analysed", _table(
            ("File", "Module", "Status", "Verdict", "Note"),
            [[c["file_name"], c["module"], c["status"], c["verdict"], _prose(c["note"])]
             for c in content["coverage"]])),
        ("Evidence", _table(
            ("File", "Kind", "Bytes", "Hashes", "Submitted", "Stored copy"),
            [[e["file_name"], e["kind"], e["size_bytes"],
              "\n".join(f"{name.upper()} {e[name]}" for name in ("sha256", "sha1", "md5") if e[name]),
              f"{e['submitted_at']} by {e['submitted_by'] or 'unknown'}",
              f"removed {e['purged_at']}" if e["purged_at"] else "kept"] for e in content["evidence"]])),
        ("Findings", _table(
            ("Severity", "Module", "File", "Finding", "Detail"),
            [[f["severity"], f["module"], f["file_name"], _prose(f["title"], f["module"]),
              _prose(f["detail"], f["module"])] for f in content["findings"]])),
        ("Indicators", _table(
            ("Type", "Value", "Severity", "Seen in", "Context"),
            [[i["type"], _indicator(i["type"], i["value"]), i["severity"], ", ".join(i["files"]),
              _prose(i["context"])] for i in content["indicators"]])),
        ("YARA matches", _table(
            ("Rule", "Severity", "File", "Target", "Description"),
            [[m["rule"], m["severity"], m["file_name"], m["target"], _prose(m["description"])]
             for m in content["yara_matches"]])),
        ("MITRE ATT&CK techniques", "<p>\"capability\" means the file contains what the technique needs; "
         "\"observed\" means the behaviour was seen in traffic or in the sandbox.</p>" + _table(
             ("Technique", "Name", "Tactic", "Basis", "File", "Evidence"),
             [[t["technique_id"], t["technique_name"], t["tactic"], t["basis"], t["file_name"], t["evidence_key"]]
              for t in content["attack_techniques"]])),
        ("Warnings and errors from the analysis", _list(
            [f"{n['file_name']} ({n['module']}): {_prose(message, n['module'])}"
             for n in content["analysis_notes"] for message in n["warnings"] + n["errors"]])),
        ("Limitations", _list(content["limitations"] + content["truncated"])),
    ]
    summary = _table(("Case", "Verdict", "Highest severity", "Generated", "By"), [[
        _prose(case["title"]), verdict["verdict"], verdict["highest_severity"], content["generated_at"],
        content["generated_by"]]])
    description = f"<p>{_text(_prose(case['description']))}</p>" if case["description"] else ""
    body = "".join(f"<h2>{escape(heading)}</h2>{html}" for heading, html in sections)
    title = _text(_prose(content["title"]))
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
        f"<title>{title}</title><style>{_STYLE}</style></head><body><h1>{title}</h1>"
        "<p>Addresses are shown defanged (hxxp, [.]) so they cannot be opened by accident.</p>"
        f"{summary}{description}{body}</body></html>"
    )
