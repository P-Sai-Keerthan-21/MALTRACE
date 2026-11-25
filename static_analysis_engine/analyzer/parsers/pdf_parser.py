"""PDF inspection. Raw keyword scan + pypdf structure walk. No JavaScript is ever run."""
import io
import re
from pathlib import Path

from pypdf import PdfReader

from ..config import AnalysisConfig

_KEYWORDS = ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile", "URI", "SubmitForm",
             "GoToR", "RichMedia", "XFA", "AcroForm", "ObjStm", "Encrypt", "JBIG2Decode")
_KEYWORD_RES = {kw: re.compile(rb"/" + kw.encode() + rb"(?![A-Za-z0-9])") for kw in _KEYWORDS}
_URI_RE = re.compile(rb"/URI\s*\(([^)\r\n]{1,300})\)")
_VERSION_RE = re.compile(rb"%PDF-(\d\.\d)")


def parse_pdf(path: Path, config: AnalysisConfig) -> dict:
    data = Path(path).read_bytes()
    anomalies, warnings = [], []

    header_offset = data.find(b"%PDF-")
    version = _VERSION_RE.search(data[:1024])
    counts = {}
    for keyword, rx in _KEYWORD_RES.items():
        found = len(rx.findall(data))
        if found:
            counts[f"/{keyword}"] = found

    uris = []
    for m in _URI_RE.finditer(data):
        value = m.group(1).decode("latin-1")
        if value not in uris:
            uris.append(value)
        if len(uris) >= 50:
            break

    last_eof = data.rfind(b"%%EOF")
    trailing = len(data) - (last_eof + 5) if last_eof >= 0 else None

    if header_offset > 0:
        anomalies.append(f"PDF header found at offset {header_offset}, not 0 (data before header).")
    if "/JavaScript" in counts or "/JS" in counts:
        anomalies.append("Document contains JavaScript keywords.")
    if "/OpenAction" in counts or "/AA" in counts:
        anomalies.append("Document defines automatic actions (/OpenAction or /AA).")
    if "/Launch" in counts:
        anomalies.append("Document contains /Launch actions.")
    if "/EmbeddedFile" in counts:
        anomalies.append("Document embeds files.")
    if trailing is not None and trailing > 1024:
        anomalies.append(f"{trailing} bytes of data follow the final %%EOF marker.")
    if "/ObjStm" in counts:
        warnings.append("Object streams present: raw keyword counts may under-report hidden objects.")

    result = {
        "format": "pdf",
        "pdf_version": version.group(1).decode() if version else None,
        "header_offset": header_offset,
        "size_bytes": len(data),
        "eof_marker_count": data.count(b"%%EOF"),
        "keyword_counts": counts,
        "uris": uris,
        "encrypted": None,
        "page_count": None,
        "document_info": {},
        "has_open_action": None,
        "has_catalog_additional_actions": None,
        "has_javascript_name_tree": None,
        "has_embedded_files_name_tree": None,
        "has_acroform": None,
    }

    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        result["encrypted"] = bool(reader.is_encrypted)
        if reader.is_encrypted:
            try:
                reader.decrypt("")
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"Encrypted PDF could not be opened with an empty password: {exc}")
        result["page_count"] = len(reader.pages)
        meta = reader.metadata
        if meta:
            result["document_info"] = {str(k).lstrip("/"): str(v)[:300] for k, v in meta.items()}
        root = reader.trailer["/Root"]
        result["has_open_action"] = "/OpenAction" in root
        result["has_catalog_additional_actions"] = "/AA" in root
        result["has_acroform"] = "/AcroForm" in root
        names = root["/Names"] if "/Names" in root else {}
        result["has_javascript_name_tree"] = "/JavaScript" in names
        result["has_embedded_files_name_tree"] = "/EmbeddedFiles" in names
    except Exception as exc:  # noqa: BLE001 - malformed PDFs are expected input
        warnings.append(f"Structure parse incomplete: {type(exc).__name__}: {exc}")
        anomalies.append("PDF structure could not be fully parsed (malformed or deliberately corrupted).")

    result["anomalies"] = anomalies
    result["parser_warnings"] = warnings
    return result