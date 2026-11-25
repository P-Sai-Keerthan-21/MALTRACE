"""APK analysis via zipfile. Members are read into memory with hard limits; nothing is extracted or run."""
import hashlib
import re
import zipfile
from pathlib import Path

from ..config import AnalysisConfig
from ..exceptions import ParserError
from ..utils import safe_read_zip_member

_PERMISSION_RE = re.compile(
    r"(?:android\.permission|com\.android\.[a-z.]+\.permission|com\.google\.android\.[a-z.]+\.permission)"
    r"\.[A-Z][A-Z0-9_]+"
)
_DEX_RE = re.compile(r"^classes\d*\.dex$")
_AXML_MAGIC = b"\x03\x00\x08\x00"
_SENSITIVE = {
    "SEND_SMS", "READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "RECORD_AUDIO", "READ_CALL_LOG", "CALL_PHONE",
    "PROCESS_OUTGOING_CALLS", "SYSTEM_ALERT_WINDOW", "BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN",
    "REQUEST_INSTALL_PACKAGES", "READ_PHONE_STATE", "READ_PHONE_NUMBERS", "ACCESS_FINE_LOCATION", "CAMERA",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "RECEIVE_BOOT_COMPLETED", "GET_ACCOUNTS",
}


def _extract_permissions(data: bytes) -> list:
    """Permission names appear as UTF-16LE (binary XML) or ASCII/UTF-8 (text XML) strings."""
    found = set()
    for text in (data.decode("latin-1"),
                 data.decode("utf-16-le", errors="ignore"),
                 data[1:].decode("utf-16-le", errors="ignore")):
        found.update(_PERMISSION_RE.findall(text))
    return sorted(found)


def parse_apk(path: Path, config: AnalysisConfig) -> dict:
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as exc:
        raise ParserError(f"Invalid or corrupted APK/ZIP container: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > config.zip_max_entries:
            raise ParserError(f"Archive has {len(infos)} entries; limit is {config.zip_max_entries}.")

        anomalies, component_errors = [], []
        budget = config.zip_max_total_read_bytes

        def read_member(info):
            nonlocal budget
            if budget <= 0:
                component_errors.append({"member": info.filename, "error": "total read budget exhausted"})
                return None
            try:
                data = safe_read_zip_member(zf, info, config.zip_max_member_bytes)
            except ParserError as exc:
                component_errors.append({"member": info.filename, "error": str(exc)})
                return None
            budget -= len(data)
            return data

        names = [i.filename for i in infos]
        if len(set(names)) != len(names):
            anomalies.append("Archive contains duplicate entry names.")

        manifest, permissions = None, []
        dex_files, signature_files, native = [], [], []
        abis, assets, encrypted = set(), 0, 0
        total_uncompressed, max_ratio = 0, 0.0

        for info in infos:
            name = info.filename
            total_uncompressed += info.file_size
            if info.flag_bits & 0x1:
                encrypted += 1
            if name.startswith(("/", "\\")) or ".." in name.replace("\\", "/").split("/"):
                anomalies.append(f"Entry '{name}' has a path-traversal style name.")
            if info.compress_size > 0:
                ratio = info.file_size / info.compress_size
                if ratio > max_ratio:
                    max_ratio = ratio
                if ratio > config.zip_max_compression_ratio:
                    anomalies.append(f"Entry '{name}' has compression ratio {ratio:.0f}:1 (possible zip bomb).")

            upper = name.upper()
            parts = name.split("/")
            if name == "AndroidManifest.xml":
                data = read_member(info)
                if data is not None:
                    manifest = {"size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                "binary_xml": data[:4] == _AXML_MAGIC}
                    permissions = _extract_permissions(data)
            elif _DEX_RE.match(name):
                entry = {"name": name, "size_bytes": info.file_size, "sha256": None, "valid_dex_magic": None}
                data = read_member(info)
                if data is not None:
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                    entry["valid_dex_magic"] = data[:4] == b"dex\n"
                dex_files.append(entry)
            elif upper.startswith("META-INF/") and upper.endswith((".RSA", ".DSA", ".EC")):
                entry = {"name": name, "size_bytes": info.file_size, "sha256": None}
                data = read_member(info)
                if data is not None:
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                signature_files.append(entry)
            elif parts[0] == "lib" and len(parts) >= 3 and name.endswith(".so"):
                abis.add(parts[1])
                native.append(name)
            elif parts[0] == "assets":
                assets += 1

        v2_block = None
        start_dir = getattr(zf, "start_dir", None)
        if isinstance(start_dir, int) and start_dir > 0:
            try:
                with open(path, "rb") as fh:
                    fh.seek(max(0, start_dir - 64))
                    v2_block = b"APK Sig Block 42" in fh.read(64)
            except OSError:
                v2_block = None

    if manifest is None:
        anomalies.append("AndroidManifest.xml missing or unreadable.")
    if not dex_files:
        anomalies.append("No classes*.dex found.")
    if not signature_files and not v2_block:
        anomalies.append("No v1 signature files or v2+ signing block found (unsigned package).")
    if encrypted:
        anomalies.append(f"{encrypted} archive entries are encrypted.")

    return {
        "format": "apk",
        "entry_count": len(infos),
        "total_uncompressed_bytes": total_uncompressed,
        "max_compression_ratio": round(max_ratio, 1),
        "manifest": manifest,
        "permissions": permissions,
        "sensitive_permissions": sorted(p for p in permissions if p.rsplit(".", 1)[-1] in _SENSITIVE),
        "dex_files": dex_files,
        "native_libraries": {"count": len(native), "abis": sorted(abis), "files": native[:100]},
        "signing": {"v1_signature_files": signature_files, "v2_plus_signing_block_present": v2_block},
        "asset_count": assets,
        "component_errors": component_errors,
        "anomalies": anomalies,
    }