"""Magic-byte file type detection (never trusts the extension)."""
import struct
import zipfile
from pathlib import Path

_TYPE_INFO = {
    "pe": ("Windows Portable Executable (EXE/DLL/SYS)", "application/vnd.microsoft.portable-executable"),
    "dos_mz": ("DOS/MZ executable without a valid PE header", "application/x-dosexec"),
    "elf": ("ELF executable or shared object", "application/x-elf"),
    "pdf": ("PDF document", "application/pdf"),
    "apk": ("Android application package", "application/vnd.android.package-archive"),
    "zip": ("ZIP archive", "application/zip"),
    "unknown": ("Unrecognised format", "application/octet-stream"),
}

_EXTENSION_TO_TYPE = {
    **{ext: "pe" for ext in (".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi")},
    **{ext: "elf" for ext in (".so", ".elf", ".o", ".ko", ".out")},
    ".pdf": "pdf", ".apk": "apk", ".zip": "zip", ".jar": "zip",
}
_PARSEABLE = {"pe", "elf", "pdf", "apk"}


def _classify_zip(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as zf:
            names = set(zf.namelist())
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError):
        return "unknown"
    has_manifest = "AndroidManifest.xml" in names
    has_dex = any(n.startswith("classes") and n.endswith(".dex") for n in names)
    return "apk" if has_manifest and has_dex else "zip"


def detect_file_type(path, size: int, declared_name: str = None) -> dict:
    path = Path(path)
    detected = "unknown"
    with open(path, "rb") as fh:
        head = fh.read(4096)
        if head.startswith(b"MZ"):
            detected = "dos_mz"
            if len(head) >= 0x40:
                (e_lfanew,) = struct.unpack_from("<I", head, 0x3C)
                if 0x40 <= e_lfanew <= size - 4:
                    fh.seek(e_lfanew)
                    if fh.read(4) == b"PE\x00\x00":
                        detected = "pe"
        elif head.startswith(b"\x7fELF"):
            detected = "elf"
        elif b"%PDF-" in head[:1024]:
            detected = "pdf"
        elif head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
            detected = _classify_zip(path)

    ext = Path(declared_name or path.name).suffix.lower()
    expected = _EXTENSION_TO_TYPE.get(ext)
    mismatch = False
    if expected is not None:
        mismatch = expected != detected and not (expected == "zip" and detected == "apk")
    description, mime = _TYPE_INFO[detected]
    return {
        "type": detected,
        "description": description,
        "mime": mime,
        "detection_method": "magic_bytes",
        "declared_extension": ext,
        "extension_mismatch": mismatch,
        "supported_by_parser": detected in _PARSEABLE,
    }