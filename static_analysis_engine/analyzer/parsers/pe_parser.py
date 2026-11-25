"""PE parsing with pefile. The file is parsed as data only and never run."""
import os
import time
from pathlib import Path

import pefile

from ..config import AnalysisConfig
from ..exceptions import ParserError
from ..utils import utc_iso

_MACHINES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0x1C4: "ARMv7", 0xAA64: "ARM64", 0x200: "IA64"}
_SUBSYSTEMS = {1: "native", 2: "windows_gui", 3: "windows_cui", 5: "os2_cui", 7: "posix_cui",
               9: "windows_ce_gui", 10: "efi_application", 11: "efi_boot_service_driver",
               12: "efi_runtime_driver", 13: "efi_rom", 14: "xbox", 16: "windows_boot_application"}
_SCN_EXEC, _SCN_READ, _SCN_WRITE = 0x20000000, 0x40000000, 0x80000000
_DD = pefile.DIRECTORY_ENTRY


def _decode(value) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").strip("\x00")
    return str(value)


def _version_info(pe) -> dict:
    info = {}
    for group in getattr(pe, "FileInfo", None) or []:
        for entry in group if isinstance(group, list) else [group]:
            if getattr(entry, "Key", None) == b"StringFileInfo":
                for table in getattr(entry, "StringTable", []):
                    for key, value in table.entries.items():
                        info[_decode(key)] = _decode(value)[:300]
    return info


def parse_pe(path: Path, config: AnalysisConfig) -> dict:
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except pefile.PEFormatError as exc:
        raise ParserError(f"Invalid or corrupted PE file: {exc}") from exc
    try:
        pe.parse_data_directories(directories=[
            _DD["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            _DD["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            _DD["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
        ])
        return _describe(pe, path, config)
    finally:
        pe.close()


def _describe(pe, path: Path, config: AnalysisConfig) -> dict:
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    file_size = os.path.getsize(path)
    anomalies = []

    entry_rva = oh.AddressOfEntryPoint
    entry_section = None
    sections = []
    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
        flags = sec.Characteristics
        executable, writable = bool(flags & _SCN_EXEC), bool(flags & _SCN_WRITE)
        try:
            entropy = round(sec.get_entropy(), 4)
        except Exception:  # noqa: BLE001 - malformed section data
            entropy = None
        span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        if entry_rva and sec.VirtualAddress <= entry_rva < sec.VirtualAddress + span:
            entry_section = name
        if executable and writable:
            anomalies.append(f"Section '{name}' is both writable and executable.")
        if entropy is not None and entropy > 7.0 and sec.SizeOfRawData > 1024:
            anomalies.append(f"Section '{name}' has high entropy ({entropy}); possible packing or encryption.")
        sections.append({
            "name": name,
            "virtual_address": hex(sec.VirtualAddress),
            "virtual_size": sec.Misc_VirtualSize,
            "raw_offset": sec.PointerToRawData,
            "raw_size": sec.SizeOfRawData,
            "entropy": entropy,
            "characteristics": hex(flags),
            "readable": bool(flags & _SCN_READ),
            "writable": writable,
            "executable": executable,
        })
    if not sections:
        anomalies.append("PE has no sections.")
    if entry_rva and entry_section is None:
        anomalies.append("Entry point lies outside every section.")

    ts = fh.TimeDateStamp
    if ts == 0:
        anomalies.append("Compile timestamp is zero (stripped or forged).")
    elif ts > time.time() + 86400:
        anomalies.append("Compile timestamp is in the future.")

    imports, import_total, returned = [], 0, 0
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            functions = []
            for imp in entry.imports:
                import_total += 1
                if returned < config.max_imports_returned:
                    functions.append(_decode(imp.name) if imp.name else f"ordinal_{imp.ordinal}")
                    returned += 1
            imports.append({"dll": _decode(entry.dll), "function_count": len(entry.imports), "functions": functions})

    exports = []
    export_dir = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if export_dir:
        for sym in export_dir.symbols[: config.max_symbols_returned]:
            exports.append({"name": _decode(sym.name) if sym.name else None,
                            "ordinal": sym.ordinal, "rva": hex(sym.address)})

    try:
        imphash = pe.get_imphash() or None
    except Exception:  # noqa: BLE001
        imphash = None

    overlay = None
    overlay_offset = pe.get_overlay_data_start_offset()
    if overlay_offset is not None and overlay_offset < file_size:
        overlay = {"offset": overlay_offset, "size_bytes": file_size - overlay_offset}
        anomalies.append(f"{overlay['size_bytes']} bytes of overlay data appended after the last section.")

    security_dir = oh.DATA_DIRECTORY[_DD["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    try:
        version_info = _version_info(pe)
    except Exception:  # noqa: BLE001
        version_info = {}

    if pe.is_dll():
        kind = "dll"
    elif pe.is_driver():
        kind = "driver"
    elif pe.is_exe():
        kind = "exe"
    else:
        kind = "unknown"

    return {
        "format": "pe",
        "file_kind": kind,
        "machine": _MACHINES.get(fh.Machine, hex(fh.Machine)),
        "is_64bit": oh.Magic == 0x20B,
        "subsystem": _SUBSYSTEMS.get(oh.Subsystem, str(oh.Subsystem)),
        "compile_timestamp_raw": ts,
        "compile_timestamp_utc": utc_iso(ts) if ts else None,
        "entry_point_rva": hex(entry_rva),
        "entry_point_section": entry_section,
        "image_base": hex(oh.ImageBase),
        "linker_version": f"{oh.MajorLinkerVersion}.{oh.MinorLinkerVersion}",
        "checksum": hex(oh.CheckSum),
        "section_count": len(sections),
        "sections": sections,
        "imphash": imphash,
        "import_dll_count": len(imports),
        "import_function_total": import_total,
        "imports": imports,
        "exports": exports,
        "overlay": overlay,
        "authenticode_block_present": security_dir.Size > 0,
        "authenticode_verified": None,
        "version_info": version_info,
        "parser_warnings": pe.get_warnings()[:20],
        "anomalies": anomalies,
    }