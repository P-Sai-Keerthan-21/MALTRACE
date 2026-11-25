"""ELF parsing with pyelftools. Parsed as data only; never loaded or run."""
import os
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.segments import InterpSegment

from ..config import AnalysisConfig
from ..exceptions import ParserError
from ..utils import shannon_entropy


def parse_elf(path: Path, config: AnalysisConfig) -> dict:
    try:
        with open(path, "rb") as fh:
            return _describe(ELFFile(fh), os.path.getsize(path), config)
    except ELFError as exc:
        raise ParserError(f"Invalid or corrupted ELF file: {exc}") from exc


def _describe(elf, file_size: int, config: AnalysisConfig) -> dict:
    header = elf.header
    anomalies = []

    segments, interpreter, exec_stack = [], None, None
    for seg in elf.iter_segments():
        p_type, flags = str(seg["p_type"]), seg["p_flags"]
        segments.append({
            "type": p_type,
            "offset": hex(seg["p_offset"]),
            "vaddr": hex(seg["p_vaddr"]),
            "file_size": seg["p_filesz"],
            "mem_size": seg["p_memsz"],
            "readable": bool(flags & 4),
            "writable": bool(flags & 2),
            "executable": bool(flags & 1),
        })
        if isinstance(seg, InterpSegment):
            interpreter = seg.get_interp_name()
        if p_type == "PT_GNU_STACK":
            exec_stack = bool(flags & 1)
    if exec_stack:
        anomalies.append("Stack is marked executable (PT_GNU_STACK).")

    sections, needed, rpaths = [], [], []
    imported, exported, soname, has_symtab = [], [], None, False
    for sec in elf.iter_sections():
        sh_type, flags = str(sec["sh_type"]), sec["sh_flags"]
        writable, executable = bool(flags & 0x1), bool(flags & 0x4)
        in_bounds = sh_type == "SHT_NOBITS" or sec["sh_offset"] + sec["sh_size"] <= file_size
        entropy = None
        if not in_bounds:
            anomalies.append(f"Section '{sec.name}' extends beyond the end of the file.")
        elif sh_type != "SHT_NOBITS" and sec["sh_size"] > 0:
            entropy = shannon_entropy(sec.data())
        if writable and executable:
            anomalies.append(f"Section '{sec.name}' is both writable and executable.")
        sections.append({
            "name": sec.name,
            "type": sh_type,
            "address": hex(sec["sh_addr"]),
            "offset": sec["sh_offset"],
            "size": sec["sh_size"],
            "entropy": entropy,
            "writable": writable,
            "executable": executable,
        })
        if not in_bounds:
            continue
        if isinstance(sec, DynamicSection):
            for tag in sec.iter_tags():
                kind = str(tag.entry.d_tag)
                if kind == "DT_NEEDED":
                    needed.append(tag.needed)
                elif kind == "DT_SONAME":
                    soname = tag.soname
                elif kind in ("DT_RPATH", "DT_RUNPATH"):
                    value = getattr(tag, "rpath", None) or getattr(tag, "runpath", None)
                    if value:
                        rpaths.append(value)
        elif isinstance(sec, SymbolTableSection):
            if sec.name == ".symtab":
                has_symtab = True
            elif sec.name == ".dynsym":
                for sym in sec.iter_symbols():
                    if not sym.name:
                        continue
                    (imported if sym["st_shndx"] == "SHN_UNDEF" else exported).append(sym.name)

    if header["e_shnum"] == 0:
        anomalies.append("ELF has no section headers (common in packed or hand-crafted binaries).")

    limit = config.max_symbols_returned
    return {
        "format": "elf",
        "class": f"ELF{elf.elfclass}",
        "endianness": "little" if elf.little_endian else "big",
        "os_abi": str(header["e_ident"]["EI_OSABI"]),
        "type": str(header["e_type"]),
        "machine": str(header["e_machine"]),
        "entry_point": hex(header["e_entry"]),
        "interpreter": interpreter,
        "soname": soname,
        "stripped": not has_symtab,
        "executable_stack": exec_stack,
        "section_count": len(sections),
        "segment_count": len(segments),
        "sections": sections,
        "segments": segments,
        "needed_libraries": needed,
        "rpaths": rpaths,
        "imported_function_total": len(imported),
        "imported_functions": imported[:limit],
        "exported_symbol_total": len(exported),
        "exported_symbols": exported[:limit],
        "anomalies": anomalies,
    }