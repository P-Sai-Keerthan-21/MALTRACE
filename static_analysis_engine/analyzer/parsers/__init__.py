"""Format dispatcher. Add a new format by writing parse_xxx() and registering it here."""
from pathlib import Path

from .apk_parser import parse_apk
from .elf_parser import parse_elf
from .pdf_parser import parse_pdf
from .pe_parser import parse_pe

_PARSERS = {"pe": parse_pe, "elf": parse_elf, "pdf": parse_pdf, "apk": parse_apk}


def parse_by_type(file_type: str, path, config):
    """Return format-specific metadata, or None if no parser exists for this type."""
    parser = _PARSERS.get(file_type)
    if parser is None:
        return None
    return parser(Path(path), config)