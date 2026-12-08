"""Safe extraction of files from a disk image into a controlled directory.

Safety rules enforced here:
  * Local file names are generated (sequence number + inode + sanitised name). The path stored inside the
    image is NEVER used to build a local path, so '..', absolute paths, drive letters, reserved Windows
    device names and other hostile names cannot escape the extraction directory.
  * Every destination is re-checked to be inside the extraction directory, and files are created with
    exclusive mode ('xb'), so nothing is ever overwritten.
  * Per-file size, total bytes and file-count limits are checked before reading, and the read loop itself
    is capped (the size declared in the image is untrusted).
  * Extracted files get owner-only permissions (0600) so they are never executable. They are only read
    by the analysis engine, never run.
"""
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from ..logger import get_logger
from .config import DiskAnalysisConfig

log = get_logger("disk.extract")

_WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL",
                     *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
_BAD_CHARS = re.compile(r"[^A-Za-z0-9._-]")


def safe_local_name(seq: int, inode, raw_name: str, neutralize: bool = False) -> str:
    """Build a harmless local file name. Keeps a sanitised extension so the engine can still flag
    extension/content mismatches."""
    base = str(raw_name).replace("\\", "/").split("/")[-1]
    stem, ext = os.path.splitext(base)
    ext = re.sub(r"[^A-Za-z0-9]", "", ext)[:8]
    stem = _BAD_CHARS.sub("_", stem).strip("._ ")[:60] or "file"
    if stem.upper() in _WINDOWS_RESERVED:
        stem = "_" + stem
    name = f"{seq:06d}_{inode if inode is not None else 'x'}_{stem}" + (f".{ext}" if ext else "")
    if neutralize:
        name += ".quarantine"
    return name


class ExtractionBudget:
    def __init__(self, config: DiskAnalysisConfig):
        self.config = config
        self.files = 0
        self.bytes = 0

    def skip_reason(self, size: int):
        if size > self.config.max_file_size_bytes:
            return f"exceeds_max_file_size ({size} > {self.config.max_file_size_bytes} bytes)"
        if self.files >= self.config.max_files_extracted:
            return f"max_files_extracted_reached ({self.config.max_files_extracted})"
        if self.bytes + size > self.config.max_total_extract_bytes:
            return f"max_total_extract_bytes_reached ({self.config.max_total_extract_bytes})"
        return None

    def charge(self, written: int) -> None:
        self.files += 1
        self.bytes += written


@dataclass
class ExtractionResult:
    path: Path
    bytes_written: int
    complete: bool
    error: str = None


class Extractor:
    def __init__(self, config: DiskAnalysisConfig, analysis_id: str = None):
        self.config = config
        self.analysis_id = analysis_id or uuid.uuid4().hex
        self.root = (Path(config.extraction_root) / self.analysis_id)
        self.budget = ExtractionBudget(config)
        self._seq = 0
        self._ready = False

    def prepare(self) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        self.root = self.root.resolve()
        self._ready = True
        return self.root

    def _destination(self, partition_index: int, inode, name: str) -> Path:
        self._seq += 1
        part_dir = self.root / f"partition_{partition_index}"
        part_dir.mkdir(parents=True, exist_ok=True)
        dest = (part_dir / safe_local_name(self._seq, inode, name, self.config.neutralize_extensions)).resolve()
        if self.root not in dest.parents:  # belt and braces; cannot happen with generated names
            raise ValueError(f"Refusing to write outside the extraction directory: {dest}")
        return dest

    def extract(self, partition_index: int, entry) -> ExtractionResult:
        """Copy one file's default data stream out of the image. Never raises for per-file problems."""
        if not self._ready:
            self.prepare()
        dest = self._destination(partition_index, entry.inode, entry.name)
        size = entry.size or 0
        chunk = self.config.read_chunk_size
        written, error, complete = 0, None, True
        try:
            with open(dest, "xb") as out:
                while written < size:
                    want = min(chunk, size - written)
                    data = entry.file.read_random(written, want)
                    if not data:
                        error = f"Unexpected end of data at byte {written} of {size}"
                        complete = False
                        break
                    data = data[:want]
                    out.write(data)
                    written += len(data)
        except (IOError, OSError) as exc:
            error = f"{type(exc).__name__}: {exc}"
            complete = False
        try:
            os.chmod(dest, 0o600)  # owner read/write only; never executable
        except OSError:
            pass
        self.budget.charge(written)
        if error:
            log.warning("Extraction problem for %s: %s", entry.path, error)
        return ExtractionResult(path=dest, bytes_written=written, complete=complete, error=error)

    def relative(self, path: Path) -> str:
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.name
