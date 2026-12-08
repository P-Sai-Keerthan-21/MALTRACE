"""Read-only access to a RAW disk image through The Sleuth Kit (pytsk3).

pytsk3.Img_Info opens the image read-only; nothing in this module writes to it.
Nothing here executes content from the image.
"""
import re
import time
from dataclasses import dataclass
from typing import Iterator, Optional

from ..logger import get_logger
from ..utils import utc_iso
from .config import DiskAnalysisConfig

log = get_logger("disk.tsk")

try:
    import pytsk3
except ImportError:  # reported by open_image()
    pytsk3 = None


class TskUnavailableError(RuntimeError):
    """pytsk3 is not installed."""


def _enum_names(prefix: str, exclude=("DETECT",)) -> dict:
    if pytsk3 is None:
        return {}
    out = {}
    for attr in dir(pytsk3):
        if attr.startswith(prefix) and not any(token in attr for token in exclude):
            value = getattr(pytsk3, attr)
            if isinstance(value, int):
                out[value] = attr[len(prefix):].lower()
    return out


FS_TYPE_NAMES = _enum_names("TSK_FS_TYPE_")
VS_TYPE_NAMES = _enum_names("TSK_VS_TYPE_")

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def safe_display(raw) -> str:
    """Printable, JSON-safe rendering of a filesystem name. Display only; never used to build local paths."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    return _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", text)


def open_image(path):
    """Open a RAW image read-only. Returns the pytsk3.Img_Info object."""
    if pytsk3 is None:
        raise TskUnavailableError("pytsk3 is not installed. Run: pip install pytsk3")
    return pytsk3.Img_Info(str(path))


def tsk_version() -> Optional[str]:
    return getattr(pytsk3, "TSK_VERSION_STR", None) if pytsk3 else None


# ---------------------------------------------------------------- partitions
def read_partition_table(img, config: DiskAnalysisConfig):
    """Return (table_info, partitions). (None, []) when the image has no recognised partition table."""
    try:
        volume = pytsk3.Volume_Info(img)
    except IOError:
        return None, []
    block_size = int(volume.info.block_size) or 512
    table = {
        "type": VS_TYPE_NAMES.get(volume.info.vstype, f"unknown({volume.info.vstype})"),
        "block_size": block_size,
    }
    partitions = []
    for part in volume:
        if len(partitions) >= config.max_partitions:
            table["truncated"] = True
            break
        flags = int(part.flags)
        desc = part.desc.decode("utf-8", errors="replace") if isinstance(part.desc, bytes) else str(part.desc)
        partitions.append({
            "index": len(partitions),
            "tsk_addr": int(part.addr),
            "description": safe_display(desc),
            "start_sector": int(part.start),
            "length_sectors": int(part.len),
            "offset_bytes": int(part.start) * block_size,
            "length_bytes": int(part.len) * block_size,
            "allocated": bool(flags & pytsk3.TSK_VS_PART_FLAG_ALLOC),
            "unallocated": bool(flags & pytsk3.TSK_VS_PART_FLAG_UNALLOC),
            "volume_metadata": bool(flags & pytsk3.TSK_VS_PART_FLAG_META),
        })
    return table, partitions


def open_filesystem(img, offset_bytes: int):
    """Open the filesystem at a byte offset. Raises IOError if TSK cannot recognise one."""
    fs = pytsk3.FS_Info(img, offset=offset_bytes)
    ftype = fs.info.ftype
    type_name = FS_TYPE_NAMES.get(ftype, f"unknown({ftype})")
    info = {
        "type": type_name,
        "block_size": int(fs.info.block_size),
        "block_count": int(fs.info.block_count),
        "root_inode": int(fs.info.root_inum),
        "inode_range": [int(fs.info.first_inum), int(fs.info.last_inum)],
    }
    if type_name.startswith(("fat", "exfat")):
        info["timestamp_note"] = ("FAT timestamps carry no timezone; The Sleuth Kit converts them using the "
                                  "timezone of the machine running the analysis.")
    return fs, info


# --------------------------------------------------------------- enumeration
@dataclass
class FsEntry:
    path: str
    name: str
    inode: Optional[int]
    kind: str                 # file | dir | symlink | other
    size: Optional[int]
    deleted: bool
    depth: int
    fs_metadata: bool
    mtime: Optional[str] = None
    atime: Optional[str] = None
    ctime: Optional[str] = None
    crtime: Optional[str] = None
    mode: Optional[int] = None
    file: object = None       # live pytsk3.File handle (only valid while the image is open)

    def record(self) -> dict:
        return {
            "path": self.path, "name": self.name, "inode": self.inode, "type": self.kind,
            "size": self.size, "deleted": self.deleted, "fs_metadata": self.fs_metadata,
            "timestamps": {"modified": self.mtime, "accessed": self.atime,
                           "changed": self.ctime, "created": self.crtime},
        }


def _ts(meta, attr):
    value = getattr(meta, attr, 0)
    return utc_iso(value) if value else None


def _kind(meta, name_type, raw_name=b"") -> str:
    if raw_name.endswith(b"(Volume Label Entry)"):   # FAT volume label, not a real file
        return "other"
    if raw_name == b"$OrphanFiles":                  # TSK's virtual directory of unlinked (orphan) files
        return "dir"
    if meta is not None:
        mtype = meta.type
        if mtype == pytsk3.TSK_FS_META_TYPE_REG:
            return "file"
        if mtype == pytsk3.TSK_FS_META_TYPE_DIR:
            return "dir"
        if mtype == pytsk3.TSK_FS_META_TYPE_LNK:
            return "symlink"
        return "other"
    if name_type == pytsk3.TSK_FS_NAME_TYPE_REG:
        return "file"
    if name_type == pytsk3.TSK_FS_NAME_TYPE_DIR:
        return "dir"
    return "other"


class WalkState:
    """Shared counters and flags for one filesystem walk."""

    def __init__(self, entries_so_far: int = 0):
        self.entries = entries_so_far    # the entry limit applies to the whole image, not to each partition
        self.truncated = False
        self.timed_out = False
        self.errors = []      # structured error dicts


def walk_filesystem(fs, fs_info: dict, config: DiskAnalysisConfig, deadline: float, state: WalkState) -> Iterator[FsEntry]:
    """Depth-first, iterative walk. Yields FsEntry objects; never follows a directory twice."""
    root_inode = fs_info["root_inode"]
    try:
        root = fs.open_dir(inode=root_inode)
    except IOError as exc:
        state.errors.append({"stage": "enumeration", "path": "/", "error_type": "IOError",
                             "message": f"Cannot open root directory: {exc}"})
        return
    stack = [(root, "/", 0)]
    visited = {root_inode}

    while stack:
        directory, dir_path, depth = stack.pop()
        subdirs = []
        try:
            for entry in directory:
                if time.monotonic() > deadline:
                    state.timed_out = True
                    return
                if state.entries >= config.max_entries_enumerated:
                    state.truncated = True
                    return
                info = entry.info
                if info.name is None or info.name.name is None:
                    continue
                raw_name = info.name.name
                if raw_name in (b".", b".."):
                    continue
                meta = info.meta
                deleted = bool(info.name.flags & pytsk3.TSK_FS_NAME_FLAG_UNALLOC)
                if deleted and not config.include_deleted:
                    continue
                name = safe_display(raw_name)
                path = (dir_path.rstrip("/") + "/" + name)
                kind = _kind(meta, info.name.type, raw_name)
                is_meta = (depth == 0 and name.startswith("$") and name != "$OrphanFiles") or raw_name.endswith(b"(Volume Label Entry)")
                state.entries += 1
                item = FsEntry(
                    path=path, name=name,
                    inode=int(meta.addr) if meta is not None else None,
                    kind=kind,
                    size=int(meta.size) if meta is not None else None,
                    deleted=deleted, depth=depth, fs_metadata=is_meta,
                    mtime=_ts(meta, "mtime") if meta is not None else None,
                    atime=_ts(meta, "atime") if meta is not None else None,
                    ctime=_ts(meta, "ctime") if meta is not None else None,
                    crtime=_ts(meta, "crtime") if meta is not None else None,
                    mode=int(meta.mode) if meta is not None and hasattr(meta, "mode") else None,
                    file=entry,
                )
                yield item

                if kind == "dir" and meta is not None and not is_meta:
                    if meta.addr in visited:
                        continue
                    if depth + 1 > config.max_directory_depth:
                        state.errors.append({"stage": "enumeration", "path": path, "error_type": "DepthLimit",
                                             "message": f"Directory depth limit {config.max_directory_depth} reached; not descending."})
                        continue
                    visited.add(meta.addr)
                    try:
                        subdirs.append((fs.open_dir(inode=meta.addr), path, depth + 1))
                    except IOError as exc:
                        state.errors.append({"stage": "enumeration", "path": path, "error_type": "IOError",
                                             "message": f"Cannot open directory: {exc}"})
        except IOError as exc:
            state.errors.append({"stage": "enumeration", "path": dir_path, "error_type": "IOError",
                                 "message": f"Directory listing aborted: {exc}"})
        stack.extend(reversed(subdirs))
