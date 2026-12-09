
"""Filesystem-level metadata and whole-file entropy."""

import os
import stat
from pathlib import Path

from .utils import file_entropy, utc_iso
from .validators import ValidatedFile


def collect_file_info(vf: ValidatedFile, entropy_threshold: float) -> dict:
    info = vf.path.stat()
    entropy = file_entropy(vf.path)

    return {
        "name": vf.name,
        "extension": Path(vf.name).suffix.lower(),
        "size_bytes": info.st_size,
        "modified_utc": utc_iso(info.st_mtime),
        "accessed_utc": utc_iso(info.st_atime),
        "ctime_utc": utc_iso(info.st_ctime),
        "ctime_semantics": (
            "creation_time" if os.name == "nt"
            else "inode_change_time"
        ),
        "permissions_octal": oct(stat.S_IMODE(info.st_mode)),
        "entropy": entropy,
        "high_entropy": entropy >= entropy_threshold,
    }
