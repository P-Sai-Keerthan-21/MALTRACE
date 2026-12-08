"""Disk image validation. Runs before The Sleuth Kit touches the file."""
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from ..exceptions import FileTooLargeError, ValidationError
from .config import DiskAnalysisConfig


class DiskImageError(ValidationError):
    """The uploaded file is not an acceptable RAW disk image."""


# Container formats that are NOT raw. TSK would misread them, so reject them with a clear reason.
_NON_RAW_MAGIC = (
    (0, b"EVF\x09\x0d\x0a\xff\x00", "EnCase E01"),
    (0, b"EVF2\x0d\x0a\x81\x00", "EnCase Ex01"),
    (0, b"KDMV", "VMware VMDK (sparse)"),
    (0, b"# Disk DescriptorFile", "VMware VMDK (descriptor)"),
    (0, b"QFI\xfb", "QEMU QCOW"),
    (0, b"vhdxfile", "Microsoft VHDX"),
    (0, b"conectix", "Microsoft VHD"),
    (0, b"<<< Oracle VM VirtualBox Disk Image >>>", "VirtualBox VDI"),
    (0, b"PK\x03\x04", "ZIP archive"),
    (0, b"\x1f\x8b", "gzip-compressed data"),
    (0, b"BZh", "bzip2-compressed data"),
    (0, b"\xfd7zXZ\x00", "xz-compressed data"),
    (0, b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
)


@dataclass(frozen=True)
class ValidatedImage:
    path: Path
    name: str
    size: int
    extension: str
    mtime_ns: int
    structure_hints: tuple = ()
    warnings: tuple = field(default_factory=tuple)


def _structure_hints(head: bytes) -> list:
    hints = []
    if len(head) >= 512 and head[510:512] == b"\x55\xaa":
        hints.append("boot_signature_55AA")
    if len(head) >= 520 and head[512:520] == b"EFI PART":
        hints.append("gpt_header")
    if head[3:11] == b"NTFS    ":
        hints.append("ntfs_boot_sector")
    if head[3:11] == b"EXFAT   ":
        hints.append("exfat_boot_sector")
    if head[54:57] == b"FAT" or head[82:85] == b"FAT":
        hints.append("fat_boot_sector")
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        hints.append("ext_superblock")
    return hints


def validate_disk_image(path, config: DiskAnalysisConfig, declared_name: str = None) -> ValidatedImage:
    """``declared_name`` is the file's real name when it is stored under another one."""
    if path is None or isinstance(path, bool) or not isinstance(path, (str, bytes, os.PathLike)):
        raise DiskImageError("Path must be a string or path-like object.")
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    if not raw.strip():
        raise DiskImageError("Path is empty.")
    if "\x00" in raw:
        raise DiskImageError("Path contains a null byte.")

    candidate = Path(raw).expanduser()
    if candidate.is_symlink():
        raise DiskImageError("Symbolic links are not accepted as disk image input.")
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        raise DiskImageError(f"Disk image not found: {candidate.name}") from None
    except (OSError, RuntimeError) as exc:
        raise DiskImageError(f"Cannot resolve path: {exc}") from exc

    try:
        info = resolved.stat()
    except OSError as exc:
        raise DiskImageError(f"Cannot stat disk image: {exc}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise DiskImageError("Input is not a regular file (directories, devices and pipes are rejected).")

    name = Path(declared_name).name if declared_name else resolved.name
    extension = Path(name).suffix.lower()
    if extension not in config.allowed_extensions:
        raise DiskImageError(
            f"Unsupported extension '{extension or '(none)'}'. Allowed RAW image extensions: "
            f"{', '.join(config.allowed_extensions)}."
        )
    if info.st_size < config.min_image_size_bytes:
        raise DiskImageError(
            f"Image is {info.st_size} bytes; a disk image must be at least {config.min_image_size_bytes} bytes."
        )
    if info.st_size > config.max_image_size_bytes:
        raise FileTooLargeError(
            f"Image is {info.st_size} bytes; the configured limit is {config.max_image_size_bytes} bytes."
        )
    if not os.access(resolved, os.R_OK):
        raise DiskImageError("Disk image is not readable by the current user.")

    try:
        with open(resolved, "rb") as fh:  # read-only
            head = fh.read(2048)
            fh.seek(max(0, info.st_size - 512))
            tail = fh.read(512)
    except OSError as exc:
        raise DiskImageError(f"Cannot read disk image: {exc}") from exc

    for offset, magic, label in _NON_RAW_MAGIC:
        if head[offset:offset + len(magic)] == magic:
            raise DiskImageError(
                f"This is a {label} container, not a RAW image. Convert it to RAW first (for example with "
                f"'ewfexport' or 'qemu-img convert -O raw')."
            )
    if tail[:8] == b"conectix":  # fixed VHD keeps its footer at the end
        raise DiskImageError("This is a Microsoft VHD container, not a RAW image. Convert it to RAW first.")

    warnings = []
    hints = _structure_hints(head)
    if not hints:
        warnings.append(
            "No partition table or filesystem signature found in the first sectors; "
            "The Sleuth Kit will still be tried, but the image may not be a valid disk image."
        )
    return ValidatedImage(path=resolved, name=name, size=info.st_size, extension=extension,
                          mtime_ns=info.st_mtime_ns, structure_hints=tuple(hints), warnings=tuple(warnings))
