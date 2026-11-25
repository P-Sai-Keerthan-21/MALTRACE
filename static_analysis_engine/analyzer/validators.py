"""Input validation. Runs before any parser touches the file."""
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from .exceptions import FileTooLargeError, ValidationError


@dataclass(frozen=True)
class ValidatedFile:
    path: Path
    name: str
    size: int


def validate_input_file(path, max_size_bytes: int) -> ValidatedFile:
    if path is None or isinstance(path, bool) or not isinstance(path, (str, bytes, os.PathLike)):
        raise ValidationError("Path must be a string or path-like object.")
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        raw = os.fsdecode(raw)
    if not raw.strip():
        raise ValidationError("Path is empty.")
    if "\x00" in raw:
        raise ValidationError("Path contains a null byte.")

    candidate = Path(raw).expanduser()
    if candidate.is_symlink():
        raise ValidationError("Symbolic links are not accepted as analysis input.")
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        raise ValidationError(f"File not found: {candidate.name}") from None
    except (OSError, RuntimeError) as exc:
        raise ValidationError(f"Cannot resolve path: {exc}") from exc

    try:
        info = resolved.stat()
    except OSError as exc:
        raise ValidationError(f"Cannot stat file: {exc}") from exc

    if not stat.S_ISREG(info.st_mode):
        raise ValidationError("Input is not a regular file (directories, devices and pipes are rejected).")
    if info.st_size == 0:
        raise ValidationError("File is empty (0 bytes).")
    if info.st_size > max_size_bytes:
        raise FileTooLargeError(
            f"File is {info.st_size} bytes; the configured limit is {max_size_bytes} bytes."
        )
    if not os.access(resolved, os.R_OK):
        raise ValidationError("File is not readable by the current user.")
    return ValidatedFile(path=resolved, name=resolved.name, size=info.st_size)