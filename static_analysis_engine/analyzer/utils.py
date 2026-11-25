"""Shared helpers: time formatting, entropy, bounded ZIP reads, JSON sanitising."""
import datetime as dt
import math
import zipfile
import zlib
from collections import Counter
from pathlib import Path

from .exceptions import ParserError


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def utc_iso(timestamp):
    try:
        return dt.datetime.fromtimestamp(timestamp, tz=dt.timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError, TypeError):
        return None


def entropy_from_counts(counts, total: int) -> float:
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


def shannon_entropy(data: bytes) -> float:
    return entropy_from_counts(Counter(data), len(data))


def file_entropy(path, chunk_size: int = 1024 * 1024) -> float:
    counts = Counter()
    total = 0
    with open(Path(path), "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            counts.update(chunk)
            total += len(chunk)
    return entropy_from_counts(counts, total)


def safe_read_zip_member(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    """Read one ZIP member into memory, never producing more than max_bytes.

    The declared size is untrusted, so the read itself is capped (zip-bomb defence).
    Nothing is written to disk and nothing is executed.
    """
    if info.file_size > max_bytes:
        raise ParserError(
            f"Member '{info.filename}' declares {info.file_size} bytes, over the {max_bytes} byte limit"
        )
    try:
        with zf.open(info, "r") as member:
            data = member.read(max_bytes + 1)
    except (RuntimeError, NotImplementedError, zipfile.BadZipFile, EOFError, zlib.error, OSError) as exc:
        raise ParserError(f"Cannot read member '{info.filename}': {exc}") from exc
    if len(data) > max_bytes:
        raise ParserError(f"Member '{info.filename}' expands beyond the {max_bytes} byte limit")
    return data


def to_jsonable(obj):
    """Recursively convert any value into something json.dumps accepts."""
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else None
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [to_jsonable(v) for v in obj]
    if isinstance(obj, (dt.datetime, dt.date)):
        return obj.isoformat()
    if isinstance(obj, Path):
        return str(obj)
    return str(obj)