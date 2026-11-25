"""Streaming hashing: constant memory regardless of file size. SHA-256 is the primary identifier."""
import hashlib
from pathlib import Path


def compute_hashes(path, chunk_size: int = 1024 * 1024) -> dict:
    path = Path(path)
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1(usedforsecurity=False)
    md5 = hashlib.md5(usedforsecurity=False)
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
            total += len(chunk)
    return {
        "sha256": sha256.hexdigest(),
        "sha1": sha1.hexdigest(),
        "md5": md5.hexdigest(),
        "bytes_hashed": total,
    }