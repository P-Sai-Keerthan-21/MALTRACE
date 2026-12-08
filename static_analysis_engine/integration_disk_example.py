"""Reference for Member 3: how the backend should call the disk image forensics module.

- analyze_disk_image() is blocking and I/O heavy: call it from a worker thread or process, never the request loop.
- It never raises for bad input: always check result["status"] ("success" | "partial" | "error").
- Save uploads under a random name in a non-executable directory; never run or import them.
- The result is plain JSON-serialisable data (dicts, lists, str, int, float, bool, None).
"""
import json
import sys
from concurrent.futures import Future, ThreadPoolExecutor

from analyzer.disk import DiskAnalysisConfig, analyze_disk_image

_CONFIG = DiskAnalysisConfig()
_POOL = ThreadPoolExecutor(max_workers=1)


def analyze_uploaded_image(saved_path) -> dict:
    return analyze_disk_image(saved_path, _CONFIG)


def analyze_in_background(saved_path) -> Future:
    return _POOL.submit(analyze_disk_image, saved_path, _CONFIG)


if __name__ == "__main__":
    report = analyze_uploaded_image(sys.argv[1])
    print(json.dumps({
        "status": report["status"],
        "sha256": report["summary"]["sha256"],
        "verdict": report["summary"]["verdict"],
        "filesystems": report["summary"]["filesystems"],
        "suspicious": [(f["path"], f["severity"]) for f in report["suspicious_files"]],
        "errors": report["errors"],
    }, indent=2))
