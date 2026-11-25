"""Reference for Member 3: how the backend should call the static analysis module.

- analyze_file() is blocking and CPU/IO heavy: call it from a worker thread or process, not the request loop.
- It never raises for bad input: always check result["status"] ("success" | "partial" | "error").
- Save uploads under a random name in a non-executable directory; never run or import them.
"""
import json
import sys
from concurrent.futures import Future, ThreadPoolExecutor

from analyzer import AnalysisConfig, analyze_file

_CONFIG = AnalysisConfig()
_POOL = ThreadPoolExecutor(max_workers=2)


def analyze_uploaded_file(saved_path) -> dict:
    return analyze_file(saved_path, _CONFIG)


def analyze_in_background(saved_path) -> Future:
    return _POOL.submit(analyze_file, saved_path, _CONFIG)


if __name__ == "__main__":
    report = analyze_uploaded_file(sys.argv[1])
    print(json.dumps({
        "status": report["status"],
        "sha256": report["summary"]["sha256"],
        "verdict": report["summary"]["verdict"],
        "matched_rules": report["summary"]["matched_rules"],
        "errors": report["errors"],
    }, indent=2))