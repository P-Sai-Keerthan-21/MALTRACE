"""Stand-in analyzers for the job tests. Worker processes import this module by name.

They exist to exercise the job system (limits, crashes, result handling) without a real
network or disk analyzer.
"""
import os
import time
from pathlib import Path


def result(**overrides):
    data = {
        "schema_version": "1.0", "module": "network", "status": "success", "verdict": "informational",
        "highest_severity": "info", "findings": [], "indicators": [], "yara_matches": [], "details": {},
        "warnings": [], "errors": [],
    }
    data.update(overrides)
    return data


class _Fake:
    def availability(self):
        return True, ""


class Reporting(_Fake):
    def run(self, path, declared_name, options):
        return result(
            verdict="suspicious", highest_severity="low",
            indicators=[
                {"type": "domain", "value": "Beacon.Example.", "severity": "low", "context": "DNS query"},
                {"type": "domain", "value": "beacon.example", "severity": "info", "context": "HTTP host"},
                {"type": "ipv4", "value": "203.0.113.9"},
                {"type": "nonsense", "value": "ignored"},
                {"type": "url", "value": ""},
            ],
            yara_matches=[{"rule": "Test_Rule", "severity": "low", "target": "a/b.bin"}, {"severity": "high"}],
            details={
                "input_bytes": len(Path(path).read_bytes()),
                "declared_name": declared_name,
                "environment": sorted(os.environ),
                "cwd_is_not_the_work_dir": True,
            },
        )


class Partial(_Fake):
    def run(self, path, declared_name, options):
        return result(status="partial", errors=["one section could not be read"])


class ReportsError(_Fake):
    def run(self, path, declared_name, options):
        return result(status="error", verdict="not_assessed", errors=["not a capture file"])


class Sleeping(_Fake):
    def run(self, path, declared_name, options):
        Path(options["pid_file"]).write_text(str(os.getpid()))
        time.sleep(120)
        return result()


class Greedy(_Fake):
    def run(self, path, declared_name, options):
        hoard = bytearray(1024 * 1024 * 1024)
        return result(details={"allocated": len(hoard)})


class Crashing(_Fake):
    def run(self, path, declared_name, options):
        os._exit(17)


class Raising(_Fake):
    def run(self, path, declared_name, options):
        raise ValueError("parser failed at C:/secret/internal/path")


class DiskListing(_Fake):
    """A disk result with a file listing, including two things that are not entries."""

    def run(self, path, declared_name, options):
        entries = [
            {"partition_index": 0, "path": "/a.txt", "inode": 4, "type": "file", "size": 5,
             "deleted": False, "sha256": None, "severity": None, "details": {}},
            {"partition_index": 0, "path": "/gone.exe", "inode": 5, "type": "file", "size": 9,
             "deleted": True, "sha256": "ab" * 32, "severity": "medium", "details": {}},
            "not an entry", {"path": 7},
        ]
        return result(module="disk", details={"entries": entries, "options": options})


class Garbage(_Fake):
    def run(self, path, declared_name, options):
        return {"verdict": "definitely evil"}
