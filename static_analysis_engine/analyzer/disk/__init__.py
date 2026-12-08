"""Disk image forensics (Member 1). Extends the static analysis engine; does not replace it.

    from analyzer.disk import analyze_disk_image, DiskAnalysisConfig
    report = analyze_disk_image("evidence.dd")

pytsk3 is imported lazily, so importing this package never fails when The Sleuth Kit
bindings are missing; analyze_disk_image() then returns a structured error instead.
"""
from .config import DiskAnalysisConfig
from .pipeline import analyze_disk_image, analyze_disk_to_json

__all__ = ["DiskAnalysisConfig", "analyze_disk_image", "analyze_disk_to_json"]
