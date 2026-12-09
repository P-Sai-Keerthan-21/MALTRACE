"""Command-line entry point for disk image forensics. Prints (or saves) the full JSON report.

The image is opened read-only and nothing extracted from it is ever executed.
"""
import argparse
import json
import sys
from pathlib import Path

from analyzer import AnalysisConfig
from analyzer.config import DEFAULT_RULES_DIR
from analyzer.disk import DiskAnalysisConfig, analyze_disk_image
from analyzer.disk.config import DEFAULT_EXTRACTION_ROOT, GIB, MIB
from analyzer.logger import setup_logging

EXIT_OK, EXIT_PARTIAL, EXIT_ERROR = 0, 1, 2
SECTIONS = ("image", "hashes", "partition_table", "partitions", "files", "suspicious_files",
            "iocs", "extraction", "statistics", "summary", "warnings", "errors")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="disk_main.py",
                                description="RAW disk image forensics (.dd/.img). Read-only; nothing is executed.")
    p.add_argument("image", help="Path of the RAW disk image")
    p.add_argument("-o", "--output", help="Write the JSON report here instead of stdout")
    p.add_argument("--only", help="Comma-separated sections to print: " + ", ".join(SECTIONS))
    p.add_argument("--compact", action="store_true", help="Single-line JSON")
    p.add_argument("--extract-dir", default=str(DEFAULT_EXTRACTION_ROOT), help="Root directory for extracted files")
    p.add_argument("--no-extract", action="store_true", help="List partitions and files only; do not extract or analyse")
    p.add_argument("--extract-deleted", action="store_true", help="Also recover and analyse deleted files")
    p.add_argument("--no-deleted", action="store_true", help="Do not list deleted entries at all")
    p.add_argument("--cleanup", action="store_true", help="Delete extracted files when finished")
    p.add_argument("--neutralize", action="store_true", help="Append .quarantine to extracted file names")
    p.add_argument("--full-reports", action="store_true", help="Attach the engine's complete report to every file")
    p.add_argument("--max-image-gb", type=float, default=4.0)
    p.add_argument("--max-file-mb", type=int, default=50, help="Per-file extraction limit")
    p.add_argument("--max-total-mb", type=int, default=1024, help="Total extraction limit")
    p.add_argument("--max-files", type=int, default=5000, help="Max files to extract")
    p.add_argument("--time-limit", type=int, default=1800, help="Wall-clock budget in seconds")
    p.add_argument("--no-strings", action="store_true")
    p.add_argument("--no-yara", action="store_true")
    p.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR))
    p.add_argument("--log-level", default="WARNING", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    p.add_argument("--log-file", help="Also write logs to this file")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    only = None
    if args.only:
        only = [s.strip() for s in args.only.split(",") if s.strip()]
        unknown = [s for s in only if s not in SECTIONS]
        if unknown:
            parser.error(f"unknown section(s): {', '.join(unknown)}")

    setup_logging(args.log_level, args.log_file)
    disk_config = DiskAnalysisConfig(
        max_image_size_bytes=int(args.max_image_gb * GIB),
        extraction_root=Path(args.extract_dir),
        extract_files=not args.no_extract,
        extract_deleted=args.extract_deleted,
        include_deleted=not args.no_deleted,
        keep_extracted_files=not args.cleanup,
        neutralize_extensions=args.neutralize,
        include_full_reports=args.full_reports,
        max_file_size_bytes=args.max_file_mb * MIB,
        max_total_extract_bytes=args.max_total_mb * MIB,
        max_files_extracted=args.max_files,
        max_total_seconds=args.time_limit,
    )
    static_config = AnalysisConfig(
        max_file_size_bytes=disk_config.max_file_size_bytes,
        yara_rules_dir=Path(args.rules_dir),
        enable_strings=not args.no_strings,
        enable_yara=not args.no_yara,
    )
    result = analyze_disk_image(args.image, disk_config, static_config)

    view = result
    if only:
        view = {"status": result["status"], **{k: result.get(k) for k in only}, "errors": result["errors"]}
    text = json.dumps(view, indent=None if args.compact else 2, ensure_ascii=True)

    if args.output:
        out = Path(args.output).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")
        print(f"Report written to {out}", file=sys.stderr)
    else:
        print(text)
    return {"success": EXIT_OK, "partial": EXIT_PARTIAL}.get(result["status"], EXIT_ERROR)


if __name__ == "__main__":
    sys.exit(main())
