"""Command-line entry point. Prints (or saves) the full JSON report."""
import argparse
import json
import sys
from pathlib import Path

from analyzer import AnalysisConfig, analyze_file
from analyzer.config import DEFAULT_RULES_DIR
from analyzer.logger import setup_logging

EXIT_OK, EXIT_PARTIAL, EXIT_ERROR = 0, 1, 2
SECTIONS = ("hashes", "file_type", "file_info", "metadata", "strings", "yara", "summary")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="main.py", description="Static malware analysis. The sample is never executed.")
    p.add_argument("file", help="Path of the file to analyse")
    p.add_argument("-o", "--output", help="Write the JSON report here instead of stdout")
    p.add_argument("--only", help="Comma-separated sections to print: " + ", ".join(SECTIONS))
    p.add_argument("--compact", action="store_true", help="Single-line JSON")
    p.add_argument("--rules-dir", default=str(DEFAULT_RULES_DIR), help="Directory with .yar/.yara files")
    p.add_argument("--min-string-length", type=int, default=4)
    p.add_argument("--max-strings", type=int, default=1000, help="Max strings returned per encoding")
    p.add_argument("--max-size-mb", type=int, default=100)
    p.add_argument("--no-strings", action="store_true")
    p.add_argument("--no-yara", action="store_true")
    p.add_argument("--log-level", default="WARNING", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    p.add_argument("--log-file", help="Also write logs to this file")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not 3 <= args.min_string_length <= 64:
        parser.error("--min-string-length must be between 3 and 64")
    only = None
    if args.only:
        only = [s.strip() for s in args.only.split(",") if s.strip()]
        unknown = [s for s in only if s not in SECTIONS]
        if unknown:
            parser.error(f"unknown section(s): {', '.join(unknown)}")

    setup_logging(args.log_level, args.log_file)
    config = AnalysisConfig(
        max_file_size_bytes=args.max_size_mb * 1024 * 1024,
        min_string_length=args.min_string_length,
        max_strings_returned=args.max_strings,
        yara_rules_dir=Path(args.rules_dir),
        enable_strings=not args.no_strings,
        enable_yara=not args.no_yara,
    )
    result = analyze_file(args.file, config)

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