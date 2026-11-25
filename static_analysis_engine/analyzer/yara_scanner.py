"""Day 3: real YARA scanning with yara-python.

Each rule file is compiled on its own, so one broken file cannot disable the others.
APK manifests and DEX files are decompressed in memory (size-capped) and scanned too,
because a deflated ZIP hides those bytes from a whole-file scan.
"""
import re
import threading
import zipfile
from pathlib import Path

from .config import SEVERITY_ORDER, AnalysisConfig
from .exceptions import ParserError, RuleLoadError
from .logger import get_logger
from .utils import safe_read_zip_member

try:
    import yara
except ImportError:  # reported by YaraScanner.__init__
    yara = None

log = get_logger("yara")
_RULE_DECL = re.compile(r"^\s*(?:(?:private|global)\s+)*rule\s+[A-Za-z_]\w*", re.MULTILINE)
_APK_SCAN_RE = re.compile(r"^(AndroidManifest\.xml|classes\d*\.dex)$")
_CACHE_LOCK = threading.Lock()
_CACHE = {}


def _preview(data: bytes, limit: int = 64) -> str:
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])


def _count_rules(rules, source: Path) -> int:
    try:
        return sum(1 for _ in rules)
    except TypeError:
        return len(_RULE_DECL.findall(source.read_text(encoding="utf-8", errors="ignore")))


def _convert_match(match, target: str, max_hits: int) -> dict:
    hits, total = [], 0
    for item in match.strings:
        if hasattr(item, "instances"):  # yara-python >= 4.3
            for inst in item.instances:
                total += 1
                if len(hits) < max_hits:
                    hits.append({"identifier": item.identifier, "offset": inst.offset,
                                 "data_preview": _preview(inst.matched_data)})
        else:  # older yara-python: (offset, identifier, data)
            offset, identifier, data = item
            total += 1
            if len(hits) < max_hits:
                hits.append({"identifier": identifier, "offset": offset, "data_preview": _preview(data)})
    meta = dict(match.meta)
    return {
        "rule": match.rule,
        "namespace": match.namespace,
        "tags": list(match.tags),
        "severity": str(meta.get("severity", "medium")).lower(),
        "category": str(meta.get("category", "")),
        "description": str(meta.get("description", "")),
        "meta": meta,
        "target": target,
        "string_hit_total": total,
        "string_hits": hits,
    }


class YaraScanner:
    def __init__(self, rules_dir, timeout: int = 60, max_string_hits: int = 20):
        if yara is None:
            raise RuleLoadError("yara-python is not installed. Run: pip install yara-python")
        self.rules_dir = Path(rules_dir)
        self.timeout = timeout
        self.max_string_hits = max_string_hits
        self.compiled = []
        self.load_errors = []
        self._load()

    def _load(self) -> None:
        if not self.rules_dir.is_dir():
            raise RuleLoadError(f"Rules directory not found: {self.rules_dir}")
        files = sorted(p for p in self.rules_dir.iterdir()
                       if p.is_file() and p.suffix.lower() in (".yar", ".yara"))
        if not files:
            raise RuleLoadError(f"No .yar/.yara files in {self.rules_dir}")
        for path in files:
            try:
                rules = yara.compile(filepath=str(path))
            except yara.Error as exc:
                log.error("Rule file %s failed to compile: %s", path.name, exc)
                self.load_errors.append({"rule_file": path.name, "error": f"{type(exc).__name__}: {exc}"})
                continue
            self.compiled.append({"file": path.name, "rules": rules, "count": _count_rules(rules, path)})
        if not self.compiled:
            raise RuleLoadError("No rule file compiled successfully.")
        log.info("Loaded %d rules from %d files", self.rule_count, len(self.compiled))

    @property
    def rule_count(self) -> int:
        return sum(entry["count"] for entry in self.compiled)

    def _scan(self, target: str, **match_args):
        matches, errors = [], []
        for entry in self.compiled:
            try:
                for m in entry["rules"].match(timeout=self.timeout, **match_args):
                    matches.append(_convert_match(m, target, self.max_string_hits))
            except yara.Error as exc:
                log.error("YARA scan error (%s on %s): %s", entry["file"], target, exc)
                errors.append({"target": target, "rule_file": entry["file"],
                               "error": f"{type(exc).__name__}: {exc}"})
        return matches, errors

    def scan_file(self, path):
        return self._scan("file", filepath=str(path))

    def scan_data(self, data: bytes, target: str):
        return self._scan(target, data=data)


def _signature(rules_dir: Path):
    try:
        files = sorted(p for p in rules_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yar", ".yara"))
        return tuple((p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in files)
    except OSError as exc:
        raise RuleLoadError(f"Cannot read rules directory '{rules_dir}': {exc}") from exc


def get_scanner(rules_dir, timeout: int, max_hits: int) -> YaraScanner:
    """Compiled scanners are cached and rebuilt automatically when a rule file changes."""
    rules_dir = Path(rules_dir)
    key = (str(rules_dir), _signature(rules_dir), timeout, max_hits)
    with _CACHE_LOCK:
        scanner = _CACHE.get(key)
        if scanner is None:
            _CACHE.clear()
            scanner = YaraScanner(rules_dir, timeout, max_hits)
            _CACHE[key] = scanner
        return scanner


def _scan_apk_members(scanner: YaraScanner, path, config: AnalysisConfig):
    matches, errors = [], []
    budget = config.zip_max_total_read_bytes
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist()[: config.zip_max_entries]:
                if not _APK_SCAN_RE.match(info.filename):
                    continue
                if budget <= 0:
                    errors.append({"target": info.filename, "error": "total read budget exhausted"})
                    break
                try:
                    data = safe_read_zip_member(zf, info, config.zip_max_member_bytes)
                except ParserError as exc:
                    errors.append({"target": info.filename, "error": str(exc)})
                    continue
                budget -= len(data)
                found, failed = scanner.scan_data(data, info.filename)
                matches.extend(found)
                errors.extend(failed)
    except (zipfile.BadZipFile, OSError) as exc:
        errors.append({"target": "apk_container", "error": f"Cannot open ZIP container: {exc}"})
    return matches, errors


def run_yara_scan(path, file_type, config: AnalysisConfig) -> dict:
    scanner = get_scanner(config.yara_rules_dir, config.yara_timeout_seconds, config.yara_max_string_hits_per_rule)
    matches, errors = scanner.scan_file(path)
    if file_type == "apk":
        found, failed = _scan_apk_members(scanner, path, config)
        matches.extend(found)
        errors.extend(failed)
    matches.sort(key=lambda m: (-SEVERITY_ORDER.get(m["severity"], 2), m["rule"], m["target"]))
    return {
        "engine": f"yara-python {getattr(yara, '__version__', 'unknown')}",
        "rule_files_loaded": [entry["file"] for entry in scanner.compiled],
        "rule_count": scanner.rule_count,
        "load_errors": scanner.load_errors,
        "scan_errors": errors,
        "match_count": len(matches),
        "matches": matches,
    }