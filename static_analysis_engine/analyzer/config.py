"""Central configuration. Every limit that protects the analyser lives here."""
from dataclasses import dataclass
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_DIR = PROJECT_ROOT / "rules"

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class AnalysisConfig:
    # input limits
    max_file_size_bytes: int = 100 * 1024 * 1024
    max_analysis_seconds: int = 300
    hash_chunk_size: int = 1024 * 1024
    high_entropy_threshold: float = 7.2

    # stage switches
    enable_strings: bool = True
    enable_yara: bool = True

    # strings
    min_string_length: int = 4
    max_strings_scanned: int = 1_000_000
    max_strings_returned: int = 1000
    max_string_value_length: int = 300
    max_iocs_per_type: int = 200
    max_indicators_per_category: int = 100

    # YARA
    yara_rules_dir: Path = DEFAULT_RULES_DIR
    yara_timeout_seconds: int = 60
    yara_max_string_hits_per_rule: int = 20

    # parsers
    max_imports_returned: int = 500
    max_symbols_returned: int = 500
    zip_max_entries: int = 20000
    zip_max_member_bytes: int = 64 * 1024 * 1024
    zip_max_total_read_bytes: int = 256 * 1024 * 1024
    zip_max_compression_ratio: int = 500