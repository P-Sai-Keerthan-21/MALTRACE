"""Limits and switches for disk image analysis. Every resource limit lives here."""
from dataclasses import dataclass
from pathlib import Path

from ..config import PROJECT_ROOT

GIB = 1024 ** 3
MIB = 1024 ** 2

DEFAULT_EXTRACTION_ROOT = PROJECT_ROOT / "output" / "disk_extracted"


@dataclass
class DiskAnalysisConfig:
    # image validation
    allowed_extensions: tuple = (".dd", ".img", ".raw")
    min_image_size_bytes: int = 512
    max_image_size_bytes: int = 4 * GIB
    verify_image_unchanged: bool = True      # re-hash the image after analysis (forensic integrity check)

    # enumeration limits
    max_partitions: int = 128
    max_entries_enumerated: int = 200_000    # files + directories visited across the whole image
    max_directory_depth: int = 64
    include_deleted: bool = True             # list deleted entries (flagged deleted=True)
    file_listing_limit: int = 20_000         # max entries echoed in result["files"] (counts stay exact)

    # extraction (always into extraction_root/<analysis_id>/..., never anywhere else)
    extract_files: bool = True
    extract_deleted: bool = False            # recovered deleted content may be partial or overwritten
    extraction_root: Path = DEFAULT_EXTRACTION_ROOT
    keep_extracted_files: bool = True        # False: delete the extraction directory when finished
    neutralize_extensions: bool = False      # True: append ".quarantine" (disables the engine's extension-mismatch check)
    skip_fs_metadata_files: bool = True      # root-level $MFT, $FAT1, $Boot ... (but not $OrphanFiles)
    max_file_size_bytes: int = 50 * MIB      # per file
    max_total_extract_bytes: int = 1 * GIB   # across the whole image
    max_files_extracted: int = 5000
    read_chunk_size: int = 1 * MIB

    # analysis
    max_total_seconds: int = 1800            # wall-clock budget for the whole image
    include_full_reports: bool = False       # attach the engine's complete per-file report
    max_iocs_reported_per_type: int = 200    # aggregated IOC list at image level
    max_files_per_ioc: int = 10
