import os
from pathlib import Path

# Paths
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_ENGINE_DIR = BASE_DIR / "static_analysis_engine"
DATA_DIR = BASE_DIR / "data"
UPLOADS_DIR = DATA_DIR / "quarantine_uploads"
DATABASE_PATH = DATA_DIR / "investigations.db"
FRONTEND_DIST_DIR = BASE_DIR / "frontend" / "dist"

# Ensure quarantine uploads and data directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)

# Security & Upload Configuration
MAX_UPLOAD_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB max file size
ALLOWED_EXTENSIONS = {
    # Windows PE
    ".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".drv", ".efi",
    # Linux ELF
    ".so", ".elf", ".o", ".ko", ".out", ".bin",
    # Android
    ".apk",
    # Documents & Archives
    ".pdf", ".zip", ".jar",
    # Text / Scripts / Samples
    ".txt", ".sh", ".ps1", ".bat", ".vbs", ".js"
}

# Platform Metadata
PLATFORM_NAME = "Automated Malware Analysis & Threat Intelligence Platform"
PLATFORM_VERSION = "1.0.0"
STAGE_NAME = "Milestone 1 — Static Analysis & Forensics"
