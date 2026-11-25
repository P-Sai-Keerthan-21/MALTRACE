import os
import secrets
from pathlib import Path
from typing import List
from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# Base project paths
BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Environment-driven configuration for the PS-02 Malware Analysis Platform."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Server
    HOST: str = "127.0.0.1"
    PORT: int = 8000
    ENVIRONMENT: str = "development"
    LOG_LEVEL: str = "INFO"

    # Storage & Paths
    DATA_DIR: Path = BASE_DIR / "data"
    UPLOADS_DIR: Path = BASE_DIR / "data" / "quarantine_uploads"
    DATABASE_PATH: Path = BASE_DIR / "data" / "investigations.db"
    LOG_DIR: Path = BASE_DIR / "logs"

    # Upload & Quarantine Security
    MAX_UPLOAD_SIZE_BYTES: int = 100 * 1024 * 1024  # 100 MB
    QUARANTINE_RETAIN_SAMPLES: bool = True
    QUARANTINE_RETENTION_HOURS: int = 168  # 7 days
    RATE_LIMIT_ANALYZE_PER_MINUTE: int = 15
    RATE_LIMIT_AUTH_PER_MINUTE: int = 20

    # CORS (Explicitly configured origins; no wildcard)
    ALLOWED_ORIGINS: List[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )

    # Authentication & JWT (Secrets masked via SecretStr)
    JWT_SECRET_KEY: SecretStr = Field(
        default_factory=lambda: SecretStr(secrets.token_urlsafe(32))
    )
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Initial bootstrap credentials (used only if users table is empty)
    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_PASSWORD: SecretStr = Field(
        default_factory=lambda: SecretStr("Admin@SOC2026!")
    )
    DEFAULT_ANALYST_USERNAME: str = "analyst"
    DEFAULT_ANALYST_PASSWORD: SecretStr = Field(
        default_factory=lambda: SecretStr("Analyst@SOC2026!")
    )

    # Future Dynamic Sandbox Placeholders (Milestone 2)
    SANDBOX_ENABLED: bool = False
    SANDBOX_PROVIDER: str = "cape"
    SANDBOX_API_URL: str = ""
    SANDBOX_API_KEY: SecretStr = Field(default_factory=lambda: SecretStr(""))
    SANDBOX_TIMEOUT_SECONDS: int = 120

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_allowed_origins(cls, v):
        if isinstance(v, str):
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v


settings = Settings()

# Derived and legacy-compatible path constants
STATIC_ENGINE_DIR = BASE_DIR / "static_analysis_engine"
DATA_DIR = settings.DATA_DIR
UPLOADS_DIR = settings.UPLOADS_DIR
DATABASE_PATH = settings.DATABASE_PATH
FRONTEND_DIST_DIR = BASE_DIR / "frontend" / "dist"
LOG_DIR = settings.LOG_DIR

# Ensure required runtime directories exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

# Security & Upload Configuration
MAX_UPLOAD_SIZE_BYTES = settings.MAX_UPLOAD_SIZE_BYTES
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
    ".txt", ".sh", ".ps1", ".bat", ".vbs", ".js",
}

# Platform Metadata
PLATFORM_NAME = "Automated Malware Analysis & Threat Intelligence Platform"
PLATFORM_VERSION = "1.1.0"
STAGE_NAME = "Milestone 1 (Hardened) — Static Analysis & Forensics"
