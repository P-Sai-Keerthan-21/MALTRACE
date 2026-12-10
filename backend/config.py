import json
import secrets
from pathlib import Path
from typing import Annotated, List, Optional
from pydantic import Field, PrivateAttr, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Base project paths
BASE_DIR = Path(__file__).resolve().parent.parent

_KNOWN_WEAK_SECRETS = {
    "",
    "changeme",
    "secret",
    "dev-secret",
    "replace-with-strong-random-secret",
    "your-secret-key",
    "admin",
    "password",
    "admin@soc2026!",
    "analyst@soc2026!",
}

_DEV_DEFAULT_ADMIN_PW = "Admin@SOC2026!"
_DEV_DEFAULT_ANALYST_PW = "Analyst@SOC2026!"


def _is_weak_secret(value: str, min_bytes: int = 32) -> bool:
    stripped = value.strip()
    if stripped.lower() in _KNOWN_WEAK_SECRETS:
        return True
    if len(stripped.encode("utf-8")) < min_bytes:
        return True
    # Reject trivial repeated characters (e.g., "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    if len(set(stripped)) < 8:
        return True
    return False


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

    # Believe X-Forwarded-For only behind a reverse proxy that sets it
    TRUST_PROXY_HEADERS: bool = False

    # Evidence storage & analysis jobs (MAX_UPLOAD_SIZE_BYTES stays the limit for ordinary files)
    MAX_PCAP_SIZE_BYTES: int = 200 * 1024 * 1024
    MAX_DISK_IMAGE_SIZE_BYTES: int = 1024 * 1024 * 1024
    JOB_WORKERS: int = Field(default=2, ge=1, le=16)
    NETWORK_TIMEOUT_SECONDS: int = Field(default=300, ge=1)
    NETWORK_MAX_PACKETS: int = Field(default=500_000, ge=1)
    DISK_TIMEOUT_SECONDS: int = Field(default=1800, ge=1)
    WORKER_MEMORY_LIMIT_MB: int = Field(default=1024, ge=64)

    # CORS (Explicitly configured origins; no wildcard)
    # NoDecode: read as written, so .env can list origins separated by commas as well as in JSON
    ALLOWED_ORIGINS: Annotated[List[str], NoDecode] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )

    # Authentication & JWT (Secrets masked via SecretStr)
    JWT_SECRET_KEY: Optional[SecretStr] = None
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Initial bootstrap credentials (used only if users table is empty)
    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_PASSWORD: Optional[SecretStr] = None
    DEFAULT_ANALYST_USERNAME: str = "analyst"
    DEFAULT_ANALYST_PASSWORD: Optional[SecretStr] = None

    # Dynamic analysis in a CAPE sandbox (off unless enabled and an address is set)
    SANDBOX_ENABLED: bool = False
    SANDBOX_PROVIDER: str = "cape"
    SANDBOX_API_URL: str = ""
    SANDBOX_API_KEY: SecretStr = Field(default_factory=lambda: SecretStr(""))
    SANDBOX_TIMEOUT_SECONDS: int = Field(default=120, ge=1)          # how long the sample runs
    SANDBOX_MAX_WAIT_SECONDS: int = Field(default=1800, ge=1)        # how long a job waits for the report
    SANDBOX_MAX_FILE_BYTES: int = Field(default=100 * 1024 * 1024, ge=1)
    # Always sent with a submission: without one CAPE may choose an outbound route by itself
    SANDBOX_NETWORK_ROUTE: str = Field(default="none", pattern=r"^[A-Za-z0-9_.:-]{1,64}$")
    SANDBOX_VERIFY_TLS: bool = True
    SANDBOX_CA_BUNDLE: str = ""

    # Internal flags (never serialized or logged)
    _ephemeral_jwt_secret: bool = PrivateAttr(default=False)
    _using_default_passwords: bool = PrivateAttr(default=False)

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_allowed_origins(cls, v):
        if isinstance(v, str):
            if v.strip().startswith("["):
                return json.loads(v)
            return [origin.strip() for origin in v.split(",") if origin.strip()]
        return v

    @model_validator(mode="after")
    def validate_security_configuration(self) -> "Settings":
        env = self.ENVIRONMENT.strip().lower()
        is_prod = env == "production"

        if is_prod and not self.SANDBOX_VERIFY_TLS:
            raise ValueError("PRODUCTION SECURITY ERROR: SANDBOX_VERIFY_TLS cannot be turned off; "
                             "set SANDBOX_CA_BUNDLE for a private certificate authority.")

        # 1. Validate JWT_SECRET_KEY
        raw_jwt = self.JWT_SECRET_KEY.get_secret_value().strip() if self.JWT_SECRET_KEY else ""
        if is_prod:
            if not raw_jwt:
                raise ValueError(
                    "PRODUCTION SECURITY ERROR: JWT_SECRET_KEY must be explicitly set when ENVIRONMENT=production."
                )
            if _is_weak_secret(raw_jwt, min_bytes=32):
                raise ValueError(
                    "PRODUCTION SECURITY ERROR: JWT_SECRET_KEY is too weak or uses a known placeholder/default; "
                    "provide at least 32 bytes of unpredictable random material."
                )
        else:
            if not raw_jwt:
                self.JWT_SECRET_KEY = SecretStr(secrets.token_urlsafe(32))
                self._ephemeral_jwt_secret = True

        # 2. Validate bootstrap credentials
        raw_admin_pw = (
            self.DEFAULT_ADMIN_PASSWORD.get_secret_value().strip()
            if self.DEFAULT_ADMIN_PASSWORD
            else ""
        )
        raw_analyst_pw = (
            self.DEFAULT_ANALYST_PASSWORD.get_secret_value().strip()
            if self.DEFAULT_ANALYST_PASSWORD
            else ""
        )

        if is_prod:
            if not raw_admin_pw or _is_weak_secret(raw_admin_pw, min_bytes=12):
                raise ValueError(
                    "PRODUCTION SECURITY ERROR: DEFAULT_ADMIN_PASSWORD must be explicitly configured "
                    "with a strong non-default password (>= 12 chars) when ENVIRONMENT=production."
                )
            if not raw_analyst_pw or _is_weak_secret(raw_analyst_pw, min_bytes=12):
                raise ValueError(
                    "PRODUCTION SECURITY ERROR: DEFAULT_ANALYST_PASSWORD must be explicitly configured "
                    "with a strong non-default password (>= 12 chars) when ENVIRONMENT=production."
                )
        else:
            if not raw_admin_pw:
                self.DEFAULT_ADMIN_PASSWORD = SecretStr(_DEV_DEFAULT_ADMIN_PW)
                self._using_default_passwords = True
            if not raw_analyst_pw:
                self.DEFAULT_ANALYST_PASSWORD = SecretStr(_DEV_DEFAULT_ANALYST_PW)
                self._using_default_passwords = True

        return self


settings = Settings()

# Derived and legacy-compatible path constants
STATIC_ENGINE_DIR = BASE_DIR / "static_analysis_engine"
DATA_DIR = settings.DATA_DIR
UPLOADS_DIR = settings.UPLOADS_DIR
DATABASE_PATH = settings.DATABASE_PATH
EVIDENCE_DIR = settings.DATA_DIR / "evidence"     # content-addressed evidence files
WORK_DIR = settings.DATA_DIR / "work"             # incoming uploads and per-job scratch space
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
PLATFORM_VERSION = "1.1.1"
STAGE_NAME = "Milestone 1 (Hardened) — Static Analysis & Forensics"
