#!/usr/bin/env python3
"""
Automated Malware Analysis & Threat Intelligence Platform
Server Runner
"""
import sys
from pathlib import Path

# Ensure paths
ROOT_DIR = Path(__file__).resolve().parent
STATIC_ENGINE_DIR = ROOT_DIR / "static_analysis_engine"

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(STATIC_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(STATIC_ENGINE_DIR))

# Ensure venv site-packages if available. Windows only: that folder holds Windows builds,
# which break a Linux run (Docker, WSL) of the same project folder
VENV_PACKAGES = STATIC_ENGINE_DIR / ".venv" / "Lib" / "site-packages"
if sys.platform == "win32" and VENV_PACKAGES.exists() and str(VENV_PACKAGES) not in sys.path:
    sys.path.insert(0, str(VENV_PACKAGES))

import uvicorn
from backend.config import settings

if __name__ == "__main__":
    port = settings.PORT
    host = settings.HOST

    print("=" * 70)
    print(" AUTOMATED MALWARE ANALYSIS & THREAT INTELLIGENCE PLATFORM ")
    print(" National Cyber Crime Investigation & Forensic Platform ")
    print("=" * 70)
    print("[*] Engine: Integrated Static Malware Analysis Engine (v1.0.0)")
    print(f"[*] Environment: {settings.ENVIRONMENT}")
    print(f"[*] Server starting on: http://{host}:{port}")
    print(f"[*] REST API Documentation: http://{host}:{port}/docs")
    print(f"[*] Database: {settings.DATABASE_PATH.name} (SQLite WAL)")
    print("=" * 70)

    # uvicorn would otherwise believe X-Forwarded-For from any local connection
    uvicorn.run("backend.app:app", host=host, port=port, reload=False,
                proxy_headers=settings.TRUST_PROXY_HEADERS)
