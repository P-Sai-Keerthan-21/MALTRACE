#!/usr/bin/env python3
"""
Automated Malware Analysis & Threat Intelligence Platform
Server Runner
"""
import sys
import os
from pathlib import Path

# Ensure paths
ROOT_DIR = Path(__file__).resolve().parent
STATIC_ENGINE_DIR = ROOT_DIR / "static_analysis_engine"

if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
if str(STATIC_ENGINE_DIR) not in sys.path:
    sys.path.insert(0, str(STATIC_ENGINE_DIR))

# Ensure venv site-packages if available
VENV_PACKAGES = STATIC_ENGINE_DIR / ".venv" / "Lib" / "site-packages"
if VENV_PACKAGES.exists() and str(VENV_PACKAGES) not in sys.path:
    sys.path.insert(0, str(VENV_PACKAGES))

import uvicorn

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    host = os.environ.get("HOST", "127.0.0.1")
    
    print("=" * 70)
    print(" AUTOMATED MALWARE ANALYSIS & THREAT INTELLIGENCE PLATFORM ")
    print(" National Cyber Crime Investigation & Forensic Platform ")
    print("=" * 70)
    print(f"[*] Engine: Integrated Static Malware Analysis Engine (v1.0.0)")
    print(f"[*] Server starting on: http://{host}:{port}")
    print(f"[*] REST API Documentation: http://{host}:{port}/docs")
    print(f"[*] Database: data/investigations.db (SQLite)")
    print("=" * 70)
    
    uvicorn.run("backend.app:app", host=host, port=port, reload=False)
