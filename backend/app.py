import os
from fastapi import FastAPI, UploadFile, File, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from typing import Optional

from .config import (
    PLATFORM_NAME,
    PLATFORM_VERSION,
    STAGE_NAME,
    FRONTEND_DIST_DIR,
    STATIC_ENGINE_DIR
)
from .database import (
    init_db,
    get_investigations,
    get_investigation_by_id,
    delete_investigation,
    get_stats
)
from .services import save_uploaded_file, run_static_analysis

# Initialize DB on startup
init_db()

app = FastAPI(
    title=PLATFORM_NAME,
    version=PLATFORM_VERSION,
    description="Automated Malware Analysis & Threat Intelligence Platform API"
)

# Enable CORS for development frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check():
    """System status, engine version, and component health."""
    rules_dir = STATIC_ENGINE_DIR / "rules"
    rules_count = 0
    rule_files = []
    if rules_dir.exists():
        for rf in sorted(rules_dir.iterdir()):
            if rf.is_file() and rf.suffix.lower() in (".yar", ".yara"):
                rule_files.append(rf.name)
        rules_count = len(rule_files)

    return {
        "status": "healthy",
        "platform": PLATFORM_NAME,
        "version": PLATFORM_VERSION,
        "stage": STAGE_NAME,
        "engine": "Static Analysis Engine v1.0.0",
        "yara_rules_loaded": rules_count,
        "rule_files": rule_files,
        "supported_formats": [
            {"type": "pe", "name": "Windows Portable Executable", "extensions": [".exe", ".dll", ".sys", ".scr", ".ocx"]},
            {"type": "elf", "name": "Linux ELF Executable / Object", "extensions": [".elf", ".so", ".bin", ".o"]},
            {"type": "pdf", "name": "PDF Document", "extensions": [".pdf"]},
            {"type": "apk", "name": "Android Application Package", "extensions": [".apk"]},
            {"type": "zip", "name": "ZIP Archive", "extensions": [".zip", ".jar"]},
            {"type": "generic", "name": "Generic Files & Scripts", "extensions": ["*"]}
        ]
    }


@app.get("/api/stats")
def get_dashboard_stats():
    """Returns overview statistics computed from actual investigations database."""
    try:
        return get_stats()
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to retrieve investigation statistics.")


@app.post("/api/analyze")
async def analyze_file_endpoint(file: UploadFile = File(...)):
    """
    Receives an uploaded file, safely stores it in quarantine, executes the static analysis engine,
    records the findings in the SQLite database, and returns the full analysis report.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file selected for analysis.")

    try:
        saved_path, safe_filename, file_size = await save_uploaded_file(file, file.filename)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to safely store uploaded file.")

    try:
        report = run_static_analysis(saved_path, safe_filename)
        return JSONResponse(status_code=200, content=report)
    except Exception as e:
        # Avoid leaking internal paths or traceback
        raise HTTPException(status_code=500, detail=f"Static analysis failed: {str(e)[:200]}")


@app.get("/api/samples")
def list_test_samples():
    """Returns available test samples in the engine's samples/ directory."""
    samples_dir = STATIC_ENGINE_DIR / "samples"
    if not samples_dir.exists():
        return []
    
    samples = []
    for item in sorted(samples_dir.iterdir()):
        if item.is_file():
            samples.append({
                "name": item.name,
                "size_bytes": item.stat().st_size,
                "extension": item.suffix.lower()
            })
    return samples


@app.post("/api/analyze-sample/{sample_name}")
def analyze_bundled_sample(sample_name: str):
    """Safely runs static analysis on a bundled test sample."""
    import shutil
    import uuid
    from .config import UPLOADS_DIR

    # Sanitize sample name to prevent path traversal
    base_name = os.path.basename(sample_name)
    sample_path = STATIC_ENGINE_DIR / "samples" / base_name
    if not sample_path.exists() or not sample_path.is_file():
        raise HTTPException(status_code=404, detail="Requested test sample not found.")

    # Copy to quarantine directory
    quarantined_name = f"sample_run_{uuid.uuid4().hex[:8]}_{base_name}"
    target_path = UPLOADS_DIR / quarantined_name
    shutil.copy(sample_path, target_path)

    try:
        report = run_static_analysis(target_path, base_name)
        return JSONResponse(status_code=200, content=report)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Static analysis failed: {str(e)[:200]}")



@app.get("/api/analyses")
def list_analyses(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    verdict: Optional[str] = None,
    file_type: Optional[str] = None
):
    """Lists historical investigations with filtering, search, and pagination."""
    try:
        return get_investigations(
            limit=limit,
            offset=offset,
            search=search,
            verdict=verdict,
            file_type=file_type
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail="Failed to query investigations history.")


@app.get("/api/analyses/{analysis_id}")
def get_analysis_details(analysis_id: str):
    """Retrieves full analysis report for a specific investigation."""
    record = get_investigation_by_id(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation record not found.")
    return record


@app.delete("/api/analyses/{analysis_id}")
def delete_analysis(analysis_id: str):
    """Deletes an investigation record from history."""
    success = delete_investigation(analysis_id)
    if not success:
        raise HTTPException(status_code=404, detail="Investigation record not found or already deleted.")
    return {"status": "success", "message": "Investigation record deleted successfully."}


@app.get("/api/analyses/{analysis_id}/export")
def export_analysis_json(analysis_id: str):
    """Downloads the full static analysis report as a formatted JSON document."""
    record = get_investigation_by_id(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation record not found.")

    report = record.get("report")
    filename = record.get("filename", "sample")
    safe_download_name = f"static_analysis_{filename}_{analysis_id[:8]}.json"

    return Response(
        content=JSONResponse(content=report).body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{safe_download_name}"'}
    )


# Serve frontend if built
if FRONTEND_DIST_DIR.exists() and (FRONTEND_DIST_DIR / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST_DIR / "assets")), name="assets")

    @app.get("/{full_path:path}")
    def serve_frontend(full_path: str):
        requested_file = FRONTEND_DIST_DIR / full_path
        if full_path and requested_file.exists() and requested_file.is_file():
            return FileResponse(str(requested_file))
        return FileResponse(str(FRONTEND_DIST_DIR / "index.html"))
