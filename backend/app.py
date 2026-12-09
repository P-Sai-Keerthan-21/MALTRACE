import os
import uuid
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, UploadFile, File, HTTPException, Response, Depends, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

from .config import (
    settings,
    PLATFORM_NAME,
    PLATFORM_VERSION,
    STAGE_NAME,
    FRONTEND_DIST_DIR,
    STATIC_ENGINE_DIR,
)
from .database import (
    init_db,
    get_investigations,
    get_investigation_by_id,
    get_investigation_strings,
    hydrate_report_strings,
    delete_investigation,
    get_stats,
    get_user_by_username,
    create_user,
    list_users,
)
from .services import (
    save_uploaded_file,
    stage_bundled_sample,
    run_static_analysis,
    sanitize_filename,
    cleanup_expired_quarantine,
    validate_quarantine_ref,
    delete_quarantined_sample,
)
from .auth import (
    authenticate_user,
    create_access_token,
    hash_password,
    seed_default_users,
    get_current_user,
    require_analyst,
    require_admin,
    VALID_ROLES,
)
from .rate_limit import rate_limiter, get_client_ip
from .logging_config import logger
from . import audit, evidence, jobs, sandbox
from .errors import PlatformError
from .routers import (
    audit as audit_routes, cases, evidence as evidence_routes, iocs, jobs as job_routes, reports as report_routes,
)
from .upload_guard import UploadGuard
from .security_headers import SecurityHeaders


# Initialize DB and bootstrap default accounts on startup
init_db()
seed_default_users()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Run queued analysis jobs while the server is up (one server process)."""
    jobs.recover()
    dispatcher = jobs.Dispatcher(settings.JOB_WORKERS, poller=sandbox.step, interval=sandbox.POLL_SECONDS)
    dispatcher.start()
    try:
        yield
    finally:
        await run_in_threadpool(dispatcher.stop)


app = FastAPI(
    title=PLATFORM_NAME,
    version=PLATFORM_VERSION,
    description="Automated Malware Analysis & Threat Intelligence Platform API",
    lifespan=lifespan,
    # The interactive documentation loads scripts from a CDN and lists every route: development only
    **({"docs_url": None, "redoc_url": None, "openapi_url": None}
       if settings.ENVIRONMENT.strip().lower() == "production" else {}),
)

# Added before CORS so that CORS headers are also put on the guard's refusals
app.add_middleware(UploadGuard)

# Strict CORS configuration (no wildcard)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Added last, so it is outermost and also covers the guard's and CORS's own answers
app.add_middleware(SecurityHeaders)


@app.exception_handler(PlatformError)
async def platform_error_handler(_request: Request, exc: PlatformError):
    return JSONResponse(status_code=exc.status_code, content={"detail": str(exc)})


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Prevent internal paths or Python stack traces from leaking to API clients."""
    logger.error("Unhandled server error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "An internal server error occurred."},
    )


# --- Pydantic Schemas ---

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class CreateUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="analyst")


# --- Health & Authentication Endpoints ---

@app.get("/api/health")
def health_check():
    """System status, engine version, and component health (no secrets exposed)."""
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
        "auth_enabled": True,
        "sandbox_enabled": settings.SANDBOX_ENABLED,
        "quarantine_retention_hours": settings.QUARANTINE_RETENTION_HOURS,
        "upload_limits_bytes": {kind: evidence.size_limit(kind) for kind in evidence.KINDS},
        "supported_formats": [
            {"type": "pe", "name": "Windows Portable Executable", "extensions": [".exe", ".dll", ".sys", ".scr", ".ocx"]},
            {"type": "elf", "name": "Linux ELF Executable / Object", "extensions": [".elf", ".so", ".bin", ".o"]},
            {"type": "pdf", "name": "PDF Document", "extensions": [".pdf"]},
            {"type": "apk", "name": "Android Application Package", "extensions": [".apk"]},
            {"type": "zip", "name": "ZIP Archive", "extensions": [".zip", ".jar"]},
            {"type": "generic", "name": "Generic Files & Scripts", "extensions": ["*"]},
        ],
    }


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request):
    """Authenticate analyst or administrator and issue a JWT access token."""
    client_ip = get_client_ip(request)
    rate_limiter.check(client_ip, "auth_login", settings.RATE_LIMIT_AUTH_PER_MINUTE)

    user = authenticate_user(payload.username, payload.password)
    if not user:
        audit.record("login", {"username": payload.username}, "failure", request)
        logger.warning("Failed login attempt for username=%s ip=%s", payload.username, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token, expires_in = create_access_token(user["id"], user["username"], user["role"])
    audit.record("login", user, request=request)
    logger.info("User logged in: username=%s role=%s", user["username"], user["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": user,
    }


@app.get("/api/auth/me")
def get_me(current_user: dict = Depends(get_current_user)):
    """Return the currently authenticated user profile."""
    return current_user


@app.get("/api/auth/users")
def list_all_users(_admin: dict = Depends(require_admin)):
    """List all platform user accounts (admin only)."""
    return {"users": list_users()}


@app.post("/api/auth/users", status_code=status.HTTP_201_CREATED)
def register_user(payload: CreateUserRequest, request: Request, admin: dict = Depends(require_admin)):
    """Create a new analyst or administrator account (admin only)."""
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Role must be 'analyst' or 'admin'.")
    if get_user_by_username(payload.username.strip()):
        raise HTTPException(status_code=409, detail="Username already exists.")

    try:
        pw_hash = hash_password(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    created = create_user(
        user_id=f"usr_{uuid.uuid4().hex[:12]}",
        username=payload.username.strip(),
        password_hash=pw_hash,
        role=payload.role,
    )
    audit.record("user_created", admin, request=request, object_type="user", object_id=created["id"],
                 details={"username": created["username"], "role": created["role"]})
    logger.info("Admin created new user: username=%s role=%s", created["username"], created["role"])
    return created


# --- Protected Investigation & Analysis Endpoints ---

@app.get("/api/stats")
def get_dashboard_stats(_user: dict = Depends(require_analyst)):
    """Returns overview statistics computed from actual investigations database."""
    try:
        return get_stats()
    except Exception as exc:
        logger.error("Failed to retrieve stats: %s", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Failed to retrieve investigation statistics.")


async def _audit_analysis(user: dict, request: Request, file_name: str, report: Optional[dict] = None) -> None:
    """Without a report the analysis failed."""
    report = report or {}
    await run_in_threadpool(
        audit.record, "evidence_uploaded", user, "success" if report else "failure", request, "investigation",
        report.get("analysis_id"),
        {"file_name": file_name, "sha256": (report.get("hashes") or {}).get("sha256"), "kind": "file"},
    )


@app.post("/api/analyze")
async def analyze_file_endpoint(
    request: Request,
    file: UploadFile = File(...),
    current_user: dict = Depends(require_analyst),
):
    """
    Receives an uploaded file, safely stores it in non-executable quarantine,
    runs static analysis in a threadpool without blocking the event loop,
    records findings in SQLite, and returns the report.
    """
    client_ip = get_client_ip(request)
    rate_limiter.check(client_ip, "analyze", settings.RATE_LIMIT_ANALYZE_PER_MINUTE)

    if not file.filename:
        raise HTTPException(status_code=400, detail="No file selected for analysis.")

    try:
        saved_path, safe_filename, _file_size = await save_uploaded_file(file, file.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        logger.error("Upload quarantine storage failed: %s", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Failed to safely store uploaded file.")

    try:
        report = await run_in_threadpool(
            run_static_analysis,
            saved_path,
            safe_filename,
            current_user.get("username"),
        )
        await _audit_analysis(current_user, request, safe_filename, report)
        return JSONResponse(status_code=200, content=report)
    except Exception:
        await _audit_analysis(current_user, request, safe_filename)
        raise HTTPException(status_code=500, detail="Static analysis failed to process the sample.")


@app.get("/api/samples")
def list_test_samples(_user: dict = Depends(require_analyst)):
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
                "extension": item.suffix.lower(),
            })
    return samples


@app.post("/api/analyze-sample/{sample_name}")
async def analyze_bundled_sample(
    sample_name: str,
    request: Request,
    current_user: dict = Depends(require_analyst),
):
    """Safely runs static analysis on a bundled test sample in a threadpool."""
    client_ip = get_client_ip(request)
    rate_limiter.check(client_ip, "analyze", settings.RATE_LIMIT_ANALYZE_PER_MINUTE)

    base_name = os.path.basename(sample_name)
    sample_path = (STATIC_ENGINE_DIR / "samples" / base_name).resolve()
    samples_root = (STATIC_ENGINE_DIR / "samples").resolve()
    if samples_root not in sample_path.parents or not sample_path.exists() or not sample_path.is_file():
        raise HTTPException(status_code=404, detail="Requested test sample not found.")

    try:
        target_path, safe_name = await run_in_threadpool(stage_bundled_sample, sample_path, base_name)
        report = await run_in_threadpool(
            run_static_analysis,
            target_path,
            safe_name,
            current_user.get("username"),
        )
        await _audit_analysis(current_user, request, base_name, report)
        return JSONResponse(status_code=200, content=report)
    except Exception:
        await _audit_analysis(current_user, request, base_name)
        raise HTTPException(status_code=500, detail="Static analysis failed on bundled sample.")


@app.get("/api/analyses")
def list_analyses(
    limit: int = 50,
    offset: int = 0,
    search: Optional[str] = None,
    verdict: Optional[str] = None,
    file_type: Optional[str] = None,
    _user: dict = Depends(require_analyst),
):
    """Lists historical investigations with filtering, search, and pagination."""
    if limit < 1 or limit > 200:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 200.")
    if offset < 0:
        raise HTTPException(status_code=400, detail="offset must be non-negative.")

    try:
        return get_investigations(
            limit=limit,
            offset=offset,
            search=search,
            verdict=verdict,
            file_type=file_type,
        )
    except Exception as exc:
        logger.error("Failed to query investigations: %s", type(exc).__name__)
        raise HTTPException(status_code=500, detail="Failed to query investigations history.")


@app.get("/api/analyses/{analysis_id}")
def get_analysis_details(analysis_id: str, _user: dict = Depends(require_analyst)):
    """Retrieves full analysis report for a specific investigation."""
    record = get_investigation_by_id(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation record not found.")
    return record


@app.get("/api/analyses/{analysis_id}/strings")
def get_analysis_strings(
    analysis_id: str,
    limit: int = 100,
    offset: int = 0,
    search: Optional[str] = None,
    encoding: Optional[str] = None,
    _user: dict = Depends(require_analyst),
):
    """Retrieves paginated, filtered extracted strings for an investigation (PERF-03)."""
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=400, detail="limit must be between 1 and 500.")
    if offset < 0:
        raise HTTPException(status_code=400, detail="offset must be non-negative.")

    result = get_investigation_strings(
        investigation_id=analysis_id,
        limit=limit,
        offset=offset,
        search=search,
        encoding=encoding,
    )
    if result is None:
        raise HTTPException(status_code=404, detail="Investigation record not found.")
    return result


@app.delete("/api/analyses/{analysis_id}")
def delete_analysis(analysis_id: str, request: Request, current_user: dict = Depends(require_admin)):
    """Deletes an investigation record and its associated quarantine artifact (admin only)."""
    record = get_investigation_by_id(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation record not found or already deleted.")

    quarantine_ref = record.get("quarantine_path")
    if quarantine_ref:
        try:
            validate_quarantine_ref(quarantine_ref)
        except ValueError:
            logger.warning("Rejected invalid quarantine reference on delete: id=%s", analysis_id[:8])
            raise HTTPException(status_code=400, detail="Invalid quarantine file reference.")

    try:
        success = delete_investigation(analysis_id)
    except Exception as exc:
        logger.error("Database failure deleting investigation %s: %s", analysis_id[:8], type(exc).__name__)
        raise HTTPException(status_code=500, detail="Failed to delete investigation record.")

    if not success:
        raise HTTPException(status_code=404, detail="Investigation record not found or already deleted.")

    quarantine_status = "none"
    if quarantine_ref:
        cleanup_res = delete_quarantined_sample(quarantine_ref)
        quarantine_status = cleanup_res["status"]

    audit.record("investigation_deleted", current_user, request=request, object_type="investigation",
                 object_id=analysis_id, details={"quarantine_cleanup": quarantine_status})
    logger.info(
        "Investigation deleted: id=%s by admin=%s quarantine_cleanup=%s",
        analysis_id[:8],
        current_user["username"],
        quarantine_status,
    )
    return {
        "status": "success",
        "message": "Investigation record deleted successfully.",
        "quarantine_cleanup": quarantine_status,
    }


@app.get("/api/analyses/{analysis_id}/export")
def export_analysis_json(analysis_id: str, request: Request, user: dict = Depends(require_analyst)):
    """Downloads the full static analysis report as a formatted JSON document."""
    record = get_investigation_by_id(analysis_id)
    if not record:
        raise HTTPException(status_code=404, detail="Investigation record not found.")

    report = hydrate_report_strings(analysis_id, record.get("report"))
    safe_name = sanitize_filename(record.get("filename", "sample"))
    safe_download_name = f"static_analysis_{safe_name}_{analysis_id[:8]}.json"
    audit.record("analysis_exported", user, request=request, object_type="investigation", object_id=analysis_id)

    return Response(
        content=JSONResponse(content=report).body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{safe_download_name}"'},
    )


@app.post("/api/quarantine/cleanup")
def trigger_quarantine_cleanup(
    request: Request,
    max_age_hours: Optional[int] = None,
    current_user: dict = Depends(require_admin),
):
    """Purges expired quarantined artifacts older than retention policy (admin only)."""
    result = cleanup_expired_quarantine(max_age_hours=max_age_hours)
    audit.record("quarantine_cleanup", current_user, request=request,
                 details={"max_age_hours": max_age_hours, **result})
    logger.info("Manual quarantine cleanup triggered by %s", current_user["username"])
    return {"status": "success", **result}


for router in (cases.router, evidence_routes.router, job_routes.router, audit_routes.router, iocs.router,
               report_routes.router):
    app.include_router(router)


# Serve frontend if built
if FRONTEND_DIST_DIR.exists() and (FRONTEND_DIST_DIR / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST_DIR / "assets")), name="assets")

    @app.get("/{full_path:path}")
    def serve_frontend(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        dist_root = FRONTEND_DIST_DIR.resolve()
        requested_file = (FRONTEND_DIST_DIR / full_path).resolve()
        if full_path and dist_root in requested_file.parents and requested_file.exists() and requested_file.is_file():
            return FileResponse(str(requested_file))
        return FileResponse(str(FRONTEND_DIST_DIR / "index.html"))
