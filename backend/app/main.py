"""FastAPI application: REST API, WebSocket live stream, Repeater/Decoder workbench, and Exporter."""

from __future__ import annotations

import asyncio
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.provider import AIProvider
from app.core.admin_auth import (
    auth_required,
    active_admin_token,
    ensure_admin_token,
    require_admin_token,
    supplied_token,
    token_matches,
)
from app.core.ai_local import (
    clear_terminal_output,
    exec_terminal_command,
    get_pull_status,
    get_terminal_status,
    install_or_start_ollama,
    probe_local_ai,
    start_ollama_pull,
    stop_terminal_command,
)
from app.core.browser_visual import get_novnc_capabilities, install_novnc_runtime, resolve_novnc_upstream
from app.core.config import get_settings
from app.core.cpu_guard import CpuGovernor, sample_system_cpu_percent
from app.core.events import event_hub
from app.core.gpu_accel import detect_gpu_hardware
from app.core.scope_guard import ScopeGuard, ScopeViolationError, normalize_target_url, target_violation
from app.core.security import LogRedactor, SecretVault
from app.core.state_machine import ScanState, assert_transition
from app.db.session import dispose_db, get_db, init_db
from app.models.entities import AppSettings, Project, ProjectCredential, ReportDocument, ScanJob, ScanLog
from app.orchestrator.cancellation import clear_local_cancel_flag, signal_scan_cancel
from app.orchestrator.pipeline import ephemeral_store, export_scan_document
from app.runners.zap_runner import ZapRunner
from app.schemas.finding import (
    AIConfigSchema,
    AppSettingsUpdate,
    CrucialKeySubmitRequest,
    ExportDocumentRequest,
    LocalAiPullRequest,
    ReplayRequestPayload,
    SecretMode,
    StartScanRequest,
    TerminalExecRequest,
)
from app.worker import dispatch_install_novnc, dispatch_phase_1, dispatch_phase_2

settings = get_settings()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # F-10: fail fast with an operator-facing error instead of silently encrypting
    # saved credentials with a key derivable from other .env values.
    key = get_settings().AISEC_ENCRYPTION_KEY.strip()
    if not key or key.startswith("CHANGE_ME"):
        raise RuntimeError(
            "Refusing to start: AISEC_ENCRYPTION_KEY is missing or still the placeholder "
            '(python -c "import secrets; print(secrets.token_urlsafe(32))" to generate one; '
            "the installers set it automatically)."
        )
    await init_db()
    await ensure_admin_token()
    yield
    await dispose_db()


app = FastAPI(title="aisec API", version="0.1.0", lifespan=lifespan)

@app.middleware("http")
async def admin_token_middleware(request: Request, call_next):
    """Require the admin token on /api/* unless the operator explicitly opted out."""
    # scope["path"] is what the router matches; request.url.path is rebuilt from the client's Host header.
    if request.scope["path"].startswith("/api/") and request.method != "OPTIONS" and auth_required():
        if not token_matches(supplied_token(request)):
            return JSONResponse(status_code=401, content={"detail": "Unauthorized: invalid or missing AISEC_ADMIN_TOKEN"})
    return await call_next(request)


# Added after the auth middleware so it wraps it and 401 responses stay readable by allowed origins.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _serialize_scan(job: ScanJob) -> dict[str, Any]:
    return {
        "id": job.id,
        "project_id": job.project_id,
        "state": job.state,
        "target_url": job.target_url,
        "allowed_scopes": job.allowed_scopes,
        "scan_config": job.scan_config,
        "pretest_report_config": job.pretest_report_config,
        "crucial_key_prompt": job.crucial_key_prompt,
        "secret_mode": job.secret_mode,
        "error_message": job.error_message,
        "has_report": job.unified_report is not None,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
        "finished_at": job.finished_at.isoformat() if job.finished_at else None,
    }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "aisec-backend"}


# ---------------------------------------------------------------------------
# Rust Intercepting Proxy Control
# ---------------------------------------------------------------------------
@app.get("/api/proxy/status")
async def proxy_status() -> dict[str, Any]:
    if not settings.PROXY_CONTROL_URL:
        return {"online": False, "proxy_port": settings.AISEC_PROXY_PORT, "detail": "PROXY_CONTROL_URL not configured"}
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(f"{settings.PROXY_CONTROL_URL.rstrip('/')}/health")
            return {"online": resp.status_code == 200, "proxy_port": settings.AISEC_PROXY_PORT, "detail": resp.json()}
    except Exception as exc:
        return {"online": False, "proxy_port": settings.AISEC_PROXY_PORT, "detail": str(exc)}


@app.post("/api/proxy/clear")
async def proxy_clear() -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.post(
                f"{settings.PROXY_CONTROL_URL.rstrip('/')}/control/clear",
                headers={"X-Runner-Token": settings.AISEC_RUNNER_TOKEN},
            )
            resp.raise_for_status()
            return resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Proxy unreachable: {exc}") from exc


# ---------------------------------------------------------------------------
# Projects & Persistent Crucial Keys
# ---------------------------------------------------------------------------
@app.get("/api/projects")
async def list_projects(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    rows = (await db.execute(select(Project).order_by(desc(Project.created_at)))).scalars().all()
    return [
        {
            "id": p.id,
            "name": p.name,
            "target_url": p.target_url,
            "allowed_scopes": p.allowed_scopes,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        }
        for p in rows
    ]


@app.get("/api/projects/{project_id}/credentials")
async def list_project_credentials(project_id: str, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    rows = (
        await db.execute(
            select(ProjectCredential)
            .where(ProjectCredential.project_id == project_id)
            .order_by(desc(ProjectCredential.created_at))
        )
    ).scalars().all()
    return [
        {
            "id": c.id,
            "project_id": c.project_id,
            "label": c.label,
            "key_type": c.key_type,
            "created_at": c.created_at.isoformat() if c.created_at else None,
        }
        for c in rows
    ]


@app.delete("/api/credentials/{credential_id}")
async def delete_credential(credential_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    row = await db.get(ProjectCredential, credential_id)
    if not row:
        raise HTTPException(status_code=404, detail="Credential not found")
    await db.delete(row)
    await db.commit()
    return {"status": "deleted"}


async def _delete_project_if_idle(project: Project, db: AsyncSession) -> bool:
    active_states = {
        ScanState.START_TESTING.value,
        ScanState.PROCESS_TESTING_PHASE_1.value,
        ScanState.PROCESS_TESTING_CONTINUE.value,
    }
    scans = (await db.execute(select(ScanJob).where(ScanJob.project_id == project.id))).scalars().all()
    if any(s.state in active_states for s in scans):
        return False
    for s in scans:
        await signal_scan_cancel(s.id)
        await _cleanup_scan_files(s.id, db)
        await ephemeral_store.wipe(s.id)
    await db.delete(project)
    return True


@app.delete("/api/projects/{project_id}")
async def delete_project(project_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    project = await db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    deleted = await _delete_project_if_idle(project, db)
    if not deleted:
        raise HTTPException(status_code=409, detail="Cannot remove project while a scan is actively running.")
    await db.commit()
    return {"status": "deleted", "id": project_id}


@app.delete("/api/projects")
async def clear_projects_and_credentials(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    creds = (await db.execute(select(ProjectCredential))).scalars().all()
    deleted_creds = 0
    for c in creds:
        await db.delete(c)
        deleted_creds += 1

    projects = (await db.execute(select(Project))).scalars().all()
    deleted_projects = 0
    for proj in projects:
        if await _delete_project_if_idle(proj, db):
            deleted_projects += 1

    await db.commit()
    return {
        "status": "cleared",
        "deleted_projects": deleted_projects,
        "deleted_credentials": deleted_creds,
    }


# ---------------------------------------------------------------------------
# Scans Lifecycle
# ---------------------------------------------------------------------------
@app.get("/api/scans")
async def list_scans(db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    rows = (await db.execute(select(ScanJob).order_by(desc(ScanJob.created_at)).limit(50))).scalars().all()
    return [_serialize_scan(job) for job in rows]


@app.post("/api/scans/start")
async def start_scan(req: StartScanRequest, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    try:
        guard = ScopeGuard(
            target_url=req.target_url,
            allowed_scopes=req.allowed_scopes,
            authorization_confirmed=req.authorization_confirmed,
        )
    except ScopeViolationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Reuse existing project by target_url or create a new project
    existing_proj = (
        await db.execute(select(Project).where(Project.target_url == guard.target_url).limit(1))
    ).scalar_one_or_none()
    if existing_proj:
        project = existing_proj
    else:
        project = Project(
            name=req.project_name.strip(),
            target_url=guard.target_url,
            allowed_scopes=guard.allowed_scopes,
        )
        db.add(project)
        await db.flush()

    secret_mode = "PERSISTENT" if req.reuse_credential_id else req.default_secret_mode.value

    job = ScanJob(
        project_id=project.id,
        state=ScanState.START_TESTING.value,
        target_url=guard.target_url,
        allowed_scopes=guard.allowed_scopes,
        scan_config=req.scan_config.model_dump(mode="json"),
        pretest_report_config=req.pretest_report_config.model_dump(mode="json"),
        secret_mode=secret_mode,
        persistent_credential_id=req.reuse_credential_id,
    )
    db.add(job)
    await db.commit()
    await db.refresh(job)

    clear_local_cancel_flag(job.id)
    await dispatch_phase_1(job.id)
    return _serialize_scan(job)


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    job = await db.get(ScanJob, scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    data = _serialize_scan(job)
    docs = (
        await db.execute(select(ReportDocument).where(ReportDocument.scan_id == scan_id).order_by(desc(ReportDocument.created_at)))
    ).scalars().all()
    data["documents"] = [
        {
            "id": d.id,
            "format": d.format,
            "language": d.language,
            "ai_endpoint": d.ai_endpoint,
            "ai_model": d.ai_model,
            "content_markdown": d.content_markdown,
            "created_at": d.created_at.isoformat() if d.created_at else None,
        }
        for d in docs
    ]
    return data


@app.post("/api/scans/{scan_id}/crucial-key")
async def submit_crucial_key(
    scan_id: str,
    req: CrucialKeySubmitRequest,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    job = await db.get(ScanJob, scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    if job.state != ScanState.WAITING_CRUCIAL_KEY.value:
        raise HTTPException(status_code=409, detail=f"Scan is in state {job.state}, not WAITING_CRUCIAL_KEY")

    if req.skip:
        job.secret_mode = "NONE"
        job.persistent_credential_id = None
    else:
        creds_dict = req.credentials.model_dump(exclude_none=True)
        if req.mode == SecretMode.PERSISTENT:
            encrypted = SecretVault().encrypt_dict(creds_dict)
            key_type = "bearer" if creds_dict.get("bearer_token") else ("cookie" if creds_dict.get("cookie") else "credentials")
            cred_row = ProjectCredential(
                project_id=job.project_id,
                label=req.label,
                key_type=key_type,
                encrypted_payload=encrypted,
            )
            db.add(cred_row)
            await db.flush()
            job.secret_mode = SecretMode.PERSISTENT.value
            job.persistent_credential_id = cred_row.id
        else:
            await ephemeral_store.put(scan_id, creds_dict)
            job.secret_mode = SecretMode.EPHEMERAL.value
            job.persistent_credential_id = None

    job.crucial_key_prompt = None
    job.state = assert_transition(ScanState(job.state), ScanState.PROCESS_TESTING_CONTINUE).value
    await db.commit()
    await db.refresh(job)

    await dispatch_phase_2(job.id)
    return _serialize_scan(job)


async def _abort_external_engines() -> None:
    """Stop active OWASP ZAP scans and Rust runner jobs immediately on cancellation."""
    cur = get_settings()
    if cur.ENVIRONMENT == "test":
        return
    try:
        await ZapRunner(redactor=LogRedactor()).stop_all_scans()
    except Exception:
        pass
    if cur.RUNNER_MODE == "remote":
        try:
            async with httpx.AsyncClient(timeout=2.0) as client:
                await client.post(
                    f"{cur.RUNNER_SERVICE_URL.rstrip('/')}/control/abort",
                    headers={"X-Runner-Token": cur.AISEC_RUNNER_TOKEN},
                )
        except Exception:
            pass


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    job = await db.get(ScanJob, scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    if job.state in {ScanState.COMPLETED.value, ScanState.FAILED.value, ScanState.CANCELLED.value}:
        return _serialize_scan(job)

    job.state = ScanState.CANCELLED.value
    await db.commit()
    await signal_scan_cancel(scan_id)
    await _abort_external_engines()
    await ephemeral_store.wipe(scan_id)
    await event_hub.publish(scan_id, {"type": "state_change", "state": ScanState.CANCELLED.value})
    return _serialize_scan(job)


async def _cleanup_scan_files(scan_id: str, db: AsyncSession) -> None:
    docs = (await db.execute(select(ReportDocument).where(ReportDocument.scan_id == scan_id))).scalars().all()
    for d in docs:
        if d.file_path:
            try:
                Path(d.file_path).unlink(missing_ok=True)
            except Exception:
                pass


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    job = await db.get(ScanJob, scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")

    await signal_scan_cancel(scan_id)
    await _cleanup_scan_files(scan_id, db)
    await ephemeral_store.wipe(scan_id)
    await db.delete(job)
    await db.commit()
    return {"status": "deleted", "id": scan_id}


@app.delete("/api/scans")
async def clear_scan_history(include_active: bool = False, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    rows = (await db.execute(select(ScanJob))).scalars().all()
    active_states = {ScanState.START_TESTING.value, ScanState.PROCESS_TESTING_PHASE_1.value, ScanState.PROCESS_TESTING_CONTINUE.value}
    deleted_count = 0
    for job in rows:
        if not include_active and job.state in active_states:
            continue
        await signal_scan_cancel(job.id)
        await _cleanup_scan_files(job.id, db)
        await ephemeral_store.wipe(job.id)
        await db.delete(job)
        deleted_count += 1
    await db.commit()
    return {"status": "cleared", "deleted_count": deleted_count}


@app.get("/api/scans/{scan_id}/report")
async def get_scan_report(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    job = await db.get(ScanJob, scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    if not job.unified_report:
        raise HTTPException(status_code=404, detail="Report not generated yet")
    return job.unified_report


@app.get("/api/scans/{scan_id}/logs")
async def get_scan_logs(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[dict[str, Any]]:
    rows = (
        await db.execute(select(ScanLog).where(ScanLog.scan_id == scan_id).order_by(ScanLog.id))
    ).scalars().all()
    return [
        {
            "id": l.id,
            "level": l.level,
            "phase": l.phase,
            "source": l.source,
            "message": l.message,
            "timestamp": l.created_at.isoformat() if l.created_at else None,
        }
        for l in rows
    ]


@app.post("/api/scans/{scan_id}/export")
async def trigger_export(scan_id: str, req: ExportDocumentRequest, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    job = await db.get(ScanJob, scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan not found")
    if not job.unified_report:
        raise HTTPException(status_code=409, detail="Scan has not reached SHOW_REPORTING yet")

    override = req.model_dump(exclude_none=True, mode="json")
    doc = await export_scan_document(scan_id=scan_id, override_config=override)
    return {
        "id": doc.id,
        "scan_id": doc.scan_id,
        "format": doc.format,
        "language": doc.language,
        "ai_endpoint": doc.ai_endpoint,
        "ai_model": doc.ai_model,
        "content_markdown": doc.content_markdown,
        "created_at": doc.created_at.isoformat() if doc.created_at else None,
    }


@app.get("/api/scans/{scan_id}/documents/{doc_id}/download")
async def download_document(scan_id: str, doc_id: str, db: AsyncSession = Depends(get_db)):
    doc = await db.get(ReportDocument, doc_id)
    if not doc or doc.scan_id != scan_id:
        raise HTTPException(status_code=404, detail="Document not found")
    if not doc.file_path or not Path(doc.file_path).exists():
        raise HTTPException(status_code=404, detail="Exported file not found on disk")

    ext_map = {"markdown": "md", "pdf": "pdf", "docx": "docx"}
    media_map = {
        "markdown": "text/markdown",
        "pdf": "application/pdf",
        "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    }
    ext = ext_map.get(doc.format, "md")
    return FileResponse(
        path=doc.file_path,
        media_type=media_map.get(doc.format, "application/octet-stream"),
        filename=f"aisec-report-{scan_id}.{ext}",
    )


# ---------------------------------------------------------------------------
# Built-in Repeater Workbench (Burp-style request replay inside authorized scope)
# ---------------------------------------------------------------------------
@app.post("/api/tools/repeater")
async def repeater_replay(req: ReplayRequestPayload, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    try:
        clean_url = normalize_target_url(req.url)
    except ScopeViolationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    violation = target_violation(urlparse(clean_url).hostname or "")
    if violation:
        raise HTTPException(status_code=403, detail=violation)

    if req.scan_id:
        job = await db.get(ScanJob, req.scan_id)
        if not job:
            raise HTTPException(status_code=404, detail="Scan not found")
        guard = ScopeGuard(
            target_url=job.target_url,
            allowed_scopes=job.allowed_scopes,
            authorization_confirmed=True,
        )
        if not guard.is_url_in_scope(clean_url):
            raise HTTPException(status_code=403, detail="Repeater URL is outside the scan's authorized scope.")

    app_cfg = await db.get(AppSettings, 1)
    redact_enabled = bool(app_cfg.redact_sensitive_data) if app_cfg and app_cfg.redact_sensitive_data is not None else True
    redactor = LogRedactor(enabled=redact_enabled)
    for hk, hv in req.headers.items():
        if hk.lower() in {"authorization", "cookie", "x-api-key"}:
            redactor.register(hv)

    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
            resp = await client.request(
                method=req.method.upper(),
                url=clean_url,
                headers=req.headers,
                content=req.body.encode("utf-8") if req.body else None,
            )
            latency_ms = int((time.perf_counter() - t0) * 1000)
            return {
                "status_code": resp.status_code,
                "latency_ms": latency_ms,
                "headers": redactor.redact_obj(dict(resp.headers)),
                "body": redactor.redact_text(resp.text[:15000]),
            }
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Replay request failed: {exc}") from exc


# ---------------------------------------------------------------------------
# Global Settings & AI Endpoint Connection Test
# ---------------------------------------------------------------------------
@app.get("/api/settings")
async def get_app_settings(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    row = await db.get(AppSettings, 1)
    if not row:
        row = AppSettings(
            id=1,
            ai_base_url=settings.AI_DEFAULT_BASE_URL,
            ai_model=settings.AI_DEFAULT_MODEL,
        )
        db.add(row)
        await db.commit()
        await db.refresh(row)

    return {
        "ai_base_url": row.ai_base_url,
        "has_api_key": bool(row.ai_api_key_encrypted),
        "ai_model": row.ai_model,
        "default_language": row.default_language,
        "default_format": row.default_format,
        "default_sections": row.default_sections,
        "redact_sensitive_data": bool(row.redact_sensitive_data if row.redact_sensitive_data is not None else True),
        "max_cpu_percent": int(row.max_cpu_percent if row.max_cpu_percent is not None else settings.AISEC_MAX_CPU_PERCENT),
        "gpu_mode": row.gpu_mode or settings.AISEC_GPU_MODE,
        "browser_view_mode": getattr(row, "browser_view_mode", None) or settings.AISEC_BROWSER_VIEW_MODE,
    }


@app.put("/api/settings")
async def update_app_settings(req: AppSettingsUpdate, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    row = await db.get(AppSettings, 1)
    if not row:
        row = AppSettings(id=1)
        db.add(row)

    if req.ai_base_url is not None:
        row.ai_base_url = req.ai_base_url.strip()
    if req.ai_api_key is not None and req.ai_api_key != "":
        row.ai_api_key_encrypted = SecretVault().encrypt_dict({"api_key": req.ai_api_key.strip()})
    if req.ai_model is not None:
        row.ai_model = req.ai_model.strip()
    if req.default_language is not None:
        row.default_language = req.default_language
    if req.default_format is not None:
        row.default_format = req.default_format.value
    if req.default_sections is not None:
        row.default_sections = req.default_sections
    if req.redact_sensitive_data is not None:
        row.redact_sensitive_data = req.redact_sensitive_data
    if req.max_cpu_percent is not None:
        row.max_cpu_percent = max(25, min(100, int(req.max_cpu_percent)))
    if req.gpu_mode is not None:
        row.gpu_mode = req.gpu_mode
    if req.browser_view_mode is not None:
        row.browser_view_mode = req.browser_view_mode

    await db.commit()
    await db.refresh(row)
    return {
        "ai_base_url": row.ai_base_url,
        "has_api_key": bool(row.ai_api_key_encrypted),
        "ai_model": row.ai_model,
        "default_language": row.default_language,
        "default_format": row.default_format,
        "default_sections": row.default_sections,
        "redact_sensitive_data": bool(row.redact_sensitive_data if row.redact_sensitive_data is not None else True),
        "max_cpu_percent": int(row.max_cpu_percent if row.max_cpu_percent is not None else settings.AISEC_MAX_CPU_PERCENT),
        "gpu_mode": row.gpu_mode or settings.AISEC_GPU_MODE,
        "browser_view_mode": getattr(row, "browser_view_mode", None) or settings.AISEC_BROWSER_VIEW_MODE,
    }


@app.get("/api/system/resources")
async def get_system_resources(db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    row = await db.get(AppSettings, 1)
    max_cpu = int(row.max_cpu_percent if row and row.max_cpu_percent is not None else settings.AISEC_MAX_CPU_PERCENT)
    gpu_mode = (row.gpu_mode if row and row.gpu_mode else settings.AISEC_GPU_MODE)
    gov = CpuGovernor(max_cpu_percent=max_cpu)
    gpu_info = detect_gpu_hardware()
    return {
        "cpu_count": os.cpu_count() or 1,
        "cpu_usage_percent": sample_system_cpu_percent(),
        "max_cpu_percent": gov.max_cpu_percent,
        "worker_cap": gov.max_workers(),
        "gpu_mode": gpu_mode,
        "gpu": gpu_info,
    }


@app.post("/api/settings/test-ai")
async def test_ai_endpoint(req: AIConfigSchema) -> dict[str, Any]:
    provider = AIProvider(base_url=req.base_url, api_key=req.api_key, model=req.model, temperature=req.temperature)
    return await provider.test_connection()


@app.get("/api/ai/local/status")
async def get_local_ai_status(base_url: str | None = None, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    effective_url = (base_url or "").strip()
    if not effective_url:
        row = await db.get(AppSettings, 1)
        effective_url = row.ai_base_url if row and row.ai_base_url else settings.AI_DEFAULT_BASE_URL
    return await probe_local_ai(effective_url)


@app.post("/api/ai/local/pull")
async def pull_local_ai_model(req: LocalAiPullRequest, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    effective_url = (req.base_url or "").strip()
    if not effective_url:
        row = await db.get(AppSettings, 1)
        effective_url = row.ai_base_url if row and row.ai_base_url else settings.AI_DEFAULT_BASE_URL
    try:
        return await start_ollama_pull(req.model, configured_base_url=effective_url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/ai/local/pull/status")
async def get_local_ai_pull_status() -> dict[str, Any]:
    return get_pull_status()


@app.post("/api/ai/local/install", dependencies=[Depends(require_admin_token)])
async def install_local_ai_runtime(
    base_url: str | None = None,
    consent: bool = False,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not consent:
        raise HTTPException(
            status_code=400,
            detail="Installing a local AI runtime changes this host. Repeat the request with consent=true to proceed.",
        )
    effective_url = (base_url or "").strip()
    if not effective_url:
        row = await db.get(AppSettings, 1)
        effective_url = row.ai_base_url if row and row.ai_base_url else settings.AI_DEFAULT_BASE_URL
    return await install_or_start_ollama(effective_url)


def _terminal_enabled() -> bool:
    return get_settings().AISEC_ENABLE_WEB_TERMINAL and bool(active_admin_token())


@app.get("/api/ai/local/terminal/status")
async def local_ai_terminal_status() -> dict[str, Any]:
    return get_terminal_status(enabled=_terminal_enabled())


@app.post("/api/ai/local/terminal/exec", dependencies=[Depends(require_admin_token)])
async def local_ai_terminal_exec(req: TerminalExecRequest) -> dict[str, Any]:
    try:
        return await exec_terminal_command(req.command, enabled=_terminal_enabled())
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/ai/local/terminal/stop", dependencies=[Depends(require_admin_token)])
async def local_ai_terminal_stop() -> dict[str, Any]:
    return await stop_terminal_command(enabled=_terminal_enabled())


@app.post("/api/ai/local/terminal/clear", dependencies=[Depends(require_admin_token)])
async def local_ai_terminal_clear() -> dict[str, Any]:
    return clear_terminal_output(enabled=_terminal_enabled())


# ---------------------------------------------------------------------------
# Visual Browser Preview (Option 1: CDP Frames, Option 2: Optional noVNC)
# ---------------------------------------------------------------------------
@app.get("/api/scans/{scan_id}/browser-frame")
async def get_scan_browser_frame(scan_id: str) -> dict[str, Any]:
    frame = await event_hub.get_latest_browser_frame(scan_id)
    if not frame:
        return {"available": False}
    return {"available": True, **frame}


@app.get("/api/browser/novnc/status")
async def get_novnc_status() -> dict[str, Any]:
    return get_novnc_capabilities()


@app.post("/api/browser/novnc/install")
async def install_novnc() -> dict[str, Any]:
    return await install_novnc_runtime(dispatch_worker_cb=dispatch_install_novnc)


@app.get("/api/browser/novnc/client/{subpath:path}")
async def proxy_novnc_client(subpath: str = "vnc.html") -> Response:
    import mimetypes

    clean_sub = (subpath or "vnc.html").lstrip("/")
    if ".." in Path(clean_sub).parts:
        raise HTTPException(status_code=400, detail="Invalid noVNC asset path.")

    host, port = resolve_novnc_upstream()
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            upstream = await client.get(f"http://{host}:{port}/{clean_sub}")
            if upstream.status_code < 400:
                ctype = upstream.headers.get("content-type") or mimetypes.guess_type(clean_sub)[0] or "application/octet-stream"
                return Response(content=upstream.content, status_code=upstream.status_code, media_type=ctype)
    except Exception:
        pass

    caps = get_novnc_capabilities()
    web_dir = caps.get("web_dir")
    if web_dir:
        local_file = (Path(web_dir) / clean_sub).resolve()
        root_dir = Path(web_dir).resolve()
        if str(local_file).startswith(str(root_dir)) and local_file.is_file():
            return FileResponse(local_file)

    raise HTTPException(
        status_code=503,
        detail="Interactive noVNC session is not active yet. Start a scan in Interactive noVNC mode or install noVNC in Settings.",
    )


@app.websocket("/ws/browser/novnc")
async def browser_novnc_websocket(websocket: WebSocket) -> None:
    if auth_required() and not token_matches(websocket.query_params.get("token", "").strip()):
        await websocket.close(code=1008)
        return

    import websockets

    req_proto = websocket.headers.get("sec-websocket-protocol", "")
    subproto = "binary" if "binary" in req_proto.lower() else None
    await websocket.accept(subprotocol=subproto)

    host, port = resolve_novnc_upstream()
    upstream_uri = f"ws://{host}:{port}/websockify"
    try:
        async with websockets.connect(upstream_uri, subprotocols=["binary"], open_timeout=4.0) as vnc_ws:
            async def client_to_vnc() -> None:
                while True:
                    msg = await websocket.receive()
                    if msg.get("type") == "websocket.disconnect":
                        break
                    if msg.get("bytes") is not None:
                        await vnc_ws.send(msg["bytes"])
                    elif msg.get("text") is not None:
                        await vnc_ws.send(msg["text"])

            async def vnc_to_client() -> None:
                async for payload in vnc_ws:
                    if isinstance(payload, bytes):
                        await websocket.send_bytes(payload)
                    else:
                        await websocket.send_text(payload)

            await asyncio.gather(client_to_vnc(), vnc_to_client())
    except Exception:
        pass
    finally:
        try:
            await websocket.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# WebSocket Live Stream
# ---------------------------------------------------------------------------
@app.websocket("/ws/scans/{scan_id}")
async def scan_websocket(websocket: WebSocket, scan_id: str) -> None:
    if auth_required() and not token_matches(websocket.query_params.get("token", "").strip()):
        await websocket.close(code=1008)
        return
    await event_hub.connect(scan_id, websocket)
    stop_event = asyncio.Event()
    forward_task = asyncio.create_task(event_hub.forward_redis_events(scan_id, stop_event))
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        stop_event.set()
        forward_task.cancel()
        event_hub.disconnect(scan_id, websocket)
