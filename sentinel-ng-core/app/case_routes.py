import hashlib
import os
import re
import secrets
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from sqlmodel import Session, select

from app.audit import AuditAction, audit_logger
from app.database import engine
from app.security import current_actor

from app.case_management import CaseAttachment, CasePriority, CaseStatus, FraudCase, case_service
from app.security import verify_api_key

router = APIRouter(
    prefix="/v1/cases",
    tags=["Case Management"],
    dependencies=[Depends(verify_api_key)],
)


def _status(value: Optional[str]) -> Optional[CaseStatus]:
    if value is None:
        return None
    try:
        return CaseStatus(value.lower())
    except ValueError:
        raise HTTPException(422, f"Invalid status '{value}'. Allowed: {[s.value for s in CaseStatus]}")


def _priority(value: Optional[str]) -> Optional[CasePriority]:
    if value is None:
        return None
    try:
        return CasePriority(value.lower())
    except ValueError:
        raise HTTPException(422, f"Invalid priority '{value}'. Allowed: {[p.value for p in CasePriority]}")


# NOTE: static paths must be declared before "/{case_id}" or they are shadowed.
@router.get("/stats/summary")
async def get_case_stats(tenant_id: Optional[str] = None):
    return case_service.get_stats(tenant_id=tenant_id)


@router.post("/", status_code=201)
async def create_case(
    title: str = Query(..., min_length=3, max_length=200),
    description: Optional[str] = Query(None, max_length=5000),
    tenant_id: Optional[str] = None,
    priority: str = "medium",
    related_transaction_id: Optional[str] = None,
    related_account_id: Optional[str] = None,
    created_by: Optional[str] = None,
):
    case_id = case_service.create_case(
        title=title,
        description=description,
        tenant_id=tenant_id,
        priority=_priority(priority),
        related_transaction_id=related_transaction_id,
        related_account_id=related_account_id,
        created_by=created_by,
    )
    return {"case_id": case_id}


@router.get("/")
async def list_cases(
    tenant_id: Optional[str] = None,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    assigned_to: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    return case_service.list_cases(
        tenant_id=tenant_id,
        status=_status(status),
        priority=_priority(priority),
        assigned_to=assigned_to,
        limit=limit,
        offset=offset,
    )


@router.get("/{case_id}")
async def get_case(case_id: str):
    case = case_service.get_case(case_id)
    if case is None:
        raise HTTPException(404, f"Case '{case_id}' not found")
    return case


@router.patch("/{case_id}")
async def update_case(
    case_id: str,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    assigned_to: Optional[str] = None,
    resolution: Optional[str] = Query(None, max_length=5000),
    resolved_by: Optional[str] = None,
):
    success = case_service.update_case(
        case_id=case_id,
        status=_status(status),
        priority=_priority(priority),
        assigned_to=assigned_to,
        resolution=resolution,
        resolved_by=resolved_by,
    )
    if not success:
        raise HTTPException(404, f"Case '{case_id}' not found")
    return {"success": True, "case": case_service.get_case(case_id)}


@router.post("/{case_id}/comments", status_code=201)
async def add_comment(
    case_id: str,
    author: Optional[str] = None,
    content: Optional[str] = None,
    body: Optional[dict] = Body(None),
):
    """Add a comment. Accepts query params (legacy) or a JSON body ``{author, content}``."""
    author = author or (body or {}).get("author")
    content = content or (body or {}).get("content")
    if not author or not content or not str(content).strip():
        raise HTTPException(422, "Both 'author' and non-empty 'content' are required")
    if not case_service.add_comment(case_id, author, str(content).strip()[:5000]):
        raise HTTPException(404, f"Case '{case_id}' not found")
    return {"success": True}


# ─────────────────────────────── Attachments ───────────────────────────────

ATTACHMENT_DIR = Path(os.getenv("ATTACHMENT_DIR", "/tmp/sentinel_attachments"))
MAX_ATTACHMENT_BYTES = int(os.getenv("MAX_ATTACHMENT_MB", "10")) * 1024 * 1024
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".csv", ".txt", ".eml", ".msg", ".mp3", ".wav", ".m4a",
                      ".xlsx", ".docx", ".json"}


def _safe_name(name: str) -> str:
    base = os.path.basename(name or "file")
    return re.sub(r"[^A-Za-z0-9._ -]", "_", base)[:120] or "file"


@router.post("/{case_id}/attachments", status_code=201)
async def upload_attachment(case_id: str, request: Request, file: UploadFile = File(...),
                            uploaded_by: Optional[str] = Query(None, max_length=128)):
    """Attach evidence (statements, screenshots, call recordings) to a case. Max 10 MB by default."""
    with Session(engine) as session:
        if not session.exec(select(FraudCase).where(FraudCase.case_id == case_id)).first():
            raise HTTPException(404, f"Case '{case_id}' not found")
    filename = _safe_name(file.filename)
    ext = os.path.splitext(filename)[1].lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(415, f"File type {ext or '(none)'} is not allowed. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}")

    data = await file.read(MAX_ATTACHMENT_BYTES + 1)
    if len(data) > MAX_ATTACHMENT_BYTES:
        raise HTTPException(413, f"File is larger than {MAX_ATTACHMENT_BYTES // (1024 * 1024)} MB")
    if not data:
        raise HTTPException(422, "File is empty")

    digest = hashlib.sha256(data).hexdigest()
    key = f"{re.sub(r'[^A-Za-z0-9_]', '_', case_id)}/{secrets.token_hex(8)}{ext}"
    path = ATTACHMENT_DIR / key
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)

    actor = current_actor(request, uploaded_by) or "analyst"
    attachment = CaseAttachment(case_id=case_id, filename=filename, file_url=key, uploaded_by=actor,
                                content_type=file.content_type, size_bytes=len(data), sha256=digest)
    with Session(engine) as session:
        session.add(attachment)
        session.commit()
        session.refresh(attachment)
    audit_logger.log(AuditAction.CREATE, actor_id=actor, resource_type="case_attachment", resource_id=case_id,
                     details={"filename": filename, "sha256": digest, "size": len(data)})
    return {"id": attachment.id, "filename": filename, "size_bytes": len(data), "sha256": digest}


@router.get("/{case_id}/attachments/{attachment_id}")
async def download_attachment(case_id: str, attachment_id: int):
    with Session(engine) as session:
        attachment = session.get(CaseAttachment, attachment_id)
    if not attachment or attachment.case_id != case_id:
        raise HTTPException(404, "Attachment not found")
    path = (ATTACHMENT_DIR / attachment.file_url).resolve()
    if ATTACHMENT_DIR.resolve() not in path.parents or not path.exists():
        raise HTTPException(404, "Attachment file is missing")
    return FileResponse(path, filename=attachment.filename,
                        media_type="application/octet-stream",
                        headers={"X-Content-Type-Options": "nosniff"})
