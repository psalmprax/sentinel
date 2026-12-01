import hashlib
import os
import re
import secrets
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse
from sqlmodel import Session, select

from app.audit import AuditAction, audit_logger
from app.database import engine
from app.security import current_actor

from app.case_management import CaseAttachment, CasePriority, CaseStatus, FraudCase, case_service
from app.security import verify_api_key

def _admin(request: Request) -> bool:
    from app.security import has_scope

    return has_scope(getattr(request.state, "principal", None) or {}, "admin")


def _restricted_cases_need_admin(request: Request) -> None:
    """Insider-risk cases name an employee: without the admin scope they do not exist (404), on every route
    that takes a case id: detail, update, comments, attachments and export."""
    case_id = request.path_params.get("case_id")
    if case_id and not _admin(request) and case_service.is_restricted(case_id):
        raise HTTPException(404, f"Case '{case_id}' not found")


router = APIRouter(
    prefix="/v1/cases",
    tags=["Case Management"],
    dependencies=[Depends(verify_api_key), Depends(_restricted_cases_need_admin)],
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
def get_case_stats(request: Request, tenant_id: Optional[str] = None):
    # Counts would reveal a restricted (insider) case's existence, status and priority to non-admins
    return case_service.get_stats(tenant_id=tenant_id, include_restricted=_admin(request))


@router.post("/", status_code=201)
def create_case(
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
def list_cases(
    request: Request,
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
        include_restricted=_admin(request),
    )


@router.get("/{case_id}")
def get_case(case_id: str):
    case = case_service.get_case(case_id)
    if case is None:
        raise HTTPException(404, f"Case '{case_id}' not found")
    return case


@router.patch("/{case_id}")
def update_case(
    case_id: str,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    assigned_to: Optional[str] = None,
    resolution: Optional[str] = Query(None, max_length=5000),
    resolved_by: Optional[str] = None,
    outcome: Optional[str] = Query(None, pattern="^(fraud_confirmed|legitimate|inconclusive)$"),
):
    """Update a case. Resolving or closing it needs the outcome: it becomes the payment's label."""
    try:
        success = case_service.update_case(
            case_id=case_id,
            status=_status(status),
            priority=_priority(priority),
            assigned_to=assigned_to,
            resolution=resolution,
            resolved_by=resolved_by,
            outcome=outcome,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    if not success:
        raise HTTPException(404, f"Case '{case_id}' not found")
    return {"success": True, "case": case_service.get_case(case_id)}


@router.post("/{case_id}/comments", status_code=201)
def add_comment(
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

ATTACHMENT_DIR = Path(os.getenv("ATTACHMENT_DIR", "/tmp/sentinel_attachments"))  # nosec B108 - development default; production config refuses /tmp (app/config.py)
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

    def _store() -> None:  # off the event loop: evidence files are up to MAX_ATTACHMENT_MB
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)  # evidence: owner-only
        path.write_bytes(data)

    await run_in_threadpool(_store)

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


def _visible_case_or_404(case_id: str) -> dict:
    """The case, if the caller's tenant can see it (FraudCase reads are tenant-scoped)."""
    case = case_service.get_case(case_id)
    if not case:
        raise HTTPException(404, "Case not found")
    return case


@router.get("/{case_id}/attachments/{attachment_id}")
def download_attachment(case_id: str, attachment_id: int):
    _visible_case_or_404(case_id)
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


@router.get("/{case_id}/export")
async def export_case_evidence(case_id: str, request: Request):
    """Evidence bundle for law enforcement, a regulator or court (admin only; audited).

    A ZIP with the case and its comments, the related payments with every decision and reason,
    the audit trail for the case, account and payments, and the attachments. ``manifest.json`` lists
    every file with its SHA-256; the manifest's own hash is returned in ``X-Evidence-Manifest-SHA256``
    and written to the hash-chained audit log, so the bundle can later be shown to be unaltered.
    """
    import io
    import json
    import zipfile
    from datetime import datetime, timezone

    from fastapi.responses import Response

    from app.audit import AuditLog
    from app.decisioning import stored_reasons
    from app.models import InvestigationReport, RiskAssessment, Transaction
    from app.security import has_scope

    principal = getattr(request.state, "principal", None) or {}
    if not has_scope(principal, "admin"):
        raise HTTPException(403, "Exporting evidence needs the 'admin' permission")
    case = _visible_case_or_404(case_id)

    with Session(engine) as session:
        q = select(Transaction)
        acct, txn_id = case.get("related_account_id"), case.get("related_transaction_id")
        if acct:
            q = q.where((Transaction.sender_id == acct) | (Transaction.receiver_id == acct))
        elif txn_id:
            q = q.where(Transaction.transaction_id == txn_id)
        else:
            q = q.where(Transaction.transaction_id == "__none__")
        txns = session.exec(q.limit(1000)).all()
        ids = [t.transaction_id for t in txns]
        payments = []
        for t in txns:
            decisions = session.exec(select(RiskAssessment).where(RiskAssessment.transaction_id == t.transaction_id)).all()
            reports = session.exec(select(InvestigationReport).where(
                InvestigationReport.transaction_id == t.transaction_id)).all()
            payments.append({
                "transaction": t.model_dump(),
                "decisions": [{"score": a.risk_score, "level": getattr(a.risk_level, "value", a.risk_level),
                               "action": getattr(a.recommended_action, "value", a.recommended_action),
                               "created_at": a.created_at, "reasons": stored_reasons(a),
                               "customer_warning": a.customer_warning, "warning_response": a.warning_response}
                              for a in decisions],
                "investigations": [r.model_dump() for r in reports],
            })
        resources = {case_id, *(x for x in (acct, txn_id) if x), *ids}
        audit = [e.model_dump() for e in session.exec(
            select(AuditLog).where(AuditLog.resource_id.in_(list(resources))).order_by(AuditLog.id)).all()]
        attachments = session.exec(select(CaseAttachment).where(CaseAttachment.case_id == case_id)).all()

    files = {
        "case.json": json.dumps(case, indent=2, default=str).encode(),
        "payments.json": json.dumps(payments, indent=2, default=str).encode(),
        "audit_trail.json": json.dumps(audit, indent=2, default=str).encode(),
    }
    def _read(a):
        path = (ATTACHMENT_DIR / (a.file_url or "")).resolve()
        if ATTACHMENT_DIR.resolve() in path.parents and path.exists():
            return path.read_bytes()
        return None

    integrity = []
    for a in attachments:
        blob = await run_in_threadpool(_read, a)
        if blob is None:
            integrity.append({"attachment_id": a.id, "filename": a.filename, "status": "MISSING"})
            continue
        ok = not a.sha256 or hashlib.sha256(blob).hexdigest() == a.sha256
        integrity.append({"attachment_id": a.id, "filename": a.filename, "sha256": a.sha256,
                          "status": "VERIFIED" if ok else "ALTERED_SINCE_UPLOAD"})
        files[f"attachments/{a.id}_{a.filename}"] = blob
    # Evidence must be shown to be what was uploaded; an altered file is flagged, never silently included.
    files["attachments_integrity.json"] = json.dumps(integrity, indent=2).encode()

    actor = current_actor(request, None)
    manifest = {
        "case_id": case_id, "generated_at": datetime.now(timezone.utc).isoformat(), "generated_by": actor,
        "system": "SentinelNG", "files": [{"name": n, "sha256": hashlib.sha256(b).hexdigest(), "bytes": len(b)}
                                          for n, b in sorted(files.items())],
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode()
    manifest_hash = hashlib.sha256(manifest_bytes).hexdigest()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in sorted(files.items()):
            zf.writestr(name, data)
        zf.writestr("manifest.json", manifest_bytes)
    audit_logger.log(AuditAction.EXPORT, actor_id=actor, resource_type="case", resource_id=case_id,
                     details={"evidence_bundle": True, "manifest_sha256": manifest_hash,
                              "files": len(files), "payments": len(payments)})
    return Response(buf.getvalue(), media_type="application/zip", headers={
        "Content-Disposition": f'attachment; filename="evidence-{case_id}.zip"',
        "X-Evidence-Manifest-SHA256": manifest_hash})
