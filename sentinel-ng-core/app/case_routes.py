from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query

from app.case_management import CasePriority, CaseStatus, case_service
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
