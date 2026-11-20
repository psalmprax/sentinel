from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from app.api_key_manager import api_key_manager
from app.audit import AuditAction, audit_logger
from app.security import verify_api_key

router = APIRouter(
    prefix="/v1/admin/api-keys",
    tags=["API Keys"],
    dependencies=[Depends(verify_api_key)],
)

ALLOWED_SCOPES = {"read", "write", "score", "admin"}


@router.post("/", status_code=201)
async def create_api_key(
    request: Request,
    name: str = Query(..., min_length=2, max_length=100),
    tenant_id: Optional[str] = None,
    scopes: Optional[List[str]] = Query(None),
    rate_limit: int = Query(100, ge=1, le=100_000),
    expires_days: Optional[int] = Query(None, ge=1, le=3650),
):
    # Accept both ?scopes=read&scopes=write and ?scopes=read,write
    flat = [s.strip().lower() for raw in (scopes or ["read"]) for s in raw.split(",") if s.strip()]
    invalid = sorted(set(flat) - ALLOWED_SCOPES)
    if invalid:
        raise HTTPException(422, f"Unknown scopes {invalid}. Allowed: {sorted(ALLOWED_SCOPES)}")
    created = api_key_manager.create_key(
        name=name,
        tenant_id=tenant_id,
        scopes=flat,
        rate_limit=rate_limit,
        expires_days=expires_days,
    )
    _audit(request, AuditAction.API_KEY_CREATE, created["key_id"], {"name": name, "scopes": flat})
    return created


@router.get("/")
async def list_api_keys(tenant_id: Optional[str] = None):
    return api_key_manager.list_keys(tenant_id=tenant_id)


@router.delete("/{key_id}")
async def revoke_api_key(key_id: str, request: Request):
    if not api_key_manager.revoke_key(key_id):
        raise HTTPException(404, f"API key '{key_id}' not found")
    _audit(request, AuditAction.API_KEY_REVOKE, key_id)
    return {"success": True}


@router.post("/{key_id}/rotate")
async def rotate_api_key(key_id: str, request: Request):
    rotated = api_key_manager.rotate_key(key_id)
    if rotated is None:
        raise HTTPException(404, f"Active API key '{key_id}' not found")
    _audit(request, AuditAction.API_KEY_ROTATE, key_id, {"replaced_by": rotated["key_id"]})
    return rotated


def _audit(request: Request, action: AuditAction, key_id: str, details: Optional[dict] = None) -> None:
    audit_logger.log(action, actor_ip=request.client.host if request.client else None,
                     resource_type="api_key", resource_id=key_id, details=details)
