from fastapi import APIRouter, Depends
from typing import Optional, List
from app.api_key_manager import api_key_manager
from app.security import require_scope

router = APIRouter(prefix="/v1/admin/api-keys", tags=["API Keys"])

# Key administration mutates the auth surface itself: managed keys need the
# "admin" (or "manage_keys") scope; master-key callers pass unconditionally.
_admin_dep = require_scope("admin")


@router.post("/", dependencies=[Depends(_admin_dep)])
async def create_api_key(
    name: str,
    tenant_id: Optional[str] = None,
    scopes: Optional[List[str]] = None,
    rate_limit: int = 100,
    expires_days: Optional[int] = None
):
    return api_key_manager.create_key(
        name=name,
        tenant_id=tenant_id,
        scopes=scopes,
        rate_limit=rate_limit,
        expires_days=expires_days
    )


@router.get("/", dependencies=[Depends(_admin_dep)])
async def list_api_keys(tenant_id: Optional[str] = None):
    return api_key_manager.list_keys(tenant_id=tenant_id)


@router.delete("/{key_id}", dependencies=[Depends(_admin_dep)])
async def revoke_api_key(key_id: str):
    success = api_key_manager.revoke_key(key_id)
    return {"success": success}


@router.post("/{key_id}/rotate", dependencies=[Depends(_admin_dep)])
async def rotate_api_key(key_id: str):
    return api_key_manager.rotate_key(key_id)
