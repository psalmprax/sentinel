from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query

from app.audit import AuditAction, audit_logger
from app.security import verify_api_key

router = APIRouter(
    prefix="/v1/admin/audit",
    tags=["Audit"],
    dependencies=[Depends(verify_api_key)],
)


@router.get("/")
async def get_audit_logs(
    tenant_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    action: Optional[str] = None,
    limit: int = Query(100, ge=1, le=1000),
):
    parsed = None
    if action:
        try:
            parsed = AuditAction(action.lower())
        except ValueError:
            raise HTTPException(422, f"Unknown action '{action}'. Allowed: {[a.value for a in AuditAction]}")
    from app.tenancy import current_tenant

    # Tenant credentials only ever see their own tenant's entries.
    return audit_logger.get_logs(tenant_id=current_tenant() or tenant_id, actor_id=actor_id, action=parsed, limit=limit)


@router.get("/verify")
async def verify_audit_chain():
    """Recompute the audit hash chain and report the first tampered entry, if any."""
    return audit_logger.verify_chain()
