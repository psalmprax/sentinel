from fastapi import APIRouter, Depends
from typing import Optional, List
from app.audit import audit_logger, AuditAction
from app.security import get_api_key

router = APIRouter(prefix="/v1/admin/audit", tags=["Audit"])


@router.get("/", dependencies=[Depends(get_api_key)])
async def get_audit_logs(
    tenant_id: Optional[str] = None,
    actor_id: Optional[str] = None,
    action: Optional[str] = None,
    limit: int = 100
):
    return audit_logger.get_logs(
        tenant_id=tenant_id,
        actor_id=actor_id,
        action=AuditAction(action) if action else None,
        limit=limit
    )
