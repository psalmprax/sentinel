from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request

from app.audit import AuditAction, audit_logger
from app.lists import EntityType, ListType, list_service
from app.security import current_actor, verify_api_key

router = APIRouter(prefix="/v1/admin/lists", tags=["Lists"], dependencies=[Depends(verify_api_key)])


def _serialize(e):
    return {
        "id": e.id, "list_type": e.list_type, "entity_type": e.entity_type, "value": e.value, "reason": e.reason,
        "source": e.source, "created_by": e.created_by, "created_at": e.created_at, "expires_at": e.expires_at,
    }


@router.get("/")
async def list_entries(
    list_type: Optional[str] = None,
    entity_type: Optional[str] = None,
    q: Optional[str] = Query(None, max_length=128),
    limit: int = Query(200, ge=1, le=2000),
):
    return {"entries": [_serialize(e) for e in list_service.list(list_type, entity_type, q, limit)],
            "list_types": [t.value for t in ListType], "entity_types": [t.value for t in EntityType]}


@router.post("/", status_code=201)
async def add_entry(
    request: Request,
    list_type: str = Body(...),
    entity_type: str = Body(...),
    value: str = Body(..., min_length=1, max_length=256),
    reason: Optional[str] = Body(None, max_length=500),
    source: Optional[str] = Body(None, max_length=100),
    expires_in_days: Optional[int] = Body(None, ge=1, le=3650),
):
    """Add (or update) a block, watch or allow entry. Takes effect within seconds."""
    actor = current_actor(request)
    try:
        entry = list_service.add(list_type, entity_type, value, reason=reason, source=source or "analyst",
                                 created_by=actor, expires_in_days=expires_in_days)
    except ValueError as exc:
        raise HTTPException(422, f"Invalid entry: {exc}. list_type: block|watch|allow; "
                                 f"entity_type: {', '.join(t.value for t in EntityType)}")
    audit_logger.log(AuditAction.UPDATE, actor_id=actor, resource_type=f"list:{entry.list_type}",
                     resource_id=f"{entry.entity_type}:{entry.value}", details={"reason": reason, "added": True})
    return _serialize(entry)


@router.delete("/{entry_id}")
async def remove_entry(entry_id: int, request: Request):
    if not list_service.remove(entry_id):
        raise HTTPException(404, "List entry not found")
    audit_logger.log(AuditAction.DELETE, actor_id=current_actor(request), resource_type="list_entry",
                     resource_id=str(entry_id))
    return {"success": True}


@router.post("/import")
async def import_entries(
    request: Request,
    list_type: str = Body(...),
    csv_text: str = Body(..., max_length=2_000_000),
    source: Optional[str] = Body("import", max_length=100),
):
    """Bulk import, e.g. the NIBSS Person of Interest export.

    CSV columns: ``entity_type,value[,reason][,expires_in_days]`` (header optional).
    """
    try:
        ListType(list_type.lower())
    except ValueError:
        raise HTTPException(422, "list_type must be block, watch or allow")
    actor = current_actor(request)
    result = list_service.import_csv(csv_text, list_type, source, actor)
    audit_logger.log(AuditAction.UPDATE, actor_id=actor, resource_type=f"list:{list_type}", resource_id="import",
                     details={"added": result["added"], "errors": len(result["errors"]), "source": source})
    return result
