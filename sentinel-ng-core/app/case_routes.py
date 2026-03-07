from fastapi import APIRouter, Depends
from typing import Optional, List
from app.case_management import case_service, CaseStatus, CasePriority
from app.security import verify_api_key

router = APIRouter(prefix="/v1/cases", tags=["Case Management"])


def get_api_key(api_key: str = Depends(verify_api_key)):
    return api_key


@router.post("/", dependencies=[Depends(get_api_key)])
async def create_case(
    title: str,
    description: Optional[str] = None,
    tenant_id: Optional[str] = None,
    priority: str = "medium",
    related_transaction_id: Optional[str] = None,
    related_account_id: Optional[str] = None
):
    return {"case_id": case_service.create_case(
        title=title,
        description=description,
        tenant_id=tenant_id,
        priority=CasePriority(priority),
        related_transaction_id=related_transaction_id,
        related_account_id=related_account_id
    )}


@router.get("/{case_id}", dependencies=[Depends(get_api_key)])
async def get_case(case_id: str):
    return case_service.get_case(case_id)


@router.get("/", dependencies=[Depends(get_api_key)])
async def list_cases(
    tenant_id: Optional[str] = None,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    limit: int = 50
):
    return case_service.list_cases(
        tenant_id=tenant_id,
        status=CaseStatus(status) if status else None,
        priority=CasePriority(priority) if priority else None,
        limit=limit
    )


@router.patch("/{case_id}", dependencies=[Depends(get_api_key)])
async def update_case(
    case_id: str,
    status: Optional[str] = None,
    priority: Optional[str] = None,
    assigned_to: Optional[str] = None,
    resolution: Optional[str] = None
):
    success = case_service.update_case(
        case_id=case_id,
        status=CaseStatus(status) if status else None,
        priority=CasePriority(priority) if priority else None,
        assigned_to=assigned_to,
        resolution=resolution
    )
    return {"success": success}


@router.post("/{case_id}/comments", dependencies=[Depends(get_api_key)])
async def add_comment(case_id: str, author: str, content: str):
    return {"success": case_service.add_comment(case_id, author, content)}


@router.get("/stats/summary", dependencies=[Depends(get_api_key)])
async def get_case_stats(tenant_id: Optional[str] = None):
    return case_service.get_stats(tenant_id=tenant_id)
