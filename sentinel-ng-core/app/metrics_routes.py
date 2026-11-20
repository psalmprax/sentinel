from fastapi import APIRouter, Depends, Query

from app.metrics import metrics_service
from app.security import verify_api_key

router = APIRouter(
    prefix="/v1/metrics",
    tags=["Metrics"],
    dependencies=[Depends(verify_api_key)],
)


@router.get("/summary")
async def get_metrics_summary(hours: int = Query(24, ge=1, le=24 * 30)):
    return metrics_service.get_summary(hours=hours)


@router.get("/fraud-trends")
async def get_fraud_trends(days: int = Query(7, ge=1, le=90)):
    return metrics_service.get_fraud_trends(days=days)


@router.get("/tenant/{tenant_id}")
async def get_tenant_metrics(tenant_id: str):
    return metrics_service.get_tenant_stats(tenant_id)
