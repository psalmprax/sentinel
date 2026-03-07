from fastapi import APIRouter, Depends
from typing import Optional, Dict, Any
from app.metrics import metrics_service
from app.security import verify_api_key

router = APIRouter(prefix="/v1/metrics", tags=["Metrics"])


def get_api_key(api_key: str = Depends(verify_api_key)):
    return api_key


@router.get("/summary", dependencies=[Depends(get_api_key)])
async def get_metrics_summary(hours: int = 24):
    return metrics_service.get_summary(hours=hours)


@router.get("/fraud-trends", dependencies=[Depends(get_api_key)])
async def get_fraud_trends(days: int = 7):
    return metrics_service.get_fraud_trends(days=days)


@router.get("/tenant/{tenant_id}", dependencies=[Depends(get_api_key)])
async def get_tenant_metrics(tenant_id: str):
    return metrics_service.get_tenant_stats(tenant_id)
