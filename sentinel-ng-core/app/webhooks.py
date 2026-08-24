import os
import asyncio
import aiohttp
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from enum import Enum
from sqlmodel import SQLModel, Field


class WebhookEvent(str, Enum):
    TRANSACTION_FLAGGED = "transaction.flagged"
    TRANSACTION_BLOCKED = "transaction.blocked"
    RISK_SCORE_UPDATED = "risk.score.updated"
    ACCOUNT_FROZEN = "account.frozen"
    ALERT_CREATED = "alert.created"
    CASE_ASSIGNED = "case.assigned"
    CASE_RESOLVED = "case.resolved"
    FRAUD_CLAIM_CREATED = "fraud.claim.created"


class Webhook(SQLModel, table=True):
    __tablename__ = "webhook"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    url: str
    events: str
    tenant_id: Optional[str] = None
    secret: str
    is_active: bool = Field(default=True)
    retry_count: int = Field(default=3)
    timeout_seconds: int = Field(default=30)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class WebhookDelivery(SQLModel, table=True):
    __tablename__ = "webhook_delivery"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    webhook_id: int
    event: str
    payload: str
    status_code: Optional[int] = None
    response_body: Optional[str] = None
    attempts: int = Field(default=0)
    success: bool = Field(default=False)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    delivered_at: Optional[str] = None


class WebhookService:
    """Webhook notification system for external systems."""
    
    def __init__(self):
        self.db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
        self._webhooks_cache: Dict[str, List[Webhook]] = {}
        self._load_webhooks()
    
    def _load_webhooks(self):
        try:
            from sqlmodel import create_engine, Session, select
            engine = create_engine(self.db_url, echo=False)
            
            with Session(engine) as session:
                webhooks = session.exec(
                    select(Webhook).where(Webhook.is_active == True)
                ).all()
                
                for wh in webhooks:
                    events = wh.events.split(",")
                    for event in events:
                        if event not in self._webhooks_cache:
                            self._webhooks_cache[event] = []
                        self._webhooks_cache[event].append(wh)
        except Exception as e:
            print(f"Failed to load webhooks: {e}")
    
    async def register_webhook(
        self,
        name: str,
        url: str,
        events: List[str],
        tenant_id: Optional[str] = None,
        retry_count: int = 3,
        timeout_seconds: int = 30
    ) -> int:
        import secrets
        from sqlmodel import create_engine, Session
        engine = create_engine(self.db_url, echo=False)
        
        secret = secrets.token_hex(32)
        
        webhook = Webhook(
            name=name,
            url=url,
            events=",".join(events),
            tenant_id=tenant_id,
            secret=secret,
            retry_count=retry_count,
            timeout_seconds=timeout_seconds
        )
        
        with Session(engine) as session:
            session.add(webhook)
            session.commit()
            webhook_id = webhook.id
        
        self._load_webhooks()
        return webhook_id
    
    async def trigger_event(
        self,
        event: str,
        payload: Dict[str, Any],
        tenant_id: Optional[str] = None
    ):
        webhooks = self._webhooks_cache.get(event, [])
        
        if tenant_id:
            webhooks = [wh for wh in webhooks if wh.tenant_id == tenant_id or wh.tenant_id is None]
        
        if not webhooks:
            return
        
        tasks = []
        for webhook in webhooks:
            tasks.append(self._deliver_webhook(webhook, event, payload))
        
        await asyncio.gather(*tasks, return_exceptions=True)
    
    async def _deliver_webhook(self, webhook: Webhook, event: str, payload: Dict[str, Any]):
        import hmac
        import hashlib
        import json
        from sqlmodel import create_engine, Session
        from datetime import datetime, timezone
        
        engine = create_engine(self.db_url, echo=False)
        
        payload_str = json.dumps(payload, indent=2)
        signature = hmac.new(
            webhook.secret.encode(),
            payload_str.encode(),
            hashlib.sha256
        ).hexdigest()
        
        headers = {
            "Content-Type": "application/json",
            "X-Webhook-Signature": f"sha256={signature}",
            "X-Webhook-Event": event,
            "X-Webhook-Timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        delivery = WebhookDelivery(
            webhook_id=webhook.id,
            event=event,
            payload=payload_str,
            attempts=1
        )
        
        try:
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    webhook.url,
                    data=payload_str,
                    headers=headers,
                    timeout=aiohttp.ClientTimeout(total=webhook.timeout_seconds)
                ) as response:
                    response_text = await response.text()
                    
                    delivery.status_code = response.status
                    delivery.response_body = response_text[:1000]
                    delivery.success = 200 <= response.status < 300
                    delivery.delivered_at = datetime.now(timezone.utc).isoformat()
        
        except asyncio.TimeoutError:
            delivery.response_body = "Timeout"
            delivery.success = False
        except Exception as e:
            delivery.response_body = str(e)[:1000]
            delivery.success = False
        
        with Session(engine) as session:
            session.add(delivery)
            session.commit()
    
    async def retry_failed(self) -> int:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            failed = session.exec(
                select(WebhookDelivery)
                .where(WebhookDelivery.success == False)
                .where(WebhookDelivery.attempts < 3)
            ).all()
            
            for delivery in failed:
                webhook = session.exec(
                    select(Webhook).where(Webhook.id == delivery.webhook_id)
                ).first()
                
                if webhook:
                    delivery.attempts += 1
                    session.commit()
                    
                    import json
                    payload = json.loads(delivery.payload)
                    await self._deliver_webhook(webhook, delivery.event, payload)
        
        return len(failed)


webhook_service = WebhookService()
