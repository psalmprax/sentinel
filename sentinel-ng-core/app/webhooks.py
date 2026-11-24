"""Signed webhooks to the bank's own systems (case management, SIEM, core banking).

Register a webhook with POST /v1/admin/webhooks (admin): the response shows its secret once. Events:

    risk.alert                 a payment scored above the alert threshold
    hold.decided               a held payment was released or declined (by an analyst or on expiry)
    investigation.completed    an investigation report was written

Each delivery is a JSON POST with:
    X-Sentinel-Event:      the event name
    X-Sentinel-Delivery:   delivery id (the same across retries: deduplicate on it)
    X-Sentinel-Signature:  t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<raw body>")>
Verify by recomputing the HMAC over the timestamp and the raw body, and reject a timestamp older than five
minutes: the timestamp is signed, so a captured delivery can't be replayed later.

Delivery never runs on the request path. Failures are retried in place with backoff (1, 5, 30, 120 minutes,
up to the webhook's retry_count). In production a webhook URL must be https and must not resolve to a private,
loopback, link-local or metadata address (server-side request forgery).
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import socket
import time
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx
from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger("sentinel.webhooks")


class WebhookEvent(str, Enum):
    RISK_ALERT = "risk.alert"
    HOLD_DECIDED = "hold.decided"
    INVESTIGATION_COMPLETED = "investigation.completed"
    # Kept for compatibility with earlier registrations
    TRANSACTION_FLAGGED = "transaction.flagged"
    TRANSACTION_BLOCKED = "transaction.blocked"
    ACCOUNT_FROZEN = "account.frozen"


# Bus subjects that become webhook events (customer-facing subjects are deliberately absent)
SUBJECT_EVENTS = {
    "sentinel.risk.alert": WebhookEvent.RISK_ALERT.value,
    "sentinel.hold.decided": WebhookEvent.HOLD_DECIDED.value,
    "sentinel.investigation.completed": WebhookEvent.INVESTIGATION_COMPLETED.value,
}
BACKOFF_MINUTES = (1, 5, 30, 120)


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
    next_attempt_at: Optional[str] = Field(default=None, index=True)


def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


def validate_url(url: str) -> None:
    """Raise ValueError for a URL a production deployment must not call."""
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ValueError("Webhook URL must be an absolute http(s) URL")
    if not _production():
        return
    if parsed.scheme != "https":
        raise ValueError("Webhook URL must be https in production")
    try:
        addresses = {info[4][0] for info in socket.getaddrinfo(parsed.hostname, parsed.port or 443)}
    except socket.gaierror:
        raise ValueError("Webhook host does not resolve")
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved \
                or ip.is_multicast or ip.is_unspecified:     # is_global also covers 100.64.0.0/10 (CGNAT)
            raise ValueError(f"Webhook host resolves to a non-public address ({ip})")


def signature(secret: str, timestamp: int, body: bytes) -> str:
    mac = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


class WebhookService:
    def __init__(self) -> None:
        self._cache: Optional[List[Webhook]] = None
        self._loaded_at = 0.0
        self.transport: Optional[httpx.AsyncBaseTransport] = None      # tests

    @staticmethod
    def _engine():
        from .database import engine
        return engine

    def _active(self) -> List[Webhook]:
        if self._cache is None or time.monotonic() - self._loaded_at > 30:
            try:
                with Session(self._engine()) as session:
                    # Every bank's webhooks: dispatch picks by the event's tenant, whichever request loads the cache
                    query = select(Webhook).where(Webhook.is_active == True).execution_options(  # noqa: E712
                        skip_tenant_scope=True)
                    self._cache = list(session.exec(query).all())
            except Exception as exc:  # noqa: BLE001 - e.g. tables not created yet
                logger.warning("Webhooks not loaded: %s", exc)
                self._cache = []
            self._loaded_at = time.monotonic()
        return self._cache

    def invalidate(self) -> None:
        self._cache = None

    def register(self, name: str, url: str, events: List[str], tenant_id: Optional[str] = None,
                 retry_count: int = 4, timeout_seconds: int = 10) -> Dict[str, Any]:
        validate_url(url)
        unknown = [e for e in events if e not in {ev.value for ev in WebhookEvent}]
        if not events or unknown:
            raise ValueError(f"Unknown events: {unknown or 'none given'}")
        webhook = Webhook(name=name[:100], url=url, events=",".join(dict.fromkeys(events)), tenant_id=tenant_id,
                          secret=secrets.token_hex(32), retry_count=max(0, min(retry_count, len(BACKOFF_MINUTES))),
                          timeout_seconds=max(1, min(timeout_seconds, 30)))
        with Session(self._engine()) as session:
            session.add(webhook)
            session.commit()
            session.refresh(webhook)
            out = {"id": webhook.id, "name": webhook.name, "url": webhook.url, "events": webhook.events.split(","),
                   "secret": webhook.secret}
        self.invalidate()
        return out

    def deactivate(self, webhook_id: int) -> bool:
        with Session(self._engine()) as session:
            webhook = session.get(Webhook, webhook_id)
            if webhook is None:
                return False
            webhook.is_active = False
            session.add(webhook)
            session.commit()
        self.invalidate()
        return True

    def dispatch(self, subject: str, data: Dict[str, Any]) -> int:
        """Queue deliveries for a bus event; returns how many. Never blocks the caller."""
        event = SUBJECT_EVENTS.get(subject)
        if not event:
            return 0
        tenant = data.get("tenant_id")
        targets = [w for w in self._active() if event in w.events.split(",")
                   and (w.tenant_id is None or w.tenant_id == tenant)]
        if not targets:
            return 0
        body = json.dumps({"event": event, "occurred_at": datetime.now(timezone.utc).isoformat(), "data": data},
                          default=str)
        ids = []
        with Session(self._engine()) as session:
            for webhook in targets:
                delivery = WebhookDelivery(webhook_id=webhook.id, event=event, payload=body,
                                           next_attempt_at=datetime.now(timezone.utc).isoformat())
                session.add(delivery)
                session.flush()
                ids.append(delivery.id)
            session.commit()
        try:
            loop = asyncio.get_running_loop()
            for delivery_id in ids:
                loop.create_task(self.deliver(delivery_id))
        except RuntimeError:
            pass                     # no loop here: the retry sweeper sends them
        return len(ids)

    async def deliver(self, delivery_id: int) -> bool:
        with Session(self._engine()) as session:
            delivery = session.get(WebhookDelivery, delivery_id)
            webhook = session.get(Webhook, delivery.webhook_id) if delivery else None
            if delivery is None or webhook is None or delivery.success or not webhook.is_active:
                return False
            body = delivery.payload.encode()
            timestamp = int(time.time())
            headers = {"Content-Type": "application/json", "X-Sentinel-Event": delivery.event,
                       "X-Sentinel-Delivery": str(delivery.id),
                       "X-Sentinel-Signature": signature(webhook.secret, timestamp, body)}
            url, timeout, retries = webhook.url, webhook.timeout_seconds, webhook.retry_count
        status, response_text, ok = None, "", False
        try:
            validate_url(url)
            kwargs: Dict[str, Any] = {"timeout": timeout, "follow_redirects": False}
            if self.transport is not None:
                kwargs["transport"] = self.transport
            async with httpx.AsyncClient(**kwargs) as client:
                resp = await client.post(url, content=body, headers=headers)
            status, response_text, ok = resp.status_code, resp.text[:1000], 200 <= resp.status_code < 300
        except (httpx.HTTPError, ValueError) as exc:
            response_text = f"{type(exc).__name__}: {exc}"[:1000]
        with Session(self._engine()) as session:
            delivery = session.get(WebhookDelivery, delivery_id)
            delivery.attempts += 1
            delivery.status_code, delivery.response_body, delivery.success = status, response_text, ok
            if ok:
                delivery.delivered_at, delivery.next_attempt_at = datetime.now(timezone.utc).isoformat(), None
            elif delivery.attempts <= retries:
                wait = BACKOFF_MINUTES[min(delivery.attempts - 1, len(BACKOFF_MINUTES) - 1)]
                delivery.next_attempt_at = (datetime.now(timezone.utc) + timedelta(minutes=wait)).isoformat()
            else:
                delivery.next_attempt_at = None           # gave up; visible in the delivery log
                logger.error("Webhook delivery %s failed after %d attempts", delivery_id, delivery.attempts)
            session.add(delivery)
            session.commit()
        return ok

    async def retry_due(self) -> int:
        now = datetime.now(timezone.utc).isoformat()
        with Session(self._engine()) as session:
            due = session.exec(select(WebhookDelivery.id).where(
                WebhookDelivery.success == False, WebhookDelivery.next_attempt_at.is_not(None),  # noqa: E712
                WebhookDelivery.next_attempt_at <= now).limit(200)).all()
        for delivery_id in due:
            await self.deliver(delivery_id)
        return len(due)

    async def run_retry_loop(self, every_seconds: float = 30.0) -> None:
        while True:
            try:
                await self.retry_due()
            except Exception as exc:  # noqa: BLE001 - keep the loop alive
                logger.warning("Webhook retry sweep failed: %s", exc)
            await asyncio.sleep(every_seconds)


webhook_service = WebhookService()
