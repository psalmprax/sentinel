"""Consortium intelligence: banks warn each other about mule accounts without sharing customer data.

A mule account used against one bank's customers is usually used against
everyone's. Each member shares *indicators*: an HMAC-SHA256 of the normalised
identifier (account number, device ID, phone) under a key known only to
consortium members, plus a category and confidence. Raw identifiers, names and
amounts never leave the bank.

* **Contribute** — when ``consortium_sharing_enabled`` is on, this bank's feed
  contains the receiving accounts of cases analysts confirmed as fraud, and its
  block-listed accounts, devices and phones.
* **Exchange** — each member serves its feed at ``GET /v1/consortium/feed``
  (signed with its own secret) and pulls its peers' feeds on a timer, or a hub
  pushes them to ``POST /v1/admin/consortium/ingest``. Signatures are checked
  against the peer's secret before anything is stored.
* **Use** — when ``consortium_enabled`` is on, every score checks the sender,
  receiver and device against indicators reported by *other* members and raises
  ``CONSORTIUM_REPORTED``; more reporting banks means more points.

Configuration (environment):
  CONSORTIUM_MEMBER_ID     this bank's member code, e.g. ``044``
  CONSORTIUM_KEY           shared hashing key (same for all members)
  CONSORTIUM_SIGNING_SECRET  secret this bank signs its feed with
  CONSORTIUM_PEERS         JSON list: [{"id": "058", "url": "https://…/v1/consortium/feed",
                                        "secret": "<peer signing secret>", "api_key": "<key issued by peer>"}]
  CONSORTIUM_SYNC_SECONDS  pull interval (default 300)
"""
import asyncio
import hashlib
import hmac
import json
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import UniqueConstraint, func
from sqlmodel import Field, Session, SQLModel, select

from .database import engine
from .lists import ListEntry, ListType, normalise

logger = logging.getLogger("sentinel.consortium")

SHAREABLE_TYPES = {"account", "device", "phone"}
CATEGORIES = {"mule", "fraud_device", "fraud_phone", "blocked"}
DEFAULT_TTL_DAYS = 180


class ConsortiumIndicator(SQLModel, table=True):
    __table_args__ = (UniqueConstraint("indicator", "reporter", "category", name="uq_consortium_indicator"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    indicator: str = Field(index=True, max_length=64)
    entity_type: str = Field(max_length=16)
    category: str = Field(max_length=32)
    reporter: str = Field(index=True, max_length=32)
    confidence: float = 0.8
    reported_at: str
    expires_at: Optional[str] = None
    received_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _now() -> datetime:
    return datetime.now(timezone.utc)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(body: Dict[str, Any], secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), canonical(body), hashlib.sha256).hexdigest()


def verify_signature(body: Dict[str, Any], signature: str, secret: str) -> bool:
    return bool(secret) and bool(signature) and hmac.compare_digest(sign(body, secret), signature)


class ConsortiumService:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._snapshot: Dict[str, List[Dict[str, Any]]] = {}
        self._loaded_at = 0.0
        self.peer_status: Dict[str, Dict[str, Any]] = {}

    # ── configuration ──
    @property
    def member_id(self) -> str:
        return os.getenv("CONSORTIUM_MEMBER_ID", "")

    @property
    def key(self) -> str:
        return os.getenv("CONSORTIUM_KEY", "")

    @property
    def signing_secret(self) -> str:
        return os.getenv("CONSORTIUM_SIGNING_SECRET", "")

    def peers(self) -> List[Dict[str, Any]]:
        raw = os.getenv("CONSORTIUM_PEERS", "")
        if not raw:
            return []
        try:
            peers = json.loads(raw)
            return [p for p in peers if isinstance(p, dict) and p.get("id")]
        except ValueError:
            logger.error("CONSORTIUM_PEERS is not valid JSON")
            return []

    @property
    def configured(self) -> bool:
        return bool(self.member_id and self.key)

    # ── hashing ──
    def indicator(self, entity_type: str, value: str) -> Optional[str]:
        """Keyed one-way hash of a normalised identifier; None when not configured."""
        if not self.key or not value:
            return None
        norm = normalise(entity_type, value)
        if not norm:
            return None
        return hmac.new(self.key.encode(), f"{entity_type}:{norm}".encode(), hashlib.sha256).hexdigest()

    # ── lookup (hot path) ──
    def invalidate(self) -> None:
        with self._lock:
            self._loaded_at = 0.0

    def _ensure_snapshot(self) -> Dict[str, List[Dict[str, Any]]]:
        if time.monotonic() - self._loaded_at < 5:
            return self._snapshot
        with self._lock:
            if time.monotonic() - self._loaded_at < 5:
                return self._snapshot
            now = _now().isoformat()
            snap: Dict[str, List[Dict[str, Any]]] = {}
            try:
                with Session(engine) as session:
                    rows = session.exec(select(ConsortiumIndicator).where(
                        ConsortiumIndicator.reporter != self.member_id)).all()
                for r in rows:
                    if r.expires_at and r.expires_at < now:
                        continue
                    snap.setdefault(r.indicator, []).append(
                        {"reporter": r.reporter, "category": r.category, "confidence": r.confidence,
                         "reported_at": r.reported_at})
            except Exception as exc:  # table missing during first start-up
                logger.debug("Consortium snapshot unavailable: %s", exc)
            self._snapshot, self._loaded_at = snap, time.monotonic()
            return snap

    def lookup(self, parties: Iterable[Tuple[str, Optional[str], str]]) -> List[Dict[str, Any]]:
        """Return hits as ``{role, entity_type, reporters, categories, latest}`` for each party reported by others."""
        if not self.configured:
            return []
        snap = self._ensure_snapshot()
        if not snap:
            return []
        hits = []
        for entity_type, value, role in parties:
            ind = self.indicator(entity_type, value) if value else None
            reports = snap.get(ind) if ind else None
            if not reports:
                continue
            hits.append({
                "role": role, "entity_type": entity_type,
                "reporters": sorted({r["reporter"] for r in reports}),
                "categories": sorted({r["category"] for r in reports}),
                "confidence": max(r["confidence"] for r in reports),
                "latest": max(r["reported_at"] for r in reports),
            })
        return hits

    # ── contribute ──
    def own_indicators(self, session: Session, since: Optional[str] = None) -> List[Dict[str, Any]]:
        """This bank's contributions: confirmed mule receivers and shareable block-list entries."""
        from .models import InvestigationReport, Transaction

        out: Dict[Tuple[str, str], Dict[str, Any]] = {}
        expires = (_now() + timedelta(days=DEFAULT_TTL_DAYS)).isoformat()

        q = (select(Transaction.receiver_id, InvestigationReport.resolved_at)
             .join(InvestigationReport, InvestigationReport.transaction_id == Transaction.transaction_id)
             .where(InvestigationReport.status == "REVERSED_BY_ANALYST"))
        if since:
            q = q.where(InvestigationReport.resolved_at >= since)
        for receiver, resolved_at in session.exec(q).all():
            ind = self.indicator("account", receiver)
            if ind:
                out[(ind, "mule")] = {"indicator": ind, "entity_type": "account", "category": "mule",
                                      "confidence": 0.9, "reported_at": resolved_at or _now().isoformat(),
                                      "expires_at": expires}

        q2 = select(ListEntry).where(ListEntry.list_type == ListType.BLOCK.value,
                                     ListEntry.is_active == True)  # noqa: E712
        if since:
            q2 = q2.where(ListEntry.created_at >= since)
        for entry in session.exec(q2).all():
            if entry.entity_type not in SHAREABLE_TYPES or (entry.source or "").startswith("consortium"):
                continue
            ind = self.indicator(entry.entity_type, entry.value)
            category = {"account": "mule", "device": "fraud_device", "phone": "fraud_phone"}[entry.entity_type]
            if ind:
                out.setdefault((ind, category), {
                    "indicator": ind, "entity_type": entry.entity_type, "category": category,
                    "confidence": 0.7, "reported_at": entry.created_at, "expires_at": entry.expires_at or expires})
        return sorted(out.values(), key=lambda r: r["reported_at"])

    def feed(self, session: Session, since: Optional[str] = None) -> Tuple[Dict[str, Any], str]:
        body = {
            "member": self.member_id,
            "generated_at": _now().isoformat(),
            "since": since,
            "indicators": self.own_indicators(session, since),
        }
        return body, sign(body, self.signing_secret) if self.signing_secret else ""

    # ── ingest ──
    def ingest(self, session: Session, body: Dict[str, Any], signature: str) -> Dict[str, Any]:
        member = str(body.get("member") or "")
        peer = next((p for p in self.peers() if str(p["id"]) == member), None)
        if not peer:
            raise PermissionError(f"Unknown consortium member '{member}'")
        if member == self.member_id:
            raise PermissionError("Refusing to ingest this bank's own feed")
        if not verify_signature(body, signature, str(peer.get("secret", ""))):
            raise PermissionError(f"Signature check failed for member '{member}'")

        added = updated = skipped = 0
        for item in body.get("indicators") or []:
            ind = str(item.get("indicator", ""))
            category = str(item.get("category", ""))
            if len(ind) != 64 or any(c not in "0123456789abcdef" for c in ind) or category not in CATEGORIES:
                skipped += 1
                continue
            row = session.exec(select(ConsortiumIndicator).where(
                ConsortiumIndicator.indicator == ind, ConsortiumIndicator.reporter == member,
                ConsortiumIndicator.category == category)).first()
            conf = max(0.0, min(1.0, float(item.get("confidence", 0.8) or 0.8)))
            if row:
                row.confidence, row.reported_at = conf, str(item.get("reported_at") or row.reported_at)
                row.expires_at = item.get("expires_at") or row.expires_at
                updated += 1
            else:
                row = ConsortiumIndicator(indicator=ind, entity_type=str(item.get("entity_type", "account"))[:16],
                                          category=category, reporter=member, confidence=conf,
                                          reported_at=str(item.get("reported_at") or _now().isoformat()),
                                          expires_at=item.get("expires_at"))
                added += 1
            session.add(row)
        session.commit()
        self.invalidate()
        result = {"member": member, "added": added, "updated": updated, "skipped": skipped}
        self.peer_status[member] = {**self.peer_status.get(member, {}), "last_ingest": _now().isoformat(),
                                    "last_result": result, "last_error": None}
        return result

    # ── pull from peers ──
    async def sync_peers(self) -> List[Dict[str, Any]]:
        import httpx

        results = []
        for peer in self.peers():
            pid = str(peer["id"])
            state = self.peer_status.setdefault(pid, {})
            since = state.get("cursor")
            try:
                async with httpx.AsyncClient(timeout=15) as client:
                    resp = await client.get(peer["url"], params={"since": since} if since else None,
                                            headers={"X-Sentinel-Key": peer.get("api_key", "")})
                resp.raise_for_status()
                body = resp.json()
                with Session(engine) as session:
                    result = self.ingest(session, body, resp.headers.get("X-Consortium-Signature", ""))
                state["cursor"] = body.get("generated_at")
                results.append(result)
            except Exception as exc:
                state.update({"last_error": str(exc)[:300], "last_attempt": _now().isoformat()})
                logger.warning("Consortium sync with %s failed: %s", pid, exc)
                results.append({"member": pid, "error": str(exc)[:300]})
        return results

    async def run_sync_loop(self) -> None:
        interval = max(30, int(os.getenv("CONSORTIUM_SYNC_SECONDS", "300")))
        while True:
            if self.configured and self.peers():
                await self.sync_peers()
            await asyncio.sleep(interval)

    def status(self, session: Session) -> Dict[str, Any]:
        counts = session.exec(
            select(ConsortiumIndicator.reporter, ConsortiumIndicator.category, func.count())
            .group_by(ConsortiumIndicator.reporter, ConsortiumIndicator.category)
        ).all()
        received: Dict[str, Dict[str, int]] = {}
        for reporter, category, n in counts:
            if reporter != self.member_id:
                received.setdefault(reporter, {})[category] = n
        return {
            "configured": self.configured,
            "member_id": self.member_id or None,
            "signing": bool(self.signing_secret),
            "peers": [{"id": str(p["id"]), "url": p.get("url"), **self.peer_status.get(str(p["id"]), {})}
                      for p in self.peers()],
            "received": received,
            "received_total": sum(sum(v.values()) for v in received.values()),
            "contributing": len(self.own_indicators(session)) if self.configured else 0,
        }


consortium = ConsortiumService()
