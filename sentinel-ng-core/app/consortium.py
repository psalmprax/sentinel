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
  CONSORTIUM_FULL_SYNC_HOURS  how often a full feed replaces a peer's indicators (default 24)

Corrections. A report that turns out to be wrong must stop hurting the customer at every bank, quickly:

* **Retraction.** When a bank clears an account (its case is no longer confirmed, the block is lifted, or it
  accepts a dispute), the indicator leaves its feed. Incremental feeds list it under ``retracted``; the
  periodic full feed replaces everything that bank reported, so nothing stale survives.
* **Disputes.** A member whose own customer is flagged by another bank can dispute the report. Locally the
  report stops counting at once (that bank knows its customer first-hand); the reporter's analysts get the
  dispute, see which of their accounts it concerns, and uphold or retract it.

Network score. Each report is weighted by its confidence, its category, its age (half-life 90 days) and the
reporter's track record (the share of its reports this bank disputed and the reporter then retracted). Reports
combine as independent evidence: score = 100 x (1 - product of (1 - weight)), one value per party, 0-100.
"""
import asyncio
import hashlib
import hmac
import json
import logging
import math
import os
import threading
import time
import uuid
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


CATEGORY_WEIGHT = {"mule": 1.0, "fraud_device": 0.9, "fraud_phone": 0.8, "blocked": 0.7}
HALF_LIFE_DAYS = 90.0


class ConsortiumDispute(SQLModel, table=True):
    """A challenge to one report. outgoing: this bank disputes a peer's report about its own customer;
    incoming: a peer disputes a report this bank made."""
    id: Optional[int] = Field(default=None, primary_key=True)
    direction: str = Field(max_length=8, index=True)                  # outgoing | incoming
    indicator: str = Field(index=True, max_length=64)
    category: str = Field(max_length=32)
    reporter: str = Field(max_length=32)                              # the member that made the report
    disputed_by: str = Field(max_length=32)                           # the member challenging it
    reason: str = Field(default="", max_length=500)
    status: str = Field(default="open", max_length=12, index=True)    # open | upheld | retracted
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved_at: Optional[str] = Field(default=None, index=True)
    resolved_by: Optional[str] = Field(default=None, max_length=128)
    resolution_note: Optional[str] = Field(default=None, max_length=500)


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



class ConsortiumAggregate(SQLModel, table=True):
    """Differentially private cohort statistic received from a signed consortium peer."""
    __table_args__ = (UniqueConstraint("reporter", "release_id", "metric", name="uq_consortium_aggregate_release"),)
    id: Optional[int] = Field(default=None, primary_key=True)
    reporter: str = Field(index=True, max_length=32)
    release_id: str = Field(index=True, max_length=128)
    metric: str = Field(index=True, max_length=64)
    value: float
    epsilon: float
    received_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ConsortiumFeedReceipt(SQLModel, table=True):
    """Persistent monotonic receipt cursor used to reject replayed and stale signed feeds."""
    __tablename__ = "consortiumfeedreceipt"
    reporter: str = Field(primary_key=True, max_length=32)
    feed_id: str = Field(max_length=128)
    generated_at: str = ""
    body_digest: str = Field(max_length=64)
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
    def key_id(self) -> str:
        return os.getenv("CONSORTIUM_KEY_ID", "legacy")[:32] or "legacy"

    @property
    def keys(self) -> Dict[str, str]:
        """Active and explicitly retained previous consortium HMAC keys.

        All participating banks must coordinate key IDs and material. Old keys remain
        available for lookup while peers converge; never remove one before the migration
        window and full-feed reconciliation have completed.
        """
        active = self.key
        result = {self.key_id: active} if active else {}
        raw = os.getenv("CONSORTIUM_PREVIOUS_KEYS", "")
        if raw:
            try:
                previous = json.loads(raw)
                if isinstance(previous, dict):
                    for key_id, secret in previous.items():
                        key_id, secret = str(key_id)[:32], str(secret)
                        if key_id and secret and key_id not in result:
                            result[key_id] = secret
            except (TypeError, ValueError):
                logger.error("CONSORTIUM_PREVIOUS_KEYS must be a JSON object of key IDs to secrets")
        return result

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
    def indicators(self, entity_type: str, value: str) -> List[Tuple[str, str]]:
        """Return keyed hashes for active and retained keys to support coordinated rotation."""
        if not value:
            return []
        norm = normalise(entity_type, value)
        if not norm:
            return []
        payload = f"{entity_type}:{norm}".encode()
        return [(key_id, hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest())
                for key_id, secret in self.keys.items()]

    def indicator(self, entity_type: str, value: str) -> Optional[str]:
        """Return the active-key hash for compatibility with existing callers."""
        variants = self.indicators(entity_type, value)
        return variants[0][1] if variants else None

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
                    disputes = session.exec(select(ConsortiumDispute).where(
                        ConsortiumDispute.direction == "outgoing")).all()
                # Reports this bank has disputed about its own customers stop counting here at once
                suppressed = {(d.indicator, d.reporter, d.category) for d in disputes if d.status != "retracted"}
                self._reliability = self._reliability_from(rows, disputes)
                for r in rows:
                    if (r.expires_at and r.expires_at < now) or (r.indicator, r.reporter, r.category) in suppressed:
                        continue
                    snap.setdefault(r.indicator, []).append(
                        {"reporter": r.reporter, "category": r.category, "confidence": r.confidence,
                         "reported_at": r.reported_at})
            except Exception as exc:  # table missing during first start-up
                logger.debug("Consortium snapshot unavailable: %s", exc)
            self._snapshot, self._loaded_at = snap, time.monotonic()
            return snap

    @staticmethod
    def _reliability_from(rows, disputes) -> Dict[str, float]:
        """1.0 for a reporter none of whose reports were shown wrong; at least 0.5 however many were."""
        reported: Dict[str, int] = {}
        for r in rows:
            reported[r.reporter] = reported.get(r.reporter, 0) + 1
        wrong: Dict[str, int] = {}
        for d in disputes:
            if d.status == "retracted":
                wrong[d.reporter] = wrong.get(d.reporter, 0) + 1
        return {m: 1.0 - min(0.5, wrong.get(m, 0) / max(1, reported.get(m, 0) + wrong.get(m, 0)))
                for m in set(reported) | set(wrong)}

    def report_weight(self, report: Dict[str, Any], now: Optional[datetime] = None) -> float:
        now = now or _now()
        try:
            age_days = max(0.0, (now - datetime.fromisoformat(report["reported_at"])).total_seconds() / 86400)
        except (TypeError, ValueError):
            age_days = HALF_LIFE_DAYS
        reliability = getattr(self, "_reliability", {}).get(report["reporter"], 1.0)
        return (max(0.0, min(1.0, float(report["confidence"]))) * CATEGORY_WEIGHT.get(report["category"], 0.7)
                * 0.5 ** (age_days / HALF_LIFE_DAYS) * reliability)

    def network_score(self, reports: List[Dict[str, Any]]) -> int:
        """0-100: independent reports combined; a reporter counts once (its strongest report)."""
        best: Dict[str, float] = {}
        now = _now()
        for report in reports:
            best[report["reporter"]] = max(best.get(report["reporter"], 0.0), self.report_weight(report, now))
        remaining = 1.0
        for weight in best.values():
            remaining *= 1.0 - weight
        return round(100 * (1.0 - remaining))

    def lookup(self, parties: Iterable[Tuple[str, Optional[str], str]]) -> List[Dict[str, Any]]:
        """Return hits as ``{role, entity_type, reporters, categories, latest}`` for each party reported by others."""
        if not self.configured:
            return []
        snap = self._ensure_snapshot()
        if not snap:
            return []
        hits = []
        for entity_type, value, role in parties:
            variants = self.indicators(entity_type, value) if value else []
            merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
            for _, ind in variants:
                for report in snap.get(ind, []):
                    identity = (report["reporter"], report["category"])
                    prior = merged.get(identity)
                    if prior is None or report["reported_at"] > prior["reported_at"]:
                        merged[identity] = report
            reports = list(merged.values())
            if not reports:
                continue
            hits.append({
                "role": role, "entity_type": entity_type,
                "reporters": sorted({r["reporter"] for r in reports}),
                "categories": sorted({r["category"] for r in reports}),
                "confidence": max(r["confidence"] for r in reports),
                "latest": max(r["reported_at"] for r in reports),
                "score": self.network_score(reports),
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
            for key_id, ind in self.indicators("account", receiver):
                out[(ind, "mule")] = {"indicator": ind, "key_id": key_id,
                                      "entity_type": "account", "category": "mule",
                                      "confidence": 0.9, "reported_at": resolved_at or _now().isoformat(),
                                      "expires_at": expires}

        q2 = select(ListEntry).where(ListEntry.list_type == ListType.BLOCK.value,
                                     ListEntry.is_active == True)  # noqa: E712
        if since:
            q2 = q2.where(ListEntry.created_at >= since)
        for entry in session.exec(q2).all():
            if entry.entity_type not in SHAREABLE_TYPES or (entry.source or "").startswith("consortium"):
                continue
            category = {"account": "mule", "device": "fraud_device", "phone": "fraud_phone"}[entry.entity_type]
            for key_id, ind in self.indicators(entry.entity_type, entry.value):
                out.setdefault((ind, category), {
                    "indicator": ind, "key_id": key_id, "entity_type": entry.entity_type, "category": category,
                    "confidence": 0.7, "reported_at": entry.created_at, "expires_at": entry.expires_at or expires})
        retracted = {(d.indicator, d.category) for d in session.exec(select(ConsortiumDispute).where(
            ConsortiumDispute.direction == "incoming", ConsortiumDispute.status == "retracted")).all()}
        return sorted((v for k, v in out.items() if k not in retracted), key=lambda r: r["reported_at"])

    def own_values(self, session: Session) -> Dict[str, Tuple[str, str]]:
        """indicator -> (entity_type, raw value) for this bank's own reports, so analysts can see which of
        their accounts a dispute is about. Raw values never leave the bank."""
        from .models import InvestigationReport, Transaction

        values: Dict[str, Tuple[str, str]] = {}
        for receiver in session.exec(
                select(Transaction.receiver_id).join(
                    InvestigationReport, InvestigationReport.transaction_id == Transaction.transaction_id)
                .where(InvestigationReport.status == "REVERSED_BY_ANALYST")).all():
            for _, ind in self.indicators("account", receiver):
                values[ind] = ("account", receiver)
        for entry in session.exec(select(ListEntry).where(ListEntry.list_type == ListType.BLOCK.value)).all():
            if entry.entity_type in SHAREABLE_TYPES:
                for _, ind in self.indicators(entry.entity_type, entry.value):
                    values.setdefault(ind, (entry.entity_type, entry.value))
        return values

    def feed(self, session: Session, since: Optional[str] = None) -> Tuple[Dict[str, Any], str]:
        """Incremental (``since``) or full. A full feed is everything this bank currently reports: peers
        replace its earlier reports with it, which is how cleared accounts disappear everywhere."""
        retracted = []
        if since:
            retracted = [{"indicator": d.indicator, "category": d.category}
                         for d in session.exec(select(ConsortiumDispute).where(
                             ConsortiumDispute.direction == "incoming", ConsortiumDispute.status == "retracted",
                             ConsortiumDispute.resolved_at >= since)).all()]
        privacy_aggregates = []
        try:
            from .models import InvestigationReport, RiskAssessment
            from .strategic_intelligence import budgeted_privacy_release, PrivacyBudgetExceeded
            from .tenancy import current_tenant
            from datetime import timezone
            period = _now().strftime("%Y-%m")
            release_id = f"confirmed-fraud-risk-score:{period}"
            # One bounded contribution per receiving account, not per payment. This
            # limits repeated-transaction domination and defines the DP unit as an
            # account-level cohort contribution.
            from .models import Transaction
            scores = session.exec(
                select(func.avg(RiskAssessment.risk_score))
                .join(InvestigationReport, InvestigationReport.transaction_id == RiskAssessment.transaction_id)
                .join(Transaction, Transaction.transaction_id == RiskAssessment.transaction_id)
                .where(InvestigationReport.status == "REVERSED_BY_ANALYST")
                .group_by(Transaction.receiver_id)
                .order_by(Transaction.receiver_id)
                .limit(2000)
            ).all()
            tenant_id = current_tenant() or self.member_id
            aggregate = budgeted_privacy_release(
                session, tenant_id, release_id, [float(v) / 100.0 for v in scores],
                epsilon=0.1, max_monthly_epsilon=2.0, min_cohort=20,
            )
            if aggregate.get("released"):
                privacy_aggregates.append({
                    "metric": "confirmed_fraud_risk_score_mean",
                    "release_id": release_id,
                    "value": aggregate["noisy_mean"],
                    "epsilon": aggregate["epsilon"],
                    "mechanism": aggregate["mechanism"],
                })
        except PrivacyBudgetExceeded as exc:
            logger.warning("Consortium aggregate omitted: %s", exc)
        except Exception as exc:
            # Indicator sharing continues if there is not enough labelled data or the
            # optional DP ledger is temporarily unavailable; no raw records are sent.
            logger.warning("Privacy-preserving consortium aggregate unavailable: %s", exc)
        body = {
            "member": self.member_id,
            "generated_at": _now().isoformat(),
            "feed_id": uuid.uuid4().hex,
            "since": since,
            "full": not since,
            "indicators": self.own_indicators(session, since),
            "privacy_aggregates": privacy_aggregates,
            "retracted": retracted,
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
        accepted_secrets = [str(peer.get("secret", ""))]
        previous_secrets = peer.get("previous_secrets") or []
        if isinstance(previous_secrets, list):
            accepted_secrets.extend(str(secret) for secret in previous_secrets if secret)
        if not any(verify_signature(body, signature, secret) for secret in accepted_secrets if secret):
            raise PermissionError(f"Signature check failed for member '{member}'")

        generated_raw = str(body.get("generated_at") or "")
        try:
            parsed_generated_at = datetime.fromisoformat(generated_raw.replace("Z", "+00:00"))
            if parsed_generated_at.tzinfo is None or parsed_generated_at.utcoffset() is None:
                raise ValueError("timezone offset is required")
            generated_at = parsed_generated_at.astimezone(timezone.utc)
        except (TypeError, ValueError):
            raise PermissionError("Signed consortium feed has no valid timezone-aware generated_at timestamp")
        now = _now()
        if generated_at > now + timedelta(minutes=5):
            raise PermissionError("Signed consortium feed timestamp is too far in the future")
        max_age_seconds = max(60, int(os.getenv("CONSORTIUM_MAX_FEED_AGE_SECONDS", "86400")))
        if (now - generated_at).total_seconds() > max_age_seconds:
            raise PermissionError("Signed consortium feed is older than the permitted freshness window")
        feed_id = str(body.get("feed_id") or hashlib.sha256(canonical(body)).hexdigest()[:32])
        if not feed_id or len(feed_id) > 128:
            raise PermissionError("Signed consortium feed has an invalid feed_id")
        if "full" in body and not isinstance(body.get("full"), bool):
            raise PermissionError("Consortium feed full flag must be boolean")
        max_items = max(100, min(100_000, int(os.getenv("CONSORTIUM_FEED_MAX_ITEMS", "50000"))))
        for field in ("indicators", "retracted"):
            values = body.get(field, [])
            if not isinstance(values, list) or len(values) > max_items:
                raise PermissionError(f"Consortium feed {field} must be a list of at most {max_items} items")
            if any(not isinstance(item, dict) for item in values):
                raise PermissionError(f"Consortium feed {field} contains a non-object item")
        aggregates_payload = body.get("privacy_aggregates", [])
        if (not isinstance(aggregates_payload, list) or len(aggregates_payload) > 100
                or any(not isinstance(item, dict) for item in aggregates_payload)):
            raise PermissionError("Consortium feed privacy_aggregates must be a list of at most 100 objects")

        body_digest = hashlib.sha256(canonical(body)).hexdigest()
        receipt_values = {
            "reporter": member, "feed_id": feed_id,
            "generated_at": generated_at.isoformat(), "body_digest": body_digest,
            "received_at": _now().isoformat(),
        }
        dialect = session.get_bind().dialect.name
        receipt_created = False
        if dialect == "postgresql":
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
            inserted = session.execute(
                dialect_insert(ConsortiumFeedReceipt).values(**receipt_values)
                .on_conflict_do_nothing(index_elements=["reporter"])
            )
            receipt_created = inserted.rowcount == 1
        elif dialect == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as dialect_insert
            inserted = session.execute(
                dialect_insert(ConsortiumFeedReceipt).values(**receipt_values)
                .on_conflict_do_nothing(index_elements=["reporter"])
            )
            receipt_created = inserted.rowcount == 1
        else:
            existing = session.exec(select(ConsortiumFeedReceipt).where(
                ConsortiumFeedReceipt.reporter == member).with_for_update()).first()
            if existing is None:
                session.add(ConsortiumFeedReceipt(**receipt_values))
                session.flush()
                receipt_created = True

        # Lock/read after insert-if-absent. Concurrent first feeds therefore converge on
        # one receipt row; concurrent updates serialize and the later timestamp wins.
        receipt = session.exec(select(ConsortiumFeedReceipt).where(
            ConsortiumFeedReceipt.reporter == member).with_for_update()).first()
        if receipt is None:
            session.rollback()
            raise RuntimeError("Unable to initialise consortium feed receipt")
        if not receipt_created:
            if receipt.feed_id == feed_id and receipt.body_digest == body_digest:
                session.rollback()
                return {"member": member, "replayed": True, "added": 0, "updated": 0,
                        "skipped": 0, "removed": 0}
            try:
                last_generated = datetime.fromisoformat(
                    receipt.generated_at.replace("Z", "+00:00"))
                if last_generated.tzinfo is None or last_generated.utcoffset() is None:
                    raise ValueError("stored feed timestamp has no timezone")
                last_generated = last_generated.astimezone(timezone.utc)
            except (TypeError, ValueError):
                last_generated = datetime.min.replace(tzinfo=timezone.utc)
            if generated_at <= last_generated:
                raise PermissionError("Rejected stale or replayed consortium feed")
            receipt.feed_id = feed_id
            receipt.generated_at = generated_at.isoformat()
            receipt.body_digest = body_digest
            receipt.received_at = _now().isoformat()
        session.add(receipt)

        added = updated = skipped = removed = 0
        current = set()
        for item in body.get("indicators") or []:
            ind = str(item.get("indicator", ""))
            category = str(item.get("category", ""))
            entity_type = str(item.get("entity_type", "account"))
            if (len(ind) != 64 or any(c not in "0123456789abcdef" for c in ind)
                    or category not in CATEGORIES or entity_type not in SHAREABLE_TYPES):
                skipped += 1
                continue
            try:
                conf = float(item.get("confidence", 0.8) or 0.8)
            except (TypeError, ValueError):
                skipped += 1
                continue
            if not math.isfinite(conf):
                skipped += 1
                continue
            conf = max(0.0, min(1.0, conf))
            row = session.exec(select(ConsortiumIndicator).where(
                ConsortiumIndicator.indicator == ind, ConsortiumIndicator.reporter == member,
                ConsortiumIndicator.category == category)).first()
            current.add((ind, category))
            if row:
                row.confidence, row.reported_at = conf, str(item.get("reported_at") or row.reported_at)
                row.expires_at = item.get("expires_at") or row.expires_at
                updated += 1
            else:
                row = ConsortiumIndicator(indicator=ind, entity_type=entity_type,
                                          category=category, reporter=member, confidence=conf,
                                          reported_at=str(item.get("reported_at") or _now().isoformat()),
                                          expires_at=item.get("expires_at"))
                added += 1
            session.add(row)
        aggregate_added = aggregate_updated = aggregate_skipped = 0
        allowed_metrics = {"confirmed_fraud_risk_score_mean"}
        for item in body.get("privacy_aggregates") or []:
            metric = str(item.get("metric") or "")
            release_id = str(item.get("release_id") or "")
            try:
                value = float(item.get("value"))
                epsilon = float(item.get("epsilon"))
            except (TypeError, ValueError):
                aggregate_skipped += 1
                continue
            if (metric not in allowed_metrics or not release_id or len(release_id) > 128
                    or not (0.0 <= value <= 1.0) or not (0.0 < epsilon <= 10.0)
                    or item.get("mechanism") != "LAPLACE_MEAN"):
                aggregate_skipped += 1
                continue
            aggregate = session.exec(select(ConsortiumAggregate).where(
                ConsortiumAggregate.reporter == member,
                ConsortiumAggregate.release_id == release_id,
                ConsortiumAggregate.metric == metric)).first()
            if aggregate:
                # A release ID is an idempotency key. A peer may resend the same
                # aggregate, but it may not silently change its value or epsilon.
                if (abs(aggregate.value - value) > 1e-9
                        or abs(aggregate.epsilon - epsilon) > 1e-12):
                    aggregate_skipped += 1
                    continue
                aggregate.received_at = _now().isoformat()
                aggregate_updated += 1
            else:
                aggregate = ConsortiumAggregate(reporter=member, release_id=release_id,
                                                metric=metric, value=value, epsilon=epsilon)
                aggregate_added += 1
            session.add(aggregate)
        withdrawn = {(str(i.get("indicator", "")), str(i.get("category", ""))) for i in body.get("retracted") or []}
        if body.get("full") is True:
            # Everything the member no longer reports is withdrawn: cleared cases, lifted blocks
            withdrawn |= {(r.indicator, r.category) for r in session.exec(select(ConsortiumIndicator).where(
                ConsortiumIndicator.reporter == member)).all()} - current
        for ind, category in withdrawn:
            for row in session.exec(select(ConsortiumIndicator).where(
                    ConsortiumIndicator.indicator == ind, ConsortiumIndicator.reporter == member,
                    ConsortiumIndicator.category == category)).all():
                session.delete(row)
                removed += 1
        for ind, category in withdrawn:            # our disputes the reporter has accepted
            for d in session.exec(select(ConsortiumDispute).where(
                    ConsortiumDispute.direction == "outgoing", ConsortiumDispute.indicator == ind,
                    ConsortiumDispute.reporter == member, ConsortiumDispute.status == "open")).all():
                d.status, d.resolved_at = "retracted", _now().isoformat()
                session.add(d)
        session.commit()
        self.invalidate()
        result = {"member": member, "added": added, "updated": updated, "skipped": skipped, "removed": removed,
                   "privacy_aggregates_added": aggregate_added, "privacy_aggregates_updated": aggregate_updated,
                   "privacy_aggregates_skipped": aggregate_skipped}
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
            full_every = timedelta(hours=float(os.getenv("CONSORTIUM_FULL_SYNC_HOURS", "24")))
            last_full = state.get("last_full")
            due = not last_full or _now() - datetime.fromisoformat(last_full) >= full_every
            since = None if due else state.get("cursor")
            try:
                async with httpx.AsyncClient(timeout=15) as client:
                    resp = await client.get(peer["url"], params={"since": since} if since else None,
                                            headers={"X-Sentinel-Key": peer.get("api_key", "")})
                resp.raise_for_status()
                body = resp.json()
                with Session(engine) as session:
                    result = self.ingest(session, body, resp.headers.get("X-Consortium-Signature", ""))
                state["cursor"] = body.get("generated_at")
                if body.get("full") is True:
                    state["last_full"] = _now().isoformat()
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

    # ── disputes ──
    def _peer(self, member: str) -> Optional[Dict[str, Any]]:
        return next((p for p in self.peers() if str(p["id"]) == member), None)

    def open_dispute(self, session: Session, entity_type: str, value: str, reason: str,
                     reporter: Optional[str] = None) -> List[ConsortiumDispute]:
        """This bank disputes peers' reports about one of its own customers. Takes effect locally at once."""
        ind = self.indicator(entity_type, value)
        if not ind:
            raise ValueError("Consortium is not configured or the value is empty")
        q = select(ConsortiumIndicator).where(ConsortiumIndicator.indicator == ind,
                                              ConsortiumIndicator.reporter != self.member_id)
        if reporter:
            q = q.where(ConsortiumIndicator.reporter == reporter)
        created = []
        for report in session.exec(q).all():
            exists = session.exec(select(ConsortiumDispute).where(
                ConsortiumDispute.direction == "outgoing", ConsortiumDispute.indicator == ind,
                ConsortiumDispute.reporter == report.reporter, ConsortiumDispute.category == report.category,
                ConsortiumDispute.status == "open")).first()
            if exists:
                created.append(exists)
                continue
            dispute = ConsortiumDispute(direction="outgoing", indicator=ind, category=report.category,
                                        reporter=report.reporter, disputed_by=self.member_id, reason=reason[:500])
            session.add(dispute)
            created.append(dispute)
        session.commit()
        for d in created:
            session.refresh(d)
        self.invalidate()
        return created

    def dispute_message(self, dispute: ConsortiumDispute) -> Tuple[Dict[str, Any], str]:
        body = {"member": self.member_id, "indicator": dispute.indicator, "category": dispute.category,
                "reporter": dispute.reporter, "reason": dispute.reason, "sent_at": _now().isoformat()}
        return body, sign(body, self.signing_secret) if self.signing_secret else ""

    async def send_dispute(self, dispute: ConsortiumDispute) -> Dict[str, Any]:
        """Deliver an outgoing dispute to the reporting member (its /v1/consortium/disputes)."""
        import httpx

        peer = self._peer(dispute.reporter)
        if not peer:
            return {"reporter": dispute.reporter, "delivered": False, "error": "not a configured peer"}
        url = peer.get("dispute_url") or str(peer["url"]).rsplit("/feed", 1)[0] + "/disputes"
        body, signature = self.dispute_message(dispute)
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                resp = await client.post(url, json=body, headers={"X-Sentinel-Key": peer.get("api_key", ""),
                                                                  "X-Consortium-Signature": signature})
            resp.raise_for_status()
            return {"reporter": dispute.reporter, "delivered": True}
        except Exception as exc:
            logger.warning("Dispute delivery to %s failed: %s", dispute.reporter, exc)
            return {"reporter": dispute.reporter, "delivered": False, "error": str(exc)[:300]}

    def receive_dispute(self, session: Session, body: Dict[str, Any], signature: str) -> ConsortiumDispute:
        """A peer disputes one of this bank's reports."""
        member = str(body.get("member") or "")
        peer = self._peer(member)
        if not peer or member == self.member_id:
            raise PermissionError(f"Unknown consortium member '{member}'")
        if not verify_signature(body, signature, str(peer.get("secret", ""))):
            raise PermissionError(f"Signature check failed for member '{member}'")
        if str(body.get("reporter")) != self.member_id:
            raise ValueError("The dispute is about another member's report")
        ind, category = str(body.get("indicator", "")), str(body.get("category", ""))
        if len(ind) != 64 or category not in CATEGORIES:
            raise ValueError("Malformed dispute")
        existing = session.exec(select(ConsortiumDispute).where(
            ConsortiumDispute.direction == "incoming", ConsortiumDispute.indicator == ind,
            ConsortiumDispute.disputed_by == member, ConsortiumDispute.category == category,
            ConsortiumDispute.status == "open")).first()
        if existing:
            return existing
        dispute = ConsortiumDispute(direction="incoming", indicator=ind, category=category, reporter=self.member_id,
                                    disputed_by=member, reason=str(body.get("reason") or "")[:500])
        session.add(dispute)
        session.commit()
        session.refresh(dispute)
        return dispute

    def resolve_dispute(self, session: Session, dispute_id: int, action: str, actor: str,
                        note: str = "") -> ConsortiumDispute:
        """Uphold or retract a report another member disputed. Retracting removes it from this bank's feed;
        peers drop it on their next sync."""
        dispute = session.get(ConsortiumDispute, dispute_id)
        if not dispute or dispute.direction != "incoming":
            raise LookupError("No such incoming dispute")
        if dispute.status != "open":
            raise ValueError(f"Dispute already {dispute.status}")
        if action not in ("uphold", "retract"):
            raise ValueError("action must be uphold or retract")
        dispute.status = "upheld" if action == "uphold" else "retracted"
        dispute.resolved_at, dispute.resolved_by, dispute.resolution_note = _now().isoformat(), actor, note[:500]
        session.add(dispute)
        if action == "retract":                       # every member's dispute on the same report is settled
            for other in session.exec(select(ConsortiumDispute).where(
                    ConsortiumDispute.direction == "incoming", ConsortiumDispute.indicator == dispute.indicator,
                    ConsortiumDispute.category == dispute.category, ConsortiumDispute.status == "open")).all():
                other.status, other.resolved_at, other.resolved_by = "retracted", dispute.resolved_at, actor
                session.add(other)
        session.commit()
        session.refresh(dispute)
        return dispute

    def status(self, session: Session) -> Dict[str, Any]:
        counts = session.exec(
            select(ConsortiumIndicator.reporter, ConsortiumIndicator.category, func.count())
            .group_by(ConsortiumIndicator.reporter, ConsortiumIndicator.category)
        ).all()
        received: Dict[str, Dict[str, int]] = {}
        for reporter, category, n in counts:
            if reporter != self.member_id:
                received.setdefault(reporter, {})[category] = n
        aggregate_rows = session.exec(select(ConsortiumAggregate).order_by(
            ConsortiumAggregate.received_at.desc()).limit(100)).all()
        return {
            "privacy_aggregates": [{"reporter": r.reporter, "metric": r.metric, "value": r.value,
                                    "epsilon": r.epsilon, "release_id": r.release_id,
                                    "received_at": r.received_at} for r in aggregate_rows],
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
