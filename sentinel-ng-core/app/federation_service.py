"""
Inter-Bank Federation Service
Handles communication between banks in the SentinelNG federation.
"""
import asyncio
import json
import logging
from typing import List, Optional
from datetime import datetime, timedelta, timezone
from sqlalchemy import or_
from sqlmodel import Session, select
from .multi_tenant import Bank, InterBankAlert, FederationNode
from .broker import SentinelBroker


logger = logging.getLogger("sentinel.federation")


class FederationService:
    """
    Manages inter-bank fraud intelligence sharing.
    """
    
    # NATS subject patterns for federation
    ALERT_SUBJECT = "federation.alerts"
    ALERT_BROADCAST = "federation.alerts.broadcast"
    QUERY_SUBJECT = "federation.query"
    
    def __init__(self, broker: SentinelBroker = None):
        self.broker = broker

    async def _connected(self):
        """The broker to the federation, if connected: the one given, else this bank's own connection to the
        federation NATS (FEDERATION_NATS_URL), never the bank's own NATS. None when there is neither."""
        if self.broker is not None:
            return self.broker if self.broker.is_connected() else None
        from .broker import federation_broker

        broker = federation_broker()
        if broker is None:
            return None
        if not broker.is_connected():
            await broker.connect()   # bounded and rate-limited
        return broker if broker.is_connected() else None
    
    async def share_alert(
        self,
        session: Session,
        bank_id: int,
        alert_type: str,
        severity: str,
        account_id: str,
        bank_code: str,
        description: str,
        related_accounts: List[str] = None,
        transaction_id: str = None,
        amount: float = None,
        target_banks: str = "ALL"
    ) -> InterBankAlert:
        """
        Creates and shares a fraud alert with federation participants.
        """
        # Create the alert record
        alert = InterBankAlert(
            alert_type=alert_type,
            severity=severity,
            account_id=account_id,
            account_bank_code=bank_code,
            related_accounts=json.dumps(related_accounts) if related_accounts else None,
            transaction_id=transaction_id,
            amount=amount,
            description=description,
            originating_bank_id=bank_id,
            target_banks=target_banks,
            status="ACTIVE"
        )
        
        session.add(alert)
        session.commit()
        session.refresh(alert)
        
        # Publish to NATS for real-time sharing
        broker = await self._connected()
        if broker is not None:
            alert_payload = {
                "alert_id": alert.id,
                "alert_type": alert_type,
                "severity": severity,
                "account_id": account_id,
                "bank_code": bank_code,
                "description": description,
                "related_accounts": related_accounts or [],
                "transaction_id": transaction_id,
                "amount": amount,
                "originating_bank": bank_code,
                "timestamp": alert.created_at
            }
            
            # Broadcast to all or specific banks, signed so receivers can tell a peer from a forger.
            from .federation_crypto import FederationNotConfigured, sign

            subject = self.ALERT_BROADCAST if target_banks == "ALL" else f"federation.alerts.{target_banks}"
            try:
                await broker.publish_event(subject, sign(alert_payload))
            except FederationNotConfigured as exc:
                logger.error("[FEDERATION] Alert %s kept locally only: %s", alert.id, exc)
                return alert
            
            logger.info(f"[FEDERATION] Shared alert {alert.id} to {target_banks}: {alert_type} for {account_id}")
        
        return alert
    
    async def query_account_cross_bank(
        self,
        session: Session,
        bank_id: int,
        account_id: str,
        requesting_bank_code: str
    ) -> dict:
        """
        Queries other banks for information about an account.
        Results cached for 5 minutes.
        """
        # ── Cache-aside: check Redis/in-memory first ──
        try:
            from .redis_cache import cache
            cached = cache.get_federation_query(account_id)
            if cached is not None:
                cached["cached"] = True
                return cached
        except Exception:
            pass

        # Find all active federation nodes with their bank codes.
        # FederationNode carries only bank_id; the routing code lives on Bank,
        # so join — a node without a resolvable bank_code cannot be queried.
        from .multi_tenant import FederationNode as _FederationNode, Bank as _Bank
        statement = (
            select(_FederationNode, _Bank)
            .join(_Bank, _FederationNode.bank_id == _Bank.id)
            .where(
                _FederationNode.is_active == True,  # noqa: E712
                _FederationNode.bank_id != bank_id,
                _Bank.bank_code != None,  # noqa: E711
            )
        )
        rows = session.exec(statement).all()
        nodes = [(node, bank.bank_code) for node, bank in rows if getattr(bank, "bank_code", None)]

        base_result = {
            "account_id": account_id,
            "queried_by": requesting_bank_code,
            "banks_queried": len(nodes),
            "banks_responded": 0,
            "mule_cluster_hits": 0,
            "known_alerts": [],
            "cached": False,
        }

        # Request-reply against each federation node. No broker, or no peer
        # answering within the timeout, is surfaced as an explicit
        # unavailable/no-response state instead of fabricated empty results.
        broker = await self._connected()
        if broker is None:
            return {
                **base_result,
                "status": "FEDERATION_UNAVAILABLE",
                "error": "Federation message broker is not connected",
            }

        from .federation_crypto import FederationNotConfigured, sign, verify

        try:
            query_payload = sign({
                "query_type": "ACCOUNT_LOOKUP",
                "account_id": account_id,
                "requesting_bank": requesting_bank_code,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
        except FederationNotConfigured as exc:
            return {**base_result, "status": "FEDERATION_NOT_CONFIGURED", "error": str(exc)}

        timeout_seconds = float(__import__("os").getenv("FEDERATION_QUERY_TIMEOUT_SECONDS", "3"))

        async def ask(node_bank_code: str):
            try:
                reply = await broker.request(
                    f"{self.QUERY_SUBJECT}.{node_bank_code}", query_payload, timeout_seconds=timeout_seconds)
            except TimeoutError:
                logger.warning("[FEDERATION] Node %s did not answer account lookup", node_bank_code)
                return None
            except Exception as exc:  # one broken peer must not fail the whole lookup
                logger.warning("[FEDERATION] Lookup to %s failed: %s", node_bank_code, exc)
                return None
            if not verify(reply, in_reply_to=query_payload["nonce"]):
                logger.warning("[FEDERATION] Dropped an unauthenticated or stale reply for %s", node_bank_code)
                return None
            return reply

        # All peers at once: the lookup takes one timeout, not one per bank.
        replies = [r for r in await asyncio.gather(*(ask(code) for _node, code in nodes)) if r is not None]
        responded = len(replies)
        mule_cluster_hits = sum(int(r.get("mule_cluster_hits", 0) or 0) for r in replies)
        known_alerts = [a for r in replies for a in (r.get("known_alerts") or [])]

        if responded == 0:
            return {
                **base_result,
                "status": "NO_FEDERATION_RESPONSES",
                "error": f"No federation node answered within {timeout_seconds}s",
            }

        result = {
            **base_result,
            "banks_responded": responded,
            "mule_cluster_hits": mule_cluster_hits,
            "known_alerts": known_alerts,
            "status": "COMPLETED",
        }

        # ── Cache only verified aggregate results (5 min TTL) ──
        try:
            from .redis_cache import cache
            cache.cache_federation_query(account_id, result)
        except Exception:
            pass

        return result
    
    async def create_case_referral(
        self,
        session: Session,
        referring_bank_id: int,
        receiving_bank_id: int,
        subject_account_id: str,
        case_type: str,
        description: str
    ) -> dict:
        """
        Creates a formal case referral between two banks.
        """
        from .multi_tenant import InterBankCaseReferral
        
        # Generate case reference
        ref_bank = session.get(Bank, referring_bank_id)
        recv_bank = session.get(Bank, receiving_bank_id)
        
        case_ref = f"REF-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{ref_bank.bank_code.upper()}-{recv_bank.bank_code.upper()}"
        
        case = InterBankCaseReferral(
            case_reference=case_ref,
            referring_bank_id=referring_bank_id,
            receiving_bank_id=receiving_bank_id,
            subject_account_id=subject_account_id,
            case_type=case_type,
            description=description,
            status="PENDING"
        )
        
        session.add(case)
        session.commit()
        session.refresh(case)
        
        # Notify receiving bank
        broker = await self._connected()
        if broker is not None:
            await broker.publish_event(
                f"federation.cases.{recv_bank.bank_code}",
                {
                    "case_reference": case_ref,
                    "type": case_type,
                    "subject": subject_account_id,
                    "description": description
                }
            )
        
        return {
            "case_reference": case_ref,
            "status": case.status,
            "receiving_bank": recv_bank.bank_name
        }
    
    def get_alerts_for_bank(
        self,
        session: Session,
        bank_id: int,
        bank_code: str,
        status: str = "ACTIVE",
        limit: int = 50
    ) -> List[InterBankAlert]:
        """
        Retrieves alerts shared with a specific bank.
        """
        # Get alerts where:
        # 1. Target is ALL banks
        # 2. Target includes this bank's code (exact JSON-token match)
        # 3. And the alert did not originate from this bank
        #
        # Filtering happens in the database so the limit applies to the rows
        # this bank can actually see, not to a pre-filter candidate set.
        statement = (
            select(InterBankAlert)
            .where(InterBankAlert.status == status)
            .where(InterBankAlert.originating_bank_id != bank_id)
            .where(
                or_(
                    InterBankAlert.target_banks == "ALL",
                    InterBankAlert.target_banks == bank_code,
                    InterBankAlert.target_banks.contains(f'"{bank_code}"'),
                )
            )
            .order_by(InterBankAlert.id.desc())
            .limit(limit)
        )

        return list(session.exec(statement).all())


# Singleton instance
federation_service = FederationService()
