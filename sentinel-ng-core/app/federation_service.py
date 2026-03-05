"""
Inter-Bank Federation Service
Handles communication between banks in the SentinelNG federation.
"""
import json
import logging
from typing import List, Optional
from datetime import datetime, timedelta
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
        if self.broker and self.broker.is_connected():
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
            
            # Broadcast to all or specific banks
            subject = self.ALERT_BROADCAST if target_banks == "ALL" else f"federation.alerts.{target_banks}"
            await self.broker.publish_event(subject, alert_payload)
            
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

        # Find all active federation nodes
        statement = select(FederationNode).where(
            FederationNode.is_active == True,
            FederationNode.bank_id != bank_id
        )
        nodes = session.exec(statement).all()
        
        # Publish query to federation
        if self.broker and self.broker.is_connected():
            query_payload = {
                "query_type": "ACCOUNT_LOOKUP",
                "account_id": account_id,
                "requesting_bank": requesting_bank_code,
                "timestamp": datetime.utcnow().isoformat()
            }
            await self.broker.publish_event(self.QUERY_SUBJECT, query_payload)
        
        # For now, return mock results (in production, wait for responses)
        result = {
            "account_id": account_id,
            "queried_by": requesting_bank_code,
            "banks_queried": len(nodes),
            "mule_cluster_hits": 0,  # Would come from real responses
            "known_alerts": [],  # Would aggregate from other banks
            "status": "QUERY_PUBLISHED",
            "cached": False
        }

        # ── Cache the result (5 min TTL) ──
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
        
        case_ref = f"REF-{datetime.utcnow().strftime('%Y%m%d')}-{ref_bank.bank_code.upper()}-{recv_bank.bank_code.upper()}"
        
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
        if self.broker and self.broker.is_connected():
            await self.broker.publish_event(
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
        # 2. Target includes this bank's code
        # 3. Or the alert originated from this bank
        statement = select(InterBankAlert).where(
            InterBankAlert.status == status
        ).order_by(InterBankAlert.id.desc()).limit(limit)
        
        all_alerts = session.exec(statement).all()
        
        # Filter for this bank
        filtered = []
        for alert in all_alerts:
            if alert.originating_bank_id == bank_id:
                continue  # Skip own alerts
            
            if alert.target_banks == "ALL":
                filtered.append(alert)
            elif alert.target_banks and bank_code in alert.target_banks:
                filtered.append(alert)
        
        return filtered


# Singleton instance
federation_service = FederationService()
