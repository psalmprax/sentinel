import asyncio
import json
import logging
import time
from .broker import SentinelBroker
from .database import engine, init_db
from sqlmodel import Session
from .models import InvestigationReport, Action, Transaction
from .notifications import NotificationService
from . import tenancy as _tenancy

# The bank context set per alert only filters queries once the session hooks are installed; the API installs
# them in app.main, which this process never imports (before 2.10 the worker ran every query unscoped).
_tenancy.install()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel.worker")

broker = SentinelBroker()
INVESTIGATION_SCORE_THRESHOLD = 50


def _parse_action(value) -> Action:
    """Map Python and Go action vocabularies onto the Action enum."""
    try:
        return Action(value)
    except ValueError:
        legacy = {"BLOCK": Action.FREEZE, "PASS": Action.APPROVE, "MONITOR": Action.REVIEW}
        return legacy.get(str(value).upper(), Action.REVIEW)


def _tenant_of(txn_id, hinted=None):
    """The bank a payment belongs to: from the alert, else from the stored payment (read across banks)."""
    if hinted:
        return hinted
    if not txn_id:
        return None
    from sqlmodel import select

    with Session(engine) as session:
        return session.exec(select(Transaction.tenant_id).where(Transaction.transaction_id == txn_id)
                            .execution_options(skip_tenant_scope=True)).first()


async def process_risk_alert(msg):
    """Run the alert in its bank's context, so the investigation reads only that bank's data and its report
    is visible to that bank (the worker has no request to take the bank from)."""
    from .tenancy import reset_current_tenant, set_current_tenant

    tenant = None
    try:
        payload = json.loads(msg.data.decode()).get("payload", {})
        tenant = _tenant_of(payload.get("transaction_id"), payload.get("tenant_id"))
    except Exception:   # malformed alerts are reported by the handler
        pass
    token = set_current_tenant(tenant)
    try:
        await _handle_risk_alert(msg)
    finally:
        reset_current_tenant(token)


async def _handle_risk_alert(msg):
    try:
        data = json.loads(msg.data.decode())
    except (ValueError, UnicodeDecodeError):
        logger.error("Discarding malformed risk alert on %s", msg.subject)
        return

    payload = data.get("payload", {})
    txn_id = payload.get("transaction_id")
    score = float(payload.get("risk_score", 0) or 0)
    flags = [f for f in (payload.get("flags") or "").split(",") if f and f != "NONE"]
    if not txn_id:
        return
    
    logger.info(f"Received risk alert for transaction {txn_id} (Score: {score})")
    
    if score > INVESTIGATION_SCORE_THRESHOLD:
        logger.info(f"Triggering multi-agent council investigation for {txn_id}...")
        try:
            from .council_of_investigators import council
            narrative = await council.investigate(txn_id, score, flags)
            assignment = "DETERMINED_BY_MULTI_AGENT_COUNCIL"
            status = "COMPLETED_COUNCIL"
        except Exception as e:
            logger.warning(f"Multi-agent council failed, falling back to sovereign agent: {str(e)}")
            from .investigator import SovereignInvestigator
            investigator = SovereignInvestigator()
            narrative = await investigator.hunt(txn_id, score, flags)
            assignment = "DETERMINED_BY_SOVEREIGN_AGENT"
            status = "COMPLETED_AGENTIC"
        
        report = InvestigationReport(
            transaction_id=txn_id,
            narrative=narrative,
            liability_assignment=assignment,
            status=status
        )
        
        with Session(engine) as session:
            # Investigations reference the core transaction table; events from the Go
            # edge may describe transactions the core has not stored.
            if session.get(Transaction, txn_id) is None:
                logger.info("Transaction %s not in core ledger; investigation not persisted", txn_id)
            else:
                from sqlmodel import select

                existing = session.exec(
                    select(InvestigationReport).where(InvestigationReport.transaction_id == txn_id)
                ).first()
                if existing:
                    # Enrich the queue item the API opened; keep its workflow state and SLA.
                    existing.narrative = narrative
                    existing.liability_assignment = assignment
                    session.add(existing)
                else:
                    session.add(report)
                session.commit()
                logger.info("Background investigation completed for %s", txn_id)

        # Customer notification: the *sender* is the account holder at risk.
        action_enum = _parse_action(payload.get("recommended_action", Action.REVIEW.value))
        account_id = payload.get("sender_id") or payload.get("receiver_id") or "unknown"

        # The API process owns the WebSocket connections, so relay via the bus.
        await broker.publish_event("sentinel.customer.alert", {
            "type": "FRAUD_ALERT",
            "account_id": account_id,
            "tenant_id": payload.get("tenant_id"),   # sockets only deliver it to that bank (and the platform)
            "transaction_id": txn_id,
            "risk_score": score,
            "action": action_enum.value,
            # Never the investigation narrative: it can mention a suspicious-activity report, and telling the
            # account holder that is "tipping off" (e.g. UK POCA s.333A, US 31 U.S.C. 5318(g)(2)). Analysts
            # read the narrative in the case queue.
            "message": "We are checking a recent payment on your account. We may contact you about it.",
        })

        try:
            await NotificationService().dispatch_fraud_alert(
                account_id=account_id,
                risk_level=None,  # Inferred from action inside the service
                action=action_enum,
                amount=payload.get("amount", 0.0),
                location=payload.get("location") or "Unknown Location",
                currency=payload.get("currency"),  # the customer sees the currency they paid in
            )
        except Exception as exc:
            logger.error("Notification dispatch failed for %s: %s", txn_id, exc)

async def main():
    init_db()

    logger.info("Sentinel Worker started, attempting to connect and subscribe...")
    
    # Retry loop for initial connection and subscriptions
    while True:
        try:
            if not broker.is_connected():
                await broker.connect()
            
            if broker.is_connected():
                # Use the broker's subscribe helper which handles raw nc internally
                await broker.subscribe("sentinel.risk.alert", callback=process_risk_alert, durable="sentinel-worker-alerts")
                logger.info("Successfully subscribed to all subjects.")
                break # Exit retry loop once subscribed
            else:
                logger.warning("NATS not connected, retrying subscriptions in 5s...")
        except Exception as e:
            logger.error(f"Subscription attempt failed: {str(e)}. Retrying in 5s...")
        
        await asyncio.sleep(5)
        
    # Keep the worker running
    while True:
        await asyncio.sleep(1)

if __name__ == "__main__":
    asyncio.run(main())
