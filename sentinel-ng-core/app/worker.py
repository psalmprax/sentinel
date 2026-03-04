import asyncio
import json
import os
import logging
from .broker import SentinelBroker
from .investigator import SentinelInvestigator
from .database import engine, get_session
from sqlmodel import Session
from .models import InvestigationReport, Action
from .websockets import notifier
from .notifications import NotificationService

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("sentinel.worker")

async def process_risk_alert(msg):
    subject = msg.subject
    reply = msg.reply
    data = json.loads(msg.data.decode())
    
    payload = data.get("payload", {})
    txn_id = payload.get("transaction_id")
    score = payload.get("risk_score", 0)
    flags = payload.get("flags", "").split(",")
    
    logger.info(f"Received risk alert for transaction {txn_id} (Score: {score})")
    
    if score > 50:
        logger.info(f"Triggering deep async investigation for {txn_id}...")
        investigator = SentinelInvestigator()
        narrative = await investigator.generate_narrative(txn_id, score, flags)
        
        report = InvestigationReport(
            transaction_id=txn_id,
            narrative=narrative,
            liability_assignment="DETERMINED_BY_AI_WORKER",
            status="COMPLETED_ASYNC"
        )
        
        with Session(engine) as session:
            session.add(report)
            session.commit()
            logger.info(f"Background investigation completed for {txn_id}")
            
        # 3. Customer Notifications & Real-Time Push
        # We need the user ID and original action to notify properly.
        # Since we receive the full payload from Go:
        action = payload.get("recommended_action", "MANUAL_REVIEW")
        receiver_id = payload.get("receiver_id", "unknown_user") # Assuming Go added this
        
        # Real-time WebSocket Push
        alert_payload = {
            "type": "FRAUD_ALERT",
            "transaction_id": txn_id,
            "risk_score": score,
            "action": action,
            "ai_narrative": narrative
        }
        await notifier.broadcast_to_account(receiver_id, alert_payload)
        
        # Async Outbound SMS/Email Notification
        action_enum = getattr(Action, action, Action.REVIEW)
        notification_service = NotificationService()
        await notification_service.dispatch_fraud_alert(
            account_id=receiver_id, 
            risk_level=None, # Inferred from action inside the service
            action=action_enum, 
            amount=payload.get("amount", 0.0), 
            location=payload.get("location", "Unknown Location")
        )

async def main():
    broker = SentinelBroker()
    await broker.connect()
    
    logger.info("Sentinel Worker started, listening for events...")
    
    # Subscribe to risk alerts
    if broker.nc:
        await broker.nc.subscribe("sentinel.risk.alert", cb=process_risk_alert)
        
    # Keep the worker running
    while True:
        await asyncio.sleep(1)

if __name__ == "__main__":
    asyncio.run(main())
