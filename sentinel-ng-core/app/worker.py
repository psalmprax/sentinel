import asyncio
import json
import os
import logging
import time
from .broker import SentinelBroker
from .investigator import SentinelInvestigator
from .database import engine, get_session
from sqlmodel import Session
from .models import InvestigationReport, Action
from .websockets import notifier
from .notifications import NotificationService
from .redis_cache import cache
from .paysim_loader import train_on_paysim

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

async def process_ml_train(msg):
    data = json.loads(msg.data.decode())
    payload = data.get("payload", {})
    request_id = payload.get("request_id")
    n_samples = payload.get("n_samples", 50000)
    
    logger.info(f"Received ML training request {request_id} for {n_samples} samples")
    
    # Set status to IN_PROGRESS
    cache.set_json(f"ml_train:{request_id}", {"status": "IN_PROGRESS", "progress": 0}, ttl=86400)
    
    try:
        # Heaviest task: actual training
        # We run it in a thread if it's blocking, but for now we call it directly
        # as the worker is dedicated to these tasks.
        results = train_on_paysim(n_samples=n_samples)
        
        # Set status to COMPLETED
        cache.set_json(f"ml_train:{request_id}", {
            "status": "COMPLETED", 
            "results": results,
            "finished_at": time.time()
        }, ttl=86400) # Keep results for 24h
        
        logger.info(f"ML training request {request_id} completed successfully")
        
    except Exception as e:
        logger.error(f"ML training request {request_id} failed: {str(e)}")
        cache.set_json(f"ml_train:{request_id}", {
            "status": "FAILED", 
            "error": str(e),
            "failed_at": time.time()
        }, ttl=86400)

async def main():
    broker = SentinelBroker()
    await broker.connect()
    
    logger.info("Sentinel Worker started, listening for events...")
    
    # Subscribe to risk alerts
    if broker.nc:
        await broker.nc.subscribe("sentinel.risk.alert", cb=process_risk_alert)
        await broker.nc.subscribe("sentinel.ml.train", cb=process_ml_train)
        
    # Keep the worker running
    while True:
        await asyncio.sleep(1)

if __name__ == "__main__":
    asyncio.run(main())
