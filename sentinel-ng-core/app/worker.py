import asyncio
import json
import os
import logging
from .broker import SentinelBroker
from .investigator import SentinelInvestigator
from .database import engine, get_session
from .models import InvestigationReport
from sqlmodel import Session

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
