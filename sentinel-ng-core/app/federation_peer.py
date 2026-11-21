"""
Federation Peer Node

Run any SentinelNG deployment as an answering federation peer:

    BANK_CODE=GTB python -m app.federation_peer

Subscribes to federation.query.{BANK_CODE} over NATS and answers
ACCOUNT_LOOKUP queries from this deployment's own fraud intelligence
(jurisdiction pack), returning only YES/NO-style aggregates — never raw
customer data. Two deployments configured with each other's FederationNode
rows + one shared NATS constitute a working two-bank federation.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os

logger = logging.getLogger("sentinel.federation_peer")


async def _handle_lookup(broker, msg) -> None:
    try:
        query = json.loads(msg.data.decode())
    except Exception:
        await msg.respond(json.dumps({"error": "MALFORMED_QUERY"}).encode())
        return

    if query.get("query_type") != "ACCOUNT_LOOKUP":
        await msg.respond(json.dumps({"error": "UNSUPPORTED_QUERY_TYPE"}).encode())
        return

    account_id = query.get("account_id", "")
    pack = __import__("app.jurisdictions", fromlist=["get_jurisdiction"]).get_jurisdiction()
    if pack.fraud_intel is None:
        response = {"mule_cluster_hits": 0, "known_alerts": [], "unavailable": True}
    else:
        result = await pack.fraud_intel.fraud_lookup(account_id)
        if not result.available or not result.is_flagged:
            response = {"mule_cluster_hits": 0, "known_alerts": []}
        else:
            response = {
                "mule_cluster_hits": 1,
                "known_alerts": [f"{result.category or 'FLAGGED'}:{account_id}"],
            }
    await msg.respond(json.dumps(response).encode())
    logger.info("[PEER] Answered lookup for %s", account_id)


async def main() -> None:
    logging.basicConfig(level=logging.INFO)
    bank_code = os.getenv("BANK_CODE", "").strip()
    if not bank_code:
        raise SystemExit("BANK_CODE env var is required to identify this peer's subject")

    from .broker import SentinelBroker

    broker = SentinelBroker()
    await broker.connect()
    while not broker.is_connected():
        await asyncio.sleep(1)
        await broker.connect()

    subject = f"federation.query.{bank_code}"
    # nats-py callback receives the raw Msg so we can respond on its inbox.
    await broker.nc.subscribe(subject, cb=lambda msg: asyncio.create_task(_handle_lookup(broker, msg)))
    logger.info("[PEER] %s answering account lookups on %s", bank_code, subject)

    try:
        while True:
            await asyncio.sleep(3600)
    finally:
        await broker.disconnect()


if __name__ == "__main__":
    asyncio.run(main())
