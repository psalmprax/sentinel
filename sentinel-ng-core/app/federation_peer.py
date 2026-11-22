"""
Federation Peer Node

Run any SentinelNG deployment as an answering federation peer:

    BANK_CODE=GTB python -m app.federation_peer

Subscribes to federation.query.{BANK_CODE} over NATS and answers
ACCOUNT_LOOKUP queries from this deployment's own fraud intelligence
(jurisdiction pack), returning only YES/NO-style aggregates — never raw
customer data. Queries and answers are signed with FEDERATION_SHARED_KEY
(app.federation_crypto); unauthenticated queries get no answer. Two deployments configured with each other's FederationNode
rows + one shared NATS constitute a working two-bank federation.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os

logger = logging.getLogger("sentinel.federation_peer")


async def _handle_lookup(broker, msg) -> None:
    from .federation_crypto import sign, verify

    try:
        query = json.loads(msg.data.decode())
    except Exception:
        await msg.respond(json.dumps(sign({"error": "MALFORMED_QUERY"})).encode())
        return
    if not verify(query):
        # Only participants holding FEDERATION_SHARED_KEY may ask; say nothing to anyone else.
        logger.warning("[PEER] Ignored an unauthenticated or stale query")
        return
    nonce = query.get("nonce")

    if query.get("query_type") != "ACCOUNT_LOOKUP":
        await msg.respond(json.dumps(sign({"error": "UNSUPPORTED_QUERY_TYPE"}, in_reply_to=nonce)).encode())
        return

    account_id = query.get("account_id", "")
    pack = __import__("app.jurisdictions", fromlist=["get_jurisdiction"]).get_jurisdiction()
    if pack.fraud_intel is None:
        response = {"mule_cluster_hits": 0, "known_alerts": [], "unavailable": True}
    else:
        result = await pack.fraud_intel.fraud_lookup(account_id)
        if not result.available:
            response = {"mule_cluster_hits": 0, "known_alerts": [], "unavailable": True}
        elif not result.is_flagged:
            response = {"mule_cluster_hits": 0, "known_alerts": []}
        else:
            response = {
                "mule_cluster_hits": 1,
                "known_alerts": [f"{result.category or 'FLAGGED'}:{account_id}"],
            }
    await msg.respond(json.dumps(sign(response, in_reply_to=nonce)).encode())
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
