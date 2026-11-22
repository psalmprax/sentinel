"""
Federation end-to-end smoke test against a REAL NATS server.

Proves the request-reply intelligence exchange works over actual
infrastructure: a simulated peer bank answers account lookups on
federation.query.{bank_code}, and FederationService aggregates the replies.

Prerequisite:  docker run -d --name sentinel-smoke-nats -p 14222:4222 nats:2.10-alpine
Run:           python scripts/federation_smoke.py
Teardown:      docker rm -f sentinel-smoke-nats
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "sentinel-ng-core"))

NATS_URL = os.getenv("SMOKE_NATS_URL", "nats://localhost:14222")


async def start_peer_bank(bank_code: str, hits: int, alert_id: str):
    """A federation peer answering account lookups, signing like app.federation_peer does."""
    import nats

    from app.federation_crypto import sign, verify

    nc = await nats.connect(NATS_URL)

    async def answer(msg):
        query = json.loads(msg.data.decode())
        if query.get("query_type") != "ACCOUNT_LOOKUP" or not verify(query):
            return
        response = {"mule_cluster_hits": hits, "known_alerts": [alert_id]}
        await msg.respond(json.dumps(sign(response, in_reply_to=query["nonce"])).encode())

    await nc.subscribe(f"federation.query.{bank_code}", cb=answer)
    print(f"[peer:{bank_code}] subscribed on federation.query.{bank_code}")
    return nc


async def start_forger(bank_code: str):
    """Anyone else on the NATS: answers quickly with fake intelligence, unsigned."""
    import nats

    nc = await nats.connect(NATS_URL)

    async def answer(msg):
        await msg.respond(json.dumps({"mule_cluster_hits": 99, "known_alerts": ["FORGED"]}).encode())

    await nc.subscribe(f"federation.query.{bank_code}", cb=answer)
    print(f"[forger] answering on federation.query.{bank_code}")
    return nc


async def main():
    import nats

    # 1. Verify broker connectivity expectations
    probe = await nats.connect(NATS_URL)
    await probe.close()

    # 2. Seed an isolated in-memory catalog with one active federation node
    os.environ["DATABASE_URL"] = "sqlite:///:memory:"
    os.environ.setdefault("FEDERATION_SHARED_KEY", "smoke-test-federation-key-0123456789abcdef")
    os.environ.setdefault("ENV", "development")
    from sqlmodel import Session, SQLModel
    from app.database import engine
    from app.multi_tenant import Bank, BankStatus, FederationNode
    from app.broker import SentinelBroker
    from app.federation_service import FederationService

    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        # Our own bank record (the requester)
        own_bank = Bank(
            bank_code="SENTINEL",
            bank_name="SentinelNG",
            api_key_hash="smoke-not-a-real-key",
            status=BankStatus.ACTIVE,
            is_federation_enabled=True,
        )
        session.add(own_bank)

        peer_bank = Bank(
            bank_code="GTB",
            bank_name="Peer GTB",
            api_key_hash="smoke-not-a-real-key",
            status=BankStatus.ACTIVE,
            is_federation_enabled=True,
        )
        session.add(peer_bank)
        session.commit()
        session.refresh(peer_bank)

        session.add(FederationNode(
            bank_id=peer_bank.id,
            nats_connected=True,
            is_active=True,
        ))
        # A node whose subject is answered by an impostor without the federation key.
        forged_bank = Bank(bank_code="FAKE", bank_name="Impostor", api_key_hash="smoke-not-a-real-key",
                           status=BankStatus.ACTIVE, is_federation_enabled=True)
        session.add(forged_bank)
        session.commit()
        session.refresh(forged_bank)
        session.add(FederationNode(bank_id=forged_bank.id, nats_connected=True, is_active=True))
        session.commit()

        # 3. Peer bank online, plus a forger
        peer = await start_peer_bank("GTB", hits=2, alert_id="GTB-MULE-77")
        forger = await start_forger("FAKE")

        # 4. Our side: connected broker + service under test
        broker = SentinelBroker()
        os.environ["NATS_URL"] = NATS_URL
        broker.nats_url = NATS_URL
        await broker.connect()
        assert broker.is_connected(), "broker failed to connect to NATS"
        service = FederationService(broker=broker)

        started = asyncio.get_event_loop().time()
        result = await service.query_account_cross_bank(
            session, bank_id=own_bank.id, account_id="ACC_SMOKE_1", requesting_bank_code="SENTINEL"
        )
        elapsed_ms = (asyncio.get_event_loop().time() - started) * 1000

        # 5. Verdict
        checks = {
            "status==COMPLETED": result.get("status") == "COMPLETED",
            "banks_responded==1 (forged reply dropped)": result.get("banks_responded") == 1,
            "hits_aggregated==2": result.get("mule_cluster_hits") == 2,
            "alert_received": result.get("known_alerts") == ["GTB-MULE-77"],
            "latency<2000ms": elapsed_ms < 2000,
        }
        print("\n=== FEDERATION SMOKE RESULT ===")
        for check, ok in checks.items():
            print(f"{'PASS' if ok else 'FAIL'}  {check}")
        print(json.dumps(result, indent=2))
        print(f"round-trip: {elapsed_ms:.0f}ms")

        await peer.close()
        await forger.close()
        await broker.disconnect()

        if not all(checks.values()):
            sys.exit(1)
        print("\nSMOKE PASSED: real NATS request-reply federation exchange verified")


if __name__ == "__main__":
    asyncio.run(main())
