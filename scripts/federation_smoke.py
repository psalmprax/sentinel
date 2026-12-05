"""
Federation end-to-end smoke test against a REAL NATS server, configured as infra/k8s/federation.yaml configures
the shared federation cluster: every bank signs in as its own user and may receive only its own queries and
replies.

Proves:
- the request-reply intelligence exchange works: a peer bank answers account lookups on
  federation.query.{bank_code}, and FederationService (over its own federation connection) aggregates them;
- a reply without the federation signature is dropped;
- the shared cluster refuses anonymous clients, and one bank can't take another bank's queries or read the
  replies to another bank's queries.

Prerequisite:  a nats-server binary (SMOKE_NATS_SERVER_BIN, or nats-server on PATH)
Run:           python scripts/federation_smoke.py
"""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile

import yaml

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, os.path.join(ROOT, "sentinel-ng-core"))

BANKS = ("SENTINEL", "GTB", "FAKE", "EVIL")      # SENTINEL asks; GTB answers; FAKE answers unsigned; EVIL snoops
PASSWORDS = {bank: f"{i}{bank.lower()}-federation-password-0123456789" for i, bank in enumerate(BANKS, start=6)}


def federation_conf() -> str:
    """The manifest's per-bank user block (zenith), instantiated for each bank of this test."""
    for doc in yaml.safe_load_all(open(os.path.join(ROOT, "infra/k8s/federation.yaml"))):
        if doc and doc.get("kind") == "ConfigMap" and doc["metadata"]["name"] == "nats-federation-config":
            conf = doc["data"]["nats.conf"]
            break
    else:
        raise SystemExit("federation.yaml has no nats-federation-config")
    block = conf[conf.index("# BEGIN bank zenith"):conf.index("# END bank zenith")]
    users = "\n".join(block.replace("zenith", bank).replace("ZENITH", bank) for bank in BANKS)
    return "authorization {\n  users = [\n" + users + "\n  ]\n}\n"


def start_server(port: int):
    binary = os.getenv("SMOKE_NATS_SERVER_BIN") or shutil.which("nats-server")
    if not binary:
        raise SystemExit("nats-server not found: set SMOKE_NATS_SERVER_BIN")
    work = tempfile.mkdtemp()
    conf = os.path.join(work, "nats.conf")
    with open(conf, "w") as fh:
        fh.write(federation_conf())
    env = dict(os.environ, **{f"NATS_FED_{bank}_PASSWORD": pw for bank, pw in PASSWORDS.items()})
    env["PATH"] = f"{os.path.dirname(os.path.abspath(binary))}{os.pathsep}{env.get('PATH', '')}"
    # Started as the manifest starts it: start.sh quotes the passwords (they begin with a digit)
    proc = subprocess.Popen(["sh", os.path.join(ROOT, "infra/nats/start.sh"), "-c", conf, "-a", "127.0.0.1",
                             "-p", str(port)], env=env, stderr=subprocess.PIPE)
    return proc, work


async def connect(url, bank=None, errors=None):
    import nats

    async def on_error(exc):
        if errors is not None:
            errors.append(str(exc).lower())

    creds = {"user": bank, "password": PASSWORDS[bank], "inbox_prefix": f"_INBOX_{bank}"} if bank else {}
    return await nats.connect(url, allow_reconnect=False, connect_timeout=2, error_cb=on_error, **creds)


async def start_peer_bank(url, bank_code: str, hits: int, alert_id: str):
    """A federation peer answering account lookups, signing like a bank's core does."""
    from app.federation_crypto import sign, verify

    nc = await connect(url, bank_code)

    async def answer(msg):
        query = json.loads(msg.data.decode())
        if query.get("query_type") != "ACCOUNT_LOOKUP" or not verify(query):
            return
        response = {"mule_cluster_hits": hits, "known_alerts": [alert_id]}
        await msg.respond(json.dumps(sign(response, in_reply_to=query["nonce"])).encode())

    await nc.subscribe(f"federation.query.{bank_code}", cb=answer)
    print(f"[peer:{bank_code}] answering on federation.query.{bank_code}")
    return nc


async def start_forger(url, bank_code: str):
    """A bank answering its own subject without the federation key."""
    nc = await connect(url, bank_code)

    async def answer(msg):
        await msg.respond(json.dumps({"mule_cluster_hits": 99, "known_alerts": ["FORGED"]}).encode())

    await nc.subscribe(f"federation.query.{bank_code}", cb=answer)
    print(f"[forger:{bank_code}] answering unsigned on federation.query.{bank_code}")
    return nc


async def main():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    url = f"nats://127.0.0.1:{port}"
    server, work = start_server(port)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                if server.poll() is not None:
                    raise SystemExit(f"nats-server did not start: {server.stderr.read().decode()}")
                await asyncio.sleep(0.1)
        await run(url)
    finally:
        server.terminate()
        server.wait(5)
        shutil.rmtree(work, ignore_errors=True)


async def run(url):
    # 1. The shared cluster refuses anonymous clients
    try:
        anonymous = await connect(url)
        await anonymous.close()
        anonymous_refused = False
    except Exception:
        anonymous_refused = True

    # 2. An isolated in-memory catalog with the federation nodes
    os.environ["DATABASE_URL"] = "sqlite:///:memory:"
    os.environ.setdefault("FEDERATION_SHARED_KEY", "smoke-test-federation-key-0123456789abcdef")
    os.environ.setdefault("ENV", "development")
    # Our bank's connection to the federation NATS, as a deployment configures it
    os.environ.update({"FEDERATION_NATS_URL": url, "FEDERATION_BANK_CODE": "SENTINEL",
                       "FEDERATION_NATS_USER": "SENTINEL", "FEDERATION_NATS_PASSWORD": PASSWORDS["SENTINEL"]})
    from sqlmodel import Session, SQLModel

    from app.broker import federation_broker
    from app.database import engine
    from app.federation_service import FederationService
    from app.multi_tenant import Bank, BankStatus, FederationNode

    SQLModel.metadata.create_all(engine)
    with Session(engine) as session:
        own_bank = Bank(bank_code="SENTINEL", bank_name="SentinelNG", api_key_hash="smoke-not-a-real-key",
                        status=BankStatus.ACTIVE, is_federation_enabled=True)
        session.add(own_bank)
        nodes = {}
        for code in ("GTB", "FAKE"):
            bank = Bank(bank_code=code, bank_name=f"Peer {code}", api_key_hash="smoke-not-a-real-key",
                        status=BankStatus.ACTIVE, is_federation_enabled=True)
            session.add(bank)
            session.commit()
            session.refresh(bank)
            session.add(FederationNode(bank_id=bank.id, nats_connected=True, is_active=True))
            nodes[code] = bank
        session.commit()

        # 3. Peers online; EVIL tries to take GTB's queries and read SENTINEL's replies
        peer = await start_peer_bank(url, "GTB", hits=2, alert_id="GTB-MULE-77")
        forger = await start_forger(url, "FAKE")
        evil_errors, stolen = [], []
        evil = await connect(url, "EVIL", evil_errors)

        async def steal(msg):
            stolen.append(msg.subject)

        await evil.subscribe("federation.query.GTB", cb=steal)
        await evil.subscribe("_INBOX_SENTINEL.>", cb=steal)
        await evil.flush()

        # 4. Our side: FederationService over this bank's own federation connection
        service = FederationService()
        started = asyncio.get_event_loop().time()
        result = await service.query_account_cross_bank(
            session, bank_id=own_bank.id, account_id="ACC_SMOKE_1", requesting_bank_code="SENTINEL")
        elapsed_ms = (asyncio.get_event_loop().time() - started) * 1000
        await asyncio.sleep(0.3)   # let the server's refusals reach EVIL

        # 5. Verdict
        refusals = " ".join(evil_errors)
        checks = {
            "anonymous client refused": anonymous_refused,
            "status==COMPLETED": result.get("status") == "COMPLETED",
            "banks_responded==1 (unsigned reply dropped)": result.get("banks_responded") == 1,
            "hits_aggregated==2": result.get("mule_cluster_hits") == 2,
            "alert_received": result.get("known_alerts") == ["GTB-MULE-77"],
            "latency<2000ms": elapsed_ms < 2000,
            "another bank can't take GTB's queries": 'subscription to "federation.query.gtb"' in refusals,
            "another bank can't read SENTINEL's replies": 'subscription to "_inbox_sentinel.>"' in refusals,
            "nothing reached the other bank": stolen == [],
        }
        print("\n=== FEDERATION SMOKE RESULT ===")
        for check, ok in checks.items():
            print(f"{'PASS' if ok else 'FAIL'}  {check}")
        print(json.dumps(result, indent=2))
        print(f"round-trip: {elapsed_ms:.0f}ms; EVIL's refusals: {evil_errors}")

        await peer.close()
        await forger.close()
        await evil.close()
        await federation_broker().disconnect()

        if not all(checks.values()):
            sys.exit(1)
        print("\nSMOKE PASSED: per-bank federation exchange over a real NATS verified")


if __name__ == "__main__":
    asyncio.run(main())
