"""2.10.2: NATS signs in each service as its own user, limited to its subjects, and a risk alert can't move a
stored payment to another bank.

The tests against a real nats-server are skipped unless one is installed (NATS_SERVER_BIN or on PATH), as in CI.
"""
import asyncio
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml
from sqlmodel import Session

from app.database import engine

ROOT = Path(__file__).resolve().parents[2]
BIN = os.getenv("NATS_SERVER_BIN") or shutil.which("nats-server")
needs_server = pytest.mark.skipif(not BIN, reason="nats-server binary not installed")
# Passwords NATS would misread unquoted: a number followed by letters, a date, quotes and backslashes
PASSWORDS = {"core": "6f3a" + "c" * 30, "worker": "2026-12-02-" + "w" * 30, "edge": 'e"dg\\e' + "e" * 30}
START = ROOT / "infra/nats/start.sh"


def _manifest_conf() -> str:
    for doc in yaml.safe_load_all((ROOT / "infra/k8s/nats.yaml").read_text()):
        if doc and doc.get("kind") == "ConfigMap" and doc["metadata"]["name"] == "nats-config":
            return doc["data"]["nats.conf"]
    raise AssertionError("infra/k8s/nats.yaml has no nats-config ConfigMap")


def _auth_lines(text: str) -> list:
    block = text[text.index("# BEGIN sentinel authorization"):text.index("# END sentinel authorization")]
    return [line.strip() for line in block.splitlines() if line.strip()]


def test_the_chart_and_the_manifests_grant_the_same_permissions():
    template = (ROOT / "infra/helm/sentinel-ng/templates/_helpers.tpl").read_text()   # sentinel.natsConf
    chart = []
    for line in _auth_lines(template):
        if line.startswith("{{-"):
            continue      # the edge user's if/end
        chart.append(re.sub(r"\{\{ \.Values\.nats\.users\.(\w+) \| quote \}\}", r'"\1"', line))
    assert any('"edge"' in line for line in chart)
    assert chart == _auth_lines(_manifest_conf())
    assert _auth_lines((ROOT / "infra/nats/nats.conf").read_text()) == chart      # Docker Compose's
    standby = [d for d in yaml.safe_load_all((ROOT / "infra/k8s/disaster-recovery.yaml").read_text())
               if d and d["kind"] == "ConfigMap" and d["metadata"]["name"] == "nats-config"]
    assert _auth_lines(standby[0]["data"]["nats.conf"]) == chart                  # the DR standby's


def test_compose_signs_in_each_service():
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    users = {name: compose["services"][name]["environment"]["NATS_USER"] for name in ("backend", "worker", "sentinel-go")
}
    assert users == {"backend": "core", "worker": "worker", "sentinel-go": "edge"}
    assert "/etc/nats/nats.conf" in " ".join(compose["services"]["nats"]["command"])


def _config_maps(path, name):
    return [d for d in yaml.safe_load_all((ROOT / path).read_text())
            if d and d.get("kind") == "ConfigMap" and d["metadata"]["name"] == name]


def test_every_nats_starts_through_the_same_password_quoting():
    script = START.read_text()
    assert _config_maps("infra/k8s/nats.yaml", "nats-config")[0]["data"]["start.sh"] == script
    assert _config_maps("infra/k8s/disaster-recovery.yaml", "nats-config")[0]["data"]["start.sh"] == script
    template = (ROOT / "infra/helm/sentinel-ng/templates/nats.yaml").read_text()
    block = template[template.index("  start.sh: |\n") + len("  start.sh: |\n"):]
    lines = []
    for line in block.splitlines():
        if line and not line.startswith("    "):
            break
        lines.append(line[4:])
    assert "\n".join(lines).strip() + "\n" == script
    for path, name in (("infra/k8s/nats.yaml", "nats"), ("infra/k8s/disaster-recovery.yaml", "nats-standby")):
        for doc in yaml.safe_load_all((ROOT / path).read_text()):
            if doc and doc.get("kind") in ("StatefulSet", "Deployment") and doc["metadata"]["name"] == name:
                assert doc["spec"]["template"]["spec"]["containers"][0]["command"] == ["/bin/sh", "/etc/nats/start.sh"]
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["nats"]
    assert "sh /etc/nats/start.sh" in " ".join(compose["command"])


def test_every_nats_client_in_the_manifests_signs_in_as_its_own_user():
    users = {}
    for name in ("backend.yaml", "worker.yaml", "go-service.yaml"):
        for doc in yaml.safe_load_all((ROOT / "infra/k8s" / name).read_text()):
            if not doc or doc.get("kind") != "Deployment":
                continue
            env = {e["name"]: e for e in doc["spec"]["template"]["spec"]["containers"][0].get("env", [])}
            users[name] = (env["NATS_USER"]["value"], env["NATS_PASSWORD"]["valueFrom"]["secretKeyRef"]["key"])
    assert users == {"backend.yaml": ("core", "nats-core-password"), "worker.yaml": ("worker", "nats-worker-password"),
                     "go-service.yaml": ("edge", "nats-edge-password")}
    policy = [d for d in yaml.safe_load_all((ROOT / "infra/k8s/networkpolicy.yaml").read_text())
              if d and d["metadata"]["name"] == "sentinel-nats-isolation"]
    assert policy, "NATS has no network policy"
    admitted = {p["podSelector"]["matchLabels"]["app"] for p in policy[0]["spec"]["ingress"][0]["from"]}
    assert admitted == {"sentinel-backend", "sentinel-worker", "sentinel-go"}


def test_production_needs_nats_credentials(monkeypatch):
    from app.config import ConfigurationError, validate_production_config
    from tests.test_production_safety import production_env

    production_env(monkeypatch, Path(tempfile.mkdtemp()))
    validate_production_config()
    monkeypatch.delenv("NATS_USER")
    with pytest.raises(ConfigurationError, match="NATS_USER"):
        validate_production_config()
    monkeypatch.delenv("NATS_PASSWORD")
    monkeypatch.setenv("NATS_URL", "tls://core:secret@nats:4222")
    validate_production_config()


def test_logs_never_carry_the_nats_password(monkeypatch, caplog):
    from app.broker import SentinelBroker, redact_url

    assert redact_url("tls://core:s3cret@nats:4222") == "tls://core:***@nats:4222"
    assert redact_url("tls://nats:4222") == "tls://nats:4222"
    monkeypatch.setenv("NATS_URL", "nats://core:s3cret@127.0.0.1:1")
    broker = SentinelBroker()
    asyncio.run(broker.connect())
    assert "s3cret" not in caplog.text and broker.nats_where == "nats://core:***@127.0.0.1:1"


def test_an_alert_cannot_move_a_stored_payment_to_another_bank(monkeypatch):
    from app import worker
    from app.models import Transaction

    bank, other, txn = f"BK-{uuid.uuid4().hex[:8]}", f"BK-{uuid.uuid4().hex[:8]}", f"TX-{uuid.uuid4().hex[:8]}"
    with Session(engine) as s:
        s.add(Transaction(transaction_id=txn, sender_id="S", receiver_id="R", amount=10, channel="WEB",
                          timestamp=datetime.now(timezone.utc), tenant_id=bank))
        s.commit()
    ran = []

    async def handle(msg):
        from app.tenancy import current_tenant
        ran.append(current_tenant())

    monkeypatch.setattr(worker, "_handle_risk_alert", handle)

    class Msg:
        subject = "sentinel.risk.alert"
        data = json.dumps({"payload": {"transaction_id": txn, "tenant_id": other}}).encode()

    asyncio.run(worker.process_risk_alert(Msg()))
    assert ran == []                       # a different bank named: not investigated anywhere
    Msg.data = json.dumps({"payload": {"transaction_id": txn, "tenant_id": bank}}).encode()
    asyncio.run(worker.process_risk_alert(Msg()))
    Msg.data = json.dumps({"payload": {"transaction_id": txn}}).encode()
    asyncio.run(worker.process_risk_alert(Msg()))
    assert ran == [bank, bank]             # the stored bank, named or not


def test_a_bankless_payment_is_not_claimed_by_a_bank_and_is_investigated_without_other_banks(monkeypatch):
    from app import worker
    from app.models import Transaction
    from app.tenancy import NO_BANK_SCOPE

    txn = f"TX-{uuid.uuid4().hex[:8]}"
    with Session(engine) as s:
        s.add(Transaction(transaction_id=txn, sender_id="S", receiver_id="R", amount=10, channel="WEB",
                          timestamp=datetime.now(timezone.utc), tenant_id=None))
        s.commit()
    ran = []

    async def handle(msg):
        from app.tenancy import current_tenant
        ran.append(current_tenant())

    monkeypatch.setattr(worker, "_handle_risk_alert", handle)
    monkeypatch.setattr(worker, "_serves_several_banks", lambda: True)

    class Msg:
        subject = "sentinel.risk.alert"
        data = json.dumps({"payload": {"transaction_id": txn, "tenant_id": "BANK-X"}}).encode()

    asyncio.run(worker.process_risk_alert(Msg()))
    assert ran == []                       # a bank can't claim a payment stored with no bank
    Msg.data = json.dumps({"payload": {"transaction_id": txn}}).encode()
    asyncio.run(worker.process_risk_alert(Msg()))
    assert ran == [NO_BANK_SCOPE] and ran[0] is NO_BANK_SCOPE
    monkeypatch.setattr(worker, "_serves_several_banks", lambda: False)
    asyncio.run(worker.process_risk_alert(Msg()))
    assert ran[1] is None                  # a single-bank deployment: no scope, as before


def test_a_failed_bank_lookup_is_retried_not_investigated_unscoped(monkeypatch):
    from app import worker

    def broken(*_):
        raise RuntimeError("database unavailable")

    ran = []

    async def handle(msg):
        ran.append(msg)

    monkeypatch.setattr(worker, "_tenant_of", broken)
    monkeypatch.setattr(worker, "_handle_risk_alert", handle)

    class Msg:
        subject = "sentinel.risk.alert"
        data = json.dumps({"payload": {"transaction_id": "T", "tenant_id": "BANK-X"}}).encode()

    with pytest.raises(RuntimeError):      # the broker naks it and redelivers
        asyncio.run(worker.process_risk_alert(Msg()))
    assert ran == []


def test_the_worker_refuses_to_start_in_production_without_nats_credentials(monkeypatch):
    from app import worker
    from app.config import ConfigurationError

    monkeypatch.setenv("ENV", "production")
    monkeypatch.setenv("NATS_URL", "tls://nats:4222")
    monkeypatch.delenv("NATS_USER", raising=False)
    monkeypatch.delenv("NATS_PASSWORD", raising=False)
    monkeypatch.setattr(worker, "init_db", lambda: pytest.fail("started without NATS credentials"))
    with pytest.raises(ConfigurationError, match="NATS_USER"):
        asyncio.run(worker.main())


@pytest.fixture
def nats_auth():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    work = tempfile.mkdtemp()
    conf = Path(work) / "nats.conf"
    conf.write_text(_manifest_conf())
    env = dict(os.environ, **{f"NATS_{who.upper()}_PASSWORD": pw for who, pw in PASSWORDS.items()})
    # The edge's password from a file, as with secrets mounted as files; started the way every deployment is
    (Path(work) / "edge-password").write_bytes(env.pop("NATS_EDGE_PASSWORD").encode() + b"\r\n")   # CRLF, as on Windows
    env["NATS_EDGE_PASSWORD_FILE"] = str(Path(work) / "edge-password")
    env["PATH"] = f"{os.path.dirname(os.path.abspath(BIN))}{os.pathsep}{env.get('PATH', '')}"
    proc = subprocess.Popen(["sh", str(START), "-c", str(conf), "-js", "-a", "127.0.0.1", "-p", str(port), "-sd", work],
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=env)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            break
        except OSError:
            if proc.poll() is not None:
                raise AssertionError(f"nats-server rejected the manifests' config: {proc.stderr.read().decode()}")
            time.sleep(0.1)
    yield f"nats://127.0.0.1:{port}"
    proc.terminate()
    proc.wait(5)
    shutil.rmtree(work, ignore_errors=True)


@needs_server
def test_nats_refuses_anonymous_clients_and_wrong_passwords(nats_auth):
    import nats
    import nats.errors

    async def scenario():
        for creds in ({}, {"user": "worker", "password": "wrong"}):
            with pytest.raises((nats.errors.Error, asyncio.TimeoutError)):
                nc = await nats.connect(nats_auth, allow_reconnect=False, connect_timeout=2, **creds)
                await nc.close()
        nc = await nats.connect(nats_auth, allow_reconnect=False, user="worker", password=PASSWORDS["worker"])
        await nc.close()

    asyncio.run(scenario())


def _broker(url, who, monkeypatch):
    monkeypatch.setenv("NATS_URL", url)
    monkeypatch.setenv("NATS_JETSTREAM", "true")
    monkeypatch.setenv("NATS_STREAM", "SENTINEL_AUTH_TEST")
    monkeypatch.setenv("NATS_USER", who)
    monkeypatch.setenv("NATS_PASSWORD", PASSWORDS[who])
    from app.broker import SentinelBroker
    return SentinelBroker()


@needs_server
def test_each_service_may_use_only_its_subjects(nats_auth, monkeypatch):
    import nats

    async def scenario():
        core = _broker(nats_auth, "core", monkeypatch)
        await core.connect()
        assert core.js is not None, "the core could not set up the stream with its permissions"
        worker = _broker(nats_auth, "worker", monkeypatch)
        await worker.connect()
        seen = []

        async def handler(msg):
            seen.append(json.loads(msg.data)["payload"]["transaction_id"])

        await worker.subscribe("sentinel.risk.alert", handler, durable="auth-test-worker")
        await core.publish_event("sentinel.risk.alert", {"transaction_id": "CORE-1"})
        await worker.publish_event("sentinel.customer.alert", {"transaction_id": "W-1"})
        assert worker.stats["published_durable"] == 1

        denied = []

        async def on_error(exc):
            denied.append(str(exc))

        edge = await nats.connect(nats_auth, allow_reconnect=False, user="edge", password=PASSWORDS["edge"],
                                  error_cb=on_error)
        envelope = json.dumps({"source": "sentinel-ng-go", "payload": {"transaction_id": "EDGE-1"}}).encode()
        await edge.publish("sentinel.risk.alert", envelope)                 # the one subject the edge may use
        await edge.publish("sentinel.customer.alert", envelope)
        await edge.publish("$JS.API.STREAM.DELETE.SENTINEL_AUTH_TEST", b"")
        await edge.subscribe("sentinel.>")
        await edge.flush()
        for _ in range(100):
            if len(seen) >= 2 and len(denied) >= 3:
                break
            await asyncio.sleep(0.1)
        assert sorted(seen) == ["CORE-1", "EDGE-1"]
        violations = " ".join(d.lower() for d in denied if "permissions violation" in d.lower())
        for refused in ("publish to \"sentinel.customer.alert\"", "stream.delete", "subscription to"):
            assert refused in violations, denied
        info = await core.js.stream_info("SENTINEL_AUTH_TEST")
        assert info.state.messages == 3          # CORE-1, W-1, EDGE-1: not the edge's customer alert
        await edge.close()
        await worker.disconnect()
        await core.disconnect()

    asyncio.run(scenario())


# ── 2.10.3: the federation NATS ─────────────────────────────────────────────────────────────────────────


def test_the_federation_nats_starts_through_the_same_password_quoting():
    fed = _config_maps("infra/k8s/federation.yaml", "nats-federation-config")[0]["data"]
    assert fed["start.sh"] == START.read_text()
    for doc in yaml.safe_load_all((ROOT / "infra/k8s/federation.yaml").read_text()):
        if doc and doc.get("kind") == "Deployment" and doc["metadata"]["name"] == "nats-federation":
            container = doc["spec"]["template"]["spec"]["containers"][0]
            assert container["command"] == ["/bin/sh", "/etc/nats/start.sh"]
            assert "--tls" in container["args"] and "/etc/nats/nats.conf" in container["args"]


def test_each_bank_reaches_the_federation_as_its_own_user_and_keeps_its_own_nats():
    banks = {}
    for doc in yaml.safe_load_all((ROOT / "infra/k8s/federation.yaml").read_text()):
        if doc and doc.get("kind") == "Deployment" and doc["metadata"]["name"] in ("sentinel-zenith", "sentinel-gtb"):
            env = {e["name"]: e.get("value") for e in doc["spec"]["template"]["spec"]["containers"][0]["env"]}
            banks[doc["metadata"]["name"]] = env
    assert set(banks) == {"sentinel-zenith", "sentinel-gtb"}
    conf = _config_maps("infra/k8s/federation.yaml", "nats-federation-config")[0]["data"]["nats.conf"]
    for env in banks.values():
        code = env["FEDERATION_BANK_CODE"]
        assert "nats-federation" not in env["NATS_URL"], "a bank's own events must not travel on the shared cluster"
        assert env["FEDERATION_NATS_URL"].startswith("tls://") and env["FEDERATION_NATS_USER"] == code
        assert f'{{user = "{code}"' in conf and f'"_INBOX_{code}.>"' in conf and f'"federation.query.{code}"' in conf


def test_the_federation_connection_is_its_own(monkeypatch):
    from app import broker as broker_module

    monkeypatch.setattr(broker_module, "_federation_broker", None)
    monkeypatch.delenv("FEDERATION_NATS_URL", raising=False)
    assert broker_module.federation_broker() is None
    monkeypatch.setenv("FEDERATION_NATS_URL", "tls://nats-federation:4222")
    monkeypatch.setenv("FEDERATION_BANK_CODE", "zenith")
    monkeypatch.setenv("FEDERATION_NATS_USER", "zenith")
    monkeypatch.setenv("FEDERATION_NATS_PASSWORD", "fed-secret")
    monkeypatch.setenv("NATS_USER", "core")
    fed = broker_module.federation_broker()
    assert (fed.nats_url, fed.nats_user, fed.nats_password) == ("tls://nats-federation:4222", "zenith", "fed-secret")
    assert fed.inbox_prefix == "_INBOX_zenith" and fed.jetstream_enabled is False and fed.outbox is False
    assert broker_module.federation_broker() is fed


def test_an_unsent_federation_message_never_goes_to_the_banks_own_outbox(monkeypatch):
    from sqlmodel import select

    from app.broker import SentinelBroker
    from app.models import EventOutbox

    fed = SentinelBroker(url="nats://127.0.0.1:1", user="zenith", password="x", jetstream=False, outbox=False)
    monkeypatch.setattr(fed, "connect", lambda: asyncio.sleep(0))
    subject = f"federation.alerts.{uuid.uuid4().hex[:6]}"
    asyncio.run(fed.publish_event(subject, {"alert_id": 1}))
    with Session(engine) as s:
        assert s.exec(select(EventOutbox).where(EventOutbox.subject == subject)).first() is None


def test_federation_settings_are_checked_in_production(monkeypatch):
    from app.config import ConfigurationError, validate_federation_config

    monkeypatch.delenv("FEDERATION_NATS_URL", raising=False)
    validate_federation_config()                        # no federation: nothing to check
    monkeypatch.setenv("FEDERATION_NATS_URL", "nats://nats-federation:4222")
    with pytest.raises(ConfigurationError, match="tls://"):
        validate_federation_config()
    monkeypatch.setenv("FEDERATION_NATS_URL", "tls://nats-federation:4222")
    monkeypatch.delenv("FEDERATION_NATS_USER", raising=False)
    monkeypatch.delenv("FEDERATION_NATS_PASSWORD", raising=False)
    with pytest.raises(ConfigurationError, match="FEDERATION_NATS_USER"):
        validate_federation_config()
    monkeypatch.setenv("FEDERATION_NATS_USER", "zenith")
    monkeypatch.setenv("FEDERATION_NATS_PASSWORD", "fed-secret")
    monkeypatch.setenv("FEDERATION_BANK_CODE", "zen ith")
    with pytest.raises(ConfigurationError, match="FEDERATION_BANK_CODE"):
        validate_federation_config()
    monkeypatch.setenv("FEDERATION_BANK_CODE", "zenith")
    validate_federation_config()


def test_federation_uses_its_own_connection_not_the_banks_nats(monkeypatch):
    from app import broker as broker_module
    from app.federation_service import FederationService

    class Connected:
        def is_connected(self):
            return True

    fed = Connected()
    monkeypatch.setattr(broker_module, "federation_broker", lambda: fed)
    assert asyncio.run(FederationService()._connected()) is fed
    monkeypatch.setattr(broker_module, "federation_broker", lambda: None)
    assert asyncio.run(FederationService()._connected()) is None
