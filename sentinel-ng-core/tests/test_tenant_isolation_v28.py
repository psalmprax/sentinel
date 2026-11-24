"""Bank-to-bank isolation for the areas the 2.8 audit found open: webhooks, recovery holds, customer profiles,
and deployment-wide admin actions (scam phrases, warning experiments, models, cache, drift)."""
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def bank_admin(tenant):
    r = client.post("/v1/admin/api-keys/", params={"name": f"adm-{tenant}", "scopes": "admin,score,read,write",
                                                   "tenant_id": tenant},
                    headers=MASTER)
    assert r.status_code == 201, r.text
    return {"X-Sentinel-Key": r.json()["key"]}


@pytest.fixture()
def banks():
    a, b = f"BA{uuid.uuid4().hex[:6]}", f"BB{uuid.uuid4().hex[:6]}"
    return (a, bank_admin(a)), (b, bank_admin(b))


def test_a_banks_webhook_is_its_own_and_gets_only_its_events(banks):
    from app.tenancy import reset_current_tenant, set_current_tenant
    from app.webhooks import Webhook, WebhookDelivery, webhook_service

    (a, key_a), (b, key_b) = banks
    hook = client.post("/v1/admin/webhooks", headers=key_a,
                       json={"name": "a-hook", "url": "https://hooks.example.com/a", "events": ["risk.alert"]})
    assert hook.status_code == 201
    hook_id = hook.json()["id"]
    with Session(engine) as s:
        assert s.get(Webhook, hook_id).tenant_id == a
    assert "a-hook" not in client.get("/v1/admin/webhooks", headers=key_b).text
    assert client.delete(f"/v1/admin/webhooks/{hook_id}", headers=key_b).status_code == 404

    def deliveries():
        with Session(engine) as s:
            return len(s.exec(select(WebhookDelivery).where(WebhookDelivery.webhook_id == hook_id)).all())

    before = deliveries()
    token = set_current_tenant(b)            # the cache may be loaded during another bank's request
    try:
        webhook_service.invalidate()
        webhook_service.dispatch("sentinel.risk.alert", {"tenant_id": b, "transaction_id": "TB"})
        assert deliveries() == before, "bank B's event reached bank A's webhook"
        webhook_service.dispatch("sentinel.risk.alert", {"tenant_id": a, "transaction_id": "TA"})
        assert deliveries() == before + 1, "bank A's event did not reach bank A's webhook"
    finally:
        reset_current_tenant(token)
        client.delete(f"/v1/admin/webhooks/{hook_id}", headers=key_a)


def test_another_bank_cannot_see_or_close_a_recovery_hold(banks):
    from app.funds_tracer import RecoveryHold

    (a, key_a), (_, key_b) = banks
    with Session(engine) as s:
        hold = RecoveryHold(account_id=f"ACC{uuid.uuid4().hex[:6]}", amount=1000, origin_transaction_id="T1",
                            expires_at=(datetime.now(timezone.utc) + timedelta(days=5)).isoformat(), tenant_id=a)
        s.add(hold)
        s.commit()
        s.refresh(hold)
    assert f'"id":{hold.id}' not in client.get("/v1/admin/recovery-holds", headers=key_b).text.replace(" ", "")
    assert client.post(f"/v1/admin/recovery-holds/{hold.id}/close", params={"outcome": "RELEASED"},
                       headers=key_b).status_code == 404
    assert f'"id":{hold.id}' in client.get("/v1/admin/recovery-holds", headers=key_a).text.replace(" ", "")


def test_holds_placed_by_a_recall_belong_to_the_bank_that_owns_the_payment():
    from app.funds_tracer import RecoveryHold, funds_tracer
    from app.models import Transaction

    tenant, origin = f"BR{uuid.uuid4().hex[:6]}", f"ORIG{uuid.uuid4().hex[:8]}"
    with Session(engine) as s:
        s.add(Transaction(transaction_id=origin, sender_id="V", receiver_id="M", amount=500, base_amount=500,
                          currency="NGN", channel="mobile", timestamp=datetime.now(timezone.utc), tenant_id=tenant))
        s.commit()
    placed = funds_tracer.hold_traced_amounts({"origin_transaction_id": origin, "layering_paths": [],
                                               "still_held": [{"account": f"MULE{uuid.uuid4().hex[:6]}",
                                                               "retained": 300, "hop": 1}]},
                                              case_reference="recall:test")
    assert placed
    with Session(engine) as s:
        assert s.get(RecoveryHold, placed[0]["id"]).tenant_id == tenant


def test_customer_profiles_stay_with_their_bank(banks):
    (_, key_a), (_, key_b) = banks
    account = f"CP{uuid.uuid4().hex[:6]}"
    assert client.put("/v1/admin/customer-profiles", headers=key_a, json=[
        {"account": account, "account_type": "personal", "holder": {"first_name": "Ada", "last_name": "A"}}
    ]).status_code == 200
    assert client.get(f"/v1/admin/customer-profiles/{account}", headers=key_a).status_code == 200
    assert client.get(f"/v1/admin/customer-profiles/{account}", headers=key_b).status_code == 404
    assert client.delete(f"/v1/admin/customer-profiles/{account}", headers=key_b).status_code == 404


@pytest.mark.parametrize("method,path,body", [
    ("post", "/v1/admin/scam-intel/phrases", {"phrase": "probe phrase xyz", "family": "ADVANCE_FEE", "language": "en"}),
    ("post", "/v1/admin/warnings/experiments", {"name": "probe", "warning_code": "UNUSUAL_PAYMENT",
                                                "variants": [{"name": "A"}, {"name": "B", "title": "x"}]}),
    ("post", "/v1/admin/model-artifacts/1/approve", None),
    ("post", "/v1/admin/model-artifacts/1/deploy", None),
    ("post", "/v1/admin/cache/flush-scores", None),
    ("post", "/v1/admin/drift/reset-window", None),
])
def test_deployment_wide_changes_need_a_platform_credential(banks, method, path, body):
    (_, key_a), _ = banks
    r = getattr(client, method)(path, headers=key_a, **({"json": body} if body else {}))
    assert r.status_code == 403, (path, r.status_code, r.text[:120])


def test_banks_can_still_report_scams_and_see_candidates(banks):
    (_, key_a), _ = banks
    assert client.post("/v1/admin/scam-intel/reports", headers=key_a,
                       json={"reports": ["they asked me to pay an unlock fee"], "language": "en"}).status_code == 201
    assert client.get("/v1/admin/scam-intel/emerging", headers=key_a).status_code == 200


def test_a_banks_scored_alert_reaches_its_own_webhook_only(banks):
    """End to end: the scoring event must carry the bank, or a bank's webhook never fires."""
    from app.webhooks import WebhookDelivery

    (a, key_a), (b, key_b) = banks
    hook_a = client.post("/v1/admin/webhooks", headers=key_a, json={
        "name": "a", "url": "https://hooks.example.com/a", "events": ["risk.alert"]}).json()["id"]
    hook_b = client.post("/v1/admin/webhooks", headers=key_b, json={
        "name": "b", "url": "https://hooks.example.com/b", "events": ["risk.alert"]}).json()["id"]
    from app.webhooks import webhook_service
    webhook_service.invalidate()
    try:
        r = client.post("/v1/score", headers=key_a, json={
            "transaction_id": f"TXA{uuid.uuid4().hex[:8]}", "sender_id": f"SA{uuid.uuid4().hex[:6]}",
            "receiver_id": f"RA{uuid.uuid4().hex[:6]}", "amount": 9_500_000, "channel": "MOBILE",
            "description": "urgent: pay the unlock fee for your loan", "location": "Lagos",
            "timestamp": "2026-01-01T10:00:00Z"})
        assert r.status_code == 200, r.text
        assert r.json()["risk_score"] > 20
        with Session(engine) as s:
            got = {d.webhook_id for d in s.exec(select(WebhookDelivery).where(
                WebhookDelivery.webhook_id.in_([hook_a, hook_b]))).all()}
        assert got == {hook_a}, got
    finally:
        client.delete(f"/v1/admin/webhooks/{hook_a}", headers=key_a)
        client.delete(f"/v1/admin/webhooks/{hook_b}", headers=key_b)


def test_live_feeds_carry_only_the_banks_own_events(banks):
    """The analyst console feed and per-account alert sockets filter by the subscriber's bank."""
    import base64

    (a, key_a), (b, key_b) = banks
    proto = lambda key: ["sentinel.v1", "key." + base64.urlsafe_b64encode(key.encode()).decode().rstrip("=")]
    payment = {"transaction_id": f"TXW{uuid.uuid4().hex[:8]}", "sender_id": f"SW{uuid.uuid4().hex[:6]}",
               "receiver_id": f"RW{uuid.uuid4().hex[:6]}", "amount": 12_000, "channel": "MOBILE",
               "location": "Lagos", "timestamp": "2026-01-01T10:00:00Z"}
    with client.websocket_connect("/ws/dashboard", subprotocols=proto(key_b["X-Sentinel-Key"])) as feed_b, \
            client.websocket_connect("/ws/dashboard", subprotocols=proto(key_a["X-Sentinel-Key"])) as feed_a:
        assert feed_a.accepted_subprotocol == "sentinel.v1"
        assert client.post("/v1/score", headers=key_a, json=payment).status_code == 200
        event = feed_a.receive_json()
        assert event["type"] == "TRANSACTION_SCORED" and event["transaction_id"] == payment["transaction_id"]
        feed_b.send_text("ping")                      # B's next message must be the pong, not A's payment
        assert feed_b.receive_text() == "pong"


def test_socket_refuses_a_bad_key_in_the_subprotocol():
    import base64

    from starlette.websockets import WebSocketDisconnect

    bad = ["sentinel.v1", "key." + base64.urlsafe_b64encode(b"nope").decode().rstrip("=")]
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/dashboard", subprotocols=bad) as ws:
            ws.receive_text()
