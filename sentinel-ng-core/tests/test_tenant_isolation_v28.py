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
    r = client.post("/v1/admin/api-keys/", params={"name": f"adm-{tenant}", "scopes": "admin", "tenant_id": tenant},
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
