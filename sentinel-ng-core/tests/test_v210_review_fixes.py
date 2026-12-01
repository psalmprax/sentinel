"""Fixes from the review of 2.10.0 before release: each test reproduces one finding."""
import asyncio
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlmodel import Session

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def _id(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:10]}"


def _key(tenant=None, scopes="score,read,write"):
    params = {"name": _id("k"), "scopes": scopes}
    if tenant:
        params["tenant_id"] = tenant
    r = client.post("/v1/admin/api-keys/", params=params, headers=MASTER)
    assert r.status_code == 201, r.text
    return {"X-Sentinel-Key": r.json()["key"]}


def _now(minutes=0):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat()


def test_the_standalone_worker_installs_the_bank_filters():
    out = subprocess.run([sys.executable, "-c", "import app.worker; from app import tenancy; print(tenancy._installed)"],
                         capture_output=True, text=True, cwd=os.path.dirname(os.path.dirname(__file__)), timeout=120)
    assert out.stdout.strip().splitlines()[-1] == "True", out.stderr[-500:]


def test_threads_started_for_agents_keep_the_bank():
    from app.tenancy import current_tenant, in_thread, reset_current_tenant, set_current_tenant

    token = set_current_tenant("BANK-A")
    try:
        assert asyncio.run(_in_thread_of(in_thread, current_tenant)) == "BANK-A"
    finally:
        reset_current_tenant(token)


async def _in_thread_of(in_thread, fn):
    return await in_thread(fn)


def test_a_failed_refresh_keeps_the_fatf_lists_last_read(monkeypatch):
    from app import high_risk_jurisdictions as hrj

    hrj._cache.update(at=0.0, values={"fatf_call_for_action": "KP,GB", "fatf_lists_as_of": "2027-02-20"})
    import app.database as database

    class Broken:
        def connect(self, *a, **k):
            raise RuntimeError("database down")

    monkeypatch.setattr(database, "engine", Broken())
    try:
        assert "GB" in hrj.call_for_action()
    finally:
        hrj.invalidate()


def _insider_case(tenant):
    admin = _key(tenant, scopes="admin,score,read,write")
    staff = _id("STF")
    client.put(f"/v1/staff/{staff}/profile", json={"watchlisted": True}, headers=admin)
    return admin, staff, client.post(f"/v1/insider-score/{staff}/case", headers=admin).json()["case_id"]


def test_insider_cases_are_for_admins_only():
    tenant = _id("BK")
    admin, staff, case_id = _insider_case(tenant)
    reader = _key(tenant, scopes="read,write")
    assert client.get(f"/v1/cases/{case_id}", headers=admin).json()["restricted"] is True
    assert client.get(f"/v1/cases/{case_id}", headers=reader).status_code == 404
    assert client.patch(f"/v1/cases/{case_id}", params={"priority": "low"}, headers=reader).status_code == 404
    assert client.post(f"/v1/cases/{case_id}/comments", json={"author": "x", "content": "y"},
                       headers=reader).status_code == 404
    assert case_id not in {c["case_id"] for c in client.get("/v1/cases/", headers=reader).json()}
    assert case_id in {c["case_id"] for c in client.get("/v1/cases/", headers=admin).json()}


def test_a_pending_insider_case_is_still_the_open_one():
    tenant = _id("BK")
    admin, staff, case_id = _insider_case(tenant)
    assert client.patch(f"/v1/cases/{case_id}", params={"status": "pending"}, headers=admin).status_code == 200
    again = client.post(f"/v1/insider-score/{staff}/case", headers=admin).json()
    assert again["case_id"] == case_id and again["created"] is False


def test_each_check_keeps_its_own_decision_and_the_reasons_given():
    from app.models import AccountProfile, AccountStatus

    tenant = _id("BK")
    key = _key(tenant)
    acct = _id("ACC")
    with Session(engine) as s:
        s.add(AccountProfile(account_id=acct, status=AccountStatus.FROZEN, tenant_id=tenant))
        s.commit()
    out = client.post("/v1/authorize", headers=key, json={"account_id": acct, "action": "login", "device_id": "D1"}).json()
    assert out["decision"] == "DENY"
    client.post("/v1/auth/session-check", headers=key, json={"account_id": acct, "device_id": "D2"})
    events = client.get("/v1/access-events", headers=key, params={"account_id": acct}).json()["events"]
    assert [e["device_id"] for e in events] == ["D2", "D1"]
    assert events[1]["decision"] == "DENY" and "ACCOUNT_FROZEN" in events[1]["flags"]


def test_a_rare_heavy_verdict_is_not_crowded_out():
    from app import media_verification

    acct = _id("ACC")
    with Session(engine) as s:
        for _ in range(25):
            media_verification.record(s, "liveness", False, account_id=acct, provider="test")
        media_verification.record(s, "video_deepfake", False, account_id=acct, provider="test", risk=90.0)
        codes = {c for c, _ in media_verification.recent_failures(s, acct)}
    assert codes == {"LIVENESS_FAILED", "DEEPFAKE_MEDIA_DETECTED"}


def test_an_inflow_checks_the_receiving_customer():
    from app import media_verification

    customer, outsider = _id("OWN"), _id("EXT")
    with Session(engine) as s:
        media_verification.record(s, "liveness", False, account_id=customer, provider="test")
    inflow = client.post("/v1/score", headers=MASTER, json={
        "transaction_id": _id("IN"), "sender_id": outsider, "receiver_id": customer, "amount": 2000,
        "channel": "MOBILE", "timestamp": _now(), "direction": "inflow"}).json()
    assert "LIVENESS_FAILED" in {r["code"] for r in inflow["reason_codes"]}


def test_a_malformed_attestation_is_not_recorded_as_a_failed_face():
    from sqlmodel import select

    from app.media_verification import MediaVerification

    acct = _id("ACC")
    ch = client.post("/v1/identity/liveness/challenge", params={"account_id": acct}, headers=MASTER).json()
    r = client.post("/v1/identity/liveness/verify", params={"challenge_id": ch["challenge_id"], "payload": "not json"},
                    headers=MASTER)
    assert r.status_code == 403
    with Session(engine) as s:
        assert not s.exec(select(MediaVerification).where(MediaVerification.account_id == acct)).all()


def test_only_stored_live_decisions_are_counted():
    from app import ops_metrics

    before = sum(ops_metrics._decisions.values())
    client.post("/v1/score", headers=MASTER, json={"transaction_id": _id("CNT"), "sender_id": _id("S"),
                                                     "receiver_id": _id("R"), "amount": 1000, "channel": "WEB",
                                                     "timestamp": _now()})
    assert sum(ops_metrics._decisions.values()) == before + 1
    from app.decisioning import DecisionEngine  # a what-if through the engine is not a live payment
    assert "count_decision" not in open(DecisionEngine.__module__.replace(".", "/") + ".py").read()


def test_links_still_match_across_a_pepper_rotation(monkeypatch):
    from app.entity_resolution import EntityResolutionService

    svc = EntityResolutionService(engine)
    tenant_free_a, b = _id("OLD"), _id("NEW")
    phone = f"+23480{uuid.uuid4().int % 10**8:08d}"
    monkeypatch.setenv("ENTITY_LINK_PEPPER", "pepper-one-" + "x" * 24)
    svc.link_identifiers([{"account_id": tenant_free_a, "identifier_type": "PHONE", "value": phone}])
    monkeypatch.setenv("ENTITY_LINK_PEPPER", "pepper-two-" + "y" * 24)
    monkeypatch.setenv("ENTITY_LINK_PEPPER_PREVIOUS", "pepper-one-" + "x" * 24)
    svc.link_identifiers([{"account_id": b, "identifier_type": "PHONE", "value": phone}])
    assert tenant_free_a in svc.get_cluster(b)["linked_accounts"]
    svc.link_identifiers([{"account_id": tenant_free_a, "identifier_type": "PHONE", "value": phone}])
    assert b in svc.get_cluster(tenant_free_a)["linked_accounts"]


def test_rotation_counts_people_not_hashes(monkeypatch):
    from app import onboarding_intel as oi

    old, new = "old-key-" + "a" * 32, "new-key-" + "b" * 32
    device = _id("DEV")
    with Session(engine) as s:
        monkeypatch.setenv("ONBOARDING_HASH_KEY", old)
        oi.record(s, "NG_BVN", "22200000001", None, device, None, 0.0, [])      # person X, old key only
        monkeypatch.setenv("ONBOARDING_HASH_KEY", new)
        monkeypatch.setenv("ONBOARDING_HASH_KEY_PREVIOUS", old)
        oi.record(s, "NG_BVN", "22200000001", None, device, None, 0.0, [])      # X again, during the rotation
        _, flags = oi.assess(s, "NG_BVN", "22200000099", None, device)
        assert "DEVICE_SHARED_IDENTITIES" not in flags, "one person under two keys counted twice"
        oi.record(s, "NG_BVN", "22200000002", None, device, None, 0.0, [])      # person Y, new key
        _, flags = oi.assess(s, "NG_BVN", "22200000099", None, device)
        assert "DEVICE_SHARED_IDENTITIES" in flags, "two people across a rotation counted as one"


def test_case_counts_leave_out_restricted_cases():
    tenant = _id("BK")
    admin, _, _ = _insider_case(tenant)
    reader = _key(tenant, scopes="read,write")
    assert client.get("/v1/cases/stats/summary", headers=admin).json()["total"] >= 1
    assert client.get("/v1/cases/stats/summary", headers=reader).json()["total"] == 0


def test_an_alert_with_no_bank_is_not_investigated_when_several_banks_share_the_platform(monkeypatch):
    import json as _json

    from app import worker

    _key(_id("BK"))   # a bank key: a multi-bank deployment
    worker._banks_cache["at"] = 0.0
    ran = []

    async def handle(msg):
        ran.append(msg)

    monkeypatch.setattr(worker, "_handle_risk_alert", handle)

    class Msg:
        data = _json.dumps({"payload": {"transaction_id": _id("EDGE-ONLY"), "risk_score": 90}}).encode()
        subject = "sentinel.risk.alert"

    asyncio.run(worker.process_risk_alert(Msg()))
    assert ran == []
    Msg.data = _json.dumps({"payload": {"transaction_id": _id("EDGE-ONLY"), "risk_score": 90,
                                        "tenant_id": "BANK-A"}}).encode()
    asyncio.run(worker.process_risk_alert(Msg()))
    assert len(ran) == 1


def test_platform_leads_score_each_bank_on_its_own():
    a, b = _id("BA"), _id("BB")
    admin_a, admin_b = _key(a, scopes="admin,read,write"), _key(b, scopes="admin,read,write")
    staff = _id("SAME")      # the same staff id at two banks: different people
    client.put(f"/v1/staff/{staff}/profile", json={"watchlisted": True}, headers=admin_a)
    client.put(f"/v1/staff/{staff}/profile", json={"watchlisted": False}, headers=admin_b)
    leads = [x for x in client.get("/v1/insider-leads", headers=MASTER).json()["leads"] if x["staff_id"] == staff]
    assert [x.get("tenant_id") for x in leads] == [a]


def test_a_low_confidence_face_is_a_verdict_an_unfinished_session_is_not():
    from app.main import liveness_negative_verdicts

    assert "LIVENESS_CONFIDENCE_TOO_LOW" in liveness_negative_verdicts
    assert not {"LIVENESS_FAILED", "LIVENESS_NOT_COMPLETE", "INVALID_ATTESTATION_PAYLOAD"} & liveness_negative_verdicts


def test_retention_clears_links_not_seen_for_two_years():
    from app.compliance import run_retention
    from app.entity_resolution import EntityLink

    stale = (datetime.now(timezone.utc) - timedelta(days=800)).isoformat()
    acct = _id("ACC")
    with Session(engine) as s:
        s.add(EntityLink(account_id=acct, identifier_type="PHONE", identifier_value=_id("h"), last_seen=stale))
        s.commit()
        assert run_retention(s, dry_run=True)["entity_links"] >= 1
