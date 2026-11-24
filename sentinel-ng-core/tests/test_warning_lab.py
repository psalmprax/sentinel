"""Local-language warnings, SMS/USSD forms, wording experiments and scam intelligence."""
import json
import os
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
WARNINGS = Path(__file__).resolve().parents[1] / "warnings"
GSM7 = set("@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞÆæßÉ !\"#¤%&'()*+,-./0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§"
           "¿abcdefghijklmnopqrstuvwxyzäöñüà")


@pytest.mark.parametrize("language", ["pcm", "yo", "ha", "ig"])
def test_every_language_covers_every_warning_and_fits_sms_and_ussd(language):
    from app.session_intel import DEFAULT_WARNINGS, _language_file, ussd_text

    data = json.loads((WARNINGS / f"{language}.json").read_text(encoding="utf-8"))
    assert data["status"] in ("draft", "reviewed") and data["language"] == language
    assert {t["code"] for t in data["templates"]} == {t["code"] for t in DEFAULT_WARNINGS}
    for tpl in _language_file(str(WARNINGS / f"{language}.json")):
        assert tpl["language"] == language
        assert len(tpl["sms"]) <= 160 and set(tpl["sms"]) <= GSM7, (tpl["code"], tpl["sms"])   # one GSM-7 SMS
        assert len(ussd_text(tpl)) <= 182


def test_english_sms_fit_too():
    from app.session_intel import DEFAULT_WARNINGS

    assert all(len(t["sms"]) <= 160 and set(t["sms"]) <= GSM7 for t in DEFAULT_WARNINGS)


def test_drafts_are_refused_in_production(monkeypatch):
    from app.session_intel import _templates

    assert _templates("yo")[0]["language"] == "yo"
    monkeypatch.setenv("ENV", "production")
    assert _templates("yo")[0].get("language", "en") == "en"          # unreviewed: English instead
    monkeypatch.setenv("WARNING_ALLOW_DRAFTS", "true")
    assert _templates("yo")[0]["language"] == "yo"


def _warned_payment(sender, language="pcm"):
    r = client.post("/v1/score", headers=MASTER, json={
        "transaction_id": f"W{uuid.uuid4().hex[:10]}", "sender_id": sender, "receiver_id": f"R{uuid.uuid4().hex[:6]}",
        "amount": 20_000.0, "currency": "NGN", "channel": "MOBILE", "timestamp": "2026-11-23T10:00:00Z",
        "payee_name_verdict": "NO_MATCH", "description": "school fees"})
    assert r.status_code == 200, r.text
    return r.json()


def test_customer_sees_their_language_with_sms_and_ussd():
    sender = f"PCM{uuid.uuid4().hex[:6]}"
    assert client.put(f"/v1/channel/customers/{sender}/payment-settings", headers=MASTER,
                      json={"language": "pcm"}).status_code == 200
    warning = _warned_payment(sender)["customer_warning"]
    assert warning["code"] == "NAME_MISMATCH" and warning["language"] == "pcm"
    assert "di name" in warning["message"].lower() and warning["sms"] and warning["ussd"].endswith("2 Continue")


def test_wording_experiment_assigns_stably_and_measures_cancellations():
    exp = client.post("/v1/admin/warnings/experiments", headers=MASTER, json={
        "name": "Name mismatch: plain vs direct", "warning_code": "NAME_MISMATCH",
        "variants": [{"name": "control"},
                     {"name": "direct", "title": "Stop: this may be a scam",
                      "sms": "Bank alert: STOP. The name on this account is not the one you typed. Scammers do this."}]})
    assert exp.status_code == 201, exp.text
    exp_id = exp.json()["id"]
    assert client.post("/v1/admin/warnings/experiments", headers=MASTER, json={
        "name": "clash", "warning_code": "NAME_MISMATCH", "variants": [{"name": "a"}, {"name": "b"}]}).status_code == 409
    try:
        seen = {}
        for i in range(40):
            sender = f"EXP{i}{uuid.uuid4().hex[:4]}"
            body = _warned_payment(sender)
            variant = body["customer_warning"]["variant"]
            assert variant == _warned_payment(sender)["customer_warning"]["variant"]     # same customer, same text
            if variant.endswith(":direct"):
                assert body["customer_warning"]["title"] == "Stop: this may be a scam"
            response = "cancelled" if variant.endswith(":direct") else ("cancelled" if i % 3 == 0 else "proceeded")
            assert client.post("/v1/session/warning-response", headers=MASTER, json={
                "transaction_id": body["transaction_id"], "response": response}).status_code == 200
            seen[variant] = seen.get(variant, 0) + 1
        assert len(seen) == 2
        res = client.get(f"/v1/admin/warnings/experiments/{exp_id}/results", headers=MASTER).json()
        by = {v["variant"]: v for v in res["variants"]}
        assert by["direct"]["cancel_rate"] == 1.0 and by["control"]["cancel_rate"] < 1.0
        assert by["direct"]["p_value_cancel_rate_vs_control"] is not None
    finally:
        client.post(f"/v1/admin/warnings/experiments/{exp_id}/stop", headers=MASTER)


def test_scam_intel_finds_new_phrases_and_approved_ones_score():
    reports = [f"He said I should pay the {fee} so my loan from the cbn palliative grant can be released"
               for fee in ("processing fee", "approval fee", "charges", "fee")]
    assert client.post("/v1/admin/scam-intel/reports", headers=MASTER, json={"reports": reports}).status_code == 201
    cands = client.get("/v1/admin/scam-intel/emerging", params={"min_reports": 3}, headers=MASTER).json()["candidates"]
    phrases = {c["phrase"] for c in cands}
    assert any("palliative grant" in p for p in phrases), phrases
    approved = client.post("/v1/admin/scam-intel/phrases", headers=MASTER,
                           json={"phrase": "palliative grant", "family": "ADVANCE_FEE"})
    assert approved.status_code == 201
    r = client.post("/v1/score", headers=MASTER, json={
        "transaction_id": f"G{uuid.uuid4().hex[:10]}", "sender_id": "S", "receiver_id": "R", "amount": 15_000.0,
        "currency": "NGN", "channel": "MOBILE", "timestamp": "2026-11-23T10:00:00Z",
        "description": "Palliative grant release"}).json()
    assert any(rc["code"] == "SCAM_NARRATIVE" and "palliative grant" in rc["description"] for rc in r["reason_codes"])
    client.delete(f"/v1/admin/scam-intel/phrases/{approved.json()['id']}", headers=MASTER)
