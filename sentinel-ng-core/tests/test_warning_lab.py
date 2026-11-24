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


LANGUAGES = ["pcm", "yo", "ha", "ig", "fr", "pt", "es", "sw", "ar", "hi"]
UCS2_LANGUAGES = {"ar", "hi"}            # scripts GSM-7 cannot carry


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_language_covers_every_warning_and_fits_sms_and_ussd(language):
    from app.session_intel import DEFAULT_WARNINGS, USSD_OPTIONS, _language_file, ussd_text
    from app.sms_text import encoding, length

    data = json.loads((WARNINGS / f"{language}.json").read_text(encoding="utf-8"))
    assert data["status"] in ("draft", "reviewed") and data["language"] == language
    assert {t["code"] for t in data["templates"]} == {t["code"] for t in DEFAULT_WARNINGS}
    for tpl in _language_file(str(WARNINGS / f"{language}.json")):
        assert tpl["language"] == language
        sms = tpl["sms"]
        if language in UCS2_LANGUAGES:
            assert encoding(sms) == "UCS-2" and length(sms) <= 70, (tpl["code"], sms)
        else:
            assert len(sms) <= 160 and set(sms) <= GSM7, (tpl["code"], sms)     # one GSM-7 SMS, no UCS-2
        screen = ussd_text(tpl)
        assert length(screen) <= (80 if language in UCS2_LANGUAGES else 182)
        cancel, go_on = USSD_OPTIONS[language]
        assert screen == f"{sms}\n1 {cancel}\n2 {go_on}", "USSD text was cut: shorten the SMS"


def test_gsm_folding_and_lengths():
    from app.sms_text import encoding, fits_sms, fold_to_gsm, length

    assert fold_to_gsm("Ça coûte être reçu ação «sécurisé» niño") == 'Ça coute etre recu acao "sécurisé" niño'
    assert encoding("é ñ ü à") == "GSM-7" and encoding("ç") == "UCS-2" and encoding("مرحبا") == "UCS-2"
    assert length("a€") == 3                                    # extension characters take two places
    assert fits_sms("x" * 160) and not fits_sms("x" * 161)
    assert fits_sms("ب" * 70) and not fits_sms("ب" * 71)


def test_arabic_is_flagged_right_to_left():
    from app.session_intel import customer_warning

    w = customer_warning([{"code": "PAYEE_NAME_MISMATCH", "points": 30}], "CHALLENGE", language="ar")
    assert w and w["language"] == "ar" and w["direction"] == "rtl" and w["sms_encoding"] == "UCS-2"
    w = customer_warning([{"code": "PAYEE_NAME_MISMATCH", "points": 30}], "CHALLENGE", language="fr")
    assert w and w["direction"] == "ltr" and w["sms_encoding"] == "GSM-7"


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


def test_reports_are_mined_in_their_own_language():
    from app.warning_lab import _phrases

    fr = _phrases("Il m'a dit de payer les frais de déblocage du prêt", language="fr")
    assert "frais de deblocage" in fr and not any(p.startswith("de ") or p.endswith(" de") for p in fr)
    hi = _phrases("उसने कहा लोन मंज़ूरी शुल्क जमा करो", language="hi")
    assert "मंज़ूरी शुल्क" in hi and "उसने कहा" in hi                  # vowel signs kept, not stripped
    th = _phrases("โอนเงินค่าธรรมเนียมปลดล็อกบัญชี", language="th")    # Thai: no spaces between words
    assert "ปลดล็อก" in th and "บัญชี" in th


def test_emerging_phrases_by_language_and_unspaced_scripts_match():
    tag = uuid.uuid4().hex[:6]
    fr = [f"On m'a demandé de payer la caution d'activation {tag}{i} pour recevoir le prêt" for i in range(3)]
    th = ["ต้องโอนค่าปลดล็อกบัญชีก่อน", "กรุณาโอนค่าปลดล็อกบัญชีด่วน", "โอนค่าปลดล็อกบัญชีวันนี้"]
    for texts, lang in ((fr, "fr"), (th, "th")):
        assert client.post("/v1/admin/scam-intel/reports", headers=MASTER,
                           json={"reports": texts, "language": lang}).status_code == 201
    got = client.get("/v1/admin/scam-intel/emerging", params={"min_reports": 3, "language": "fr", "days": 1},
                     headers=MASTER).json()
    assert got["language"] == "fr" and all(c["language"] == "fr" for c in got["candidates"])
    assert any("caution d activation" in c["phrase"] for c in got["candidates"]), got["candidates"][:5]
    th_cands = client.get("/v1/admin/scam-intel/emerging", params={"min_reports": 3, "language": "th", "days": 1},
                          headers=MASTER).json()["candidates"]
    assert any("ปลดล็อก" in c["phrase"] for c in th_cands), th_cands[:5]
    approved = client.post("/v1/admin/scam-intel/phrases", headers=MASTER,
                           json={"phrase": "ค่าปลดล็อกบัญชี", "family": "ADVANCE_FEE", "language": "th"})
    assert approved.status_code == 201
    try:
        from app.typologies import narration_signals
        from app.warning_lab import refresh_lexicon

        refresh_lexicon()
        assert any(f == "ADVANCE_FEE" for f, _ in narration_signals("กรุณาโอนค่าปลดล็อกบัญชีให้หน่อย"))
    finally:
        client.delete(f"/v1/admin/scam-intel/phrases/{approved.json()['id']}", headers=MASTER)
