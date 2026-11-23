"""Global platform: currency conversion, country packs, sanctions screening, scam typologies and
the detectors behind them, and the goAML / FinCEN / UK reporting formats."""
import io
import json
import os
import re
import uuid
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.database import engine
from app.main import app

client = TestClient(app)
MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}


def uid(prefix="X"):
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def score(**overrides):
    body = {"transaction_id": uid("TXN"), "sender_id": uid("CUST"), "receiver_id": uid("PAYEE"),
            "amount": 15_000.0, "channel": "MOBILE", "location": "Lagos", "timestamp": "2026-01-01T10:00:00Z"}
    body.update(overrides)
    r = client.post("/v1/score", json=body, headers=MASTER)
    assert r.status_code == 200, r.text
    return r.json()


def codes(result):
    return {r["code"] for r in result["reason_codes"]}


@pytest.fixture
def pack():
    """Switch the active jurisdiction pack for one test and restore it afterwards."""
    from app import jurisdictions

    previous = jurisdictions.get_jurisdiction()

    def use(code):
        jurisdictions.use_pack(jurisdictions.load_pack(code))
        return jurisdictions.get_jurisdiction()
    yield use
    jurisdictions.use_pack(previous)


# ───────────────────────────── currency ─────────────────────────────

class TestCurrency:
    def test_rates_validated(self):
        assert client.put("/v1/admin/fx/rates", json={"base": "USD", "rates": {"EUR": -1}},
                          headers=MASTER).status_code == 422
        assert client.put("/v1/admin/fx/rates", json={"base": "usd", "rates": {"E1R": 1}},
                          headers=MASTER).status_code == 422

    def test_foreign_payment_without_a_rate_goes_to_review(self):
        result = score(currency="ZAR", amount=50.0)
        assert "FX_RATE_UNAVAILABLE" in codes(result)
        assert result["recommended_action"] != "APPROVE"

    def test_foreign_amounts_are_scored_in_the_reporting_currency(self):
        r = client.put("/v1/admin/fx/rates", json={"base": "USD", "rates": {"NGN": 1500, "EUR": 0.9, "GBP": 0.8},
                                                   "source": "test"}, headers=MASTER)
        assert r.status_code == 200, r.text
        # EUR 9,000 is NGN 15m: far above the NGN 1m high-value threshold. Unconverted it looked like NGN 9,000.
        result = score(currency="EUR", amount=9_000.0)
        assert "HIGH_VALUE_TRANSACTION" in codes(result)
        from app.models import Transaction

        with Session(engine) as s:
            stored = s.get(Transaction, result["transaction_id"])
            assert stored.amount == 9_000.0 and stored.currency == "EUR"
            assert stored.base_currency == "NGN" and abs(stored.base_amount - 15_000_000) < 1
        conv = client.get("/v1/fx/convert", params={"amount": 100, "currency": "GBP", "to": "EUR"}, headers=MASTER)
        assert conv.status_code == 200 and abs(conv.json()["amount"] - 112.5) < 1e-6

    def test_currency_code_is_validated(self):
        body = {"transaction_id": uid("TXN"), "sender_id": "A", "receiver_id": "B", "amount": 1, "channel": "WEB",
                "timestamp": "2026-01-01T10:00:00Z", "currency": "EURO1"}
        assert client.post("/v1/score", json=body, headers=MASTER).status_code == 422


# ───────────────────────────── packs ─────────────────────────────

class TestPacks:
    @pytest.mark.parametrize("code,currency,lists", [("eu", "EUR", ("EU", "UN")), ("uk", "GBP", ("UK", "UN")),
                                                     ("us", "USD", ("OFAC", "UN")), ("ng", "NGN", ("UN",))])
    def test_each_pack_has_its_currency_lists_and_thresholds(self, pack, code, currency, lists):
        from app.rules_engine import defaults

        p = pack(code)
        assert p.default_currency == currency and set(lists) <= set(p.sanctions_lists)
        rules = defaults()
        if code == "ng":
            assert rules["high_amount_threshold"] == 1_000_000 and rules["cbn_ip_controls_enabled"] is True
        else:
            assert rules["high_amount_threshold"] == 10_000 and rules["cbn_ip_controls_enabled"] is False
        assert rules["medium_amount_threshold"] <= rules["high_amount_threshold"]
        info = client.get("/v1/jurisdiction", headers=MASTER).json()
        assert info["reporting_currency"] == currency and {"ng", "eu", "uk", "us", "intl"} <= set(info["available_packs"])

    def test_intl_pack_is_configured_by_environment(self, pack, monkeypatch):
        monkeypatch.setenv("SENTINEL_REPORTING_CURRENCY", "KES")
        monkeypatch.setenv("SENTINEL_HOME_COUNTRIES", "KE")
        monkeypatch.setenv("SENTINEL_AMOUNT_SCALE", "130")
        p = pack("intl")
        assert p.default_currency == "KES" and p.countries == ("KE",)
        assert p.rule_defaults["high_amount_threshold"] == 1_300_000

    def test_iban_check_digits(self):
        from app.jurisdictions.generic import iban_valid

        assert iban_valid("DE89 3704 0044 0532 0130 00") and iban_valid("GB82WEST12345698765432")
        assert not iban_valid("DE89370400440532013001") and not iban_valid("hello")

    def test_vop_refuses_a_bad_iban_and_says_unavailable_without_a_provider(self, pack, monkeypatch):
        import asyncio

        monkeypatch.delenv("EU_VOP_NAME_CHECK_URL", raising=False)
        p = pack("eu")
        bad = asyncio.run(p.name_inquiry.confirm_name("DE89370400440532013001", expected_name="Anna Schmidt"))
        assert bad.error == "INVALID_IBAN" and bad.exists is False
        unconfigured = asyncio.run(p.name_inquiry.confirm_name("DE89370400440532013000", expected_name="Anna"))
        assert unconfigured.available is False

    def test_vop_provider_verdict(self, pack, monkeypatch):
        import asyncio

        from app.jurisdictions import generic

        class Resp:
            def raise_for_status(self):
                pass

            def json(self):
                return {"result": "CLOSE_MATCH", "account_name": "Anna Maria Schmidt"}

        class Client:
            async def request(self, *a, **k):
                assert k["json_body"]["account"] == "DE89370400440532013000"
                return Resp()
        monkeypatch.setenv("EU_VOP_NAME_CHECK_URL", "https://vop.example/check")
        monkeypatch.setattr(generic, "_client", lambda *a: Client())
        p = pack("eu")
        result = asyncio.run(p.name_inquiry.confirm_name("DE89370400440532013000", expected_name="Ana Schmidt"))
        assert result.available and result.match["verdict"] == "CLOSE_MATCH"
        assert result.account_name == "Anna Maria Schmidt" and result.matched is False


# ───────────────────────────── sanctions ─────────────────────────────

OFAC_SDN = '''36,"AL-HARAMAIN ISLAMIC FOUNDATION","-0- ","SDGT","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- "
2674,"PETROV, Ivan Sergeyevich","individual","RUSSIA-EO14024","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","-0- ","DOB 12 Mar 1970; nationality Russia;"
'''
OFAC_ALT = '''2674,101,"aka","PETROFF, Ivan","-0- "
'''
UN_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<CONSOLIDATED_LIST><INDIVIDUALS><INDIVIDUAL><DATAID>1</DATAID><FIRST_NAME>ABU</FIRST_NAME><SECOND_NAME>BAKR</SECOND_NAME>
<THIRD_NAME>AL-BAGHDADI</THIRD_NAME><UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE><REFERENCE_NUMBER>QDi.299</REFERENCE_NUMBER>
<INDIVIDUAL_ALIAS><QUALITY>Good</QUALITY><ALIAS_NAME>Ibrahim Awwad Ibrahim Ali al-Badri</ALIAS_NAME></INDIVIDUAL_ALIAS>
<NATIONALITY><VALUE>Iraq</VALUE></NATIONALITY><INDIVIDUAL_DATE_OF_BIRTH><YEAR>1971</YEAR></INDIVIDUAL_DATE_OF_BIRTH>
</INDIVIDUAL></INDIVIDUALS><ENTITIES><ENTITY><DATAID>2</DATAID><FIRST_NAME>GLOBAL RELIEF FOUNDATION</FIRST_NAME>
<REFERENCE_NUMBER>QDe.091</REFERENCE_NUMBER><UN_LIST_TYPE>Al-Qaida</UN_LIST_TYPE></ENTITY></ENTITIES></CONSOLIDATED_LIST>'''
EU_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<export xmlns="http://eu.europa.ec/fpi/fsd/export"><sanctionEntity logicalId="13" euReferenceNumber="EU.27.28">
<regulation programme="UKR"/><subjectType code="person"/><nameAlias wholeName="Olena Kovalenko"/>
<nameAlias wholeName="Elena Kovalenko"/><citizenship countryIso2Code="UA"/><birthdate birthdate="1965-04-02"/>
</sanctionEntity><sanctionEntity logicalId="14"><subjectType code="enterprise"/>
<nameAlias wholeName="Stroytransgaz OOO"/></sanctionEntity></export>'''
UK_CSV = '''Report Date: 21-Nov-2026
Last Updated,Unique ID,OFSI Group ID,UN Reference Number,Name 6,Name 1,Name 2,Name 3,Name 4,Name 5,Name type,Alias strength,Title,Name non-latin script,Non-latin script type,Non-latin script language,Regime Name,"Individual, Entity, Ship",Designation source,Sanctions Imposed,D.O.B,Nationality(/ies)
2026-01-30,RUS0001,,,SMIRNOV,Dmitri,Alexeyevich,,,,Primary Name,,,,,,Russia,Individual,UK,Asset freeze,01/02/1968,Russia
2026-01-30,RUS0001,,,SMIRNOFF,Dmitry,,,,,Alias,Good,,,,,Russia,Individual,UK,Asset freeze,,
'''
CUSTOM_CSV = '''ref,name,aliases,type,dob,countries,program
NG-001,Chukwuemeka Obi Danjuma,Emeka Danjuma;C. O. Danjuma,individual,1980-05-05,NG,Nigeria Sanctions List
'''


class TestSanctionsParsers:
    def test_each_publisher_format(self):
        from app import sanctions as s

        ofac = {e.ref: e for e in s.parse_ofac(OFAC_SDN, OFAC_ALT)}
        assert ofac["2674"].primary_name == "Ivan Sergeyevich PETROV" and ofac["2674"].entity_type == "individual"
        assert "Ivan PETROFF" in ofac["2674"].names and ofac["2674"].dates_of_birth == ["12 Mar 1970"]
        assert ofac["36"].entity_type == "entity"
        un = {e.ref: e for e in s.parse_un(UN_XML)}
        assert un["QDi.299"].primary_name == "ABU BAKR AL-BAGHDADI" and "Iraq" in un["QDi.299"].countries
        assert "Ibrahim Awwad Ibrahim Ali al-Badri" in un["QDi.299"].names and un["QDe.091"].entity_type == "entity"
        eu = {e.ref: e for e in s.parse_eu(EU_XML)}
        assert eu["13"].names == ["Olena Kovalenko", "Elena Kovalenko"] and eu["13"].countries == ["UA"]
        uk = s.parse_uk(UK_CSV)
        assert len(uk) == 1 and uk[0].primary_name == "Dmitri Alexeyevich SMIRNOV" and len(uk[0].names) == 2
        assert s.parse_custom(CUSTOM_CSV)[0].names[1] == "Emeka Danjuma"

    def test_xml_entities_refused(self):
        from app import sanctions as s

        with pytest.raises(ValueError):
            s.parse_un('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><CONSOLIDATED_LIST/>')

    @pytest.mark.parametrize("query,expected", [
        ("Ivan Petrov", True), ("PETROV Ivan S.", True), ("Ivan Petroff", True), ("Iwan Petrov", True),
        ("Ivana Petrovic", False), ("Ivan", False), ("Ibrahim al Badri", True), ("Ali Hassan", False), ("Olena Kovalenko", True),
        ("Olena Kowalenko", True), ("Stroytransgaz LLC", True), ("Global Relief Foundation Inc", True),
        ("Dmitry Smirnoff", True), ("Dmitri Smirnov", True), ("Anna Smirnova", False),
    ])
    def test_matching(self, query, expected):
        from app import sanctions as s

        entries = s.parse_ofac(OFAC_SDN, OFAC_ALT) + s.parse_un(UN_XML) + s.parse_eu(EU_XML) + s.parse_uk(UK_CSV)
        best = 0.0
        for e in entries:
            for n in e.names:
                best = max(best, s._similarity(s.normalise_name(query, e.entity_type != "individual"),
                                               s.normalise_name(n, e.entity_type != "individual")))
        assert (best >= s.DEFAULT_THRESHOLD) is expected, best


class TestSanctionsScreening:
    def _load(self, source, text, alt=None):
        files = {"file": (f"{source}.dat", text.encode())}
        if alt:
            files["alt_file"] = ("alt.csv", alt.encode())
        return client.post(f"/v1/admin/sanctions/lists/{source}", files=files, headers=MASTER)

    def test_load_screen_hold_and_clear(self):
        for source, text, alt in (("CUSTOM", CUSTOM_CSV, None), ("OFAC", OFAC_SDN, OFAC_ALT)):
            r = self._load(source, text, alt)
            assert r.status_code == 200, r.text
        status = client.get("/v1/admin/sanctions/lists", headers=MASTER).json()
        assert {"CUSTOM", "OFAC"} <= set(status["loaded"])

        r = client.post("/v1/sanctions/screen", json={"name": "Emeka Danjuma"}, headers=MASTER)
        assert r.status_code == 200 and r.json()["potential_matches"][0]["ref"] == "NG-001"

        # A payment to a designated person is held for compliance review, never just step-up authentication
        result = score(receiver_name="Mr Emeka Danjuma", amount=5_000.0)
        assert "SANCTIONS_POTENTIAL_MATCH" in codes(result)
        assert result["recommended_action"] == "MANUAL_REVIEW" and result["hold"] is not None
        assert any(t["code"] == "SANCTIONS_EVASION" for t in result["typologies"])

        # The analyst clears the false positive: the same name isn't stopped again for that entry
        r = client.post("/v1/sanctions/clearances", json={"name": "Emeka Danjuma", "source": "CUSTOM", "ref": "NG-001",
                                                          "reason": "Different person: verified passport and DOB"},
                        headers=MASTER)
        assert r.status_code == 201, r.text
        assert "SANCTIONS_POTENTIAL_MATCH" not in codes(score(receiver_name="Emeka Danjuma", amount=5_000.0))

    def test_truncated_file_refused_and_unknown_list(self):
        assert self._load("NOPE", CUSTOM_CSV).status_code == 422
        assert self._load("UN", "<CONSOLIDATED_LIST/>").status_code == 422

    def test_production_without_lists_holds_named_payments(self, monkeypatch):
        from app import decisioning, sanctions

        monkeypatch.setenv("ENV", "production")
        monkeypatch.setattr(sanctions, "screen_payment", lambda *a: ([], False))
        reasons = decisioning._sanctions_reasons(None, type("T", (), {"sender_name": "A B"})(), {})
        assert reasons[0]["code"] == "SANCTIONS_SCREENING_UNAVAILABLE"
        assert "SANCTIONS_SCREENING_UNAVAILABLE" in decisioning.REVIEW_FLOOR_CODES


# ───────────────────────────── scam detectors ─────────────────────────────

class TestScamDetectors:
    def test_multilingual_scam_wording(self):
        from app.typologies import narration_signals

        cases = {"taxa de liberação da herança": "ADVANCE_FEE", "nouveau RIB pour la facture": "BANK_DETAILS_CHANGE",
                 "Abeg reverse the mistake transfer": "REFUND", "guaranteed return 30% monthly": "INVESTMENT",
                 "hi mum this is my new number": "FAMILY", "transfer to safe account now": "SAFE_ACCOUNT",
                 "digital arrest case fee": "AUTHORITY"}
        for text, family in cases.items():
            assert family in {f for f, _ in narration_signals(text)}, text
        for normal in ("rent November", "buy bitcoin", "airtime recharge", "HMRC self assessment", "Miete Dezember",
                       "invoice 2291", "school fees"):
            assert narration_signals(normal) == [], normal

    def test_invoice_redirection(self):
        sender = uid("BIZ")
        score(sender_id=sender, receiver_id=uid("ACCT"), receiver_name="Acme Supplies Ltd")
        result = score(sender_id=sender, receiver_id=uid("ACCT"), receiver_name="ACME SUPPLIES LIMITED")
        assert "PAYEE_DETAILS_CHANGED" in codes(result)
        assert result["typologies"][0]["code"] == "INVOICE_REDIRECTION"
        assert result["customer_warning"]["code"] == "BANK_DETAILS_CHANGED"

    def test_send_it_back_to_someone_else(self):
        victim, stranger = uid("CUST"), uid("STRANGER")
        score(sender_id=stranger, receiver_id=victim, amount=48_000.0)
        result = score(sender_id=victim, receiver_id=uid("OTHER"), amount=48_000.0, description="pls reverse")
        assert "REFUND_REQUEST_PATTERN" in codes(result)
        assert result["customer_warning"]["code"] == "SEND_BACK_REQUEST"
        # Sending it back to the person who paid is fine
        ok = score(sender_id=victim, receiver_id=stranger, amount=48_000.0)
        assert "REFUND_REQUEST_PATTERN" not in codes(ok)

    def test_escalating_payments_to_a_new_payee(self):
        sender, payee = uid("CUST"), uid("LOVER")
        score(sender_id=sender, receiver_id=payee, amount=20_000.0)
        score(sender_id=sender, receiver_id=payee, amount=40_000.0)
        result = score(sender_id=sender, receiver_id=payee, amount=80_000.0)
        assert "ESCALATING_PAYMENTS_NEW_PAYEE" in codes(result)

    def test_drain_crypto_abroad_request_name_mismatch(self):
        assert "ACCOUNT_DRAIN" in codes(score(sender_balance=50_000.0, amount=45_000.0))
        assert "ACCOUNT_DRAIN" not in codes(score(sender_balance=500_000.0, amount=45_000.0))
        assert "CRYPTO_ON_RAMP" in codes(score(vasp_name="ExampleExchange"))
        assert "CROSS_BORDER_NEW_PAYEE" in codes(score(receiver_country="GB"))
        assert "CROSS_BORDER_NEW_PAYEE" not in codes(score(receiver_country="NG"))
        rtp = score(initiation="request_to_pay")
        assert "REQUEST_TO_PAY_NEW_REQUESTER" in codes(rtp) and rtp["customer_warning"]["code"] == "APPROVE_TO_PAY"
        mismatch = score(payee_name_verdict="NO_MATCH")
        assert "PAYEE_NAME_MISMATCH" in codes(mismatch) and mismatch["customer_warning"]["code"] == "NAME_MISMATCH"

    def test_sim_swap_from_the_operator(self, monkeypatch):
        from app import telco_signals

        monkeypatch.setattr(telco_signals, "recent_sim_swap",
                            lambda phone: {"available": True, "swapped": True, "max_age_hours": 72, "error": None})
        result = score(sender_phone="+2348031234567")
        assert "SIM_SWAP_RECENT" in codes(result) and result["customer_warning"]["code"] == "SIM_SWAPPED"
        assert result["typologies"][0]["code"] == "SIM_SWAP"

    def test_camara_client(self, monkeypatch):
        import httpx

        from app import telco_signals

        seen = {}

        class FakeClient:
            def __init__(self, **kw):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, url, json, headers):
                seen.update(url=url, body=json, auth=headers.get("Authorization"))
                return httpx.Response(200, json={"swapped": False})
        monkeypatch.setenv("SIM_SWAP_API_URL", "https://operator.example/sim-swap/v1/check")
        monkeypatch.setenv("SIM_SWAP_API_TOKEN", "tok")
        monkeypatch.setattr(httpx, "Client", FakeClient)
        telco_signals._cache.clear()
        out = telco_signals.recent_sim_swap("+447700900123")
        assert out == {"available": True, "swapped": False, "max_age_hours": 72, "error": None}
        assert seen["body"] == {"phoneNumber": "+447700900123", "maxAge": 72} and seen["auth"] == "Bearer tok"

    def test_payload_validation(self):
        for field, value in (("sender_phone", "08031234567"), ("payee_name_verdict", "MAYBE"),
                             ("initiation", "telepathy"), ("receiver_country", "Germany")):
            body = {"transaction_id": uid("TXN"), "sender_id": "A", "receiver_id": "B", "amount": 1,
                    "channel": "WEB", "timestamp": "2026-01-01T10:00:00Z", field: value}
            assert client.post("/v1/score", json=body, headers=MASTER).status_code == 422, field


# ───────────────────────────── typologies ─────────────────────────────

class TestTypologies:
    def test_a_generic_signal_alone_names_no_scam(self):
        from app.typologies import infer

        assert infer([{"code": "FIRST_TIME_BENEFICIARY", "points": 10}]) == []

    def test_inference_and_regions(self):
        from app.typologies import infer

        reasons = [{"code": "SCAM_COACHING_PATTERN", "points": 30}, {"code": "ACTIVE_CALL_DURING_PAYMENT", "points": 20},
                   {"code": "FIRST_TIME_BENEFICIARY", "points": 10}]
        assert infer(reasons)[0]["code"] == "SAFE_ACCOUNT"
        assert all(t["code"] != "PIX_SCAM" for t in infer(reasons, region="NG"))

    def test_catalogue_and_coverage_endpoints(self):
        cat = client.get("/v1/typologies", headers=MASTER).json()
        assert len(cat["typologies"]) >= 40 and len(cat["narration_languages"]) >= 16
        cov = client.get("/v1/typologies/coverage", headers=MASTER).json()
        assert cov["typologies"] == len(cat["typologies"])
        assert sum(cov["summary"].values()) == cov["typologies"]
        assert all("missing_data" in item for item in cov["items"])

    def test_every_indicator_is_a_real_signal(self):
        """The catalogue may only cite codes the engine actually raises (or a known roadmap gap)."""
        from app.decisioning import EXTERNAL_CODES, POLICY_TEXT, REASON_TEXT
        from app.typologies import CATALOGUE

        roadmap = {"NO_SCAM_SIGNALS_ON_CLAIM", "IDENTITY_UNVERIFIED"}
        known = set(REASON_TEXT) | set(POLICY_TEXT) | EXTERNAL_CODES | roadmap
        for typ in CATALOGUE:
            for code in typ.indicators:
                assert code.split(":")[0] in known, (typ.code, code)

    def test_external_codes_are_really_raised(self):
        from app.decisioning import EXTERNAL_CODES

        sources = "\n".join(p.read_text(encoding="utf-8") for p in Path("app").rglob("*.py")
                            if p.name not in ("decisioning.py", "typologies.py"))
        for code in EXTERNAL_CODES:
            assert re.search(rf'["\']{code}["\']', sources), code

    def test_extra_typologies_from_a_file(self, tmp_path, monkeypatch):
        from app import typologies

        path = tmp_path / "extra.json"
        path.write_text(json.dumps([{"code": "NEW_SCAM", "name": "New scam", "indicators": ["SCAM_NARRATIVE:PRIZE"]}]))
        monkeypatch.setenv("TYPOLOGY_EXTRA_PATH", str(path))
        assert any(t.code == "NEW_SCAM" for t in typologies.catalogue())
        path.write_text(json.dumps([{"code": "NEWER_SCAM", "name": "Newer", "indicators": ["SCAM_NARRATIVE:PRIZE"]}]))
        os.utime(path, (1, 2_000_000_000))                       # a changed file is picked up
        codes = {t.code for t in typologies.catalogue()}
        assert "NEWER_SCAM" in codes and "NEW_SCAM" not in codes
        monkeypatch.delenv("TYPOLOGY_EXTRA_PATH")
        assert not any(t.code == "NEWER_SCAM" for t in typologies.catalogue())


# ───────────────────────────── reporting ─────────────────────────────

class TestReporting:
    def _confirmed_case(self):
        from app.models import InvestigationReport

        result = score(receiver_name="Mule Account Holder", sender_name="Victim Person", receiver_country="GB",
                       description="guaranteed return investment", amount=250_000.0)
        with Session(engine) as s:
            s.add(InvestigationReport(transaction_id=result["transaction_id"], narrative="Investment scam confirmed",
                                      liability_assignment="customer", status="REVERSED_BY_ANALYST"))
            s.commit()
        return result["transaction_id"]

    def test_goaml_export(self):
        txn_id = self._confirmed_case()
        r = client.get("/v1/admin/regulatory/export", params={"format": "goaml"}, headers=MASTER)
        assert r.status_code == 200 and r.headers["content-type"] == "application/zip"
        archive = zipfile.ZipFile(io.BytesIO(r.content))
        root = ET.fromstring(archive.read(f"STR_{txn_id}.xml"))
        assert root.findtext("report_code") == "STR" and root.findtext("currency_code_local") == "NGN"
        assert root.find("transaction/t_to/to_account/account_name").text == "Mule Account Holder"
        assert "Investment" in root.findtext("reason")

    def test_fincen_and_uk_worksheets(self, pack):
        txn_id = self._confirmed_case()
        pack("us")
        us = client.get("/v1/admin/regulatory/export", params={"format": "fincen_worksheet"}, headers=MASTER)
        assert us.status_code == 200 and "suspicious_activity_category" in us.text.splitlines()[0] and txn_id in us.text
        pack("uk")
        uk = client.get("/v1/admin/regulatory/export", headers=MASTER)
        assert uk.status_code == 200 and "daml_needed" in uk.text.splitlines()[0]
        assert client.get("/v1/admin/regulatory/export", params={"format": "pdf"}, headers=MASTER).status_code == 422


SCHEMAS = Path(__file__).parent / "schemas"


class TestFilingSchemas:
    """Generated filings validate against regulators' published XSDs (vendored under tests/schemas)."""

    @pytest.fixture(autouse=True)
    def _lxml(self):
        pytest.importorskip("lxml")

    def _confirmed(self, **overrides):
        from app.models import InvestigationReport

        body = dict(sender_id=uid("ACCT"), receiver_id=uid("ACCT"), receiver_name="Mule Account Holder",
                    sender_name="Victim Person", amount=250_000.0, description="guaranteed return investment")
        body.update(overrides)
        result = score(**body)
        with Session(engine) as s:
            s.add(InvestigationReport(transaction_id=result["transaction_id"], narrative="Scam confirmed. " * 400,
                                      liability_assignment="customer", status="REVERSED_BY_ANALYST"))
            s.commit()
        return result["transaction_id"]

    def test_fincen_sar_batch_is_valid_against_efl_sarx_schema(self, monkeypatch):
        from lxml import etree

        for key, value in dict(FILER_TIN="123456789", TRANSMITTER_TCC="PTCC1234", FILER_NAME="Example Bank NA",
                               CITY="Springfield", STATE="IL", ZIP="62701", STREET="1 Main St",
                               PHONE="2175550100").items():
            monkeypatch.setenv(f"FINCEN_{key}", value)
        txn_id = self._confirmed(channel="SWIFT", receiver_country="GB")
        self._confirmed(channel="ACH", receiver_name="Cher")       # one-word name: last name only
        r = client.get("/v1/admin/regulatory/export", params={"format": "fincen"}, headers=MASTER)
        assert r.status_code == 200, r.text
        schema = etree.XMLSchema(etree.parse(str(SCHEMAS / "fincen" / "EFL_SARXBatchSchema.xsd")))
        doc = etree.fromstring(r.content)
        assert schema.validate(doc), "\n".join(e.message for e in list(schema.error_log)[:10])
        assert txn_id.encode() in r.content

    def test_goaml_report_is_valid_against_a_published_fiu_schema(self, monkeypatch):
        """The lookup tables are each FIU's own: configured here with this FIU's codes."""
        from lxml import etree

        monkeypatch.setenv("GOAML_RENTITY_ID", "101")
        monkeypatch.setenv("GOAML_SWIFT", "EXBKNGLA")
        monkeypatch.setenv("GOAML_TRANSMODE_MAP", json.dumps({"DEFAULT": "MBWL", "SWIFT": "INTR"}))
        monkeypatch.setenv("GOAML_FUNDS_CODES", json.dumps({"ACCOUNT": "ELEC", "CASH": "CASH"}))
        monkeypatch.setenv("GOAML_INDICATOR_MAP", json.dumps({"INVESTMENT": "A2"}))
        monkeypatch.setenv("GOAML_DEFAULT_INDICATOR", "B1")
        ids = [self._confirmed(channel="SWIFT", currency="USD", receiver_country="GB"),
               self._confirmed(direction="inflow"), self._confirmed(channel="CASH")]
        r = client.get("/v1/admin/regulatory/export", params={"format": "goaml"}, headers=MASTER)
        archive = zipfile.ZipFile(io.BytesIO(r.content))
        schema = etree.XMLSchema(etree.parse(str(SCHEMAS / "goaml" / "goAMLSchema-published-v2.0.xsd")))
        for txn_id in ids:
            doc = etree.fromstring(archive.read(f"STR_{txn_id}.xml"))
            assert schema.validate(doc), txn_id + ": " + "\n".join(e.message for e in list(schema.error_log)[:10])
            assert doc.findtext("report_indicators/indicator") in ("A2", "B1")


# ───────────────────────────── benchmark ─────────────────────────────

class TestBenchmark:
    def test_metrics_and_head_to_head(self):
        from app.benchmark import Row, evaluate, markdown

        rows = []
        for i in range(100):
            fraud = i < 10
            row = Row({"amount": 1000.0 if fraud else 100.0}, int(fraud), incumbent_alert=int(i < 5 or i in (50, 51)))
            row.score = 90.0 if (fraud and i >= 2) else (60.0 if i in (60, 61) else 5.0)
            row.action = "MANUAL_REVIEW" if row.score >= 30 else "APPROVE"
            rows.append(row)
        rows.append(Row({"amount": 5.0}, 1, incumbent_alert=1, warmup=True))  # excluded from metrics
        report = evaluate(rows)
        s, inc, h = report["sentinel"], report["incumbent"], report["head_to_head"]
        assert report["payments"] == 100 and report["warmup_payments"] == 1
        assert (s["true_positives"], s["false_positives"], s["recall"]) == (8, 2, 0.8)
        assert (inc["true_positives"], inc["false_positives"], inc["recall"]) == (5, 2, 0.5)
        assert h["fraud_caught_only_by_sentinel"] == 5 and h["fraud_caught_only_by_incumbent"] == 2
        assert h["sentinel_at_incumbent_alert_volume"]["recall"] == 0.7  # top 7 by score: all fraud
        assert report["sentinel_auc"] == 0.8978 and "Head to head" in markdown(report)  # worked by hand

    def test_replay_clock_only_in_benchmark_mode(self, monkeypatch):
        from app import clock

        monkeypatch.setenv("SENTINEL_BENCHMARK_MODE", "false")
        assert clock.set_replay_time("2020-01-01T00:00:00Z") is None
        monkeypatch.setenv("SENTINEL_BENCHMARK_MODE", "true")
        monkeypatch.setenv("ENV", "production")
        assert clock.set_replay_time("2020-01-01T00:00:00Z") is None
        monkeypatch.setenv("ENV", "development")
        token = clock.set_replay_time("2020-01-01T00:00:00Z")
        try:
            assert clock.now().year == 2020
        finally:
            clock._replay_time.reset(token)

    def test_replayed_history_uses_payment_time(self, monkeypatch):
        """Velocity counted from each payment's own time: a year of monthly payments is not a burst."""
        monkeypatch.setenv("SENTINEL_BENCHMARK_MODE", "true")
        sender, payee = uid("CUST"), uid("LANDLORD")
        headers = {**MASTER, "X-Replay-Clock": "transaction"}
        last = None
        for month in range(1, 13):
            body = {"transaction_id": uid("TXN"), "sender_id": sender, "receiver_id": payee, "amount": 150_000.0,
                    "channel": "MOBILE", "timestamp": f"2025-{month:02d}-01T09:00:00+00:00"}
            last = client.post("/v1/score", json=body, headers=headers).json()
        assert "VELOCITY_LIMIT_EXCEEDED" not in codes(last)
        assert "ESTABLISHED_PAYEE" in codes(last)

    def test_synthetic_benchmark_runs(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location("bench_script", "scripts/benchmark.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        rows = module.synthetic(400)
        assert sum(1 for r in rows if not r["warmup"]) == 400 and any(r["label"] for r in rows)


def test_a_specific_signal_outranks_a_shared_one():
    """An investment narrative names one scam; a payee-name mismatch is shared by several (C++ SDK check case)."""
    from app.typologies import infer

    narrative = {"code": "SCAM_NARRATIVE", "points": 20, "family": "INVESTMENT"}
    mismatch = {"code": "PAYEE_NAME_MISMATCH", "points": 30}
    assert infer([mismatch, narrative])[0]["code"] == "INVESTMENT"
    assert infer([mismatch, {"code": "PAYEE_DETAILS_CHANGED", "points": 30}])[0]["code"] == "INVOICE_REDIRECTION"
