"""Packs for the European Union (SEPA), the United Kingdom, the United States and any other market.

Starting thresholds are in each market's currency and sized to its payments; they are
starting points that analysts tune on the console, not regulatory limits. The Nigerian CBN
instant-payment controls are off outside Nigeria (banks can switch them on as their own
policy).
"""
from __future__ import annotations

import os

from .base import JurisdictionPack
from .generic import HTTPIdentity, HTTPNameCheck

EU_COUNTRIES = ("AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
                "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE")
EEA_EXTRA = ("IS", "LI", "NO")


def _defaults(high, medium, small, collect, controls=False):
    """Money thresholds for a market whose everyday payments are around ``small``."""
    return {"high_amount_threshold": high, "medium_amount_threshold": medium, "amount_spike_min_amount": small,
            "fan_in_min_amount": small / 2, "inflow_spike_min_amount": collect, "pass_through_min_amount": collect,
            "new_device_limit_amount": collect, "instant_limit_individual": high * 5,
            "instant_limit_corporate": high * 50, "cbn_ip_controls_enabled": controls}


def build_eu() -> JurisdictionPack:
    from ..reporting_formats import GoAMLReporter

    return JurisdictionPack(
        code="eu", name="European Union (SEPA)", default_currency="EUR",
        identity=HTTPIdentity("EU_ID", "eIDAS / KYC"),
        name_inquiry=HTTPNameCheck("EU_VOP", "VOP", require_iban=True),
        regulatory=GoAMLReporter(),
        rule_defaults=_defaults(10_000, 5_000, 200, 1_000),
        sanctions_lists=("EU", "UN"), large_transaction_threshold=10_000, data_region="EU",
        payment_schemes=("SEPA Instant Credit Transfer", "SEPA Credit Transfer", "Verification of Payee"),
        countries=EU_COUNTRIES + EEA_EXTRA,
        regulator="National FIU (goAML in many member states); EU AMLA",
        notes="Verification of Payee is mandatory for euro credit transfers under the Instant Payments Regulation; "
              "send its result as payee_name_verdict.")


def build_uk() -> JurisdictionPack:
    from ..reporting_formats import UKSARReporter

    return JurisdictionPack(
        code="uk", name="United Kingdom", default_currency="GBP",
        identity=HTTPIdentity("UK_ID", "UK KYC"),
        name_inquiry=HTTPNameCheck("UK_COP", "COP"),
        regulatory=UKSARReporter(),
        rule_defaults=_defaults(10_000, 5_000, 200, 1_000),
        sanctions_lists=("UK", "UN"), large_transaction_threshold=10_000, data_region="UK",
        payment_schemes=("Faster Payments", "CHAPS", "Bacs", "Confirmation of Payee"), countries=("GB",),
        regulator="NCA (SARs), FCA, Payment Systems Regulator (APP scam reimbursement)",
        notes="Screen against the UK Sanctions List (the single UK list since 28 January 2026).")


def build_us() -> JurisdictionPack:
    from ..reporting_formats import FinCENSARXMLReporter

    return JurisdictionPack(
        code="us", name="United States", default_currency="USD",
        identity=HTTPIdentity("US_ID", "US KYC"),
        name_inquiry=HTTPNameCheck("US_ACCOUNT_CHECK", "ACCOUNT_CHECK"),
        regulatory=FinCENSARXMLReporter(),
        rule_defaults=_defaults(10_000, 5_000, 250, 1_000),
        sanctions_lists=("OFAC", "UN"), large_transaction_threshold=10_000, data_region="US",
        payment_schemes=("FedNow", "RTP", "ACH", "Zelle", "Fedwire"), countries=("US",),
        regulator="FinCEN (SARs via BSA E-Filing), OFAC",
        notes="Cash transactions over USD 10,000 need a CTR. SARs export as a BSA E-Filing XML batch (set FINCEN_*; "
              "validate against EFL_SARXBatchSchema.xsd); format=fincen_worksheet gives a CSV.")


def build_intl() -> JurisdictionPack:
    """Any other market: goAML reporting, UN sanctions, thresholds from the environment."""
    from ..reporting_formats import GoAMLReporter

    currency = os.getenv("SENTINEL_REPORTING_CURRENCY", "USD").strip().upper() or "USD"
    countries = tuple(c.strip().upper() for c in os.getenv("SENTINEL_HOME_COUNTRIES", "").split(",") if c.strip())
    scale = float(os.getenv("SENTINEL_AMOUNT_SCALE", "1"))  # local units per USD, to size the defaults
    lists = tuple(s.strip().upper() for s in os.getenv("SENTINEL_SANCTIONS_LISTS", "UN").split(",") if s.strip())
    return JurisdictionPack(
        code="intl", name="International (configurable)", default_currency=currency,
        identity=HTTPIdentity("INTL_ID", "Identity"),
        name_inquiry=HTTPNameCheck("INTL_NAME_CHECK", "NAME_CHECK"),
        regulatory=GoAMLReporter(),
        rule_defaults=_defaults(10_000 * scale, 5_000 * scale, 250 * scale, 1_000 * scale),
        sanctions_lists=lists or ("UN",), large_transaction_threshold=10_000 * scale,
        data_region=os.getenv("SENTINEL_DATA_REGION", ""), countries=countries,
        regulator="National FIU (goAML is used by more than 60)",
        notes="Set SENTINEL_REPORTING_CURRENCY, SENTINEL_HOME_COUNTRIES and SENTINEL_AMOUNT_SCALE for the market.")


def build_in() -> JurisdictionPack:
    from ..reporting_formats import STRWorksheetReporter

    return JurisdictionPack(
        code="in", name="India", default_currency="INR",
        identity=HTTPIdentity("IN_ID", "Aadhaar / CKYC"), name_inquiry=HTTPNameCheck("IN_NAME_CHECK", "NAME_CHECK"),
        regulatory=STRWorksheetReporter("FIU-IND (FINnet)"),
        rule_defaults=_defaults(500_000, 200_000, 5_000, 50_000),
        sanctions_lists=("UN", "CUSTOM"), large_transaction_threshold=1_000_000, data_region="IN", countries=("IN",),
        payment_schemes=("UPI", "IMPS", "NEFT", "RTGS"), timezone="Asia/Kolkata",
        regulator="RBI; FIU-IND (STRs and CTRs via FINnet)",
        notes="Load the UAPA list as CUSTOM. Send UPI collect approvals as initiation=request_to_pay. Victims can "
              "report on 1930 / cybercrime.gov.in; NPCI's mule intelligence can feed payee_risk_score. "
              "Thresholds are starting values: confirm with compliance.")


def build_br() -> JurisdictionPack:
    from ..reporting_formats import STRWorksheetReporter

    defaults = _defaults(20_000, 5_000, 300, 2_000)
    defaults["night_limit_amount"] = 1_000   # Pix: R$1,000 between 20:00 and 06:00 for individuals
    return JurisdictionPack(
        code="br", name="Brazil", default_currency="BRL",
        identity=HTTPIdentity("BR_ID", "CPF / KYC"), name_inquiry=HTTPNameCheck("BR_DICT", "DICT"),
        regulatory=STRWorksheetReporter("COAF (SISCOAF)"),
        rule_defaults=defaults, sanctions_lists=("UN", "CUSTOM"), large_transaction_threshold=50_000,
        data_region="BR", countries=("BR",), payment_schemes=("Pix", "TED", "Boleto"), timezone="America/Sao_Paulo",
        regulator="Banco Central do Brasil (Pix rules, MED 2.0); COAF (suspicious activity via SISCOAF)",
        notes="MED 2.0: trace the money up to five layers and block it for up to 11 days "
              "(POST /v1/admin/trace-funds?hold_amounts=true&max_hops=5). Thresholds are starting values.")


def build_ke() -> JurisdictionPack:
    from ..reporting_formats import GoAMLReporter

    return JurisdictionPack(
        code="ke", name="Kenya", default_currency="KES",
        identity=HTTPIdentity("KE_ID", "IPRS / KYC"), name_inquiry=HTTPNameCheck("KE_NAME_CHECK", "NAME_CHECK"),
        regulatory=GoAMLReporter(),
        rule_defaults=_defaults(1_000_000, 300_000, 5_000, 50_000),
        sanctions_lists=("UN", "CUSTOM"), large_transaction_threshold=1_300_000, data_region="KE", countries=("KE",),
        payment_schemes=("M-Pesa", "PesaLink", "RTGS"), timezone="Africa/Nairobi",
        regulator="Central Bank of Kenya; Financial Reporting Centre (goAML)",
        notes="Send the customer's MSISDN as sender_phone for the operator SIM-swap check. The large-transaction "
              "threshold is about USD 10,000: confirm with compliance.")


def build_gh() -> JurisdictionPack:
    from ..reporting_formats import GoAMLReporter

    return JurisdictionPack(
        code="gh", name="Ghana", default_currency="GHS",
        identity=HTTPIdentity("GH_ID", "NIA (Ghana Card)"), name_inquiry=HTTPNameCheck("GH_NAME_CHECK", "NAME_CHECK"),
        regulatory=GoAMLReporter(),
        rule_defaults=_defaults(100_000, 30_000, 500, 5_000),
        sanctions_lists=("UN", "CUSTOM"), large_transaction_threshold=50_000, data_region="GH", countries=("GH",),
        payment_schemes=("GhIPSS Instant Pay (GIP)", "Mobile Money Interoperability", "GhIPSS ACH", "RTGS"),
        timezone="Africa/Accra",
        regulator="Bank of Ghana; Financial Intelligence Centre (STRs within 24 hours and CTRs via goAML)",
        notes="CTR threshold for banks is GH¢50,000 (Act 1044; FIC sets it by sector). Identity is the Ghana Card "
              "(id_type GH_GHANA_CARD). Send the GIP or mobile-money transaction reference as session_id for "
              "recalls. Rule thresholds are starting values: confirm with compliance.")


def build_za() -> JurisdictionPack:
    from ..reporting_formats import GoAMLReporter

    return JurisdictionPack(
        code="za", name="South Africa", default_currency="ZAR",
        identity=HTTPIdentity("ZA_ID", "DHA identity (via a verification bureau)"),
        name_inquiry=HTTPNameCheck("ZA_NAME_CHECK", "AVS (account verification)"),
        regulatory=GoAMLReporter(),
        rule_defaults=_defaults(150_000, 50_000, 1_000, 10_000),
        sanctions_lists=("UN", "CUSTOM"), large_transaction_threshold=49_999.99, data_region="ZA", countries=("ZA",),
        payment_schemes=("PayShap", "RTC", "EFT", "SAMOS"), timezone="Africa/Johannesburg",
        regulator="SARB Prudential Authority; Financial Intelligence Centre (STRs, CTRs, TPRs, IFTRs via goAML)",
        notes="Cash threshold reports are for cash above R49,999.99 (FICA s28); international funds transfer "
              "reports apply from R20,000 per transfer. Identity is the 13-digit SA ID (id_type ZA_ID, Luhn-checked). "
              "Targeted financial sanctions follow the UNSC lists the FIC publishes. Send the PayShap/RTC end-to-end "
              "reference as session_id for recalls. Rule thresholds are starting values: confirm with compliance.")


def build_uemoa() -> JurisdictionPack:
    from ..reporting_formats import STRWorksheetReporter

    return JurisdictionPack(
        code="uemoa", name="UEMOA (Francophone West Africa)", default_currency="XOF",
        identity=HTTPIdentity("UEMOA_ID", "National ID / KYC provider"),
        name_inquiry=HTTPNameCheck("UEMOA_NAME_CHECK", "NAME_CHECK"),
        regulatory=STRWorksheetReporter("CENTIF (national FIU)"),
        rule_defaults=_defaults(5_000_000, 1_500_000, 25_000, 250_000),
        sanctions_lists=("UN", "CUSTOM"), large_transaction_threshold=15_000_000, data_region="UEMOA",
        countries=("SN", "CI", "BJ", "BF", "ML", "NE", "TG", "GW"),
        payment_schemes=("PI-SPI", "STAR-UEMOA", "SICA-UEMOA", "mobile money"), timezone="Africa/Abidjan",
        regulator="BCEAO and Commission Bancaire de l'UMOA; the CENTIF of each member state",
        notes="One pack for the eight UMOA states (one currency, one central bank, one uniform AML law). Set "
              "BANK_COUNTRY to the bank's own state so local phone numbers parse correctly. Cash transaction "
              "declarations to the CENTIF are from 15 million FCFA (BCEAO instruction 010-09-2017): confirm the "
              "current figure with compliance, since the 2024 law brought new instructions. Benin and Niger are on "
              "UTC+1; the timezone here is the other six states' UTC. National ID cards differ by state: use "
              "NATIONAL_ID_OTHER with id_country. Send the PI-SPI transaction reference as session_id for recalls. "
              "Warnings in French are drafts until reviewed.")
