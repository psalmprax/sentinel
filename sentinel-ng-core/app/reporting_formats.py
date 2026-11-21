"""Suspicious-transaction report formats used outside Nigeria.

* **goAML XML** (UNODC): the reporting system of the financial intelligence units of more than
  60 countries, among them Nigeria (NFIU), Germany, Ireland, Luxembourg, Belgium, the
  Netherlands, the UAE, Kenya, Ghana, South Africa, New Zealand and Mexico. One ``<report>``
  per case, bundled in a ZIP for upload. Each FIU publishes its own schema variant and code
  lists: set ``GOAML_RENTITY_ID`` (your reporting-entity ID), ``GOAML_REPORTING_PERSON`` and
  check the file against your FIU's XSD before the first submission.
* **FinCEN SAR worksheet** (United States): a CSV with the fields BSA E-Filing asks for,
  including the FinCEN suspicious-activity category mapped from the typology, for preparing
  SARs in BSA E-Filing or a batch filer. It is not the BSA XML batch itself.
* **UK SAR worksheet**: a CSV for preparing submissions to the NCA's SAR Portal, with the
  typology and whether a Defence Against Money Laundering (DAML) request is needed.

Cases come from analyst-confirmed fraud (investigations reversed as fraud and approved
disputes) in the date range, so nothing unreviewed is reported.
"""
from __future__ import annotations

import csv
import io
import os
import zipfile
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from sqlmodel import Session, select

from .decisioning import stored_reasons
from .models import InvestigationReport, RiskAssessment, Transaction, amount_in_reporting

FRAUD_STATES = {"REVERSED_BY_ANALYST"}


def confirmed_cases(session: Session, start_date: Optional[str], end_date: Optional[str]
                    ) -> List[Tuple[InvestigationReport, Transaction, Optional[RiskAssessment]]]:
    query = select(InvestigationReport).where(InvestigationReport.status.in_(list(FRAUD_STATES)))
    if start_date:
        query = query.where(InvestigationReport.created_at >= start_date[:10])
    if end_date:
        query = query.where(InvestigationReport.created_at <= end_date[:10] + "T23:59:59.999999+00:00")
    out = []
    for report in session.exec(query.order_by(InvestigationReport.id)).all():
        txn = session.get(Transaction, report.transaction_id)
        if txn is None:
            continue
        assessment = session.exec(select(RiskAssessment).where(
            RiskAssessment.transaction_id == txn.transaction_id).order_by(RiskAssessment.id)).first()
        out.append((report, txn, assessment))
    try:  # approved disputes are confirmed fraud the rules may have missed
        from .claims import FraudClaim

        seen = {t.transaction_id for _, t, _ in out}
        claims = select(FraudClaim).where(FraudClaim.status.in_(["APPROVED", "REFUNDED"]))
        for claim in session.exec(claims).all():
            if claim.transaction_id in seen:
                continue
            txn = session.get(Transaction, claim.transaction_id)
            if txn is None:
                continue
            created = str(getattr(claim, "created_at", "") or "")
            if (start_date and created and created < start_date[:10]) or (
                    end_date and created and created[:10] > end_date[:10]):
                continue
            assessment = session.exec(select(RiskAssessment).where(
                RiskAssessment.transaction_id == txn.transaction_id)).first()
            pseudo = InvestigationReport(transaction_id=txn.transaction_id, narrative=getattr(claim, "description", "")
                                         or "Customer dispute approved as fraud", liability_assignment="",
                                         status="DISPUTE_APPROVED", created_at=created or None)
            out.append((pseudo, txn, assessment))
    except Exception:
        pass
    return out


def _typology(assessment: Optional[RiskAssessment]) -> Optional[Dict]:
    if assessment is None:
        return None
    from .typologies import infer

    ranked = infer(stored_reasons(assessment), limit=1)
    return ranked[0] if ranked else None


def _sub(parent: ET.Element, tag: str, text=None) -> ET.Element:
    el = ET.SubElement(parent, tag)
    if text is not None:
        el.text = str(text)
    return el


_TRANSMODE = {"WEB": "E", "MOBILE": "E", "USSD": "E", "BANK_TRANSFER": "E", "NIP": "E", "SWIFT": "W", "ATM": "A",
              "POS": "P", "CARD": "C", "CASH": "K"}


def goaml_report(report: InvestigationReport, txn: Transaction, assessment: Optional[RiskAssessment]) -> bytes:
    from .fx import reporting_currency

    root = ET.Element("report")
    _sub(root, "rentity_id", os.getenv("GOAML_RENTITY_ID", "0"))
    _sub(root, "submission_code", "E")                       # electronic
    _sub(root, "report_code", "STR")
    _sub(root, "entity_reference", f"SENTINEL-{report.id or txn.transaction_id}")
    _sub(root, "submission_date", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"))
    _sub(root, "currency_code_local", reporting_currency())
    person = _sub(root, "reporting_person")
    first, _, last = os.getenv("GOAML_REPORTING_PERSON", "Compliance Officer").partition(" ")
    _sub(person, "first_name", first or "Compliance")
    _sub(person, "last_name", last or "Officer")
    typ = _typology(assessment)
    _sub(root, "reason", (report.narrative or "")[:4000] + (f"\n\nTypology: {typ['name']}" if typ else ""))
    _sub(root, "action", report.resolution_notes or "Payment reviewed; customer and receiving institution contacted.")
    t = _sub(root, "transaction")
    _sub(t, "transactionnumber", txn.transaction_id)
    _sub(t, "transaction_location", txn.location or "")
    _sub(t, "transaction_description", (txn.description or "")[:4000])
    _sub(t, "date_transaction", (txn.timestamp or "")[:19])
    _sub(t, "transmode_code", _TRANSMODE.get((txn.channel or "").upper(), "E"))
    _sub(t, "amount_local", f"{amount_in_reporting(txn):.2f}")
    origin = _sub(t, "t_from_my_client")
    _sub(origin, "from_funds_code", "K" if (txn.channel or "").upper() == "CASH" else "A")
    if (txn.currency or "") != reporting_currency():
        foreign = _sub(origin, "from_foreign_currency")
        _sub(foreign, "foreign_currency_code", txn.currency)
        _sub(foreign, "foreign_amount", f"{txn.amount:.2f}")
        _sub(foreign, "foreign_exchange_rate", f"{(txn.fx_rate or 1.0):.6f}")
    account = _sub(origin, "from_account")
    _sub(account, "account", txn.sender_id)
    if txn.sender_name:
        _sub(account, "account_name", txn.sender_name)
    _sub(origin, "from_country", txn.sender_country or "")
    dest = _sub(t, "t_to")
    _sub(dest, "to_funds_code", "A")
    to_account = _sub(dest, "to_account")
    _sub(to_account, "account", txn.receiver_id)
    if txn.receiver_name:
        _sub(to_account, "account_name", txn.receiver_name)
    _sub(dest, "to_country", txn.receiver_country or "")
    indicators = _sub(root, "report_indicators")
    for reason in (stored_reasons(assessment) if assessment else [])[:10]:
        if reason.get("points", 0) > 0:
            _sub(indicators, "indicator", reason["code"])
    ET.indent(root)
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8")


def goaml_zip(session: Session, start_date: Optional[str] = None, end_date: Optional[str] = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for report, txn, assessment in confirmed_cases(session, start_date, end_date):
            archive.writestr(f"STR_{txn.transaction_id}.xml", goaml_report(report, txn, assessment))
    return buffer.getvalue()


# FinCEN SAR form categories (Part II, items 29-38) for each typology family / code.
FINCEN_CATEGORY = {
    "INVOICE_REDIRECTION": "Fraud - Business email compromise", "CEO_FRAUD": "Fraud - Business email compromise",
    "ELDER_EXPLOITATION": "Fraud - Elder financial exploitation", "ROMANCE": "Fraud - Other (romance scam)",
    "INVESTMENT": "Fraud - Other (investment scam)", "SIM_SWAP": "Cyber event - Account takeover",
    "PHISHING_ATO": "Cyber event - Account takeover", "REMOTE_ACCESS_ATO": "Cyber event - Account takeover",
    "MALWARE": "Cyber event - Malware", "CNP": "Fraud - Credit/debit card", "CARD_TESTING": "Fraud - Credit/debit card",
    "SKIMMING": "Fraud - Credit/debit card", "SYNTHETIC_ID": "Identification/documentation - Synthetic identity",
    "MONEY_MULE": "Money laundering - Funnel account", "STRUCTURING": "Structuring - Transactions below CTR threshold",
    "SANCTIONS_EVASION": "Other suspicious activity - Sanctions evasion",
    "CRYPTO_CASH_OUT": "Money laundering - Suspicious use of virtual currency",
}


def _fincen_category(typ: Optional[Dict], channel: str) -> str:
    if typ and typ["code"] in FINCEN_CATEGORY:
        return FINCEN_CATEGORY[typ["code"]]
    if typ and typ["family"] == "APP_SCAM":
        return "Fraud - Wire" if channel.upper() in ("SWIFT", "WIRE") else "Fraud - ACH" if channel.upper() == "ACH" \
            else "Fraud - Other (authorized push payment scam)"
    return "Other suspicious activity"


def fincen_sar_csv(session: Session, start_date: Optional[str] = None, end_date: Optional[str] = None) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["filing_type", "transaction_id", "subject_account", "subject_name", "subject_country", "counterparty_account",
                     "counterparty_name", "counterparty_country", "activity_date", "amount_usd", "original_amount",
                     "original_currency", "suspicious_activity_category", "typology", "instrument", "narrative",
                     "case_reference"])
    for report, txn, assessment in confirmed_cases(session, start_date, end_date):
        typ = _typology(assessment)
        writer.writerow(["Initial report", txn.transaction_id, txn.sender_id, txn.sender_name or "", txn.sender_country or "",
                         txn.receiver_id, txn.receiver_name or "", txn.receiver_country or "", (txn.timestamp or "")[:10],
                         f"{amount_in_reporting(txn):.2f}", f"{txn.amount:.2f}", txn.currency,
                         _fincen_category(typ, txn.channel or ""), typ["name"] if typ else "", txn.channel,
                         (report.narrative or "").replace("\n", " ")[:17000], report.id or txn.transaction_id])
    return out.getvalue()


def uk_sar_csv(session: Session, start_date: Optional[str] = None, end_date: Optional[str] = None) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["case_reference", "transaction_id", "date", "amount_gbp", "original_amount", "original_currency",
                     "subject_account", "subject_name", "beneficiary_account", "beneficiary_name",
                     "beneficiary_country", "typology", "daml_needed", "reason_for_suspicion"])
    for report, txn, assessment in confirmed_cases(session, start_date, end_date):
        typ = _typology(assessment)
        held = report.status != "DISPUTE_APPROVED" and (report.resolution_notes or "").lower().find("released") < 0
        writer.writerow([report.id or "", txn.transaction_id, (txn.timestamp or "")[:10],
                         f"{amount_in_reporting(txn):.2f}", f"{txn.amount:.2f}", txn.currency, txn.sender_id,
                         txn.sender_name or "", txn.receiver_id, txn.receiver_name or "", txn.receiver_country or "",
                         typ["name"] if typ else "", "yes" if held else "no",
                         (report.narrative or "").replace("\n", " ")[:4000]])
    return out.getvalue()


class GoAMLReporter:
    media_type, extension = "application/zip", "zip"

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> bytes:  # name kept by the protocol
        return goaml_zip(session, start_date, end_date)


class FinCENSARReporter:
    media_type, extension = "text/csv", "csv"

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> str:
        return fincen_sar_csv(session, start_date, end_date)


class UKSARReporter:
    media_type, extension = "text/csv", "csv"

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> str:
        return uk_sar_csv(session, start_date, end_date)
