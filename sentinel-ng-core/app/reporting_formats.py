"""Suspicious-transaction report formats used outside Nigeria.

* **goAML XML** (UNODC): the reporting system of the financial intelligence units of more than
  60 countries, among them Nigeria (NFIU), Germany, Ireland, Luxembourg, Belgium, the
  Netherlands, the UAE, Kenya, Ghana, South Africa, New Zealand and Mexico. One ``<report>``
  per case, bundled in a ZIP for upload. Each FIU publishes its own schema variant and code
  lists: set ``GOAML_RENTITY_ID`` (your reporting-entity ID), ``GOAML_REPORTING_PERSON`` and
  check the file against your FIU's XSD before the first submission.
* **FinCEN SAR XML batch** (United States): the BSA E-Filing batch format (``fc2:EFilingBatchXML``,
  form type SARX) built from FinCEN's SAR XML user guide: transmitter, transmitter contact, filing
  institution, contact office, institution where the activity occurred and subject parties, the
  suspicious-activity classification codes, and the narrative in 4,000-character blocks. Filer
  details come from ``FINCEN_*`` settings. Validate against ``EFL_SARXBatchSchema.xsd`` and FinCEN's
  test submission before production filing. A CSV worksheet is also available (``fincen_worksheet``).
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


def _json_env(name: str) -> Dict[str, str]:
    import json

    try:
        value = json.loads(os.getenv(name, "{}") or "{}")
        return value if isinstance(value, dict) else {}
    except ValueError:
        return {}


def _indicator_map() -> Dict[str, str]:
    return _json_env("GOAML_INDICATOR_MAP")


def _home_country() -> str:
    if os.getenv("GOAML_COUNTRY"):
        return os.getenv("GOAML_COUNTRY")
    try:
        from .jurisdictions import get_jurisdiction
        return (list(getattr(get_jurisdiction(), "countries", None) or []) or ["-"])[0]
    except Exception:  # noqa: BLE001 - a report must still render without a pack
        return "-"


def goaml_report(report: InvestigationReport, txn: Transaction, assessment: Optional[RiskAssessment]) -> bytes:
    """One goAML STR in the element order of the goAML schema.

    Lookup codes (transmode, funds, country "unknown" marker, indicators) are each FIU's own tables: the
    defaults are placeholders, set GOAML_TRANSMODE_MAP / GOAML_FUNDS_CODES / GOAML_INDICATOR_MAP (JSON) and
    GOAML_DEFAULT_INDICATOR from your FIU's lookup list. Both accounts are written as plain t_from / t_to:
    the full my_client blocks need KYC fields (account type and status, signatory details) that live in core
    banking, so the analyst completes them in goAML Web after uploading, or the bank's own integration does.
    """
    from .fx import reporting_currency

    channel = (txn.channel or "").upper()
    fiu_modes = _json_env("GOAML_TRANSMODE_MAP")   # the FIU's own codes win over the built-in placeholders
    funds = {"ACCOUNT": "A", "CASH": "K", **_json_env("GOAML_FUNDS_CODES")}
    unknown_country = os.getenv("GOAML_UNKNOWN_COUNTRY", "-")

    root = ET.Element("report")
    _sub(root, "rentity_id", os.getenv("GOAML_RENTITY_ID", "0"))
    if os.getenv("GOAML_RENTITY_BRANCH"):
        _sub(root, "rentity_branch", os.getenv("GOAML_RENTITY_BRANCH"))
    _sub(root, "submission_code", "E")                       # electronic
    _sub(root, "report_code", os.getenv("GOAML_REPORT_CODE", "STR"))
    _sub(root, "entity_reference", f"SENTINEL-{report.id or txn.transaction_id}")
    _sub(root, "submission_date", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"))
    _sub(root, "currency_code_local", reporting_currency())
    person = _sub(root, "reporting_person")
    first, _, last = os.getenv("GOAML_REPORTING_PERSON", "Compliance Officer").partition(" ")
    _sub(person, "first_name", first or "Compliance")
    _sub(person, "last_name", last or "Officer")
    typ = _typology(assessment)
    _sub(root, "reason", ((report.narrative or "See case file.")[:3900]
                          + (f"\n\nTypology: {typ['name']}" if typ else "")))
    _sub(root, "action", (report.resolution_notes
                          or "Payment reviewed; customer and receiving institution contacted.")[:4000])
    t = _sub(root, "transaction")
    _sub(t, "transactionnumber", txn.transaction_id)
    _sub(t, "transaction_location", (txn.location or "Electronic")[:255])
    _sub(t, "transaction_description", (txn.description or f"{channel or 'Electronic'} transfer")[:4000])
    _sub(t, "date_transaction", (txn.timestamp or "")[:19])
    _sub(t, "transmode_code", fiu_modes.get(channel) or fiu_modes.get("DEFAULT") or _TRANSMODE.get(channel, "E"))
    _sub(t, "amount_local", f"{amount_in_reporting(txn):.2f}")
    inbound = (txn.direction or "outflow") == "inflow"     # which side holds the account at this bank
    funds_code = funds["CASH"] if channel == "CASH" else funds["ACCOUNT"]
    origin = _sub(t, "t_from")
    _sub(origin, "from_funds_code", funds_code)
    if (txn.currency or "") != reporting_currency():
        foreign = _sub(origin, "from_foreign_currency")
        _sub(foreign, "foreign_currency_code", txn.currency)
        _sub(foreign, "foreign_amount", f"{txn.amount:.2f}")
        _sub(foreign, "foreign_exchange_rate", f"{(txn.fx_rate or 1.0):.6f}")
    _goaml_account(_sub(origin, "from_account"), txn.sender_id, txn.sender_name, ours=not inbound)
    _sub(origin, "from_country", txn.sender_country or (_home_country() if not inbound else unknown_country))
    dest = _sub(t, "t_to")
    _sub(dest, "to_funds_code", funds["ACCOUNT"])
    _goaml_account(_sub(dest, "to_account"), txn.receiver_id, txn.receiver_name, ours=inbound)
    _sub(dest, "to_country", txn.receiver_country or (_home_country() if inbound else unknown_country))
    # report_indicators is mandatory in goAML; the codes are the FIU's own list
    mapping = _indicator_map()
    codes = [r["code"] for r in (stored_reasons(assessment) if assessment else []) if r.get("points", 0) > 0]
    if typ:
        codes.insert(0, typ["code"])
    mapped = list(dict.fromkeys(mapping[c] for c in codes if c in mapping))
    if not mapped and os.getenv("GOAML_DEFAULT_INDICATOR"):
        mapped = [os.getenv("GOAML_DEFAULT_INDICATOR")]
    if mapped:
        indicators = _sub(root, "report_indicators")
        for code in mapped[:10]:
            _sub(indicators, "indicator", code)
    ET.indent(root)
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8")


def _goaml_account(node: ET.Element, account: str, name: Optional[str], ours: bool) -> None:
    """t_account in schema order: institution_name, (institution_code | swift), non_bank_institution, ..."""
    from .fx import reporting_currency

    if ours:
        _sub(node, "institution_name", os.getenv("GOAML_INSTITUTION_NAME", "Reporting institution"))
        if os.getenv("GOAML_INSTITUTION_CODE"):
            _sub(node, "institution_code", os.getenv("GOAML_INSTITUTION_CODE"))
        elif os.getenv("GOAML_SWIFT"):
            _sub(node, "swift", os.getenv("GOAML_SWIFT"))
    else:
        _sub(node, "institution_name", os.getenv("GOAML_UNKNOWN_INSTITUTION", "Unknown"))
    _sub(node, "non_bank_institution", "false")
    if ours and os.getenv("GOAML_BRANCH"):
        _sub(node, "branch", os.getenv("GOAML_BRANCH"))
    _sub(node, "account", account)
    if ours:
        _sub(node, "currency_code", reporting_currency())
    if name:
        _sub(node, "account_name", name)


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


# (SuspiciousActivityTypeID, SuspiciousActivitySubtypeID, other-text) per typology: FinCEN SAR XML user guide
FINCEN_CLASSIFICATION = {
    "ADVANCE_FEE": [(3, 322, None)], "PRIZE_LOTTERY": [(3, 322, None)], "LOAN_APP": [(3, 322, None)],
    "RECOVERY": [(3, 322, None)], "INVESTMENT": [(3, 3999, "Investment scam")],
    "ROMANCE": [(3, 3999, "Romance scam")], "PURCHASE": [(3, 3999, "Purchase scam")],
    "INVOICE_REDIRECTION": [(3, 3999, "Business email compromise")], "CEO_FRAUD": [(3, 3999, "Business email compromise")],
    "PAYROLL_DIVERSION": [(3, 3999, "Business email compromise (payroll diversion)")],
    "CNP": [(3, 305, None)], "CARD_TESTING": [(3, 305, None)], "SKIMMING": [(3, 305, None)],
    "SIM_SWAP": [(9, 920, None), (11, 1102, None)], "PHISHING_ATO": [(9, 920, None), (11, 1102, None)],
    "REMOTE_ACCESS_ATO": [(9, 920, None), (11, 1102, None)], "MALWARE": [(9, 920, None), (11, 1102, None)],
    "ELDER_EXPLOITATION": [(9, 921, None)], "MONEY_MULE": [(8, 824, None)],
    "STRUCTURING": [(1, 1999, "Payments split below the reporting threshold")],
    "SANCTIONS_EVASION": [(9, 9999, "Possible sanctions evasion")],
    "CRYPTO_CASH_OUT": [(9, 9999, "Suspicious use of virtual currency")],
    "LAYERING": [(9, 9999, "Layering through round-trip or scatter-gather payments")],
}


def _fincen_classes(typ: Optional[Dict], channel: str) -> List[Tuple[int, int, Optional[str]]]:
    classes = list(FINCEN_CLASSIFICATION.get(typ["code"], [])) if typ else []
    rail = channel.upper()
    if rail in ("SWIFT", "WIRE", "FEDWIRE"):
        classes.append((3, 312, None))
    elif rail == "ACH":
        classes.append((3, 320, None))
    if not classes:
        classes.append((3, 3999, (typ or {}).get("name") or "Authorized push payment scam"))
    return list(dict.fromkeys(classes))


# EFL_SARXBatchSchema.xsd declares every element as an xs:sequence: the plain fields of a type come first,
# in alphabetical order, then the nested blocks in this fixed order. Building in form order and sorting once
# at the end keeps the generator readable and the output valid (tests/test_regulator_schemas.py checks it).
_FINCEN_BLOCK_ORDER = {tag: i for i, tag in enumerate((
    "Activity",
    "ActivityAssociation", "ActivitySupportDocument", "Party", "SuspiciousActivity", "ActivityIPAddress",
    "CyberEventIndicators", "Assets", "AssetsAttribute", "ActivityNarrativeInformation",
    "PartyName", "Address", "PhoneNumber", "PartyIdentification", "OrganizationClassificationTypeSubtype",
    "PartyOccupationBusiness", "ElectronicAddress", "PartyAssociation", "PartyAccountAssociation", "Account",
    "SuspiciousActivityClassification",
))}


def _fincen_schema_order(node: ET.Element) -> None:
    def key(child: ET.Element):
        local = child.tag.rsplit("}", 1)[-1]
        if len(child) == 0 and local not in _FINCEN_BLOCK_ORDER:
            return (0, local, 0)
        return (1, "", _FINCEN_BLOCK_ORDER.get(local, len(_FINCEN_BLOCK_ORDER)))
    node[:] = sorted(node, key=key)   # stable: repeated blocks keep their order
    for child in node:
        _fincen_schema_order(child)


def fincen_sar_xml(session: Session, start_date: Optional[str] = None, end_date: Optional[str] = None) -> bytes:
    """One SARX batch: an Activity per confirmed case."""
    ns = "www.fincen.gov/base"
    ET.register_namespace("fc2", ns)
    q = lambda tag: f"{{{ns}}}{tag}"  # noqa: E731
    seq = [0]

    def nxt() -> str:
        seq[0] += 1
        return str(seq[0])

    def el(parent, tag, text=None, seqnum=False):
        node = ET.SubElement(parent, q(tag))
        if seqnum:
            node.set("SeqNum", nxt())
        if text is not None:
            node.text = str(text)
        return node

    env = lambda k, d="": os.getenv(f"FINCEN_{k}", d)  # noqa: E731

    def party(activity, type_code, full_name=None, last=None, first=None, address=True, tin=None, tin_type=None,
              phone=None, regulator=False, org=False, unknown_subject=False):
        p = el(activity, "Party", seqnum=True)
        el(p, "ActivityPartyTypeCode", type_code)
        if regulator:
            el(p, "PrimaryRegulatorTypeCode", env("PRIMARY_REGULATOR", "4"))
        name = el(p, "PartyName", seqnum=True)
        el(name, "PartyNameTypeCode", "L")
        if full_name:
            el(name, "RawPartyFullName", full_name[:150])
        elif last:
            el(name, "RawEntityIndividualLastName", last[:150])
            if first:
                el(name, "RawIndividualFirstName", first[:35])
            else:
                el(name, "FirstNameUnknownIndicator", "Y")
        else:
            el(name, "EntityLastNameUnknownIndicator", "Y")
            el(name, "FirstNameUnknownIndicator", "Y")
        if address:
            a = el(p, "Address", seqnum=True)
            if unknown_subject:
                for tag in ("CityUnknownIndicator", "CountryCodeUnknownIndicator", "StateCodeUnknownIndicator",
                            "StreetAddressUnknownIndicator", "ZIPCodeUnknownIndicator"):
                    el(a, tag, "Y")
            else:
                el(a, "RawCityText", env("CITY"))
                el(a, "RawCountryCodeText", env("COUNTRY", "US"))
                el(a, "RawStateCodeText", env("STATE"))
                el(a, "RawStreetAddress1Text", env("STREET"))
                el(a, "RawZIPCode", env("ZIP"))
        if phone:
            ph = el(p, "PhoneNumber", seqnum=True)
            el(ph, "PhoneNumberText", "".join(c for c in phone if c.isdigit()))
        if tin is not None:
            ident = el(p, "PartyIdentification", seqnum=True)
            el(ident, "PartyIdentificationNumberText", tin)
            el(ident, "PartyIdentificationTypeCode", tin_type)
        if org:
            o = el(p, "OrganizationClassificationTypeSubtype", seqnum=True)
            el(o, "OrganizationTypeID", "2")  # depository institution
        return p

    cases = confirmed_cases(session, start_date, end_date)
    root = ET.Element(q("EFilingBatchXML"))
    el(root, "FormTypeCode", "SARX")
    total, subjects = 0, 0
    for report, txn, assessment in cases:
        typ = _typology(assessment)
        amount = int(round(amount_in_reporting(txn)))
        total += amount
        activity = el(root, "Activity", seqnum=True)
        el(activity, "FilingDateText", datetime.now(timezone.utc).strftime("%Y%m%d"))
        assoc = el(activity, "ActivityAssociation", seqnum=True)
        el(assoc, "InitialReportIndicator", "Y")
        bank = env("FILER_NAME", "Reporting institution")
        transmitter = party(activity, "35", full_name=env("TRANSMITTER_NAME", bank), phone=env("PHONE"))
        for number, kind in ((env("TRANSMITTER_TIN", env("FILER_TIN")), "4"), (env("TRANSMITTER_TCC"), "28")):
            ident = el(transmitter, "PartyIdentification", seqnum=True)   # TIN (4) and TCC (28)
            el(ident, "PartyIdentificationNumberText", number)
            el(ident, "PartyIdentificationTypeCode", kind)
        party(activity, "37", full_name=env("TRANSMITTER_CONTACT", "Compliance Officer"), address=False)
        party(activity, "30", full_name=bank, tin=env("FILER_TIN"), tin_type="2", regulator=True, org=True)
        party(activity, "8", full_name=env("CONTACT_OFFICE", "BSA Compliance"), address=False, phone=env("PHONE"))
        branch = party(activity, "34", full_name=bank, tin=env("FILER_TIN"), tin_type="2", regulator=True, org=True)
        el(branch, "NoBranchActivityInvolvedIndicator", "Y")
        # The subject is the receiving account either way: the scammer's payee when our customer paid,
        # or our own customer when they received the money as a mule.
        name, account = txn.receiver_name, txn.receiver_id
        last, _, first = (name or "").rpartition(" ") if name and " " in name else (name, "", None)
        subject = party(activity, "33", last=last or name, first=first or None, unknown_subject=True)
        sid = el(subject, "PartyIdentification", seqnum=True)
        el(sid, "TINUnknownIndicator", "Y")
        form = el(subject, "PartyIdentification", seqnum=True)
        el(form, "IdentificationPresentUnknownIndicator", "Y")
        el(subject, "PayeeReceiverIndicator", "Y")
        assoc_acct = el(subject, "PartyAccountAssociation", seqnum=True)
        el(assoc_acct, "PartyAccountAssociationTypeCode", "7")          # activity affected account
        held = el(assoc_acct, "Party", seqnum=True)
        el(held, "ActivityPartyTypeCode", "41")
        if (txn.receiver_country or "US").upper() != "US":
            el(held, "NonUSFinancialInstitutionIndicator", "Y")        # "Y" or absent: the schema has no "N"
        acct = el(held, "Account", seqnum=True)
        el(acct, "AccountNumberText", account)
        held_at = el(acct, "PartyAccountAssociation", seqnum=True)
        el(held_at, "PartyAccountAssociationTypeCode", "5")             # institution in which account is held
        subjects += 1
        sa = el(activity, "SuspiciousActivity", seqnum=True)
        day = (txn.timestamp or "")[:10].replace("-", "")
        el(sa, "SuspiciousActivityFromDateText", day)
        el(sa, "SuspiciousActivityToDateText", day)
        el(sa, "TotalSuspiciousAmountText", amount)
        for type_id, subtype_id, other in _fincen_classes(typ, txn.channel or ""):
            c = el(sa, "SuspiciousActivityClassification", seqnum=True)
            el(c, "SuspiciousActivitySubtypeID", subtype_id)
            el(c, "SuspiciousActivityTypeID", type_id)
            if other:
                el(c, "OtherSuspiciousActivityTypeText", other[:50])
        narrative = (report.narrative or "").strip() or "See case file."
        if typ:
            narrative += f" Typology: {typ['name']}."
        narrative += (f" Transaction {txn.transaction_id} on {(txn.timestamp or '')[:10]}: {txn.currency} "
                      f"{txn.amount:,.2f} from account {txn.sender_id} to account {txn.receiver_id}"
                      + (f" ({txn.receiver_name})" if txn.receiver_name else "") + ".")
        for i in range(0, min(len(narrative), 20_000), 4_000):
            block = el(activity, "ActivityNarrativeInformation", seqnum=True)
            el(block, "ActivityNarrativeSequenceNumber", i // 4_000 + 1)
            el(block, "ActivityNarrativeText", narrative[i:i + 4_000])
    root.set("ActivityCount", str(len(cases)))
    root.set("TotalAmount", str(total))
    root.set("PartyCount", str(subjects))
    root.set("ActivityAttachmentCount", "0")
    root.set("AttachmentCount", "0")
    _fincen_schema_order(root)
    ET.indent(root)
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8")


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


def str_worksheet_csv(session: Session, start_date: Optional[str] = None, end_date: Optional[str] = None) -> str:
    """Generic suspicious-transaction worksheet for FIUs with their own portals (FIU-IND FINnet, COAF SISCOAF)."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["case_reference", "transaction_id", "date", "amount", "currency", "amount_reporting",
                     "sender_account", "sender_name", "receiver_account", "receiver_name", "receiver_country",
                     "channel", "typology", "indicators", "narrative"])
    for report, txn, assessment in confirmed_cases(session, start_date, end_date):
        typ = _typology(assessment)
        indicators = ";".join(r["code"] for r in (stored_reasons(assessment) if assessment else [])
                              if r.get("points", 0) > 0)
        writer.writerow([report.id or "", txn.transaction_id, (txn.timestamp or "")[:10], f"{txn.amount:.2f}",
                         txn.currency, f"{amount_in_reporting(txn):.2f}", txn.sender_id, txn.sender_name or "",
                         txn.receiver_id, txn.receiver_name or "", txn.receiver_country or "", txn.channel,
                         typ["name"] if typ else "", indicators, (report.narrative or "").replace("\n", " ")[:4000]])
    return out.getvalue()


class STRWorksheetReporter:
    media_type, extension = "text/csv", "csv"

    def __init__(self, fiu: str = "FIU"):
        self.fiu = fiu

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> str:
        return str_worksheet_csv(session, start_date, end_date)


class GoAMLReporter:
    media_type, extension = "application/zip", "zip"

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> bytes:  # name kept by the protocol
        return goaml_zip(session, start_date, end_date)


class FinCENSARXMLReporter:
    media_type, extension = "application/xml", "xml"

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> bytes:
        return fincen_sar_xml(session, start_date, end_date)


class FinCENSARReporter:
    """CSV worksheet with the same content, for teams preparing filings by hand."""
    media_type, extension = "text/csv", "csv"

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> str:
        return fincen_sar_csv(session, start_date, end_date)


class UKSARReporter:
    media_type, extension = "text/csv", "csv"

    def export_regulatory_csv(self, session, start_date=None, end_date=None) -> str:
        return uk_sar_csv(session, start_date, end_date)


FORMATS = {"goaml": GoAMLReporter, "fincen": FinCENSARXMLReporter, "fincen_worksheet": FinCENSARReporter,
           "uk_sar": UKSARReporter, "str_worksheet": STRWorksheetReporter}
