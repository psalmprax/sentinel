"""goAML Suspicious Transaction Reports, in the element order of the goAML 5 schema.

Each FIU customises goAML: its lookup tables (transaction modes, funds types, account types and statuses,
contact and identification types, legal forms, indicators) and some patterns are its own. SentinelNG maps its
canonical values to the FIU's codes through one setting:

    GOAML_LOOKUPS='{...}'  or  GOAML_LOOKUPS_PATH=/etc/sentinel/goaml_lookups.json

docs/goaml/lookups.example.json lists every key (it holds one published FIU's codes, as an example only).
In production an export refuses to run until every required key is set: a report with a guessed code would
be rejected by the FIU or, worse, accepted with the wrong meaning.

The bank's own customer is written in full (t_from_my_client / t_to_my_client) when a customer profile is
available (app/customer_profiles.py). Otherwise the plain blocks are used, and the export's MANIFEST.json lists
those reports and what is missing, so they are completed in goAML Web or the profile is loaded first.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple
from xml.etree import ElementTree as ET

from .customer_profiles import Address, CustomerProfile, Entity, Person, Phone

# Development placeholders only: never used in production (see required_lookup_errors).
_DEV_LOOKUPS: Dict = {
    "transmode": {"DEFAULT": "E", "SWIFT": "W", "ATM": "A", "POS": "P", "CARD": "C", "CASH": "K"},
    "funds": {"ACCOUNT": "A", "CASH": "K"},
    "account_type": {"current": "C", "savings": "S", "wallet": "W", "card": "R", "loan": "L", "deposit": "D",
                     "other": "O"},
    "account_status": {"ACTIVE": "A", "DORMANT": "D", "INACTIVE": "I", "FROZEN": "F", "CLOSED": "C"},
    "contact_type": {"private": "P", "business": "B"},
    "communication_type": {"mobile": "M", "landline": "L"},
    "identifier_type": {"passport": "P", "national_id": "N", "drivers_licence": "D", "tax_id": "T",
                        "birth_certificate": "B", "other": "O"},
    "legal_form": {"private_limited": "L", "public_limited": "P", "partnership": "R", "sole_trader": "S",
                   "ngo": "N", "government": "G", "other": "O"},
    "gender": {"F": "F", "M": "M", "O": "O"},
    "signatory_role": "A",
    "director_role": "D",
    "unknown_country": "-",
    "default_indicator": "",
    "indicators": {},
}

# What a production export needs, as (section, keys); a string section needs a non-empty value.
_REQUIRED: List[Tuple[str, Tuple[str, ...]]] = [
    ("transmode", ("DEFAULT",)),
    ("funds", ("ACCOUNT", "CASH")),
    ("account_type", ("current", "savings", "wallet", "card", "loan", "deposit", "other")),
    ("account_status", ("ACTIVE", "DORMANT", "INACTIVE", "FROZEN", "CLOSED")),
    ("contact_type", ("private", "business")),
    ("communication_type", ("mobile", "landline")),
    ("identifier_type", ("passport", "national_id", "drivers_licence", "tax_id", "birth_certificate", "other")),
    ("legal_form", ("private_limited", "public_limited", "partnership", "sole_trader", "ngo", "government", "other")),
    ("gender", ("F", "M", "O")),
    ("signatory_role", ()),
    ("director_role", ()),
    ("unknown_country", ()),
    ("default_indicator", ()),
]
_BIC = re.compile(r"^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$")


def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


def configured_lookups() -> Dict:
    """The operator's lookups: GOAML_LOOKUPS(_PATH), plus the older single-purpose settings."""
    data: Dict = {}
    path = os.getenv("GOAML_LOOKUPS_PATH", "").strip()
    if path:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    elif os.getenv("GOAML_LOOKUPS", "").strip():
        data = json.loads(os.environ["GOAML_LOOKUPS"])
    legacy = {"transmode": "GOAML_TRANSMODE_MAP", "funds": "GOAML_FUNDS_CODES", "indicators": "GOAML_INDICATOR_MAP"}
    for key, env in legacy.items():
        if os.getenv(env, "").strip() and key not in data:
            data[key] = json.loads(os.environ[env])
    for key, env in (("default_indicator", "GOAML_DEFAULT_INDICATOR"), ("unknown_country", "GOAML_UNKNOWN_COUNTRY")):
        if os.getenv(env, "").strip() and key not in data:
            data[key] = os.environ[env].strip()
    return data


def required_lookup_errors() -> List[str]:
    """Settings a production goAML export is missing (empty = ready)."""
    errors = []
    try:
        lookups = configured_lookups()
    except (OSError, ValueError) as exc:
        return [f"GOAML_LOOKUPS could not be read: {exc}"]
    for section, keys in _REQUIRED:
        value = lookups.get(section)
        if not keys:
            if not isinstance(value, str) or not value.strip():
                errors.append(f"GOAML_LOOKUPS.{section}")
            continue
        missing = [k for k in keys if not isinstance(value, dict) or not str(value.get(k, "")).strip()]
        if missing:
            errors.append(f"GOAML_LOOKUPS.{section}: {', '.join(missing)}")
    for env in ("GOAML_RENTITY_ID", "GOAML_INSTITUTION_NAME"):
        if not os.getenv(env, "").strip():
            errors.append(env)
    if not (os.getenv("GOAML_SWIFT", "").strip() or os.getenv("GOAML_INSTITUTION_CODE", "").strip()):
        errors.append("GOAML_SWIFT or GOAML_INSTITUTION_CODE")
    return errors


class Lookups:
    def __init__(self) -> None:
        data = configured_lookups()
        self.data = data if _production() else {**_DEV_LOOKUPS, **data}

    def code(self, section: str, key: str) -> str:
        table = self.data.get(section) or {}
        return str(table.get(key) or table.get("DEFAULT") or "")

    def value(self, key: str) -> str:
        return str(self.data.get(key) or "")


def _sub(parent: ET.Element, tag: str, text=None) -> ET.Element:
    el = ET.SubElement(parent, tag)
    if text is not None:
        el.text = str(text)
    return el


def _date(value: Optional[str]) -> Optional[str]:
    """goAML dates are xs:dateTime."""
    if not value:
        return None
    return value[:10] + "T00:00:00" if len(value) <= 10 else value[:19]


def _phones(parent: ET.Element, phone: Optional[Phone], look: Lookups, business: bool = False) -> None:
    if not phone:
        return
    node = _sub(_sub(parent, "phones"), "phone")
    _sub(node, "tph_contact_type", look.code("contact_type", "business" if business else "private"))
    _sub(node, "tph_communication_type", look.code("communication_type", phone.type))
    if phone.country_prefix:
        _sub(node, "tph_country_prefix", phone.country_prefix)
    _sub(node, "tph_number", re.sub(r"[^0-9]", "", phone.number))


def _address(parent: ET.Element, address: Address, look: Lookups) -> None:
    node = _sub(_sub(parent, "addresses"), "address")
    _sub(node, "address_type", look.code("contact_type", address.type))
    _sub(node, "address", address.line1)
    _sub(node, "city", address.city)
    if address.postcode:
        _sub(node, "zip", address.postcode)
    _sub(node, "country_code", address.country)
    if address.state:
        _sub(node, "state", address.state)


def _identification(parent: ET.Element, person: Person, look: Lookups) -> None:
    ident = person.identification
    if not ident:
        return
    node = _sub(parent, "identification")
    _sub(node, "type", look.code("identifier_type", ident.type))
    _sub(node, "number", ident.number)
    if ident.issue_date:
        _sub(node, "issue_date", _date(ident.issue_date))
    if ident.expiry_date:
        _sub(node, "expiry_date", _date(ident.expiry_date))
    _sub(node, "issue_country", ident.issue_country.upper())


def person_missing(person: Person) -> List[str]:
    """Fields t_person_my_client requires that the profile lacks."""
    need = {"birth_date": person.birth_date, "nationality": person.nationality, "residence": person.residence,
            "address": person.address, "occupation": person.occupation}
    return [k for k, v in need.items() if not v]


def _person_my_client(parent: ET.Element, tag: str, person: Person, look: Lookups) -> None:
    node = _sub(parent, tag)
    if person.gender:
        _sub(node, "gender", look.code("gender", person.gender))
    _sub(node, "first_name", person.first_name)
    if person.middle_name:
        _sub(node, "middle_name", person.middle_name)
    _sub(node, "last_name", person.last_name)
    _sub(node, "birthdate", _date(person.birth_date))
    if person.identification and person.identification.type == "national_id":
        _sub(node, "id_number", person.identification.number)
    _sub(node, "nationality1", person.nationality.upper())
    _sub(node, "residence", person.residence.upper())
    _phones(node, person.phone, look)
    _address(node, person.address, look)
    if person.email:
        _sub(node, "email", person.email)
    _sub(node, "occupation", person.occupation)
    if person.employer_name:
        _sub(node, "employer_name", person.employer_name)
    _identification(node, person, look)
    if person.tax_number:
        _sub(node, "tax_number", person.tax_number)


def _entity_my_client(parent: ET.Element, entity: Entity, look: Lookups) -> None:
    node = _sub(parent, "t_entity")
    _sub(node, "name", entity.name)
    _sub(node, "incorporation_legal_form", look.code("legal_form", entity.legal_form))
    if entity.incorporation_number:
        _sub(node, "incorporation_number", entity.incorporation_number)
    _sub(node, "business", entity.business)
    _phones(node, entity.phone, look, business=True)
    _address(node, entity.address, look)
    _sub(node, "incorporation_country_code", entity.incorporation_country.upper())
    for director in entity.directors[:10]:
        d = _sub(node, "director_id")
        if director.gender:
            _sub(d, "gender", look.code("gender", director.gender))
        _sub(d, "first_name", director.first_name)
        if director.middle_name:
            _sub(d, "middle_name", director.middle_name)
        _sub(d, "last_name", director.last_name)
        if director.birth_date:
            _sub(d, "birthdate", _date(director.birth_date))
        if director.nationality:
            _sub(d, "nationality1", director.nationality.upper())
        if director.residence:
            _sub(d, "residence", director.residence.upper())
        _sub(d, "role", look.value("director_role"))
    if entity.incorporation_date:
        _sub(node, "incorporation_date", _date(entity.incorporation_date))
    if entity.tax_number:
        _sub(node, "tax_number", entity.tax_number)


def profile_missing(profile: CustomerProfile) -> List[str]:
    missing = []
    if profile.is_person:
        missing += [f"holder.{m}" for m in person_missing(profile.holder)]
    elif not profile.holder.directors:
        missing.append("holder.directors")
    for i, person in enumerate(profile.signatories):
        missing += [f"signatories[{i}].{m}" for m in person_missing(person)]
    return missing


def _institution(node: ET.Element, name: Optional[str], code: Optional[str], look: "Lookups") -> None:
    _sub(node, "institution_name", (name or "Unknown")[:255])
    code = (code or "").strip().upper()
    if _BIC.match(code):
        _sub(node, "swift", code)
    elif code.isdigit() and look.data.get("accepts_institution_code", True) is not False:
        _sub(node, "institution_code", code)          # some FIUs accept only SWIFT codes here


def _own_institution(node: ET.Element) -> None:
    _sub(node, "institution_name", os.getenv("GOAML_INSTITUTION_NAME", "Reporting institution"))
    if os.getenv("GOAML_INSTITUTION_CODE"):
        _sub(node, "institution_code", os.getenv("GOAML_INSTITUTION_CODE"))
    elif os.getenv("GOAML_SWIFT"):
        _sub(node, "swift", os.getenv("GOAML_SWIFT"))


def _account_my_client(parent: ET.Element, tag: str, profile: CustomerProfile, look: Lookups) -> None:
    from .fx import reporting_currency

    node = _sub(parent, tag)
    _own_institution(node)
    _sub(node, "non_bank_institution", "false")
    _sub(node, "branch", profile.branch)
    _sub(node, "account", profile.account)
    _sub(node, "currency_code", profile.currency or reporting_currency())
    if profile.account_name:
        _sub(node, "account_name", profile.account_name)
    if profile.iban:
        _sub(node, "iban", profile.iban)
    if profile.client_number:
        _sub(node, "client_number", profile.client_number)
    _sub(node, "personal_account_type", look.code("account_type", profile.product))
    if profile.is_person or profile.signatories:
        for i, person in enumerate(profile.account_persons()):
            signatory = _sub(node, "signatory")
            if i == 0:
                _sub(signatory, "is_primary", "1")      # xs:boolean; some FIU schemas fix the value to "1"
            _person_my_client(signatory, "t_person", person, look)
            _sub(signatory, "role", look.value("signatory_role"))
    else:
        _entity_my_client(node, profile.holder, look)
    if profile.opened:
        _sub(node, "opened", _date(profile.opened))
    if profile.closed:
        _sub(node, "closed", _date(profile.closed))
    _sub(node, "status_code", look.code("account_status", profile.status))


def _account_plain(parent: ET.Element, tag: str, account: str, name: Optional[str], ours: bool,
                   bank_name: Optional[str], bank_code: Optional[str], look: "Lookups") -> None:
    from .fx import reporting_currency

    node = _sub(parent, tag)
    if ours:
        _own_institution(node)
    else:
        _institution(node, bank_name, bank_code, look)
    _sub(node, "non_bank_institution", "false")
    if ours and os.getenv("GOAML_BRANCH"):
        _sub(node, "branch", os.getenv("GOAML_BRANCH"))
    _sub(node, "account", account)
    if ours:
        _sub(node, "currency_code", reporting_currency())
    if name:
        _sub(node, "account_name", name)


def report(case_report, txn, assessment, profile: Optional[CustomerProfile], typology: Optional[Dict],
           reason_codes: List[str]) -> Tuple[bytes, List[str]]:
    """One STR. Returns (xml, what is missing for a complete report)."""
    from .fx import reporting_currency
    from .models import amount_in_reporting

    look = Lookups()
    missing: List[str] = []
    channel = (txn.channel or "").upper()
    inbound = (txn.direction or "outflow") == "inflow"         # which side holds the account at this bank
    own_account = txn.receiver_id if inbound else txn.sender_id
    if profile is None:
        missing.append(f"customer profile for account {own_account}")
    else:
        missing += profile_missing(profile)
    full = profile is not None and not missing

    root = ET.Element("report")
    _sub(root, "rentity_id", os.getenv("GOAML_RENTITY_ID", "0"))
    if os.getenv("GOAML_RENTITY_BRANCH"):
        _sub(root, "rentity_branch", os.getenv("GOAML_RENTITY_BRANCH"))
    _sub(root, "submission_code", "E")
    _sub(root, "report_code", os.getenv("GOAML_REPORT_CODE", "STR"))
    _sub(root, "entity_reference", f"SENTINEL-{case_report.id or txn.transaction_id}")
    _sub(root, "submission_date", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S"))
    _sub(root, "currency_code_local", reporting_currency())
    person = _sub(root, "reporting_person")
    first, _, last = os.getenv("GOAML_REPORTING_PERSON", "Compliance Officer").partition(" ")
    _sub(person, "first_name", first or "Compliance")
    _sub(person, "last_name", last or "Officer")
    _sub(root, "reason", ((case_report.narrative or "See case file.")[:3900]
                          + (f"\n\nTypology: {typology['name']}" if typology else "")))
    _sub(root, "action", (case_report.resolution_notes
                          or "Payment reviewed; customer and receiving institution contacted.")[:4000])
    t = _sub(root, "transaction")
    _sub(t, "transactionnumber", txn.transaction_id)
    _sub(t, "transaction_location", (txn.location or "Electronic")[:255])
    _sub(t, "transaction_description", (txn.description or f"{channel or 'Electronic'} transfer")[:4000])
    _sub(t, "date_transaction", (txn.timestamp or "")[:19])
    _sub(t, "transmode_code", look.code("transmode", channel) or look.code("transmode", "DEFAULT"))
    _sub(t, "amount_local", f"{amount_in_reporting(txn):.2f}")
    funds_code = look.code("funds", "CASH" if channel == "CASH" else "ACCOUNT")
    unknown = look.value("unknown_country")

    from_tag = "t_from_my_client" if (full and not inbound) else "t_from"
    origin = _sub(t, from_tag)
    _sub(origin, "from_funds_code", funds_code)
    if (txn.currency or "") != reporting_currency():
        foreign = _sub(origin, "from_foreign_currency")
        _sub(foreign, "foreign_currency_code", txn.currency)
        _sub(foreign, "foreign_amount", f"{txn.amount:.2f}")
        _sub(foreign, "foreign_exchange_rate", f"{(txn.fx_rate or 1.0):.6f}")
    if from_tag == "t_from_my_client":
        _account_my_client(origin, "from_account", profile, look)
    else:
        _account_plain(origin, "from_account", txn.sender_id, txn.sender_name, ours=not inbound,
                       bank_name=txn.sender_bank_name, bank_code=txn.sender_bank_code, look=look)
    _sub(origin, "from_country", txn.sender_country or (_home_country() if not inbound else unknown))

    to_tag = "t_to_my_client" if (full and inbound) else "t_to"
    dest = _sub(t, to_tag)
    _sub(dest, "to_funds_code", look.code("funds", "ACCOUNT"))
    if to_tag == "t_to_my_client":
        _account_my_client(dest, "to_account", profile, look)
    else:
        _account_plain(dest, "to_account", txn.receiver_id, txn.receiver_name, ours=inbound,
                       bank_name=txn.receiver_bank_name, bank_code=txn.receiver_bank_code, look=look)
    _sub(dest, "to_country", txn.receiver_country or (_home_country() if inbound else unknown))

    mapping = look.data.get("indicators") or {}
    codes = ([typology["code"]] if typology else []) + list(reason_codes)
    mapped = list(dict.fromkeys(mapping[c] for c in codes if c in mapping))
    if not mapped and look.value("default_indicator"):
        mapped = [look.value("default_indicator")]
    if mapped:
        indicators = _sub(root, "report_indicators")
        for code in mapped[:10]:
            _sub(indicators, "indicator", code)
    else:
        missing.append("report indicator (GOAML_LOOKUPS.default_indicator)")
    ET.indent(root)
    return b'<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="utf-8"), missing


def _home_country() -> str:
    if os.getenv("GOAML_COUNTRY"):
        return os.getenv("GOAML_COUNTRY")
    try:
        from .jurisdictions import get_jurisdiction
        return (list(getattr(get_jurisdiction(), "countries", None) or []) or ["-"])[0]
    except Exception:  # noqa: BLE001 - a report must still render without a pack
        return "-"
