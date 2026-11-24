"""Checks a FinCEN SAR batch must pass before it goes to BSA E-Filing.

Schema validity (tests/test_global.py) is necessary but not enough: BSA E-Filing also applies business rules
and rejects batches with fatal errors. These checks cover the rules SentinelNG's output can break; where a
rule comes from FinCEN's documents it says so. Before going live, submit test batches through the BSA E-Filing
sandbox (bsaefiling-sandbox.fincen.gov): FinCEN's acknowledgement file is the final word.
"""
from __future__ import annotations

import os
import re
from collections import Counter
from datetime import datetime, timezone
from typing import List
from xml.etree import ElementTree as ET

from defusedxml.ElementTree import fromstring as safe_fromstring

NS = "{www.fincen.gov/base}"
MAX_BATCH_BYTES = 60 * 1024 * 1024            # BSA E-Filing batch size limit


class PreflightFailed(ValueError):
    def __init__(self, problems: List[str]):
        super().__init__("; ".join(problems[:20]))
        self.problems = problems


def _valid_tin(value: str) -> bool:
    """FinCEN rejects TINs that are all zeros, all nines, a single repeated digit or 123456789."""
    digits = re.sub(r"[^0-9]", "", value or "")
    return len(digits) == 9 and len(set(digits)) > 1 and digits != "123456789"


def configuration_errors() -> List[str]:
    """The filer settings a production FinCEN export needs."""
    errors = []
    for env in ("FINCEN_FILER_NAME", "FINCEN_TRANSMITTER_TCC", "FINCEN_STREET", "FINCEN_CITY", "FINCEN_STATE",
                "FINCEN_ZIP", "FINCEN_PHONE"):
        if not os.getenv(env, "").strip():
            errors.append(env)
    if not _valid_tin(os.getenv("FINCEN_FILER_TIN", "")):
        errors.append("FINCEN_FILER_TIN (a valid 9-digit EIN)")
    if os.getenv("FINCEN_TRANSMITTER_TIN") and not _valid_tin(os.environ["FINCEN_TRANSMITTER_TIN"]):
        errors.append("FINCEN_TRANSMITTER_TIN (a valid 9-digit TIN)")
    if os.getenv("FINCEN_ZIP") and not re.fullmatch(r"[0-9]{5}([0-9]{4})?", os.environ["FINCEN_ZIP"]):
        errors.append("FINCEN_ZIP (5 or 9 digits)")
    if os.getenv("FINCEN_PHONE") and not re.fullmatch(r"[0-9]{10}", re.sub(r"[^0-9]", "", os.environ["FINCEN_PHONE"])):
        errors.append("FINCEN_PHONE (10 digits)")
    return errors


def _text(node: ET.Element, tag: str) -> str:
    found = node.find(NS + tag)
    return (found.text or "").strip() if found is not None else ""


def preflight(xml: bytes) -> List[str]:
    problems: List[str] = []
    if len(xml) > MAX_BATCH_BYTES:
        problems.append("Batch larger than BSA E-Filing's 60 MB limit: split the export by date range")
    if not xml.startswith(b'<?xml version="1.0" encoding="UTF-8"?>'):
        problems.append("The XML declaration must be on the first line")
    root = safe_fromstring(xml)          # no DTDs or entity expansion, even though we wrote this XML
    activities = root.findall(NS + "Activity")
    if root.get("ActivityCount") != str(len(activities)):
        problems.append("ActivityCount does not match the number of activities")
    subjects = [p for a in activities for p in a.findall(NS + "Party") if _text(p, "ActivityPartyTypeCode") == "33"]
    if root.get("PartyCount") != str(len(subjects)):
        problems.append("PartyCount does not match the number of subjects")
    seqnums = [n.get("SeqNum") for n in root.iter() if n.get("SeqNum")]
    if len(seqnums) != len(set(seqnums)):
        problems.append("SeqNum values are not unique in the batch")
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    for index, activity in enumerate(activities, 1):
        where = f"Activity {index}"
        parties = activity.findall(NS + "Party")
        types = Counter(_text(p, "ActivityPartyTypeCode") for p in parties)
        for code, label in (("35", "transmitter"), ("37", "transmitter contact"), ("30", "filing institution"),
                            ("8", "contact office")):
            if types[code] != 1:
                problems.append(f"{where}: exactly one {label} party (type {code}) is required")
        if types["34"] < 1:
            problems.append(f"{where}: at least one institution where activity occurred (type 34) is required")
        if types["33"] < 1:
            problems.append(f"{where}: at least one subject (type 33) is required")
        filed = _text(activity, "FilingDateText")
        if not filed or filed > today:
            problems.append(f"{where}: FilingDateText is missing or in the future")
        for p in parties:
            code = _text(p, "ActivityPartyTypeCode")
            ids = p.findall(NS + "PartyIdentification")
            typed = [(_text(i, "PartyIdentificationTypeCode"), _text(i, "PartyIdentificationNumberText")) for i in ids]
            kinds = Counter(t for t, _ in typed if t)
            for kind, count in kinds.items():
                if count > 1:
                    problems.append(f"{where}: party type {code} has more than one identification of type {kind}")
            for kind, number in typed:
                if kind in ("1", "2", "4") and not _valid_tin(number):
                    problems.append(f"{where}: party type {code} has an invalid TIN")
            if code == "35" and not {"4", "28"} <= set(kinds):
                problems.append(f"{where}: the transmitter needs its TIN (type 4) and TCC (type 28)")
            if code == "30" and ("2" not in kinds or not _text(p, "PrimaryRegulatorTypeCode")):
                problems.append(f"{where}: the filing institution needs its EIN (type 2) and primary regulator")
            if code == "33" and len([n for n in p.findall(NS + "PartyName") if _text(n, "PartyNameTypeCode") == "L"]) > 1:
                problems.append(f"{where}: a subject may have only one legal name")
            for address in p.findall(NS + "Address"):
                if _text(address, "RawCountryCodeText") == "US":
                    zip_code, state = _text(address, "RawZIPCode"), _text(address, "RawStateCodeText")
                    if zip_code and not re.fullmatch(r"[0-9]{5}([0-9]{4})?", zip_code):
                        problems.append(f"{where}: party type {code} has an invalid US ZIP code")
                    if not state and not _text(address, "StateCodeUnknownIndicator"):
                        problems.append(f"{where}: party type {code} has a US address without a state")
        for sa in activity.findall(NS + "SuspiciousActivity"):
            start, end = _text(sa, "SuspiciousActivityFromDateText"), _text(sa, "SuspiciousActivityToDateText")
            if not start:
                problems.append(f"{where}: the activity start date is missing")
            if end and start and end < start:
                problems.append(f"{where}: the activity ends before it starts")
            if filed and (start > filed or (end and end > filed)):
                problems.append(f"{where}: activity dates are after the filing date")
            amount = _text(sa, "TotalSuspiciousAmountText")
            if amount and not amount.isdigit():
                problems.append(f"{where}: the total amount must be whole dollars")
        narratives = [_text(n, "ActivityNarrativeText") for n in activity.findall(NS + "ActivityNarrativeInformation")]
        if not any(narratives):
            problems.append(f"{where}: the narrative is empty")
        if sum(len(n) for n in narratives) > 20_000:
            problems.append(f"{where}: the narrative is longer than 20,000 characters")
    return problems
