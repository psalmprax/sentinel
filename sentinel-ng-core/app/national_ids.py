"""National identity numbers by country: validation and normalisation, for account opening.

Each type checks what its issuer publishes: format always, and check digits or embedded dates where the
number carries them. ``check`` says which. A number passing here is well formed, not verified: verification
against the registry is the identity provider's job (NIBSS for BVN, the jurisdiction pack's identity
provider elsewhere).

India's Aadhaar is refused as a raw number: the Aadhaar Act limits storage to an Aadhaar Data Vault, so send
the vault's reference key (IN_AADHAAR_REF) instead.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import Callable, Dict, Optional, Tuple


@dataclass(frozen=True)
class IdType:
    code: str
    country: Optional[str]        # ISO-2; None = any (passport, other)
    name: str
    pattern: str                  # after normalisation
    check: str                    # what is verified beyond the pattern
    validate: Optional[Callable[[str], bool]] = None


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def _luhn(number: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(number)):
        d = int(ch)
        if i % 2 == 1:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _real_date(y: int, m: int, d: int) -> bool:
    try:
        date(y, m, d)
        return True
    except ValueError:
        return False


def _za(n: str) -> bool:
    yy, mm, dd = int(n[0:2]), int(n[2:4]), int(n[4:6])
    year = 2000 + yy if 2000 + yy <= date.today().year else 1900 + yy
    return _real_date(year, mm, dd) and n[10] in "012" and _luhn(n)


EG_GOVERNORATES = {1, 2, 3, 4, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 24, 25, 26, 27, 28, 29, 31, 32,
                   33, 34, 35, 88}


def _eg(n: str) -> bool:
    century = {"2": 1900, "3": 2000}.get(n[0])
    return (century is not None and _real_date(century + int(n[1:3]), int(n[3:5]), int(n[5:7]))
            and int(n[7:9]) in EG_GOVERNORATES)


def _tz(n: str) -> bool:
    return _real_date(int(n[0:4]), int(n[4:6]), int(n[6:8]))


def _rw(n: str) -> bool:
    return n[0] in "123" and 1900 <= int(n[1:5]) <= date.today().year and n[5] in "78"


def _cpf(n: str) -> bool:
    if len(set(n)) == 1:
        return False
    for size in (9, 10):
        total = sum(int(n[i]) * (size + 1 - i) for i in range(size))
        if (total * 10 % 11) % 10 != int(n[size]):
            return False
    return True


CURP_CHARS = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"


def _curp(n: str) -> bool:
    if not _real_date(1900 + int(n[4:6]) if n[16].isdigit() else 2000 + int(n[4:6]), int(n[6:8]), int(n[8:10])):
        return False
    total = sum(CURP_CHARS.index(ch) * (18 - i) for i, ch in enumerate(n[:17]))
    return (10 - total % 10) % 10 == int(n[17])


def _ssn(n: str) -> bool:
    area, group, serial = n[:3], n[3:5], n[5:]
    return area not in ("000", "666") and not area.startswith("9") and group != "00" and serial != "0000"


def _nino(n: str) -> bool:
    return n[:2] not in {"BG", "GB", "NK", "KN", "TN", "NT", "ZZ"}


TYPES: Dict[str, IdType] = {t.code: t for t in [
    IdType("NG_BVN", "NG", "Nigeria Bank Verification Number", r"\d{11}", "format"),
    IdType("NG_NIN", "NG", "Nigeria National Identification Number", r"\d{11}", "format"),
    IdType("GH_GHANA_CARD", "GH", "Ghana Card PIN", r"[A-Z]{3}-\d{9}-\d", "format"),
    IdType("KE_NATIONAL_ID", "KE", "Kenya national ID number", r"\d{6,8}", "format"),
    IdType("KE_KRA_PIN", "KE", "Kenya KRA PIN", r"[AP]\d{9}[A-Z]", "format"),
    IdType("ZA_ID", "ZA", "South Africa identity number", r"\d{13}", "birth date, citizenship digit, Luhn", _za),
    IdType("EG_NATIONAL_ID", "EG", "Egypt national ID number", r"\d{14}", "century, birth date, governorate", _eg),
    IdType("TZ_NIDA", "TZ", "Tanzania NIDA number", r"\d{20}", "birth date", _tz),
    IdType("RW_NID", "RW", "Rwanda national ID number", r"\d{16}", "status digit, birth year, sex digit", _rw),
    IdType("UG_NIN", "UG", "Uganda National Identification Number", r"[A-Z0-9]{14}", "format"),
    IdType("BR_CPF", "BR", "Brazil CPF", r"\d{11}", "check digits", _cpf),
    IdType("MX_CURP", "MX", "Mexico CURP", r"[A-Z]{4}\d{6}[HMX][A-Z]{2}[B-DF-HJ-NP-TV-Z]{3}[A-Z0-9]\d",
           "birth date, check digit", _curp),
    IdType("US_SSN", "US", "US Social Security number", r"\d{9}", "issued ranges", _ssn),
    IdType("UK_NINO", "GB", "UK National Insurance number",
           r"[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]", "prefix rules", _nino),
    IdType("IN_PAN", "IN", "India PAN", r"[A-Z]{5}\d{4}[A-Z]", "format"),
    IdType("IN_AADHAAR_REF", "IN", "Aadhaar Data Vault reference key", r"[A-Za-z0-9_-]{8,128}", "format"),
    IdType("PK_CNIC", "PK", "Pakistan CNIC", r"\d{13}", "format"),
    IdType("ID_NIK", "ID", "Indonesia NIK", r"\d{16}", "format"),
    IdType("BD_NID", "BD", "Bangladesh NID", r"\d{10}|\d{13}|\d{17}", "format"),
    IdType("PASSPORT", None, "Passport", r"[A-Z0-9]{6,9}", "format; id_country required"),
    IdType("NATIONAL_ID_OTHER", None, "Other national ID (e.g. UEMOA CNI)", r"[A-Z0-9-]{4,30}",
           "length only; id_country required"),
]}

DIGIT_TYPES = {"NG_BVN", "NG_NIN", "KE_NATIONAL_ID", "ZA_ID", "EG_NATIONAL_ID", "TZ_NIDA", "RW_NID", "BR_CPF",
               "US_SSN", "PK_CNIC", "ID_NIK", "BD_NID"}


def normalise(id_type: str, number: str) -> str:
    raw = (number or "").strip().upper()
    if id_type in DIGIT_TYPES:
        return _digits(raw)
    if id_type == "GH_GHANA_CARD":
        compact = re.sub(r"[^A-Z0-9]", "", raw)
        return f"{compact[:3]}-{compact[3:12]}-{compact[12:]}" if len(compact) == 13 else compact
    if id_type == "IN_AADHAAR_REF":
        return (number or "").strip()
    return re.sub(r"\s", "", raw)


def validate(id_type: str, number: str, country: Optional[str] = None) -> Tuple[IdType, str, str]:
    """(type, normalised number, country) or ValueError with a message for the customer-facing app."""
    if id_type in ("IN_AADHAAR", "AADHAAR"):
        raise ValueError("Aadhaar numbers may only be stored in an Aadhaar Data Vault: send the vault's reference "
                         "key as IN_AADHAAR_REF")
    spec = TYPES.get(id_type)
    if spec is None:
        raise ValueError(f"Unknown id_type '{id_type}'; one of {sorted(TYPES)}")
    country = (country or spec.country or "").upper() or None
    if spec.country is None and not (country and re.fullmatch(r"[A-Z]{2}", country)):
        raise ValueError(f"{spec.name}: id_country (ISO-2) is required")
    value = normalise(id_type, number)
    if not re.fullmatch(spec.pattern, value):
        raise ValueError(f"{spec.name}: wrong format")
    if spec.validate and not spec.validate(value):
        raise ValueError(f"{spec.name}: the number is not valid ({spec.check})")
    if id_type == "IN_AADHAAR_REF" and re.fullmatch(r"\d{12}", value):
        raise ValueError("That looks like an Aadhaar number itself; send the Data Vault reference key")
    return spec, value, country or ""


def catalogue() -> list:
    return [{"id_type": t.code, "country": t.country, "name": t.name, "checks": t.check} for t in TYPES.values()]
