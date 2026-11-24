"""Phone numbers in one form everywhere: E.164 (+<country code><number>).

Local formats are read in the bank's home country: BANK_COUNTRY (ISO-2), otherwise the active jurisdiction
pack's first country. "0803 123 4567" in Nigeria and "+234 803 123 4567" are the same number, and so are
"072 123 4567" and "+27 72 123 4567" in South Africa. Block lists, consortium indicators and onboarding
records all compare numbers in this form, so a number reported by a bank in another country still matches.
"""
from __future__ import annotations

import os
import re
from typing import Optional

import phonenumbers         # a pinned dependency: without it numbers would only compare as bare digits


def _home(override: Optional[str]) -> Optional[str]:
    if override:
        return override.upper()
    try:
        from .jurisdictions import get_jurisdiction

        countries = get_jurisdiction().countries
        return countries[0] if countries else None
    except Exception:
        return None


def home_country() -> Optional[str]:
    return _home(os.getenv("BANK_COUNTRY", "").strip() or None)


def e164(number: Optional[str], region: Optional[str] = None) -> str:
    """E.164 form, or the bare digits when the number cannot be parsed (never raises)."""
    raw = (number or "").strip()
    if not raw:
        return ""
    try:
        parsed = phonenumbers.parse(raw, None if raw.startswith("+") else (region or home_country() or "ZZ"))
        if phonenumbers.is_possible_number(parsed):
            return phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    except Exception:
        pass
    digits = re.sub(r"\D", "", raw)
    return ("+" + digits) if raw.startswith("+") and digits else digits
