"""FATF high-risk and monitored jurisdictions, for wire and crypto scoring.

The FATF updates both lists after each plenary (February, June, October). The defaults below are the
30 October 2026 statements; operators override them without a release:

- ``FATF_CALL_FOR_ACTION``: comma-separated ISO 3166-1 alpha-2 codes ("black list")
- ``FATF_INCREASED_MONITORING``: comma-separated codes ("grey list")

Sources: fatf-gafi.org, "High-Risk Jurisdictions subject to a Call for Action - 30 October 2026" and
"Jurisdictions under Increased Monitoring - 30 October 2026".
"""
from __future__ import annotations

import os
import re
from typing import FrozenSet, Optional

LISTS_AS_OF = "2026-10-30"

# DPRK and Iran: countermeasures. Myanmar: enhanced due diligence.
_CALL_FOR_ACTION = "KP,IR,MM"
_INCREASED_MONITORING = "AO,BO,BA,CM,HT,IQ,KE,KW,LA,LB,NP,PG,SS,SY,VE,VN,VG,YE"

_CODE = re.compile(r"^[A-Z]{2}$")
# ISO 9362: 4 bank, 2 country, 2 location, optional 3 branch.
_BIC = re.compile(r"^[A-Z0-9]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$")


def _codes(env: str, default: str) -> FrozenSet[str]:
    raw = os.getenv(env)
    raw = default if raw is None else raw
    return frozenset(c for c in (p.strip().upper() for p in raw.split(",")) if _CODE.match(c))


def call_for_action() -> FrozenSet[str]:
    return _codes("FATF_CALL_FOR_ACTION", _CALL_FOR_ACTION)


def increased_monitoring() -> FrozenSet[str]:
    return _codes("FATF_INCREASED_MONITORING", _INCREASED_MONITORING) - call_for_action()


def classify(country: Optional[str]) -> Optional[str]:
    """"CALL_FOR_ACTION", "INCREASED_MONITORING" or None for an ISO country code."""
    code = (country or "").strip().upper()
    if code in call_for_action():
        return "CALL_FOR_ACTION"
    if code in increased_monitoring():
        return "INCREASED_MONITORING"
    return None


def normalise_bic(bic: Optional[str]) -> Optional[str]:
    """Upper-case BIC without spaces, or None if it is not a valid ISO 9362 BIC."""
    if not isinstance(bic, str):
        return None
    value = re.sub(r"\s", "", bic).upper()
    return value if _BIC.match(value) else None


def bic_country(bic: Optional[str]) -> Optional[str]:
    """Country of a BIC (characters 5-6)."""
    value = normalise_bic(bic)
    return value[4:6] if value else None
