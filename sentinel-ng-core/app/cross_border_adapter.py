"""Cross-border wire scoring (SWIFT MT103/MT202 COV, ISO 20022 pacs.008/pacs.009).

Scores only what the message carries; a check whose input is absent is skipped, never assumed:

- the counterparty's country (``receiver_country`` for outflows, ``sender_country`` for inflows) against
  the FATF lists (app.high_risk_jurisdictions);
- intermediary and correspondent banks: a BIC registered in a call-for-action country (nested
  correspondent exposure), a long correspondent chain, and an operator watch list of BICs
  (``CORRESPONDENT_BIC_WATCHLIST``, comma-separated);
- the UETR, mandatory in SWIFT gpi MT103/MT202 COV and CBPR+ pacs.008/pacs.009: missing or malformed.

Structuring below reporting thresholds is scored by decisioning (STRUCTURING_BELOW_THRESHOLD), not here.
"""
import logging
import os
import re
from typing import Any, Dict, List, Optional

from . import high_risk_jurisdictions as hrj

logger = logging.getLogger("sentinel.cross_border")

# Message types whose rulebooks require a UETR.
UETR_REQUIRED = {"MT103", "MT202COV", "PACS.008", "PACS.009"}
_UETR = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

POINTS = {
    "CALL_FOR_ACTION_JURISDICTION": 60,
    "INCREASED_MONITORING_JURISDICTION": 20,
    "CORRESPONDENT_IN_CALL_FOR_ACTION_JURISDICTION": 40,
    "CORRESPONDENT_BIC_ON_WATCHLIST": 55,
    "POTENTIAL_AML_LAYERING_PATTERN": 20,
    "UETR_MISSING": 10,
    "UETR_MALFORMED": 15,
}
# A chain of this many intermediaries or more is unusual for a correspondent payment.
LONG_CHAIN = int(os.getenv("CROSS_BORDER_LONG_CHAIN", "3"))


def normalise_message_type(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    kind = re.sub(r"[\s_\-]", "", str(value)).upper()
    kind = re.sub(r"^PACS\.?(\d{3}).*$", r"PACS.\1", kind)   # pacs.008.001.08 -> PACS.008
    return {"MT202C": "MT202COV"}.get(kind, kind)


def split_bics(value: Any) -> List[str]:
    """Intermediary BICs from a list or a comma/space-separated string."""
    items = value if isinstance(value, (list, tuple)) else re.split(r"[\s,;]+", str(value or ""))
    return [b for b in (hrj.normalise_bic(i) for i in items) if b]


def _watchlist() -> set:
    return set(split_bics(os.getenv("CORRESPONDENT_BIC_WATCHLIST", "")))


class CrossBorderAdapter:
    def score_wire_transfer(self, wire: Dict[str, Any]) -> Dict[str, Any]:
        flags: List[str] = []
        details: Dict[str, Any] = {"fatf_lists_as_of": hrj.LISTS_AS_OF}

        inflow = str(wire.get("direction") or "outflow").lower() == "inflow"
        counterparty = (wire.get("sender_country") if inflow else
                        wire.get("receiver_country") or wire.get("destination_country"))
        listing = hrj.classify(counterparty)
        if listing:
            flags.append(f"{listing}_JURISDICTION")
            details["counterparty_country"] = str(counterparty).upper()

        intermediaries = split_bics(wire.get("intermediary_bics") or wire.get("intermediary_banks"))
        correspondent = hrj.normalise_bic(wire.get("correspondent_bic"))
        chain = intermediaries + ([correspondent] if correspondent and correspondent not in intermediaries else [])
        exposed = sorted({b for b in chain if hrj.classify(hrj.bic_country(b)) == "CALL_FOR_ACTION"})
        if exposed:
            flags.append("CORRESPONDENT_IN_CALL_FOR_ACTION_JURISDICTION")
            details["exposed_bics"] = exposed
        watched = sorted(set(chain) & _watchlist())
        if watched:
            flags.append("CORRESPONDENT_BIC_ON_WATCHLIST")
            details["watchlisted_bics"] = watched
        if len(intermediaries) >= LONG_CHAIN:
            flags.append("POTENTIAL_AML_LAYERING_PATTERN")
            details["intermediaries"] = len(intermediaries)

        message_type = normalise_message_type(wire.get("wire_message_type") or wire.get("swift_msg_type"))
        uetr = str(wire.get("uetr") or wire.get("gpi_tracking_id") or "").strip().lower()
        if message_type in UETR_REQUIRED:
            if not uetr:
                flags.append("UETR_MISSING")
            elif not _UETR.match(uetr):
                flags.append("UETR_MALFORMED")

        score = min(float(sum(POINTS[f] for f in flags)), 100.0)
        return {
            "transaction_id": wire.get("transaction_id"),
            "risk_score": score,
            "flags": flags,
            "details": details,
            "decision": "BLOCK" if score >= 75 else "REVIEW" if score >= 30 else "ALLOW",
        }


cross_border_adapter = CrossBorderAdapter()
