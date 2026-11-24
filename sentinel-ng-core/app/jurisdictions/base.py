"""
Jurisdiction Pack Architecture

A jurisdiction pack bundles every country-specific financial-rails integration
behind one swappable object:

- identity verification      (e.g. BVN/NIBSS in Nigeria, national eID elsewhere)
- fraud intelligence         (e.g. NIBSS fraud database lookup / SAR reporting)
- beneficiary name inquiry   (e.g. NIP name check, UK CoP/VoP, Pix key check)
- regulatory reporting       (e.g. CBN-F-102 CSV, FinCEN BSA SAR, NCA SARs)

The scoring engine, ML pipeline, graph analysis, case management and federation
layer are jurisdiction-neutral and shared by all packs.

Adding a market = implementing one pack module + operator configuration.
See docs/JURISDICTION_PACKS.md for the full adaptation guide.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Protocol, Tuple

from pydantic import BaseModel, Field


# ──────────────────── Neutral Result Models ────────────────────

class IdentityVerificationResult(BaseModel):
    """Outcome of a government/registry identity check for one person."""
    is_verified: bool
    attributes: Optional[Dict[str, Any]] = None  # provider-specific payload
    match_score: Optional[float] = None
    available: bool = True                       # False => capability cannot run
    error: Optional[str] = None


class FraudIntelResult(BaseModel):
    """Outcome of a cross-institution fraud-database lookup."""
    is_flagged: bool
    category: Optional[str] = None               # provider-specific category
    first_seen: Optional[datetime] = None
    report_count: int = 0
    total_amount: float = 0.0
    history: List[Dict[str, Any]] = Field(default_factory=list)
    available: bool = True
    error: Optional[str] = None


class NameInquiryResult(BaseModel):
    """Outcome of a beneficiary account-name confirmation (VoP-style).

    ``exists`` says whether the account is real. ``matched`` and ``match`` compare it with
    the name the payer typed (``expected_name``); both are None when no name was given.
    """
    account_number: str
    account_name: Optional[str] = None
    exists: Optional[bool] = None
    matched: Optional[bool] = None
    match: Optional[Dict[str, Any]] = None       # {"verdict": MATCH | CLOSE_MATCH | NO_MATCH, "score": 0..1}
    available: bool = True
    error: Optional[str] = None


_TITLES = {"MR", "MRS", "MS", "MISS", "DR", "PROF", "CHIEF", "ALHAJI", "ALHAJA", "ALH", "ENGR", "BARR", "PASTOR",
           "REV", "SIR", "HON", "OTUNBA", "PRINCE", "PRINCESS", "MALLAM", "HAJIA", "LTD", "LIMITED", "PLC", "NIG",
           "NIGERIA", "ENTERPRISE", "ENTERPRISES", "VENTURES", "AND", "&"}


def _name_tokens(name: str) -> List[str]:
    import re
    import unicodedata

    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().upper()
    return [t for t in re.split(r"[^A-Z0-9]+", plain) if t and t not in _TITLES]


def name_match(expected: Optional[str], actual: Optional[str]) -> Optional[Dict[str, Any]]:
    """Confirmation-of-payee comparison of the name the payer typed with the account's name.

    Order, case, accents, punctuation and honorifics are ignored; an initial matches a name
    that starts with it ("A. Okafor" ~ "Adaeze Okafor"), and small typos count as close.
    MATCH: every typed name is on the account. CLOSE_MATCH: worth showing the payer the
    real name before they continue. NO_MATCH: likely the wrong (or a mule) account.
    """
    if not expected or not actual:
        return None
    from difflib import SequenceMatcher

    typed, real = _name_tokens(expected), _name_tokens(actual)
    if not typed or not real:
        return {"verdict": "NO_MATCH", "score": 0.0}

    def token_score(t: str) -> float:
        best = 0.0
        for r in real:
            if t == r:
                return 1.0
            if len(t) == 1 and r.startswith(t):
                best = max(best, 0.9)
            else:
                best = max(best, SequenceMatcher(None, t, r).ratio())
        return best

    scores = [token_score(t) for t in typed]
    coverage = sum(1 for r in real if any(SequenceMatcher(None, t, r).ratio() >= 0.8 or
                                          (len(t) == 1 and r.startswith(t)) for t in typed)) / len(real)
    score = round(0.75 * (sum(scores) / len(scores)) + 0.25 * coverage, 3)
    exact = all(any(t == r or (len(t) == 1 and r.startswith(t)) for r in real) for t in typed)
    if exact and score >= 0.9:  # a typo is never a full match: the payer should see the real name
        verdict = "MATCH"
    elif score >= 0.7:
        verdict = "CLOSE_MATCH"
    else:
        verdict = "NO_MATCH"
    return {"verdict": verdict, "score": score}


# ──────────────────── Capability Protocols ────────────────────

class IdentityVerifier(Protocol):
    async def verify_identity(self, id_number: str,
                              biometrics: Optional[Dict[str, Any]] = None) -> IdentityVerificationResult: ...


class FraudIntelProvider(Protocol):
    async def fraud_lookup(self, account: str, include_history: bool = False) -> FraudIntelResult: ...
    async def report_suspicious_activity(self, transaction_id: str, amount: float,
                                         parties: Dict[str, str], reason: str) -> bool: ...


class NameInquiryProvider(Protocol):
    async def confirm_name(self, account_number: str, bank_code: Optional[str] = None,
                           expected_name: Optional[str] = None) -> NameInquiryResult: ...


class RegulatoryReporter(Protocol):
    def export_regulatory_csv(self, session, start_date: str | None = None,
                              end_date: str | None = None) -> str: ...


# ──────────────────── Pack Container ────────────────────

@dataclass(frozen=True)
class JurisdictionPack:
    code: str                                   # ISO-ish short code, e.g. "ng"
    name: str
    default_currency: str                       # the reporting currency every rule and profile uses
    identity: Optional[IdentityVerifier] = None
    fraud_intel: Optional[FraudIntelProvider] = None
    name_inquiry: Optional[NameInquiryProvider] = None
    regulatory: Optional[RegulatoryReporter] = None
    # Starting values for rules (money rules in default_currency); analysts tune them live.
    rule_defaults: Dict[str, Any] = field(default_factory=dict)
    # Sanctions regimes a bank here must screen against (keys of app.sanctions.SOURCES).
    sanctions_lists: Tuple[str, ...] = ("UN",)
    # Single payments at or above this are summarised for the regulator / graph reporting.
    large_transaction_threshold: float = 10_000.0
    # Where data may be shared with peers (federation), as region tags; empty = no restriction.
    data_region: str = ""
    payment_schemes: Tuple[str, ...] = ()        # instant / account-to-account rails, for documentation
    countries: Tuple[str, ...] = ()               # ISO-2 codes treated as domestic (empty = unknown)
    timezone: str = "UTC"                          # IANA zone for local-time rules (night limits)
    regulator: str = ""
    notes: str = ""

    @property
    def capabilities(self) -> Dict[str, bool]:
        return {
            "identity_verification": self.identity is not None,
            "fraud_intelligence": self.fraud_intel is not None,
            "name_inquiry": self.name_inquiry is not None,
            "regulatory_reporting": self.regulatory is not None,
        }

    def describe(self) -> Dict[str, Any]:
        return {"code": self.code, "name": self.name, "reporting_currency": self.default_currency,
                "capabilities": self.capabilities, "sanctions_lists": list(self.sanctions_lists),
                "large_transaction_threshold": self.large_transaction_threshold, "data_region": self.data_region,
                "payment_schemes": list(self.payment_schemes), "countries": list(self.countries),
                "timezone": self.timezone,
                "regulator": self.regulator,
                "rule_defaults": dict(self.rule_defaults), "notes": self.notes}
