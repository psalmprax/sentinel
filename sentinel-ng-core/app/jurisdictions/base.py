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

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Protocol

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
    """Outcome of a beneficiary account-name confirmation (VoP-style)."""
    account_number: str
    account_name: Optional[str] = None
    matched: Optional[bool] = None
    available: bool = True
    error: Optional[str] = None


# ──────────────────── Capability Protocols ────────────────────

class IdentityVerifier(Protocol):
    async def verify_identity(self, id_number: str,
                              biometrics: Optional[Dict[str, Any]] = None) -> IdentityVerificationResult: ...


class FraudIntelProvider(Protocol):
    async def fraud_lookup(self, account: str, include_history: bool = False) -> FraudIntelResult: ...
    async def report_suspicious_activity(self, transaction_id: str, amount: float,
                                         parties: Dict[str, str], reason: str) -> bool: ...


class NameInquiryProvider(Protocol):
    async def confirm_name(self, account_number: str,
                           bank_code: Optional[str] = None) -> NameInquiryResult: ...


class RegulatoryReporter(Protocol):
    def export_regulatory_csv(self, session, start_date: str | None = None,
                              end_date: str | None = None) -> str: ...


# ──────────────────── Pack Container ────────────────────

@dataclass(frozen=True)
class JurisdictionPack:
    code: str                                   # ISO-ish short code, e.g. "ng"
    name: str
    default_currency: str
    identity: Optional[IdentityVerifier] = None
    fraud_intel: Optional[FraudIntelProvider] = None
    name_inquiry: Optional[NameInquiryProvider] = None
    regulatory: Optional[RegulatoryReporter] = None

    @property
    def capabilities(self) -> Dict[str, bool]:
        return {
            "identity_verification": self.identity is not None,
            "fraud_intelligence": self.fraud_intel is not None,
            "name_inquiry": self.name_inquiry is not None,
            "regulatory_reporting": self.regulatory is not None,
        }
