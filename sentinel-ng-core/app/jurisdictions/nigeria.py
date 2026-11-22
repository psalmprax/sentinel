"""
Nigeria Jurisdiction Pack ("ng")

Bundles NIBSS BVN identity verification, the NIBSS fraud database, NIP
beneficiary name inquiry and CBN-F-102 regulatory reporting by delegating to
the existing adapters in app/nibss_adapter.py and app/cbn_reporter.py.

This module contains no business logic of its own: it is a translation layer
between the neutral pack contract (jurisdictions/base.py) and Nigerian rails.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from .base import (
    FraudIntelResult,
    IdentityVerificationResult,
    JurisdictionPack,
    NameInquiryResult,
)


class NIBSSIdentity:
    """BVN verification via NIBSS, mapped onto the neutral identity contract."""

    async def verify_identity(self, id_number: str,
                              biometrics: Optional[Dict[str, Any]] = None) -> IdentityVerificationResult:
        from ..nibss_adapter import bvn_verifier

        biometrics = biometrics or {}
        result = await bvn_verifier.verify(
            id_number,
            fingerprint=biometrics.get("fingerprint"),
            face=biometrics.get("face"),
            phone=biometrics.get("phone"),
        )
        return IdentityVerificationResult(
            is_verified=result.is_verified,
            attributes=result.bvn_details.model_dump() if result.bvn_details else None,
            match_score=result.match_score,
            available=result.available,
            error=result.error,
        )


class NIBSSFraudIntel:
    """NIBSS fraud-database lookup and suspicious-activity reporting."""

    async def fraud_lookup(self, account: str, include_history: bool = False) -> FraudIntelResult:
        from ..nibss_adapter import fraud_db

        result = await fraud_db.lookup(account, include_history)
        return FraudIntelResult(
            is_flagged=result.is_blacklisted,
            category=result.fraud_type,
            first_seen=result.first_seen,
            report_count=result.report_count,
            total_amount=result.total_amount,
            history=result.history or [],
            available=result.available,
            error=result.error,
        )

    async def report_suspicious_activity(self, transaction_id: str, amount: float,
                                         parties: Dict[str, str], reason: str) -> bool:
        from ..nibss_adapter import fraud_db

        return await fraud_db.report_suspicious_activity(
            transaction_id=transaction_id,
            amount=amount,
            parties=parties,
            suspicion_reason=reason,
        )


class NIPNameInquiry:
    """NIP account-name confirmation (the Nigerian Verification-of-Payee)."""

    async def confirm_name(self, account_number: str, bank_code: Optional[str] = None,
                           expected_name: Optional[str] = None) -> NameInquiryResult:
        from ..nibss_adapter import nip_adapter
        from .base import name_match

        result = await nip_adapter.query_account(account_number, bank_code)
        status = result.get("status")
        if status in ("NOT_CONFIGURED", "UNAVAILABLE"):
            return NameInquiryResult(
                account_number=account_number,
                available=False,
                error="NAME_INQUIRY_PROVIDER_NOT_CONFIGURED" if status == "NOT_CONFIGURED"
                else result.get("error") or "NAME_INQUIRY_UNAVAILABLE",
            )
        account_name = result.get("account_name")
        verdict = name_match(expected_name, account_name) if expected_name else None
        return NameInquiryResult(
            account_number=account_number,
            account_name=account_name,
            exists=bool(result.get("valid", False)) and bool(account_name),
            matched=None if verdict is None else verdict["verdict"] == "MATCH",
            match=verdict,
            available=True,
        )


class CBNRegulatoryReporter:
    """CBN-F-102 periodic fraud-return export."""

    def export_regulatory_csv(self, session, start_date: str | None = None,
                              end_date: str | None = None) -> str:
        from ..cbn_reporter import generate_cbn_f102_csv

        return generate_cbn_f102_csv(session, start_date=start_date, end_date=end_date)


def build_pack() -> JurisdictionPack:
    return JurisdictionPack(
        code="ng",
        name="Nigeria",
        default_currency="NGN",
        identity=NIBSSIdentity(),
        fraud_intel=NIBSSFraudIntel(),
        name_inquiry=NIPNameInquiry(),
        regulatory=CBNRegulatoryReporter(),
        # Built-in rule defaults are the Nigerian values, so none are overridden here.
        sanctions_lists=("UN", "CUSTOM", "OFAC"),   # UN; the Nigeria Sanctions List (load as CUSTOM); OFAC for USD
        large_transaction_threshold=5_000_000,       # MLPPA 2022 cash reporting threshold for individuals
        data_region="NG", countries=("NG",),
        payment_schemes=("NIP", "NQR", "USSD", "POS"),
        regulator="Central Bank of Nigeria (CBN-F-102); NFIU (STRs via goAML)",
        notes="CBN instant-payment controls (device binding, new-device cap, limits) are on by default.",
    )
