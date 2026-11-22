"""Provider adapters any pack can use, configured per market by environment prefix.

Banks reach national rails through a provider (a payee-verification service for EU VoP or UK
CoP, an identity provider, a fraud-intelligence consortium). These adapters speak one small
JSON contract, documented in docs/JURISDICTION_PACKS.md, so connecting a provider is a thin
mapping on its side or a gateway on the bank's side, not a new pack:

Payee-name check (``{PREFIX}_NAME_CHECK_URL``)
    request  ``{"account": "DE89370400440532013000", "bank_code": "...", "name": "Adaeze Okafor"}``
    response ``{"result": "MATCH" | "CLOSE_MATCH" | "NO_MATCH" | "NOT_POSSIBLE", "account_name": "...",
    "code": "<scheme code, optional>", "account_type": "personal" | "business"}``; the scheme's own codes
    (VoP MTCH/CMTC/NMTC/NOAP, CoP MBAM/BANM/.../AC01) are understood too (app.payee_check)
    (``account_name`` is the holder's name the scheme may return on a close match)

Identity (``{PREFIX}_IDENTITY_URL``)
    request  ``{"id_number": "...", "biometrics": {...}}``
    response ``{"verified": true, "match_score": 0.97, "attributes": {...}}``

Every call goes through the resilient client (retries, circuit breaker, mTLS from
``{PREFIX}_MTLS_*``), with ``{PREFIX}_API_KEY`` as a bearer token. A provider that can't answer
gives ``available=False``, never a guessed verdict.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, Optional

from .base import IdentityVerificationResult, NameInquiryResult, name_match


def iban_valid(iban: str) -> bool:
    """ISO 13616 check digits (mod 97)."""
    text = re.sub(r"\s+", "", iban or "").upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}", text):
        return False
    rearranged = text[4:] + text[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(digits) % 97 == 1


def _client(prefix: str, name: str):
    from ..integrations import ResilientClient
    from ..tls_client import mtls_client_kwargs

    mtls = mtls_client_kwargs(prefix)
    return ResilientClient(name, prefix.lower(), timeout=float(os.getenv(f"{prefix}_TIMEOUT_SECONDS", "3")),
                           retries=1, cert=mtls.get("cert"), verify=mtls.get("verify", True))


def _headers(prefix: str) -> Dict[str, str]:
    key = os.getenv(f"{prefix}_API_KEY", "").strip()
    return {"Authorization": f"Bearer {key}"} if key else {}


class HTTPNameCheck:
    """Payee-name verification (EU Verification of Payee, UK Confirmation of Payee, others)."""

    def __init__(self, prefix: str, scheme: str, require_iban: bool = False):
        self.prefix, self.scheme, self.require_iban = prefix, scheme, require_iban

    async def confirm_name(self, account_number: str, bank_code: Optional[str] = None,
                           expected_name: Optional[str] = None) -> NameInquiryResult:
        if self.require_iban and not iban_valid(account_number):
            return NameInquiryResult(account_number=account_number, exists=False, available=True,
                                     error="INVALID_IBAN")
        url = os.getenv(f"{self.prefix}_NAME_CHECK_URL", "").strip()
        if not url:
            return NameInquiryResult(account_number=account_number, available=False,
                                     error=f"{self.scheme}_PROVIDER_NOT_CONFIGURED")
        try:
            resp = await _client(self.prefix, f"{self.scheme} name check").request(
                "POST", url, json_body={"account": account_number, "bank_code": bank_code, "name": expected_name},
                headers=_headers(self.prefix))
            resp.raise_for_status()
            body: Dict[str, Any] = resp.json()
        except Exception as exc:
            return NameInquiryResult(account_number=account_number, available=False,
                                     error=f"{self.scheme}_UNAVAILABLE: {str(exc)[:160]}")
        result = str(body.get("result", "")).upper()
        holder = body.get("account_name")
        from ..payee_check import interpret

        scheme = interpret(body.get("code") or result)
        account_type = body.get("account_type")
        if scheme:
            result, account_type = scheme[0], account_type or scheme[1]
        if result == "ACCOUNT_NOT_FOUND":
            return NameInquiryResult(account_number=account_number, exists=False, available=True,
                                     match={"verdict": "ACCOUNT_NOT_FOUND", "source": self.scheme},
                                     error="ACCOUNT_NOT_FOUND")
        if result in ("NOT_POSSIBLE", "UNAVAILABLE", ""):
            return NameInquiryResult(account_number=account_number, account_name=holder, available=False,
                                     error=f"{self.scheme}_NOT_POSSIBLE")
        verdict = {"verdict": result if result in ("MATCH", "CLOSE_MATCH", "NO_MATCH") else "NO_MATCH",
                   "source": self.scheme, "account_type": account_type,
                   "code": (body.get("code") or "").upper() or None}
        if expected_name and holder:
            local = name_match(expected_name, holder)
            if local:
                verdict["score"] = local.get("score")
        return NameInquiryResult(account_number=account_number, account_name=holder, exists=True,
                                 matched=verdict["verdict"] == "MATCH", match=verdict, available=True)


class HTTPIdentity:
    def __init__(self, prefix: str, label: str):
        self.prefix, self.label = prefix, label

    async def verify_identity(self, id_number: str, biometrics: Optional[Dict[str, Any]] = None
                              ) -> IdentityVerificationResult:
        url = os.getenv(f"{self.prefix}_IDENTITY_URL", "").strip()
        if not url:
            return IdentityVerificationResult(is_verified=False, available=False,
                                              error=f"{self.label}_PROVIDER_NOT_CONFIGURED")
        try:
            resp = await _client(self.prefix, f"{self.label} identity").request(
                "POST", url, json_body={"id_number": id_number, "biometrics": biometrics or {}},
                headers=_headers(self.prefix))
            resp.raise_for_status()
            body = resp.json()
        except Exception as exc:
            return IdentityVerificationResult(is_verified=False, available=False,
                                              error=f"{self.label}_UNAVAILABLE: {str(exc)[:160]}")
        return IdentityVerificationResult(is_verified=bool(body.get("verified")),
                                          match_score=body.get("match_score"), attributes=body.get("attributes"),
                                          available=True)
