"""EMV 3-D Secure: risk-based authentication for the issuer's Access Control Server (ACS).

In 3-D Secure the card issuer's ACS decides each authentication: frictionless, challenge, or reject. A bank
using SentinelNG plugs it in as the ACS's risk engine. The ACS forwards the Authentication Request (AReq)
fields it received (EMV 3DS 2.1/2.2 names and formats), and SentinelNG returns the recommended transStatus,
with a transStatusReason where the spec has one:

    POST /v1/3ds/authentication-risk   (score scope)

The payment is scored by the same engine as /v1/score, then 3DS-specific signals are added (the account and
shipping-address history the merchant shares, address mismatch, suspicious-activity flags). The result is
mapped to a transStatus that respects the requestor's challenge preference and what the channel allows:

  Y  frictionless             (low risk; or exemption claimed and risk low)
  C  challenge                (medium risk, or the requestor mandates or prefers a challenge)
  R  rejected, reason 11      (suspected fraud: score at or above the freeze threshold)
  R  rejected, reason 12      (a payment-control policy refuses it: limits, opt-out)
  N  not authenticated, 11    (3RI, merchant-initiated: no cardholder to challenge, and risk is not low)
  I  informational only       (requestor sent data only, challenge indicator 06)

Card numbers are replaced at once by an HMAC token (THREEDS_PAN_KEY) and never stored or logged.
The ACS keeps its own duties: the challenge itself, ECI/CAVV and the ARes are the ACS's, not SentinelNG's.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlmodel import Session

from .database import get_session
from .security import verify_api_key

router = APIRouter(tags=["3-D Secure"])


class AcctInfo(BaseModel):
    """Cardholder Account Information object (EMV 3DS acctInfo): the merchant's view of the account."""
    model_config = ConfigDict(populate_by_name=True, extra="ignore")
    chAccAgeInd: Optional[str] = None          # 01 no account (guest), 02 created this transaction, 03 <30d ...
    chAccPwChangeInd: Optional[str] = None     # 02 changed during this transaction
    shipAddressUsageInd: Optional[str] = None  # 01 this transaction (first use)
    shipNameIndicator: Optional[str] = None    # 02 different from cardholder name
    suspiciousAccActivity: Optional[str] = None  # 02 suspicious activity observed
    provisionAttemptsDay: Optional[str] = None
    txnActivityDay: Optional[str] = None
    paymentAccInd: Optional[str] = None        # 02 card added this transaction


class AReq(BaseModel):
    """The AReq data elements the risk decision uses (EMV 3DS 2.2 names; unknown fields are ignored)."""
    model_config = ConfigDict(populate_by_name=True, extra="ignore")
    threeDSServerTransID: str = Field(min_length=36, max_length=36)
    acsTransID: Optional[str] = Field(default=None, max_length=36)
    messageVersion: str = Field(default="2.2.0", max_length=8)
    deviceChannel: str = Field(pattern=r"^0[1-3]$")              # 01 app, 02 browser, 03 3RI
    messageCategory: str = Field(default="01", pattern=r"^0[1-2]$")  # 01 payment, 02 non-payment
    acctNumber: str = Field(pattern=r"^[0-9]{13,19}$")
    purchaseAmount: Optional[str] = Field(default=None, pattern=r"^[0-9]{1,48}$")
    purchaseCurrency: Optional[str] = Field(default=None, pattern=r"^[0-9]{3}$")
    purchaseExponent: Optional[str] = Field(default=None, pattern=r"^[0-9]$")
    purchaseDate: Optional[str] = Field(default=None, pattern=r"^[0-9]{14}$")   # YYYYMMDDHHMMSS (UTC)
    merchantName: Optional[str] = Field(default=None, max_length=40)
    mcc: Optional[str] = Field(default=None, pattern=r"^[0-9]{4}$")
    merchantCountryCode: Optional[str] = Field(default=None, pattern=r"^[0-9]{3}$")
    acquirerBIN: Optional[str] = Field(default=None, max_length=11)
    acquirerMerchantID: Optional[str] = Field(default=None, max_length=35)
    threeDSRequestorChallengeInd: Optional[str] = Field(default=None, pattern=r"^[0-9]{2}$")
    cardholderName: Optional[str] = Field(default=None, max_length=45)
    email: Optional[str] = Field(default=None, max_length=254)
    billAddrCountry: Optional[str] = Field(default=None, pattern=r"^[0-9]{3}$")
    shipAddrCountry: Optional[str] = Field(default=None, pattern=r"^[0-9]{3}$")
    addrMatch: Optional[str] = Field(default=None, pattern=r"^[YN]$")
    browserIP: Optional[str] = Field(default=None, max_length=45)
    browserUserAgent: Optional[str] = Field(default=None, max_length=2048)
    browserLanguage: Optional[str] = Field(default=None, max_length=35)
    sdkAppID: Optional[str] = Field(default=None, max_length=36)
    acctInfo: Optional[AcctInfo] = None

    @field_validator("purchaseDate")
    @classmethod
    def _real_date(cls, value: Optional[str]) -> Optional[str]:
        if value is not None:
            try:
                datetime.strptime(value, "%Y%m%d%H%M%S")
            except ValueError:
                raise ValueError("purchaseDate must be a real UTC date and time, YYYYMMDDHHMMSS")
        return value


class RiskRecommendation(BaseModel):
    threeDSServerTransID: str
    transStatus: str
    transStatusReason: Optional[str] = None
    riskScore: float
    sentinelAction: str
    reasonCodes: List[Dict[str, Any]]
    note: str


# 3DS-specific signals, added to the engine's score (points are on the same 0-100 scale as reason codes)
_THREEDS_SIGNALS = (
    ("suspicious", "3DS_SUSPICIOUS_ACCOUNT_ACTIVITY", 30, "The merchant flagged suspicious activity on this account"),
    ("guest", "3DS_GUEST_CHECKOUT", 5, "Guest checkout: no merchant account history"),
    ("new_account", "3DS_NEW_MERCHANT_ACCOUNT", 10, "The merchant account was created in this transaction"),
    ("new_ship", "3DS_NEW_SHIPPING_ADDRESS", 10, "The shipping address is used for the first time"),
    ("ship_name", "3DS_SHIPPING_NAME_DIFFERS", 10, "The shipping name differs from the cardholder"),
    ("country_mismatch", "3DS_BILLING_SHIPPING_COUNTRY_DIFFER", 10, "Billing and shipping countries differ"),
    ("card_added", "3DS_CARD_ADDED_THIS_TRANSACTION", 10, "The card was added to the merchant account just now"),
    ("password_changed", "3DS_PASSWORD_CHANGED_THIS_TRANSACTION", 15, "The account password changed in this transaction"),
    ("provisioning", "3DS_CARD_PROVISIONING_ATTEMPTS", 15, "Several card-add attempts on the account in 24 hours"),
)


def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


def pan_token(pan: str) -> str:
    key = os.getenv("THREEDS_PAN_KEY", "")
    if len(key) < 32:
        if _production():
            raise HTTPException(status_code=503, detail="THREEDS_PAN_KEY (32+ characters) is not configured")
        key = "development-only-pan-key-not-for-production"
    return "CARD-" + hmac.new(key.encode(), pan.encode(), hashlib.sha256).hexdigest()[:24]


def _currency(numeric: Optional[str]) -> Optional[str]:
    import pycountry

    found = pycountry.currencies.get(numeric=numeric) if numeric else None
    if found and found.alpha_3 in ("XXX", "XTS"):       # "no currency" and the test code: never a purchase
        return None
    return found.alpha_3 if found else None


def _country(numeric: Optional[str]) -> Optional[str]:
    import pycountry

    found = pycountry.countries.get(numeric=numeric) if numeric else None
    return found.alpha_2 if found else None


def _amount(areq: AReq) -> float:
    if not areq.purchaseAmount:
        return 0.0
    return int(areq.purchaseAmount) / (10 ** int(areq.purchaseExponent or 2))


def _timestamp(areq: AReq) -> str:
    if areq.purchaseDate:
        return datetime.strptime(areq.purchaseDate, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).isoformat()
    return datetime.now(timezone.utc).isoformat()


def threeds_signals(areq: AReq) -> List[Dict[str, Any]]:
    info = areq.acctInfo or AcctInfo()
    present = {
        "suspicious": info.suspiciousAccActivity == "02",
        "guest": info.chAccAgeInd == "01",
        "new_account": info.chAccAgeInd == "02",
        "new_ship": info.shipAddressUsageInd == "01",
        "ship_name": info.shipNameIndicator == "02",
        "country_mismatch": bool(areq.billAddrCountry and areq.shipAddrCountry
                                 and areq.billAddrCountry != areq.shipAddrCountry),
        "card_added": info.paymentAccInd == "02",
        "password_changed": info.chAccPwChangeInd == "02",
        "provisioning": (info.provisionAttemptsDay or "0").isdigit() and int(info.provisionAttemptsDay or 0) >= 3,
    }
    return [{"code": code, "points": points, "detail": detail}
            for key, code, points, detail in _THREEDS_SIGNALS if present[key]]


def to_transaction(areq: AReq) -> Dict[str, Any]:
    merchant = "-".join(p for p in (areq.acquirerBIN, areq.acquirerMerchantID) if p) or (areq.merchantName or "UNKNOWN")
    device = areq.sdkAppID or "|".join(p for p in (areq.browserIP, areq.browserUserAgent, areq.browserLanguage) if p)
    body = {
        "transaction_id": f"3DS-{areq.threeDSServerTransID}",
        "sender_id": pan_token(areq.acctNumber),
        "receiver_id": f"MERCHANT-{re.sub(r'[^A-Za-z0-9-]', '', merchant)[:100]}",
        "amount": _amount(areq),
        "channel": "CARD",
        "timestamp": _timestamp(areq),
        "receiver_name": areq.merchantName,
        "sender_name": areq.cardholderName,
        "receiver_country": _country(areq.merchantCountryCode),
        "mcc": areq.mcc,
        "ip_address": areq.browserIP,
        "device_fingerprint": ("3DS-" + hashlib.sha256(device.encode()).hexdigest()[:32]) if device else None,
        "description": f"3-D Secure {'payment' if areq.messageCategory == '01' else 'non-payment'} authentication",
        "initiation": "card",
    }
    currency = _currency(areq.purchaseCurrency)
    if areq.purchaseCurrency and currency is None:
        raise HTTPException(status_code=422, detail=f"Unknown ISO 4217 numeric currency {areq.purchaseCurrency}")
    if currency:
        body["currency"] = currency
    return {k: v for k, v in body.items() if v is not None}


def decide(score: float, action: str, policy_blocked: bool, areq: AReq) -> Dict[str, Optional[str]]:
    """Map the engine's verdict to a transStatus, respecting the requestor's preference and the channel."""
    from .models import Action

    challenge_pref = areq.threeDSRequestorChallengeInd or "01"   # omitted = no preference (EMV 3DS)
    if policy_blocked:
        return {"transStatus": "R", "transStatusReason": "12", "note": "A payment-control policy refuses this payment"}
    if action == Action.FREEZE.value:
        return {"transStatus": "R", "transStatusReason": "11", "note": "Suspected fraud"}
    if challenge_pref == "06":
        return {"transStatus": "I", "transStatusReason": None, "note": "Data shared only: no authentication requested"}
    if areq.deviceChannel == "03":                              # 3RI: no cardholder present to challenge
        if action == Action.APPROVE.value:
            return {"transStatus": "Y", "transStatusReason": None, "note": "Merchant-initiated, low risk"}
        return {"transStatus": "N", "transStatusReason": "11", "note": "Merchant-initiated and not low risk"}
    if challenge_pref in ("03", "04", "09"):
        return {"transStatus": "C", "transStatusReason": None,
                "note": "Challenge: the requestor mandated or preferred one"}
    if action == Action.APPROVE.value:
        exempt = challenge_pref in ("02", "05", "07", "08")
        return {"transStatus": "Y", "transStatusReason": None,
                "note": "Low risk" + ("; requestor exemption accepted" if exempt else "")}
    return {"transStatus": "C", "transStatusReason": None, "note": "Elevated risk: challenge the cardholder"}


@router.post("/v1/3ds/authentication-risk", response_model=RiskRecommendation, dependencies=[Depends(verify_api_key)])
async def authentication_risk(areq: AReq, request: Request, response: Response,
                              session: Session = Depends(get_session)):
    """Risk decision for one AReq, for the issuer's ACS (see the module docstring)."""
    from .decisioning import recommend
    from .main import score_transaction
    from .models import TransactionIn
    from .rules_engine import rules_provider

    payload = TransactionIn(**to_transaction(areq))
    scored = await score_transaction(request, response, payload, session)
    extra = threeds_signals(areq)
    score = min(100.0, float(scored.risk_score) + sum(s["points"] for s in extra))
    action = scored.recommended_action.value if hasattr(scored.recommended_action, "value") else scored.recommended_action
    if extra:
        _, recommended = recommend(score, rules_provider.get(session))
        action = recommended.value
    outcome = decide(score, action, bool(scored.policy_blocks), areq)
    return RiskRecommendation(threeDSServerTransID=areq.threeDSServerTransID, transStatus=outcome["transStatus"],
                              transStatusReason=outcome["transStatusReason"], riskScore=round(score, 1),
                              sentinelAction=action, reasonCodes=list(scored.reason_codes) + extra,
                              note=outcome["note"])
