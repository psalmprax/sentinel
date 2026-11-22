"""EMV 3DS adapter with a fail-closed production contract."""

from __future__ import annotations

import hashlib
import os
import time
from enum import Enum
from typing import Optional

import httpx


class ThreeDSVersion(str, Enum):
    V1 = "1.0"
    V2_1 = "2.1.0"
    V2_2 = "2.2.0"


class ThreeDSStatus(str, Enum):
    AUTHENTICATED = "Y"
    ATTEMPTED = "A"
    NOT_AUTHENTICATED = "N"
    UNAVAILABLE = "U"
    REJECTED = "R"
    CHALLENGE = "C"


class ThreeDSResult:
    def __init__(self):
        self.status = ThreeDSStatus.UNAVAILABLE
        self.version = ThreeDSVersion.V2_2
        self.eci = ""
        self.cavv = ""
        self.ds_trans_id = ""
        self.acs_trans_id = ""
        self.risk_score = 0
        self.challenge_required = False
        self.frictionless = False
        self.error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "status": self.status.value,
            "version": self.version.value,
            "eci": self.eci,
            "cavv": self.cavv,
            "ds_trans_id": self.ds_trans_id,
            "acs_trans_id": self.acs_trans_id,
            "risk_score": self.risk_score,
            "challenge_required": self.challenge_required,
            "frictionless": self.frictionless,
            "error": self.error,
        }


class ThreeDSAdapter:
    def __init__(self):
        self.server_url = os.getenv("THREEDS_SERVER_URL", "").strip().rstrip("/")
        self.api_key = os.getenv("THREEDS_API_KEY", "").strip()
        self.merchant_id = os.getenv("THREEDS_MERCHANT_ID", "").strip()
        self.is_enabled = os.getenv("THREEDS_ENABLED", "false").lower() == "true"

    @property
    def production(self) -> bool:
        return os.getenv("ENV", "development").lower() == "production"

    async def authenticate(self, card_number_hash: str, amount: float, currency: str,
                           merchant_name: str = "SentinelNG Protected Merchant",
                           cardholder_name: Optional[str] = None, device_channel: str = "02",
                           risk_score: float = 0.0) -> ThreeDSResult:
        if not self.is_enabled:
            if self.production:
                return self._unavailable("THREEDS_DISABLED")
            return self._development_result(risk_score, amount)
        if not self.server_url or not self.api_key or not self.merchant_id:
            return self._unavailable("THREEDS_PROVIDER_NOT_CONFIGURED")

        payload = {
            "threeDSServerTransID": hashlib.sha256(f"{card_number_hash}:{time.time()}".encode()).hexdigest()[:36],
            "acctNumber": card_number_hash,
            "purchaseAmount": str(int(amount * 100)),
            "purchaseCurrency": currency,
            "merchantName": merchant_name,
            "cardholderName": cardholder_name,
            "deviceChannel": device_channel,
            "messageVersion": ThreeDSVersion.V2_2.value,
            "messageType": "AReq",
            "merchantId": self.merchant_id,
        }
        try:
            async with httpx.AsyncClient(timeout=float(os.getenv("THREEDS_TIMEOUT_SECONDS", "5"))) as client:
                response = await client.post(
                    f"{self.server_url}/v2/auth",
                    json=payload,
                    headers={"Authorization": f"Bearer {self.api_key}"},
                )
                response.raise_for_status()
                data = response.json()
            return self._from_provider(data)
        except Exception as exc:
            return self._unavailable(f"THREEDS_PROVIDER_ERROR: {type(exc).__name__}")

    def _from_provider(self, data: dict) -> ThreeDSResult:
        result = ThreeDSResult()
        try:
            result.status = ThreeDSStatus(data.get("status", "U"))
        except ValueError:
            result.status = ThreeDSStatus.UNAVAILABLE
        try:
            result.version = ThreeDSVersion(data.get("version", ThreeDSVersion.V2_2.value))
        except ValueError:
            result.version = ThreeDSVersion.V2_2
        result.eci = str(data.get("eci", ""))
        result.cavv = str(data.get("cavv", ""))
        result.ds_trans_id = str(data.get("ds_trans_id", data.get("dsTransID", "")))
        result.acs_trans_id = str(data.get("acs_trans_id", data.get("acsTransID", "")))
        result.risk_score = int(data.get("risk_score", 0))
        result.challenge_required = result.status == ThreeDSStatus.CHALLENGE
        result.frictionless = bool(data.get("frictionless", False))
        return result

    @staticmethod
    def _unavailable(error: str) -> ThreeDSResult:
        result = ThreeDSResult()
        result.error = error
        return result

    @staticmethod
    def _development_result(risk_score: float, amount: float) -> ThreeDSResult:
        result = ThreeDSResult()
        result.ds_trans_id = hashlib.sha256(f"dev:{risk_score}:{amount}:{time.time()}".encode()).hexdigest()[:36]
        if risk_score < 30:
            result.status = ThreeDSStatus.AUTHENTICATED
            result.frictionless = True
            result.eci = "05"
        elif risk_score < 70:
            result.status = ThreeDSStatus.CHALLENGE
            result.challenge_required = True
            result.eci = "06"
        else:
            result.status = ThreeDSStatus.NOT_AUTHENTICATED
            result.eci = "07"
        result.risk_score = int(min(max(risk_score, 0), 99))
        return result

    def get_risk_adjustment(self, result: ThreeDSResult) -> float:
        return {
            ThreeDSStatus.AUTHENTICATED: -15,
            ThreeDSStatus.ATTEMPTED: -5,
            ThreeDSStatus.CHALLENGE: 0,
            ThreeDSStatus.NOT_AUTHENTICATED: 20,
            ThreeDSStatus.REJECTED: 30,
            ThreeDSStatus.UNAVAILABLE: 5,
        }.get(result.status, 0)


threeds_adapter = ThreeDSAdapter()
