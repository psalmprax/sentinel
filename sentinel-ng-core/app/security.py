"""Authentication helpers and insider-risk heuristics.

API authentication accepts either:

* the deployment master key (``SENTINEL_API_KEY``), compared in constant time, or
* a managed key issued through ``/v1/admin/api-keys`` (``sk_...``), which can be
  rotated and revoked without redeploying.
"""
import hashlib
import hmac
import logging
import os
import random
from datetime import datetime
from typing import Dict, Optional

from fastapi import HTTPException, Security
from fastapi.security import APIKeyHeader

logger = logging.getLogger("sentinel.security")

API_KEY_NAME = "X-Sentinel-Key"
DEV_API_KEY = "sentinel-dev-key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)


def get_sentinel_api_key() -> Optional[str]:
    """Return the master key. Production never falls back to a default."""
    configured = os.getenv("SENTINEL_API_KEY")
    if os.getenv("ENV") == "production":
        return configured
    return configured or DEV_API_KEY


def authenticate_key(api_key: Optional[str]) -> Optional[Dict]:
    """Resolve an API key to a principal, or ``None`` if it is not valid."""
    if not api_key:
        return None

    expected = get_sentinel_api_key()
    if expected and hmac.compare_digest(api_key.encode(), expected.encode()):
        return {"key_id": "master", "name": "master", "scopes": ["*"], "tenant_id": None}

    if api_key.startswith("sk_"):
        try:
            from .api_key_manager import api_key_manager

            return api_key_manager.verify_key(api_key)
        except Exception as exc:  # DB unavailable must not grant access
            logger.warning("Managed key verification failed: %s", exc)
    return None


async def verify_api_key(api_key: str = Security(api_key_header)) -> str:
    if authenticate_key(api_key):
        return api_key
    raise HTTPException(status_code=403, detail="Could not validate API Key")


class SentinelInsider:
    """Insider (employee) risk analytics.

    Signals: historical baseline, bulk export (DLP), restricted-branch access and
    off-hours access. Scores are deterministic for a given input so analysts can
    reproduce a result.
    """

    RESTRICTED_BRANCHES = {"B099"}
    WATCHLIST = {"STAFF_001": "HISTORICAL_SUSPICIOUS_BEHAVIOR"}
    EXFIL_SUSPECTS = {"STAFF_ADMIN_MALICIOUS"}

    def __init__(self):
        self.staff_list = ["STAFF_001", "STAFF_002", "STAFF_ADMIN"]

    @staticmethod
    def _baseline(staff_id: str) -> int:
        # Stable 0-15 jitter so identical staff always get the same baseline.
        return int(hashlib.sha256(staff_id.encode()).hexdigest(), 16) % 16

    def score_staff(self, staff_id: str, branch_id: str = "HQ", access_time: Optional[int] = None) -> Dict:
        risk_score = self._baseline(staff_id)
        alerts = []

        if staff_id in self.WATCHLIST:
            risk_score += 60
            alerts.append(self.WATCHLIST[staff_id])

        if staff_id in self.EXFIL_SUSPECTS:
            risk_score += 40
            alerts.append("POTENTIAL_DATA_EXFILTRATION_BULK_EXPORT")

        if branch_id in self.RESTRICTED_BRANCHES:
            risk_score += 30
            alerts.append("RESTRICTED_BRANCH_ACCESS_ATTEMPT")

        current_hour = access_time if access_time is not None else datetime.now().hour
        if current_hour < 5 or current_hour > 22:
            risk_score += 25
            alerts.append("OFF_HOURS_SYSTEM_ACCESS")

        risk_score = min(risk_score, 100)
        return {
            "staff_id": staff_id,
            "branch_id": branch_id,
            "risk_score": risk_score,
            "alerts": alerts,
            "status": "FLAGGED" if risk_score > 50 else "CLEAN",
        }


class SentinelAuth:
    """Mock device-bound authentication (OTP replacement) used by the demo."""

    def __init__(self):
        self.methods = ["CRYPTO_SIGNATURE", "DEVICE_BINDING", "BIOMETRIC_PASSKEY"]

    def authorize(self, user_id: str) -> Dict:
        return {
            "auth_method": random.choice(self.methods),
            "status": "SUCCESS",
            "token_verification": "VALID_DEVICE_BOUND",
            "otp_used": False,
        }
