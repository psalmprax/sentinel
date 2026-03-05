import random
from typing import Dict, List, Tuple

class SentinelInsider:
    def __init__(self):
        self.staff_list = ["STAFF_001", "STAFF_002", "STAFF_ADMIN"]

    def score_staff(self, staff_id: str) -> Dict:
        """
        Mock insider risk analytics for employees.
        """
        risk_score = random.randint(0, 15)
        alerts = []
        if staff_id == "STAFF_001":
            risk_score = 75 # Suspicious staff
            
        # 1. Bulk Export Detection (Phase 9)
        # In mock, simulate suspicious activity for specific ID
        if staff_id == "STAFF_ADMIN_MALICIOUS":
            risk_score = 90
            alerts.append("POTENTIAL_DATA_EXFILTRATION_BULK_EXPORT")

        return {
            "staff_id": staff_id,
            "risk_score": risk_score,
            "alerts": alerts if alerts else ["UNUSUAL_DATABASE_DUMP"] if risk_score > 50 else [],
            "status": "FLAGGED" if risk_score > 50 else "CLEAN"
        }

class SentinelAuth:
    def __init__(self):
        self.methods = ["CRYPTO_SIGNATURE", "DEVICE_BINDING", "BIOMETRIC_PASSKEY"]

    def authorize(self, user_id: str) -> Dict:
        """
        Mock next-gen authentication (OTP replacement).
        """
        return {
            "auth_method": random.choice(self.methods),
            "status": "SUCCESS",
            "token_verification": "VALID_DEVICE_BOUND",
            "otp_used": False # Revolutionary differentiator
        }

import os
from fastapi import Security, HTTPException
from fastapi.security import APIKeyHeader

API_KEY_NAME = "X-Sentinel-Key"
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=False)

def get_sentinel_api_key():
    key = os.getenv("SENTINEL_API_KEY")
    if not key and os.getenv("ENV") == "production":
        return None
    return key or "sentinel-dev-key"

async def verify_api_key(api_key: str = Security(api_key_header)):
    expected = get_sentinel_api_key()
    if expected and api_key == expected:
        return api_key
    raise HTTPException(status_code=403, detail="Could not validate API Key")
