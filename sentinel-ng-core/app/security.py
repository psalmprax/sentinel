import random
from typing import Dict, List, Tuple

class SentinelInsider:
    def __init__(self):
        self.staff_list = ["STAFF_001", "STAFF_002", "STAFF_ADMIN"]

    def score_staff(self, staff_id: str, branch_id: str = "HQ", access_time: int = None) -> Dict:
        """
        Insider risk analytics for employees.
        Checks for:
        1. Bulk Export (DLP)
        2. Cross-branch access anomaly
        3. Off-hours access
        """
        risk_score = random.randint(0, 15)
        alerts = []
        
        # 1. Identity Baseline
        if staff_id == "STAFF_001":
            risk_score += 60 
            alerts.append("HISTORICAL_SUSPICIOUS_BEHAVIOR")
            
        # 2. Bulk Export Detection
        if staff_id == "STAFF_ADMIN_MALICIOUS" or random.random() < 0.01:
            risk_score += 40
            alerts.append("POTENTIAL_DATA_EXFILTRATION_BULK_EXPORT")

        # 3. Cross-branch Access Check
        # In mock, branch_id "B099" is restricted
        if branch_id == "B099":
            risk_score += 30
            alerts.append("RESTRICED_BRANCH_ACCESS_ATTEMPT")

        # 4. Off-hours Access Detection
        # Mock: 11 PM to 5 AM are off-hours
        current_hour = access_time if access_time is not None else random.randint(0, 23)
        if current_hour < 5 or current_hour > 22:
            risk_score += 25
            alerts.append("OFF_HOURS_SYSTEM_ACCESS")

        return {
            "staff_id": staff_id,
            "branch_id": branch_id,
            "risk_score": min(risk_score, 100),
            "alerts": alerts if alerts else [],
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
    if os.getenv("ENV") == "production":
        return os.getenv("SENTINEL_API_KEY")
    return os.getenv("SENTINEL_API_KEY") or "2348000000101"

async def verify_api_key(api_key: str = Security(api_key_header)):
    expected = get_sentinel_api_key()
    if expected and api_key == expected:
        return api_key
    print(f"DEBUG_AUTH: Expected='{expected}', Provided='{api_key}'")
    raise HTTPException(status_code=403, detail="Could not validate API Key")
