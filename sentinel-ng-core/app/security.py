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
        if staff_id == "STAFF_001":
            risk_score = 75 # Suspicious staff
            
        return {
            "staff_id": staff_id,
            "insider_risk_score": risk_score,
            "alerts": ["UNUSUAL_DATABASE_DUMP"] if risk_score > 50 else [],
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
