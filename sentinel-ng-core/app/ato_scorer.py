"""
Advanced ATO (Account Takeover) Scorer (Phase 8)
Multi-factor behavioral drift detection.
"""
import logging
import time
from typing import Dict, Any, List, Optional

logger = logging.getLogger("sentinel.ato_scorer")

class ATOScorer:
    """
    Detects when a session deviates significantly from user's historical baseline.
    """

    def analyze_ato_risk(self, account_id: str, session_info: Dict[str, Any], historical_profile: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """
        Parameters:
        - device_id: Current hardware ID
        - ip_address: Current IP
        - browser_fingerprint: Canvas/Audio signature
        - login_velocity: Attempts in last 5 min
        """
        risk_score = 0.0
        flags = []

        if not historical_profile:
            return {"risk_score": 10.0, "flags": ["NEW_ACCOUNT_PROFILE"]}

        # 1. Device Drift
        if session_info.get("device_id") != historical_profile.get("last_known_device_id"):
            risk_score += 25
            flags.append("NEW_DEVICE_LOGIN")

        # 2. Network Drift (IP Subnet)
        curr_ip = str(session_info.get("ip_address") or "")
        last_ip = str(historical_profile.get("last_known_ip") or "")
        if curr_ip and last_ip and curr_ip[:7] != last_ip[:7]: # Basic subnet mismatch
            risk_score += 15
            flags.append("NEW_NETWORK_REGION")

        # 3. Browser Fingerprint Deviation
        curr_fp = session_info.get("browser_fingerprint")
        last_fp = historical_profile.get("last_known_browser_fingerprint")
        if curr_fp and last_fp and curr_fp != last_fp:
            risk_score += 30
            flags.append("BROWSER_SIGNATURE_MISMATCH")

        # 4. Credential Stuffing Marker (Velocity)
        if int(session_info.get("login_velocity", 0)) > 3:
            risk_score += 45
            flags.append("CREDENTIAL_STUFFING_VELOCITY")

        return {
            "account_id": account_id,
            "ato_risk_score": min(risk_score, 100.0),
            "flags": flags,
            "status": "SUSPICIOUS" if risk_score > 50 else "SECURE"
        }

ato_scorer = ATOScorer()
