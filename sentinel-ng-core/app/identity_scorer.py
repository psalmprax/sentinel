from typing import List, Tuple, Optional
from datetime import datetime
from .models import AccountStatus
from .nibss_adapter import bvn_verifier, BVNVerificationResult

class IdentityScorer:
    """
    Scoring engine for new account registrations and identity verification.
    Focuses on detecting synthetic identities, synthetic IDs, and high-risk registrations.
    """
    
    def __init__(self):
        self.bvn_verifier = bvn_verifier

    async def score_onboarding(
        self, 
        bvn: str, 
        email: str, 
        phone: str, 
        device_id: str, 
        ip_address: str
    ) -> Tuple[float, List[str]]:
        """
        Evaluate the risk of a new registration/onboarding attempt.
        """
        score = 0.0
        flags = []

        # 1. NIBSS BVN Watchlist Check
        bvn_res = await self.bvn_verifier.verify(bvn, phone=phone)
        if bvn_res.is_verified:
            details = bvn_res.bvn_details
            if details and details.watch_listed:
                score += 80
                flags.append("NIBSS_WATCHLIST_HIT")
            if details and details.risk_score > 50:
                score += 30
                flags.append("NIBSS_HIGH_RISK_BVN")
        else:
            score += 20
            flags.append("BVN_VERIFICATION_FAILED")

        # 2. Synthetic Identity Heuristics
        # Check for throwaway email domains (simplified mock)
        if any(domain in email.lower() for domain in ["tempmail.com", "guerrillamail.com", "10minutemail.com"]):
            score += 40
            flags.append("THROWAWAY_EMAIL_DOMAIN")

        # 3. Device/Infrastructure Reputation
        # Massive account creation bursts from same device/IP (Simplified logic)
        # In production, this would query a Redis-backed counter
        if ip_address in ["127.0.0.1", "localhost"]: # Testing bypass
             pass
        elif ip_address.startswith("10.") or ip_address.startswith("192."):
             pass
        else:
            # Placeholder for shared infrastructure/public proxy check
            if "PROXY" in ip_address.upper() or "VPN" in ip_address.upper():
                score += 25
                flags.append("ANONYMOUS_IP_SOURCE")

        # 4. Age Heuristics (BVN Registration Date)
        if bvn_res.is_verified and bvn_res.bvn_details:
            reg_date_str = bvn_res.bvn_details.registration_date
            try:
                reg_date = datetime.strptime(reg_date_str, "%Y-%m-%d")
                age_days = (datetime.now() - reg_date).days
                if age_days < 30: # Account recently created - higher risk for immediate fraud
                    score += 15
                    flags.append("RECENT_BVN_REGISTRATION")
            except:
                pass

        # Cap score at 100
        score = min(score, 100)
        return score, flags

    def get_recommendation(self, score: float) -> str:
        if score >= 75:
            return "REJECT"
        if score >= 40:
            return "ENHANCED_KYC_REQUIRED"
        return "PASS"

identity_scorer = IdentityScorer()
