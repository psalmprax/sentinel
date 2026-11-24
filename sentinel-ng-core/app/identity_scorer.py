import logging
import os
import time
from datetime import datetime
from typing import List, Tuple, Optional

import httpx

from .models import AccountStatus
from .nibss_adapter import bvn_verifier, BVNVerificationResult
from .redis_cache import cache

logger = logging.getLogger("sentinel.identity_scorer")

IP_INTEL_API_URL = os.getenv("IP_INTEL_API_URL", "").strip().rstrip("/")
IP_INTEL_API_KEY = os.getenv("IP_INTEL_API_KEY", "")
IP_INTEL_TIMEOUT = float(os.getenv("IP_INTEL_TIMEOUT_SECONDS", "2"))

ONBOARD_BURST_WINDOW_SECONDS = int(os.getenv("ONBOARD_BURST_WINDOW_SECONDS", "600"))
ONBOARD_BURST_MAX = int(os.getenv("ONBOARD_BURST_MAX_PER_WINDOW", "5"))

_BURST_KEY_PREFIX = "onboard:burst"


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
        ip_address: str,
        id_type: str = "NG_BVN",
        id_country: str = "NG",
    ) -> Tuple[float, List[str], bool]:
        """
        Evaluate the risk of a new registration/onboarding attempt. ``bvn`` is the identity number (already
        normalised); for any id_type other than NG_BVN the active jurisdiction pack's identity provider checks
        it, when the ID is from one of the pack's countries.
        """
        score = 0.0
        flags = []

        if id_type != "NG_BVN":
            verified, id_score, id_flags = await self._verify_other_identity(bvn, id_type, id_country)
            score += id_score
            flags += id_flags
            bvn_res = None
        else:
            bvn_res = await self.bvn_verifier.verify(bvn, phone=phone)
        score = await self._score_common(score, flags, email, ip_address)
        if bvn_res is None:
            return min(score, 100), flags, verified
        return await self._score_bvn(bvn_res, score, flags)

    async def _verify_other_identity(self, id_number: str, id_type: str, id_country: str):
        """(verified, points, flags) from the jurisdiction pack's identity provider."""
        from .jurisdictions import get_jurisdiction

        pack = get_jurisdiction()
        provider = getattr(pack, "identity", None)
        if id_country not in (pack.countries or ()) or not hasattr(provider, "verify_identity"):
            # A foreign passport, say: nothing here can check it. Recorded, not scored.
            return False, 0.0, [f"IDENTITY_NOT_VERIFIABLE_HERE:{id_type}"]
        res = await provider.verify_identity(id_number)
        if not getattr(res, "available", True):
            return False, 20.0, [f"IDENTITY_VERIFICATION_UNAVAILABLE:{res.error or 'UNKNOWN'}"]
        if not res.is_verified:
            return False, 20.0, ["IDENTITY_VERIFICATION_FAILED"]
        return True, 0.0, []

    async def _score_common(self, score: float, flags: List[str], email: str, ip_address: str) -> float:
        """E-mail, IP and burst heuristics (any country); appends to flags, returns the new score."""
        # 2. Synthetic Identity Heuristics
        # Throwaway email domains (operator-extendable list)
        throwaway_domains = [
            d.strip().lower()
            for d in os.getenv("THROWAWAY_EMAIL_DOMAINS", "").split(",") if d.strip()
        ] or ["tempmail.com", "guerrillamail.com", "10minutemail.com"]
        if any(domain in email.lower() for domain in throwaway_domains):
            score += 40
            flags.append("THROWAWAY_EMAIL_DOMAIN")

        # 3. Device/Infrastructure Reputation
        # Anonymous-IP intelligence via configured provider; fail-closed when
        # unconfigured or unreachable (reported, never guessed).
        ip_verdict = await self._check_ip_intel(ip_address)
        if ip_verdict["available"] and ip_verdict["anonymous"]:
            score += 25
            flags.append("ANONYMOUS_IP_SOURCE")
        elif not ip_verdict["available"]:
            flags.append(f"IP_INTEL_UNAVAILABLE:{ip_verdict['error']}")

        # 3b. Onboarding burst detection — shared sliding window per source IP
        burst_count = self._record_onboarding_and_count(ip_address)
        if burst_count > ONBOARD_BURST_MAX:
            score += 30
            flags.append("ONBOARDING_VELOCITY_BURST")

        return score

    async def _score_bvn(self, bvn_res, score: float, flags: List[str]):
        """NIBSS watch-list, verification and BVN age."""
        if not getattr(bvn_res, "available", True):
            # NIBSS could not answer: say so, and hold the onboarding for review rather than
            # calling the customer's BVN "failed" (or waving it through as clean).
            score += 20
            flags.append(f"BVN_VERIFICATION_UNAVAILABLE:{bvn_res.error or 'UNKNOWN'}")
        elif bvn_res.is_verified:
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

        # 4. Age Heuristics (BVN Registration Date)
        if bvn_res.is_verified and bvn_res.bvn_details:
            reg_date_str = bvn_res.bvn_details.registration_date
            try:
                reg_date = datetime.strptime(str(reg_date_str)[:10], "%Y-%m-%d")
                age_days = (datetime.now() - reg_date).days
                if age_days < 30:  # BVN registered recently: higher risk of immediate fraud
                    score += 15
                    flags.append("RECENT_BVN_REGISTRATION")
            except (TypeError, ValueError):
                flags.append("BVN_REGISTRATION_DATE_UNREADABLE")

        return min(score, 100), flags, bvn_res.is_verified

    async def _check_ip_intel(self, ip_address: str) -> dict:
        """
        Query the configured anonymous-IP intelligence provider.

        Returns {"available": bool, "anonymous": bool, "error": str|None}.
        Without a provider (or on failure) available is False — callers must
        surface that rather than assume the IP is clean.
        """
        if not ip_address or ip_address in {"127.0.0.1", "localhost", "::1"}:
            return {"available": False, "anonymous": False, "error": "IP_NOT_EXTERNALLY_ROUTABLE"}
        if ip_address.startswith("10.") or ip_address.startswith("192.168.") or ip_address.startswith("172.16."):
            return {"available": False, "anonymous": False, "error": "IP_PRIVATE_RANGE"}

        if not IP_INTEL_API_URL or not IP_INTEL_API_KEY:
            return {"available": False, "anonymous": False, "error": "IP_INTEL_PROVIDER_NOT_CONFIGURED"}

        try:
            async with httpx.AsyncClient(timeout=IP_INTEL_TIMEOUT) as client:
                response = await client.get(
                    f"{IP_INTEL_API_URL}/{ip_address}",
                    headers={"Authorization": f"Bearer {IP_INTEL_API_KEY}"},
                )
        except Exception as exc:
            logger.error("[IDENTITY] IP intel lookup failed for %s: %s", ip_address, exc)
            return {"available": False, "anonymous": False, "error": "IP_INTEL_PROVIDER_UNREACHABLE"}

        if response.status_code != 200:
            return {
                "available": False,
                "anonymous": False,
                "error": f"IP_INTEL_PROVIDER_ERROR_{response.status_code}",
            }

        data = response.json()
        return {
            "available": True,
            "anonymous": bool(
                data.get("is_proxy") or data.get("is_vpn")
                or data.get("is_tor") or data.get("is_hosting")
            ),
            "error": None,
        }

    def _record_onboarding_and_count(self, ip_address: str) -> int:
        """Append now to the per-IP sliding window and return registrations inside it."""
        if not ip_address:
            return 0

        key = f"{_BURST_KEY_PREFIX}:{ip_address}"
        now = time.time()
        window_start = now - ONBOARD_BURST_WINDOW_SECONDS

        timestamps = cache.get_json(key)
        if not isinstance(timestamps, list):
            timestamps = []
        recent = [float(ts) for ts in timestamps if float(ts) > window_start]
        recent.append(now)
        cache.set_json(key, recent, ttl=max(ONBOARD_BURST_WINDOW_SECONDS * 2, 300))

        return len(recent)

    def get_recommendation(self, score: float) -> str:
        if score >= 75:
            return "REJECT"
        if score >= 40:
            return "ENHANCED_KYC_REQUIRED"
        return "PASS"

identity_scorer = IdentityScorer()
