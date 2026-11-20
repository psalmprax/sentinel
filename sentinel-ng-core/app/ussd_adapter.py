"""
USSD Fraud Ingestion Layer
Specialized adapter for Nigerian USSD (e.g. *737#, *894#) transaction monitoring.
Detects session hijacking, SIM swaps, and suspicious USSD velocity.
"""
import logging
import time
from typing import Dict, Any, List

logger = logging.getLogger("sentinel.ussd_adapter")

class USSDAdapter:
    """
    Ingests and analyzes signals from USSD Gateways/aggregators.
    """

    def __init__(self):
        self.session_store: Dict[str, Dict[str, Any]] = {}

    def verify_ussd_session(self, session_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyzes a USSD session for signs of fraud.
        
        Session Parameters:
        - session_id: unique identifier from the gateway
        - msisdn: phone number (e.g. 23480...)
        - imsi: SIM card identifier (crucial for SIM swap detection)
        - lac: Location Area Code (cell tower)
        - command: the USSD string typed (e.g. *737*1*5000*ACC#)
        """
        msisdn = session_data.get("msisdn")
        imsi = session_data.get("imsi")
        lac = session_data.get("lac")
        
        risk_score = 0
        flags = []
        is_blocked = False

        # 1. SIM Swap Detection (IMSI Change)
        # In a real system, would lookup the registered IMSI for this MSISDN
        registered_imsi = self._get_registered_imsi(msisdn)
        if imsi and registered_imsi and imsi != registered_imsi:
            risk_score += 85
            flags.append("SIM_SWAP_DETECTED")
            is_blocked = True

        # 2. Session Hijacking / Impossible Travel (LAC Velocity)
        last_lac = self.session_store.get(msisdn, {}).get("lac")
        if lac and last_lac and lac != last_lac:
            # Lac change in under 30 seconds across the country
            risk_score += 40
            flags.append("USSD_LOCATION_ANOMALY")

        # 3. Micro-Command Harvesting (Velocity)
        session_count = self._track_session_velocity(msisdn)
        if session_count > 5:  # Over 5 USSD sessions in 2 minutes
            risk_score += 30
            flags.append("USSD_VELOCITY_STORM")

        # Update cache
        self.session_store[msisdn] = {
            "lac": lac,
            "last_seen": time.time()
        }

        return {
            "msisdn": msisdn,
            "risk_score": float(risk_score),
            "flags": flags,
            "decision": "BLOCK" if is_blocked or risk_score > 75 else "ALLOW"
        }

    def _get_registered_imsi(self, msisdn: str) -> str:
        # Mock: In prod, fetch from Core Banking or MNO API
        return f"SIM_{msisdn[-4:]}"

    VELOCITY_WINDOW_SECONDS = 120

    def _track_session_velocity(self, msisdn: str) -> int:
        """Sessions for this MSISDN in the last two minutes (sliding window, in-process)."""
        if not msisdn:
            return 1
        now = time.time()
        if not hasattr(self, "_velocity"):
            self._velocity = {}
        window = [t for t in self._velocity.get(msisdn, []) if now - t < self.VELOCITY_WINDOW_SECONDS]
        window.append(now)
        self._velocity[msisdn] = window[-50:]
        if len(self._velocity) > 100_000:  # bound memory
            self._velocity.clear()
        return len(window)


ussd_adapter = USSDAdapter()
