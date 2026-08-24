"""
USSD Fraud Ingestion Layer
Specialized adapter for Nigerian USSD (e.g. *737#, *894#) transaction monitoring.
Detects session hijacking, SIM swaps, and suspicious USSD velocity.
"""
import logging
import os
import time
from typing import Dict, Any, List, Optional

import httpx

from .redis_cache import cache

logger = logging.getLogger("sentinel.ussd_adapter")

USSD_IMSI_PROVIDER_URL = os.getenv("USSD_IMSI_PROVIDER_URL", "").strip().rstrip("/")
USSD_IMSI_PROVIDER_API_KEY = os.getenv("USSD_IMSI_PROVIDER_API_KEY", "")
USSD_PROVIDER_TIMEOUT = float(os.getenv("USSD_PROVIDER_TIMEOUT_SECONDS", "2"))

VELOCITY_WINDOW_SECONDS = int(os.getenv("USSD_VELOCITY_WINDOW_SECONDS", "120"))
VELOCITY_MAX_SESSIONS = int(os.getenv("USSD_VELOCITY_MAX_SESSIONS", "5"))

_VELOCITY_KEY_PREFIX = "ussd:velocity"
_LAC_KEY_PREFIX = "ussd:lac"
_IMSI_CACHE_PREFIX = "ussd:imsi"
_IMSI_CACHE_TTL = 300


class USSDAdapter:
    """
    Ingests and analyzes signals from USSD Gateways/aggregators.

    Session state (velocity windows and last-known cell) lives in the shared
    cache so detection works consistently across pods.
    """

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
        flags: List[str] = []
        is_blocked = False

        # 1. SIM Swap Detection (IMSI Change)
        registered_imsi = self._get_registered_imsi(msisdn)
        if imsi and registered_imsi and imsi != registered_imsi:
            risk_score += 85
            flags.append("SIM_SWAP_DETECTED")
            is_blocked = True
        elif imsi and registered_imsi is None:
            # Provider unavailable: surface explicit non-coverage rather than
            # silently pretending the IMSI matched.
            flags.append("SIM_SWAP_CHECK_UNAVAILABLE")
            logger.warning("[USSD] Registered IMSI unavailable for %s; SIM-swap check skipped", msisdn)

        # 2. Session Hijacking / Impossible Travel (LAC Velocity)
        last_seen = self._get_last_cell(msisdn)
        if lac and last_seen and last_seen.get("lac") and lac != last_seen["lac"]:
            elapsed = time.time() - float(last_seen.get("ts", 0))
            if elapsed < VELOCITY_WINDOW_SECONDS:
                risk_score += 40
                flags.append("USSD_LOCATION_ANOMALY")

        # 3. Micro-Command Harvesting (Velocity)
        session_count = self._record_session_and_count(msisdn)
        if session_count > VELOCITY_MAX_SESSIONS:
            risk_score += 30
            flags.append("USSD_VELOCITY_STORM")

        # Update shared cache
        if msisdn:
            cache.set_json(f"{_LAC_KEY_PREFIX}:{msisdn}", {"lac": lac, "ts": time.time()}, ttl=3600)

        return {
            "msisdn": msisdn,
            "risk_score": float(risk_score),
            "flags": flags,
            "decision": "BLOCK" if is_blocked or risk_score > 75 else "ALLOW",
        }

    def _get_registered_imsi(self, msisdn: str) -> Optional[str]:
        """
        Fetch the registered IMSI for this MSISDN from the configured MNO or
        core-banking provider. Returns None when the provider is not
        configured or unreachable; callers must treat None as "check cannot
        run", never as a match.
        """
        if not msisdn:
            return None

        cached = cache.get_json(f"{_IMSI_CACHE_PREFIX}:{msisdn}")
        if cached is not None:
            return cached.get("imsi")

        if not USSD_IMSI_PROVIDER_URL or not USSD_IMSI_PROVIDER_API_KEY:
            return None

        try:
            with httpx.Client(timeout=USSD_PROVIDER_TIMEOUT) as client:
                response = client.get(
                    f"{USSD_IMSI_PROVIDER_URL}/imsi/{msisdn}",
                    headers={"Authorization": f"Bearer {USSD_IMSI_PROVIDER_API_KEY}"},
                )
            if response.status_code == 200:
                imsi = response.json().get("imsi")
                if imsi:
                    cache.set_json(f"{_IMSI_CACHE_PREFIX}:{msisdn}", {"imsi": imsi}, ttl=_IMSI_CACHE_TTL)
                    return imsi
            logger.warning("[USSD] IMSI provider returned HTTP %s for %s", response.status_code, msisdn)
        except Exception as exc:
            logger.error("[USSD] IMSI provider lookup failed for %s: %s", msisdn, exc)

        return None

    def _record_session_and_count(self, msisdn: str) -> int:
        """Append now to the sliding window and return sessions inside it."""
        if not msisdn:
            return 0

        key = f"{_VELOCITY_KEY_PREFIX}:{msisdn}"
        now = time.time()
        window_start = now - VELOCITY_WINDOW_SECONDS

        timestamps = cache.get_json(key)
        if not isinstance(timestamps, list):
            timestamps = []
        recent = [float(ts) for ts in timestamps if float(ts) > window_start]
        recent.append(now)
        cache.set_json(key, recent, ttl=max(VELOCITY_WINDOW_SECONDS * 2, 300))

        return len(recent)

    def _get_last_cell(self, msisdn: str) -> Optional[Dict[str, Any]]:
        if not msisdn:
            return None
        record = cache.get_json(f"{_LAC_KEY_PREFIX}:{msisdn}")
        return record if isinstance(record, dict) else None


ussd_adapter = USSDAdapter()
