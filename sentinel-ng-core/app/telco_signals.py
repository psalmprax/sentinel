"""Mobile-operator signals: recent SIM swap, via the CAMARA SIM Swap API.

CAMARA (Linux Foundation / GSMA Open Gateway) standardises the API across operators
(Telefonica, Vodafone, Orange, Deutsche Telekom, MTN and others, directly or through
aggregators): ``POST {base}/check`` with ``{"phoneNumber": "+E164", "maxAge": hours}`` returns
``{"swapped": true|false}``.

A SIM swapped in the last few days, followed by a payment from a new device to a new payee, is
the signature of SIM-swap account takeover in every market that relies on SMS one-time codes.

Configuration: ``SIM_SWAP_API_URL`` (the check URL), ``SIM_SWAP_API_TOKEN`` (bearer token from the
operator or aggregator; operators that use CIBA consent issue it per number, which the bank's
integration obtains), ``SIM_SWAP_MAX_AGE_HOURS`` (default 72), ``SIM_SWAP_TIMEOUT_SECONDS``
(default 0.8). The call sits in the payment path, so it is short, and after repeated failures
it is skipped for a minute rather than slowing every payment.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Dict, Optional, Tuple

logger = logging.getLogger("sentinel.telco")

_lock = threading.Lock()
_failures = 0
_open_until = 0.0
_cache: Dict[Tuple[str, int], Tuple[float, Optional[bool]]] = {}
_CACHE_SECONDS = 300


def configured() -> bool:
    return bool(os.getenv("SIM_SWAP_API_URL", "").strip())


def recent_sim_swap(phone: Optional[str]) -> Dict:
    """{"available": bool, "swapped": Optional[bool], "max_age_hours": int, "error": Optional[str]}."""
    global _failures, _open_until
    max_age = int(os.getenv("SIM_SWAP_MAX_AGE_HOURS", "72"))
    if not phone or not configured():
        return {"available": False, "swapped": None, "max_age_hours": max_age, "error": "NOT_CONFIGURED"}
    now = time.monotonic()
    with _lock:
        cached = _cache.get((phone, max_age))
        if cached and now - cached[0] < _CACHE_SECONDS:
            return {"available": True, "swapped": cached[1], "max_age_hours": max_age, "error": None}
        if now < _open_until:
            return {"available": False, "swapped": None, "max_age_hours": max_age, "error": "CIRCUIT_OPEN"}
    import httpx

    headers = {"Content-Type": "application/json"}
    token = os.getenv("SIM_SWAP_API_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        from .tls_client import mtls_client_kwargs

        tls = mtls_client_kwargs("SIM_SWAP")
    except Exception:
        tls = {}
    try:
        with httpx.Client(timeout=float(os.getenv("SIM_SWAP_TIMEOUT_SECONDS", "0.8")), **tls) as client:
            resp = client.post(os.environ["SIM_SWAP_API_URL"], json={"phoneNumber": phone, "maxAge": max_age},
                               headers=headers)
        if resp.status_code != 200:
            raise RuntimeError(f"HTTP {resp.status_code}")
        swapped = resp.json().get("swapped")
        if not isinstance(swapped, bool):
            raise RuntimeError("response has no boolean 'swapped'")
    except Exception as exc:
        with _lock:
            _failures += 1
            if _failures >= 3:
                _open_until, _failures = time.monotonic() + 60, 0
        logger.warning("[TELCO] SIM swap check failed: %s", exc)
        return {"available": False, "swapped": None, "max_age_hours": max_age, "error": "UNAVAILABLE"}
    with _lock:
        _failures = 0
        _cache[(phone, max_age)] = (time.monotonic(), swapped)
        if len(_cache) > 50_000:
            _cache.clear()
    return {"available": True, "swapped": swapped, "max_age_hours": max_age, "error": None}
