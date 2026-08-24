"""
KYC/AML Watchlist Screening Service
Screens transaction parties against PEP (Politically Exposed Persons),
sanctions lists, and known fraud watchlists.

Lists are loaded from an operator-configured JSON source (KYC_WATCHLIST_PATH)
with shape: {"pep": [...], "sanctions": [...], "known_fraud": [...]}. In
development, a small demo list may be used when no source is configured; in
production an unconfigured or unreadable source yields an explicit
unavailable result so unscreened traffic is never waved through silently.
"""
import json
import logging
import os
import threading
import time

logger = logging.getLogger("sentinel.kyc")

KYC_WATCHLIST_PATH = os.getenv("KYC_WATCHLIST_PATH", "").strip()
_IS_PRODUCTION = os.getenv("ENV", "development").lower() == "production"
# Hard mode: when screening cannot run, raise (stopping the transaction)
# instead of returning a flagged-unavailable result. Default is soft mode.
KYC_FAIL_CLOSED_RUNTIME = os.getenv("KYC_FAIL_CLOSED_RUNTIME", "false").strip().lower() == "true"
_RELOAD_INTERVAL_SECONDS = 60

# Demo watchlists — development only, never used when ENV=production.
DEMO_PEP_WATCHLIST = {
    "ACC-GOV-001", "ACC-GOV-002", "ACC-PEP-MINISTER-001",
    "ACC-DIPLOMAT-NG-045", "ACC-ARMY-GEN-012"
}

DEMO_SANCTIONS_LIST = {
    "ACC-SANCTIONED-001", "ACC-SANCTIONED-002", "ACC-TERRORIST-FINANCE-001",
    "ACC-IRAN-TRADE-001", "ACC-DPRK-PROXY-001"
}

DEMO_KNOWN_FRAUD_ACCOUNTS = {
    "ACC-MULE-NETWORK-001", "ACC-MULE-NETWORK-002",
    "ACC-SIM-SWAP-SYNDICATE-001", "ACC-BEC-SCAM-001"
}


def _load_demo_watchlists() -> dict:
    logger.warning("[KYC] Using demo watchlists; configure KYC_WATCHLIST_PATH for production data")
    return {
        "pep": DEMO_PEP_WATCHLIST,
        "sanctions": DEMO_SANCTIONS_LIST,
        "known_fraud": DEMO_KNOWN_FRAUD_ACCOUNTS,
    }


def _load_watchlists() -> tuple[dict, str | None]:
    """
    Returns (watchlists, error). watchlists is empty when no usable source
    exists; error explains why. Reads KYC_WATCHLIST_PATH at call time so a
    repaired file can be picked up by the runtime reload path.
    """
    path = os.getenv("KYC_WATCHLIST_PATH", "").strip()
    if not path:
        if _IS_PRODUCTION:
            return {}, "KYC_WATCHLIST_SOURCE_NOT_CONFIGURED"
        return _load_demo_watchlists(), None

    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        watchlists = {
            "pep": {str(item) for item in data.get("pep", [])},
            "sanctions": {str(item) for item in data.get("sanctions", [])},
            "known_fraud": {str(item) for item in data.get("known_fraud", [])},
        }
        if not any(watchlists.values()):
            return {}, f"KYC_WATCHLIST_FILE_EMPTY:{path}"
        logger.info(
            "[KYC] Loaded watchlists from %s (pep=%d, sanctions=%d, fraud=%d)",
            path,
            len(watchlists["pep"]), len(watchlists["sanctions"]), len(watchlists["known_fraud"]),
        )
        return watchlists, None
    except Exception as exc:
        logger.error("[KYC] Failed to load watchlist file %s: %s", path, exc)
        if _IS_PRODUCTION:
            return {}, f"KYC_WATCHLIST_LOAD_FAILED:{path}"
        return _load_demo_watchlists(), f"KYC_WATCHLIST_LOAD_FAILED:{path}"


WATCHLISTS, WATCHLIST_ERROR = _load_watchlists()
_reload_lock = threading.Lock()
_last_reload_attempt: float | None = None


def _ensure_watchlists() -> dict:
    """
    Return the active watchlists. When empty (failed load), retry loading at
    most once per minute so a repaired file self-heals without a restart.
    """
    global WATCHLISTS, WATCHLIST_ERROR, _last_reload_attempt
    if WATCHLISTS:
        return WATCHLISTS

    now = time.monotonic()
    with _reload_lock:
        first_attempt = _last_reload_attempt is None
        if not WATCHLISTS and (
            first_attempt
            or now - _last_reload_attempt >= _RELOAD_INTERVAL_SECONDS
        ):
            _last_reload_attempt = now
            lists, error = _load_watchlists()
            if lists:
                WATCHLISTS, WATCHLIST_ERROR = lists, None
                logger.info("[KYC] Watchlists recovered at runtime")
    return WATCHLISTS


class WatchlistScreeningResult:
    def __init__(self):
        self.is_pep: bool = False
        self.is_sanctioned: bool = False
        self.is_known_fraud: bool = False
        self.risk_boost: int = 0
        self.flags: list = []
        self.available: bool = True
        self.error: str | None = None


class KYCScreeningService:
    """
    Screens sender and receiver IDs against multiple watchlists.
    Returns risk adjustments and flags for the scoring engine.

    Unavailable behavior is governed by KYC_FAIL_CLOSED_RUNTIME:
    - false (default): soft mode — results carry KYC_SCREENING_UNAVAILABLE
      and zero risk boost; traffic continues, reload retries in background.
    - true: hard mode — raises RuntimeError so the calling transaction fails;
      unscreened traffic is refused rather than waved through.
    """

    def _unavailable(self) -> WatchlistScreeningResult:
        """Handle the cannot-screen state according to the fail-closed knob."""
        if KYC_FAIL_CLOSED_RUNTIME:
            raise RuntimeError(
                f"KYC screening unavailable; fail-closed runtime mode active ({WATCHLIST_ERROR})"
            )
        result = WatchlistScreeningResult()
        result.available = False
        result.error = WATCHLIST_ERROR
        result.flags.append("KYC_SCREENING_UNAVAILABLE")
        return result

    def screen_account(self, account_id: str) -> WatchlistScreeningResult:
        # ── Screening unavailable: explicit non-coverage ──
        _ensure_watchlists()
        if not WATCHLISTS:
            return self._unavailable()

        # ── Cache-aside: check Redis/in-memory first (24h TTL) ──
        try:
            from .redis_cache import cache
            cached = cache.get_kyc_result(account_id)
            if cached is not None and cached.get("available", True):
                result = WatchlistScreeningResult()
                result.is_pep = cached.get("is_pep", False)
                result.is_sanctioned = cached.get("is_sanctioned", False)
                result.is_known_fraud = cached.get("is_known_fraud", False)
                result.risk_boost = cached.get("risk_boost", 0)
                result.flags = cached.get("flags", [])
                return result
        except Exception:
            pass

        result = WatchlistScreeningResult()

        if account_id in WATCHLISTS["pep"]:
            result.is_pep = True
            result.risk_boost += 15
            result.flags.append("PEP_MATCH")
            logger.warning(f"[KYC] PEP match detected: {account_id}")

        if account_id in WATCHLISTS["sanctions"]:
            result.is_sanctioned = True
            result.risk_boost += 50
            result.flags.append("SANCTIONS_HIT")
            logger.critical(f"[KYC] SANCTIONS match detected: {account_id}")

        if account_id in WATCHLISTS["known_fraud"]:
            result.is_known_fraud = True
            result.risk_boost += 30
            result.flags.append("KNOWN_FRAUD_ACCOUNT")
            logger.warning(f"[KYC] Known fraud account detected: {account_id}")

        # ── Cache the result (24h TTL) ──
        try:
            from .redis_cache import cache
            cache.cache_kyc_result(account_id, {
                "is_pep": result.is_pep, "is_sanctioned": result.is_sanctioned,
                "is_known_fraud": result.is_known_fraud, "risk_boost": result.risk_boost,
                "flags": result.flags, "available": True,
            })
        except Exception:
            pass

        return result

    def screen_transaction(self, sender_id: str, receiver_id: str) -> WatchlistScreeningResult:
        """Screens both parties of a transaction and returns the combined result."""
        combined = WatchlistScreeningResult()

        _ensure_watchlists()
        if not WATCHLISTS:
            return self._unavailable()

        sender_result = self.screen_account(sender_id)
        receiver_result = self.screen_account(receiver_id)

        combined.is_pep = sender_result.is_pep or receiver_result.is_pep
        combined.is_sanctioned = sender_result.is_sanctioned or receiver_result.is_sanctioned
        combined.is_known_fraud = sender_result.is_known_fraud or receiver_result.is_known_fraud
        combined.risk_boost = sender_result.risk_boost + receiver_result.risk_boost
        combined.flags = sender_result.flags + [f for f in receiver_result.flags if f not in sender_result.flags]

        return combined


kyc_service = KYCScreeningService()
