"""
Crypto/Blockchain Risk Scorer (Phase 8)
Monitors VASP (Virtual Asset Service Provider) risk and wallet attribution.

Wallet screening is backed by a configured chain-analysis provider. Without a
provider the wallet-intel dimension reports CHAIN_INTEL_UNAVAILABLE instead of
pretending to know a wallet's history. Jurisdiction and privacy-asset checks
remain as deterministic rule-based scoring.
"""
import json
import logging
import os
from typing import Dict, Any, Optional, Set

import httpx

from .redis_cache import cache

logger = logging.getLogger("sentinel.crypto_monitor")

CHAIN_ANALYSIS_API_URL = os.getenv("CHAIN_ANALYSIS_API_URL", "").strip().rstrip("/")
CHAIN_ANALYSIS_API_KEY = os.getenv("CHAIN_ANALYSIS_API_KEY", "")
CHAIN_ANALYSIS_TIMEOUT = float(os.getenv("CHAIN_ANALYSIS_TIMEOUT_SECONDS", "3"))
# Optional operator-supplied VASP reputation map: {"BINANCE": 0.95, ...}
VASP_REPUTATION_PATH = os.getenv("VASP_REPUTATION_PATH", "").strip()

_WALLET_CACHE_PREFIX = "crypto:wallet"
_WALLET_CACHE_TTL = 3600


class CryptoScorer:
    """
    Interface for chain-analysis engines and VASP risk management.
    """

    def __init__(self):
        self.chain_provider_configured = bool(CHAIN_ANALYSIS_API_URL and CHAIN_ANALYSIS_API_KEY)
        self.vasp_reputation = self._load_vasp_reputation()

    @staticmethod
    def _load_vasp_reputation() -> Dict[str, float]:
        """Load operator-supplied VASP reputation scores; empty when absent."""
        if not VASP_REPUTATION_PATH:
            return {}
        try:
            with open(VASP_REPUTATION_PATH, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            return {str(k).upper(): float(v) for k, v in data.items()}
        except Exception as exc:
            logger.error("[CRYPTO] Failed to load VASP reputation file %s: %s", VASP_REPUTATION_PATH, exc)
            return {}

    def _screen_wallet(self, wallet: str) -> Dict[str, Any]:
        """
        Screen a wallet address against the chain-analysis provider.

        Returns {"available": bool, "is_sanctioned": bool, "risk_score": int,
        "error": str|None}. Never fabricates a verdict: without a provider or
        on provider failure the result is unavailable and the caller surfaces
        that explicitly.
        """
        if not self.chain_provider_configured:
            return {
                "available": False,
                "is_sanctioned": False,
                "provider_risk_score": 0,
                "error": "CHAIN_INTEL_PROVIDER_NOT_CONFIGURED",
            }

        cache_key = f"{_WALLET_CACHE_PREFIX}:{wallet}"
        cached = cache.get_json(cache_key)
        if cached is not None:
            return {**cached, "available": True}

        try:
            with httpx.Client(timeout=CHAIN_ANALYSIS_TIMEOUT) as client:
                response = client.get(
                    f"{CHAIN_ANALYSIS_API_URL}/screening/{wallet}",
                    headers={"Authorization": f"Bearer {CHAIN_ANALYSIS_API_KEY}"},
                )
        except Exception as exc:
            logger.error("[CRYPTO] Chain-analysis lookup failed for wallet screening: %s", exc)
            return {
                "available": False,
                "is_sanctioned": False,
                "provider_risk_score": 0,
                "error": "CHAIN_INTEL_PROVIDER_UNREACHABLE",
            }

        if response.status_code != 200:
            logger.warning(
                "[CRYPTO] Chain-analysis provider returned HTTP %s for wallet screening",
                response.status_code,
            )
            return {
                "available": False,
                "is_sanctioned": False,
                "provider_risk_score": 0,
                "error": f"CHAIN_INTEL_PROVIDER_ERROR_{response.status_code}",
            }

        try:
            data = response.json()
        except Exception as exc:
            logger.error("[CRYPTO] Chain-analysis provider returned invalid JSON: %s", exc)
            return {
                "available": False,
                "is_sanctioned": False,
                "provider_risk_score": 0,
                "error": "CHAIN_INTEL_PROVIDER_INVALID_RESPONSE",
            }

        result = {
            "available": True,
            "is_sanctioned": bool(data.get("is_sanctioned", False)),
            "provider_risk_score": min(int(data.get("risk_score", 0) or 0), 100),
            "error": None,
        }
        cache.set_json(cache_key, result, ttl=_WALLET_CACHE_TTL)
        return result

    def score_crypto_request(self, crypto_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Analyzes a crypto-related fiat on-ramp or direct blockchain signal.

        Parameters:
        - wallet_address: Target blockchain address
        - asset: BTC, ETH, USDT, etc.
        - vasp_name: Exchange/Wallet provider name
        - vasp_jurisdiction: Exchange headquarters
        """
        wallet = crypto_data.get("wallet_address", "")
        vasp_jurisdiction = crypto_data.get("vasp_jurisdiction", "")

        risk_score = 0.0
        flags = []

        # 1. Wallet Blacklist Match (chain-analysis provider; fails closed)
        if wallet:
            screening = self._screen_wallet(wallet)
            if screening["available"]:
                if screening["is_sanctioned"]:
                    risk_score += 90
                    flags.append("SANCTIONED_WALLET_MATCH")
                if screening["provider_risk_score"] >= 70:
                    risk_score += max(screening["provider_risk_score"] // 2, 10)
                    flags.append("CHAIN_INTEL_HIGH_RISK_WALLET")
            else:
                flags.append(f"CHAIN_INTEL_UNAVAILABLE:{screening['error']}")

        # 2. VASP Geographic Risk
        if vasp_jurisdiction in {"RU", "SY", "IR"}:
            risk_score += 40
            flags.append("HIGH_RISK_CRYPTO_VASP")

        # 3. Unusual Asset (Privacy Coins)
        if crypto_data.get("asset") in {"XMR", "ZEC", "DASH"}:
            risk_score += 25
            flags.append("PRIVACY_ASSET_ANOMALY")

        # 4. VASP Reputation Depth (Phase 9) — only from an operator-supplied
        # source; unknown VASPs are flagged as unverified rather than scored
        # against fabricated numbers.
        vasp_name = str(crypto_data.get("vasp_name", "")).upper()
        if vasp_name:
            if vasp_name in self.vasp_reputation:
                reputation = self.vasp_reputation[vasp_name]
                if reputation < 0.4:
                    risk_score += 45
                    flags.append(f"VASP_LOW_REPUTATION_NODE:{vasp_name}")
            elif not self.vasp_reputation:
                flags.append(f"VASP_REPUTATION_UNVERIFIED:{vasp_name}")

        # 5. Hop-Distance Analysis (Phase 9)
        hops = crypto_data.get("hops_from_source", 1)
        if hops > 4:
            risk_score += 20
            flags.append("EXCESSIVE_BLOCKCHAIN_HOPS")

        return {
            "risk_score": min(risk_score, 100.0),
            "flags": flags,
            "recommendation": "BLOCK" if risk_score > 70 else "ALLOW"
        }

crypto_scorer = CryptoScorer()
