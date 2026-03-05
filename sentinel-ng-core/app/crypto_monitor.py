"""
Crypto/Blockchain Risk Scorer (Phase 8)
Monitors VASP (Virtual Asset Service Provider) risk and wallet attribution.
"""
import logging
import hashlib
from typing import Dict, Any, Optional

logger = logging.getLogger("sentinel.crypto_monitor")

class CryptoScorer:
    """
    Interface for chain-analysis engines and VASP risk management.
    """

    def __init__(self):
        # Sample blacklisted wallet prefixes for simulation
        self.blacklisted_wallets = {"bc1q_evil", "0x_scam", "addr_shadow"}
        # Phase 9: VASP Reputation Score (0.0 to 1.0)
        self.vasp_reputation = {
            "BINANCE": 0.9,
            "COINBASE": 0.95,
            "UNKNOWN_P2P": 0.3,
            "MIXER_PROTOCOL": 0.05
        }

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

        # 1. Wallet Blacklist Match
        for blacklisted in self.blacklisted_wallets:
            if wallet.startswith(blacklisted):
                risk_score += 90
                flags.append("SANCTIONED_WALLET_MATCH")

        # 2. VASP Geographic Risk
        if vasp_jurisdiction in {"RU", "SY", "IR"}:
            risk_score += 40
            flags.append("HIGH_RISK_CRYPTO_VASP")

        # 3. Unusual Asset (Privacy Coins)
        if crypto_data.get("asset") in {"XMR", "ZEC", "DASH"}:
            risk_score += 25
            flags.append("PRIVACY_ASSET_ANOMALY")

        # 4. VASP Reputation Depth (Phase 9)
        vasp_name = crypto_data.get("vasp_name", "UNKNOWN").upper()
        reputation = self.vasp_reputation.get(vasp_name, 0.5)
        if reputation < 0.4:
            risk_score += 45
            flags.append(f"VASP_LOW_REPUTATION_NODE: {vasp_name}")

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
