import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .experimental import experimental_enabled

from .models import Transaction, RiskLevel, Action
from .rules_engine import defaults as rule_defaults
from .ussd_adapter import ussd_adapter
from .voice_biometrics import voice_scorer
from .cross_border_adapter import cross_border_adapter
from .crypto_monitor import crypto_scorer
from .merchant_risk_scorer import merchant_risk_scorer
from .deepfake_video_detector import video_detector
from .chaos_mesh_defender import chaos_defender

_CRYPTO_WORDS = re.compile(r"\b(bitcoin|btc|usdt|crypto|binance|ethereum|eth)\b", re.IGNORECASE)


def _env_set(name: str) -> Set[str]:
    return {v.strip() for v in os.getenv(name, "").split(",") if v.strip()}


class Scorer:
    """Base rules. Known mule accounts and blocked locations come from configuration
    (``SCORER_MULE_ACCOUNTS``, ``SCORER_BLACKLISTED_LOCATIONS``) — and in practice from the block and
    watch lists, which analysts maintain — never from hard-coded examples."""

    def __init__(self, mule_accounts: Set[str] = None, blacklisted_locations: Set[str] = None):
        self.mule_accounts = mule_accounts if mule_accounts is not None else _env_set("SCORER_MULE_ACCOUNTS")
        self.blacklisted_locations = (blacklisted_locations if blacklisted_locations is not None
                                      else _env_set("SCORER_BLACKLISTED_LOCATIONS"))
        
    def calculate_risk(self, txn: Transaction, rules: Optional[Dict[str, Any]] = None) -> Tuple[float, List[str]]:
        score, flags, _ = self.calculate_risk_explained(txn, rules)
        return score, flags

    def calculate_risk_explained(
        self, txn: Transaction, rules: Optional[Dict[str, Any]] = None
    ) -> Tuple[float, List[str], List[Dict[str, Any]]]:
        """Score a transaction and return per-signal contributions (reason codes)."""
        rules = rules or rule_defaults()
        score = 0.0
        flags: List[str] = []
        reasons: List[Dict[str, Any]] = []

        def contribute(points: float, new_flags: List[str]) -> None:
            nonlocal score
            if not new_flags and not points:
                return
            score += points
            flags.extend(new_flags)
            code = new_flags[0] if new_flags else "ADAPTER_SIGNAL"
            reasons.append({"code": code, "points": round(float(points), 2), "related": list(new_flags[1:])})

        # 1. Amount Threshold Check (Anomaly) - thresholds are analyst-tunable
        if txn.amount >= rules["high_amount_threshold"]:
            contribute(40, ["HIGH_VALUE_TRANSACTION"])
        elif txn.amount > rules["medium_amount_threshold"]:
            contribute(20, ["SUBSTANTIAL_AMOUNT"])

        # 2. Velocity / Pattern (Simplified Mock) - Case insensitive
        if txn.description and ("urgent" in txn.description.lower() or "immediately" in txn.description.lower()):
            contribute(30, ["SOCIAL_ENGINEERING_MARKER"])

        # 3. Location Risk
        if txn.location in self.blacklisted_locations:
            contribute(50, ["BLACKLISTED_IP_GEOGRAPHY"])

        # 4. Intelligence Mesh (Mule Check)
        if txn.receiver_id in self.mule_accounts:
            contribute(60, ["KNOWN_MULE_NETWORK_LINK"])

        # 5. USSD Specific Ingestion (Phase 7)
        if txn.channel == "USSD" or txn.ussd_imsi:
            ussd_result = ussd_adapter.verify_ussd_session({
                "msisdn": txn.sender_id,
                "imsi": txn.ussd_imsi,
                "lac": txn.ussd_lac,
                "command": txn.description
            })
            if ussd_result["decision"] == "BLOCK":
                contribute(80, list(ussd_result["flags"]))
            elif ussd_result["risk_score"] > 0:
                contribute(ussd_result["risk_score"], list(ussd_result["flags"]))

        # 6-11. Experimental contributors use simulated inputs; they never touch live scores unless enabled.
        if not experimental_enabled():
            return min(score, 100), flags, reasons

        # 6. Voice Biometrics (Phase 7)
        if txn.voice_sample_hash:
            voice_result = voice_scorer.analyze_voice_sample(txn.sender_id, {
                "voiceprint_hash": txn.voice_sample_hash
            })
            if voice_result["recommendation"] == "BLOCK_VOICE_AUTH":
                contribute(70, list(voice_result["flags"]))
            elif voice_result["risk_score"] > 0:
                contribute(voice_result["risk_score"], list(voice_result["flags"]))

        # 7. Cross-border & AML (Phase 8)
        # Check channel or presence of wire metadata
        if txn.channel == "SWIFT" or txn.location in {"OFFSHORE", "INTERNATIONAL"}:
            cb_result = cross_border_adapter.score_wire_transfer(txn.model_dump())
            if cb_result["risk_score"] > 0:
                contribute(cb_result["risk_score"], list(cb_result["flags"]))

        # 8. Crypto/VASP Risk (Phase 8)
        if txn.description and _CRYPTO_WORDS.search(txn.description):
            crypto_result = crypto_scorer.score_crypto_request({
                "wallet_address": txn.receiver_id,
                "asset": "BTC", # Mock
                "vasp_jurisdiction": "UNKNOWN"
            })
            if crypto_result["risk_score"] > 0:
                contribute(crypto_result["risk_score"], list(crypto_result["flags"]))

        # 9. Merchant Risk & Terminals (Phase 9)
        if txn.terminal_id:
            m_result = merchant_risk_scorer.calculate_merchant_score(txn.receiver_id, {
                "tenure_days": 1, # Mock new terminal
                "volume_hour": txn.amount,
                "mcc": "5411"
            })
            if m_result["risk_score"] > 0:
                contribute(m_result["risk_score"], list(m_result["flags"]))

        # 10. Deepfake Video & Liveness (Phase 10)
        if txn.channel == "MOBILE_ONBOARDING":
            v_result = video_detector.analyze_video_stream(txn.sender_id, {
                "facial_jitter_index": 0.4, # Mock
                "blink_rate_bpm": 12
            })
            if v_result["risk_score"] > 0:
                contribute(v_result["risk_score"], list(v_result["flags"]))

        # 11. Chaos Mesh Resilience (Phase 10)
        # Apply 'Safe-Fail' logic if the system is under stress
        resilient = chaos_defender.get_resilient_score(score, {"txn_id": txn.transaction_id})
        if resilient != score:
            reasons.append({"code": "SAFE_FAIL_ADJUSTMENT", "points": round(resilient - score, 2), "related": []})
            score = resilient

        # Cap score at 100
        score = min(score, 100)
        return score, flags, reasons

    def get_recommendation(self, score: float, rules: Optional[Dict[str, Any]] = None) -> Tuple[RiskLevel, Action]:
        rules = rules or rule_defaults()
        if score >= rules["auto_freeze_score"]:
            return RiskLevel.CRITICAL, Action.FREEZE
        if score >= rules["mfa_threshold_score"]:
            return RiskLevel.HIGH, Action.MFA
        if score >= rules["review_threshold_score"]:
            return RiskLevel.MEDIUM, Action.REVIEW
        return RiskLevel.LOW, Action.APPROVE

    def analyze_behavior(self, txn: Transaction, score: float, flags: List[str]) -> str:
        if not flags:
            return "Transaction parameters within normal baseline bounds."
        
        analysis = f"Elevated risk detected ({score:g}%). "
        if "KNOWN_MULE_NETWORK_LINK" in flags:
            analysis += "Target account identified in Nigeria's unified mule monitoring mesh. "
        if "SOCIAL_ENGINEERING_MARKER" in flags:
            analysis += "Transaction metadata indicates potential APP fraud / social engineering pressure. "
        if "BLACKLISTED_IP_GEOGRAPHY" in flags:
            analysis += "Access attempt from identified fraudulent infrastructure. "
        if "SIM_SWAP_DETECTED" in flags:
            analysis += "Critical USSD signal: Illegal SIM swap detected during session. "
        if "USSD_LOCATION_ANOMALY" in flags:
            analysis += "USSD session originated from an impossible geographic jump. "
        if "SPEAKER_IDENTITY_MISMATCH" in flags:
            analysis += "Voice biometric mismatch: Attacker identity suspected. "
        if "UNNATURAL_SPECTRAL_STABILITY" in flags:
            analysis += "Audio analysis flagged potential AI-generated deepfake voice. "
        if "HIGH_RISK_JURISDICTION_TARGET" in flags:
            analysis += "International wire targeting a high-risk AML jurisdiction. "
        if "POTENTIAL_AML_LAYERING_PATTERN" in flags:
            analysis += "Suspicious routing detected through multiple intermediary nodes. "
        if "VELOCITY_LIMIT_EXCEEDED" in flags:
            analysis += "Sender exceeded the configured transaction velocity window. "
        if "ACCOUNT_LOCKED" in flags:
            analysis += "Sender account is frozen; transaction must be blocked. "
        if "SANCTIONED_WALLET_MATCH" in flags:
            analysis += "Critical: Target blockchain address linked to sanctioned entity. "
            
        return analysis.strip()
