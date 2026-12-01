import logging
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
from .kyc_screening import kyc_service

logger = logging.getLogger("sentinel.scorer")

_CRYPTO_WORDS = re.compile(r"\b(bitcoin|btc|usdt|crypto|binance|ethereum|eth)\b", re.IGNORECASE)


def _is_cross_border(txn: Transaction) -> bool:
    """A SWIFT/ISO 20022 wire, or a counterparty country outside the deployment's domestic countries."""
    if (txn.channel or "").upper() == "SWIFT" or txn.wire_message_type or txn.intermediary_bics:
        return True
    from .jurisdictions import get_jurisdiction

    domestic = set(get_jurisdiction().countries or ())
    countries = {c for c in (txn.sender_country, txn.receiver_country) if c}
    return bool(domestic and countries - domestic)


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
        
    def calculate_risk(self, txn: Transaction, rules: Optional[Dict[str, Any]] = None,
                       trace: Optional[List[Dict]] = None) -> Tuple[float, List[str]]:
        """Score a transaction. Pass ``trace`` (a list) to receive one {"rule", "points", "flags"}
        entry per contributing rule, for line-by-line explanations (see ``explainer``)."""
        score, flags, reasons = self.calculate_risk_explained(txn, rules)
        if trace is not None:
            for r in reasons:
                trace.append({"rule": r["code"], "points": r["points"], "flags": [r["code"], *r.get("related", [])]})
            total = sum(r["points"] for r in reasons)
            if total > 100 and score >= 100:
                trace.append({"rule": "SCORE_CAPPED_AT_100", "points": round(100 - total, 2), "flags": []})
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

        # 2. Social Engineering Marker (description keyword rule)
        # Pressure wording in any of the lexicon's 16 languages (app.typologies)
        if txn.description:
            from .typologies import narration_signals

            if any(family == "URGENCY" for family, _ in narration_signals(txn.description)):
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

        # Screening and analytics below use real data (watch lists, observed geography and terminal
        # history), so they run whether or not experimental modules are enabled.
        # 6. KYC/AML Watchlist Screening (PEP, sanctions, known fraud)
        if rules.get("kyc_watchlist_enabled", True):
            try:
                kyc_result = kyc_service.screen_transaction(txn.sender_id, txn.receiver_id)
            except Exception as exc:  # screening outage is surfaced, never treated as a clean result
                from .kyc_screening import ScreeningUnavailableError

                if isinstance(exc, ScreeningUnavailableError):
                    raise  # hard mode (KYC_FAIL_CLOSED_RUNTIME): unscreened payments are refused
                logger.warning("KYC screening skipped for %s: %s", txn.transaction_id, exc)
                contribute(0, ["KYC_SCREENING_UNAVAILABLE"])
            else:
                if kyc_result.risk_boost > 0 or kyc_result.flags:
                    contribute(kyc_result.risk_boost, list(kyc_result.flags))

        # 6b. Geographic intelligence and terminal history. Read-only: scoring also runs for
        # backtests, shadow rules, explanations and bulk jobs, which must not change history.
        # The live path records the observation after the decision is stored (record_observations).
        if (txn.location or txn.ip_address or txn.terminal_id):
            geo_result = None
            ma_result = None
            try:
                from sqlmodel import Session as _Session
                from .database import engine
                from .merchant_analytics import merchant_service, MerchantProfile

                with _Session(engine) as analytics_session:
                    if txn.location or txn.ip_address:
                        from .geo_intelligence import geo_service
                        geo_result = geo_service.analyze_transaction_geography(
                            analytics_session,
                            transaction_id=txn.transaction_id,
                            account_id=txn.sender_id,
                            device_id=txn.device_fingerprint or txn.hardware_imei,
                            ip_address=txn.ip_address,
                            location=txn.location,
                            timestamp=txn.timestamp,
                        )
                    if txn.terminal_id:
                        profile = analytics_session.get(MerchantProfile, txn.terminal_id)
                        ma_result = merchant_service.analyze_terminal(
                            txn.terminal_id, txn.amount, txn.location or "", profile, txn.currency
                        )
            except Exception as exc:
                logger.warning("Geo/merchant analytics skipped for %s: %s", txn.transaction_id, exc)

            if geo_result and geo_result.get("risk_boost"):
                contribute(geo_result["risk_boost"], list(geo_result.get("flags", [])))
            if ma_result and ma_result.get("risk_boost"):
                contribute(ma_result["risk_boost"], list(ma_result["flags"]))

        # 7. Cross-border wires: FATF-listed counterparties, correspondent exposure, UETR (app.cross_border_adapter).
        if _is_cross_border(txn):
            wire = {"transaction_id": txn.transaction_id, "direction": txn.direction,
                    "sender_country": txn.sender_country, "receiver_country": txn.receiver_country,
                    "intermediary_bics": txn.intermediary_bics, "correspondent_bic": txn.correspondent_bic,
                    "wire_message_type": txn.wire_message_type, "uetr": txn.uetr}
            cb_result = cross_border_adapter.score_wire_transfer(wire)
            if cb_result["risk_score"] > 0:
                contribute(cb_result["risk_score"], list(cb_result["flags"]))

        # 8. Crypto/VASP risk: only what the client sent; no assumed asset or jurisdiction.
        if txn.crypto_asset or txn.vasp_name or (txn.description and _CRYPTO_WORDS.search(txn.description)):
            crypto_payload = {"wallet_address": txn.receiver_id}
            for key in ("crypto_asset", "vasp_name", "vasp_jurisdiction"):
                value = getattr(txn, key, None)
                if value:
                    crypto_payload["asset" if key == "crypto_asset" else key] = value
            crypto_result = crypto_scorer.score_crypto_request(crypto_payload)
            if crypto_result["risk_score"] > 0:
                contribute(crypto_result["risk_score"], list(crypto_result["flags"]))

        # 9. Merchant bust-out and high-risk categories on new terminals (stored volume, local currency).
        if txn.terminal_id and (txn.terminal_tenure_days is not None):
            try:
                from sqlmodel import Session as _Session
                from .database import engine

                with _Session(engine) as merchant_session:
                    m_result = merchant_risk_scorer.calculate_merchant_score(
                        txn.terminal_id, amount=txn.amount, currency=txn.currency,
                        tenure_days=txn.terminal_tenure_days, mcc=txn.mcc, timestamp=txn.timestamp,
                        session=merchant_session)
            except Exception as exc:
                logger.warning("Merchant scoring skipped for %s: %s", txn.transaction_id, exc)
                m_result = None
            if m_result and m_result["risk_score"] > 0:
                contribute(m_result["risk_score"], list(m_result["flags"]))

        # Vendor verdicts the platform recorded itself (signed liveness, provider deepfake checks)
        try:
            from sqlmodel import Session as _Session
            from .database import engine
            from .media_verification import recent_failures

            # The bank's own customer: the payer for an outflow, the receiver for an inflow
            own = txn.receiver_id if (getattr(txn, "direction", None) or "outflow") == "inflow" else txn.sender_id
            with _Session(engine) as media_session:
                for code, points in recent_failures(media_session, own, txn.session_id):
                    contribute(points, [code])
        except Exception as exc:
            logger.warning("Media verification lookup skipped for %s: %s", txn.transaction_id, exc)

        # Client-reported voice and video signals stay experimental: the client measured them itself.
        if not experimental_enabled():
            return min(score, 100), flags, reasons

        # 10. Voice biometrics
        if txn.voice_sample_hash:
            voice_result = voice_scorer.analyze_voice_sample(txn.sender_id, {
                "voiceprint_hash": txn.voice_sample_hash
            })
            if voice_result["recommendation"] == "BLOCK_VOICE_AUTH":
                contribute(70, list(voice_result["flags"]))
            elif voice_result["risk_score"] > 0:
                contribute(voice_result["risk_score"], list(voice_result["flags"]))

        # 11. Deepfake video and liveness — only when the client supplies
        # actual video analysis signals; never fabricate them here.
        if txn.channel == "MOBILE_ONBOARDING" and (
            txn.video_facial_jitter is not None
            or txn.video_texture_entropy is not None
            or txn.video_blink_rate_bpm is not None
            or txn.video_audio_sync_diff_ms is not None
        ):
            video_metadata = {}
            if txn.video_facial_jitter is not None:
                video_metadata["facial_jitter_index"] = txn.video_facial_jitter
            if txn.video_texture_entropy is not None:
                video_metadata["texture_entropy"] = txn.video_texture_entropy
            if txn.video_blink_rate_bpm is not None:
                video_metadata["blink_rate_bpm"] = txn.video_blink_rate_bpm
            if txn.video_audio_sync_diff_ms is not None:
                video_metadata["audio_visual_mismatch_ms"] = txn.video_audio_sync_diff_ms
            v_result = video_detector.analyze_video_stream(txn.sender_id, video_metadata)
            if v_result["risk_score"] > 0:
                contribute(v_result["risk_score"], list(v_result["flags"]))

        # Cap score at 100
        score = min(score, 100)
        return score, flags, reasons

    @staticmethod
    def record_observations(txn: Transaction) -> None:
        """Record what the live path observed (position, device zone, terminal activity).

        Called once per stored decision, after it is committed; never from backtests, shadow
        evaluation, explanations or bulk scoring.
        """
        from sqlmodel import Session as _Session
        from .database import engine

        with _Session(engine) as session:
            if txn.location or txn.ip_address:
                from .geo_intelligence import geo_service
                geo_service.record_transaction_geography(
                    session, transaction_id=txn.transaction_id, account_id=txn.sender_id,
                    device_id=txn.device_fingerprint or txn.hardware_imei, ip_address=txn.ip_address,
                    location=txn.location, timestamp=txn.timestamp)
            if txn.terminal_id:
                from .merchant_analytics import MerchantProfile
                profile = session.get(MerchantProfile, txn.terminal_id) or MerchantProfile(terminal_id=txn.terminal_id)
                profile.total_transactions = (profile.total_transactions or 0) + 1
                profile.total_volume = (profile.total_volume or 0.0) + float(txn.amount or 0)
                profile.avg_transaction_amount = profile.total_volume / profile.total_transactions
                session.add(profile)
                session.commit()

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
        if "CALL_FOR_ACTION_JURISDICTION" in flags:
            analysis += "Counterparty in a FATF call-for-action jurisdiction. "
        if "INCREASED_MONITORING_JURISDICTION" in flags:
            analysis += "Counterparty in a FATF increased-monitoring jurisdiction. "
        if "CORRESPONDENT_IN_CALL_FOR_ACTION_JURISDICTION" in flags:
            analysis += "Payment routed through a bank in a FATF call-for-action jurisdiction. "
        if "POTENTIAL_AML_LAYERING_PATTERN" in flags:
            analysis += "Suspicious routing detected through multiple intermediary nodes. "
        if "VELOCITY_LIMIT_EXCEEDED" in flags:
            analysis += "Sender exceeded the configured transaction velocity window. "
        if "ACCOUNT_LOCKED" in flags:
            analysis += "Sender account is frozen; transaction must be blocked. "
        if "SANCTIONED_WALLET_MATCH" in flags:
            analysis += "Critical: Target blockchain address linked to sanctioned entity. "
        if "SANCTIONS_HIT" in flags:
            analysis += "Critical: Transaction party matched a sanctions watchlist. "
        if "PEP_MATCH" in flags:
            analysis += "Transaction party identified as a politically exposed person. "
        if "KNOWN_FRAUD_ACCOUNT" in flags:
            analysis += "Transaction party appears on a known-fraud watchlist. "

        return analysis.strip()
