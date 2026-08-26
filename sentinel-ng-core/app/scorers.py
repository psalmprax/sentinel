from typing import List, Tuple, Set, Optional, Dict
import logging

from .models import Transaction, RiskLevel, Action
from .ussd_adapter import ussd_adapter
from .voice_biometrics import voice_scorer
from .cross_border_adapter import cross_border_adapter
from .crypto_monitor import crypto_scorer
from .ato_scorer import ato_scorer
from .merchant_risk_scorer import merchant_risk_scorer
from .deepfake_video_detector import video_detector
from .chaos_mesh_defender import chaos_defender
from .kyc_screening import kyc_service

logger = logging.getLogger("sentinel.scorer")

class Scorer:
    # Amount thresholds are currency/market dependent; defaults reflect the
    # Nigerian deployment and can be overridden per jurisdiction via env.
    HIGH_VALUE_THRESHOLD = float(__import__("os").getenv("SCORING_HIGH_VALUE_THRESHOLD", "1000000"))
    SUBSTANTIAL_THRESHOLD = float(__import__("os").getenv("SCORING_SUBSTANTIAL_THRESHOLD", "500000"))

    def __init__(self, mule_accounts: Set[str] = None, blacklisted_locations: Set[str] = None):
        production = __import__("os").getenv("ENV", "development").lower() == "production"
        # Demo indicators are available only in development; production data must come from configured intelligence stores.
        self.mule_accounts = mule_accounts if mule_accounts is not None else (set() if production else {"ACC001", "ACC999"})
        self.blacklisted_locations = blacklisted_locations if blacklisted_locations is not None else (set() if production else {"LAGOS_OFFSHORE_IP", "PROXIED_VPN_01"})
        
    def calculate_risk(self, txn: Transaction, trace: Optional[List[Dict]] = None) -> Tuple[float, List[str]]:
        """
        Score a transaction. When `trace` (a list) is passed, every rule that
        contributes points appends {"rule", "points", "flags"} entries so
        callers can explain the score line-by-line without changing behavior.
        """
        def _record(rule: str, points: float, rule_flags: List[str]):
            if trace is not None and points:
                trace.append({"rule": rule, "points": points, "flags": list(rule_flags)})

        score = 0.0
        flags = []

        # 1. Amount Threshold Check (Anomaly)
        if txn.amount >= self.HIGH_VALUE_THRESHOLD:
            score += 40
            flags.append("HIGH_VALUE_TRANSACTION")
            _record("HIGH_VALUE_TRANSACTION", 40, ["HIGH_VALUE_TRANSACTION"])
        elif txn.amount > self.SUBSTANTIAL_THRESHOLD:
            score += 20
            flags.append("SUBSTANTIAL_AMOUNT")
            _record("SUBSTANTIAL_AMOUNT", 20, ["SUBSTANTIAL_AMOUNT"])

        # 2. Social Engineering Marker (description keyword rule)
        if txn.description and ("urgent" in txn.description.lower() or "immediately" in txn.description.lower()):
            score += 30
            flags.append("SOCIAL_ENGINEERING_MARKER")
            _record("SOCIAL_ENGINEERING_MARKER", 30, ["SOCIAL_ENGINEERING_MARKER"])

        # 3. Location Risk
        if txn.location in self.blacklisted_locations:
            score += 50
            flags.append("BLACKLISTED_IP_GEOGRAPHY")
            _record("BLACKLISTED_IP_GEOGRAPHY", 50, ["BLACKLISTED_IP_GEOGRAPHY"])

        # 4. Intelligence Mesh (Mule Check)
        if txn.receiver_id in self.mule_accounts:
            score += 60
            flags.append("KNOWN_MULE_NETWORK_LINK")
            _record("KNOWN_MULE_NETWORK_LINK", 60, ["KNOWN_MULE_NETWORK_LINK"])

        # 5. USSD Specific Ingestion (Phase 7)
        if txn.channel == "USSD" or txn.ussd_imsi:
            ussd_result = ussd_adapter.verify_ussd_session({
                "msisdn": txn.sender_id,
                "imsi": txn.ussd_imsi,
                "lac": txn.ussd_lac,
                "command": txn.description
            })
            if ussd_result["decision"] == "BLOCK":
                score += 80
                flags.extend(ussd_result["flags"])
                _record("USSD_SESSION_BLOCK", 80, ussd_result["flags"])
            elif ussd_result["risk_score"] > 0:
                score += ussd_result["risk_score"]
                flags.extend(ussd_result["flags"])
                _record("USSD_SESSION_RISK", ussd_result["risk_score"], ussd_result["flags"])

        # 6. Voice Biometrics (Phase 7)
        if txn.voice_sample_hash:
            voice_result = voice_scorer.analyze_voice_sample(txn.sender_id, {
                "voiceprint_hash": txn.voice_sample_hash
            })
            if voice_result["recommendation"] == "BLOCK_VOICE_AUTH":
                score += 70
                flags.extend(voice_result["flags"])
                _record("VOICE_BIOMETRIC_BLOCK", 70, voice_result["flags"])
            elif voice_result["risk_score"] > 0:
                score += voice_result["risk_score"]
                flags.extend(voice_result["flags"])
                _record("VOICE_BIOMETRIC_RISK", voice_result["risk_score"], voice_result["flags"])

        # 7. Cross-border & AML (Phase 8)
        # Check channel or presence of wire metadata
        if txn.channel == "SWIFT" or txn.location in {"OFFSHORE", "INTERNATIONAL"}:
            cb_result = cross_border_adapter.score_wire_transfer(txn.model_dump())
            if cb_result["risk_score"] > 0:
                score += cb_result["risk_score"]
                flags.extend(cb_result["flags"])
                _record("CROSS_BORDER_AML", cb_result["risk_score"], cb_result["flags"])

        # 8. Crypto/VASP Risk (Phase 8) — only with client-supplied signal data
        if txn.description and ("bit" in txn.description.lower() or "crypto" in txn.description.lower()):
            crypto_payload = {"wallet_address": txn.receiver_id}
            if txn.crypto_asset:
                crypto_payload["asset"] = txn.crypto_asset
            if txn.vasp_name:
                crypto_payload["vasp_name"] = txn.vasp_name
            if txn.vasp_jurisdiction:
                crypto_payload["vasp_jurisdiction"] = txn.vasp_jurisdiction
            crypto_result = crypto_scorer.score_crypto_request(crypto_payload)
            if crypto_result["risk_score"] > 0:
                score += crypto_result["risk_score"]
                flags.extend(crypto_result["flags"])
                _record("CRYPTO_VASP_RISK", crypto_result["risk_score"], crypto_result["flags"])

        # 9. Merchant Risk & Terminals (Phase 9) — tenure/MCC only when provided;
        # the merchant scorer treats missing tenure conservatively (365d default)
        if txn.terminal_id:
            terminal_payload = {
                "volume_hour": txn.amount,
            }
            if txn.mcc:
                terminal_payload["mcc"] = txn.mcc
                terminal_payload["avg_txn"] = txn.amount
            if txn.terminal_tenure_days is not None:
                terminal_payload["tenure_days"] = txn.terminal_tenure_days
            m_result = merchant_risk_scorer.calculate_merchant_score(txn.receiver_id, terminal_payload)
            if m_result["risk_score"] > 0:
                score += m_result["risk_score"]
                flags.extend(m_result["flags"])
                _record("MERCHANT_TERMINAL_RISK", m_result["risk_score"], m_result["flags"])

        # 10. Deepfake Video & Liveness (Phase 10) — only when the client supplies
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
                score += v_result["risk_score"]
                flags.extend(v_result["flags"])
                _record("DEEPFAKE_VIDEO_RISK", v_result["risk_score"], v_result["flags"])

        # 11. KYC/AML Watchlist Screening (PEP, sanctions, known fraud)
        kyc_result = kyc_service.screen_transaction(txn.sender_id, txn.receiver_id)
        if kyc_result.risk_boost > 0:
            score += kyc_result.risk_boost
            flags.extend(kyc_result.flags)
            _record("KYC_WATCHLIST", kyc_result.risk_boost, kyc_result.flags)

        # 12+13. Geographic Intelligence & Merchant Profile Analytics share a
        # single short-lived session to keep per-transaction write overhead low.
        if (txn.location or txn.ip_address or txn.terminal_id):
            geo_result = None
            ma_result = None
            try:
                from sqlmodel import Session as _Session
                from .database import engine
                from .merchant_analytics import merchant_service, MerchantProfile

                needs_geo = bool(txn.location or txn.ip_address)
                needs_merchant = bool(txn.terminal_id)

                with _Session(engine) as analytics_session:
                    if needs_geo:
                        from .geo_intelligence import geo_service
                        geo_result = geo_service.analyze_transaction_geography(
                            analytics_session,
                            transaction_id=txn.transaction_id,
                            account_id=txn.sender_id,
                            device_id=txn.device_fingerprint or txn.hardware_imei,
                            ip_address=txn.ip_address,
                            location=txn.location,
                            timestamp=txn.timestamp,
                        )  # commits internally

                    if needs_merchant:
                        profile = analytics_session.get(MerchantProfile, txn.terminal_id)
                        ma_result = merchant_service.analyze_terminal(
                            txn.terminal_id, txn.amount, txn.location or "", profile
                        )
                        # Track terminal activity so profiles build organically.
                        if profile is None:
                            profile = MerchantProfile(terminal_id=txn.terminal_id)
                            analytics_session.add(profile)
                        profile.total_transactions += 1
                        profile.total_volume += float(txn.amount or 0)
                        if profile.total_transactions > 0:
                            profile.avg_transaction_amount = (
                                profile.total_volume / profile.total_transactions
                            )
                        analytics_session.commit()
            except Exception as exc:
                logger.warning("Geo/merchant analytics skipped for %s: %s", txn.transaction_id, exc)

            if geo_result and geo_result.get("risk_boost"):
                score += geo_result["risk_boost"]
                flags.extend(geo_result.get("flags", []))
                _record("GEO_INTELLIGENCE", geo_result["risk_boost"], geo_result.get("flags", []))
            if ma_result and ma_result.get("risk_boost"):
                score += ma_result["risk_boost"]
                flags.extend(ma_result["flags"])
                _record("MERCHANT_ANALYTICS", ma_result["risk_boost"], ma_result["flags"])

        # 14. Chaos Mesh Resilience (Phase 10)
        # Apply 'Safe-Fail' logic if the system is under stress
        score = chaos_defender.get_resilient_score(score, {"txn_id": txn.transaction_id})

        # Cap score at 100
        score = min(score, 100)
        if trace is not None and score >= 100 and sum(r["points"] for r in trace) > 100:
            trace.append({"rule": "SCORE_CAPPED_AT_100", "points": round(100 - sum(r["points"] for r in trace), 2), "flags": []})
        return score, flags

    def get_recommendation(self, score: float) -> Tuple[RiskLevel, Action]:
        if score >= 80:
            return RiskLevel.CRITICAL, Action.FREEZE
        if score >= 50:
            return RiskLevel.HIGH, Action.MFA
        if score >= 30:
            return RiskLevel.MEDIUM, Action.REVIEW
        return RiskLevel.LOW, Action.APPROVE

    def analyze_behavior(self, txn: Transaction, score: float, flags: List[str]) -> str:
        if not flags:
            return "Transaction parameters within normal baseline bounds."
        
        analysis = f"Elevated risk detected ({score}%). "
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
        if "SANCTIONED_WALLET_MATCH" in flags:
            analysis += "Critical: Target blockchain address linked to sanctioned entity. "
        if "SANCTIONS_HIT" in flags:
            analysis += "Critical: Transaction party matched a sanctions watchlist. "
        if "PEP_MATCH" in flags:
            analysis += "Transaction party identified as a politically exposed person. "
        if "KNOWN_FRAUD_ACCOUNT" in flags:
            analysis += "Transaction party appears on a known-fraud watchlist. "

        return analysis.strip()
