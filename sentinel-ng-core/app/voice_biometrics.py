"""
Voice Biometrics & Vishing Defender
Specialized module for detecting voice deepfakes and speaker inconsistencies.

The spectral heuristics below operate on caller-asserted metadata and are
suitable for development signal exploration only. Production verdicts from
this module are fail-closed: without a real voice-intelligence provider
(VOICE_PROVIDER_URL / VOICE_PROVIDER_API_KEY) analysis returns an explicit
unavailable result instead of heuristic pass/block decisions.
"""
import logging
import os
from typing import Dict, Any, Optional

from sqlmodel import Session

logger = logging.getLogger("sentinel.voice_biometrics")

_IS_PRODUCTION = os.getenv("ENV", "development").lower() == "production"
_VOICE_PROVIDER_CONFIGURED = bool(
    os.getenv("VOICE_PROVIDER_URL", "").strip()
    and os.getenv("VOICE_PROVIDER_API_KEY", "").strip()
)

class VoiceScorer:
    """
    Analyzes audio characteristics to detect vishing and deepfake attacks.
    Heuristic rules run in development only; production requires an
    integrated neural voice-analysis engine and fails closed without one.
    """

    def analyze_voice_sample(self, account_id: str, audio_metadata: Dict[str, Any]) -> Dict[str, Any]:
        """
        Performs spectral and temporal analysis on a voice sample.
        
        Metadata parameters:
        - duration_ms: length of audio
        - sample_rate: recording quality
        - spectral_centroid: pitch characteristics
        - jitter: short-term variations in pitch (often low in deepfakes)
        - shimmer: short-term variations in amplitude
        """
        if _IS_PRODUCTION and not _VOICE_PROVIDER_CONFIGURED:
            logger.warning("[VOICE] Heuristic voice analysis refused in production; configure VOICE_PROVIDER_URL/VOICE_PROVIDER_API_KEY")
            return {
                "account_id": account_id,
                "available": False,
                "is_deepfake": False,
                "risk_score": 0.0,
                "flags": ["VOICE_ANALYSIS_UNAVAILABLE"],
                "recommendation": "MANUAL_REVIEW",
                "method": "NOT_CONFIGURED",
            }

        # Detection Heuristics
        is_deepfake = False
        risk_score = 0.0
        flags = []

        # 1. Robotic Consistency Check (Deepfakes often have unnaturally low jitter/shimmer)
        jitter = audio_metadata.get("jitter", 0.5)
        shimmer = audio_metadata.get("shimmer", 0.5)
        
        if jitter < 0.05:  # Unnaturally stable pitch
            is_deepfake = True
            risk_score += 45
            flags.append("UNNATURAL_SPECTRAL_STABILITY")

        # 2. Background Noise Analysis
        # VoIP/Deepfake generation tools often have clean, synthetic silence
        noise_floor = audio_metadata.get("noise_floor_db", -60)
        if noise_floor < -80:
            risk_score += 20
            flags.append("SYNTHETIC_SILENCE_DETECTED")

        # 3. Speaker Verification (requires prior enrollment)
        # Compare against the enrolled voiceprint hash; when the account has
        # no active enrollment the check cannot run and is reported as such.
        stored_voiceprint_hash = self._get_stored_voiceprint(account_id)
        current_voiceprint = audio_metadata.get("voiceprint_hash")

        if current_voiceprint and stored_voiceprint_hash:
            if current_voiceprint != stored_voiceprint_hash:
                risk_score += 60
                flags.append("SPEAKER_IDENTITY_MISMATCH")
        elif current_voiceprint and stored_voiceprint_hash is None:
            flags.append("VOICE_SPEAKER_CHECK_UNAVAILABLE")
        
        # 4. Stress Analysis (Vishing/Coercion)
        pitch_variance = audio_metadata.get("pitch_variance", 1.0)
        if pitch_variance > 5.0:
            risk_score += 15
            flags.append("HIGH_STRESS_VISH_SIGNAL")

        return {
            "account_id": account_id,
            "available": True,
            "is_deepfake": is_deepfake,
            "risk_score": min(risk_score, 100.0),
            "flags": flags,
            "recommendation": "BLOCK_VOICE_AUTH" if risk_score > 70 else "ALLOW",
            "method": "HEURISTIC_DEV_ONLY",
        }

    def _get_stored_voiceprint(self, account_id: str) -> Optional[str]:
        """
        Fetch the active enrolled voiceprint hash for this account from the
        database. Returns None when the account has never enrolled — callers
        treat that as "check cannot run", never as a match or a mismatch.
        """
        if not account_id:
            return None
        try:
            from sqlmodel import select
            from .database import engine
            from .models import VoiceEnrollment
            with Session(engine) as session:
                statement = (
                    select(VoiceEnrollment)
                    .where(VoiceEnrollment.account_id == account_id)
                    .where(VoiceEnrollment.active == True)  # noqa: E712
                    .order_by(VoiceEnrollment.id.desc())
                )
                enrollment = session.exec(statement).first()
                return enrollment.voiceprint_hash if enrollment else None
        except Exception as exc:
            logger.error("[VOICE] Enrollment lookup failed for %s: %s", account_id, exc)
            return None

    def enroll_voiceprint(self, account_id: str, voiceprint_hash: str) -> bool:
        """Store (or replace) the active voiceprint hash for an account."""
        try:
            from datetime import datetime, timezone
            from sqlmodel import select
            from .database import engine
            from .models import VoiceEnrollment
            with Session(engine) as session:
                # Deactivate prior enrollments so exactly one is active.
                existing = session.exec(
                    select(VoiceEnrollment).where(VoiceEnrollment.account_id == account_id)
                ).all()
                for record in existing:
                    record.active = False
                    session.add(record)
                session.add(VoiceEnrollment(
                    account_id=account_id,
                    voiceprint_hash=voiceprint_hash,
                    enrolled_at=datetime.now(timezone.utc).isoformat(),
                    active=True,
                ))
                session.commit()
            logger.info("[VOICE] Voiceprint enrolled for account %s", account_id)
            return True
        except Exception as exc:
            logger.error("[VOICE] Enrollment failed for %s: %s", account_id, exc)
            return False

voice_scorer = VoiceScorer()
