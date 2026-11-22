"""Provider-backed biometric verification with fail-closed production behavior."""

from __future__ import annotations

import hashlib
import os
import time
from enum import Enum
from typing import Any, Dict, List, Optional

import httpx

from .voice_biometrics import voice_scorer


class BiometricType(str, Enum):
    FINGERPRINT = "FINGERPRINT"
    FACE_ID = "FACE_ID"
    VOICE = "VOICE"
    IRIS = "IRIS"
    BEHAVIORAL = "BEHAVIORAL"


class BiometricResult:
    def __init__(self):
        self.verified = False
        self.confidence = 0.0
        self.biometric_type = BiometricType.FINGERPRINT
        self.liveness_check = False
        self.match_score = 0.0
        self.challenge_id = ""
        self.provider = "UNCONFIGURED"
        self.error: Optional[str] = None

    @property
    def confidence_score(self) -> float:
        return self.confidence

    @property
    def risk_adjustment(self) -> float:
        return BiometricAdapter.get_risk_adjustment(self)

    def to_dict(self) -> dict:
        return {
            "verified": self.verified,
            "confidence": self.confidence,
            "biometric_type": self.biometric_type.value,
            "liveness_check": self.liveness_check,
            "match_score": self.match_score,
            "challenge_id": self.challenge_id,
            "provider": self.provider,
            "error": self.error,
            "risk_adjustment": self.risk_adjustment,
        }


class BehavioralBiometricsProfile:
    def __init__(self):
        self.avg_keystroke_interval_ms = 0.0
        self.keystroke_variance = 0.0
        self.avg_touch_pressure = 0.0
        self.avg_swipe_velocity = 0.0
        self.typical_session_duration_s = 0.0
        self.samples_collected = 0


class BiometricAdapter:
    def __init__(self):
        self.provider = os.getenv("BIOMETRIC_PROVIDER", "").strip()
        self.provider_url = os.getenv("BIOMETRIC_PROVIDER_URL", "").strip().rstrip("/")
        self.api_key = os.getenv("BIOMETRIC_API_KEY", "").strip()
        self.enabled = os.getenv("BIOMETRIC_ENABLED", "false").lower() == "true"

    @property
    def production(self) -> bool:
        return os.getenv("ENV", "development").lower() == "production"

    def _unconfigured(self, biometric_type: BiometricType, message: str) -> BiometricResult:
        result = BiometricResult()
        result.biometric_type = biometric_type
        result.provider = self.provider or "UNCONFIGURED"
        result.error = message
        return result

    async def _verify_provider(self, biometric_type: BiometricType, payload: dict) -> BiometricResult:
        if not self.enabled or not self.provider_url or not self.api_key:
            if self.production:
                return self._unconfigured(biometric_type, "BIOMETRIC_PROVIDER_NOT_CONFIGURED")
            return self._mock_verify(biometric_type, str(payload.get("account_id", "")))

        try:
            async with httpx.AsyncClient(timeout=float(os.getenv("BIOMETRIC_TIMEOUT_SECONDS", "5"))) as client:
                response = await client.post(
                    f"{self.provider_url}/verify",
                    json={"type": biometric_type.value, **payload},
                    headers={"Authorization": f"Bearer {self.api_key}"},
                )
                response.raise_for_status()
                data = response.json()
            result = BiometricResult()
            result.biometric_type = biometric_type
            result.verified = bool(data.get("verified", False))
            result.confidence = float(data.get("confidence", 0.0))
            result.match_score = float(data.get("match_score", result.confidence))
            result.liveness_check = bool(data.get("liveness_check", False))
            result.challenge_id = str(data.get("challenge_id", ""))
            result.provider = self.provider
            return result
        except Exception as exc:
            return self._unconfigured(biometric_type, f"BIOMETRIC_PROVIDER_ERROR: {type(exc).__name__}")

    async def verify_fingerprint(self, account_id: str, fingerprint_hash: str, device_id: Optional[str] = None) -> BiometricResult:
        return await self._verify_provider(BiometricType.FINGERPRINT, {
            "account_id": account_id, "fingerprint_hash": fingerprint_hash, "device_id": device_id,
        })

    async def verify_face(self, account_id: str, face_embedding_hash: str, liveness_token: Optional[str] = None) -> BiometricResult:
        return await self._verify_provider(BiometricType.FACE_ID, {
            "account_id": account_id, "face_embedding_hash": face_embedding_hash, "liveness_token": liveness_token,
        })

    async def verify_voice(self, account_id: str, voice_sample_hash: str) -> BiometricResult:
        if self.enabled and self.provider_url:
            return await self._verify_provider(BiometricType.VOICE, {
                "account_id": account_id, "voice_sample_hash": voice_sample_hash,
            })
        if self.production:
            return self._unconfigured(BiometricType.VOICE, "BIOMETRIC_PROVIDER_NOT_CONFIGURED")
        analysis = voice_scorer.analyze_voice_sample(account_id, {"voiceprint_hash": voice_sample_hash})
        result = BiometricResult()
        result.biometric_type = BiometricType.VOICE
        result.verified = analysis["recommendation"] == "ALLOW"
        result.confidence = (100.0 - analysis["risk_score"]) / 100.0
        result.match_score = result.confidence
        result.liveness_check = not analysis["is_deepfake"]
        result.provider = "DEVELOPMENT_ANALYZER"
        return result

    async def verify_bvn(self, account_id: str, bvn_number: str, fingerprint_hash: str) -> BiometricResult:
        return await self._verify_provider(BiometricType.FINGERPRINT, {
            "account_id": account_id, "bvn": bvn_number, "fingerprint_hash": fingerprint_hash,
        })

    async def analyze_behavioral(self, account_id: str, keystroke_intervals_ms: List[float] = None,
                                 touch_pressure: float = 0.0, swipe_velocity: float = 0.0,
                                 session_duration_s: float = 0.0,
                                 stored_profile: Optional[BehavioralBiometricsProfile] = None) -> BiometricResult:
        result = BiometricResult()
        result.biometric_type = BiometricType.BEHAVIORAL
        result.challenge_id = hashlib.sha256(f"behav:{account_id}:{time.time()}".encode()).hexdigest()[:16]
        if not stored_profile or not keystroke_intervals_ms:
            result.error = "BEHAVIORAL_PROFILE_NOT_AVAILABLE"
            return result
        current_avg = sum(keystroke_intervals_ms) / max(len(keystroke_intervals_ms), 1)
        deviation = abs(current_avg - stored_profile.avg_keystroke_interval_ms)
        relative_deviation = deviation / max(stored_profile.avg_keystroke_interval_ms, 1)
        result.match_score = 0.95 if relative_deviation < 0.15 else 0.70 if relative_deviation < 0.35 else 0.30
        result.verified = relative_deviation < 0.35
        result.confidence = 0.9 if relative_deviation < 0.15 else 0.6 if result.verified else 0.3
        result.provider = "SENTINEL_BEHAVIORAL"
        return result

    def _mock_verify(self, biometric_type: BiometricType, account_id: str) -> BiometricResult:
        result = BiometricResult()
        result.biometric_type = biometric_type
        result.verified = (int(hashlib.sha256(account_id.encode()).hexdigest(), 16) % 10) > 1
        result.confidence = 0.92 if result.verified else 0.15
        result.match_score = 0.95 if result.verified else 0.20
        result.liveness_check = result.verified
        result.provider = "DEVELOPMENT_MOCK"
        return result

    @staticmethod
    def get_risk_adjustment(result: BiometricResult) -> float:
        if result.verified and result.liveness_check:
            return -20
        if result.verified:
            return -10
        if result.error:
            return 25
        return 5


biometric_adapter = BiometricAdapter()
# Backwards-compatible route name; both names point to the same provider.
biometric_service = biometric_adapter
