"""
Biometric Authentication Adapter
Integration hooks for biometric verification providers.
Supports fingerprint, face ID, voice recognition, and behavioral biometrics.
"""
import os
import hashlib
import time
import logging
from typing import Optional, Dict, List
from enum import Enum
from .voice_biometrics import voice_scorer

logger = logging.getLogger("sentinel.biometric")


class BiometricType(str, Enum):
    FINGERPRINT = "FINGERPRINT"
    FACE_ID = "FACE_ID"
    VOICE = "VOICE"
    IRIS = "IRIS"
    BEHAVIORAL = "BEHAVIORAL"  # Keystroke dynamics, swipe patterns


class BiometricResult:
    """Result of a biometric verification attempt."""
    def __init__(self):
        self.verified: bool = False
        self.confidence: float = 0.0
        self.biometric_type: BiometricType = BiometricType.FINGERPRINT
        self.liveness_check: bool = False  # Anti-spoofing
        self.match_score: float = 0.0
        self.challenge_id: str = ""
        self.provider: str = "MOCK"
        self.error: Optional[str] = None


class BehavioralBiometricsProfile:
    """
    Tracks user's behavioral biometric patterns:
    - Keystroke cadence (typing speed and rhythm)
    - Touch pressure patterns
    - Swipe velocity and angle
    - Mouse movement patterns (web)
    - Session time patterns
    """
    def __init__(self):
        self.avg_keystroke_interval_ms: float = 0.0
        self.keystroke_variance: float = 0.0
        self.avg_touch_pressure: float = 0.0
        self.avg_swipe_velocity: float = 0.0
        self.typical_session_duration_s: float = 0.0
        self.samples_collected: int = 0


class BiometricAdapter:
    """
    Biometric authentication provider adapter.
    
    Supported Providers (plug-in architecture):
    - Apple Face ID / Touch ID (via Apple CryptoKit attestation)
    - Android BiometricPrompt (via FIDO2/WebAuthn)
    - NIBSS BVN Biometric (Nigerian Bank Verification Number)
    - Custom behavioral biometrics engine
    
    In production: connect to the bank's biometric gateway or a provider
    like Daon, iProov, or Jumio for liveness-assured verification.
    """

    def __init__(self):
        self.provider = os.getenv("BIOMETRIC_PROVIDER", "MOCK")
        self.is_enabled = os.getenv("BIOMETRIC_ENABLED", "false").lower() == "true"
        self.bvn_api_url = os.getenv("BVN_API_URL", "https://nibss-bvn.mock.local/verify")

    async def verify_fingerprint(
        self,
        account_id: str,
        fingerprint_hash: str,
        device_id: Optional[str] = None,
    ) -> BiometricResult:
        """Verify fingerprint biometric."""
        result = BiometricResult()
        result.biometric_type = BiometricType.FINGERPRINT
        result.challenge_id = hashlib.sha256(f"fp:{account_id}:{time.time()}".encode()).hexdigest()[:16]

        if not self.is_enabled:
            return self._mock_verify(result, account_id, "fingerprint")

        # In production: call biometric provider API
        # POST /verify/fingerprint with encrypted template
        logger.info(f"[BIOMETRIC] Fingerprint verification for {account_id}")
        return self._mock_verify(result, account_id, "fingerprint")

    async def verify_face(
        self,
        account_id: str,
        face_embedding_hash: str,
        liveness_token: Optional[str] = None,
    ) -> BiometricResult:
        """Verify face ID with liveness detection."""
        result = BiometricResult()
        result.biometric_type = BiometricType.FACE_ID
        result.challenge_id = hashlib.sha256(f"face:{account_id}:{time.time()}".encode()).hexdigest()[:16]

        if not self.is_enabled:
            return self._mock_verify(result, account_id, "face")

        # In production: call iProov, Daon, or Apple FaceID attestation
        logger.info(f"[BIOMETRIC] Face verification for {account_id}")
        return self._mock_verify(result, account_id, "face")

    async def verify_voice(
        self,
        account_id: str,
        voice_sample_hash: str,
    ) -> BiometricResult:
        """Verify voice biometric (used for IVR/phone banking)."""
        result = BiometricResult()
        result.biometric_type = BiometricType.VOICE
        result.challenge_id = hashlib.sha256(f"voice:{account_id}:{time.time()}".encode()).hexdigest()[:16]

        if not self.is_enabled:
            return self._mock_verify(result, account_id, "voice")

        # Integration with Voice Defender
        analysis = voice_scorer.analyze_voice_sample(account_id, {"voiceprint_hash": voice_sample_hash})
        
        result.verified = analysis["recommendation"] == "ALLOW"
        result.confidence = (100.0 - analysis["risk_score"]) / 100.0
        result.match_score = result.confidence
        result.liveness_check = not analysis["is_deepfake"]
        result.provider = "SENTINEL_VOICE_DEFENDER"

        logger.info(f"[BIOMETRIC] Voice verification result for {account_id}: {analysis['recommendation']}")
        return result

    async def verify_bvn(
        self,
        account_id: str,
        bvn_number: str,
        fingerprint_hash: str,
    ) -> BiometricResult:
        """
        Verify against NIBSS Bank Verification Number (BVN) database.
        This is Nigeria-specific and connects to the central BVN registry.
        """
        result = BiometricResult()
        result.biometric_type = BiometricType.FINGERPRINT
        result.provider = "NIBSS_BVN"
        result.challenge_id = hashlib.sha256(f"bvn:{bvn_number}:{time.time()}".encode()).hexdigest()[:16]

        if not self.is_enabled:
            return self._mock_verify(result, account_id, "bvn")

        # In production: POST to NIBSS BVN API
        # Requires banking license and NIBSS partnership
        logger.info(f"[BIOMETRIC] BVN verification for {account_id}")
        return self._mock_verify(result, account_id, "bvn")

    async def analyze_behavioral(
        self,
        account_id: str,
        keystroke_intervals_ms: List[float] = None,
        touch_pressure: float = 0.0,
        swipe_velocity: float = 0.0,
        session_duration_s: float = 0.0,
        stored_profile: Optional[BehavioralBiometricsProfile] = None,
    ) -> BiometricResult:
        """
        Analyze behavioral biometrics (keystroke dynamics, touch patterns).
        Compares current session behavior against stored profile.
        """
        result = BiometricResult()
        result.biometric_type = BiometricType.BEHAVIORAL
        result.challenge_id = hashlib.sha256(f"behav:{account_id}:{time.time()}".encode()).hexdigest()[:16]

        if stored_profile and keystroke_intervals_ms:
            # Calculate keystroke cadence deviation
            current_avg = sum(keystroke_intervals_ms) / max(len(keystroke_intervals_ms), 1)
            deviation = abs(current_avg - stored_profile.avg_keystroke_interval_ms)
            relative_deviation = deviation / max(stored_profile.avg_keystroke_interval_ms, 1)

            # Match score based on similarity
            if relative_deviation < 0.15:
                result.match_score = 0.95  # Very similar
                result.verified = True
                result.confidence = 0.9
            elif relative_deviation < 0.35:
                result.match_score = 0.70
                result.verified = True
                result.confidence = 0.6
            else:
                result.match_score = 0.30  # Significant deviation
                result.verified = False
                result.confidence = 0.3

            logger.info(
                f"[BIOMETRIC] Behavioral analysis for {account_id}: "
                f"deviation={relative_deviation:.2%}, match={result.match_score:.2f}"
            )
        else:
            # No profile → can't verify, but not a failure
            result.match_score = 0.5
            result.verified = True  # Allow, but with reduced confidence
            result.confidence = 0.4

        return result

    def _mock_verify(self, result: BiometricResult, account_id: str, method: str) -> BiometricResult:
        """Mock verification for development/testing."""
        # Deterministic mock: hash account_id to get consistent results
        hash_val = int(hashlib.md5(account_id.encode()).hexdigest(), 16)

        result.verified = (hash_val % 10) > 1  # 80% pass rate
        result.confidence = 0.92 if result.verified else 0.15
        result.match_score = 0.95 if result.verified else 0.20
        result.liveness_check = result.verified
        result.provider = "MOCK"

        logger.info(f"[BIOMETRIC-MOCK] {method} verification for {account_id}: {'PASS' if result.verified else 'FAIL'}")
        return result

    def get_risk_adjustment(self, result: BiometricResult) -> float:
        """
        Returns risk score adjustment based on biometric verification.
        Successful biometric auth significantly reduces fraud risk.
        """
        if result.verified and result.liveness_check:
            return -20  # Strong identity confirmation → big risk reduction
        elif result.verified:
            return -10  # Verified but no liveness check
        elif result.confidence < 0.3:
            return 25   # Failed verification → high risk
        else:
            return 5    # Inconclusive


# Singleton
biometric_adapter = BiometricAdapter()
