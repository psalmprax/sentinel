"""
Deepfake Video Detector (Phase 10)
Analyzes video streams for facial landmark stability and metadata anomalies.
Targeting AI-generated face-swaps and puppet-master attacks.

The heuristics below operate on caller-asserted metadata and are development
signal exploration only. Production verdicts are fail-closed: without a real
video-intelligence provider (VIDEO_PROVIDER_URL / VIDEO_PROVIDER_API_KEY)
analysis returns an explicit unavailable result instead of heuristic decisions.
"""
import logging
import os
from typing import Dict, Any, List

logger = logging.getLogger("sentinel.deepfake_video")


class DeepfakeVideoDetector:
    """
    Advanced video biometric liveness engine.
    Heuristic rules run in development only; production requires an
    integrated video-analysis engine and fails closed without one.
    """

    @staticmethod
    def _unavailable(session_id: str, method: str, flag: str) -> Dict[str, Any]:
        return {"session_id": session_id, "available": False, "risk_score": 0.0, "flags": [flag],
                "decision": "MANUAL_REVIEW", "method": method}

    def _analyze_with_provider(self, session_id: str, video_metadata: Dict[str, Any], url: str, key: str) -> Dict[str, Any]:
        """POST {url}/analyze -> {"risk_score": 0-100, "is_deepfake": bool, "flags": [...]}; failures fail closed."""
        import httpx

        try:
            response = httpx.post(f"{url}/analyze", json={"session_id": session_id, **video_metadata},
                                  headers={"Authorization": f"Bearer {key}"},
                                  timeout=float(os.getenv("VIDEO_PROVIDER_TIMEOUT_SECONDS", "5")))
            response.raise_for_status()
            data = response.json()
            risk = max(0.0, min(float(data.get("risk_score", 0) or 0), 100.0))
            flags = [str(f)[:64] for f in (data.get("flags") or [])][:20]
        except Exception as exc:  # noqa: BLE001 - every failure is an explicit unavailable result
            logger.error("[VIDEO] Provider analysis failed: %s", type(exc).__name__)
            return self._unavailable(session_id, "PROVIDER_ERROR", "DEEPFAKE_PROVIDER_UNAVAILABLE")
        if data.get("is_deepfake"):
            risk = max(risk, 80.0)
            flags.append("DEEPFAKE_DETECTED")
        decision = "DENY" if risk > 65 else "FLAG_FOR_AUDIT" if risk > 30 else "PASS"
        return {"session_id": session_id, "available": True, "risk_score": risk, "flags": list(dict.fromkeys(flags)),
                "decision": decision, "method": "PROVIDER"}

    def analyze_video_stream(self, session_id: str, video_metadata: Dict[str, Any]) -> Dict[str, Any]:
        """
        Calculates risk based on spatial and temporal audio-visual markers.
        """
        if os.getenv("VIDEO_PROVIDER", "").strip().lower() == "resemble":
            # Resemble analyses the video itself: POST it to /v1/identity/video/deepfake-check
            return self._unavailable(session_id, "VIDEO_REQUIRED", "VIDEO_RECORDING_REQUIRED")
        url = os.getenv("VIDEO_PROVIDER_URL", "").strip().rstrip("/")
        key = os.getenv("VIDEO_PROVIDER_API_KEY", "").strip()
        if url and key:
            return self._analyze_with_provider(session_id, video_metadata, url, key)
        if os.getenv("ENV", "development").lower() == "production":
            logger.warning("[VIDEO] Heuristic deepfake analysis refused in production; configure VIDEO_PROVIDER_URL/VIDEO_PROVIDER_API_KEY")
            return self._unavailable(session_id, "NOT_CONFIGURED", "DEEPFAKE_ANALYSIS_UNAVAILABLE")

        risk_score = 0.0
        flags = []

        # 1. Landmark Stability (AI Jitter)
        # Deepfakes often have micro-jitter around facial boundaries
        jitter_index = video_metadata.get("facial_jitter_index", 0.0)
        if jitter_index > 0.6:
            risk_score += 70
            flags.append("FACIAL_LANDMARK_INSTABILITY_DETECTED")

        # 2. Skin Texture Anomaly (GAN Artifacts)
        # Detection of unnatural spectral frequencies in skin reflection
        spectral_entropy = video_metadata.get("texture_entropy", 1.0)
        if spectral_entropy < 0.3: # Too smooth / artificial
            risk_score += 45
            flags.append("GAN_GENERATED_TEXTURE_PATTERN")

        # 3. Blink Rate Anomaly
        # Deepfakes often fail to model natural involuntary blinking
        blink_rate = video_metadata.get("blink_rate_bpm", 12)
        if blink_rate < 2 or blink_rate > 35:
            risk_score += 25
            flags.append("UNNATURAL_OCULAR_ACTIVITY")

        # 4. Lip-Sync Mismatch
        # Comparison of phoneme vs viseme (audio vs visual lip shape)
        audio_sync_diff = video_metadata.get("audio_visual_mismatch_ms", 0)
        if abs(audio_sync_diff) > 150:
            risk_score += 55
            flags.append("LIP_SYNC_TEMPORAL_MISMATCH")

        return {
            "session_id": session_id,
            "available": True,
            "risk_score": min(risk_score, 100.0),
            "flags": flags,
            "decision": "DENY" if risk_score > 65 else "FLAG_FOR_AUDIT" if risk_score > 30 else "PASS",
            "method": "HEURISTIC_DEV_ONLY",
        }

video_detector = DeepfakeVideoDetector()
