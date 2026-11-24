"""Server-side liveness challenge and attestation verification.

Challenges live in the shared cache (Redis, or the bounded in-memory fallback in development), so any
replica can verify a challenge another replica issued, and they expire on their own. Each challenge is
bound to the account it was issued for and allows a few verification attempts.

Providers (LIVENESS_PROVIDER):
- "attestation" (default): the app runs your vendor's check and your vendor's backend signs the result
  (HMAC under LIVENESS_ATTESTATION_SECRET). The secret is shared with that backend only, never shipped in
  an app: anyone holding it could forge attestations.
- "aws_rekognition": Amazon Rekognition Face Liveness. The challenge is a Rekognition session (the app runs
  AWS Amplify's FaceLivenessDetector with its SessionId); verifying reads GetFaceLivenessSessionResults and
  requires LIVENESS_MIN_CONFIDENCE (default 90; AWS suggests 80-90 against sophisticated digital injection
  attacks). Optional: LIVENESS_S3_BUCKET / LIVENESS_S3_PREFIX for audit images, LIVENESS_KMS_KEY_ID,
  LIVENESS_AUDIT_IMAGES (0-4), AWS_REGION. Review audit images regularly, as AWS recommends.
"""

import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Optional, Tuple

from pydantic import BaseModel

from .redis_cache import cache

CHALLENGE_TTL_SECONDS = 300
REKOGNITION_SESSION_SECONDS = 180          # Rekognition liveness sessions expire after three minutes
MAX_ATTEMPTS = 5
_PREFIX = "liveness:challenge"
_ACTIONS = ["BLINK_THREE_TIMES", "SMILE_AND_NOD", "TURN_HEAD_LEFT", "REPEAT_PHRASE_SENTINEL"]


class LivenessChallenge(BaseModel):
    challenge_id: str
    action_required: str
    expires_at: float


def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


class LivenessService:
    @property
    def enabled(self) -> bool:
        return os.getenv("LIVENESS_ENABLED", "false").lower() == "true"

    @property
    def provider(self) -> str:
        return os.getenv("LIVENESS_PROVIDER", "attestation").strip().lower()

    @staticmethod
    def _rekognition():
        import boto3

        return boto3.client("rekognition", region_name=os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION"))

    def _rekognition_session(self) -> str:
        settings: dict = {"AuditImagesLimit": max(0, min(int(os.getenv("LIVENESS_AUDIT_IMAGES", "1")), 4))}
        if os.getenv("LIVENESS_S3_BUCKET"):
            settings["OutputConfig"] = {"S3Bucket": os.environ["LIVENESS_S3_BUCKET"]}
            if os.getenv("LIVENESS_S3_PREFIX"):
                settings["OutputConfig"]["S3KeyPrefix"] = os.environ["LIVENESS_S3_PREFIX"]
        request = {"ClientRequestToken": secrets.token_hex(16), "Settings": settings}
        if os.getenv("LIVENESS_KMS_KEY_ID"):
            request["KmsKeyId"] = os.environ["LIVENESS_KMS_KEY_ID"]
        return self._rekognition().create_face_liveness_session(**request)["SessionId"]

    def _rekognition_result(self, session_id: str) -> Tuple[str, Optional[float]]:
        """(verdict, confidence) from GetFaceLivenessSessionResults."""
        result = self._rekognition().get_face_liveness_session_results(SessionId=session_id)
        status, confidence = result.get("Status"), result.get("Confidence")
        if status in ("CREATED", "IN_PROGRESS"):
            return "LIVENESS_NOT_COMPLETE", confidence
        if status != "SUCCEEDED":
            return f"LIVENESS_{status or 'UNKNOWN'}", confidence
        minimum = float(os.getenv("LIVENESS_MIN_CONFIDENCE", "90"))
        if confidence is None or float(confidence) < minimum:
            return "LIVENESS_CONFIDENCE_TOO_LOW", confidence
        return "LIVENESS_CONFIRMED", confidence

    @staticmethod
    def _key(challenge_id: str) -> str:
        return f"{_PREFIX}:{challenge_id}"

    def create_challenge(self, account_id: str) -> LivenessChallenge:
        if not self.enabled and _production():
            raise RuntimeError("Liveness verification is not configured")
        if not account_id:
            raise ValueError("account_id is required")
        if self.provider == "aws_rekognition":
            challenge = LivenessChallenge(challenge_id=self._rekognition_session(), action_required="AWS_FACE_LIVENESS",
                                          expires_at=time.time() + REKOGNITION_SESSION_SECONDS)
        else:
            challenge = LivenessChallenge(challenge_id=secrets.token_hex(16), action_required=secrets.choice(_ACTIONS),
                                          expires_at=time.time() + CHALLENGE_TTL_SECONDS)
        cache.set_json(self._key(challenge.challenge_id),
                       {**challenge.model_dump(), "account_id": account_id, "attempts": 0, "provider": self.provider},
                       ttl=CHALLENGE_TTL_SECONDS)
        return challenge

    def account_for(self, challenge_id: str) -> Optional[str]:
        record = cache.get_json(self._key(challenge_id)) if challenge_id else None
        return record.get("account_id") if record else None

    def verify_attestation(self, challenge_id: str, attestation_payload: str, signature: str) -> Tuple[bool, str]:
        result = self.verify(challenge_id, attestation_payload, signature)
        return result["ok"], result["message"]

    def verify(self, challenge_id: str, attestation_payload: str = "", signature: str = "") -> dict:
        """{"ok", "message", "confidence"}: confidence only for providers that return one."""
        ok, message, confidence = self._verify(challenge_id, attestation_payload, signature)
        return {"ok": ok, "message": message, "confidence": confidence}

    def _verify(self, challenge_id: str, attestation_payload: str, signature: str):
        confidence = None
        key = self._key(challenge_id or "")
        record = cache.get_json(key) if challenge_id else None
        if not record:
            return False, "CHALLENGE_NOT_FOUND", confidence
        if time.time() > record["expires_at"]:
            cache.delete(key)
            return False, "CHALLENGE_EXPIRED", confidence
        if not self.enabled and _production():
            return False, "LIVENESS_NOT_CONFIGURED", confidence

        if record.get("provider") == "aws_rekognition":
            try:
                verdict, confidence = self._rekognition_result(challenge_id)
            except Exception as exc:  # noqa: BLE001 - AWS errors fail closed
                return False, f"LIVENESS_PROVIDER_ERROR: {type(exc).__name__}", confidence
            if verdict in ("LIVENESS_EXPIRED", "LIVENESS_FAILED"):
                cache.delete(key)
                return False, verdict, confidence
        else:
            verdict = self._check(record, challenge_id, attestation_payload, signature)
        if verdict == "LIVENESS_CONFIRMED":
            cache.delete(key)                       # one use only
            return True, verdict, confidence
        record["attempts"] = record.get("attempts", 0) + 1
        if record["attempts"] >= MAX_ATTEMPTS:
            cache.delete(key)                       # the app must start again with a new challenge
        else:
            remaining = max(int(record["expires_at"] - time.time()), 1)
            cache.set_json(key, record, ttl=remaining)
        return False, verdict, confidence

    @staticmethod
    def _check(record: dict, challenge_id: str, attestation_payload: str, signature: str) -> str:
        try:
            payload = json.loads(attestation_payload)
        except (TypeError, json.JSONDecodeError):
            return "INVALID_ATTESTATION_PAYLOAD"
        if not isinstance(payload, dict):
            return "INVALID_ATTESTATION_PAYLOAD"
        if payload.get("challenge_id") != challenge_id:
            return "CHALLENGE_MISMATCH"
        if payload.get("account_id") not in (None, record.get("account_id")):
            return "ACCOUNT_MISMATCH"
        if payload.get("action") != record.get("action_required"):
            return "ACTION_MISMATCH"
        if not payload.get("device_id") or not payload.get("observations"):
            return "INCOMPLETE_ATTESTATION"
        secret = os.getenv("LIVENESS_ATTESTATION_SECRET", "")
        if not secret:
            return "ATTESTATION_VERIFIER_NOT_CONFIGURED"
        expected = hmac.new(secret.encode(), attestation_payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, str(signature or "")):
            return "INVALID_ATTESTATION_SIGNATURE"
        return "LIVENESS_CONFIRMED"


liveness_service = LivenessService()
