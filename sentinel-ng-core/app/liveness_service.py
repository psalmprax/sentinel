"""Server-side liveness challenge and attestation verification."""

import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Dict, Tuple

from pydantic import BaseModel


class LivenessChallenge(BaseModel):
    challenge_id: str
    action_required: str
    expires_at: float


class LivenessService:
    def __init__(self):
        self.challenges: Dict[str, LivenessChallenge] = {}

    @property
    def enabled(self) -> bool:
        return os.getenv("LIVENESS_ENABLED", "false").lower() == "true"

    def create_challenge(self, account_id: str) -> LivenessChallenge:
        if not self.enabled and os.getenv("ENV", "development").lower() == "production":
            raise RuntimeError("Liveness verification is not configured")
        challenge_id = secrets.token_hex(16)
        actions = ["BLINK_THREE_TIMES", "SMILE_AND_NOD", "TURN_HEAD_LEFT", "REPEAT_PHRASE_SENTINEL"]
        challenge = LivenessChallenge(
            challenge_id=challenge_id,
            action_required=secrets.choice(actions),
            expires_at=time.time() + 300,
        )
        self.challenges[challenge_id] = challenge
        return challenge

    def verify_attestation(self, challenge_id: str, attestation_payload: str, signature: str) -> Tuple[bool, str]:
        challenge = self.challenges.get(challenge_id)
        if not challenge:
            return False, "CHALLENGE_NOT_FOUND"
        if time.time() > challenge.expires_at:
            self.challenges.pop(challenge_id, None)
            return False, "CHALLENGE_EXPIRED"
        if not self.enabled and os.getenv("ENV", "development").lower() == "production":
            return False, "LIVENESS_NOT_CONFIGURED"

        try:
            payload = json.loads(attestation_payload)
        except (TypeError, json.JSONDecodeError):
            return False, "INVALID_ATTESTATION_PAYLOAD"
        if payload.get("challenge_id") != challenge_id:
            return False, "CHALLENGE_MISMATCH"
        if payload.get("action") != challenge.action_required:
            return False, "ACTION_MISMATCH"
        if not payload.get("device_id") or not payload.get("observations"):
            return False, "INCOMPLETE_ATTESTATION"

        secret = os.getenv("LIVENESS_ATTESTATION_SECRET", "")
        if not secret:
            return False, "ATTESTATION_VERIFIER_NOT_CONFIGURED"
        expected = hmac.new(secret.encode(), attestation_payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signature):
            return False, "INVALID_ATTESTATION_SIGNATURE"

        self.challenges.pop(challenge_id, None)
        return True, "LIVENESS_CONFIRMED"


liveness_service = LivenessService()
