"""Server-side liveness challenge and attestation verification.

Challenges live in the shared cache (Redis, or the bounded in-memory fallback in development), so any
replica can verify a challenge another replica issued, and they expire on their own. Each challenge is
bound to the account it was issued for and allows a few verification attempts.

The attestation signature must come from the liveness vendor's backend (or your own attestation
server), never from the mobile app: LIVENESS_ATTESTATION_SECRET is shared with that server only. A secret
shipped inside an app can be extracted, and anyone holding it can forge attestations.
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

    @staticmethod
    def _key(challenge_id: str) -> str:
        return f"{_PREFIX}:{challenge_id}"

    def create_challenge(self, account_id: str) -> LivenessChallenge:
        if not self.enabled and _production():
            raise RuntimeError("Liveness verification is not configured")
        if not account_id:
            raise ValueError("account_id is required")
        challenge = LivenessChallenge(challenge_id=secrets.token_hex(16), action_required=secrets.choice(_ACTIONS),
                                      expires_at=time.time() + CHALLENGE_TTL_SECONDS)
        cache.set_json(self._key(challenge.challenge_id),
                       {**challenge.model_dump(), "account_id": account_id, "attempts": 0},
                       ttl=CHALLENGE_TTL_SECONDS)
        return challenge

    def account_for(self, challenge_id: str) -> Optional[str]:
        record = cache.get_json(self._key(challenge_id)) if challenge_id else None
        return record.get("account_id") if record else None

    def verify_attestation(self, challenge_id: str, attestation_payload: str, signature: str) -> Tuple[bool, str]:
        key = self._key(challenge_id or "")
        record = cache.get_json(key) if challenge_id else None
        if not record:
            return False, "CHALLENGE_NOT_FOUND"
        if time.time() > record["expires_at"]:
            cache.delete(key)
            return False, "CHALLENGE_EXPIRED"
        if not self.enabled and _production():
            return False, "LIVENESS_NOT_CONFIGURED"

        verdict = self._check(record, challenge_id, attestation_payload, signature)
        if verdict == "LIVENESS_CONFIRMED":
            cache.delete(key)                       # one use only
            return True, verdict
        record["attempts"] = record.get("attempts", 0) + 1
        if record["attempts"] >= MAX_ATTEMPTS:
            cache.delete(key)                       # the app must start again with a new challenge
        else:
            remaining = max(int(record["expires_at"] - time.time()), 1)
            cache.set_json(key, record, ttl=remaining)
        return False, verdict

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
