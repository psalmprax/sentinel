"""Authenticity for federation messages exchanged over NATS.

Anything that can publish on the shared NATS can otherwise answer a cross-bank lookup or
broadcast an alert, and inject "this account is a mule" into another bank's decisions.
Every federation message is therefore signed with HMAC-SHA256 under FEDERATION_SHARED_KEY
(agreed between the participating banks), carries a random nonce and an issue time, and a
reply names the nonce of the query it answers. Receivers drop messages that are unsigned,
forged, stale (FEDERATION_MAX_AGE_SECONDS) or answer a different query.

Without a key: development accepts unsigned messages with a warning; production refuses to
exchange anything.
"""
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from typing import Any, Dict, Optional

logger = logging.getLogger("sentinel.federation")

MAX_AGE_SECONDS = int(os.getenv("FEDERATION_MAX_AGE_SECONDS", "60"))


class FederationNotConfigured(RuntimeError):
    """FEDERATION_SHARED_KEY is missing in production."""


def _key() -> Optional[bytes]:
    key = os.getenv("FEDERATION_SHARED_KEY", "").strip()
    return key.encode() if key else None


def _production() -> bool:
    return os.getenv("ENV", "development").strip().lower() == "production"


def configured() -> bool:
    return _key() is not None or not _production()


def _canonical(payload: Dict[str, Any]) -> bytes:
    body = {k: v for k, v in payload.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()


def sign(payload: Dict[str, Any], in_reply_to: Optional[str] = None) -> Dict[str, Any]:
    key = _key()
    if key is None and _production():
        raise FederationNotConfigured("FEDERATION_SHARED_KEY must be set to exchange federation messages")
    message = {**payload, "nonce": secrets.token_hex(12), "issued_at": int(time.time())}
    if in_reply_to:
        message["in_reply_to"] = in_reply_to
    if key is not None:
        message["signature"] = hmac.new(key, _canonical(message), hashlib.sha256).hexdigest()
    return message


def verify(message: Any, in_reply_to: Optional[str] = None) -> bool:
    """True when the message is authentic, fresh and (for replies) answers ``in_reply_to``."""
    if not isinstance(message, dict):
        return False
    key = _key()
    if key is None:
        if _production():
            return False
        logger.warning("[FEDERATION] FEDERATION_SHARED_KEY not set; accepting an unsigned message (development only)")
        return in_reply_to is None or message.get("in_reply_to") in (None, in_reply_to)
    signature = message.get("signature")
    if not isinstance(signature, str):
        return False
    expected = hmac.new(key, _canonical(message), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return False
    issued = message.get("issued_at")
    if not isinstance(issued, (int, float)) or abs(time.time() - issued) > MAX_AGE_SECONDS:
        return False
    if in_reply_to is not None and message.get("in_reply_to") != in_reply_to:
        return False
    return True
