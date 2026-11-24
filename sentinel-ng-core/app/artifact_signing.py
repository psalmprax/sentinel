"""Signatures on trained models, with a key the database never sees.

A model is a pickle, and loading a pickle runs code. The registry keeps each model's bytes and their SHA-256
in the same database row, which catches corruption but not tampering: whoever can write that row can replace
both. Each model is therefore also signed: HMAC-SHA256 over its version and digest, with MODEL_SIGNING_KEY,
which lives in the deployment's secrets, not in the database. A model whose signature does not verify is not
loaded.

* Production requires MODEL_SIGNING_KEY (checked at start-up).
* With a key set, an unsigned model is refused. Models trained before 2.8 have no signature: sign them once,
  from a trusted shell, with ``python -m app.artifact_signing --sign-existing`` (it refuses any whose bytes no
  longer match their recorded digest). MODEL_ALLOW_UNSIGNED=true lets them load meanwhile (logged).
* Without a key, outside production, nothing is checked beyond the digest (development).
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
from typing import Optional

logger = logging.getLogger(__name__)


def _key() -> Optional[bytes]:
    value = os.getenv("MODEL_SIGNING_KEY", "").strip()
    return value.encode() if value else None


def _production() -> bool:
    return os.getenv("ENV", "development").strip().lower() == "production"


def sign(version: str, blob: bytes) -> Optional[str]:
    """The signature for this model, or None when no key is configured (development only)."""
    key = _key()
    if key is None:
        return None
    message = f"{version}:{hashlib.sha256(blob).hexdigest()}".encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def check(version: str, blob: bytes, signature: Optional[str]) -> Optional[str]:
    """None when the model may be loaded, otherwise the reason it may not."""
    key = _key()
    if key is None:
        if _production():
            return "MODEL_SIGNING_KEY is not set"
        return None
    if not signature:
        if os.getenv("MODEL_ALLOW_UNSIGNED", "false").strip().lower() == "true":
            logger.warning("Loading unsigned model %s (MODEL_ALLOW_UNSIGNED=true); sign it with "
                           "python -m app.artifact_signing --sign-existing", version)
            return None
        return "it is not signed (python -m app.artifact_signing --sign-existing)"
    if not hmac.compare_digest(sign(version, blob) or "", signature):
        return "its signature does not match"
    return None


def sign_existing() -> int:
    """Sign every stored model that has none yet and whose bytes still match their recorded digest."""
    from pathlib import Path

    from sqlmodel import Session, select

    from .database import engine
    from .model_registry import ModelVersion

    if _key() is None:
        raise SystemExit("Set MODEL_SIGNING_KEY first")
    signed = 0
    with Session(engine) as session:
        for mv in session.exec(select(ModelVersion).where(ModelVersion.signature.is_(None))).all():
            blob = mv.artifact
            if blob is None and mv.path and Path(mv.path).exists():
                blob = Path(mv.path).read_bytes()
            if blob is None:
                print(f"{mv.version}: no stored artifact, skipped")
                continue
            if hashlib.sha256(blob).hexdigest() != mv.sha256:
                print(f"{mv.version}: bytes do not match the recorded digest, NOT signed")
                continue
            mv.signature = sign(mv.version, blob)
            session.add(mv)
            signed += 1
            print(f"{mv.version}: signed")
        session.commit()
    return signed


if __name__ == "__main__":  # pragma: no cover - operator command
    import sys

    if "--sign-existing" not in sys.argv:
        raise SystemExit("usage: python -m app.artifact_signing --sign-existing")
    print(f"{sign_existing()} model(s) signed")
