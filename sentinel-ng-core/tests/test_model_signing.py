"""Trained models are signed with a key the database never sees, and a model that does not verify is not loaded:
writing to the database alone must not be enough to run code in the scoring service."""
import hashlib
import io
import uuid

import joblib
import pytest
from sqlmodel import Session, select

from app import artifact_signing
from app.database import engine
from app.model_registry import ModelRegistry, ModelVersion

KEY = "k" * 40


def _store(blob, signature, status="champion"):
    version = f"m-test-{uuid.uuid4().hex[:8]}"
    with Session(engine) as s:
        for old in s.exec(select(ModelVersion).where(ModelVersion.status == "champion")).all():
            old.status = "retired"
            s.add(old)
        s.add(ModelVersion(version=version, status=status, algorithm="test", sha256=hashlib.sha256(blob).hexdigest(),
                           artifact=blob, signature=signature(version, blob) if callable(signature) else signature))
        s.commit()
    return version


def _blob(payload="model"):
    buffer = io.BytesIO()
    joblib.dump({"model": payload, "codes": []}, buffer)
    return buffer.getvalue()


def _loaded():
    registry = ModelRegistry()
    with Session(engine) as s:
        return registry._load_champion(s)


@pytest.fixture()
def signing_key(monkeypatch):
    monkeypatch.setenv("MODEL_SIGNING_KEY", KEY)
    monkeypatch.delenv("MODEL_ALLOW_UNSIGNED", raising=False)


def test_a_signed_model_loads(signing_key):
    version = _store(_blob(), artifact_signing.sign)
    assert _loaded()[0] == version


def test_a_model_written_straight_into_the_database_is_refused(signing_key):
    # The attacker can write the row (bytes, digest and a signature) but does not know the key
    forged = _blob("malicious")
    _store(forged, lambda version, blob: __import__("hmac").new(b"guessed", blob, "sha256").hexdigest())
    assert _loaded() is None
    _store(forged, None)                               # or no signature at all
    assert _loaded() is None


def test_a_signature_cannot_be_reused_for_another_version(signing_key):
    blob = _blob()
    good = artifact_signing.sign("m-original", blob)
    _store(blob, good)                                 # same bytes, signature made for another version
    assert _loaded() is None


def test_unsigned_models_can_load_during_an_upgrade_window(signing_key, monkeypatch):
    monkeypatch.setenv("MODEL_ALLOW_UNSIGNED", "true")
    version = _store(_blob(), None)
    assert _loaded()[0] == version


def test_sign_existing_signs_intact_models_only(signing_key):
    intact = _store(_blob("a"), None, status="retired")
    tampered = _store(_blob("b"), None, status="retired")
    with Session(engine) as s:
        row = s.exec(select(ModelVersion).where(ModelVersion.version == tampered)).one()
        row.artifact = _blob("swapped")               # bytes changed after the digest was recorded
        s.add(row)
        s.commit()
    artifact_signing.sign_existing()
    with Session(engine) as s:
        rows = {r.version: r for r in s.exec(select(ModelVersion).where(ModelVersion.version.in_([intact, tampered])))}
    assert rows[intact].signature and artifact_signing.check(intact, rows[intact].artifact, rows[intact].signature) is None
    assert rows[tampered].signature is None


def test_production_refuses_to_load_without_a_key(monkeypatch):
    monkeypatch.delenv("MODEL_SIGNING_KEY", raising=False)
    monkeypatch.setenv("ENV", "production")
    assert artifact_signing.check("v", b"x", None) == "MODEL_SIGNING_KEY is not set"
