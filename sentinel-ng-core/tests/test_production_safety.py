import hashlib
import hmac
import json
import os

import pytest

from app.config import ConfigurationError, validate_production_config
from app.liveness_service import LivenessService
from app.nibss_adapter import BVNVerifier


def production_env(monkeypatch, tmp_path):
    watchlist = tmp_path / "watchlists.json"
    watchlist.write_text(json.dumps({
        "pep": [], "sanctions": ["SANCTIONED-ACCT-1"], "known_fraud": [],
    }))
    values = {
        "ENV": "production",
        "ATTACHMENT_DIR": "/var/lib/sentinel/attachments",
        "MODEL_DIR": "/var/lib/sentinel/models",
        "SENTINEL_API_KEY": "prod-test-master-key-0123456789abcdef",
        "JWT_SECRET": "x" * 32,
        "DATABASE_URL": "postgresql://user:pass@db:5432/sentinel?sslmode=verify-full",
        "NATS_URL": "tls://nats:4222",
        "NATS_USER": "core",
        "NATS_PASSWORD": "n" * 32,
        "REDIS_URL": "rediss://:pass@redis:6379/0",
        "CORS_ALLOWED_ORIGINS": "https://bank.example",
        "SENTINEL_LLM_PROVIDER": "none",
        "KYC_WATCHLIST_PATH": str(watchlist),
        "SENTINEL_EXPERIMENTAL": "false",
        "ONBOARDING_HASH_KEY": "o" * 32,
        "ENTITY_LINK_PEPPER": "e" * 32,
        "MODEL_SIGNING_KEY": "m" * 32,
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def test_production_requires_kyc_watchlist_source(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.delenv("KYC_WATCHLIST_PATH", raising=False)
    with pytest.raises(ConfigurationError, match="KYC_WATCHLIST_PATH"):
        validate_production_config()


def test_production_rejects_wildcard_cors(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "*")
    with pytest.raises(ConfigurationError, match="CORS_ALLOWED_ORIGINS"):
        validate_production_config()


def test_production_rejects_non_tls_database(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db:5432/sentinel")
    with pytest.raises(ConfigurationError, match="sslmode=verify-full"):
        validate_production_config()


def test_production_rejects_plaintext_message_urls(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("NATS_URL", "nats://nats:4222")
    with pytest.raises(ConfigurationError, match="NATS_URL"):
        validate_production_config()

@pytest.mark.asyncio
async def test_liveness_rejects_invalid_signature(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("LIVENESS_ENABLED", "true")
    monkeypatch.setenv("LIVENESS_ATTESTATION_SECRET", "s" * 32)
    service = LivenessService()
    challenge = service.create_challenge("account-1")
    payload = json.dumps({
        "challenge_id": challenge.challenge_id,
        "action": challenge.action_required,
        "device_id": "device-1",
        "observations": ["frame-hash"],
    })
    valid = hmac.new(b"s" * 32, payload.encode(), hashlib.sha256).hexdigest()
    assert service.verify_attestation(challenge.challenge_id, payload, valid) == (True, "LIVENESS_CONFIRMED")
    assert service.verify_attestation(challenge.challenge_id, payload, valid)[0] is False

@pytest.mark.asyncio
async def test_external_adapters_fail_closed_without_provider(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.delenv("NIBSS_BVN_API_KEY", raising=False)
    verifier = BVNVerifier()
    result = await verifier.verify("12345678901")
    assert result.is_verified is False
    assert result.error == "NIBSS_BVN_PROVIDER_NOT_CONFIGURED"


def test_weak_master_key_rejected(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("SENTINEL_API_KEY", "short")
    with pytest.raises(ConfigurationError, match="at least 32"):
        validate_production_config()


def test_plain_http_origin_rejected(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://bank.example,http://intranet.bank")
    with pytest.raises(ConfigurationError, match="https://"):
        validate_production_config()


def test_previous_key_needs_a_cutoff(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS", "old-key-0123456789abcdef0123456789")
    monkeypatch.delenv("SENTINEL_API_KEY_PREVIOUS_UNTIL", raising=False)
    with pytest.raises(ConfigurationError, match="PREVIOUS_UNTIL"):
        validate_production_config()


def test_notifications_accept_any_real_channel(monkeypatch, tmp_path):
    production_env(monkeypatch, tmp_path)
    monkeypatch.setenv("NOTIFICATIONS_ENABLED", "true")
    for var in ("SMS_PROVIDER", "SMTP_HOST", "NOTIFICATION_PROVIDER_URL"):
        monkeypatch.delenv(var, raising=False)
    with pytest.raises(ConfigurationError, match="NOTIFICATIONS_ENABLED"):
        validate_production_config()
    monkeypatch.setenv("SMS_PROVIDER", "termii")
    monkeypatch.setenv("TERMII_API_KEY", "k")
    monkeypatch.setenv("TERMII_SENDER_ID", "BANK")
    validate_production_config()


def test_tmp_storage_refused_in_production(monkeypatch, tmp_path):
    from app.config import ConfigurationError, validate_production_config

    production_env(monkeypatch, tmp_path)
    for name in ("ATTACHMENT_DIR", "MODEL_DIR"):
        monkeypatch.setenv(name, "/tmp/sentinel_x")
        with pytest.raises(ConfigurationError, match=name):
            validate_production_config()
        monkeypatch.setenv(name, f"/var/lib/sentinel/{name.lower()}")


def test_bare_postgres_urls_use_psycopg2():
    # SQLAlchemy 2.1 maps a bare postgresql:// to psycopg 3, which prepares statements server-side and
    # breaks behind PgBouncer in transaction mode; the driver must not change with a library upgrade.
    from app.database import engine_url

    assert engine_url("postgresql://u:p@db/s?sslmode=verify-full") == "postgresql+psycopg2://u:p@db/s?sslmode=verify-full"
    assert engine_url("postgres://u:p@db/s") == "postgresql+psycopg2://u:p@db/s"
    assert engine_url("postgresql+asyncpg://u:p@db/s") == "postgresql+asyncpg://u:p@db/s"
    assert engine_url("sqlite:///x.db") == "sqlite:///x.db"


@pytest.mark.parametrize("name", ["ONBOARDING_HASH_KEY", "ENTITY_LINK_PEPPER"])
def test_production_needs_its_own_hashing_keys(monkeypatch, tmp_path, name):
    # Without them national IDs and phones were hashed with the master API key or a fixed public string
    from app.config import ConfigurationError, hashing_key, validate_production_config

    production_env(monkeypatch, tmp_path)
    monkeypatch.delenv(name)
    with pytest.raises(ConfigurationError, match=name):
        validate_production_config()
    with pytest.raises(ConfigurationError, match=name):
        hashing_key(name)
    monkeypatch.setenv(name, "short")
    with pytest.raises(ConfigurationError, match=name):
        validate_production_config()


def test_hashing_keys_are_not_the_api_key_in_production(monkeypatch, tmp_path):
    from app.config import hashing_key
    from app.onboarding_intel import pseudonym

    production_env(monkeypatch, tmp_path)
    before = pseudonym("NG_BVN", "22211133344")
    monkeypatch.setenv("SENTINEL_API_KEY", "rotated-master-key-0123456789abcdef")
    assert pseudonym("NG_BVN", "22211133344") == before          # rotating the API key keeps identities matching
    assert hashing_key("ONBOARDING_HASH_KEY") == b"o" * 32


def test_access_logs_do_not_record_credentials_from_the_query_string():
    import logging

    from app.main import _RedactCredentials

    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                               ("10.0.0.1:5", "GET", "/ws/dashboard?key=sk_live_secret&x=1", "1.1", 101), None)
    _RedactCredentials().filter(record)
    line = record.getMessage()
    assert "sk_live_secret" not in line and "key=[redacted]&x=1" in line
