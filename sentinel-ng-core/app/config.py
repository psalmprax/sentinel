"""Centralized runtime configuration and production safety checks."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Iterable
from urllib.parse import urlparse


class ConfigurationError(RuntimeError):
    """Raised when the process is configured unsafely for its runtime environment."""


# Single source of truth for the service version, surfaced by the API root,
# OpenAPI document and boot logs.
APP_VERSION = "2.10.3"

MOCK_PROVIDER_NAMES = {"mock", "demo", "test", "fake", "stub", "simulated"}


@dataclass(frozen=True)
class RuntimeConfig:
    env: str
    api_key: str | None
    database_url: str
    nats_url: str
    redis_url: str
    cors_origins: tuple[str, ...]

    @property
    def is_production(self) -> bool:
        return self.env == "production"


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ConfigurationError(f"{name} must be set")
    return value


# Keys for the keyed hashes that pseudonymise personal data (national IDs, phones, e-mails, IPs). Each must be a
# secret of its own: national IDs have few digits, so with a known key a stolen database gives every ID back by
# trying them all. These used to fall back to SENTINEL_API_KEY and then to a fixed string, which also tied the
# hashes to the API key's rotation.
HASHING_KEYS = {
    "ONBOARDING_HASH_KEY": "identity numbers and phones in onboarding records",
    "ENTITY_LINK_PEPPER": "phones, e-mails and IPs in entity links",
}
_warned_keys: set = set()


def hashing_key(name: str) -> bytes:
    """The named hashing key. In production it must be set (checked at start-up too); elsewhere a missing key
    falls back to the old behaviour with a warning, so existing development data keeps matching."""
    value = os.getenv(name, "").strip()
    if value:
        return value.encode()
    if os.getenv("ENV", "development").strip().lower() == "production":
        raise ConfigurationError(f"{name} must be set in production ({HASHING_KEYS.get(name, 'keyed hashes')})")
    if name not in _warned_keys:
        _warned_keys.add(name)
        import logging

        logging.getLogger(__name__).warning("%s is not set; using a development fallback (not for production)", name)
    if name == "ENTITY_LINK_PEPPER":                    # exactly the previous fallbacks, so dev data still matches
        from .security import get_sentinel_api_key

        return (get_sentinel_api_key() or "sentinel-entity-pepper").encode()
    return (os.getenv("SENTINEL_API_KEY") or "sentinel-onboarding").encode()


def hashing_keys(name: str) -> list:
    """The current key, then previous ones from <NAME>_PREVIOUS (comma-separated), for rotation: new hashes use
    the current key while records hashed with a previous key still match. Keep a previous key until records
    hashed with it have aged out (onboarding checks look back 30 days; entity links are re-hashed when seen)."""
    keys = [hashing_key(name)]
    for old in os.getenv(f"{name}_PREVIOUS", "").split(","):
        if old.strip() and old.strip().encode() not in keys:
            keys.append(old.strip().encode())
    return keys


def _require_url(name: str, allowed_schemes: Iterable[str]) -> str:
    value = _required(name)
    scheme = urlparse(value).scheme
    if scheme not in set(allowed_schemes):
        raise ConfigurationError(f"{name} must use one of: {', '.join(allowed_schemes)}")
    return value


def load_runtime_config(*, validate: bool = True) -> RuntimeConfig:
    env = os.getenv("ENV", "development").strip().lower()
    database_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db").strip()
    nats_url = os.getenv("NATS_URL", "nats://localhost:4222").strip()
    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0").strip()
    cors_origins = tuple(
        origin.strip()
        for origin in os.getenv("CORS_ALLOWED_ORIGINS", "http://localhost:7400").split(",")
        if origin.strip()
    )
    config = RuntimeConfig(
        env=env,
        api_key=os.getenv("SENTINEL_API_KEY"),
        database_url=database_url,
        nats_url=nats_url,
        redis_url=redis_url,
        cors_origins=cors_origins,
    )

    if validate and config.is_production:
        validate_production_config(config)
    return config


def validate_messaging_config() -> None:
    """NATS in production: TLS and a named client. Also run by the worker, which has no API start-up."""
    nats_url = _require_url("NATS_URL", ("tls",))
    # NATS refuses anonymous clients: without credentials every event would wait in the outbox
    has_userinfo = urlparse(nats_url).password is not None
    if not has_userinfo and not (os.getenv("NATS_USER", "").strip() and os.getenv("NATS_PASSWORD", "")):
        raise ConfigurationError("NATS_USER and NATS_PASSWORD (or NATS_PASSWORD_FILE) must be set in production: "
                                 "the NATS server accepts only named clients")
    path = os.getenv("NATS_CA_FILE", "").strip()
    if path and not os.path.isfile(path):
        raise ConfigurationError(f"NATS_CA_FILE points to {path}, which does not exist")


def validate_federation_config() -> None:
    """The federation NATS, when used: TLS, the bank's own user, and the bank code its inbox is named after."""
    url = os.getenv("FEDERATION_NATS_URL", "").strip()
    if not url:
        return
    if not url.startswith("tls://"):
        raise ConfigurationError("FEDERATION_NATS_URL must use tls:// in production")
    if urlparse(url).password is None and not (os.getenv("FEDERATION_NATS_USER", "").strip()
                                               and os.getenv("FEDERATION_NATS_PASSWORD", "")):
        raise ConfigurationError("FEDERATION_NATS_USER and FEDERATION_NATS_PASSWORD (or FEDERATION_NATS_PASSWORD_FILE) "
                                 "must be set: the federation NATS accepts only each bank's own user")
    bank = os.getenv("FEDERATION_BANK_CODE", "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{2,32}", bank):
        raise ConfigurationError("FEDERATION_BANK_CODE must be set (2-32 letters, digits, - or _): replies to this "
                                 "bank's queries arrive under _INBOX_<code>, which only its user may read")
    path = os.getenv("FEDERATION_NATS_CA_FILE", "").strip()
    if path and not os.path.isfile(path):
        raise ConfigurationError(f"FEDERATION_NATS_CA_FILE points to {path}, which does not exist")


def validate_production_config(config: RuntimeConfig | None = None) -> None:
    config = config or load_runtime_config(validate=False)
    # The static master key can be switched off in favour of managed keys and SSO
    # (SENTINEL_MASTER_KEY_ENABLED=false); only require it while it is in use.
    if os.getenv("SENTINEL_MASTER_KEY_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off"):
        if len(_required("SENTINEL_API_KEY")) < 32:
            raise ConfigurationError("SENTINEL_API_KEY must contain at least 32 characters (it grants every permission)")
        previous = os.getenv("SENTINEL_API_KEY_PREVIOUS", "").strip()
        if previous and not os.getenv("SENTINEL_API_KEY_PREVIOUS_UNTIL", "").strip():
            raise ConfigurationError("SENTINEL_API_KEY_PREVIOUS needs SENTINEL_API_KEY_PREVIOUS_UNTIL (when it stops working)")
    if config.database_url.startswith("sqlite"):
        raise ConfigurationError("DATABASE_URL must use PostgreSQL in production")
    if "sslmode=verify-full" not in config.database_url and os.getenv("PGSSLMODE", "").strip() != "verify-full":
        raise ConfigurationError("DATABASE_URL must enable sslmode=verify-full in production")
    _require_url("DATABASE_URL", ("postgresql", "postgres"))
    validate_messaging_config()
    validate_federation_config()
    _require_url("REDIS_URL", ("rediss",))
    for name in ("NATS_CA_FILE", "REDIS_CA_FILE"):
        # A private CA that can't be read would only show up later as failed TLS handshakes
        path = os.getenv(name, "").strip()
        if path and not os.path.isfile(path):
            raise ConfigurationError(f"{name} points to {path}, which does not exist")
    for name in ("ATTACHMENT_DIR", "MODEL_DIR"):
        # Case evidence and model files: not in /tmp, which is cleared on restart and shared by local users
        path = os.path.realpath(os.getenv(name, "/tmp"))  # nosec B108 - this is the /tmp check itself
        if path == "/tmp" or path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):  # nosec B108 - refusing /tmp
            raise ConfigurationError(f"{name} must be a persistent, private directory in production (not under /tmp)")
    if not config.cors_origins or "*" in config.cors_origins:
        raise ConfigurationError("CORS_ALLOWED_ORIGINS must explicitly list trusted origins")
    insecure = [o for o in config.cors_origins if not o.startswith("https://")]
    if insecure:
        raise ConfigurationError(f"CORS_ALLOWED_ORIGINS must be https:// origins in production: {', '.join(insecure)}")
    issuer = os.getenv("OIDC_ISSUER", "").strip()
    if issuer and not issuer.startswith("https://"):
        raise ConfigurationError("OIDC_ISSUER must be an https:// URL (its keys verify analyst sign-ins)")

    # Provider names that describe fixtures or simulations are never valid in production,
    # even when the corresponding feature flag is currently disabled.
    for setting in (
        "BIOMETRIC_PROVIDER",
        "NIBSS_PROVIDER",
        "CORE_BANKING_PROVIDER",
        "NOTIFICATION_PROVIDER",
    ):
        provider = os.getenv(setting, "").strip().lower()
        if provider in MOCK_PROVIDER_NAMES:
            raise ConfigurationError(f"{setting} cannot use a mock provider in production")

    # These integrations must never silently turn a fraud decision into a demo result.
    if os.getenv("FEDERATION_PEERS", "").strip():
        from .federation_psi import configuration_errors as federation_errors

        problems = federation_errors()
        if problems:
            raise ConfigurationError("Federation is half-configured: " + "; ".join(problems))
    if len(os.getenv("MODEL_SIGNING_KEY", "").strip()) < 32:
        raise ConfigurationError("MODEL_SIGNING_KEY must be set to a secret of at least 32 characters in production "
                                 "(trained models are signed with it; see app/artifact_signing.py)")
    for name, purpose in HASHING_KEYS.items():
        if len(os.getenv(name, "").strip()) < 32:
            raise ConfigurationError(
                f"{name} must be set to a secret of at least 32 characters in production ({purpose}). Upgrading a "
                f"deployment that ran without it: set it to the current SENTINEL_API_KEY so existing hashes match.")
    # 3-D Secure risk decisions tokenise card numbers with this key; without it the endpoint answers 503.
    pan_key = os.getenv("THREEDS_PAN_KEY", "")
    if pan_key and len(pan_key) < 32:
        raise ConfigurationError("THREEDS_PAN_KEY must be at least 32 characters")
    if os.getenv("BIOMETRIC_ENABLED", "false").lower() == "true":
        _required("BIOMETRIC_PROVIDER_URL")
        _required("BIOMETRIC_API_KEY")
    if os.getenv("LIVENESS_ENABLED", "false").lower() == "true":
        secret = _required("LIVENESS_ATTESTATION_SECRET")
        if len(secret) < 32:
            raise ConfigurationError("LIVENESS_ATTESTATION_SECRET must contain at least 32 characters")
    if os.getenv("NIBSS_ENABLED", "false").lower() == "true":
        _required("NIBSS_BVN_API_URL")
        _required("NIBSS_FRAUD_API_URL")
        _required("NIBSS_NIP_API_URL")
        _required("NIBSS_BVN_API_KEY")
        _required("NIBSS_FRAUD_API_KEY")
        _required("NIBSS_NIP_API_KEY")
    if os.getenv("CORE_BANKING_ENABLED", "false").lower() == "true":
        _required("CORE_BANKING_URL")
        # The facade must authenticate us: a bearer key, an HMAC signing secret or a client certificate.
        if not any(os.getenv(v, "").strip() for v in (
            "CORE_BANKING_API_KEY", "CORE_BANKING_SIGNING_SECRET",
            "CORE_BANKING_MTLS_CERT_PATH", "CORE_BANKING_CLIENT_CERT",
        )):
            raise ConfigurationError(
                "CORE_BANKING_ENABLED requires CORE_BANKING_API_KEY, CORE_BANKING_SIGNING_SECRET or a client certificate"
            )
    if os.getenv("SENTINEL_EXPERIMENTAL", "false").strip().lower() in ("1", "true", "yes", "on"):
        raise ConfigurationError("SENTINEL_EXPERIMENTAL must be off in production (experimental modules are unvalidated)")
    # Voice/video deepfake heuristics over caller-asserted metadata are
    # development-only: enabling those surfaces in production demands a real
    # analysis engine, otherwise the endpoints fail closed at runtime.
    if os.getenv("VOICE_INTELLIGENCE_ENABLED", "false").lower() == "true":
        _required("VOICE_PROVIDER_URL")
        _required("VOICE_PROVIDER_API_KEY")
    if os.getenv("VIDEO_INTELLIGENCE_ENABLED", "false").lower() == "true":
        _required("VIDEO_PROVIDER_URL")
        _required("VIDEO_PROVIDER_API_KEY")
    llm_provider = os.getenv("SENTINEL_LLM_PROVIDER", "none").lower()
    if llm_provider == "google":
        _required("GEMINI_API_KEY")
    elif llm_provider == "openai":
        _required("OPENAI_API_KEY")
    elif llm_provider == "anthropic":
        _required("ANTHROPIC_API_KEY")
    elif llm_provider not in {"none", "google", "openai", "anthropic"}:
        raise ConfigurationError(f"Unsupported SENTINEL_LLM_PROVIDER: {llm_provider}")

    if os.getenv("NOTIFICATIONS_ENABLED", "false").lower() == "true":
        # Any real channel will do: an SMS gateway, SMTP, or the bank's own notification service.
        from .integrations import email_gateway, http_notification_configured, sms_gateway

        if sms_gateway.provider == "simulated" and email_gateway.provider == "simulated" \
                and not http_notification_configured():
            raise ConfigurationError("NOTIFICATIONS_ENABLED needs SMS_PROVIDER (with its keys), SMTP_HOST/SMTP_FROM, "
                                     "or NOTIFICATION_PROVIDER_URL and NOTIFICATION_PROVIDER_API_KEY")

    try:
        from .jurisdictions import get_jurisdiction

        get_jurisdiction()
    except ValueError as exc:  # unknown SENTINEL_JURISDICTION: every market call would fail at runtime
        raise ConfigurationError(str(exc)) from exc

    # Sanctions/PEP screening is a regulatory must: production refuses to
    # start without an operator-supplied watchlist source that actually loads.
    watchlist_path = os.getenv("KYC_WATCHLIST_PATH", "").strip()
    if not watchlist_path:
        raise ConfigurationError("KYC_WATCHLIST_PATH must point to a populated watchlist file in production")
    try:
        import json
        with open(watchlist_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if not any(
            data.get(key) for key in ("pep", "sanctions", "known_fraud")
        ):
            raise ConfigurationError(f"KYC_WATCHLIST_PATH file is empty: {watchlist_path}")
    except ConfigurationError:
        raise
    except Exception as exc:
        raise ConfigurationError(f"KYC_WATCHLIST_PATH file cannot be loaded: {watchlist_path} ({exc})") from exc

    # mTLS material must load at boot, not first request: a half-configured
    # provider cert would otherwise surface as runtime 503s under load.
    from .tls_client import TLSConfigurationError, validate_mtls_at_startup
    for prefix in ("NIBSS", "CORE_BANKING"):
        try:
            validate_mtls_at_startup(prefix)
        except TLSConfigurationError as exc:
            raise ConfigurationError(str(exc)) from exc


def assert_production_startup() -> RuntimeConfig:
    """Validate production configuration and return the immutable runtime config."""
    return load_runtime_config(validate=True)
