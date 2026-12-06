"""Secrets from files.

For each secret setting in SECRET_SETTINGS, ``NAME_FILE=/path`` reads the value from that file (trailing newline stripped). This is how
Vault Agent, the Secrets Store CSI driver (AWS/GCP/Azure KMS-backed stores) and Docker/Kubernetes secrets mount
secrets without putting them in the environment of every process. A value set directly in NAME wins, so the two
cannot silently disagree: setting both is refused at start-up.

Applied once at import of the app package, before any setting is read.
"""

import os

# The settings that may hold credentials. Only these are read from files: other *_FILE variables in the
# environment (NATS_CA_FILE, tooling's own) are left alone.
SECRET_SETTINGS = frozenset("""
ANTHROPIC_API_KEY BIOMETRIC_API_KEY CHAIN_ANALYSIS_API_KEY CONSORTIUM_KEY CONSORTIUM_SIGNING_SECRET
CORE_BANKING_API_KEY CORE_BANKING_CLIENT_KEY CORE_BANKING_SIGNING_SECRET CUSTOMER_DATA_KEYS DATABASE_URL
ENTITY_LINK_PEPPER ENTITY_LINK_PEPPER_PREVIOUS FEDERATION_NATS_PASSWORD FEDERATION_PSI_KEY FEDERATION_RESPONSE_SECRET FEDERATION_SHARED_KEY
GEMINI_API_KEY IP_INTEL_API_KEY KAFKA_SASL_PASSWORD LIVENESS_ATTESTATION_SECRET MODEL_SIGNING_KEY NATS_PASSWORD
NATS_URL NIBSS_BVN_API_KEY NIBSS_FRAUD_API_KEY NIBSS_NIP_API_KEY NOTIFICATION_PROVIDER_API_KEY ONBOARDING_HASH_KEY
ONBOARDING_HASH_KEY_PREVIOUS OPENAI_API_KEY RATE_LIMIT_STORAGE_URL REDIS_URL RESEMBLE_API_KEY SENTINEL_API_KEY
SENTINEL_API_KEY_PREVIOUS SIM_SWAP_API_TOKEN SMTP_PASSWORD THREEDS_PAN_KEY USSD_IMSI_PROVIDER_API_KEY
VIDEO_PROVIDER_API_KEY VOICE_PROVIDER_API_KEY
""".split())


class SecretFileError(RuntimeError):
    pass


def apply(environ=None) -> list:
    """Load every NAME_FILE into NAME; returns the names loaded (never their values)."""
    env = os.environ if environ is None else environ
    loaded = []
    for name in sorted(SECRET_SETTINGS):
        key = f"{name}_FILE"
        path = (env.get(key) or "").strip()
        if not path:
            continue
        if env.get(name):
            raise SecretFileError(f"{name} and {key} are both set; set one")
        try:
            with open(path, encoding="utf-8") as fh:
                value = fh.read().rstrip("\r\n")
        except OSError as exc:
            raise SecretFileError(f"{key}: cannot read {path} ({exc.strerror})") from None
        if not value:
            raise SecretFileError(f"{key}: {path} is empty")
        env[name] = value
        loaded.append(name)
    return loaded
