"""
Rotation-window and mTLS configuration tests.
"""
import base64
import hashlib
import hmac
import json

import pytest

from app.config import ConfigurationError, validate_production_config
from app.security import _master_key_candidates, verify_api_key  # noqa: F401
from app.api_gateway import JWTManager


class TestMasterKeyRotation:
    def test_previous_key_accepted_during_overlap(self, monkeypatch):
        monkeypatch.setenv("SENTINEL_API_KEY", "new-master-key")
        monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS", "old-master-key")
        monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS_UNTIL", "2999-01-01T00:00:00Z")
        assert "old-master-key" in _master_key_candidates()

    def test_previous_key_refused_after_its_cutoff(self, monkeypatch):
        # A forgotten SENTINEL_API_KEY_PREVIOUS must not stay valid for ever.
        monkeypatch.setenv("SENTINEL_API_KEY", "new-master-key")
        monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS", "old-master-key")
        monkeypatch.setenv("SENTINEL_API_KEY_PREVIOUS_UNTIL", "2000-01-01T00:00:00Z")
        assert _master_key_candidates() == ["new-master-key"]
        monkeypatch.delenv("SENTINEL_API_KEY_PREVIOUS_UNTIL")
        assert _master_key_candidates() == ["new-master-key"]

    def test_no_previous_key_single_candidate(self, monkeypatch):
        monkeypatch.delenv("SENTINEL_API_KEY_PREVIOUS", raising=False)
        monkeypatch.setenv("SENTINEL_API_KEY", "only-key")
        assert _master_key_candidates() == ["only-key"]


class TestJWTRotation:
    def _token(self, secret: str, kid: str | None) -> str:
        header = {"alg": "HS256", "typ": "JWT"}
        if kid is not None:
            header["kid"] = kid
        payload = {"sub": "1", "bank_code": "T", "exp": 4102444800}
        h = base64.urlsafe_b64encode(json.dumps(header).encode()).rstrip(b"=").decode()
        p = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(
            hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
        ).rstrip(b"=").decode()
        return f"{h}.{p}.{sig}"

    def test_current_key_token_verifies(self, monkeypatch):
        monkeypatch.setenv("JWT_SECRET", "current-secret-32-characters-long!!")
        monkeypatch.delenv("JWT_SECRET_PREVIOUS", raising=False)
        mgr = JWTManager()
        token = self._token("current-secret-32-characters-long!!", None)
        assert mgr.verify_token(token) is not None

    def test_kid_routed_to_previous_secret(self, monkeypatch):
        monkeypatch.setenv("JWT_SECRET", "current-secret-32-characters-long!!")
        monkeypatch.setenv("JWT_SECRET_PREVIOUS", "previous-secret-32-chars-old!!!!")
        mgr = JWTManager()
        old_token = self._token("previous-secret-32-chars-old!!!!", "jwt-v1")
        payload = mgr.verify_token(old_token)
        assert payload is not None and payload["bank_code"] == "T"

    def test_retired_kid_rejected_without_overlap(self, monkeypatch):
        monkeypatch.setenv("JWT_SECRET", "current-secret-32-characters-long!!")
        monkeypatch.delenv("JWT_SECRET_PREVIOUS", raising=False)
        mgr = JWTManager()
        stale = self._token("whatever", "jwt-v1")
        assert mgr.verify_token(stale) is None

    def test_wrong_signature_always_rejected(self, monkeypatch):
        monkeypatch.setenv("JWT_SECRET", "current-secret-32-characters-long!!")
        monkeypatch.setenv("JWT_SECRET_PREVIOUS", "previous-secret-32-chars-old!!!!")
        mgr = JWTManager()
        forged = self._token("attacker-secret-32-characters-long!", "jwt-v2")
        assert mgr.verify_token(forged) is None

    def test_created_tokens_carry_kid(self):
        mgr = JWTManager()
        mgr.secret = "x" * 40
        token = mgr.create_token(bank_id=1, bank_code="TB")
        header_b64 = token.split(".")[0]
        header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
        assert header.get("kid") == "jwt-v2"

    def test_short_previous_secret_rejected_in_production(self, monkeypatch):
        from app import api_gateway as ag
        monkeypatch.setenv("ENV", "production")
        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "false")
        monkeypatch.setenv("ATTACHMENT_DIR", "/var/lib/sentinel/attachments")
        monkeypatch.setenv("MODEL_DIR", "/var/lib/sentinel/models")
        monkeypatch.setenv("JWT_SECRET", "current-secret-32-characters-long!!")
        monkeypatch.setenv("JWT_SECRET_PREVIOUS", "short")
        with pytest.raises(ValueError, match="JWT_SECRET_PREVIOUS"):
            ag.JWTManager()


def _pair(tmp_path, name="client", days=365):
    """A real self-signed certificate and its key (PEM), valid for ``days`` (negative: expired)."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    start, end = (now - timedelta(days=2), now + timedelta(days=days)) if days > 0 else \
        (now - timedelta(days=10), now + timedelta(days=days))
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start).not_valid_after(end)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    key_path.chmod(0o600)
    return cert_path, key_path


class TestMTLSStartupGate:
    def production_env(self, monkeypatch, tmp_path):
        watchlist = tmp_path / "wl.json"
        watchlist.write_text(json.dumps({"sanctions": ["A-1"]}))
        monkeypatch.setenv("ENV", "production")
        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "false")
        monkeypatch.setenv("ATTACHMENT_DIR", "/var/lib/sentinel/attachments")
        monkeypatch.setenv("MODEL_DIR", "/var/lib/sentinel/models")
        monkeypatch.setenv("SENTINEL_API_KEY", "prod-test-master-key-0123456789abcdef")
        monkeypatch.setenv("JWT_SECRET", "x" * 32)
        monkeypatch.setenv("DATABASE_URL", "postgresql://u:p@db:5432/s?sslmode=verify-full")
        monkeypatch.setenv("NATS_URL", "tls://nats:4222")
        monkeypatch.setenv("REDIS_URL", "rediss://:p@redis:6379/0")
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://bank.example")
        monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "none")
        monkeypatch.setenv("ONBOARDING_HASH_KEY", "o" * 32)
        monkeypatch.setenv("ENTITY_LINK_PEPPER", "e" * 32)
        monkeypatch.setenv("MODEL_SIGNING_KEY", "m" * 32)
        monkeypatch.setenv("KYC_WATCHLIST_PATH", str(watchlist))

    def test_missing_cert_file_blocks_startup(self, monkeypatch, tmp_path):
        self.production_env(monkeypatch, tmp_path)
        monkeypatch.setenv("NIBSS_MTLS_CERT_PATH", "/nonexistent/cert.pem")
        monkeypatch.setenv("NIBSS_MTLS_KEY_PATH", "/nonexistent/key.pem")
        with pytest.raises(ConfigurationError, match="mTLS certificate not found"):
            validate_production_config()

    def test_cert_without_key_blocks_startup(self, monkeypatch, tmp_path):
        self.production_env(monkeypatch, tmp_path)
        monkeypatch.setenv("CORE_BANKING_MTLS_CERT_PATH", str(tmp_path / "cert.pem"))
        (tmp_path / "cert.pem").write_text("-----CERT-----")
        with pytest.raises(ConfigurationError, match="requires both"):
            validate_production_config()

    def test_valid_mtls_material_passes_gate(self, monkeypatch, tmp_path):
        self.production_env(monkeypatch, tmp_path)
        cert, key = _pair(tmp_path)
        ca = tmp_path / "ca.pem"
        ca.write_bytes(cert.read_bytes())
        monkeypatch.setenv("NIBSS_MTLS_CERT_PATH", str(cert))
        monkeypatch.setenv("NIBSS_MTLS_KEY_PATH", str(key))
        monkeypatch.setenv("NIBSS_MTLS_CA_PATH", str(ca))
        validate_production_config()  # must not raise

    def test_adapters_receive_mtls_kwargs(self, monkeypatch, tmp_path):
        from app.tls_client import mtls_client_kwargs
        cert, key = _pair(tmp_path)
        monkeypatch.setenv("NIBSS_MTLS_CERT_PATH", str(cert))
        monkeypatch.setenv("NIBSS_MTLS_KEY_PATH", str(key))
        kwargs = mtls_client_kwargs("NIBSS")
        assert kwargs["cert"] == (str(cert), str(key))

    def test_junk_or_mismatched_material_is_refused(self, monkeypatch, tmp_path):
        from app.tls_client import TLSConfigurationError, mtls_client_kwargs
        cert, _ = _pair(tmp_path, "a")
        _, other_key = _pair(tmp_path, "b")
        monkeypatch.setenv("NIBSS_MTLS_CERT_PATH", str(cert))
        monkeypatch.setenv("NIBSS_MTLS_KEY_PATH", str(other_key))
        with pytest.raises(TLSConfigurationError, match="does not match"):
            mtls_client_kwargs("NIBSS")
        junk = tmp_path / "junk.pem"
        junk.write_text("material")
        monkeypatch.setenv("NIBSS_MTLS_KEY_PATH", str(junk))
        with pytest.raises(TLSConfigurationError):
            mtls_client_kwargs("NIBSS")

    def test_expired_certificate_is_refused(self, monkeypatch, tmp_path):
        from app.tls_client import TLSConfigurationError, mtls_client_kwargs
        cert, key = _pair(tmp_path, "old", days=-1)
        monkeypatch.setenv("NIBSS_MTLS_CERT_PATH", str(cert))
        monkeypatch.setenv("NIBSS_MTLS_KEY_PATH", str(key))
        with pytest.raises(TLSConfigurationError, match="expired"):
            mtls_client_kwargs("NIBSS")

    def test_unconfigured_prefix_returns_empty(self, monkeypatch):
        from app.tls_client import mtls_client_kwargs
        monkeypatch.delenv("NOTIFICATIONS_MTLS_CERT_PATH", raising=False)
        monkeypatch.delenv("NOTIFICATIONS_MTLS_KEY_PATH", raising=False)
        monkeypatch.delenv("NOTIFICATIONS_MTLS_CA_PATH", raising=False)
        assert mtls_client_kwargs("NOTIFICATIONS") == {}
