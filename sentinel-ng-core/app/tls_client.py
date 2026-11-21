"""
Shared mTLS client-certificate support for outbound provider adapters.

Adapters opt in per provider prefix via environment variables:

    {PREFIX}_MTLS_CERT_PATH   client certificate (PEM)
    {PREFIX}_MTLS_KEY_PATH    client private key (PEM)
    {PREFIX}_MTLS_CA_PATH     CA bundle to verify the server (optional)

Behavior is fail-closed: a half-configured or unreadable mTLS setup raises
TLSConfigurationError so callers surface an explicit unavailable state rather
than silently downgrading to plain TLS.
"""
from __future__ import annotations

import os
from pathlib import Path


class TLSConfigurationError(RuntimeError):
    """Raised when mTLS is configured unsafely or its material is unreadable."""


def mtls_client_kwargs(prefix: str) -> dict:
    """
    Build httpx cert/verify kwargs for the given provider prefix.

    Returns {} when mTLS is not configured for this provider. Raises
    TLSConfigurationError on partial configuration or unreadable files.
    """
    cert_path = os.getenv(f"{prefix}_MTLS_CERT_PATH", "").strip()
    key_path = os.getenv(f"{prefix}_MTLS_KEY_PATH", "").strip()
    ca_path = os.getenv(f"{prefix}_MTLS_CA_PATH", "").strip()

    if not any((cert_path, key_path, ca_path)):
        return {}

    if bool(cert_path) != bool(key_path):
        raise TLSConfigurationError(
            f"{prefix} mTLS requires both {prefix}_MTLS_CERT_PATH and {prefix}_MTLS_KEY_PATH"
        )

    kwargs: dict = {}
    if cert_path:
        for label, path in (("certificate", cert_path), ("private key", key_path)):
            p = Path(path)
            if not p.is_file():
                raise TLSConfigurationError(f"{prefix} mTLS {label} not found: {path}")
            try:
                p.read_bytes()
            except PermissionError as exc:
                raise TLSConfigurationError(f"{prefix} mTLS {label} unreadable: {path}") from exc
        _check_pair(prefix, cert_path, key_path)
        kwargs["cert"] = (cert_path, key_path)

    if ca_path:
        if not Path(ca_path).is_file():
            raise TLSConfigurationError(f"{prefix} mTLS CA bundle not found: {ca_path}")
        kwargs["verify"] = ca_path

    return kwargs


EXPIRY_WARNING_DAYS = int(os.getenv("MTLS_EXPIRY_WARNING_DAYS", "30"))
_checked: dict = {}


def _check_pair(prefix: str, cert_path: str, key_path: str) -> None:
    """The key must belong to the certificate, and the certificate must be in date.

    Checked once per (files, modification time): a mismatched or expired pair otherwise only
    shows up as a handshake failure at the provider, in the middle of a fraud action.
    """
    import logging
    import ssl
    from datetime import datetime, timezone

    stamp = (cert_path, key_path, os.path.getmtime(cert_path), os.path.getmtime(key_path))
    if _checked.get(prefix) == stamp:
        return
    try:
        ssl.create_default_context().load_cert_chain(cert_path, key_path)
    except (ssl.SSLError, ValueError) as exc:
        raise TLSConfigurationError(f"{prefix} mTLS private key does not match the certificate (or is encrypted): {exc}") from exc
    try:
        from cryptography import x509

        cert = x509.load_pem_x509_certificate(Path(cert_path).read_bytes())
        not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
    except Exception:  # cryptography missing or a non-PEM bundle: the handshake check above still ran
        not_after = None
    if not_after is not None:
        days = (not_after - datetime.now(timezone.utc)).days
        if days < 0:
            raise TLSConfigurationError(f"{prefix} mTLS certificate expired on {not_after.date()}")
        if days <= EXPIRY_WARNING_DAYS:
            logging.getLogger("sentinel.tls").warning("%s mTLS certificate expires in %d days (%s)", prefix, days,
                                                      not_after.date())
    if os.name == "posix" and os.stat(key_path).st_mode & 0o077:
        logging.getLogger("sentinel.tls").warning("%s mTLS private key %s is readable by group/others", prefix,
                                                  key_path)
    _checked[prefix] = stamp


def validate_mtls_at_startup(prefix: str) -> None:
    """Startup-time check used by config.validate_production_config."""
    mtls_client_kwargs(prefix)
