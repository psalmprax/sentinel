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
        kwargs["cert"] = (cert_path, key_path)

    if ca_path:
        if not Path(ca_path).is_file():
            raise TLSConfigurationError(f"{prefix} mTLS CA bundle not found: {ca_path}")
        kwargs["verify"] = ca_path

    return kwargs


def validate_mtls_at_startup(prefix: str) -> None:
    """Startup-time check used by config.validate_production_config."""
    mtls_client_kwargs(prefix)
