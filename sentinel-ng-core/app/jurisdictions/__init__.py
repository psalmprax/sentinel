"""
Jurisdiction registry.

Selects the active jurisdiction pack via SENTINEL_JURISDICTION (default "ng"
so existing deployments behave identically). The pack is resolved once at
import; tests can override it with use_pack().
"""
from __future__ import annotations

import logging
import os
import threading
from typing import Dict, Optional

from .base import JurisdictionPack

logger = logging.getLogger("sentinel.jurisdictions")

_lock = threading.Lock()
_pack: Optional[JurisdictionPack] = None


def available_packs() -> Dict[str, str]:
    """Codes and display names of every registered pack."""
    from . import nigeria
    return {"ng": "Nigeria"}


def _load_pack(code: str) -> JurisdictionPack:
    if code == "ng":
        from . import nigeria
        return nigeria.build_pack()
    raise ValueError(
        f"Unknown SENTINEL_JURISDICTION '{code}'. Available packs: "
        f"{sorted(available_packs())}. See docs/JURISDICTION_PACKS.md to add one."
    )


def get_jurisdiction() -> JurisdictionPack:
    """Return the active pack, loading it on first use."""
    global _pack
    if _pack is None:
        with _lock:
            if _pack is None:
                code = os.getenv("SENTINEL_JURISDICTION", "ng").strip().lower()
                _pack = _load_pack(code)
                logger.info("Active jurisdiction pack: %s (%s)", _pack.code, _pack.name)
    return _pack


def use_pack(pack: JurisdictionPack) -> None:
    """Force a specific pack (primarily for tests)."""
    global _pack
    with _lock:
        _pack = pack
