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
    return {code: name for code, (name, _) in _REGISTRY.items()}


def _nigeria():
    from . import nigeria
    return nigeria.build_pack()


def _global(builder: str):
    def build():
        from . import global_packs
        return getattr(global_packs, builder)()
    return build


_REGISTRY = {
    "ng": ("Nigeria", _nigeria),
    "eu": ("European Union (SEPA)", _global("build_eu")),
    "uk": ("United Kingdom", _global("build_uk")),
    "us": ("United States", _global("build_us")),
    "in": ("India", _global("build_in")),
    "br": ("Brazil", _global("build_br")),
    "ke": ("Kenya", _global("build_ke")),
    "gh": ("Ghana", _global("build_gh")),
    "za": ("South Africa", _global("build_za")),
    "uemoa": ("UEMOA (Francophone West Africa)", _global("build_uemoa")),
    "intl": ("International (configurable)", _global("build_intl")),
}


def _load_pack(code: str) -> JurisdictionPack:
    if code in _REGISTRY:
        return _REGISTRY[code][1]()
    raise ValueError(
        f"Unknown SENTINEL_JURISDICTION '{code}'. Available packs: "
        f"{sorted(available_packs())}. See docs/JURISDICTION_PACKS.md to add one."
    )


def load_pack(code: str) -> JurisdictionPack:
    """Build a pack by code without activating it (reports and tests)."""
    return _load_pack(code.strip().lower())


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
