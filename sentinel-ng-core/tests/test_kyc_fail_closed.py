"""
KYC runtime fail-closed knob tests.

Covers KYC_FAIL_CLOSED_RUNTIME hard/soft modes, throttled self-heal reload,
and the startup gate validating that the watchlist file actually parses.
"""
import json
import os

import pytest

from app.config import ConfigurationError, validate_production_config


@pytest.fixture()
def kyc_module(monkeypatch, tmp_path):
    """Reload-free access to the screening module with a controllable list file."""
    from app import kyc_screening
    watchlist = tmp_path / "watchlists.json"
    monkeypatch.setenv("KYC_WATCHLIST_PATH", str(watchlist))
    # Production semantics: failed loads yield EMPTY lists (no demo fallback),
    # which is the state these runtime-mode tests exercise.
    monkeypatch.setattr(kyc_screening, "_IS_PRODUCTION", True)
    # Reset module state so tests don't inherit each other's lists.
    monkeypatch.setattr(kyc_screening, "WATCHLISTS", {}, raising=False)
    monkeypatch.setattr(kyc_screening, "_last_reload_attempt", None, raising=False)
    return kyc_screening, watchlist


class TestRuntimeFailClosed:
    def test_hard_mode_raises_when_lists_empty(self, kyc_module, monkeypatch):
        mod, _ = kyc_module
        monkeypatch.setattr(mod, "KYC_FAIL_CLOSED_RUNTIME", True)
        with pytest.raises(RuntimeError, match="fail-closed runtime mode"):
            mod.kyc_service.screen_transaction("S1", "R1")

    def test_soft_mode_returns_flagged_unavailable(self, kyc_module, monkeypatch):
        mod, _ = kyc_module
        monkeypatch.setattr(mod, "KYC_FAIL_CLOSED_RUNTIME", False)
        result = mod.kyc_service.screen_transaction("S1", "R1")
        assert result.available is False
        assert "KYC_SCREENING_UNAVAILABLE" in result.flags
        assert result.risk_boost == 0

    def test_soft_mode_self_heals_after_file_repair(self, kyc_module, monkeypatch):
        """File appears after a failed start; soft mode recovers without restart."""
        mod, watchlist = kyc_module
        monkeypatch.setattr(mod, "KYC_FAIL_CLOSED_RUNTIME", False)

        # Lists empty (failed load), then operator writes a valid file.
        watchlist.write_text(json.dumps({"sanctions": ["BAD-ACC-1"]}))
        result = mod.kyc_service.screen_transaction("PLAIN", "BAD-ACC-1")

        assert result.available is True
        assert "SANCTIONS_HIT" in result.flags
        assert mod.WATCHLISTS["sanctions"] == {"BAD-ACC-1"}

    def test_reload_is_throttled(self, kyc_module, monkeypatch):
        mod, watchlist = kyc_module
        calls = {"n": 0}

        def counting_load():
            calls["n"] += 1
            return {}, "still broken"

        monkeypatch.setattr(mod, "_load_watchlists", counting_load)
        monkeypatch.setattr(mod, "_RELOAD_INTERVAL_SECONDS", 3600)

        for _ in range(5):
            mod.kyc_service.screen_transaction("S", "R")
        assert calls["n"] == 1  # one attempt per interval window


class TestStartupGateParsesFile:
    def production_env(self, monkeypatch, tmp_path, file_content=None):
        watchlist = tmp_path / "watchlists.json"
        if file_content is not None:
            watchlist.write_text(file_content)
        monkeypatch.setenv("ENV", "production")
        monkeypatch.setenv("SENTINEL_EXPERIMENTAL", "false")
        monkeypatch.setenv("ATTACHMENT_DIR", "/var/lib/sentinel/attachments")
        monkeypatch.setenv("MODEL_DIR", "/var/lib/sentinel/models")
        monkeypatch.setenv("SENTINEL_API_KEY", "prod-test-master-key-0123456789abcdef")
        monkeypatch.setenv("JWT_SECRET", "x" * 32)
        monkeypatch.setenv("DATABASE_URL", "postgresql://user:pass@db:5432/sentinel?sslmode=verify-full")
        monkeypatch.setenv("NATS_URL", "tls://nats:4222")
        monkeypatch.setenv("NATS_USER", "core")
        monkeypatch.setenv("NATS_PASSWORD", "n" * 32)
        monkeypatch.setenv("REDIS_URL", "rediss://:pass@redis:6379/0")
        monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://bank.example")
        monkeypatch.setenv("SENTINEL_LLM_PROVIDER", "none")
        monkeypatch.setenv("ONBOARDING_HASH_KEY", "o" * 32)
        monkeypatch.setenv("ENTITY_LINK_PEPPER", "e" * 32)
        monkeypatch.setenv("MODEL_SIGNING_KEY", "m" * 32)
        if file_content is None:
            monkeypatch.delenv("KYC_WATCHLIST_PATH", raising=False)
        else:
            monkeypatch.setenv("KYC_WATCHLIST_PATH", str(watchlist))
        return watchlist

    def test_missing_file_rejected_at_startup(self, monkeypatch, tmp_path):
        self.production_env(monkeypatch, tmp_path, file_content='{"sanctions": ["A"]}')
        monkeypatch.delenv("KYC_WATCHLIST_PATH", raising=False)
        with pytest.raises(ConfigurationError, match="must point to"):
            validate_production_config()

    def test_invalid_json_rejected_at_startup(self, monkeypatch, tmp_path):
        self.production_env(monkeypatch, tmp_path, file_content="{not json")
        with pytest.raises(ConfigurationError, match="cannot be loaded"):
            validate_production_config()

    def test_all_empty_sections_rejected_at_startup(self, monkeypatch, tmp_path):
        self.production_env(monkeypatch, tmp_path, file_content='{"pep": [], "sanctions": [], "known_fraud": []}')
        with pytest.raises(ConfigurationError, match="file is empty"):
            validate_production_config()

    def test_valid_file_passes_gate(self, monkeypatch, tmp_path):
        self.production_env(monkeypatch, tmp_path, file_content='{"sanctions": ["A-1"], "pep": ["P-1"]}')
        validate_production_config()  # must not raise
