import pytest
import os
import json
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

os.environ.setdefault("DATABASE_URL", "sqlite:///test.db")
os.environ["REDIS_URL"] = "redis://localhost:6379/0"
os.environ["SENTINEL_API_KEY"] = "test-only-api-key"

from app.main import app

client = TestClient(app)
API_KEY = "test-only-api-key"
HEADERS = {"X-Sentinel-Key": API_KEY}


class TestAuditModule:
    """Tests for audit logging and data masking."""
    
    def test_data_masker_mask_email(self):
        from app.audit import DataMasker
        result = DataMasker.mask_email("john@example.com")
        assert "***" in result
        assert result.endswith("example.com")
    
    def test_data_masker_mask_phone(self):
        from app.audit import DataMasker
        result = DataMasker.mask_phone("2348012345678")
        assert "***" in result
    
    def test_data_masker_mask_bvn(self):
        from app.audit import DataMasker
        result = DataMasker.mask_bvn("12345678901")
        assert "***" in result
    
    def test_data_masker_mask_account(self):
        from app.audit import DataMasker
        result = DataMasker.mask_account_number("0123456789")
        assert "***" in result
    
    def test_data_masker_mask_dict(self):
        from app.audit import DataMasker
        data = {
            "account_number": "0123456789",
            "email": "test@example.com",
            "name": "John Doe"
        }
        result = DataMasker.mask_dict(data)
        assert "**" in result["account_number"]
        assert "***" in result["email"]
        assert result["name"] == "John Doe"


class TestIPAllowlist:
    """Tests for IP allowlist middleware."""
    
    def test_ip_allowlist_single_ip(self):
        from app.ip_allowlist import IPAllowlist
        allowlist = IPAllowlist()
        allowlist.allowlist = ["192.168.1.1"]
        assert allowlist.is_allowed("192.168.1.1") is True
        assert allowlist.is_allowed("192.168.1.2") is False
    
    def test_ip_allowlist_cidr(self):
        from app.ip_allowlist import IPAllowlist
        allowlist = IPAllowlist()
        allowlist.allowlist = ["192.168.1.0/24"]
        assert allowlist.is_allowed("192.168.1.50") is True
        assert allowlist.is_allowed("192.168.2.1") is False
    
    def test_ip_allowlist_denylist(self):
        from app.ip_allowlist import IPAllowlist
        allowlist = IPAllowlist()
        allowlist.denylist = ["10.0.0.1"]
        assert allowlist.is_allowed("10.0.0.1") is False
        assert allowlist.is_allowed("10.0.0.2") is True
    
    def test_ip_allowlist_empty(self):
        from app.ip_allowlist import IPAllowlist
        allowlist = IPAllowlist()
        allowlist.allowlist = []
        allowlist.denylist = []
        assert allowlist.is_allowed("192.168.1.1") is True


class TestMetricsService:
    """Tests for metrics service."""
    
    def test_record_transaction(self):
        from app.metrics import MetricsService
        service = MetricsService()
        service.redis = MagicMock()
        service.record_transaction(85.0, "BLOCK")
        service.redis.hincrby.assert_called()
    
    def test_get_summary(self):
        from app.metrics import MetricsService
        service = MetricsService()
        service.redis = MagicMock()
        service.redis.hgetall.return_value = {}
        result = service.get_summary(hours=1)
        assert "total_requests" in result
        assert "total_transactions" in result


class TestCaseManagement:
    """Tests for case management service."""
    
    def test_case_priority_enum(self):
        from app.case_management import CasePriority
        assert CasePriority.LOW.value == "low"
        assert CasePriority.MEDIUM.value == "medium"
        assert CasePriority.HIGH.value == "high"
        assert CasePriority.URGENT.value == "urgent"
    
    def test_case_status_enum(self):
        from app.case_management import CaseStatus
        assert CaseStatus.OPEN.value == "open"
        assert CaseStatus.IN_PROGRESS.value == "in_progress"
        assert CaseStatus.RESOLVED.value == "resolved"


class TestAPIKeyManager:
    """Tests for API key management."""
    
    def test_hash_key(self):
        from app.api_key_manager import APIKeyManager
        manager = APIKeyManager()
        hashed = manager.hash_key("test-key")
        assert len(hashed) == 64
        assert hashed == manager.hash_key("test-key")


class TestTenantRateLimiter:
    """Tests for tenant rate limiting."""
    
    def test_tenant_rate_limiter_init(self):
        from app.tenant_rate_limiter import TenantRateLimiter
        limiter = TenantRateLimiter()
        assert limiter.default_limit > 0
        assert limiter.default_window > 0


class TestBackupService:
    """Tests for backup/restore service."""
    
    def test_backup_service_init(self):
        from app.backup_restore import BackupService
        service = BackupService()
        assert service.backup_dir


class TestAlertRouting:
    """Tests for alert routing service."""
    
    def test_match_conditions(self):
        from app.alert_routing import AlertRoutingService
        service = AlertRoutingService()
        
        conditions = {"risk_score": {"min": 70}, "channel": "WEB"}
        alert = {"risk_score": 85, "channel": "WEB"}
        
        assert service._match_conditions(conditions, alert) is True
        
        alert_low = {"risk_score": 50, "channel": "WEB"}
        assert service._match_conditions(conditions, alert_low) is False


class TestOAuth2Service:
    """Tests for OAuth2 service."""
    
    def test_hash_secret(self):
        from app.oauth2 import OAuth2Service
        service = OAuth2Service()
        hashed = service.hash_secret("test-secret")
        assert len(hashed) == 64


class TestWebhookService:
    """Tests for webhook service."""
    
    def test_webhook_event_enum(self):
        from app.webhooks import WebhookEvent
        assert WebhookEvent.TRANSACTION_FLAGGED.value == "transaction.flagged"
        assert WebhookEvent.TRANSACTION_BLOCKED.value == "transaction.blocked"
        assert WebhookEvent.ACCOUNT_FROZEN.value == "account.frozen"


class TestAuditModuleEnums:
    """Tests for audit action enum."""
    
    def test_audit_action_enum(self):
        from app.audit import AuditAction
        assert AuditAction.LOGIN.value == "login"
        assert AuditAction.SCORE.value == "score"
        assert AuditAction.CREATE.value == "create"


class TestAPIEndpoints:
    """Integration tests for new API endpoints."""
    
    def test_root_endpoint(self):
        response = client.get("/")
        assert response.status_code == 200
    
    def test_health_endpoint(self):
        response = client.get("/v1/health")
        assert response.status_code == 200
    
    def test_unauthorized_access(self):
        response = client.get("/v1/metrics/summary")
        assert response.status_code in [401, 403]
    
    def test_api_key_required(self):
        response = client.get("/v1/cases")
        assert response.status_code in [401, 403]
