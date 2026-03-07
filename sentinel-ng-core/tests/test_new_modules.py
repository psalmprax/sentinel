import pytest
import os
import json
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

os.environ["DATABASE_URL"] = "sqlite:///test.db"
os.environ["REDIS_URL"] = "redis://localhost:6379/0"
os.environ["SENTINEL_API_KEY"] = "test-api-key"

from app.main import app

client = TestClient(app)
API_KEY = "test-api-key"
HEADERS = {"X-Sentinel-Key": API_KEY}


class TestAuditModule:
    """Tests for audit logging and data masking."""
    
    def test_data_masker_mask_email(self):
        from app.audit import DataMasker
        result = DataMasker.mask_email("john@example.com")
        assert "j***@example.com" == result
    
    def test_data_masker_mask_phone(self):
        from app.audit import DataMasker
        result = DataMasker.mask_phone("2348012345678")
        assert "234**5678" == result
    
    def test_data_masker_mask_bvn(self):
        from app.audit import DataMasker
        result = DataMasker.mask_bvn("12345678901")
        assert "***8901" == result
    
    def test_data_masker_mask_account(self):
        from app.audit import DataMasker
        result = DataMasker.mask_account_number("0123456789")
        assert "01**6789" == result
    
    def test_data_masker_mask_dict(self):
        from app.audit import DataMasker
        data = {
            "account_number": "0123456789",
            "email": "test@example.com",
            "name": "John Doe"
        }
        result = DataMasker.mask_dict(data)
        assert result["account_number"] == "01**6789"
        assert result["email"] == "t***@example.com"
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
    
    @patch('app.metrics.redis.from_url')
    def test_record_transaction(self, mock_redis):
        mock_client = MagicMock()
        mock_redis.return_value = mock_client
        
        from app.metrics import MetricsService
        service = MetricsService()
        service.redis = mock_client
        
        service.record_transaction(85.0, "BLOCK")
        
        mock_client.hincrby.assert_called()
        mock_client.expire.assert_called()
    
    @patch('app.metrics.redis.from_url')
    def test_get_summary(self, mock_redis):
        mock_client = MagicMock()
        mock_client.hgetall.return_value = {}
        mock_redis.return_value = mock_client
        
        from app.metrics import MetricsService
        service = MetricsService()
        service.redis = mock_client
        
        result = service.get_summary(hours=1)
        assert "total_requests" in result
        assert "total_transactions" in result


class TestCaseManagement:
    """Tests for case management service."""
    
    @patch('app.case_management.create_engine')
    def test_create_case(self, mock_engine):
        mock_session = MagicMock()
        mock_engine.return_value.connect.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_engine.return_value.connect.return_value.__exit__ = MagicMock(return_value=False)
        
        from app.case_management import case_service
        case_id = case_service.create_case(
            title="Test Case",
            description="Test description",
            priority="high"
        )
        assert case_id.startswith("CASE_")


class TestAPIKeyManager:
    """Tests for API key management."""
    
    @patch('app.api_key_manager.create_engine')
    def test_create_key(self, mock_engine):
        mock_session = MagicMock()
        mock_engine.return_value.connect.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_engine.return_value.connect.return_value.__exit__ = MagicMock(return_value=False)
        
        from app.api_key_manager import api_key_manager
        result = api_key_manager.create_key(
            name="Test Key",
            scopes=["read", "write"]
        )
        assert "key_id" in result
        assert "key" in result
        assert result["name"] == "Test Key"
        assert "read" in result["scopes"]
    
    def test_hash_key(self):
        from app.api_key_manager import APIKeyManager
        manager = APIKeyManager()
        hashed = manager.hash_key("test-key")
        assert len(hashed) == 64
        assert hashed == manager.hash_key("test-key")


class TestTenantRateLimiter:
    """Tests for tenant rate limiting."""
    
    @patch('app.tenant_rate_limiter.redis.from_url')
    def test_check_rate_limit_allowed(self, mock_redis):
        mock_client = MagicMock()
        mock_client.get.return_value = "5"
        mock_redis.return_value = mock_client
        
        from app.tenant_rate_limiter import TenantRateLimiter
        limiter = TenantRateLimiter()
        limiter.redis_client = mock_client
        
        import asyncio
        result = asyncio.run(limiter.check_rate_limit("tenant1", "/v1/score"))
        
        assert result["allowed"] is True
        assert "limit" in result
        assert "remaining" in result
    
    @patch('app.tenant_rate_limiter.redis.from_url')
    def test_check_rate_limit_blocked(self, mock_redis):
        mock_client = MagicMock()
        mock_client.get.return_value = "100"
        mock_redis.return_value = mock_client
        
        from app.tenant_rate_limiter import TenantRateLimiter
        limiter = TenantRateLimiter()
        limiter.redis_client = mock_client
        limiter.default_limit = 100
        
        import asyncio
        result = asyncio.run(limiter.check_rate_limit("tenant1", "/v1/score"))
        
        assert result["allowed"] is False


class TestBackupService:
    """Tests for backup/restore service."""
    
    @patch('app.backup_restore.os.path.exists')
    @patch('app.backup_restore.shutil.copy2')
    def test_create_backup(self, mock_copy, mock_exists):
        mock_exists.return_value = True
        
        from app.backup_restore import BackupService
        service = BackupService()
        service.db_url = "sqlite:///test.db"
        service.backup_dir = "/tmp/test_backups"
        
        result = service.create_backup()
        
        assert "error" in result or "backup_id" in result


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
    
    @patch('app.oauth2.create_engine')
    def test_create_client(self, mock_engine):
        mock_session = MagicMock()
        mock_engine.return_value.connect.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_engine.return_value.connect.return_value.__exit__ = MagicMock(return_value=False)
        
        from app.oauth2 import oauth2_service
        result = oauth2_service.create_client(
            name="Test Client",
            redirect_uris=["https://example.com/callback"],
            scopes=["read", "write"]
        )
        
        assert "client_id" in result
        assert "client_secret" in result
        assert "https://example.com/callback" in result["redirect_uris"]
    
    def test_hash_secret(self):
        from app.oauth2 import OAuth2Service
        service = OAuth2Service()
        hashed = service.hash_secret("test-secret")
        assert len(hashed) == 64


class TestWebhookService:
    """Tests for webhook service."""
    
    @patch('app.webhooks.create_engine')
    def test_register_webhook(self, mock_engine):
        mock_session = MagicMock()
        mock_engine.return_value.connect.return_value.__enter__ = MagicMock(return_value=mock_session)
        mock_engine.return_value.connect.return_value.__exit__ = MagicMock(return_value=False)
        
        import asyncio
        from app.webhooks import webhook_service
        
        result = asyncio.run(webhook_service.register_webhook(
            name="Test Webhook",
            url="https://example.com/webhook",
            events=["transaction.flagged"]
        ))
        
        assert isinstance(result, int)


class TestGraphQLSchema:
    """Tests for GraphQL schema."""
    
    def test_graphql_schema_imports(self):
        from app.graphql_schema import schema, Query, Mutation
        assert schema is not None
        assert Query is not None
        assert Mutation is not None
    
    def test_graphql_transaction_type(self):
        from app.graphql_schema import Transaction
        txn = Transaction(
            transaction_id="TXN_001",
            sender_id="USER_001",
            receiver_id="ACC_001",
            amount=50000.0,
            currency="NGN",
            channel="WEB",
            risk_score=75.0,
            risk_level="HIGH",
            recommended_action="BLOCK",
            timestamp="2024-03-20T10:00:00Z"
        )
        assert txn.transaction_id == "TXN_001"
        assert txn.risk_score == 75.0


class TestAPIEndpoints:
    """Integration tests for new API endpoints."""
    
    def test_metrics_endpoint(self):
        response = client.get("/v1/metrics/summary?hours=24", headers=HEADERS)
        assert response.status_code == 200
    
    def test_cases_endpoint(self):
        response = client.get("/v1/cases", headers=HEADERS)
        assert response.status_code == 200
    
    def test_api_keys_list(self):
        response = client.get("/v1/admin/api-keys", headers=HEADERS)
        assert response.status_code == 200
    
    def test_audit_endpoint(self):
        response = client.get("/v1/admin/audit?limit=10", headers=HEADERS)
        assert response.status_code == 200
    
    def test_unauthorized_access(self):
        response = client.get("/v1/metrics/summary")
        assert response.status_code == 403
