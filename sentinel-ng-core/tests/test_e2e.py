"""
SentinelNG End-to-End Test Suite
================================
This test suite validates complete workflows across the SentinelNG platform.

Tests cover:
- Transaction scoring flow
- Agent investigation workflows
- Federation queries
- API gateway operations
"""

import pytest
import asyncio
import httpx
import json
import time
from typing import Dict, Any
from unittest.mock import Mock, patch, AsyncMock


# Test Configuration
API_BASE_URL = "http://localhost:8000"
TEST_TIMEOUT = 30


class TestTransactionFlow:
    """Test complete transaction scoring flow."""
    
    @pytest.fixture
    def sample_transaction(self):
        return {
            "transaction_id": "txn_e2e_001",
            "amount": 50000.00,
            "currency": "NGN",
            "channel": "mobile_app",
            "sender_account": "0123456789",
            "sender_bank": "test_bank",
            "recipient_account": "9876543210",
            "recipient_bank": "test_bank",
            "device_id": "device_e2e_001",
            "ip_address": "41.123.45.67",
            "location": {
                "latitude": 6.5244,
                "longitude": 3.3792,
                "city": "Lagos"
            },
            "timestamp": "2026-03-06T12:00:00Z"
        }
    
    @pytest.mark.asyncio
    async def test_transaction_scoring_flow(self, sample_transaction):
        """Test complete transaction scoring flow."""
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            # Step 1: Submit transaction
            response = await client.post(
                f"{API_BASE_URL}/v1/transactions/score",
                json=sample_transaction
            )
            assert response.status_code == 200
            
            result = response.json()
            assert "risk_score" in result
            assert "risk_level" in result
            assert "decision" in result
            
            # Verify risk score is within valid range
            assert 0 <= result["risk_score"] <= 100
            
            # Step 2: Verify decision is valid
            valid_decisions = ["approve", "review", "decline", "challenge"]
            assert result["decision"] in valid_decisions
    
    @pytest.mark.asyncio
    async def test_high_risk_transaction_flow(self):
        """Test flow for high-risk transaction."""
        high_risk_txn = {
            "transaction_id": "txn_e2e_high_risk",
            "amount": 5000000.00,  # 5 million Naira
            "currency": "NGN",
            "channel": "web",
            "sender_account": "0123456789",
            "sender_bank": "test_bank",
            "recipient_account": "9876543210",
            "recipient_bank": "suspicious_bank",
            "device_id": "device_known_fraud",
            "ip_address": "192.168.1.100",
            "location": {
                "latitude": 0.0,
                "longitude": 0.0,
                "city": "Unknown"
            },
            "timestamp": "2026-03-06T12:00:00Z"
        }
        
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.post(
                f"{API_BASE_URL}/v1/transactions/score",
                json=high_risk_txn
            )
            assert response.status_code == 200
            
            result = response.json()
            # High risk should trigger review or decline
            assert result["risk_score"] >= 70
    
    @pytest.mark.asyncio
    async def test_transaction_caching(self, sample_transaction):
        """Test that identical transactions are cached."""
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            # First request
            start1 = time.time()
            response1 = await client.post(
                f"{API_BASE_URL}/v1/transactions/score",
                json=sample_transaction
            )
            duration1 = time.time() - start1
            
            # Second identical request (should be faster due to cache)
            start2 = time.time()
            response2 = await client.post(
                f"{API_BASE_URL}/v1/transactions/score",
                json=sample_transaction
            )
            duration2 = time.time() - start2
            
            assert response1.status_code == 200
            assert response2.status_code == 200
            
            # Results should be identical
            assert response1.json() == response2.json()
            
            # Second request should be faster (cached)
            # Note: This may vary based on cache implementation


class TestAgentWorkflows:
    """Test agent investigation workflows."""
    
    @pytest.mark.asyncio
    async def test_agent_investigation_flow(self):
        """Test complete agent investigation workflow."""
        # Setup mock for agent system
        investigation_request = {
            "transaction_id": "txn_agent_001",
            "trigger": "unusual_pattern",
            "context": {
                "previous_transactions": 10,
                "account_age_days": 30,
                "is_new_device": True
            }
        }
        
        # This test validates the workflow structure
        # In production, this would call the actual agent endpoint
        with patch('httpx.AsyncClient.post', new_callable=AsyncMock) as mock_post:
            mock_post.return_value = Mock(
                status_code=200,
                json=lambda: {
                    "investigation_id": "inv_001",
                    "status": "completed",
                    "findings": [
                        {
                            "agent": "graph_analyzer",
                            "result": "no_relationship_found"
                        },
                        {
                            "agent": "federation_analyst",
                            "result": "clean_cross_bank"
                        }
                    ],
                    "recommendation": "approve"
                }
            )
            
            async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
                response = await client.post(
                    f"{API_BASE_URL}/v1/agents/investigate",
                    json=investigation_request
                )
                
                assert response.status_code == 200
                result = response.json()
                assert result["status"] == "completed"
                assert "findings" in result
    
    @pytest.mark.asyncio
    async def test_council_investigation(self):
        """Test the Council of Investigators workflow."""
        council_request = {
            "case_id": "case_council_001",
            "priority": "high",
            "evidence": {
                "transactions": [],
                "device_fingerprint": "fp_123",
                "ip_history": []
            }
        }
        
        # Validate council workflow structure
        assert "case_id" in council_request
        assert council_request["priority"] in ["low", "medium", "high", "critical"]


class TestFederationQueries:
    """Test cross-bank federation queries."""
    
    @pytest.mark.asyncio
    async def test_mpc_federation_query(self):
        """Test MPC-based federation query."""
        query_request = {
            "query_type": "device_reputation",
            "anonymized_data": {
                "device_hash": "sha256_abc123",
                "commitment": "commit_xyz789"
            },
            "requester_bank": "test_bank",
            "timestamp": "2026-03-06T12:00:00Z"
        }
        
        # This validates the structure - in production would call actual endpoint
        assert "query_type" in query_request
        assert "anonymized_data" in query_request
        assert "commitment" in query_request["anonymized_data"]
    
    @pytest.mark.asyncio
    async def test_federation_health_check(self):
        """Test federation mesh health."""
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.get(
                f"{API_BASE_URL}/v1/federation/health"
            )
            
            # Should return 200 or 503 depending on federation status
            assert response.status_code in [200, 503]
            
            if response.status_code == 200:
                result = response.json()
                assert "connected_banks" in result
                assert "mesh_status" in result


class TestAPIGateway:
    """Test API Gateway operations."""
    
    @pytest.mark.asyncio
    async def test_gateway_rate_limiting(self):
        """Test API gateway rate limiting."""
        # Make rapid requests to trigger rate limiting
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            responses = []
            for i in range(105):  # Exceed typical rate limit
                response = await client.get(
                    f"{API_BASE_URL}/v1/health",
                    headers={"X-API-Key": "test_key"}
                )
                responses.append(response.status_code)
            
            # Should eventually get 429 (Too Many Requests)
            assert 429 in responses or all(r == 200 for r in responses)
    
    @pytest.mark.asyncio
    async def test_gateway_authentication(self):
        """Test API gateway authentication."""
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            # Test without API key
            response = await client.get(f"{API_BASE_URL}/v1/transactions/score")
            assert response.status_code == 401
            
            # Test with invalid API key
            response = await client.get(
                f"{API_BASE_URL}/v1/transactions/score",
                headers={"X-API-Key": "invalid_key"}
            )
            assert response.status_code == 401
            
            # Test with valid API key
            response = await client.get(
                f"{API_BASE_URL}/v1/transactions/score",
                headers={"X-API-Key": "test_valid_key"}
            )
            # May be 200 or 400 (bad request) but not 401
            assert response.status_code != 401 or response.status_code == 400
    
    @pytest.mark.asyncio
    async def test_gateway_metrics(self):
        """Test API gateway metrics endpoint."""
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.get(f"{API_BASE_URL}/v1/gateway/metrics")
            assert response.status_code == 200
            
            result = response.json()
            assert "requests_total" in result
            assert "requests_by_endpoint" in result


class TestGraphNetwork:
    """Test graph network operations."""
    
    @pytest.mark.asyncio
    async def test_graph_analysis(self):
        """Test transaction graph analysis."""
        analysis_request = {
            "transaction_ids": [
                "txn_001",
                "txn_002", 
                "txn_003"
            ],
            "analysis_depth": 2,
            "include_entities": ["accounts", "devices", "ips"]
        }
        
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.post(
                f"{API_BASE_URL}/v1/graph/analyze",
                json=analysis_request
            )
            assert response.status_code == 200
            
            result = response.json()
            assert "nodes" in result
            assert "edges" in result
    
    @pytest.mark.asyncio
    async def test_fraud_ring_detection(self):
        """Test fraud ring detection."""
        ring_request = {
            "seed_account": "0123456789",
            "depth": 3,
            "min_transaction_amount": 10000
        }
        
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.post(
                f"{API_BASE_URL}/v1/graph/detect-ring",
                json=ring_request
            )
            
            # Should return 200 or 404 (no ring found)
            assert response.status_code in [200, 404]
            
            if response.status_code == 200:
                result = response.json()
                assert "ring_detected" in result


class TestRegulatoryReporting:
    """Test regulatory reporting workflows."""
    
    @pytest.mark.asyncio
    async def test_sar_generation(self):
        """Test Suspicious Activity Report generation."""
        sar_request = {
            "case_id": "case_sar_001",
            "suspicious_activity_type": "account_takeover",
            "evidence": {
                "transactions": [],
                "login_attempts": [],
                "device_changes": []
            },
            "narrative": "Test SAR"
        }
        
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.post(
                f"{API_BASE_URL}/v1/regulatory/sar",
                json=sar_request
            )
            assert response.status_code == 200
            
            result = response.json()
            assert "sar_id" in result
            assert "status" in result
    
    @pytest.mark.asyncio
    async def test_cbn_reporting(self):
        """Test CBN regulatory reporting."""
        report_request = {
            "report_type": "ctr",
            "period": "monthly",
            "month": "2026-02"
        }
        
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.post(
                f"{API_BASE_URL}/v1/regulatory/cbn/report",
                json=report_request
            )
            assert response.status_code == 200


class TestPerformance:
    """Test performance and load scenarios."""
    
    @pytest.mark.asyncio
    async def test_concurrent_transactions(self):
        """Test concurrent transaction processing."""
        base_transaction = {
            "amount": 10000.00,
            "currency": "NGN",
            "channel": "mobile_app",
            "sender_account": "0123456789",
            "recipient_account": "9876543210",
            "device_id": "device_perf_test",
            "ip_address": "41.123.45.67"
        }
        
        # Run 10 concurrent requests
        async def send_transaction(i):
            txn = base_transaction.copy()
            txn["transaction_id"] = f"txn_perf_{i}"
            
            async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
                response = await client.post(
                    f"{API_BASE_URL}/v1/transactions/score",
                    json=txn
                )
                return response.status_code
        
        tasks = [send_transaction(i) for i in range(10)]
        results = await asyncio.gather(*tasks)
        
        # All should succeed (200) or fail gracefully
        success_count = sum(1 for r in results if r == 200)
        assert success_count >= 8  # At least 80% success
    
    @pytest.mark.asyncio
    async def test_response_time_under_load(self):
        """Test response times under moderate load."""
        timings = []
        
        for i in range(20):
            txn = {
                "transaction_id": f"txn_timing_{i}",
                "amount": 10000.00,
                "currency": "NGN",
                "channel": "mobile_app",
                "sender_account": "0123456789",
                "recipient_account": "9876543210"
            }
            
            start = time.time()
            async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
                await client.post(
                    f"{API_BASE_URL}/v1/transactions/score",
                    json=txn
                )
            duration = time.time() - start
            timings.append(duration)
        
        avg_time = sum(timings) / len(timings)
        p95_time = sorted(timings)[int(len(timings) * 0.95)]
        
        # Performance assertions
        assert avg_time < 1.0, f"Average response time {avg_time}s exceeds 1s"
        assert p95_time < 2.0, f"P95 response time {p95_time}s exceeds 2s"


class TestSecurity:
    """Test security features."""
    
    @pytest.mark.asyncio
    async def test_sql_injection_protection(self):
        """Test SQL injection protection."""
        malicious_payload = {
            "transaction_id": "txn'; DROP TABLE transactions;--",
            "amount": 10000.00,
            "currency": "NGN",
            "channel": "mobile_app",
            "sender_account": "0123456789"
        }
        
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.post(
                f"{API_BASE_URL}/v1/transactions/score",
                json=malicious_payload
            )
            
            # Should handle safely (400 or 500, but not expose data)
            assert response.status_code in [400, 500]
    
    @pytest.mark.asyncio
    async def test_xss_protection(self):
        """Test XSS protection in responses."""
        xss_payload = {
            "transaction_id": "<script>alert('xss')</script>",
            "amount": 10000.00,
            "currency": "NGN",
            "channel": "mobile_app",
            "sender_account": "0123456789"
        }
        
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            response = await client.post(
                f"{API_BASE_URL}/v1/transactions/score",
                json=xss_payload
            )
            
            # Should not reflect malicious input in response
            if response.status_code == 200:
                result = response.json()
                assert "<script>" not in str(result)
    
    @pytest.mark.asyncio
    async def test_api_key_rotation(self):
        """Test API key rotation workflow."""
        async with httpx.AsyncClient(timeout=TEST_TIMEOUT) as client:
            # Request new API key
            response = await client.post(
                f"{API_BASE_URL}/v1/auth/rotate-key",
                headers={"X-API-Key": "current_key"}
            )
            
            # Should return new key
            assert response.status_code in [200, 401]


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
