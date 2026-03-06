"""
Integration Tests for Council of Investigators
==============================================
Tests the multi-agent investigation system.

Coverage:
- Basic investigation flow
- Graph analysis integration
- Federation query integration
- Full autonomous investigation
- Error handling and fallbacks
"""

import pytest
import asyncio
from unittest.mock import Mock, patch, AsyncMock


class TestCouncilOfInvestigators:
    """Test the InvestigatorCouncil class."""
    
    @pytest.fixture
    def council(self):
        """Create council instance."""
        from app.council_of_investigators import InvestigatorCouncil
        return InvestigatorCouncil()
    
    @pytest.mark.asyncio
    async def test_investigate_returns_result(self, council):
        """Basic investigation should return a result."""
        result = await council.investigate(
            transaction_id="TXN_TEST_001",
            risk_score=65.0,
            flags=["HIGH_VALUE", "MULE_ACCOUNT_LINK"]
        )
        
        assert result is not None
        assert isinstance(result, str)
        # Should contain investigation narrative
        assert "INVESTIGATION" in result.upper() or "Sentinel" in result
    
    @pytest.mark.asyncio
    async def test_investigate_low_risk(self, council):
        """Low risk transactions should still process."""
        result = await council.investigate(
            transaction_id="TXN_TEST_002",
            risk_score=15.0,
            flags=[]
        )
        
        assert result is not None
    
    @pytest.mark.asyncio
    async def test_investigate_high_risk(self, council):
        """High risk transactions should trigger full investigation."""
        result = await council.investigate(
            transaction_id="TXN_TEST_003",
            risk_score=85.0,
            flags=["KNOWN_MULE", "CIRCULAR_FLOW", "HIGH_VALUE"]
        )
        
        assert result is not None
        # High risk should trigger FREEZE recommendation
        assert "FREEZE" in result.upper() or "CRITICAL" in result.upper()


class TestProactiveGraphAnalysis:
    """Test proactive graph analysis."""
    
    @pytest.fixture
    def council(self):
        from app.council_of_investigators import InvestigatorCouncil
        return InvestigatorCouncil()
    
    @pytest.mark.asyncio
    async def test_proactive_graph_analysis(self, council):
        """Test graph analysis returns results."""
        result = await council.proactive_graph_analysis(
            account_id="ACC_TEST_001",
            depth=2
        )
        
        assert result is not None
        assert "status" in result
        # Should succeed or have proper fallback
        assert result["status"] in ["SUCCESS", "FAILED"]
    
    @pytest.mark.asyncio
    async def test_proactive_graph_analysis_different_depths(self, council):
        """Test graph analysis with different depths."""
        for depth in [1, 2, 3, 5]:
            result = await council.proactive_graph_analysis(
                account_id="ACC_TEST_001",
                depth=depth
            )
            assert "status" in result


class TestFederationQueries:
    """Test MPC federation queries."""
    
    @pytest.fixture
    def council(self):
        from app.council_of_investigators import InvestigatorCouncil
        return InvestigatorCouncil()
    
    @pytest.mark.asyncio
    async def test_query_federation(self, council):
        """Test federation query returns results."""
        result = await council.query_federation(
            account_id="ACC_TEST_001"
        )
        
        assert result is not None
        assert "status" in result
    
    @pytest.mark.asyncio
    async def test_query_federation_different_types(self, council):
        """Test different federation query types."""
        query_types = ["fraudster_check", "mule_network_check", "risk_score_query"]
        
        for query_type in query_types:
            result = await council.query_federation(
                account_id="ACC_TEST_001",
                query_type=query_type
            )
            assert result is not None


class TestRedTeamAssessment:
    """Test red team vulnerability assessment."""
    
    @pytest.fixture
    def council(self):
        from app.council_of_investigators import InvestigatorCouncil
        return InvestigatorCouncil()
    
    @pytest.mark.asyncio
    async def test_red_team_assessment(self, council):
        """Test red team assessment runs."""
        result = await council.run_red_team_assessment(iterations=5)
        
        assert result is not None
        assert "status" in result
        assert result["status"] in ["SUCCESS", "FAILED"]
    
    @pytest.mark.asyncio
    async def test_red_team_different_iterations(self, council):
        """Test with different iteration counts."""
        for iterations in [1, 5, 10]:
            result = await council.run_red_team_assessment(iterations=iterations)
            assert result is not None


class TestFullAutonomousInvestigation:
    """Test full autonomous investigation workflow."""
    
    @pytest.fixture
    def council(self):
        from app.council_of_investigators import InvestigatorCouncil
        return InvestigatorCouncil()
    
    @pytest.mark.asyncio
    async def test_full_investigation(self, council):
        """Test complete investigation workflow."""
        result = await council.full_autonomous_investigation(
            transaction_id="TXN_FULL_001",
            account_id="ACC_FULL_001",
            risk_score=55.0,
            flags=["SUSPICIOUS_PATTERN"]
        )
        
        assert result is not None
        assert result["transaction_id"] == "TXN_FULL_001"
        assert result["account_id"] == "ACC_FULL_001"
        assert "graph_analysis" in result
        assert "federation_query" in result
        assert "final_verdict" in result
    
    @pytest.mark.asyncio
    async def test_full_investigation_different_risk_levels(self, council):
        """Test investigation at different risk levels."""
        risk_scores = [20, 40, 60, 80]
        
        for risk_score in risk_scores:
            result = await council.full_autonomous_investigation(
                transaction_id="TXN_RISK",
                account_id="ACC_RISK",
                risk_score=risk_score,
                flags=[]
            )
            
            assert result is not None
            assert "final_verdict" in result
            # Higher risk should generally mean stricter verdict
            if risk_score >= 80:
                assert result["final_verdict"] in ["IMMEDIATE_FREEZE", "HIGH_PRIORITY_REVIEW"]


class TestAgentTools:
    """Test individual agent tools."""
    
    def test_graph_agent_tool_initialization(self):
        """Test graph tool can be initialized."""
        from app.graph_agent_tool import graph_agent_tool
        
        assert graph_agent_tool is not None
        assert hasattr(graph_agent_tool, "_run")
    
    def test_mpc_federation_tool_initialization(self):
        """Test MPC tool can be initialized."""
        from app.mpc_federation import mpc_agent_tool
        
        assert mpc_agent_tool is not None
        assert hasattr(mpc_agent_tool, "_run")
    
    def test_red_team_tool_initialization(self):
        """Test red team tool can be initialized."""
        from app.red_team_agent import red_team_tool
        
        assert red_team_tool is not None
        assert hasattr(red_team_tool, "_run")


class TestErrorHandling:
    """Test error handling in the council."""
    
    @pytest.fixture
    def council(self):
        from app.council_of_investigators import InvestigatorCouncil
        return InvestigatorCouncil()
    
    @pytest.mark.asyncio
    async def test_empty_account_id(self, council):
        """Test handling of empty account ID."""
        result = await council.proactive_graph_analysis(
            account_id="",
            depth=1
        )
        
        # Should not crash, should return error status
        assert result is not None
        assert "status" in result
    
    @pytest.mark.asyncio
    async def test_extremely_large_depth(self, council):
        """Test handling of extreme depth values."""
        result = await council.proactive_graph_analysis(
            account_id="ACC_TEST",
            depth=100  # Very large
        )
        
        assert result is not None


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
