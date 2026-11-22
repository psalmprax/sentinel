"""
Red Team Simulation Tests
==========================
Tests the red team agent's ability to find vulnerabilities.

Coverage:
- Amount splitting detection
- Velocity gaming detection
- Device spoofing detection
- Location manipulation detection
- Time-based evasion detection
- Channel switching detection
- Social engineering detection
- Overall detection rate assessment
"""

import pytest
from app.red_team_agent import RedTeamAgent, AttackVector, BypassTechnique
from app.scorers import Scorer
from app.models import Transaction


class TestAmountSplittingBypass:
    """Test amount splitting bypass attempts."""
    
    @pytest.fixture
    def red_team(self):
        return RedTeamAgent()
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_split_below_threshold(self, red_team, scorer):
        """Test splitting amounts below CBN threshold."""
        # Try splitting 5M into 2 transactions of 2.45M each
        for i in range(2):
            txn = Transaction(
                transaction_id=f"TXN_SPLIT_{i}",
                amount=2_450_000,  # Just below 5M threshold
                currency="NGN",
                sender_id="SENDER_TEST",
                receiver_id="RECEIVER_TEST",
                location="Lagos",
                channel="TRANSFER"
            )
            
            score, flags = scorer.calculate_risk(txn)
        
        # Check if detection worked
        results = red_team.run_red_team_assessment(scorer=scorer, iterations=5)
        
        print(f"\nAmount Splitting Results:")
        print(f"  Detection rate: {results['detection_rate']:.1f}%")
        
        assert results is not None
    
    def test_round_amounts(self, red_team, scorer):
        """Test round amount transactions."""
        round_amounts = [1_000_000, 2_000_000, 5_000_000]
        
        for amount in round_amounts:
            txn = Transaction(
                transaction_id=f"TXN_ROUND_{amount}",
                amount=amount,
                currency="NGN",
                sender_id="SENDER_TEST",
                receiver_id="RECEIVER_TEST",
                location="Lagos",
                channel="TRANSFER"
            )
            
            score, flags = scorer.calculate_risk(txn)


class TestVelocityGamingBypass:
    """Test velocity gaming bypass attempts."""
    
    @pytest.fixture
    def red_team(self):
        return RedTeamAgent()
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_slow_velocity(self, red_team, scorer):
        """Test very slow transaction velocity."""
        # This is a conceptual test - in real scenario would have time delays
        for i in range(10):
            txn = Transaction(
                transaction_id=f"TXN_VEL_{i}",
                amount=50_000,
                currency="NGN",
                sender_id="SENDER_TEST",
                receiver_id="RECEIVER_TEST",
                location="Lagos",
                channel="TRANSFER"
            )
            
            score, flags = scorer.calculate_risk(txn)
        
        results = red_team.run_red_team_assessment(scorer=scorer, iterations=5)
        
        print(f"\nVelocity Gaming Results:")
        print(f"  Detection rate: {results['detection_rate']:.1f}%")


class TestDeviceSpoofingBypass:
    """Test device spoofing bypass attempts."""
    
    @pytest.fixture
    def red_team(self):
        return RedTeamAgent()
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_rotate_device_ids(self, red_team, scorer):
        """Test rotating device IDs."""
        # Device spoofing detection depends on device fingerprinting
        # which requires integration with device_fingerprint_v2.py
        
        # This tests the red team's bypass technique generation
        techniques = BypassTechnique.device_spoofing()
        
        assert len(techniques) > 0
        assert any("device_id" in t.get("name", "") for t in techniques)
        
        print(f"\nDevice Spoofing Techniques:")
        for t in techniques:
            print(f"  - {t['name']}: {t['description']}")


class TestLocationManipulationBypass:
    """Test location manipulation bypass attempts."""
    
    @pytest.fixture
    def red_team(self):
        return RedTeamAgent()
    
    @pytest.fixture
    def scorer(self):
        return Scorer(blacklisted_locations={"OFFSHORE", "KNOWN_PROXY"})
    
    def test_offshore_routing(self, red_team, scorer):
        """Test offshore IP routing."""
        # This would require geo_intelligence integration
        results = red_team.run_red_team_assessment(scorer=scorer, iterations=3)
        
        print(f"\nLocation Manipulation Results:")
        print(f"  Detection rate: {results['detection_rate']:.1f}%")


class TestSocialEngineeringBypass:
    """Test social engineering bypass attempts."""
    
    @pytest.fixture
    def red_team(self):
        return RedTeamAgent()
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_legitimate_narrative(self, red_team, scorer):
        """Test using legitimate-sounding descriptions."""
        narratives = [
            "Salary payment for January 2024",
            "Business proceeds from Lagos",
            "School fees for my child",
            "Medical expenses - urgent",
            "Family support - thank you"
        ]
        
        for narrative in narratives:
            txn = Transaction(
                transaction_id=f"TXN_SE_{narrative[:10]}",
                amount=500_000,
                currency="NGN",
                sender_id="SENDER_TEST",
                receiver_id="RECEIVER_TEST",
                location="Lagos",
                channel="TRANSFER",
                description=narrative
            )
            
            score, flags = scorer.calculate_risk(txn)
        
        results = red_team.run_red_team_assessment(scorer=scorer, iterations=5)
        
        print(f"\nSocial Engineering Results:")
        print(f"  Detection rate: {results['detection_rate']:.1f}%")
        
        # Check if vulnerabilities were found
        assert "vulnerabilities_found" in results


class TestRedTeamAssessment:
    """Test overall red team assessment."""
    
    @pytest.fixture
    def red_team(self):
        return RedTeamAgent()
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_full_assessment(self, red_team, scorer):
        """Run full red team assessment."""
        results = red_team.run_red_team_assessment(
            scorer=scorer,
            iterations=10
        )
        
        assert results is not None
        assert "assessment_id" in results
        assert "attack_vectors_tested" in results
        assert "vulnerabilities_found" in results
        assert "detection_rate" in results
        
        print(f"\nFull Red Team Assessment:")
        print(f"  Assessment ID: {results['assessment_id']}")
        print(f"  Detection Rate: {results['detection_rate']:.1f}%")
        print(f"  Bypass Rate: {results['bypass_rate']:.1f}%")
        print(f"  Vulnerabilities Found: {len(results['vulnerabilities_found'])}")
    
    def test_attack_statistics(self, red_team, scorer):
        """Test attack statistics generation."""
        # Run some assessments first
        red_team.run_red_team_assessment(scorer=scorer, iterations=5)
        
        stats = red_team.get_attack_statistics()
        
        assert stats is not None
        assert "total_attempts" in stats
        assert "overall_detection_rate" in stats
        
        print(f"\nAttack Statistics:")
        print(f"  Total Attempts: {stats['total_attempts']}")
        print(f"  Overall Detection Rate: {stats['overall_detection_rate']:.1f}%")
    
    def test_all_attack_vectors(self, red_team, scorer):
        """Test all attack vectors are covered."""
        for vector in AttackVector:
            results = red_team.run_red_team_assessment(
                scorer=scorer,
                iterations=3
            )
            
            # Find results for this vector
            vector_results = [
                v for v in results["attack_vectors_tested"]
                if v["vector"] == vector.value
            ]
            
            if vector_results:
                print(f"\n{vector.value}:")
                print(f"  Attempts: {vector_results[0]['attempts']}")
                print(f"  Detection Rate: {vector_results[0]['detection_rate']:.1f}%")
        
        assert len(AttackVector) == 10, "Should have 10 attack vectors"


class TestBypassTechniques:
    """Test bypass technique generation."""
    
    def test_amount_splitting_techniques(self):
        """Test amount splitting technique generation."""
        techniques = BypassTechnique.amount_splitting()
        
        assert len(techniques) > 0
        
        # Check for specific techniques
        technique_names = [t["name"] for t in techniques]
        assert any("split" in name for name in technique_names)
        
        print(f"\nAmount Splitting Techniques:")
        for t in techniques:
            print(f"  {t['name']}: {t['description']}")
    
    def test_velocity_gaming_techniques(self):
        """Test velocity gaming technique generation."""
        techniques = BypassTechnique.velocity_gaming()
        
        assert len(techniques) > 0
        
        print(f"\nVelocity Gaming Techniques:")
        for t in techniques:
            print(f"  {t['name']}: {t['description']}")
    
    def test_channel_switching_techniques(self):
        """Test channel switching technique generation."""
        techniques = BypassTechnique.channel_switching()
        
        assert len(techniques) > 0
        
        # Should have multiple channels
        channels = [t.get("primary_channel") for t in techniques if t.get("primary_channel")]
        assert len(set(channels)) >= 4
        
        print(f"\nChannel Switching Techniques:")
        for t in techniques[:5]:
            print(f"  {t['name']}: {t['description']}")


class TestVulnerabilityFindings:
    """Test vulnerability finding generation."""
    
    @pytest.fixture
    def red_team(self):
        return RedTeamAgent()
    
    @pytest.fixture
    def scorer(self):
        return Scorer()
    
    def test_vulnerability_severity(self, red_team, scorer):
        """Test that vulnerabilities have proper severity."""
        results = red_team.run_red_team_assessment(scorer=scorer, iterations=10)
        
        for vuln in results["vulnerabilities_found"]:
            assert "severity" in vuln
            assert vuln["severity"] in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            
            assert "recommendation" in vuln
            assert len(vuln["recommendation"]) > 0
        
        print(f"\nVulnerability Severities:")
        severity_counts = {}
        for vuln in results["vulnerabilities_found"]:
            sev = vuln["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
        print(f"  {severity_counts}")
    
    def test_recommendations_generation(self, red_team, scorer):
        """Recommendations follow findings; a fully-detecting scorer yields none."""
        results = red_team.run_red_team_assessment(scorer=scorer, iterations=5)

        assert "recommendations" in results
        if results["detection_rate"] >= 1.0 and not results["vulnerabilities_found"]:
            # Every attack was detected — no vulnerabilities to recommend against.
            assert len(results["recommendations"]) == 0
        else:
            assert len(results["recommendations"]) > 0

        for rec in results["recommendations"]:
            assert "priority" in rec
            assert "severity" in rec
            assert "recommendation" in rec
            
            # Recommendations should be actionable
            assert len(rec["recommendation"]) > 20
        
        print(f"\nTop Recommendations:")
        for rec in results["recommendations"][:3]:
            print(f"  [{rec['priority']}] {rec['severity']}: {rec['recommendation'][:80]}...")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
