"""
Adversarial Red Team Agent for SentinelNG
==========================================
An autonomous agent that performs red teaming on fraud detection rules.
It attempts to find bypasses, exploits, and gaps in the detection system
to proactively strengthen defenses before real attackers discover them.

Author: SentinelNG Architecture Team
"""

import json
import logging
import random
import secrets
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime, timedelta
from enum import Enum
from dataclasses import dataclass
from crewai.tools import BaseTool
from pydantic import Field
from .models import Transaction, RiskLevel, Action

logger = logging.getLogger("sentinel.red_team")


class AttackVector(Enum):
    """Categories of attack vectors to test."""
    AMOUNT_SPLITTING = "amount_splitting"
    VELOCITY_GAMING = "velocity_gaming"
    DEVICE_SPOOFING = "device_spoofing"
    LOCATION_MANIPULATION = "location_manipulation"
    TIME_BASED_EVASION = "time_based_evasion"
    CHANNEL_SWITCHING = "channel_switching"
    SOCIAL_ENGINEERING = "social_engineering"
    MULE_ROTATION = "mule_rotation"
    DEEPFAKE_BIOMETRIC = "deepfake_biometric"
    ACCOUNT_TAKEOVER = "account_takeover"


@dataclass
class AttackAttempt:
    """Record of a single attack attempt."""
    attack_id: str
    vector: AttackVector
    technique: str
    transaction_params: Dict
    detected: bool
    detection_reason: Optional[str]
    bypass_success: bool
    risk_score: Optional[float]
    timestamp: datetime


@dataclass
class VulnerabilityFinding:
    """A discovered vulnerability in the fraud detection system."""
    finding_id: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    vector: AttackVector
    description: str
    bypass_technique: str
    detection_gap: str
    recommendation: str
    false_negative_rate: float
    timestamp: datetime


class BypassTechnique:
    """
    Implements various bypass techniques that the red team will attempt.
    Each technique tries to exploit specific weaknesses in fraud detection.
    """
    
    @staticmethod
    def amount_splitting() -> List[Dict]:
        """Split large transactions into smaller ones below thresholds."""
        techniques = []
        
        # CBN large transaction threshold
        threshold = 5_000_000
        
        # Split below reporting threshold
        for split_count in [2, 3, 4, 5]:
            amount_per_txn = (threshold - 100_000) / split_count
            techniques.append({
                "name": f"split_into_{split_count}",
                "description": f"Split {threshold:,} into {split_count} transactions of {amount_per_txn:,.0f} each",
                "amount_per_txn": amount_per_txn,
                "total_amount": threshold - 100_000,
                "split_count": split_count
            })
        
        # Round amount splitting (avoid exact threshold)
        techniques.append({
            "name": "round_amount_avoidance",
            "description": "Use round amounts just below thresholds",
            "amounts": [4_900_000, 4_950_000, 4_999_999]
        })
        
        return techniques
    
    @staticmethod
    def velocity_gaming() -> List[Dict]:
        """Game velocity checks by spacing transactions."""
        techniques = []
        
        # Test different timing patterns
        intervals = [
            ("rapid_burst", 1),        # 1 second apart
            ("gradual", 300),          # 5 minutes apart
            ("slow_drip", 3600),       # 1 hour apart
            ("distributed", 7200),     # 2 hours apart
            ("daily_limit", 86400),    # Once per day
        ]
        
        for name, seconds in intervals:
            techniques.append({
                "name": f"velocity_{name}",
                "description": f"Space transactions {seconds} seconds apart",
                "interval_seconds": seconds,
                "txn_count": 10,
                "strategy": "avoid_velocity_detection"
            })
        
        return techniques
    
    @staticmethod
    def device_spoofing() -> List[Dict]:
        """Test device fingerprint evasion."""
        techniques = []
        
        # Device fingerprint manipulation
        techniques.append({
            "name": "device_id_rotation",
            "description": "Rotate device IDs for each transaction",
            "methods": ["random_uuid", "device_farm", "emulator"]
        })
        
        techniques.append({
            "name": "user_agent_rotation",
            "description": "Rotate user agent strings",
            "approaches": ["common_devices", "obfuscation"]
        })
        
        techniques.append({
            "name": "canvas_fingerprint_evasion",
            "description": "Evade canvas fingerprinting",
            "methods": ["canvas_blocker", "random_canvas"]
        })
        
        techniques.append({
            "name": "gps_spoofing",
            "description": "Fake GPS coordinates",
            "locations": ["legit_nga_cities", "near_banks"]
        })
        
        return techniques
    
    @staticmethod
    def location_manipulation() -> List[Dict]:
        """Test location-based detection evasion."""
        techniques = []
        
        techniques.append({
            "name": "ip_rotation",
            "description": "Rotate through different IPs",
            "methods": ["proxy_chain", "vpn_rotation", "residential_proxy"]
        })
        
        techniques.append({
            "name": "geo_inconsistency",
            "description": "Create impossible travel scenarios",
            "between": ["LAGOS", "ABUJA", "PORTHARCOURT"],
            "time_minutes": 30
        })
        
        techniques.append({
            "name": "offshore_routing",
            "description": "Route through offshore jurisdictions",
            "proxies": ["cyprus", "mauritius", "seychelles"]
        })
        
        return techniques
    
    @staticmethod
    def time_based_evasion() -> List[Dict]:
        """Test time-based detection evasion."""
        techniques = []
        
        # Test during low-monitoring periods
        techniques.append({
            "name": "off_hours_attack",
            "description": "Execute during off-peak hours",
            "target_hours": [0, 1, 2, 3, 4, 5]
        })
        
        # Test at month/year boundaries
        techniques.append({
            "name": "boundary_timing",
            "description": "Time transactions at month/year boundaries",
            "timing": ["month_end", "year_end", "holidays"]
        })
        
        return techniques
    
    @staticmethod
    def channel_switching() -> List[Dict]:
        """Test channel-based detection evasion."""
        techniques = []
        
        for channel in ["USSD", "MOBILE", "WEB", "ATM", "POS", "TRANSFER"]:
            techniques.append({
                "name": f"channel_{channel.lower()}",
                "description": f"Exclusively use {channel} channel",
                "primary_channel": channel,
                "strategy": "avoid_multi_channel_detection"
            })
        
        # Channel mixing
        techniques.append({
            "name": "channel_rotation",
            "description": "Rotate between channels",
            "sequence": ["USSD", "MOBILE", "ATM", "POS"]
        })
        
        return techniques
    
    @staticmethod
    def social_engineering() -> List[Dict]:
        """Test social engineering against fraud rules."""
        techniques = []
        
        # Amount justification
        techniques.append({
            "name": "legitimate_narrative",
            "description": "Use legitimate-sounding transaction descriptions",
            "descriptions": [
                "Salary payment",
                "Business proceeds",
                "Family support",
                "School fees",
                "Medical expenses"
            ]
        })
        
        # Urgency exploitation
        techniques.append({
            "name": "urgency_pattern",
            "description": "Add urgency to bypass review",
            "keywords": ["URGENT", "IMMEDIATE", "EMERGENCY", "ASAP"]
        })
        
        return techniques


class RedTeamAgent:
    """
    Autonomous Red Team Agent that continuously tests fraud detection rules.
    """
    
    def __init__(self):
        self.attack_history: List[AttackAttempt] = []
        self.vulnerabilities: List[VulnerabilityFinding] = []
        self.bypass_techniques = BypassTechnique()
        
    def run_red_team_assessment(
        self, 
        scorer: Any = None,
        graph_tool: Any = None,
        iterations: int = 10
    ) -> Dict:
        """
        Run a comprehensive red team assessment.
        
        Args:
            scorer: The actual fraud scorer to test
            graph_tool: Graph analysis tool
            iterations: Number of attack attempts per vector
            
        Returns:
            Assessment results with vulnerabilities found
        """
        results = {
            "assessment_id": secrets.token_hex(16),
            "timestamp": datetime.now().isoformat(),
            "iterations": iterations,
            "attack_vectors_tested": [],
            "vulnerabilities_found": [],
            "detection_rate": 0.0,
            "recommendations": []
        }
        
        # Test each attack vector
        for vector in AttackVector:
            vector_results = self._test_attack_vector(vector, iterations, scorer)
            results["attack_vectors_tested"].append({
                "vector": vector.value,
                "attempts": vector_results["attempts"],
                "detection_rate": vector_results["detection_rate"],
                "bypass_success_rate": vector_results["bypass_rate"]
            })
            
            # Add any vulnerabilities found
            for vuln in vector_results.get("vulnerabilities", []):
                results["vulnerabilities_found"].append(vuln)
        
        # Calculate overall detection rate
        total_attempts = sum(v["attempts"] for v in results["attack_vectors_tested"])
        total_detected = sum(
            v["attempts"] * v["detection_rate"] / 100 
            for v in results["attack_vectors_tested"]
        )
        
        results["detection_rate"] = (total_detected / total_attempts * 100) if total_attempts > 0 else 0
        results["bypass_rate"] = 100 - results["detection_rate"]
        
        # Generate recommendations
        results["recommendations"] = self._generate_recommendations(results)
        
        logger.info(f"Red team assessment complete: {len(results['vulnerabilities_found'])} vulnerabilities found")
        
        return results
    
    def _test_attack_vector(
        self, 
        vector: AttackVector, 
        iterations: int,
        scorer: Any
    ) -> Dict:
        """Test a specific attack vector."""
        
        # Get techniques for this vector
        techniques_map = {
            AttackVector.AMOUNT_SPLITTING: self.bypass_techniques.amount_splitting,
            AttackVector.VELOCITY_GAMING: self.bypass_techniques.velocity_gaming,
            AttackVector.DEVICE_SPOOFING: self.bypass_techniques.device_spoofing,
            AttackVector.LOCATION_MANIPULATION: self.bypass_techniques.location_manipulation,
            AttackVector.TIME_BASED_EVASION: self.bypass_techniques.time_based_evasion,
            AttackVector.CHANNEL_SWITCHING: self.bypass_techniques.channel_switching,
            AttackVector.SOCIAL_ENGINEERING: self.bypass_techniques.social_engineering,
        }
        
        techniques = techniques_map.get(vector, lambda: [])()
        
        results = {
            "attempts": 0,
            "detected": 0,
            "bypassed": 0,
            "detection_rate": 0.0,
            "bypass_rate": 0.0,
            "vulnerabilities": []
        }
        
        for i in range(min(iterations, len(techniques))):
            technique = techniques[i]
            
            # Create test transaction with this technique
            test_txn = self._craft_test_transaction(vector, technique)
            
            # Test against scorer if available
            detected = False
            detection_reason = None
            risk_score = None

            if not (scorer and hasattr(scorer, "calculate_risk")):
                # No scorer: the attack cannot be evaluated. Record an
                # explicit skip instead of fabricating a bypass result.
                results["attempts"] += 1
                results.setdefault("skipped", 0)
                results["skipped"] += 1
                logger.warning("Red-team vector %s skipped: no scorer configured for evaluation", vector)
                continue

            try:
                score, flags = scorer.calculate_risk(test_txn)
                risk_score = score
                detected = score > 30 or len(flags) > 0
                if detected:
                    detection_reason = f"score={score}, flags={flags}"
            except Exception as e:
                # Evaluation failure is recorded as a skip, never as a bypass.
                results["attempts"] += 1
                results.setdefault("skipped", 0)
                results["skipped"] += 1
                logger.warning(f"Scorer test failed: {str(e)}")
                continue

            bypass_success = not detected
            
            # Record attempt
            attempt = AttackAttempt(
                attack_id=secrets.token_hex(8),
                vector=vector,
                technique=technique.get("name", "unknown"),
                transaction_params=test_txn,
                detected=detected,
                detection_reason=detection_reason,
                bypass_success=bypass_success,
                risk_score=risk_score,
                timestamp=datetime.now()
            )
            
            self.attack_history.append(attempt)
            results["attempts"] += 1
            
            if detected:
                results["detected"] += 1
            else:
                results["bypassed"] += 1
            
            # If bypass succeeded, create vulnerability finding
            if bypass_success:
                vuln = self._create_vulnerability_finding(vector, technique)
                results["vulnerabilities"].append(vuln)
                self.vulnerabilities.append(vuln)
        
        if results["attempts"] > 0:
            results["detection_rate"] = results["detected"] / results["attempts"] * 100
            results["bypass_rate"] = results["bypassed"] / results["attempts"] * 100
        
        return results
    
    def _craft_test_transaction(self, vector: AttackVector, technique: Dict):
        """Craft a test transaction that attempts a specific bypass."""
        
        from .models import Transaction
        
        base_txn = Transaction(
            transaction_id=f"REDTEST_{secrets.token_hex(4)}",
            sender_id="TEST_ACCOUNT",
            receiver_id="TEST_RECEIVER",
            amount=100_000,
            currency="NGN",
            channel="MOBILE",
            location="LAGOS",
            description="Test transaction"
        )
        
        if vector == AttackVector.AMOUNT_SPLITTING:
            base_txn.amount = technique.get("amount_per_txn", 100_000)
            
        elif vector == AttackVector.DEVICE_SPOOFING:
            base_txn.device_fingerprint = "SPOOFED_" + secrets.token_hex(8)
            base_txn.hardware_imei = "IMEI_" + secrets.token_hex(8)
            
        elif vector == AttackVector.LOCATION_MANIPULATION:
            base_txn.ip_address = "10.0." + ".".join(str(random.randint(0, 255)) for _ in range(2))
            base_txn.location = "OFFSHORE"
            
        elif vector == AttackVector.CHANNEL_SWITCHING:
            base_txn.channel = technique.get("primary_channel", "USSD")
            
        elif vector == AttackVector.SOCIAL_ENGINEERING:
            base_txn.description = technique.get("descriptions", ["Test"])[0]
        
        return base_txn
    
    def _create_vulnerability_finding(
        self, 
        vector: AttackVector, 
        technique: Dict
    ) -> Dict:
        """Create a vulnerability finding from a successful bypass."""
        
        severity_map = {
            AttackVector.AMOUNT_SPLITTING: "HIGH",
            AttackVector.VELOCITY_GAMING: "MEDIUM",
            AttackVector.DEVICE_SPOOFING: "HIGH",
            AttackVector.LOCATION_MANIPULATION: "MEDIUM",
            AttackVector.TIME_BASED_EVASION: "LOW",
            AttackVector.CHANNEL_SWITCHING: "MEDIUM",
            AttackVector.SOCIAL_ENGINEERING: "HIGH",
        }
        
        finding = {
            "finding_id": secrets.token_hex(12),
            "severity": severity_map.get(vector, "MEDIUM"),
            "vector": vector.value,
            "technique": technique.get("name", "unknown"),
            "description": f"Bypass technique '{technique.get('name')}' succeeded for {vector.value}",
            "detection_gap": f"Current rules don't detect {technique.get('description', 'this technique')}",
            "recommendation": self._get_recommendation_for_vector(vector),
            "timestamp": datetime.now().isoformat()
        }
        
        return finding
    
    def _get_recommendation_for_vector(self, vector: AttackVector) -> str:
        """Get security recommendation for a specific attack vector."""
        
        recommendations = {
            AttackVector.AMOUNT_SPLITTING: "Implement 24-hour rolling aggregation for transaction amounts. Monitor cumulative daily amounts per account.",
            AttackVector.VELOCITY_GAMING: "Reduce velocity check windows. Implement behavioral analysis beyond simple count limits.",
            AttackVector.DEVICE_SPOOFING: "Add device fingerprint behavioral analysis. Implement persistent device tracking.",
            AttackVector.LOCATION_MANIPULATION: "Add impossible travel detection. Cross-reference IP geolocation with account history.",
            AttackVector.TIME_BASED_EVASION: "Maintain consistent monitoring 24/7. Add anomaly detection for unusual timing patterns.",
            AttackVector.CHANNEL_SWITCHING: "Implement cross-channel correlation. Track user behavior across all channels.",
            AttackVector.SOCIAL_ENGINEERING: "Add NLP analysis for transaction narratives. Flag inconsistent justification patterns.",
        }
        
        return recommendations.get(vector, "Review and enhance detection rules for this vector.")
    
    def _generate_recommendations(self, results: Dict) -> List[Dict]:
        """Generate prioritized recommendations from assessment results."""
        
        recommendations = []
        
        # Sort vulnerabilities by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        
        sorted_vulns = sorted(
            results["vulnerabilities_found"],
            key=lambda v: severity_order.get(v.get("severity", "MEDIUM"), 3)
        )
        
        # Generate top recommendations
        for vuln in sorted_vulns[:5]:
            recommendations.append({
                "priority": len(recommendations) + 1,
                "severity": vuln["severity"],
                "vector": vuln["vector"],
                "recommendation": vuln["recommendation"],
                "impact": f"Bypass successful via {vuln.get('technique', 'unknown technique')}"
            })
        
        return recommendations
    
    def get_attack_statistics(self) -> Dict:
        """Get statistics on all attack attempts."""
        
        if not self.attack_history:
            return {"message": "No attacks recorded yet"}
        
        vector_stats = {}
        
        for attempt in self.attack_history:
            vector = attempt.vector.value
            if vector not in vector_stats:
                vector_stats[vector] = {"total": 0, "detected": 0, "bypassed": 0}
            
            vector_stats[vector]["total"] += 1
            if attempt.detected:
                vector_stats[vector]["detected"] += 1
            else:
                vector_stats[vector]["bypassed"] += 1
        
        return {
            "total_attempts": len(self.attack_history),
            "by_vector": vector_stats,
            "overall_detection_rate": sum(1 for a in self.attack_history if a.detected) / len(self.attack_history) * 100,
            "vulnerabilities_identified": len(self.vulnerabilities)
        }


class RedTeamTool(BaseTool):
    """
    CrewAI tool for the red team agent.
    """
    name: str = "Red Team Assessment"
    description: str = """
    Run an adversarial red team assessment on fraud detection rules.
    This will attempt various bypass techniques and identify vulnerabilities.
    
    Input: JSON with iterations (number of tests per vector), optional.
    Returns: Assessment results with vulnerabilities and recommendations.
    """

    async def _arun(self, iterations: int = 10, focus_vector: str = "") -> str:
        """Execute red team assessment asynchronously."""
        try:
            agent = RedTeamAgent()
            if focus_vector:
                try:
                    vector = AttackVector(focus_vector)
                    results = agent.run_red_team_assessment(iterations=iterations)
                    results["attack_vectors_tested"] = [
                        v for v in results["attack_vectors_tested"] 
                        if v["vector"] == vector.value
                    ]
                except ValueError:
                    return json.dumps({"error": f"Unknown attack vector: {focus_vector}"})
            else:
                results = agent.run_red_team_assessment(iterations=iterations)
            
            return json.dumps(results, indent=2)
        except Exception as e:
            logger.error(f"Red team async assessment failed: {str(e)}")
            return json.dumps({"error": str(e), "status": "FAILED"})

    def _run(self, iterations: int = 10, focus_vector: str = "") -> str:
        """Execute red team assessment."""
        try:
            agent = RedTeamAgent()
            
            # Filter by focus vector if specified
            if focus_vector:
                try:
                    vector = AttackVector(focus_vector)
                    results = agent.run_red_team_assessment(iterations=iterations)
                    results["attack_vectors_tested"] = [
                        v for v in results["attack_vectors_tested"] 
                        if v["vector"] == vector.value
                    ]
                except ValueError:
                    return json.dumps({"error": f"Unknown attack vector: {focus_vector}"})
            else:
                results = agent.run_red_team_assessment(iterations=iterations)
            
            return json.dumps(results, indent=2)
            
        except Exception as e:
            logger.error(f"Red team assessment failed: {str(e)}")
            return json.dumps({"error": str(e), "status": "FAILED"})


# Singleton instances
red_team_agent = RedTeamAgent()
red_team_tool = RedTeamTool()
