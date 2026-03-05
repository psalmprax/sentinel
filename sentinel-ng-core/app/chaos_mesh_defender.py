"""
Chaos Mesh Defender (Phase 10)
Implements 'Safe-Fail' patterns for scoring resilience during infrastructure collapse.
"""
import logging
import time
from typing import Dict, Any

logger = logging.getLogger("sentinel.chaos_defender")

class ChaosMeshDefender:
    """
    Ensures fraud engine reliability under stress and dependency outages.
    """

    def __init__(self):
        self.outage_modes = {
            "REDIS_DOWN": False,
            "DB_LATENCY_SPIKE": False,
            "NATS_PARTITION": False
        }

    def get_resilient_score(self, base_score: float, current_context: Dict[str, Any]) -> float:
        """
        Adjusts scoring logic based on active system degradation.
        Defaults to strict mode if critical telemetry is missing.
        """
        if self.outage_modes["REDIS_DOWN"]:
            # If cache is down, we can't check historical profiles
            # Default to slightly higher risk for unknown entities
            logger.warning("Chaos Mode: REDIS_DOWN. Applying strict default heuristics.")
            return max(base_score, 40.0) 

        if self.outage_modes["DB_LATENCY_SPIKE"]:
            # If DB is slow, skip expensive graph queries and use edge heuristics
            logger.warning("Chaos Mode: DB_LATENCY_SPIKE. Bypassing graph network.")
            return base_score

        return base_score

    def simulate_failure(self, failure_type: str, duration: int = 5):
        """
        Manually trigger chaos for stress testing.
        """
        if failure_type in self.outage_modes:
            self.outage_modes[failure_type] = True
            logger.error(f"⚠️ CHAOS INJECTED: {failure_type}")
            # In a real system, this would be a timer/background task
            
    def clear_failures(self):
        for k in self.outage_modes:
            self.outage_modes[k] = False

chaos_defender = ChaosMeshDefender()
