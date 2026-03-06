import logging
import re
from typing import List, Dict, Any

logger = logging.getLogger("sentinel.agent_guard")

class AgentGuard:
    """
    Security Sandbox and Output Validator for Sovereign Agents.
    Prevents hallucinated tools and ensures data privacy.
    """
    ALLOWED_ACTIONS = ["QUERY_GRAPH", "QUERY_FEDERATION", "FINAL_VERDICT", "QUERY_ACCOUNT_HISTORY"]
    
    @classmethod
    def validate_action(cls, llm_output: str) -> bool:
        """Checks if the requested action is within the allowed sandbox."""
        action_match = re.search(r"ACTION:\s*([A-Z_]+)", llm_output)
        if not action_match:
            return True # Reasoning thoughts are allowed
            
        action = action_match.group(1)
        if action not in cls.ALLOWED_ACTIONS:
            logger.warning(f"BLOCKED: Agent attempted unauthorized action: {action}")
            return False
        return True

    @classmethod
    def sanitize_output(cls, observation: str) -> str:
        """Removes sensitive PII from tool observations before feeding back to LLM."""
        # Simple mask for potential account numbers/IDs in the mock
        sanitized = re.sub(r"acc_[a-zA-Z0-9]{5,}", "[MASKED_ID]", observation)
        return sanitized

    @classmethod
    def check_loop_integrity(cls, history: List[str], max_repeats: int = 2) -> bool:
        """Prevents the agent from getting stuck in an infinite tool-call loop."""
        if len(history) < 4:
            return True
            
        last_actions = [h for h in history if "ACTION:" in h]
        if len(last_actions) >= max_repeats:
            # If the last N actions are identical, break the loop
            if all(a == last_actions[-1] for a in last_actions[-max_repeats:]):
                logger.error("LOOP_DETECTED: Agent is repeating identical tool calls.")
                return False
        return True
