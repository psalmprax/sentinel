from typing import List, Dict, Optional
from google import genai
import os
from .models import Action

class SentinelInvestigator:
    def __init__(self):
        api_key = os.getenv("GEMINI_API_KEY")
        if api_key:
            self.client = genai.Client(api_key=api_key)
        else:
            self.client = None

    async def generate_narrative(self, txn_id: str, risk_score: float, flags: List[str]) -> str:
        """
        LLM-driven narrative generation for investigations using Google Gemini.
        """
        if not self.client:
            if os.getenv("ENV", "development").lower() == "production":
                return f"Case {txn_id}: Investigation unavailable because the LLM provider is not configured. Manual review required."
            return f"Case {txn_id}: Development narrative unavailable because GEMINI_API_KEY is not configured."

        if risk_score < 30:
            return f"Case {txn_id}: No significant anomalies detected. Transaction fits historical baseline."

        prompt = f"""
        Act as Sentinel-LLM, an advanced fraud investigator for a Nigerian bank.
        Analyze this transaction and generate a concise investigation report.
        
        Transaction ID: {txn_id}
        Risk Score: {risk_score}%
        Operational Flags: {', '.join(flags)}
        
        Provide:
        1. A brief analysis of the suspicious activity.
        2. Recommended liability assignment (Customer or Institution).
        3. A final status message.
        
        Keep it professional and concise.
        """
        
        try:
            response = await self.client.models.generate_content(
                model='gemini-1.5-flash',
                contents=prompt
            )
            return f"### [SENTINEL-LLM] Investigation Report for {txn_id} ###\n{response.text}"
        except Exception as e:
            return f"### [SENTINEL-LLM] Investigation Error ###\nFailed to generate report: {str(e)}"

class SentinelFederation:
    """
    Federation mesh queries backed by the real inter-bank alert store.

    There are no invented peers and no fabricated hit counts: results come
    exclusively from InterBankAlert records that federation participants
    actually shared. An empty/unavailable store yields an explicit
    NO_FEDERATION_DATA / FEDERATION_NOT_CONFIGURED status, never synthetic intel.
    """

    def query_mesh(self, receiver_id: str) -> Dict:
        from sqlmodel import Session, select
        from .database import engine
        from .multi_tenant import InterBankAlert

        try:
            with Session(engine) as session:
                alerts = session.exec(
                    select(InterBankAlert)
                    .where(InterBankAlert.account_id == receiver_id)
                    .where(InterBankAlert.status == "ACTIVE")
                ).all()
        except Exception as exc:
            logger.error("[FEDERATION] Mesh query failed for %s: %s", receiver_id, exc)
            return {
                "mule_cluster_hits": 0,
                "peer_nodes_queried": 0,
                "threat_level": "UNKNOWN",
                "status": "FEDERATION_NOT_CONFIGURED",
            }

        if not alerts:
            return {
                "mule_cluster_hits": 0,
                "peer_nodes_queried": 0,
                "threat_level": "LOW",
                "status": "NO_FEDERATION_DATA",
            }

        contributing_banks = {alert.originating_bank_id for alert in alerts}
        critical = any(alert.severity == "CRITICAL" for alert in alerts)
        high = sum(1 for alert in alerts if alert.severity in ("HIGH", "CRITICAL"))
        if critical or len(alerts) >= 3 or high >= 2:
            threat_level = "CRITICAL"
        elif high >= 1 or len(alerts) >= 2:
            threat_level = "HIGH"
        else:
            threat_level = "ELEVATED"

        return {
            "mule_cluster_hits": len(alerts),
            "peer_nodes_queried": len(contributing_banks),
            "threat_level": threat_level,
            "status": "FEDERATION_OK",
        }

class SovereignInvestigator:
    """
    Autonomous ReAct-based investigator agent for SentinelNG.
    Moves from passive narrative generation to active fraud hunting.
    """
    def __init__(self):
        self.api_key = os.getenv("GEMINI_API_KEY")
        if self.api_key:
            self.client = genai.Client(api_key=self.api_key)
        else:
            self.client = None

    async def hunt(self, txn_id: str, risk_score: float, flags: List[str]) -> str:
        """
        Recursive reasoning loop that uses tools to investigate fraud.
        """
        if not self.client:
            return f"Agent Offline: Missing GEMINI_API_KEY. Manual review required for {txn_id}."

        # 1. Fetch transaction details to identify the suspect account
        from .database import engine
        from .models import Transaction
        from sqlmodel import Session, select
        
        with Session(engine) as session:
            txn = session.get(Transaction, txn_id)
            if not txn:
                return f"Error: Transaction {txn_id} not found."
            suspect_account = txn.receiver_id

        context = f"""
        INVESTIGATION_START: {txn_id}
        SUSPECT_ACCOUNT: {suspect_account}
        INITIAL_RISK_SCORE: {risk_score}
        ML_FLAGS: {', '.join(flags)}
        """

        # Simple ReAct loop implementation
        from .agent_guard import AgentGuard
        max_hops = 3
        history = [context]
        
        for i in range(max_hops):
            if not AgentGuard.check_loop_integrity(history):
                history.append("GUARD: Terminating recursive loop due to repetition.")
                break

            prompt = self._build_react_prompt(history)
            try:
                response = await self.client.models.generate_content(
                    model='gemini-1.5-flash',
                    contents=prompt
                )
                llm_output = response.text
                
                if not AgentGuard.validate_action(llm_output):
                    history.append(f"GUARD: Blocked unauthorized action in output: {llm_output}")
                    break
                    
                history.append(f"THOUGHT_{i+1}: {llm_output}")
                
                # Check for tool usage
                if "ACTION: QUERY_GRAPH" in llm_output:
                    observation = self._tool_query_graph(suspect_account)
                    sanitized = AgentGuard.sanitize_output(observation)
                    history.append(f"OBSERVATION: Graph Analysis - {sanitized}")
                elif "ACTION: QUERY_FEDERATION" in llm_output:
                    observation = self._tool_query_federation(suspect_account)
                    sanitized = AgentGuard.sanitize_output(observation)
                    history.append(f"OBSERVATION: Federated Mesh - {sanitized}")
                elif "ACTION: FINAL_VERDICT" in llm_output:
                    break
                else:
                    # Fallback if it just rambles
                    history.append("OBSERVATION: No specific tool action requested. Proceeding to conclusion.")
                    break
            except Exception as e:
                history.append(f"ERROR: LLM reasoning failed: {str(e)}")
                break

        return "\n".join(history)

    def _build_react_prompt(self, history: List[str]) -> str:
        return f"""
        Act as the Sentinel Sovereign Investigator. You have autonomy to hunt fraud rings.
        
        TOOLS:
        - ACTION: QUERY_GRAPH: Check for circular flows, fan-outs, and known mule clusters.
        - ACTION: QUERY_FEDERATION: Cross-reference the account with other banks GTB, Zenith, Opay.
        - ACTION: FINAL_VERDICT: Use this when you have sufficient evidence.
        
        CURRENT_FILE:
        {chr(10).join(history)}
        
        Your output MUST start with either THOUGHT: followed by your reasoning and an ACTION, 
        or THOUGHT: followed by your reasoning and FINAL_VERDICT.
        
        Example:
        THOUGHT: The risk score is high. I need to see if this account is part of a larger ring.
        ACTION: QUERY_GRAPH
        """

    def _tool_query_graph(self, account_id: str) -> str:
        from .graph_network import fraud_graph
        risk_data = fraud_graph.get_account_risk_from_graph(account_id)
        return str(risk_data)

    def _tool_query_federation(self, account_id: str) -> str:
        fed = SentinelFederation()
        return str(fed.query_mesh(account_id))
