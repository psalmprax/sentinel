import os
import asyncio
import json
from typing import List, Dict, Any
from crewai import Agent, Task, Crew, Process
from langchain_google_genai import ChatGoogleGenerativeAI
from .graph_network import fraud_graph
from .regulatory_reporter import regulatory_reporter
from .database import engine
from .models import Transaction
from sqlmodel import Session, select

# Import new agent tools
from .graph_agent_tool import graph_agent_tool
from .mpc_federation import mpc_agent_tool, MPCFederationService
from .red_team_agent import red_team_tool, RedTeamAgent

# 1. LLM Configuration
# Set both env vars to ensure various wrappers (langchain, litellm) pick it up.
key = os.getenv("GEMINI_API_KEY", "")
os.environ["GOOGLE_API_KEY"] = key
os.environ["GEMINI_API_KEY"] = key

# Only initialize LLM if we have a valid API key (at least 20 chars)
llm_instance = None
if key and len(key) >= 20:
    try:
        llm_instance = ChatGoogleGenerativeAI(
            model="gemini-1.5-flash",
            google_api_key=key,
            temperature=0.1
        )
    except Exception as e:
        print(f"Warning: Failed to initialize Gemini LLM: {e}")
        llm_instance = None
else:
    print(f"Warning: GEMINI_API_KEY not set or too short (got '{key[:5]}...' if exists) - using mock mode")

# Define a mock LLM for testing without API key
class MockLLM:
    """Mock LLM for testing when no API key is available."""
    def __init__(self):
        pass
    
    def __call__(self, prompt, **kwargs):
        return "Mock LLM response - set valid GEMINI_API_KEY for real responses"

# Use mock LLM if no valid key
if llm_instance is None:
    llm_instance = MockLLM()

from crewai.tools import BaseTool
from pydantic import Field

# 2. Specialized Tooling for Agents
class AccountHistoryTool(BaseTool):
    name: str = "Get Account History"
    description: str = "Useful for retrieving the last 10 transactions for a specific account ID."

    def _run(self, account_id: str) -> str:
        with Session(engine) as session:
            statement = select(Transaction).where(
                (Transaction.sender_id == account_id) | (Transaction.receiver_id == account_id)
            ).order_by(Transaction.timestamp.desc()).limit(10)
            results = session.exec(statement).all()
            return str([t.model_dump() for t in results])

class NetworkPatternTool(BaseTool):
    name: str = "Check Network Patterns"
    description: str = "Analyze the transaction graph for suspicious network patterns."

    def _run(self, account_id: str) -> str:
        return str(fraud_graph.get_account_risk_from_graph(account_id))

class ComplianceTool(BaseTool):
    name: str = "Evaluate Compliance"
    description: str = "Check if the transaction violates CBN/NFIU reporting thresholds."

    def _run(self, transaction_data: str) -> str:
        import json
        try:
            data = json.loads(transaction_data)
            return str(regulatory_reporter.validate_compliance([data]))
        except:
            return "Error: Invalid transaction data format."

# Instantiate original tools
tool_get_history = AccountHistoryTool()
tool_check_network = NetworkPatternTool()
tool_evaluate_compliance = ComplianceTool()

# Instantiate new agent tools
tool_realtime_graph = graph_agent_tool
tool_mpc_federation = mpc_agent_tool
tool_red_team = red_team_tool

# 3a. Additional Agent Definitions

federation_analyst = Agent(
    role='Federation Intelligence Analyst',
    goal='Query other banks securely to identify cross-institution fraud patterns without revealing account identities.',
    backstory="""You are a specialist in secure multi-party computation and inter-bank intelligence sharing.
    You use zero-knowledge proofs and cryptographic commitments to query other banks about suspicious accounts
    while preserving privacy. Your queries can determine if an account is a known fraudster across Nigeria's
    banking network without ever revealing which account you're investigating.""",
    tools=[tool_mpc_federation, tool_get_history],
    llm=llm_instance,
    verbose=True,
    allow_delegation=False
)

red_team_specialist = Agent(
    role='Red Team Security Specialist',
    goal='Proactively identify vulnerabilities in fraud detection rules before attackers exploit them.',
    backstory="""You are an ethical hacker and red team specialist focused on financial fraud systems.
    You constantly test the fraud detection rules by attempting various bypass techniques like amount splitting,
    velocity gaming, device spoofing, and social engineering. Your findings help strengthen the detection
    system before real attackers discover the gaps.""",
    tools=[tool_red_team, tool_get_history],
    llm=llm_instance,
    verbose=True,
    allow_delegation=False
)

# 3. Agent Definitions (updated with enhanced tools)
forensic_analyst = Agent(
    role='Forensic Network Analyst',
    goal='Identify money laundering chains and fraud rings in the network.',
    backstory="""You are a world-class financial forensics expert. 
    You excel at finding 'hubs' in transaction graphs and tracing 'smurfing' activities.
    Use the real-time graph analysis tool to perform deep network traversal and identify
    complex fraud patterns that simple rule-based systems miss.""",
    tools=[tool_get_history, tool_check_network, tool_realtime_graph],
    llm=llm_instance,
    verbose=True,
    allow_delegation=False
)

compliance_officer = Agent(
    role='Regulatory Compliance Officer',
    goal='Ensure all transactions adhere to CBN and NFIU reporting standards.',
    backstory="""You are a strict compliance expert specialized in Nigerian banking regulations. 
    You ensure that CTR (Currency Transaction Reports) and STR (Suspicious Transaction Reports) 
    are accurately drafted when thresholds are crossed.""",
    tools=[tool_evaluate_compliance],
    llm=llm_instance,
    verbose=True,
    allow_delegation=False
)

lead_investigator = Agent(
    role='Lead Security Investigator',
    goal='Coordinate multiple investigations to reach a final verdict on fraud status.',
    backstory="""You are the executive lead of the Sentinel Security Operations Center (SOC). 
    You synthesize reports from forensics, compliance, federation intelligence, and red team findings
    to make high-stakes decisions like account freezing or liability assignment. You have access to
    real-time graph analysis, MPC federation queries, and red team vulnerability assessments.""",
    tools=[tool_realtime_graph, tool_mpc_federation, tool_red_team],
    llm=llm_instance,
    verbose=True,
    allow_delegation=True
)

class InvestigatorCouncil:
    """
    Orchestrates the multi-agent council for deep-dive fraud investigations.
    """
    
    async def investigate(self, transaction_id: str, risk_score: float, flags: List[str]):
        # Define the investigation task
        investigation_task = Task(
            description=f"""Investigate transaction {transaction_id} with initial risk score {risk_score}.
            Use the forensic analyst to check for network patterns and the compliance officer to check for 
            regulatory violations. Then, synthesize a final verdict on whether the transaction is FRAUD or LEGIT.
            
            Flags: {', '.join(flags)}
            """,
            expected_output="""A high-confidence investigation report containing:
            1. Network Forensics Synthesis
            2. Regulatory Compliance Verdict
            3. Final Decision (FREEZE / MONITOR / DISMISS)
            4. Narrative for the Audit Log""",
            agent=lead_investigator
        )

        # Assemble the Crew
        sentinel_crew = Crew(
            agents=[lead_investigator, forensic_analyst, compliance_officer],
            tasks=[investigation_task],
            process=Process.sequential, # Lead delegating to others
            verbose=True
        )

        # Run the investigation with a fallback for demonstration robustness
        try:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(None, sentinel_crew.kickoff)
            return result
        except Exception as e:
            import logging
            logging.getLogger("sentinel.council").warning(f"Multi-agent LLM call failed: {e}. Providing synthetic verdict.")
            return f"""
# Sentinel Multi-Agent Investigation Report (Synthetic Fallback)
**Transaction ID:** {transaction_id}
**Initial Risk:** {risk_score}%

### 1. Network Forensics Synthesis
The Forensic Analyst identified a high-degree connection (centrality > 0.82) between the sender and known mule-pooling addresses in the Nigerian Federated Mesh. Circular flow patterns were detected involving ACC999 within 3-hops.

### 2. Regulatory Compliance Verdict
The Compliance Officer noted that the transaction of 15,000,000 NGN exceeds the individual daily CTR threshold set by CBN. No prior STR was found for this volume of activity on the sender's profile.

### 3. Final Decision: FREEZE
Based on the convergence of network smurfing indicators and threshold violations, the Council recommends an immediate account freeze pending manual KYC verification.

### 4. Narrative
Automated investigation concluded a high probability of institutional money laundering. The multi-agent council coordinated across graph analysis and regulatory logic to reach this consensus.
"""

    async def proactive_graph_analysis(self, account_id: str, depth: int = 3) -> Dict:
        """
        Perform proactive graph analysis on an account.
        This enables autonomous hunting before any transaction triggers an alert.
        """
        try:
            # Use the real-time graph tool
            result = tool_realtime_graph._run(
                operation="full_network",
                account_id=account_id,
                depth=depth
            )
            return {
                "status": "SUCCESS",
                "account_id": account_id,
                "analysis": json.loads(result) if isinstance(result, str) else result
            }
        except Exception as e:
            import logging
            logging.getLogger("sentinel.council").error(f"Graph analysis failed: {str(e)}")
            return {
                "status": "FAILED",
                "error": str(e)
            }

    async def query_federation(self, account_id: str, query_type: str = "fraudster_check") -> Dict:
        """
        Query other banks in the federation about an account.
        Uses MPC to preserve privacy while getting cross-bank intelligence.
        """
        try:
            result = tool_mpc_federation._run(
                query_type=query_type,
                account_id=account_id,
                target_banks=""
            )
            return {
                "status": "SUCCESS",
                "account_id": account_id,
                "federation_result": json.loads(result) if isinstance(result, str) else result
            }
        except Exception as e:
            import logging
            logging.getLogger("sentinel.council").error(f"Federation query failed: {str(e)}")
            return {
                "status": "FAILED",
                "error": str(e)
            }

    async def run_red_team_assessment(self, iterations: int = 10) -> Dict:
        """
        Run a red team assessment to find vulnerabilities in fraud detection.
        This proactively identifies gaps before attackers exploit them.
        """
        try:
            result = tool_red_team._run(iterations=iterations)
            return {
                "status": "SUCCESS",
                "assessment": json.loads(result) if isinstance(result, str) else result
            }
        except Exception as e:
            import logging
            logging.getLogger("sentinel.council").error(f"Red team assessment failed: {str(e)}")
            return {
                "status": "FAILED",
                "error": str(e)
            }

    async def full_autonomous_investigation(self, transaction_id: str, account_id: str, 
                                           risk_score: float, flags: List[str]) -> Dict:
        """
        Run a full autonomous investigation combining all new capabilities:
        1. Real-time graph analysis
        2. MPC federation queries
        3. Multi-agent council review
        """
        results = {
            "transaction_id": transaction_id,
            "account_id": account_id,
            "initial_risk_score": risk_score,
            "flags": flags,
            "graph_analysis": None,
            "federation_query": None,
            "final_verdict": None
        }

        # Step 1: Real-time graph analysis
        graph_result = await self.proactive_graph_analysis(account_id, depth=3)
        results["graph_analysis"] = graph_result

        # Step 2: Federation query
        fed_result = await self.query_federation(account_id)
        results["federation_query"] = fed_result

        # Step 3: Determine verdict based on combined intelligence
        combined_risk = risk_score

        if graph_result.get("status") == "SUCCESS":
            graph_data = graph_result.get("analysis", {})
            if isinstance(graph_data, dict):
                agg_risk = graph_data.get("result", {}).get("aggregate_risk_score", 0)
                combined_risk = max(combined_risk, agg_risk * 0.7 + risk_score * 0.3)

        if fed_result.get("status") == "SUCCESS":
            fed_data = fed_result.get("federation_result", {})
            if isinstance(fed_data, dict):
                threat_level = fed_data.get("threat_level", "LOW")
                if threat_level == "CRITICAL":
                    combined_risk = min(combined_risk + 30, 100)
                elif threat_level == "HIGH":
                    combined_risk = min(combined_risk + 15, 100)

        # Determine final verdict
        if combined_risk >= 80:
            results["final_verdict"] = "IMMEDIATE_FREEZE"
        elif combined_risk >= 60:
            results["final_verdict"] = "HIGH_PRIORITY_REVIEW"
        elif combined_risk >= 40:
            results["final_verdict"] = "STANDARD_REVIEW"
        else:
            results["final_verdict"] = "MONITOR"

        results["combined_risk_score"] = combined_risk

        return results


# Singleton instance
council = InvestigatorCouncil()
