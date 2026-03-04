from typing import List, Dict, Optional
import google.generativeai as genai
import os
from .models import Action

class SentinelInvestigator:
    def __init__(self):
        api_key = os.getenv("GEMINI_API_KEY")
        if api_key:
            genai.configure(api_key=api_key)
            self.model = genai.GenerativeModel('gemini-1.5-flash')
        else:
            self.model = None

    async def generate_narrative(self, txn_id: str, risk_score: float, flags: List[str]) -> str:
        """
        LLM-driven narrative generation for investigations using Google Gemini.
        """
        if not self.model:
            return f"Case {txn_id}: No significant anomalies detected. Transaction fits historical baseline. (Mock - API Key missing)"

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
            response = await self.model.generate_content_async(prompt)
            return f"### [SENTINEL-LLM] Investigation Report for {txn_id} ###\n{response.text}"
        except Exception as e:
            return f"### [SENTINEL-LLM] Investigation Error ###\nFailed to generate report: {str(e)}"

class SentinelFederation:
    def __init__(self):
        self.peer_nodes = ["ZENITH_NODE", "GTB_NODE", "KUDI_NODE", "OPAY_NODE"]

    def query_mesh(self, receiver_id: str) -> Dict:
        """
        Mock federated query to cross-institution data mesh.
        """
        # Simulated responses from other banks
        mule_hits = 0
        if receiver_id == "ACC999":
            mule_hits = 4 # High hit rate across banks
            
        return {
            "mule_cluster_hits": mule_hits,
            "peer_nodes_queried": len(self.peer_nodes),
            "threat_level": "CRITICAL" if mule_hits > 2 else "LOW"
        }
