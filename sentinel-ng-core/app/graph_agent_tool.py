"""
Real-Time Graph Agent Tool for Autonomous Fraud Hunting
=========================================================
Provides agents with real-time graph traversal capabilities for proactive fraud detection.
Enables agents to dynamically query fraud rings, mule networks, and suspicious patterns.

Author: SentinelNG Architecture Team
"""

import logging
from typing import Dict, List, Optional, Set, Any
from datetime import datetime, timedelta
from collections import defaultdict, deque
from .agent_tools import BaseTool
from pydantic import Field

logger = logging.getLogger("sentinel.graph_agent_tool")


def _neighbourhood(account_id: str, depth: int):
    from sqlmodel import Session

    from .database import engine
    from .graph_store import account_graph

    with Session(engine) as session:
        return account_graph(session, account_id, hops=min(max(int(depth or 2), 1), 4) + 1)


class GraphAgentTool(BaseTool):
    """
    Real-time graph traversal tool for autonomous agents.
    Enables proactive fraud hunting beyond reactive scoring.
    """
    name: str = "Real-Time Graph Analysis"
    description: str = """
    Performs real-time graph analysis for fraud detection. Use this when you need to:
    - Find connected accounts to a suspicious transaction
    - Detect fraud rings and mule networks
    - Analyze transaction velocity and patterns
    - Identify hub accounts in money laundering chains
    - Check for circular fund flows
    Input should be a JSON string with: operation, account_id, depth, and optional parameters.
    """

    async def _arun(self, operation: str, account_id: str = "", depth: int = 3, **kwargs) -> str:
        """Execute graph operations asynchronously."""
        # The account's stored neighbourhood (this bank's edges), within depth + 1 hops.
        try:
            result = self._execute_operation(operation, account_id, depth, _neighbourhood(account_id, depth), **kwargs)
            return self._format_result(result, operation, account_id)
        except Exception as e:
            logger.error(f"Graph tool async error: {str(e)}")
            return f'{{"error": "{str(e)}", "status": "FAILED"}}'

    def _run(self, operation: str, account_id: str = "", depth: int = 3, **kwargs) -> str:
        """
        Execute graph operations for autonomous agent.
        
        Args:
            operation: The graph operation to perform
            account_id: The account to analyze
            depth: How many hops to traverse
            **kwargs: Additional parameters
            
        Returns:
            JSON string with analysis results
        """
        try:
            result = self._execute_operation(operation, account_id, depth, _neighbourhood(account_id, depth), **kwargs)
            return self._format_result(result, operation, account_id)
        except ImportError:
            logger.error("Graph analyzer is unavailable")
            if __import__("os").getenv("ENV", "development").lower() == "production":
                return '{"status": "UNAVAILABLE", "error": "GRAPH_PROVIDER_NOT_CONFIGURED"}'
            return self._mock_result(operation, account_id, depth)
        except Exception as e:
            logger.error(f"Graph tool error: {str(e)}")
            return f'{{"error": "{str(e)}", "status": "FAILED"}}'

    def _execute_operation(self, operation: str, account_id: str, depth: int, 
                          graph: Any, **kwargs) -> Dict:
        """Execute the requested graph operation."""
        
        operations = {
            "find_connected": self._find_connected_accounts,
            "detect_rings": self._detect_fraud_rings,
            "analyze_velocity": self._analyze_velocity,
            "find_hubs": self._find_hub_accounts,
            "trace_mule_chain": self._trace_mule_chain,
            "check_circular_flow": self._check_circular_flow,
            "risk_path": self._calculate_risk_path,
            "fan_analysis": self._analyze_fan_patterns,
            "full_network": self._get_full_network_analysis,
        }
        
        op_func = operations.get(operation.lower())
        if op_func:
            return op_func(account_id, depth, graph, **kwargs)
        return {"error": f"Unknown operation: {operation}"}

    def _find_connected_accounts(self, account_id: str, depth: int, 
                                graph: Any, **kwargs) -> Dict:
        """Find all accounts connected within N hops."""
        connected = set()
        queue = deque([(account_id, 0)])
        visited = {account_id}
        
        while queue:
            current, current_depth = queue.popleft()
            if current_depth >= depth:
                continue
                
            for neighbor in graph.adjacency.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    connected.add(neighbor)
                    queue.append((neighbor, current_depth + 1))
            
            for neighbor in graph.reverse_adj.get(current, []):
                if neighbor not in visited:
                    visited.add(neighbor)
                    connected.add(neighbor)
                    queue.append((neighbor, current_depth + 1))
        
        return {
            "connected_accounts": list(connected),
            "total_connected": len(connected),
            "depth_analyzed": depth,
            "risk_level": self._assess_connection_risk(len(connected), depth)
        }

    def _detect_fraud_rings(self, account_id: str, depth: int, 
                          graph: Any, **kwargs) -> Dict:
        """Detect circular transaction patterns (fraud rings)."""
        if account_id not in graph.nodes:
            return {"rings_detected": 0, "message": "Account not in graph"}
        
        rings = []
        node = graph.nodes[account_id]
        
        for receiver in node.unique_receivers:
            for sender in graph.reverse_adj.get(receiver, []):
                if sender == account_id:
                    rings.append({
                        "ring_member": receiver,
                        "pattern": "DIRECT_CYCLE",
                        "amount_involved": node.total_out
                    })
        
        visited = set()
        stack = [(account_id, [account_id])]
        
        while stack:
            current, path = stack.pop()
            if len(path) > depth:
                continue
                
            for neighbor in graph.adjacency.get(current, []):
                if neighbor in path:
                    cycle_start = path.index(neighbor)
                    cycle = path[cycle_start:] + [neighbor]
                    rings.append({
                        "cycle": cycle,
                        "length": len(cycle) - 1,
                        "pattern": "INDIRECT_CYCLE"
                    })
                elif neighbor not in visited:
                    visited.add(neighbor)
                    stack.append((neighbor, path + [neighbor]))
        
        return {
            "rings_detected": len(rings),
            "rings": rings[:10],
            "severity": "CRITICAL" if len(rings) > 0 else "NONE"
        }

    def _analyze_velocity(self, account_id: str, depth: int, 
                         graph: Any, **kwargs) -> Dict:
        """Analyze transaction velocity patterns."""
        if account_id not in graph.nodes:
            return {"velocity_analysis": "Account not found"}
        
        node = graph.nodes[account_id]
        total_transactions = node.in_degree + node.out_degree
        unique_counterparties = len(node.unique_senders) + len(node.unique_receivers)
        
        velocity_score = 0
        if total_transactions > 50:
            velocity_score += 30
        if unique_counterparties > 20:
            velocity_score += 25
        if node.total_in > 10_000_000 or node.total_out > 10_000_000:
            velocity_score += 25
        
        recent_txns = [t for t in node.transactions 
                      if datetime.fromisoformat(t.timestamp.replace('Z', '+00:00')) 
                      > datetime.now() - timedelta(hours=24)]
        
        return {
            "account_id": account_id,
            "total_transactions": total_transactions,
            "in_degree": node.in_degree,
            "out_degree": node.out_degree,
            "unique_counterparties": unique_counterparties,
            "total_in": node.total_in,
            "total_out": node.total_out,
            "recent_24h_count": len(recent_txns),
            "velocity_score": velocity_score,
            "risk_indicator": "HIGH" if velocity_score > 50 else "MEDIUM" if velocity_score > 25 else "LOW"
        }

    def _find_hub_accounts(self, account_id: str, depth: int, 
                           graph: Any, **kwargs) -> Dict:
        """Find hub accounts that route large volumes."""
        threshold = kwargs.get("amount_threshold") or _large_threshold()
        hubs = []
        
        network = self._find_connected_accounts(account_id, depth, graph)
        connected_ids = network.get("connected_accounts", [])
        connected_ids.append(account_id)
        
        for acc_id in connected_ids:
            if acc_id in graph.nodes:
                node = graph.nodes[acc_id]
                if node.total_in + node.total_out > threshold:
                    hub_type = "DISTRIBUTION" if node.out_degree > node.in_degree else "COLLECTION"
                    if abs(node.in_degree - node.out_degree) < 3:
                        hub_type = "DISTRIBUTION_COLLECTION"
                    
                    hubs.append({
                        "account_id": acc_id,
                        "total_volume": node.total_in + node.total_out,
                        "hub_type": hub_type,
                        "risk_score": min(int((node.total_in + node.total_out) / 100000), 100)
                    })
        
        hubs.sort(key=lambda x: x["risk_score"], reverse=True)
        
        return {
            "hubs_found": len(hubs),
            "hubs": hubs[:10],
            "threshold_used": threshold
        }

    def _trace_mule_chain(self, account_id: str, depth: int, 
                         graph: Any, **kwargs) -> Dict:
        """Trace potential mule chains from this account."""
        forward_ratio = kwargs.get("forward_ratio", 0.8)
        
        def trace_from(start: str, visited: Set[str], chain: List) -> List:
            if start in visited or len(chain) > depth:
                return chain
            
            visited.add(start)
            
            if start not in graph.nodes:
                return chain
            
            node = graph.nodes[start]
            
            for receiver in node.unique_receivers:
                if receiver in graph.nodes:
                    receiver_node = graph.nodes[receiver]
                    if node.total_out > 0:
                        forward_ratio_actual = receiver_node.total_out / receiver_node.total_in if receiver_node.total_in > 0 else 0
                        if forward_ratio_actual >= forward_ratio:
                            chain.append({
                                "account": receiver,
                                "total_in": receiver_node.total_in,
                                "total_out": receiver_node.total_out,
                                "forward_ratio": forward_ratio_actual
                            })
                            trace_from(receiver, visited, chain)
            
            return chain
        
        chain = trace_from(account_id, set(), [])
        
        return {
            "mule_chain_detected": len(chain) > 0,
            "chain_length": len(chain),
            "chain": chain,
            "severity": "CRITICAL" if len(chain) >= 3 else "HIGH" if len(chain) >= 2 else "MEDIUM" if len(chain) >= 1 else "NONE"
        }

    def _check_circular_flow(self, account_id: str, depth: int, 
                            graph: Any, **kwargs) -> Dict:
        """Check for circular fund flows that could indicate layering."""
        max_depth = kwargs.get("max_depth", 5)
        
        def has_path_to(start: str, target: str, visited: Set[str], current_depth: int) -> bool:
            if current_depth > max_depth:
                return False
            if start == target and len(visited) > 1:
                return True
            
            visited.add(start)
            
            for neighbor in graph.adjacency.get(start, []):
                if neighbor not in visited:
                    if has_path_to(neighbor, target, visited.copy(), current_depth + 1):
                        return True
            
            return False
        
        if account_id not in graph.nodes:
            return {"circular_flow": False}
        
        node = graph.nodes[account_id]
        circular_accounts = []
        
        for sender in node.unique_senders:
            if has_path_to(account_id, sender, set(), 0):
                circular_accounts.append(sender)
        
        return {
            "circular_flow_detected": len(circular_accounts) > 0,
            "circular_accounts": circular_accounts,
            "severity": "HIGH" if len(circular_accounts) > 0 else "NONE"
        }

    def _calculate_risk_path(self, account_id: str, depth: int, 
                            graph: Any, **kwargs) -> Dict:
        """Calculate risk score along the transaction path."""
        if account_id not in graph.nodes:
            return {"risk_path": [], "total_risk": 0}
        
        risk_score = 0
        path_analysis = []
        
        queue = deque([(account_id, 0, 0)])
        visited = {account_id}
        
        while queue:
            current, current_depth, path_risk = queue.popleft()
            if current_depth >= depth:
                continue
            
            if current in graph.nodes:
                node = graph.nodes[current]
                
                node_risk = 0
                if node.total_in > _large_threshold() or node.total_out > _large_threshold():
                    node_risk += 30
                if len(node.unique_receivers) > 10 or len(node.unique_senders) > 10:
                    node_risk += 20
                if node.in_degree + node.out_degree > 100:
                    node_risk += 20
                    
                risk_score += node_risk
                path_risk += node_risk
                
                path_analysis.append({
                    "account": current,
                    "depth": current_depth,
                    "node_risk": node_risk,
                    "cumulative_risk": path_risk
                })
                
                for neighbor in list(node.unique_receivers)[:5]:
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append((neighbor, current_depth + 1, path_risk))
        
        return {
            "path_analysis": path_analysis,
            "total_risk": min(risk_score, 100),
            "risk_level": "CRITICAL" if risk_score > 70 else "HIGH" if risk_score > 40 else "MEDIUM" if risk_score > 20 else "LOW"
        }

    def _analyze_fan_patterns(self, account_id: str, depth: int, 
                             graph: Any, **kwargs) -> Dict:
        """Analyze fan-in and fan-out patterns."""
        if account_id not in graph.nodes:
            return {"fan_patterns": "Account not found"}
        
        node = graph.nodes[account_id]
        fan_out = len(node.unique_receivers)
        fan_in = len(node.unique_senders)
        
        patterns = []
        
        if fan_out > 5:
            patterns.append({
                "type": "FAN_OUT",
                "count": fan_out,
                "severity": "HIGH" if fan_out > 10 else "MEDIUM",
                "description": f"Account sends to {fan_out} unique recipients"
            })
        
        if fan_in > 5:
            patterns.append({
                "type": "FAN_IN", 
                "count": fan_in,
                "severity": "HIGH" if fan_in > 10 else "MEDIUM",
                "description": f"Account receives from {fan_in} unique senders"
            })
        
        return {
            "account_id": account_id,
            "fan_out_count": fan_out,
            "fan_in_count": fan_in,
            "patterns_detected": len(patterns),
            "patterns": patterns,
            "risk_score": min((fan_out + fan_in) * 5, 100)
        }

    def _get_full_network_analysis(self, account_id: str, depth: int, 
                                   graph: Any, **kwargs) -> Dict:
        """Get comprehensive network analysis in one call."""
        connected = self._find_connected_accounts(account_id, depth, graph)
        velocity = self._analyze_velocity(account_id, depth, graph)
        rings = self._detect_fraud_rings(account_id, depth, graph)
        fan = self._analyze_fan_patterns(account_id, depth, graph)
        
        total_risk = 0
        if velocity.get("risk_indicator") == "HIGH":
            total_risk += 30
        elif velocity.get("risk_indicator") == "MEDIUM":
            total_risk += 15
            
        if rings.get("rings_detected", 0) > 0:
            total_risk += 40
            
        if fan.get("patterns_detected", 0) > 0:
            total_risk += min(fan.get("risk_score", 0), 30)
        
        return {
            "account_id": account_id,
            "network_size": connected.get("total_connected", 0),
            "velocity_analysis": velocity,
            "ring_analysis": rings,
            "fan_analysis": fan,
            "aggregate_risk_score": min(total_risk, 100),
            "recommended_action": self._get_recommendation(total_risk)
        }

    def _assess_connection_risk(self, connected_count: int, depth: int) -> str:
        """Assess risk based on connection count."""
        risk_per_depth = {1: (5, "LOW"), 2: (15, "MEDIUM"), 3: (30, "HIGH"), 4: (50, "CRITICAL")}
        threshold, level = risk_per_depth.get(depth, (50, "CRITICAL"))
        return "HIGH" if connected_count > threshold else level

    def _get_recommendation(self, risk_score: int) -> str:
        """Get recommended action based on risk score."""
        if risk_score >= 80:
            return "IMMEDIATE_FREEZE"
        elif risk_score >= 60:
            return "HIGH_PRIORITY_REVIEW"
        elif risk_score >= 40:
            return "STANDARD_REVIEW"
        return "MONITOR"

    def _format_result(self, result: Dict, operation: str, account_id: str) -> str:
        """Format result as JSON string."""
        import json
        return json.dumps({
            "operation": operation,
            "account_id": account_id,
            "timestamp": datetime.now().isoformat(),
            "result": result,
            "status": "SUCCESS"
        }, indent=2)

    def _mock_result(self, operation: str, account_id: str, depth: int) -> str:
        """Return mock result when graph is not available."""
        import json
        return json.dumps({
            "operation": operation,
            "account_id": account_id,
            "status": "MOCK_MODE",
            "result": {
                "connected_accounts": ["ACC001", "ACC002", "ACC003"],
                "total_connected": 3,
                "risk_level": "MEDIUM"
            }
        })


graph_agent_tool = GraphAgentTool()


def _large_threshold() -> float:
    from .jurisdictions import get_jurisdiction

    return float(get_jurisdiction().large_transaction_threshold)
