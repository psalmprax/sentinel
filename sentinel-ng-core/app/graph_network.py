"""
Graph-Based Network Analysis for Fraud Ring Detection
Builds sender↔receiver transaction graphs to detect:
- Mule account networks (money laundering chains)
- Fraud rings (coordinated account takeover groups)
- Smurfing patterns (structured deposits to avoid reporting thresholds)
- Fan-out/Fan-in patterns (one-to-many or many-to-one transfers)
"""
import logging
import os
import threading
from typing import Dict, List, Set, Tuple, Optional
from collections import defaultdict
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("sentinel.graph")


class TransactionEdge:
    """A directed edge in the transaction graph."""
    __slots__ = ['sender', 'receiver', 'amount', 'timestamp', 'transaction_id', 'channel']

    def __init__(self, sender: str, receiver: str, amount: float,
                 timestamp: str, transaction_id: str, channel: str = ""):
        self.sender = sender
        self.receiver = receiver
        self.amount = amount
        self.timestamp = timestamp
        self.transaction_id = transaction_id
        self.channel = channel


class AccountNode:
    """A node in the transaction graph representing an account."""
    __slots__ = ['account_id', 'in_degree', 'out_degree', 'total_in', 'total_out',
                 'unique_senders', 'unique_receivers', 'transactions']

    def __init__(self, account_id: str):
        self.account_id = account_id
        self.in_degree = 0
        self.out_degree = 0
        self.total_in = 0.0
        self.total_out = 0.0
        self.unique_senders: Set[str] = set()
        self.unique_receivers: Set[str] = set()
        self.transactions: List[TransactionEdge] = []


class FraudGraphAnalyzer:
    """
    In-memory transaction graph for fraud pattern detection.

    Patterns Detected:
    1. MULE_CHAIN: A→B→C→D where each hop forwards most of the funds
    2. FRAUD_RING: Circular flow A→B→C→A  
    3. FAN_OUT: One sender → many receivers (money splitting)
    4. FAN_IN: Many senders → one receiver (aggregation/collection)
    5. SMURFING: Multiple small transactions just below reporting threshold
    6. RAPID_LAYERING: Multiple hops within a short time window
    """

    # Large-transaction reporting threshold of the active market (CBN: NGN 5m in Nigeria)
    @property
    def REPORTING_THRESHOLD(self) -> float:  # noqa: N802  (kept for callers)
        """The market's large-transaction reporting threshold, in the reporting currency."""
        from .jurisdictions import get_jurisdiction

        return float(get_jurisdiction().large_transaction_threshold)
    @property
    def SMURFING_AMOUNT(self) -> float:  # noqa: N802
        return 0.98 * self.REPORTING_THRESHOLD  # just below the threshold

    # Bounded: the graph keeps the newest MAX_EDGES edges, none older than MAX_AGE_HOURS
    # (the patterns look at days, not years). Without a bound it grows for the life of the process.
    MAX_EDGES = int(os.getenv("GRAPH_MAX_EDGES", "200000"))
    MAX_AGE_HOURS = float(os.getenv("GRAPH_MAX_AGE_HOURS", "168"))

    def __init__(self):
        self._lock = threading.RLock()
        self._reset()

    def _reset(self) -> None:
        self.nodes: Dict[str, AccountNode] = {}
        self.edges: List[TransactionEdge] = []
        self.adjacency: Dict[str, List[str]] = defaultdict(list)  # sender → [receivers]
        self.reverse_adj: Dict[str, List[str]] = defaultdict(list)  # receiver → [senders]

    @staticmethod
    def _age_hours(edge: "TransactionEdge", now: datetime) -> float:
        try:
            when = datetime.fromisoformat(str(edge.timestamp).replace("Z", "+00:00"))
            when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
            return (now - when).total_seconds() / 3600
        except ValueError:
            return 0.0  # undated edges are kept until the size bound removes them

    def _prune(self) -> None:
        """Drop the oldest tenth (and anything past the age limit), then rebuild the indexes.
        Rebuilding once per tenth keeps the cost amortised O(1) per edge."""
        now = datetime.now(timezone.utc)
        keep = self.edges[len(self.edges) // 10:]
        keep = [e for e in keep if self._age_hours(e, now) <= self.MAX_AGE_HOURS]
        dropped = len(self.edges) - len(keep)
        self._reset()
        for e in keep:
            self._index(e)
        logger.info("[GRAPH] Pruned %d old edges; %d remain", dropped, len(self.edges))

    def add_transaction(self, sender: str, receiver: str, amount: float,
                        timestamp: str, transaction_id: str, channel: str = ""):
        """Add a transaction edge to the graph."""
        edge = TransactionEdge(sender, receiver, amount, timestamp, transaction_id, channel)
        with self._lock:
            self._index(edge)
            if len(self.edges) > self.MAX_EDGES:
                self._prune()

    def _index(self, edge: "TransactionEdge") -> None:
        sender, receiver, amount = edge.sender, edge.receiver, edge.amount
        self.edges.append(edge)

        # Update sender node
        if sender not in self.nodes:
            self.nodes[sender] = AccountNode(sender)
        self.nodes[sender].out_degree += 1
        self.nodes[sender].total_out += amount
        self.nodes[sender].unique_receivers.add(receiver)
        self.nodes[sender].transactions.append(edge)

        # Update receiver node
        if receiver not in self.nodes:
            self.nodes[receiver] = AccountNode(receiver)
        self.nodes[receiver].in_degree += 1
        self.nodes[receiver].total_in += amount
        self.nodes[receiver].unique_senders.add(sender)
        self.nodes[receiver].transactions.append(edge)

        # Update adjacency
        self.adjacency[sender].append(receiver)
        self.reverse_adj[receiver].append(sender)

    # ──────────────────── Pattern Detection ────────────────────

    def detect_fan_out(self, threshold: int = 5) -> List[dict]:
        """
        Detect fan-out: single sender distributing to many receivers.
        Common in money laundering (splitting funds).
        """
        results = []
        for account_id, node in self.nodes.items():
            if len(node.unique_receivers) >= threshold:
                results.append({
                    "pattern": "FAN_OUT",
                    "account_id": account_id,
                    "unique_receivers": len(node.unique_receivers),
                    "total_amount_out": round(node.total_out, 2),
                    "risk_score": min(len(node.unique_receivers) * 5, 50),
                    "severity": "HIGH" if len(node.unique_receivers) > 10 else "MEDIUM",
                })
        return results

    def detect_fan_in(self, threshold: int = 5) -> List[dict]:
        """
        Detect fan-in: many senders funneling to one receiver.
        Common in collection accounts / mule aggregators.
        """
        results = []
        for account_id, node in self.nodes.items():
            if len(node.unique_senders) >= threshold:
                results.append({
                    "pattern": "FAN_IN",
                    "account_id": account_id,
                    "unique_senders": len(node.unique_senders),
                    "total_amount_in": round(node.total_in, 2),
                    "risk_score": min(len(node.unique_senders) * 5, 50),
                    "severity": "HIGH" if len(node.unique_senders) > 10 else "MEDIUM",
                })
        return results

    def detect_mule_chains(self, min_chain_length: int = 3, forward_ratio: float = 0.8) -> List[dict]:
        """
        Detect mule chains: A→B→C where each intermediate account forwards
        most of the received funds to the next account in the chain.
        """
        results = []
        visited_global: Set[str] = set()

        for start_node in self.nodes:
            if start_node in visited_global:
                continue

            chain = self._trace_chain(start_node, forward_ratio, set())
            if len(chain) >= min_chain_length:
                total_amount = sum(
                    self.nodes[n].total_out for n in chain if n in self.nodes
                )
                results.append({
                    "pattern": "MULE_CHAIN",
                    "chain": chain,
                    "chain_length": len(chain),
                    "total_amount": round(total_amount, 2),
                    "risk_score": min(len(chain) * 15, 75),
                    "severity": "CRITICAL" if len(chain) > 4 else "HIGH",
                })
                visited_global.update(chain)

        return results

    def _trace_chain(self, start: str, forward_ratio: float, visited: Set[str]) -> List[str]:
        """Trace a forwarding chain from a starting account."""
        chain = [start]
        current = start
        visited = visited | {start}

        while current in self.adjacency:
            receivers = self.adjacency[current]
            if not receivers:
                break

            node = self.nodes[current]
            if node.total_in > 0 and node.total_out / node.total_in >= forward_ratio:
                # This account forwards most of what it receives
                next_hop = receivers[-1]  # Most recent receiver
                if next_hop in visited:
                    break
                chain.append(next_hop)
                visited.add(next_hop)
                current = next_hop
            else:
                break

        return chain

    def detect_fraud_rings(self, max_ring_size: int = 6) -> List[dict]:
        """
        Detect circular fund flows: A→B→C→A.
        Uses DFS to find cycles in the directed transaction graph.
        """
        results = []
        visited: Set[str] = set()

        for node_id in self.nodes:
            if node_id in visited:
                continue

            cycle = self._find_cycle(node_id, [], set(), max_ring_size)
            if cycle and len(cycle) >= 3:
                total_amount = sum(
                    self.nodes[n].total_out for n in cycle if n in self.nodes
                )
                results.append({
                    "pattern": "FRAUD_RING",
                    "ring": cycle,
                    "ring_size": len(cycle),
                    "total_circulated": round(total_amount, 2),
                    "risk_score": min(len(cycle) * 20, 90),
                    "severity": "CRITICAL",
                })
                visited.update(cycle)

        return results

    def _find_cycle(self, node: str, path: List[str], path_set: Set[str],
                    max_depth: int) -> Optional[List[str]]:
        """DFS cycle detection."""
        if len(path) > max_depth:
            return None

        if node in path_set:
            cycle_start = path.index(node)
            return path[cycle_start:]

        path.append(node)
        path_set.add(node)

        for neighbor in self.adjacency.get(node, []):
            result = self._find_cycle(neighbor, path.copy(), path_set.copy(), max_depth)
            if result:
                return result

        return None

    def detect_smurfing(self, threshold_amount: float = None) -> List[dict]:
        """
        Detect smurfing: Multiple transactions just below the CBN reporting threshold.
        Structured transactions designed to evade AML reporting.
        """
        threshold = threshold_amount or self.REPORTING_THRESHOLD
        lower_bound = threshold * 0.85  # Transactions between 85-100% of threshold

        results = []
        for account_id, node in self.nodes.items():
            suspicious_txns = [
                e for e in node.transactions
                if lower_bound <= e.amount < threshold
                and e.sender == account_id
            ]

            if len(suspicious_txns) >= 3:
                total = sum(t.amount for t in suspicious_txns)
                results.append({
                    "pattern": "SMURFING",
                    "account_id": account_id,
                    "suspicious_transaction_count": len(suspicious_txns),
                    "total_structured_amount": round(total, 2),
                    "individual_amounts": [round(t.amount, 2) for t in suspicious_txns[:10]],
                    "risk_score": min(len(suspicious_txns) * 15, 80),
                    "severity": "HIGH",
                })
        return results

    def detect_rapid_layering(self, window_minutes: int = 30) -> List[dict]:
        """
        Detect rapid layering: funds hopping through multiple accounts
        within a very short time window.
        """
        results = []
        window = timedelta(minutes=window_minutes)

        for account_id, node in self.nodes.items():
            incoming = [e for e in node.transactions if e.receiver == account_id]
            outgoing = [e for e in node.transactions if e.sender == account_id]

            for inc in incoming:
                try:
                    inc_time = datetime.fromisoformat(inc.timestamp)
                except (ValueError, TypeError):
                    continue

                rapid_outs = []
                for out in outgoing:
                    try:
                        out_time = datetime.fromisoformat(out.timestamp)
                        if 0 < (out_time - inc_time).total_seconds() < window.total_seconds():
                            rapid_outs.append(out)
                    except (ValueError, TypeError):
                        continue

                if rapid_outs and len(rapid_outs) >= 2:
                    total_out = sum(o.amount for o in rapid_outs)
                    if total_out >= inc.amount * 0.7:  # Forwards at least 70%
                        results.append({
                            "pattern": "RAPID_LAYERING",
                            "account_id": account_id,
                            "incoming_amount": round(inc.amount, 2),
                            "outgoing_count": len(rapid_outs),
                            "outgoing_total": round(total_out, 2),
                            "window_minutes": window_minutes,
                            "risk_score": 60,
                            "severity": "HIGH",
                        })

        return results

    # ──────────────────── Full Analysis Pipeline ────────────────────

    def analyze_all_patterns(self) -> dict:
        """Run all pattern detectors and return a combined report."""
        fan_out = self.detect_fan_out()
        fan_in = self.detect_fan_in()
        mule_chains = self.detect_mule_chains()
        fraud_rings = self.detect_fraud_rings()
        smurfing = self.detect_smurfing()
        rapid_layering = self.detect_rapid_layering()

        all_patterns = fan_out + fan_in + mule_chains + fraud_rings + smurfing + rapid_layering
        total_risk = sum(p.get("risk_score", 0) for p in all_patterns)

        # Collect all flagged accounts
        flagged_accounts: Set[str] = set()
        for p in all_patterns:
            if "account_id" in p:
                flagged_accounts.add(p["account_id"])
            if "chain" in p:
                flagged_accounts.update(p["chain"])
            if "ring" in p:
                flagged_accounts.update(p["ring"])

        report = {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "patterns_detected": len(all_patterns),
            "flagged_accounts": list(flagged_accounts),
            "flagged_account_count": len(flagged_accounts),
            "total_network_risk": min(total_risk, 100),
            "patterns": {
                "fan_out": fan_out,
                "fan_in": fan_in,
                "mule_chains": mule_chains,
                "fraud_rings": fraud_rings,
                "smurfing": smurfing,
                "rapid_layering": rapid_layering,
            },
            "analyzed_at": datetime.now(timezone.utc).isoformat(),
        }

        logger.info(
            f"[GRAPH] Network analysis complete: {len(self.nodes)} nodes, "
            f"{len(self.edges)} edges, {len(all_patterns)} patterns, "
            f"{len(flagged_accounts)} flagged accounts"
        )

        return report

    def get_account_risk_from_graph(self, account_id: str) -> dict:
        """
        Returns the graph-based risk assessment for a specific account.
        Used to boost the ML scorer's output.
        Results cached for 15 minutes (heaviest computation).
        """
        # ── Cache-aside: check Redis/in-memory first ──
        try:
            from .redis_cache import cache
            cached = cache.get_graph_position(account_id)
            if cached is not None:
                return cached
        except Exception:
            pass

        if account_id not in self.nodes:
            return {"graph_risk_boost": 0, "flags": [], "network_position": "UNKNOWN"}

        node = self.nodes[account_id]
        flags = []
        risk_boost = 0

        # Fan-out check
        if len(node.unique_receivers) >= 5:
            flags.append("NETWORK_FAN_OUT")
            risk_boost += 10

        # Fan-in check
        if len(node.unique_senders) >= 5:
            flags.append("NETWORK_FAN_IN")
            risk_boost += 10

        # Pass-through (high in + high out = potential mule)
        if node.total_in > 0 and node.total_out > 0:
            pass_through_ratio = node.total_out / node.total_in
            if 0.7 <= pass_through_ratio <= 1.1:
                flags.append("POTENTIAL_PASS_THROUGH_MULE")
                risk_boost += 20

        # High connectivity = higher exposure
        total_connections = len(node.unique_senders) + len(node.unique_receivers)
        if total_connections > 15:
            flags.append("HIGH_NETWORK_CONNECTIVITY")
            risk_boost += 5

        position = "NORMAL"
        if "POTENTIAL_PASS_THROUGH_MULE" in flags:
            position = "MULE_SUSPECT"
        elif "NETWORK_FAN_IN" in flags:
            position = "COLLECTION_POINT"
        elif "NETWORK_FAN_OUT" in flags:
            position = "DISTRIBUTION_POINT"

        result = {
            "graph_risk_boost": min(risk_boost, 40),
            "flags": flags,
            "network_position": position,
            "in_degree": node.in_degree,
            "out_degree": node.out_degree,
            "unique_counterparties": total_connections,
        }

        # ── Cache the result ──
        try:
            from .redis_cache import cache
            cache.cache_graph_position(account_id, result)
        except Exception:
            pass

        return result


# Singleton (in-memory graph — in production, use Neo4j or TigerGraph)

def _locked(method):
    def wrapper(self, *args, **kwargs):
        with self._lock:  # analysis must not see the graph half-pruned or mid-insert
            return method(self, *args, **kwargs)
    wrapper.__name__, wrapper.__doc__ = method.__name__, method.__doc__
    return wrapper


for _name in ("analyze_all_patterns", "get_account_risk_from_graph"):
    setattr(FraudGraphAnalyzer, _name, _locked(getattr(FraudGraphAnalyzer, _name)))

fraud_graph = FraudGraphAnalyzer()
