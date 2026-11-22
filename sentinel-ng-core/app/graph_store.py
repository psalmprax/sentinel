"""
Persistent Graph Store
======================
The in-memory FraudGraphAnalyzer (app.graph_network) loses everything on
restart, which is fatal for network analysis that only becomes useful with
history. This module persists every ingested edge to the database and
restores the in-memory graph at boot.

It also provides label-propagation community detection over the undirected
projection of the transaction graph — dense clusters in payment graphs are
strong mule-ring candidates (money enters one node, fans out to cash-out
accounts that never transact with the outside).
"""
import logging
import os
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set

from sqlmodel import Field, SQLModel, select

logger = logging.getLogger("sentinel.graph_store")

# Cap the boot-time restore so a very large history cannot stall startup.
RESTORE_LIMIT = int(os.getenv("GRAPH_RESTORE_LIMIT", "100000"))


class GraphEdge(SQLModel, table=True):
    """A persisted directed transaction edge (sender → receiver)."""
    __tablename__ = "graph_edge"

    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(unique=True, index=True)
    sender: str = Field(index=True)
    receiver: str = Field(index=True)
    amount: float
    channel: str = ""
    timestamp: str = ""
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

class GraphStore:
    """
    Persists graph edges and restores the in-memory analyzer at boot.
    Persistence is best-effort for scoring-path callers: a DB hiccup must not
    fail a transaction, but it IS logged loudly.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._restored = False

    def persist_edge(
        self,
        sender: str,
        receiver: str,
        amount: float,
        timestamp: str,
        transaction_id: str,
        channel: str = "",
    ) -> bool:
        try:
            from .database import engine
            from sqlmodel import Session
            with Session(engine) as session:
                existing = session.exec(
                    select(GraphEdge).where(GraphEdge.transaction_id == transaction_id)
                ).first()
                if existing:
                    return True  # idempotent (score retries re-ingest)
                session.add(GraphEdge(
                    transaction_id=transaction_id,
                    sender=sender,
                    receiver=receiver,
                    amount=float(amount),
                    channel=channel or "",
                    timestamp=timestamp or "",
                ))
                session.commit()
            return True
        except Exception as exc:
            logger.error("[GRAPH_STORE] Edge persistence failed for %s: %s", transaction_id, exc)
            return False

    def restore_into(self, analyzer) -> int:
        """
        Rebuild the in-memory analyzer from persisted edges. Safe to call
        multiple times; only the first call after process start does work.
        """
        with self._lock:
            if self._restored:
                return 0
            self._restored = True
        restored = 0
        try:
            from .database import engine
            from sqlmodel import Session
            statement = (
                select(GraphEdge)
                .order_by(GraphEdge.id.desc())
                .limit(RESTORE_LIMIT)
            )
            with Session(engine) as session:
                edges = session.exec(statement).all()
            # Oldest first so time-ordered analytics read forward.
            for edge in reversed(edges):
                analyzer.add_transaction(
                    sender=edge.sender,
                    receiver=edge.receiver,
                    amount=edge.amount,
                    timestamp=edge.timestamp or edge.created_at,
                    transaction_id=edge.transaction_id,
                    channel=edge.channel or "",
                )
                restored += 1
            if restored:
                logger.info("[GRAPH_STORE] Restored %d edges into the in-memory graph", restored)
        except Exception as exc:
            logger.warning("[GRAPH_STORE] Graph restore skipped: %s", exc)
        return restored


def detect_communities(analyzer, max_iterations: int = 20, min_size: int = 3) -> Dict:
    """
    Label propagation over the undirected projection of the transaction graph.

    Returns communities sorted by total transferred value — the top entries
    are the highest-priority mule-ring candidates. Deterministic tie-breaking
    keeps results stable across calls on the same graph state.
    """
    adjacency: Dict[str, Set[str]] = defaultdict(set)
    edge_value: Dict[tuple, float] = {}

    for edge in analyzer.edges:
        u, v = edge.sender, edge.receiver
        adjacency[u].add(v)
        adjacency[v].add(u)
        key = (min(u, v), max(u, v))
        edge_value[key] = edge_value.get(key, 0.0) + float(edge.amount)

    nodes = sorted(adjacency.keys())
    if not nodes:
        return {"communities": [], "node_count": 0}

    labels: Dict[str, str] = {n: n for n in nodes}
    for _ in range(max_iterations):
        changed = False
        for node in nodes:  # deterministic order
            neighbors = adjacency[node]
            if not neighbors:
                continue
            counts: Dict[str, int] = {}
            for nb in neighbors:
                counts[labels[nb]] = counts.get(labels[nb], 0) + 1
            best = max(counts.items(), key=lambda kv: (kv[1], kv[0]))
            if best[1] > 0 and labels[node] != best[0]:
                labels[node] = best[0]
                changed = True
        if not changed:
            break

    grouped: Dict[str, List[str]] = defaultdict(list)
    for node, label in labels.items():
        grouped[label].append(node)

    communities = []
    for members in grouped.values():
        if len(members) < min_size:
            continue
        member_set = set(members)
        total_value = sum(
            value
            for (u, v), value in edge_value.items()
            if u in member_set and v in member_set
        )
        communities.append({
            "members": sorted(members),
            "size": len(members),
            "internal_value": round(total_value, 2),
        })

    communities.sort(key=lambda c: c["internal_value"], reverse=True)
    return {
        "communities": communities[:50],
        "community_count": len(communities),
        "node_count": len(nodes),
        "method": "label_propagation",
    }


graph_store = GraphStore()
