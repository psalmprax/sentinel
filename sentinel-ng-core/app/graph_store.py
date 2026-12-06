"""
Persistent Graph Store
======================
Every scored payment is persisted as an edge, per bank (tenant-scoped). Graph
analytics build a fresh FraudGraphAnalyzer from the calling bank's stored edges
(tenant_graph), so every worker answers the same and no bank sees another
bank's network.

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

from sqlalchemy import Index, text
from sqlmodel import Field, SQLModel, select

logger = logging.getLogger("sentinel.graph_store")



class GraphEdge(SQLModel, table=True):
    """A persisted directed transaction edge (sender → receiver)."""
    __tablename__ = "graph_edge"
    # Transaction IDs are unique within a bank, not globally across all banks.
    __table_args__ = (
        Index("uq_graph_edge_tenant_transaction",
              text("coalesce(tenant_id, '')"), "transaction_id", unique=True),
        Index("ix_graph_edge_tenant_receiver_created", "tenant_id", "receiver", "created_at"),
        Index("ix_graph_edge_tenant_sender_created", "tenant_id", "sender", "created_at"),
    )

    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(index=True)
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
            from .tenancy import current_tenant
            from sqlmodel import Session
            tenant_id = current_tenant()
            with Session(engine) as session:
                statement = select(GraphEdge).where(GraphEdge.transaction_id == transaction_id)
                if tenant_id is None:
                    statement = statement.where(GraphEdge.tenant_id.is_(None))
                else:
                    statement = statement.where(GraphEdge.tenant_id == tenant_id)
                existing = session.exec(statement).first()
                if existing:
                    return True  # idempotent within the same tenant (score retries re-ingest)
                session.add(GraphEdge(
                    transaction_id=transaction_id,
                    sender=sender,
                    receiver=receiver,
                    amount=float(amount),
                    channel=channel or "",
                    timestamp=timestamp or "",
                    tenant_id=tenant_id,
                ))
                session.commit()
            return True
        except Exception as exc:
            logger.error("[GRAPH_STORE] Edge persistence failed for %s: %s", transaction_id, exc)
            return False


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


# ─────────────────────────────── Per-bank analysis ───────────────────────────────

ANALYSIS_LIMIT = int(os.getenv("GRAPH_ANALYSIS_LIMIT", "200000"))
_analysis_cache: Dict[tuple, tuple] = {}
_analysis_lock = threading.Lock()


def tenant_graph(session, days: int = 30):
    """A fresh analyzer over the calling bank's stored edges from the last ``days`` days.

    Built from the database (reused for up to 60 s while the bank has no new edges), so every worker answers
    the same and a bank never sees another bank's network: the session's queries are tenant-scoped. The
    process-wide in-memory graph is not used here; it mixes every bank's payments.
    """
    import time
    from datetime import timedelta

    from .graph_network import FraudGraphAnalyzer
    from .tenancy import current_tenant

    from sqlalchemy import func

    # The newest edge id is part of the key, so a new payment is visible at once; unchanged data is reused.
    newest = session.exec(select(func.max(GraphEdge.id))).one()
    key = (current_tenant(), days, newest)
    now = time.monotonic()
    with _analysis_lock:
        hit = _analysis_cache.get(key)
        if hit and now - hit[0] < 60:
            return hit[1], hit[2]
        for stale in [k for k, v in _analysis_cache.items() if now - v[0] >= 60]:
            del _analysis_cache[stale]
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    edges = session.exec(select(GraphEdge).where(GraphEdge.created_at >= since)
                         .order_by(GraphEdge.id.desc()).limit(ANALYSIS_LIMIT)).all()
    analyzer = FraudGraphAnalyzer()
    for edge in reversed(edges):
        analyzer.add_transaction(sender=edge.sender, receiver=edge.receiver, amount=edge.amount,
                                 timestamp=edge.timestamp or edge.created_at, transaction_id=edge.transaction_id,
                                 channel=edge.channel or "")
    meta = {"edges": len(edges), "window_days": days, "truncated": len(edges) >= ANALYSIS_LIMIT}
    with _analysis_lock:
        _analysis_cache[key] = (now, analyzer, meta)
    return analyzer, meta


NEIGHBOURHOOD_EDGE_LIMIT = int(os.getenv("GRAPH_NEIGHBOURHOOD_EDGES", "5000"))
NEIGHBOURHOOD_FRONTIER_LIMIT = 500


def account_graph(session, account_id: str, days: int = 30, hops: int = 2):
    """An analyzer over the stored edges within ``hops`` of ``account_id`` (the calling bank's only).

    What investigations need: fan-in/out, chains and rings around one account. A few indexed queries,
    bounded by GRAPH_NEIGHBOURHOOD_EDGES, instead of rebuilding the bank's whole graph on every alert.
    """
    from datetime import timedelta

    from sqlalchemy import or_

    from .graph_network import FraudGraphAnalyzer

    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    seen_nodes = {account_id}
    frontier = {account_id}
    edges: Dict[int, GraphEdge] = {}
    for _ in range(max(1, hops)):
        if not frontier or len(edges) >= NEIGHBOURHOOD_EDGE_LIMIT:
            break
        batch = list(frontier)[:NEIGHBOURHOOD_FRONTIER_LIMIT]
        rows = session.exec(select(GraphEdge).where(
            or_(GraphEdge.sender.in_(batch), GraphEdge.receiver.in_(batch)), GraphEdge.created_at >= since)
            .order_by(GraphEdge.id.desc()).limit(NEIGHBOURHOOD_EDGE_LIMIT - len(edges))).all()
        frontier = set()
        for edge in rows:
            edges[edge.id] = edge
            for node in (edge.sender, edge.receiver):
                if node not in seen_nodes:
                    seen_nodes.add(node)
                    frontier.add(node)
    analyzer = FraudGraphAnalyzer()
    for edge in sorted(edges.values(), key=lambda e: e.id):
        analyzer.add_transaction(sender=edge.sender, receiver=edge.receiver, amount=edge.amount,
                                 timestamp=edge.timestamp or edge.created_at, transaction_id=edge.transaction_id,
                                 channel=edge.channel or "")
    return analyzer


def account_risk(account_id: str, days: int = 30, hops: int = 2) -> dict:
    """Network risk of one account for code without a request session (worker, investigator tools)."""
    from sqlmodel import Session

    from .database import engine

    with Session(engine) as session:
        return account_graph(session, account_id, days, hops).get_account_risk_from_graph(account_id)
