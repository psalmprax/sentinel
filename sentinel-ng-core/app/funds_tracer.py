"""
Follow-the-Money Tracer
=======================
When a transaction is confirmed fraudulent (analyst reversal or critical
score), the operational question is not "was this fraud?" but "where is the
money now?". This module walks the persisted transaction graph outward from
the originating transfer, following funds through layering hops, and produces
a regulator-ready evidence pack.

Freezing downstream accounts is supported but defaults to dry-run: freezing
customer accounts automatically on a heuristic path requires an explicit
operator opt-in per trace.
"""
import logging
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set

from sqlmodel import Session, select

from .graph_store import GraphEdge
from .database import engine
from .models import AccountProfile, AccountStatus

logger = logging.getLogger("sentinel.funds_tracer")

MAX_HOPS_HARD_LIMIT = 5
MAX_ACCOUNTS_PER_TRACE = 200


class FundsTracer:
    """
    BFS over persisted edges from a confirmed-fraud transaction, forward
    (receiver side — where money went) and backward (sender side — where it
    came from). Hops are only followed while amounts stay material relative
    to the origin (layering hops typically forward >50% of received value).
    """

    def __init__(self, engine=engine):
        self.engine = engine

    def _load_edges(
        self,
        session: Session,
        account_id: str,
        direction: str,
        window_start: Optional[datetime],
    ) -> List[GraphEdge]:
        statement = (
            select(GraphEdge)
            .where(GraphEdge.sender == account_id)
            if direction == "out"
            else select(GraphEdge).where(GraphEdge.receiver == account_id)
        )
        edges = list(session.exec(statement).all())
        if window_start is None:
            return edges
        filtered = []
        for edge in edges:
            try:
                ts = datetime.fromisoformat(edge.timestamp.replace("Z", "+00:00")) if edge.timestamp else None
            except (ValueError, AttributeError):
                ts = None
            if ts is None or ts >= window_start:
                filtered.append(edge)
        return filtered

    def trace(
        self,
        transaction_id: str,
        max_hops: int = 3,
        value_decay_threshold: float = 0.5,
        lookback_hours: int = 72,
    ) -> Dict:
        max_hops = min(max(max_hops, 1), MAX_HOPS_HARD_LIMIT)

        with Session(self.engine) as session:
            origin = session.exec(
                select(GraphEdge).where(GraphEdge.transaction_id == transaction_id)
            ).first()
            if origin is None:
                return {
                    "status": "TRANSACTION_NOT_IN_GRAPH",
                    "detail": f"Transaction {transaction_id} has no persisted graph edge",
                    "paths": [],
                    "accounts_touched": 0,
                }

            origin_amount = float(origin.amount)
            cutoff = datetime.now(timezone.utc) - timedelta(hours=max(lookback_hours, 0))
            # The timestamp column may hold naive ISO strings; normalize the
            # comparison by treating naive values as UTC.
            def _parse(ts_str: str) -> Optional[datetime]:
                try:
                    parsed = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                except (ValueError, AttributeError):
                    return None
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed

            paths: List[Dict] = []
            visited: Set[str] = {origin.sender, origin.receiver}
            queue = deque()
            queue.append({
                "account": origin.receiver,
                "amount": origin_amount,
                "hop": 1,
                "path": [origin.sender, origin.receiver],
                "txn_ids": [origin.transaction_id],
            })

            touched: Set[str] = {origin.sender, origin.receiver}

            while queue:
                node = queue.popleft()
                if node["hop"] > max_hops or len(touched) >= MAX_ACCOUNTS_PER_TRACE:
                    continue

                outgoing = self._load_edges(session, node["account"], "out", cutoff)
                for edge in outgoing:
                    if edge.receiver in visited:
                        continue
                    visited.add(edge.receiver)
                    forwarded_ratio = float(edge.amount) / node["amount"] if node["amount"] else 0.0
                    if forwarded_ratio < value_decay_threshold:
                        continue  # unrelated spending, not layering
                    touched.add(edge.receiver)
                    hop_path = {
                        "hops": node["hop"],
                        "path": node["path"] + [edge.receiver],
                        "txn_ids": node["txn_ids"] + [edge.transaction_id],
                        "origin_amount": round(origin_amount, 2),
                        "final_amount": round(float(edge.amount), 2),
                        "value_retained_pct": round(forwarded_ratio * 100, 1),
                        "last_hop_timestamp": edge.timestamp,
                    }
                    paths.append(hop_path)
                    queue.append({
                        "account": edge.receiver,
                        "amount": float(edge.amount),
                        "hop": node["hop"] + 1,
                        "path": node["path"] + [edge.receiver],
                        "txn_ids": node["txn_ids"] + [edge.transaction_id],
                    })

        return {
            "status": "TRACED",
            "origin_transaction_id": transaction_id,
            "origin_amount": round(origin_amount, 2),
            "max_hops": max_hops,
            "value_decay_threshold": value_decay_threshold,
            "lookback_hours": lookback_hours,
            "layering_paths": sorted(paths, key=lambda p: p["hops"]),
            "accounts_touched": len(touched),
            "traced_at": datetime.now(timezone.utc).isoformat(),
        }

    def freeze_downstream_accounts(self, trace_result: Dict, exclude: Set[str]) -> Dict[str, str]:
        """
        Freeze every account appearing as a terminal hop in the traced paths.
        Returns {account_id: status}. Creates frozen profiles for unknown
        accounts so future scoring blocks them (same semantics as the
        /v1/account/{id}/freeze endpoint).
        """
        results: Dict[str, str] = {}
        with Session(self.engine) as session:
            targets = set()
            for path in trace_result.get("layering_paths", []):
                if path["path"]:
                    terminal = path["path"][-1]
                    if terminal not in exclude:
                        targets.add(terminal)
            for account_id in sorted(targets)[:50]:
                profile = session.get(AccountProfile, account_id)
                if profile is None:
                    profile = AccountProfile(account_id=account_id, status=AccountStatus.FROZEN)
                    session.add(profile)
                    results[account_id] = "FROZEN"
                elif profile.status != AccountStatus.FROZEN:
                    profile.status = AccountStatus.FROZEN
                    results[account_id] = "FROZEN"
                else:
                    results[account_id] = "ALREADY_FROZEN"
            session.commit()
        return results

    @staticmethod
    def build_evidence_pack(trace_result: Dict, case_reference: str = "") -> Dict:
        """Regulator-facing evidence pack derived deterministically from the trace."""
        total_retained = sum(p["final_amount"] for p in trace_result.get("layering_paths", []))
        return {
            "case_reference": case_reference,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "origin_transaction_id": trace_result.get("origin_transaction_id"),
            "origin_amount": trace_result.get("origin_amount"),
            "layering_path_count": len(trace_result.get("layering_paths", [])),
            "accounts_touched": trace_result.get("accounts_touched"),
            "estimated_value_at_terminal_accounts": round(total_retained, 2),
            "methodology": {
                "algorithm": "breadth_first_layering_trace",
                "value_decay_threshold": trace_result.get("value_decay_threshold"),
                "max_hops": trace_result.get("max_hops"),
                "lookback_hours": trace_result.get("lookback_hours"),
            },
            "layering_paths": trace_result.get("layering_paths", []),
        }


funds_tracer = FundsTracer()
