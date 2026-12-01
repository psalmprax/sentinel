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
from datetime import datetime, timedelta, timezone
import os
from typing import Dict, List, Optional, Set

from sqlmodel import Field, Session, SQLModel, select

from .graph_store import GraphEdge
from .database import engine
from .models import AccountProfile, AccountStatus
from .tenancy import by_account  # noqa: E402

logger = logging.getLogger("sentinel.funds_tracer")

MAX_HOPS_HARD_LIMIT = 5
MAX_ACCOUNTS_PER_TRACE = 200
MAX_BRANCHES_PER_TRACE = 2000


class RecoveryHold(SQLModel, table=True):
    """A time-limited block on traced fraud money still sitting in an account (MED 2.0 style): the
    amount, not the whole account. Payments out of the account go to review while it is active."""
    __tablename__ = "recovery_hold"

    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True, max_length=128)
    amount: float                                    # in the reporting currency
    origin_transaction_id: str = Field(index=True, max_length=128)
    case_reference: Optional[str] = Field(default=None, max_length=128)
    hop: int = 1
    status: str = Field(default="ACTIVE", index=True, max_length=16)   # ACTIVE | RELEASED | RETURNED | EXPIRED
    expires_at: str = Field(index=True)
    created_by: Optional[str] = Field(default=None, max_length=128)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    closed_by: Optional[str] = Field(default=None, max_length=128)
    closed_at: Optional[str] = None
    note: Optional[str] = Field(default=None, max_length=1000)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


def active_holds(session: Session, account_id: str) -> List[RecoveryHold]:
    now = datetime.now(timezone.utc).isoformat()
    return list(session.exec(select(RecoveryHold).where(
        RecoveryHold.account_id == account_id, RecoveryHold.status == "ACTIVE",
        RecoveryHold.expires_at > now)).all())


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
        value_decay_threshold: float = 0.1,
        lookback_hours: int = 72,
    ) -> Dict:
        """Follow the money forward from a fraudulent payment, the way Brazil's MED 2.0 traces up to
        five layers of accounts.

        * **Time-ordered**: a payment only carries traced money if it left the account *after* that
          money arrived, and within ``lookback_hours`` of it (the follow window, per hop).
        * **Amount-tracked, splits included**: each account's outgoing payments consume the traced
          money first-in-first-out, so a mule splitting 1,000,000 into five transfers of 200,000 is
          followed down every branch. A payment carrying under ``value_decay_threshold`` of the
          traced money is treated as the holder's own spending, unless the account is scattering the
          money (three or more payments moving at least half of it).
        * Reports, per account, how much traced money arrived, left, and is still there to block.
        """
        import heapq

        max_hops = min(max(max_hops, 1), MAX_HOPS_HARD_LIMIT)
        min_share = min(max(value_decay_threshold, 0.0), 1.0)
        window = timedelta(hours=max(lookback_hours, 1))

        def _parse(ts_str: Optional[str]) -> Optional[datetime]:
            try:
                parsed = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
            except (ValueError, AttributeError, TypeError):
                return None
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)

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
            origin_time = _parse(origin.timestamp) or _parse(origin.created_at) or datetime.now(timezone.utc)
            paths: List[Dict] = []
            accounts: Dict[str, Dict] = {}
            counter = 0
            # (arrival time, tiebreak, account, traced amount, hop, path, txn ids)
            queue = [(origin_time, counter, origin.receiver, origin_amount, 1,
                      [origin.sender, origin.receiver], [origin.transaction_id])]
            while queue and len(accounts) < MAX_ACCOUNTS_PER_TRACE:
                arrived, _, account, traced, hop, path, txn_ids = heapq.heappop(queue)
                entry = accounts.setdefault(account, {"account": account, "hop": hop, "traced_in": 0.0,
                                                      "forwarded": 0.0, "retained": 0.0,
                                                      "first_arrival": arrived.isoformat()})
                entry["traced_in"] += traced
                entry["hop"] = min(entry["hop"], hop)
                outflows = []
                if hop <= max_hops:
                    for edge in self._load_edges(session, account, "out", None):
                        when = _parse(edge.timestamp) or _parse(edge.created_at)
                        if when is None or when < arrived or when > arrived + window:
                            continue
                        if edge.transaction_id in txn_ids or edge.receiver in path:
                            continue  # the payment that brought the money, or money going back up the chain
                        outflows.append((when, edge))
                outflows.sort(key=lambda item: (item[0], item[1].transaction_id))
                remaining, takes = traced, []
                for when, edge in outflows:
                    if remaining <= 0:
                        break
                    take = min(float(edge.amount), remaining)
                    remaining -= take
                    takes.append((when, edge, take))
                scattering = len(takes) >= 3 and sum(t for _, _, t in takes) >= 0.5 * traced
                forwarded = 0.0
                for when, edge, take in takes:
                    if take < min_share * traced and not scattering:
                        continue  # the holder's own spending, not the traced money
                    forwarded += take
                    paths.append({
                        "hops": hop,
                        "path": path + [edge.receiver],
                        "txn_ids": txn_ids + [edge.transaction_id],
                        "origin_amount": round(origin_amount, 2),
                        "final_amount": round(take, 2),
                        "value_retained_pct": round(100 * take / origin_amount, 1) if origin_amount else 0.0,
                        "last_hop_timestamp": edge.timestamp,
                    })
                    counter += 1
                    if counter > MAX_BRANCHES_PER_TRACE:
                        continue  # bound the work on very bushy graphs; the paths so far are reported
                    heapq.heappush(queue, (when, counter, edge.receiver, take, hop + 1, path + [edge.receiver],
                                           txn_ids + [edge.transaction_id]))
                entry["forwarded"] += forwarded
                entry["retained"] += traced - forwarded

        for entry in accounts.values():
            for key in ("traced_in", "forwarded", "retained"):
                entry[key] = round(entry[key], 2)
        holding = sorted((a for a in accounts.values() if a["retained"] > 0.005), key=lambda a: -a["retained"])
        return {
            "status": "TRACED",
            "method": "time-ordered, first-in-first-out (splits followed)",
            "origin_transaction_id": transaction_id,
            "origin_amount": round(origin_amount, 2),
            "max_hops": max_hops,
            "value_decay_threshold": min_share,
            "lookback_hours": lookback_hours,
            "layering_paths": sorted(paths, key=lambda p: p["hops"]),
            "accounts": sorted(accounts.values(), key=lambda a: (a["hop"], -a["traced_in"])),
            "still_held": holding,
            "recoverable_total": round(sum(a["retained"] for a in holding), 2),
            "accounts_touched": len(accounts) + 1,
            "traced_at": datetime.now(timezone.utc).isoformat(),
        }

    def external_accounts(self, trace_result: Dict) -> Set[str]:
        """Accounts the traced money reached at another bank (receiver_bank_code is not this bank's
        BANK_CODE / CONSORTIUM_MEMBER_ID). They cannot be held here: recall them instead (recall.py)."""
        from .models import Transaction

        own = os.getenv("BANK_CODE") or os.getenv("CONSORTIUM_MEMBER_ID") or ""
        if not own:
            return set()
        external: Set[str] = set()
        with Session(self.engine) as session:
            for path in trace_result.get("layering_paths", []):
                if not path.get("txn_ids"):
                    continue
                txn = session.get(Transaction, path["txn_ids"][-1])
                if txn and txn.receiver_bank_code and txn.receiver_bank_code.strip() != own:
                    external.add(path["path"][-1])
        return external

    def hold_traced_amounts(self, trace_result: Dict, case_reference: str = "", actor: Optional[str] = None,
                            days: Optional[float] = None, exclude: Set[str] = frozenset()) -> List[Dict]:
        """Block the traced money still in each account, for ``days`` (RECOVERY_HOLD_DAYS, default
        11, the MED 2.0 limit). Safer than freezing: a merchant or bystander paid with traced money
        keeps using the rest of their account. Accounts at other banks are skipped."""
        days = float(days if days is not None else os.getenv("RECOVERY_HOLD_DAYS", "11"))
        expires = (datetime.now(timezone.utc) + timedelta(days=max(days, 0.01))).isoformat()
        placed: List[Dict] = []
        exclude = set(exclude) | self.external_accounts(trace_result)
        from .models import Transaction
        from .tenancy import current_tenant

        with Session(self.engine) as session:
            # The hold belongs to the bank whose payment was traced, also when another bank's recall placed it
            origin = session.get(Transaction, trace_result["origin_transaction_id"])
            tenant = current_tenant() or (origin.tenant_id if origin else None)
            for entry in trace_result.get("still_held", [])[:50]:
                if entry["account"] in exclude or entry["retained"] <= 0:
                    continue
                hold = RecoveryHold(account_id=entry["account"], amount=entry["retained"],
                                    origin_transaction_id=trace_result["origin_transaction_id"],
                                    case_reference=case_reference or None, hop=entry["hop"], expires_at=expires,
                                    created_by=actor, tenant_id=tenant)
                session.add(hold)
                session.flush()
                placed.append({"id": hold.id, "account_id": hold.account_id, "amount": hold.amount,
                               "hop": hold.hop, "expires_at": expires})
            session.commit()
        return placed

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
                profile = by_account(session, AccountProfile, account_id)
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
