"""
Entity Resolution
=================
Links accounts into clusters through shared identifiers (devices, IPs,
emails, phone numbers). Shared-device discovery is the single highest-signal
fraud feature in consumer fraud: one handset operating 14 "different"
customers is a fraud ring regardless of what each individual transaction
looks like.

Clustering uses union-find over the identifier graph — two accounts are in
the same cluster iff they share at least one identifier. Clusters are
computed on demand from the link table (no stale in-memory state).
"""
import logging
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set

from sqlmodel import Field, SQLModel, Session, select

from .database import engine
from .models import Transaction

logger = logging.getLogger("sentinel.entity_resolution")

# A cluster above this size stops being "shared device" and becomes
# "shared infrastructure" (telco NAT, cyber café) — flagged differently.
INFRASTRUCTURE_CLUSTER_SIZE = int(__import__("os").getenv("ENTITY_INFRASTRUCTURE_CLUSTER_SIZE", "25"))


class EntityLink(SQLModel, table=True):
    """An observed association between an account and an identifier."""
    __tablename__ = "entity_link"

    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True)
    identifier_type: str = Field(index=True)   # DEVICE | IP | EMAIL | PHONE
    identifier_value: str = Field(index=True)  # normalized value (hashed for IP/EMAIL/PHONE)
    first_seen: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    source: str = "transaction"                # transaction | registration | manual
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

class EntityResolutionService:
    """Identifier linking + union-find clustering over the entity graph."""

    def __init__(self, engine=engine):
        self.engine = engine

    # ── Identifier normalization ──
    @staticmethod
    def _normalize(identifier_type: str, raw_value: Optional[str]) -> Optional[str]:
        if not raw_value or not raw_value.strip():
            return None
        value = raw_value.strip().lower()
        if identifier_type in ("IP", "EMAIL", "PHONE"):
            # PII minimization: only the keyed hash is persisted for direct
            # identifiers; devices fingerprints are already opaque.
            import hashlib

            from .config import hashing_key
            pepper = hashing_key("ENTITY_LINK_PEPPER").decode()
            return hashlib.sha256(f"{identifier_type}:{pepper}:{value}".encode()).hexdigest()
        return value

    @staticmethod
    def _candidates(identifier_type: str, raw_value: Optional[str]) -> List[str]:
        """Stored forms of a value under the current and previous peppers (ENTITY_LINK_PEPPER_PREVIOUS)."""
        current = EntityResolutionService._normalize(identifier_type, raw_value)
        if not current:
            return []
        if identifier_type not in ("IP", "EMAIL", "PHONE"):
            return [current]
        import hashlib

        from .config import hashing_keys
        value = (raw_value or "").strip().lower()
        out = [current]
        for key in hashing_keys("ENTITY_LINK_PEPPER")[1:]:
            h = hashlib.sha256(f"{identifier_type}:{key.decode()}:{value}".encode()).hexdigest()
            if h not in out:
                out.append(h)
        return out

    def _link(self, session: Session, account_id: str, identifier_type: str,
              normalized_value: str, source: str, candidates: Optional[List[str]] = None) -> bool:
        """Create or refresh one link; True when it is new under the current pepper.

        During a pepper rotation the account keeps a row for every version of the hash (current and
        ENTITY_LINK_PEPPER_PREVIOUS): clusters compare stored hashes exactly, so this account still matches
        accounts last seen under the old pepper as well as new ones. Rows under a retired pepper stop being
        written once it is removed and age out with retention."""
        values = list(dict.fromkeys([normalized_value, *(candidates or [])]))
        rows = {r.identifier_value: r for r in session.exec(
            select(EntityLink)
            .where(EntityLink.account_id == account_id)
            .where(EntityLink.identifier_type == identifier_type)
            .where(EntityLink.identifier_value.in_(values))
        ).all()}
        now = datetime.now(timezone.utc)
        for value in values:
            existing = rows.get(value)
            if existing is None:
                session.add(EntityLink(account_id=account_id, identifier_type=identifier_type,
                                       identifier_value=value, source=source))
                continue
            # Refresh at most hourly: rewriting last_seen on every payment cost an UPDATE and a commit per
            # identifier per payment, for a timestamp only read at day granularity.
            try:
                seen = datetime.fromisoformat(str(existing.last_seen).replace("Z", "+00:00"))
                seen = seen if seen.tzinfo else seen.replace(tzinfo=timezone.utc)
                stale = now - seen >= timedelta(hours=1)
            except (TypeError, ValueError):
                stale = True
            if stale:
                existing.last_seen = now.isoformat()
                session.add(existing)
        session.flush()        # a repeated identifier in the same batch must find these rows
        return normalized_value not in rows

    def link_identifiers(self, links: List[Dict], source: str = "manual") -> Dict[str, int]:
        """
        Bulk-link identifiers. Each item: {account_id, identifier_type,
        value}. Types: DEVICE, IP, EMAIL, PHONE. Returns counts.
        """
        # Counted as they are made: the old version loaded the whole table twice to count rows, which made
        # every scored payment slower as the table grew.
        added = refreshed = 0
        with Session(self.engine) as session:
            for item in links:
                account_id = (item.get("account_id") or "").strip()
                itype = (item.get("identifier_type") or "").strip().upper()
                candidates = self._candidates(itype, item.get("value"))
                normalized = candidates[0] if candidates else None
                if not account_id or not normalized:
                    continue
                if self._link(session, account_id, itype, normalized, source, candidates):
                    added += 1
                else:
                    refreshed += 1
            session.commit()
        return {"links_added": added, "links_refreshed": refreshed}

    def link_from_transaction(self, txn: Transaction) -> None:
        """Best-effort auto-linking on the scoring path — never blocks scoring.

        The device and IP in a payment belong to the session that made it: the payer for an
        outflow, the bank's own customer (the receiver) for an inflow. Linking the counterparty
        too would tie every payee to all of its payers' devices, so every merchant would look
        like shared infrastructure.
        """
        try:
            inflow = (getattr(txn, "direction", None) or "outflow") == "inflow"
            account_id = txn.receiver_id if inflow else txn.sender_id
            if not account_id:
                return
            links = []
            if txn.device_fingerprint:
                links.append({"account_id": account_id, "identifier_type": "DEVICE", "value": txn.device_fingerprint})
            if txn.hardware_imei:
                links.append({"account_id": account_id, "identifier_type": "DEVICE", "value": txn.hardware_imei})
            if txn.ip_address:
                links.append({"account_id": account_id, "identifier_type": "IP", "value": txn.ip_address})
            if links:
                self.link_identifiers(links, source="transaction")
        except Exception as exc:
            logger.warning("[ENTITY] Auto-link skipped for %s: %s", txn.transaction_id, exc)

    def get_cluster(self, account_id: str) -> Dict:
        """
        Return the full cluster containing this account via union-find over
        shared identifiers, including WHICH identifiers connect them.
        """
        with Session(self.engine) as session:
            all_links = session.exec(
                select(EntityLink).where(EntityLink.account_id == account_id)
            ).all()
            if not all_links:
                return {
                    "account_id": account_id,
                    "cluster_size": 1,
                    "linked_accounts": [],
                    "shared_identifiers": [],
                    "classification": "NO_LINKS_OBSERVED",
                }

            seed_ids = {(l.identifier_type, l.identifier_value) for l in all_links}

            # Fetch every link sharing any of the seed identifiers.
            related: List[EntityLink] = []
            for itype, ivalue in list(seed_ids)[:200]:  # bound the IN-clause fan-out
                related.extend(session.exec(
                    select(EntityLink)
                    .where(EntityLink.identifier_type == itype)
                    .where(EntityLink.identifier_value == ivalue)
                ).all())

            parent: Dict[str, str] = {}

            def find(x: str) -> str:
                while parent.setdefault(x, x) != x:
                    parent[x] = parent[parent[x]]
                    x = parent[x]
                return x

            def union(a: str, b: str):
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)

            identifier_to_accounts: Dict[tuple, Set[str]] = defaultdict(set)
            for link in related:
                union(link.account_id, link.account_id)
                identifier_to_accounts[(link.identifier_type, link.identifier_value)].add(link.account_id)

            for (itype, ivalue), accounts in identifier_to_accounts.items():
                if (itype, ivalue) in seed_ids or len(accounts) > 1:
                    accounts_list = sorted(accounts)
                    for other in accounts_list[1:]:
                        union(accounts_list[0], other)

            root = find(account_id)
            cluster_members = sorted(a for a in parent.keys() if find(a) == root)

            shared = []
            for (itype, ivalue), accounts in identifier_to_accounts.items():
                cluster_member_overlap = set(accounts) & set(cluster_members)
                if len(cluster_member_overlap) >= 2 and (itype, ivalue) in seed_ids:
                    shared.append({
                        "identifier_type": itype,
                        "identifier_hash": ivalue[:16] + ("…" if len(ivalue) > 16 else ""),
                        "linked_accounts": len(cluster_member_overlap),
                    })

            linked_accounts = [a for a in cluster_members if a != account_id]

            if len(cluster_members) >= INFRASTRUCTURE_CLUSTER_SIZE:
                classification = "SHARED_INFRASTRUCTURE"
            elif len(cluster_members) > 1:
                classification = "LINKED_CLUSTER"
            else:
                classification = "ISOLATED"

            return {
                "account_id": account_id,
                "cluster_size": len(cluster_members),
                "linked_accounts": linked_accounts[:100],
                "shared_identifiers": sorted(shared, key=lambda s: -s["linked_accounts"])[:20],
                "classification": classification,
                "risk_note": (
                    "Cluster exceeds infrastructure threshold; device-sharing signal is weak."
                    if classification == "SHARED_INFRASTRUCTURE"
                    else "Accounts share at least one unique identifier."
                    if classification == "LINKED_CLUSTER"
                    else ""
                ),
            }


entity_resolution = EntityResolutionService()
