"""Custom block, watch and allow lists.

Lists let analysts act on intelligence immediately: block a mule account the
NIBSS Person of Interest portal just published, watch a suspicious device, or
allow-list a payroll beneficiary that keeps tripping rules. Entries can expire,
and every change is audited.

Matching is exact on a normalised value per entity type.
"""
import csv
import io
import threading
import time
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Dict, Iterable, List, Optional

from sqlmodel import Field, Session, SQLModel, select

from .database import engine


class ListType(str, Enum):
    BLOCK = "block"
    WATCH = "watch"
    ALLOW = "allow"


class EntityType(str, Enum):
    ACCOUNT = "account"
    DEVICE = "device"
    IP = "ip"
    BVN = "bvn"
    PHONE = "phone"
    TERMINAL = "terminal"


class ListEntry(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    list_type: str = Field(index=True)
    entity_type: str = Field(index=True)
    value: str
    reason: Optional[str] = None
    source: Optional[str] = None  # e.g. "NIBSS POI portal", "analyst"
    created_by: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: Optional[str] = None
    is_active: bool = True


def normalise(entity_type: str, value: str) -> str:
    value = (value or "").strip()
    if entity_type in (EntityType.ACCOUNT.value, EntityType.TERMINAL.value, EntityType.DEVICE.value):
        return value.upper()
    if entity_type == EntityType.PHONE.value:
        digits = "".join(ch for ch in value if ch.isdigit())
        return "0" + digits[3:] if digits.startswith("234") else digits
    return value.lower() if entity_type == EntityType.IP.value else value


class ListService:
    """In-memory snapshot of active entries, refreshed every few seconds."""

    def __init__(self, ttl_seconds: float = 5.0):
        self.ttl = ttl_seconds
        self._lock = threading.Lock()
        self._snapshot: Optional[Dict[tuple, Dict]] = None
        self._loaded_at = 0.0

    def invalidate(self) -> None:
        with self._lock:
            self._snapshot = None

    def _load(self) -> Dict[tuple, Dict]:
        with self._lock:
            if self._snapshot is not None and time.monotonic() - self._loaded_at < self.ttl:
                return self._snapshot
        now = datetime.now(timezone.utc).isoformat()
        snapshot: Dict[tuple, Dict] = {}
        try:
            with Session(engine) as session:
                for e in session.exec(select(ListEntry).where(ListEntry.is_active == True)).all():  # noqa: E712
                    if e.expires_at and e.expires_at < now:
                        continue
                    snapshot[(e.entity_type, e.value)] = {
                        "id": e.id, "list_type": e.list_type, "reason": e.reason, "source": e.source,
                    }
        except Exception:
            snapshot = {}
        with self._lock:
            self._snapshot = snapshot
            self._loaded_at = time.monotonic()
        return snapshot

    def match(self, candidates: Iterable[tuple]) -> List[Dict]:
        """candidates: (entity_type, raw_value, role) -> matched entries with role."""
        snapshot = self._load()
        hits = []
        for entity_type, raw, role in candidates:
            if not raw:
                continue
            entry = snapshot.get((entity_type, normalise(entity_type, raw)))
            if entry:
                hits.append({**entry, "entity_type": entity_type, "value": raw, "role": role})
        return hits

    # ─── CRUD ───
    def add(self, list_type: str, entity_type: str, value: str, reason: Optional[str] = None,
            source: Optional[str] = None, created_by: Optional[str] = None,
            expires_in_days: Optional[int] = None) -> ListEntry:
        list_type = ListType(list_type.lower()).value
        entity_type = EntityType(entity_type.lower()).value
        normalised = normalise(entity_type, value)
        if not normalised:
            raise ValueError("value is empty after normalisation")
        expires_at = (
            (datetime.now(timezone.utc) + timedelta(days=expires_in_days)).isoformat() if expires_in_days else None
        )
        with Session(engine) as session:
            existing = session.exec(select(ListEntry).where(
                ListEntry.entity_type == entity_type, ListEntry.value == normalised, ListEntry.is_active == True  # noqa: E712
            )).first()
            if existing:
                existing.list_type, existing.reason, existing.expires_at = list_type, reason, expires_at
                existing.source, existing.created_by = source or existing.source, created_by or existing.created_by
                entry = existing
            else:
                entry = ListEntry(list_type=list_type, entity_type=entity_type, value=normalised, reason=reason,
                                  source=source, created_by=created_by, expires_at=expires_at)
            session.add(entry)
            session.commit()
            session.refresh(entry)
        self.invalidate()
        return entry

    def remove(self, entry_id: int) -> bool:
        with Session(engine) as session:
            entry = session.get(ListEntry, entry_id)
            if not entry or not entry.is_active:
                return False
            entry.is_active = False
            session.add(entry)
            session.commit()
        self.invalidate()
        return True

    def list(self, list_type: Optional[str] = None, entity_type: Optional[str] = None,
             q: Optional[str] = None, limit: int = 200) -> List[ListEntry]:
        with Session(engine) as session:
            query = select(ListEntry).where(ListEntry.is_active == True)  # noqa: E712
            if list_type:
                query = query.where(ListEntry.list_type == list_type.lower())
            if entity_type:
                query = query.where(ListEntry.entity_type == entity_type.lower())
            if q:
                query = query.where(ListEntry.value.contains(q.strip().upper()) | ListEntry.value.contains(q.strip()))
            return list(session.exec(query.order_by(ListEntry.id.desc()).limit(limit)).all())

    def import_csv(self, text: str, list_type: str, source: Optional[str], created_by: Optional[str]) -> Dict:
        """CSV columns: entity_type,value[,reason][,expires_in_days]. Header row optional."""
        added, errors = 0, []
        for i, row in enumerate(csv.reader(io.StringIO(text)), start=1):
            if not row or not any(c.strip() for c in row):
                continue
            if i == 1 and row[0].strip().lower() in ("entity_type", "type"):
                continue
            try:
                entity_type, value = row[0], row[1]
                reason = row[2].strip() if len(row) > 2 and row[2].strip() else None
                days = int(row[3]) if len(row) > 3 and row[3].strip() else None
                self.add(list_type, entity_type, value, reason=reason, source=source,
                         created_by=created_by, expires_in_days=days)
                added += 1
            except (IndexError, ValueError) as exc:
                errors.append({"line": i, "error": str(exc) or "invalid row"})
            if len(errors) > 50:
                break
        return {"added": added, "errors": errors}


list_service = ListService()
