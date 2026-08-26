"""
Bulk / Batch Scoring
====================
Corporate banking and partner integrations need overnight file scoring:
50k historical transactions screened asynchronously with a progress handle.

Design:
- POST submits a bounded batch (BULK_MAX_ITEMS) and returns a request_id.
- A background thread scores items sequentially with the same rule engine
  the synchronous path uses — identical decisions, no shortcut math.
- Per-item results live in a bounded in-memory store (documented lifetime);
  the durable summary lives in the bulk_job table for audit.
"""
import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlmodel import Field, SQLModel, Session

logger = logging.getLogger("sentinel.bulk")

MAX_ITEMS = int(os.getenv("BULK_MAX_ITEMS", "10000"))
MAX_INMEMORY_RESULTS = int(os.getenv("BULK_MAX_INMEMORY_RESULTS", "20000"))


class BulkJob(SQLModel, table=True):
    """Durable summary of one batch scoring run."""
    __tablename__ = "bulk_job"

    request_id: str = Field(primary_key=True)
    total_items: int = 0
    processed: int = 0
    flagged: int = 0
    failed_items: int = 0
    status: str = "QUEUED"          # QUEUED | RUNNING | COMPLETED | FAILED
    error: str = ""
    submitted_by: str = "api"
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: Optional[str] = None


class BulkScoringService:
    def __init__(self):
        self._results: Dict[str, List[Dict]] = {}
        self._lock = threading.Lock()

    def submit(self, transactions: List[Dict], submitted_by: str = "api") -> Dict:
        from .database import engine
        if not transactions:
            raise ValueError("EMPTY_BATCH")
        if len(transactions) > MAX_ITEMS:
            raise ValueError(f"BATCH_TOO_LARGE: max {MAX_ITEMS} items")

        request_id = uuid.uuid4().hex[:16]
        job = BulkJob(
            request_id=request_id,
            total_items=len(transactions),
            status="QUEUED",
            submitted_by=submitted_by,
        )
        with Session(engine) as session:
            session.add(job)
            session.commit()

        thread = threading.Thread(
            target=self._run,
            args=(request_id, transactions),
            daemon=True,
            name=f"bulk-score-{request_id}",
        )
        thread.start()
        return {
            "request_id": request_id,
            "status": "QUEUED",
            "total_items": len(transactions),
            "max_items": MAX_ITEMS,
        }

    def _run(self, request_id: str, transactions: List[Dict]):
        from .database import engine
        from .scorers import Scorer
        from .models import Transaction as TxnModel

        scorer = Scorer()
        results: List[Dict] = []

        def _set(**fields):
            with Session(engine) as session:
                job = session.get(BulkJob, request_id)
                if job is None:
                    return
                for key, value in fields.items():
                    setattr(job, key, value)
                session.add(job)
                session.commit()

        try:
            _set(status="RUNNING")
            flagged = failed = 0
            for index, item in enumerate(transactions):
                try:
                    txn = TxnModel(**item)
                    score, flags = scorer.calculate_risk(txn)
                    level, action = scorer.get_recommendation(score)
                    is_flagged = score >= 30 or bool(flags)
                    flagged += is_flagged
                    results.append({
                        "index": index,
                        "transaction_id": txn.transaction_id,
                        "risk_score": round(float(score), 2),
                        "risk_level": level.value if hasattr(level, "value") else str(level),
                        "recommended_action": action.value if hasattr(action, "value") else str(action),
                        "flags": flags,
                    })
                except Exception as item_exc:
                    failed += 1
                    results.append({
                        "index": index,
                        "error": f"INVALID_ITEM: {item_exc}",
                    })
                if (index + 1) % 500 == 0:
                    _set(processed=index + 1, flagged=flagged, failed_items=failed)

            _set(
                status="COMPLETED",
                processed=len(transactions),
                flagged=flagged,
                failed_items=failed,
                completed_at=datetime.now(timezone.utc).isoformat(),
            )
            with self._lock:
                # Bound memory; oldest completed jobs' details drop first.
                if len(self._results) > 5:
                    oldest = next(iter(self._results))
                    del self._results[oldest]
                self._results[request_id] = results[:MAX_INMEMORY_RESULTS]
            logger.info("[BULK] Job %s complete: %d items, %d flagged", request_id, len(transactions), flagged)
        except Exception as exc:
            logger.exception("[BULK] Job %s failed", request_id)
            _set(status="FAILED", error=str(exc), completed_at=datetime.now(timezone.utc).isoformat())

    def get_job(self, request_id: str) -> Optional[Dict]:
        from .database import engine
        with Session(engine) as session:
            job = session.get(BulkJob, request_id)
            if job is None:
                return None
            return {
                "request_id": job.request_id,
                "total_items": job.total_items,
                "processed": job.processed,
                "flagged": job.flagged,
                "failed_items": job.failed_items,
                "status": job.status,
                "error": job.error,
                "created_at": job.created_at,
                "completed_at": job.completed_at,
            }

    def get_results_page(self, request_id: str, offset: int = 0, limit: int = 100) -> Optional[List[Dict]]:
        with self._lock:
            results = self._results.get(request_id)
        if results is None:
            return None
        limit = min(max(limit, 1), 1000)
        return results[offset:offset + limit]


bulk_scoring_service = BulkScoringService()
