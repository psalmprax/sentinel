"""
Bulk / Batch Scoring
====================
Corporate banking and partner integrations need overnight file scoring:
50k historical transactions screened asynchronously with a progress handle.

Design:
- POST submits a bounded batch (BULK_MAX_ITEMS) and returns a request_id.
- A background thread scores each item with the live decision pipeline and the rules in
  force (lists, velocity, consortium, screening, ML, policy), so a batch decision is the
  decision /v1/score would give. Nothing is stored about the items themselves: no
  transactions, assessments, cases or history updates.
- Per-item results are stored with the job (bounded by BULK_MAX_STORED_RESULTS), so any
  worker can serve them and they survive restarts. Jobs interrupted by a restart are marked
  FAILED at start-up rather than left RUNNING for ever.
- The submitting tenant's scope applies inside the worker thread.
"""
import contextvars
import json
import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlmodel import Field, SQLModel, Session

logger = logging.getLogger("sentinel.bulk")

MAX_ITEMS = int(os.getenv("BULK_MAX_ITEMS", "10000"))
MAX_STORED_RESULTS = int(os.getenv("BULK_MAX_STORED_RESULTS", os.getenv("BULK_MAX_INMEMORY_RESULTS", "20000")))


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
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    results: Optional[str] = None   # JSON list of per-item results (bounded)



class BulkScoringService:
    def submit(self, transactions: List[Dict], submitted_by: str = "api") -> Dict:
        from .database import engine
        if not transactions:
            raise ValueError("EMPTY_BATCH")
        if len(transactions) > MAX_ITEMS:
            raise ValueError(f"BATCH_TOO_LARGE: max {MAX_ITEMS} items")

        request_id = uuid.uuid4().hex[:16]
        job = BulkJob(request_id=request_id, total_items=len(transactions), status="QUEUED",
                      submitted_by=submitted_by or "api")
        with Session(engine) as session:
            session.add(job)  # stamped with the caller's tenant by tenancy
            session.commit()

        # Run with the caller's context, so tenant scoping applies to every query in the thread.
        ctx = contextvars.copy_context()
        thread = threading.Thread(target=ctx.run, args=(self._run, request_id, transactions), daemon=True,
                                  name=f"bulk-score-{request_id}")
        thread.start()
        return {"request_id": request_id, "status": "QUEUED", "total_items": len(transactions),
                "max_items": MAX_ITEMS}

    @staticmethod
    def _set(request_id: str, **fields) -> None:
        from .database import engine
        with Session(engine) as session:
            job = session.get(BulkJob, request_id)
            if job is None:
                return
            for key, value in fields.items():
                setattr(job, key, value)
            session.add(job)
            session.commit()

    def _run(self, request_id: str, transactions: List[Dict]):
        from .database import engine
        from .decisioning import decision_engine
        from .models import Transaction as TxnModel
        from .rules_engine import rules_provider

        results: List[Dict] = []
        try:
            self._set(request_id, status="RUNNING")
            flagged = failed = 0
            with Session(engine) as session:
                rules = rules_provider.get(session)
                for index, item in enumerate(transactions):
                    try:
                        txn = TxnModel(**item)
                        decision = decision_engine.decide(session, txn, rules)
                        session.rollback()  # release the per-customer lock; nothing was written
                        is_flagged = decision.action.value != "APPROVE"
                        flagged += is_flagged
                        results.append({
                            "index": index,
                            "transaction_id": txn.transaction_id,
                            "risk_score": round(float(decision.score), 2),
                            "risk_level": decision.level.value,
                            "recommended_action": decision.action.value,
                            "flags": decision.flags,
                            "reason_codes": [r["code"] for r in decision.reasons],
                        })
                    except Exception as item_exc:
                        session.rollback()
                        failed += 1
                        results.append({"index": index, "error": f"INVALID_ITEM: {item_exc}"[:300]})
                    if (index + 1) % 500 == 0:
                        self._set(request_id, processed=index + 1, flagged=flagged, failed_items=failed)

            self._set(request_id, status="COMPLETED", processed=len(transactions), flagged=flagged,
                      failed_items=failed, completed_at=datetime.now(timezone.utc).isoformat(),
                      results=json.dumps(results[:MAX_STORED_RESULTS], default=str))
            logger.info("[BULK] Job %s complete: %d items, %d flagged", request_id, len(transactions), flagged)
        except Exception as exc:
            logger.exception("[BULK] Job %s failed", request_id)
            self._set(request_id, status="FAILED", error=str(exc)[:500],
                      completed_at=datetime.now(timezone.utc).isoformat())

    @staticmethod
    def fail_interrupted_jobs() -> int:
        """At start-up: jobs left QUEUED/RUNNING by a previous process can never finish."""
        from sqlalchemy import update

        from .database import engine
        with Session(engine) as session:
            n = session.execute(update(BulkJob).where(BulkJob.status.in_(["QUEUED", "RUNNING"]))
                                .values(status="FAILED", error="Interrupted by a restart; submit the batch again",
                                        completed_at=datetime.now(timezone.utc).isoformat())).rowcount
            session.commit()
        return n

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
                "submitted_by": job.submitted_by,
                "created_at": job.created_at,
                "completed_at": job.completed_at,
            }

    def get_results_page(self, request_id: str, offset: int = 0, limit: int = 100) -> Optional[List[Dict]]:
        from .database import engine
        with Session(engine) as session:
            job = session.get(BulkJob, request_id)
            if job is None or job.status != "COMPLETED" or not job.results:
                return None
            results = json.loads(job.results)
        limit = min(max(limit, 1), 1000)
        offset = max(offset, 0)
        return results[offset:offset + limit]


bulk_scoring_service = BulkScoringService()
