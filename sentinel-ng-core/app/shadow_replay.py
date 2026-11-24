"""
Shadow / Champion-Challenger Replay
===================================
Before a candidate model takes live traffic, replay recent real decisions against it
offline and quantify exactly what would have changed:

- agreement with the stored decisions (what the live pipeline actually did)
- decision flips (would-flag-now-approved and the reverse): the operational blast radius
  of promotion
- precision/recall against ground truth where analysts or disputes confirmed the outcome
  (the same labels the registry trains on)

The challenger is an outcome-trained candidate from ``model_registry`` (the newest one, or
a named version), fed exactly the features it was trained on: the stored decision's reason
codes, amount, time and channel. Only stored data is read; nothing is written except the
replay report, which is kept in the database so any replica can serve it.
"""
import io
import json
import logging
import os
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlmodel import Field, Session, SQLModel, select

logger = logging.getLogger("sentinel.shadow_replay")

MAX_REPLAY_ITEMS = int(os.getenv("SHADOW_REPLAY_MAX_ITEMS", "5000"))
FLAG_PROBABILITY = float(os.getenv("SHADOW_REPLAY_FLAG_PROBABILITY", "0.5"))


class ShadowReplayRun(SQLModel, table=True):
    """One replay and its report."""
    __tablename__ = "shadow_replay_run"
    request_id: str = Field(primary_key=True, max_length=32)
    status: str = Field(default="COMPLETED", max_length=16)
    challenger: Optional[str] = Field(default=None, max_length=40)
    report: str = "{}"
    error: Optional[str] = None
    started_by: Optional[str] = Field(default=None, max_length=128)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat(), max_length=40)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class ShadowReplayService:
    # ── Ground truth from analyst outcomes (kept for callers of the 2.5 API) ──
    @staticmethod
    def _label_for_status(status: str) -> Optional[int]:
        if status == "REVERSED_BY_ANALYST":
            return 1
        if status == "DISMISSED_BY_ANALYST":
            return 0
        return None

    def start_replay(self, n_samples: int = 1000, version: Optional[str] = None,
                     started_by: Optional[str] = None) -> str:
        """Run a replay and store its report; returns the request id. A replay of at most
        SHADOW_REPLAY_MAX_ITEMS stored decisions takes well under a second, so it runs inline."""
        from .database import engine

        request_id = uuid.uuid4().hex[:16]
        run = ShadowReplayRun(request_id=request_id, started_by=started_by)
        try:
            report = self.replay(n_samples=n_samples, version=version)
            run.challenger = report.get("challenger")
            run.report = json.dumps(report, default=str)
        except Exception as exc:
            logger.warning("[SHADOW] Replay %s failed: %s", request_id, exc)
            run.status, run.error = "FAILED", str(exc)[:500]
        with Session(engine) as session:
            session.add(run)
            session.commit()
        return request_id

    def get_job(self, request_id: str) -> Optional[Dict]:
        from .database import engine

        with Session(engine) as session:
            run = session.get(ShadowReplayRun, request_id)
            if run is None:
                return None
            body = {"request_id": run.request_id, "status": run.status, "challenger": run.challenger,
                    "started_by": run.started_by, "created_at": run.created_at}
            if run.error:
                body["error"] = run.error
            body.update(json.loads(run.report or "{}"))
            return body

    @staticmethod
    def _challenger(session: Session, version: Optional[str]):
        from .model_registry import ModelVersion

        query = select(ModelVersion)
        if version:
            query = query.where(ModelVersion.version == version)
        else:
            query = query.where(ModelVersion.status == "candidate").order_by(ModelVersion.created_at.desc())
        mv = session.exec(query).first()
        if mv is None:
            raise RuntimeError("NO_CHALLENGER: train a candidate with POST /v1/admin/models/train first"
                               if not version else f"Model version {version} not found")
        blob = mv.artifact
        if blob is None and mv.path and os.path.exists(mv.path):
            with open(mv.path, "rb") as handle:
                blob = handle.read()
        import hashlib

        if blob is None or hashlib.sha256(blob).hexdigest() != mv.sha256:
            raise RuntimeError(f"Model {mv.version} has no intact stored artifact")
        from . import artifact_signing

        refused = artifact_signing.check(mv.version, blob, mv.signature)
        if refused is not None:
            raise RuntimeError(f"Model {mv.version} is not loaded: {refused}")
        import joblib

        bundle = joblib.load(io.BytesIO(blob))
        return mv.version, bundle["model"], bundle["codes"]

    def replay(self, n_samples: int = 1000, version: Optional[str] = None) -> Dict:
        """Core replay logic (synchronous; exposed for tests)."""
        from .database import engine
        from .decisioning import stored_reasons
        from .model_registry import featurize, label_outcomes
        from .models import RiskAssessment, Transaction

        n_samples = max(1, min(int(n_samples), MAX_REPLAY_ITEMS))
        with Session(engine) as session:
            challenger_version, model, codes = self._challenger(session, version)
            rows = session.exec(
                select(RiskAssessment, Transaction)
                .join(Transaction, Transaction.transaction_id == RiskAssessment.transaction_id)
                .order_by(RiskAssessment.id.desc()).limit(n_samples)
            ).all()
            labels = label_outcomes(session, {t.transaction_id for _, t in rows})

        agreement = flips_to_flag = flips_to_allow = compared = skipped = 0
        labeled_pairs: List = []  # (challenger_flags, truth)
        for assessment, txn in rows:
            try:
                x = featurize(txn.amount, txn.timestamp, txn.channel, stored_reasons(assessment), codes)
                probability = float(model.predict_proba([x])[0][1])
            except Exception:
                skipped += 1
                continue
            action = getattr(assessment.recommended_action, "value", assessment.recommended_action)
            stored_flagged = action != "APPROVE"
            challenger_flagged = probability >= FLAG_PROBABILITY
            compared += 1
            if stored_flagged == challenger_flagged:
                agreement += 1
            elif challenger_flagged:
                flips_to_flag += 1
            else:
                flips_to_allow += 1
            truth = labels.get(txn.transaction_id)
            if truth is not None:
                labeled_pairs.append((challenger_flagged, truth))

        tp = sum(1 for p, y in labeled_pairs if p and y == 1)
        fp = sum(1 for p, y in labeled_pairs if p and y == 0)
        fn = sum(1 for p, y in labeled_pairs if not p and y == 1)
        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)
        return {
            "challenger": challenger_version,
            "replayed_decisions": compared,
            "skipped_unscorable": skipped,
            "champion": "stored_decisions",
            "flag_probability": FLAG_PROBABILITY,
            "agreement_rate": round(agreement / max(compared, 1), 4),
            "flips_would_flag": flips_to_flag,
            "flips_would_allow": flips_to_allow,
            # 2.5 field names, kept for existing dashboards
            "flips_would_block": flips_to_flag,
            "analyst_confirmed_labels": len(labeled_pairs),
            "challenger_precision_on_confirmed": round(precision, 4) if labeled_pairs else None,
            "challenger_recall_on_confirmed": round(recall, 4) if labeled_pairs else None,
            "promotion_guidance": (
                "INSUFFICIENT_CONFIRMED_LABELS: promote only after analyst review provides ground truth"
                if len(labeled_pairs) < 30 else (
                    "CANDIDATE_LOOKS_VIABLE"
                    if precision >= 0.8 and abs(flips_to_allow - flips_to_flag) / max(compared, 1) <= 0.2
                    else "REVIEW_FLIPS_BEFORE_PROMOTION"
                )
            ),
        }


shadow_replay_service = ShadowReplayService()
