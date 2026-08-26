"""
Shadow / Champion-Challenger Replay
===================================
Before a challenger model takes live traffic, replay yesterday's real
decisions against it offline and quantify exactly what would have changed:

- agreement rate with the champion's stored decisions
- decision flips (would-block-now-approved and the reverse), which is the
  operational blast radius of promotion
- precision/recall against ground truth where analysts confirmed outcomes
  (REVERSED_BY_ANALYST = fraud, DISMISSED_BY_ANALYST = legitimate)

Replays run in a background thread; status/report are keyed by request_id.
"""
import logging
import os
import threading
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional

logger = logging.getLogger("sentinel.shadow_replay")

MAX_REPLAY_ITEMS = int(os.getenv("SHADOW_REPLAY_MAX_ITEMS", "5000"))


class ShadowReplayService:
    def __init__(self):
        self._jobs: Dict[str, Dict] = {}
        self._lock = threading.Lock()

    # ── Ground truth from analyst outcomes ──
    @staticmethod
    def _label_for_status(status: str) -> Optional[int]:
        if status == "REVERSED_BY_ANALYST":
            return 1
        if status == "DISMISSED_BY_ANALYST":
            return 0
        return None

    def start_replay(self, n_samples: int = 1000) -> str:
        n_samples = max(50, min(n_samples, MAX_REPLAY_ITEMS))
        request_id = uuid.uuid4().hex[:16]
        with self._lock:
            self._jobs[request_id] = {
                "request_id": request_id,
                "status": "RUNNING",
                "started_at": datetime.now(timezone.utc).isoformat(),
            }
        thread = threading.Thread(
            target=self._run,
            args=(request_id, n_samples),
            daemon=True,
            name=f"shadow-replay-{request_id}",
        )
        thread.start()
        return request_id

    def get_job(self, request_id: str) -> Optional[Dict]:
        with self._lock:
            job = self._jobs.get(request_id)
            return dict(job) if job else None

    def _set(self, request_id: str, **fields):
        with self._lock:
            if request_id in self._jobs:
                self._jobs[request_id].update(fields)

    def _run(self, request_id: str, n_samples: int):
        try:
            report = self.replay(n_samples)
            self._set(request_id, status="COMPLETED", finished_at=datetime.now(timezone.utc).isoformat(), **report)
        except Exception as exc:
            logger.exception("[SHADOW] Replay %s failed", request_id)
            self._set(request_id, status="FAILED", error=str(exc),
                     finished_at=datetime.now(timezone.utc).isoformat())

    def replay(self, n_samples: int = 1000) -> Dict:
        """
        Core replay logic (synchronous; exposed for tests). Uses only data
        already persisted by normal operation — no synthetic traffic.
        """
        from sqlmodel import Session, select
        from .database import engine
        from .models import Transaction, RiskAssessment, InvestigationReport
        from .feature_engineering import feature_extractor
        from .ml_pipeline import FEATURE_NAMES

        champion = self._load_champion()
        challenger = self._load_challenger()
        if challenger is None:
            raise RuntimeError("NO_CHALLENGER_TRAINED: train a candidate via /v1/admin/ml/ensemble/train first")

        with Session(engine) as session:
            assessments = list(session.exec(
                select(RiskAssessment).order_by(RiskAssessment.id.desc()).limit(n_samples)
            ).all())
            txn_ids = {a.transaction_id for a in assessments}
            txns = session.exec(
                select(Transaction).where(Transaction.transaction_id.in_(txn_ids))
            ).all() if txn_ids else []
            txn_by_id = {t.transaction_id: t for t in txns}
            reports = session.exec(select(InvestigationReport)).all()
            labels_by_txn = {}
            for rep in reports:
                label = self._label_for_status(rep.status)
                if label is not None:
                    labels_by_txn[rep.transaction_id] = label

        agreement = flips_to_block = flips_to_allow = compared = skipped = 0
        labeled_pairs = []  # (challenger_blocked, truth)

        for assessment in assessments:
            txn = txn_by_id.get(assessment.transaction_id)
            if txn is None:
                continue
            try:
                features = feature_extractor.extract_all_features(
                    amount=txn.amount, currency=txn.currency,
                    channel=getattr(txn, "channel", "WEB"),
                    timestamp=str(getattr(txn, "timestamp", "")) or "2024-01-01T00:00:00Z",
                    sender_id=txn.sender_id, receiver_id=txn.receiver_id,
                )
                vector = [float(features.get(f, 0.0)) for f in FEATURE_NAMES]

                champion_blocked = assessment.risk_score >= 50  # MFA/REVIEW band and above
                challenger_prob = challenger.predict_proba(vector)
            except Exception:
                skipped += 1
                continue
            challenger_blocked = challenger_prob > 0.5

            compared += 1
            if champion_blocked == challenger_blocked:
                agreement += 1
            elif challenger_blocked and not champion_blocked:
                flips_to_block += 1
            else:
                flips_to_allow += 1

            truth = labels_by_txn.get(txn.transaction_id)
            if truth is not None:
                labeled_pairs.append((challenger_blocked, truth))

        tp = sum(1 for p, y in labeled_pairs if p and y == 1)
        fp = sum(1 for p, y in labeled_pairs if p and y == 0)
        fn = sum(1 for p, y in labeled_pairs if not p and y == 1)
        precision = tp / max(tp + fp, 1)
        recall = tp / max(tp + fn, 1)

        return {
            "replayed_decisions": compared,
            "skipped_unscorable": skipped,
            "champion": champion or "rules_only_or_unknown",
            "agreement_rate": round(agreement / max(compared, 1), 4),
            "flips_would_block": flips_to_block,
            "flips_would_allow": flips_to_allow,
            "analyst_confirmed_labels": len(labeled_pairs),
            "challenger_precision_on_confirmed": round(precision, 4) if labeled_pairs else None,
            "challenger_recall_on_confirmed": round(recall, 4) if labeled_pairs else None,
            "promotion_guidance": (
                "INSUFFICIENT_CONFIRMED_LABELS: promote only after analyst review provides ground truth"
                if len(labeled_pairs) < 30 else (
                    "CANDIDATE_LOOKS_VIABLE" if precision >= 0.8 and abs(flips_to_allow - flips_to_block) / max(compared, 1) <= 0.2
                    else "REVIEW_FLIPS_BEFORE_PROMOTION"
                )
            ),
        }

    @staticmethod
    def _load_champion():
        """The live ML scorer's model, when trained."""
        try:
            from .ml_pipeline import fraud_trainer
            model = getattr(fraud_trainer, "model", None)
            return model if model is not None else None
        except Exception:
            return None

    @staticmethod
    def _load_challenger():
        """
        The most recently trained ensemble artifact. The ensemble singleton
        loads lazily; force a load from disk without promoting it anywhere.
        """
        try:
            from .ensemble_scorer import EnsembleScorer
            challenger = EnsembleScorer()
            challenger._load()
            return challenger if challenger.is_trained else None
        except Exception as exc:
            logger.warning("[SHADOW] Challenger load failed: %s", exc)
            return None


shadow_replay_service = ShadowReplayService()
