"""Models trained on this bank's own outcomes, with a versioned registry and promotion gate.

The only model in the platform: trained on what the bank actually knows, promoted under
/v1/admin/models, and the only one that adds to scores (the synthetic-data pipeline was removed in 2.10).

Labels
  fraud (1)  investigations an analyst reversed; disputes approved or refunded
             (disputes catch the fraud the rules missed)
  legit (0)  investigations an analyst dismissed; disputes denied; and, if
             ``include_unreviewed`` is on, transactions older than
             ``maturity_days`` that were never alerted or disputed. These are
             *inferred*, not confirmed (fraud can be reported late or never):
             each row records its provenance, and they are used for training only.

Features are computed from the decision's own reason codes (points per signal),
amount, hour and channel. Serving uses the same function on the live reasons, so
there is no training/serving skew.

Evaluation is out-of-time: the newest 25% of labelled transactions are held out, and
only their confirmed outcomes are scored. The candidate is compared with the rule
score on the same hold-out (ROC AUC, PR AUC, and fraud caught at the same alert
volume). It can only become a candidate for promotion with at least MIN_TEST_FRAUD
confirmed fraud cases in the hold-out and a PR AUC gain over the rules whose whole
95% bootstrap interval is above zero: a better point estimate on a handful of cases
is not evidence.
"""
import hashlib
import json
import logging
import math
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import io
import time

from sqlalchemy import Column, LargeBinary
from sqlmodel import Field, Session, SQLModel, select

from . import artifact_signing

logger = logging.getLogger("sentinel.models")

REGISTRY_DIR = Path(os.getenv("MODEL_DIR", "/tmp/sentinel_models")) / "registry"  # nosec B108 - legacy location; see config.py
CHAMPION_RECHECK_SECONDS = float(os.getenv("CHAMPION_RECHECK_SECONDS", "30"))
MIN_LABELS = int(os.getenv("MODEL_MIN_LABELS", "200"))
MIN_TEST_FRAUD = int(os.getenv("MODEL_MIN_TEST_FRAUD", "30"))
BOOTSTRAP_ROUNDS = int(os.getenv("MODEL_BOOTSTRAP_ROUNDS", "500"))
# How much of the rules' PR AUC on all matured payments (unreviewed counted as legitimate) a model may lose
# while it gains on confirmed outcomes: a fraction, so it scales with how rare fraud is. Confirmed outcomes are
# mostly payments the rules alerted on plus disputed misses, so they alone favour a model that ranks against
# the rules. The population check leans the other way: fraud nobody reported counts as legitimate there.
NONINFERIORITY_MARGIN = float(os.getenv("MODEL_NONINFERIORITY_MARGIN", "0.1"))
CHANNELS = ["MOBILE", "WEB", "USSD", "POS", "ATM", "SWIFT"]
EXCLUDED_CODES = {"ML_MODEL_SIGNAL"}


class ModelVersion(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    version: str = Field(index=True, unique=True, max_length=40)
    status: str = Field(default="candidate", max_length=16)  # candidate, champion, retired, rejected
    algorithm: str = Field(max_length=40)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    created_by: Optional[str] = None
    promoted_at: Optional[str] = None
    promoted_by: Optional[str] = None
    n_train: int = 0
    n_test: int = 0
    n_fraud: int = 0
    data_from: Optional[str] = None
    data_to: Optional[str] = None
    metrics: str = "{}"
    features: str = "[]"
    path: Optional[str] = None
    sha256: Optional[str] = None
    signature: Optional[str] = Field(default=None, max_length=64)   # HMAC with MODEL_SIGNING_KEY (artifact_signing)
    notes: Optional[str] = None
    # The serialised model itself, so every replica loads the same bytes (a file on one pod's
    # disk is invisible to the others). ``path`` remains for models trained before 2.6.
    artifact: Optional[bytes] = Field(default=None, sa_column=Column(LargeBinary, nullable=True))


# ─────────────────────────────── Features ───────────────────────────────

def feature_names(codes: List[str]) -> List[str]:
    return [f"reason:{c}" for c in codes] + ["log_amount", "hour_sin", "hour_cos"] + [f"channel:{c}" for c in CHANNELS] + ["channel:OTHER"]


def featurize(amount: float, timestamp: Optional[str], channel: Optional[str],
              reasons: List[Dict[str, Any]], codes: List[str]) -> List[float]:
    points: Dict[str, float] = {}
    for r in reasons:
        if r["code"] not in EXCLUDED_CODES:
            points[r["code"]] = points.get(r["code"], 0.0) + float(r["points"])
    hour = 12
    try:
        hour = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00")).hour
    except (TypeError, ValueError):
        pass
    ch = (channel or "").upper()
    return ([points.get(c, 0.0) for c in codes]
            + [math.log1p(max(0.0, float(amount or 0))), math.sin(2 * math.pi * hour / 24), math.cos(2 * math.pi * hour / 24)]
            + [1.0 if ch == c else 0.0 for c in CHANNELS] + [0.0 if ch in CHANNELS else 1.0])


# ─────────────────────────────── Dataset ───────────────────────────────

def _outcome_labels(session: Session, txn_ids: Optional[set] = None):
    """Confirmed outcomes ``{transaction_id: 1 fraud | 0 legitimate}`` and their sources.

    Analyst reversals and approved disputes mean fraud; dismissals and denied disputes mean
    legitimate. Confirmed fraud wins over an earlier dismissal.
    """
    from .claims import FraudClaim
    from .models import InvestigationReport

    labels: Dict[str, int] = {}
    sources = {"analyst_fraud": 0, "analyst_legit": 0, "audit_sample_fraud": 0, "audit_sample_legit": 0,
               "dispute_fraud": 0, "dispute_legit": 0, "recall_inbound_fraud": 0, "unreviewed_legit": 0}

    for txn_id, status, kind in session.exec(select(InvestigationReport.transaction_id, InvestigationReport.status,
                                                    InvestigationReport.liability_assignment)).all():
        prefix = "audit_sample" if kind == "AUDIT_SAMPLE" else "analyst"
        if status == "REVERSED_BY_ANALYST":
            labels[txn_id] = 1
            sources[f"{prefix}_fraud"] += 1
        elif status == "DISMISSED_BY_ANALYST":
            labels.setdefault(txn_id, 0)
            sources[f"{prefix}_legit"] += 1
    for txn_id, status in session.exec(select(FraudClaim.transaction_id, FraudClaim.status)).all():
        if status in ("APPROVED", "REFUNDED"):
            labels[txn_id] = 1  # confirmed fraud wins over an earlier dismissal
            sources["dispute_fraud"] += 1
        elif status == "DENIED":
            labels.setdefault(txn_id, 0)
            sources["dispute_legit"] += 1
    # A member bank recalled a payment that arrived here and the money was found: a confirmed scam receipt,
    # the label mule detection most needs (recall.py)
    from .recall import RecallRequest

    for txn_id, in_status in session.exec(select(RecallRequest.transaction_id, RecallRequest.status).where(
            RecallRequest.direction == "incoming", RecallRequest.transaction_id.is_not(None),
            RecallRequest.status.in_(["HELD", "PARTIALLY_HELD", "RETURNED"]))).all():
        if labels.get(txn_id) != 1:
            labels[txn_id] = 1
            sources["recall_inbound_fraud"] += 1
    if txn_ids is not None:
        labels = {k: v for k, v in labels.items() if k in txn_ids}
    return labels, sources


def label_outcomes(session: Session, txn_ids: Optional[set] = None) -> Dict[str, int]:
    """Ground-truth labels for the given transactions (all when omitted)."""
    return _outcome_labels(session, txn_ids)[0]


def build_dataset(session: Session, days: int = 180, include_unreviewed: bool = True,
                  maturity_days: int = 30) -> Dict[str, Any]:
    """Labelled rows ``(created_at, amount, timestamp, channel, reasons, rule_score, label)``, oldest first."""
    from .claims import FraudClaim
    from .decisioning import stored_reasons
    from .models import InvestigationReport, RiskAssessment, Transaction, amount_in_reporting

    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    labels, sources = _outcome_labels(session)

    rows = session.exec(
        select(RiskAssessment, Transaction)
        .join(Transaction, Transaction.transaction_id == RiskAssessment.transaction_id)
        .where(RiskAssessment.created_at >= since)
        .order_by(RiskAssessment.created_at)
    ).all()
    reviewed = set(session.exec(select(InvestigationReport.transaction_id)).all()) | \
        set(session.exec(select(FraudClaim.transaction_id)).all())
    mature_before = (datetime.now(timezone.utc) - timedelta(days=maturity_days)).isoformat()

    data, seen = [], set()
    for assessment, txn in rows:
        if txn.transaction_id in seen:
            continue
        seen.add(txn.transaction_id)
        label = labels.get(txn.transaction_id)
        provenance = "confirmed"
        if label is None:
            if not include_unreviewed or txn.transaction_id in reviewed or (assessment.created_at or "") > mature_before:
                continue
            label, provenance = 0, "matured_unreviewed"
            sources["unreviewed_legit"] += 1
        reasons = stored_reasons(assessment)
        rule_score = max(0.0, min(100.0, sum(r["points"] for r in reasons if r["code"] not in EXCLUDED_CODES)))
        data.append({"created_at": assessment.created_at, "amount": amount_in_reporting(txn), "timestamp": txn.timestamp,
                     "channel": txn.channel, "reasons": reasons, "rule_score": rule_score, "label": label,
                     "provenance": provenance, "cluster": txn.receiver_id or txn.transaction_id})
    return {"rows": data, "sources": sources}


# ─────────────────────────────── Metrics ───────────────────────────────

def _metrics(y: List[int], scores: List[float], k: int) -> Dict[str, Any]:
    from sklearn.metrics import average_precision_score, roc_auc_score

    out: Dict[str, Any] = {"positives": int(sum(y)), "n": len(y)}
    if 0 < sum(y) < len(y):
        out["roc_auc"] = round(float(roc_auc_score(y, scores)), 4)
        out["pr_auc"] = round(float(average_precision_score(y, scores)), 4)
    order = sorted(range(len(y)), key=lambda i: -scores[i])[:k]
    caught = sum(y[i] for i in order)
    out.update({"alerts": k, "fraud_caught": int(caught),
                "precision_at_alerts": round(caught / k, 4) if k else None,
                "recall_at_alerts": round(caught / sum(y), 4) if sum(y) else None})
    return out


def _ranking(scores):
    """Descending order of scores and the last position of each run of tied scores (one threshold each)."""
    import numpy as np

    order = np.argsort(-scores, kind="stable")
    ordered = scores[order]
    ends = np.append(np.flatnonzero(np.diff(ordered) != 0), len(ordered) - 1)
    return order, ends


def _weighted_ap(y, ranking, weights):
    """Average precision (as sklearn's average_precision_score with sample_weight), in O(n) for a ranking
    computed once: a bootstrap resample is a weight per row, so nothing is re-sorted."""
    import numpy as np

    order, ends = ranking
    w, yy = weights[order], y[order]
    tp = np.cumsum(w * yy)[ends]
    fp = np.cumsum(w * (1 - yy))[ends]
    if tp[-1] <= 0:
        return None
    precision = tp / np.maximum(tp + fp, 1e-12)
    recall_step = np.diff(np.concatenate([[0.0], tp])) / tp[-1]
    return float(np.sum(recall_step * precision))


def pr_auc_gain_interval(y: List[int], model: List[float], rules: List[float], rounds: int = BOOTSTRAP_ROUNDS,
                         seed: int = 7, clusters: Optional[List[Any]] = None) -> Dict[str, Any]:
    """The model's PR AUC gain over the rules, with a 95% paired bootstrap interval over hold-out rows.

    With clusters (the receiving account), whole clusters are resampled: fraud comes in rings and campaigns,
    and resampling single rows would make the interval too narrow. Each resample is a weight per row on
    rankings sorted once, so a bank-sized hold-out takes seconds."""
    import numpy as np

    y_a, m_a, r_a = np.asarray(y, dtype=float), np.asarray(model, dtype=float), np.asarray(rules, dtype=float)
    n = len(y_a)
    ones = np.ones(n)
    rank_m, rank_r = _ranking(m_a), _ranking(r_a)
    base_m, base_r = _weighted_ap(y_a, rank_m, ones), _weighted_ap(y_a, rank_r, ones)
    if base_m is None or base_r is None:
        return {"gain": None, "low": None, "high": None, "rounds": 0}
    gain = base_m - base_r
    rng = np.random.default_rng(seed)
    inverse = None
    if clusters is not None:
        _, inverse = np.unique(np.asarray([str(c) for c in clusters]), return_inverse=True)
        n_groups = int(inverse.max()) + 1 if n else 0
    gains = []
    for _ in range(rounds):
        if inverse is not None:
            picked = np.bincount(rng.integers(0, n_groups, n_groups), minlength=n_groups)
            weights = picked[inverse].astype(float)
        else:
            weights = np.bincount(rng.integers(0, n, n), minlength=n).astype(float)
        positives = float(np.sum(weights * y_a))
        if 0 < positives < float(np.sum(weights)):
            gm, gr = _weighted_ap(y_a, rank_m, weights), _weighted_ap(y_a, rank_r, weights)
            if gm is not None and gr is not None:
                gains.append(gm - gr)
    if not gains:
        return {"gain": round(gain, 6), "low": None, "high": None, "rounds": 0}
    low, high = np.percentile(gains, [2.5, 97.5])
    return {"gain": round(gain, 6), "low": round(float(low), 6), "high": round(float(high), 6), "rounds": len(gains)}


def promotion_gate(confirmed: Dict[str, List[Any]], population: Dict[str, List[Any]],
                   rounds: int = BOOTSTRAP_ROUNDS) -> Dict[str, Any]:
    """Whether a model may be promoted, from its hold-out scores. Each argument holds y, model, rules and
    clusters. It must beat the rules on confirmed outcomes (95% lower bound of the PR AUC gain above zero) and
    not lose to them on all matured payments (lower bound above -NONINFERIORITY_MARGIN)."""
    from sklearn.metrics import average_precision_score

    positives = int(sum(confirmed["y"]))
    gate: Dict[str, Any] = {"passed": False, "margin": NONINFERIORITY_MARGIN, "min_test_fraud": MIN_TEST_FRAUD,
                            "confirmed": None, "population": None}
    if positives < MIN_TEST_FRAUD:
        gate["reason"] = (f"Only {positives} confirmed fraud cases in the hold-out (need {MIN_TEST_FRAUD}); "
                          "not enough to judge.")
        return gate
    if positives == len(confirmed["y"]) or not 0 < sum(population["y"]) < len(population["y"]):
        gate["reason"] = "Every held-out outcome has the same label; a model can't be judged on that."
        return gate
    gate["confirmed"] = pr_auc_gain_interval(confirmed["y"], confirmed["model"], confirmed["rules"], rounds,
                                             clusters=confirmed["clusters"])
    gate["population"] = pr_auc_gain_interval(population["y"], population["model"], population["rules"], rounds,
                                              clusters=population["clusters"])
    c, p = gate["confirmed"], gate["population"]
    rules_pr_auc = float(average_precision_score(population["y"], population["rules"]))  # the reference
    allowed = round(NONINFERIORITY_MARGIN * rules_pr_auc, 6)
    gate["allowed_loss"] = allowed
    if c["low"] is None or c["low"] <= 0:
        gate["reason"] = (f"Not shown to beat the rule score on confirmed outcomes: PR AUC gain {c['gain']}, "
                          f"95% interval [{c['low']}, {c['high']}] includes zero or below. Keep the rules.")
    elif p["low"] is None or p["low"] <= -allowed:
        gate["reason"] = (f"Beats the rules on confirmed outcomes but may be worse on all matured payments: PR AUC "
                          f"gain {p['gain']}, 95% interval [{p['low']}, {p['high']}] goes below -{allowed} "
                          f"({NONINFERIORITY_MARGIN:.0%} of the rules' {rules_pr_auc:.4f}). Confirmed outcomes are "
                          "mostly payments the rules picked; keep the rules.")
    else:
        gate["passed"] = True
        gate["reason"] = ("Beats the rule score on confirmed outcomes (95% interval of the PR AUC gain above zero) "
                          "and is no worse on all matured payments. Ready to promote.")
    return gate


# ─────────────────────────────── Registry ───────────────────────────────

class ModelRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._champion: Optional[Tuple[str, Any, List[str]]] = None  # (version, model, codes)
        self._checked = False
        self._checked_at = 0.0  # replicas re-check which version is champion every CHAMPION_RECHECK_SECONDS

    def invalidate(self) -> None:
        with self._lock:
            self._champion, self._checked = None, False

    def train(self, session: Session, actor: Optional[str], days: int = 180, include_unreviewed: bool = True,
              maturity_days: int = 30, min_labels: Optional[int] = None) -> ModelVersion:
        from .decisioning import REASON_TEXT

        min_labels = MIN_LABELS if min_labels is None else min_labels
        # Matured unreviewed payments are always kept for judging the model (the population it will score);
        # include_unreviewed decides only whether it also trains on them.
        ds = build_dataset(session, days, True, maturity_days)
        rows = ds["rows"]
        n_fraud = sum(r["label"] for r in rows)
        trainable = sum(1 for r in rows if include_unreviewed or r["provenance"] == "confirmed")
        if trainable < min_labels or n_fraud < 2 * MIN_TEST_FRAUD:
            raise ValueError(
                f"Not enough labelled outcomes to train: {trainable} labelled transactions with {n_fraud} confirmed "
                f"fraud. Need at least {min_labels} labelled and {2 * MIN_TEST_FRAUD} fraud. Resolve more "
                "investigations and disputes, or include mature unreviewed transactions.")

        codes = sorted((set(REASON_TEXT) | {r["code"] for row in rows for r in row["reasons"]}) - EXCLUDED_CODES)
        X = [featurize(r["amount"], r["timestamp"], r["channel"], r["reasons"], codes) for r in rows]
        y = [r["label"] for r in rows]
        split = int(len(rows) * 0.75)
        # Keep enough fraud in the hold-out: move the split earlier if needed.
        while split > len(rows) // 2 and sum(y[split:]) < MIN_TEST_FRAUD:
            split -= 1
        train_idx = [i for i in range(split) if include_unreviewed or rows[i]["provenance"] == "confirmed"]
        X_tr, y_tr = [X[i] for i in train_idx], [y[i] for i in train_idx]
        X_te, y_te = X[split:], y[split:]
        if sum(y_tr) == 0 or sum(y_tr) == len(y_tr):
            raise ValueError("The training window contains only one class; widen the date range.")

        model, algorithm = self._fit(X_tr, y_tr)
        held = rows[split:]
        proba_all = [float(p) for p in model.predict_proba(X_te)[:, 1]] if X_te else []
        rules_all = [r["rule_score"] for r in held]
        clusters_all = [r["cluster"] for r in held]
        # Confirmed outcomes: an unreviewed payment may be unreported fraud. All matured payments: the
        # population the model will score, where confirmed outcomes alone would favour ranking against the rules.
        conf = [i for i, r in enumerate(held) if r["provenance"] == "confirmed"]
        confirmed = {"y": [y_te[i] for i in conf], "model": [proba_all[i] for i in conf],
                     "rules": [rules_all[i] for i in conf], "clusters": [clusters_all[i] for i in conf]}
        population = {"y": y_te, "model": proba_all, "rules": rules_all, "clusters": clusters_all}

        from .rules_engine import rules_provider
        review = rules_provider.get(session)["review_threshold_score"]
        # Alert volume: what the rules send to review across all held-out payments
        k = max(1, sum(1 for s in rules_all if s >= review))
        model_m = _metrics(confirmed["y"], confirmed["model"], max(1, sum(1 for s in confirmed["rules"] if s >= review)))
        base_m = _metrics(confirmed["y"], confirmed["rules"], max(1, sum(1 for s in confirmed["rules"] if s >= review)))
        population_m = {"model": _metrics(y_te, proba_all, k), "rules": _metrics(y_te, rules_all, k)}

        gate = promotion_gate(confirmed, population)
        gain = gate["confirmed"]
        status = "candidate" if gate["passed"] else "rejected"
        note = gate["reason"]

        importances = []
        if hasattr(model, "feature_importances_"):
            names = feature_names(codes)
            importances = sorted(({"feature": n, "importance": round(float(v), 4)}
                                  for n, v in zip(names, model.feature_importances_) if v > 0),
                                 key=lambda d: -d["importance"])[:10]

        # Drift reference: the training distribution of every feature, stored with the model so any
        # replica can compare it with what the model is seeing now (drift_monitor.champion_status).
        from .drift_monitor import DriftMonitor

        names = feature_names(codes)
        edges = DriftMonitor.reference_edges(X_tr, names)
        drift_reference = {"codes": codes, "edges": edges, "shares": DriftMonitor.reference_shares(X_tr, names, edges),
                           "n_samples": len(X_tr), "captured_at": datetime.now(timezone.utc).isoformat()}

        version = "m-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S%f")[:-3]
        import joblib

        buffer = io.BytesIO()
        joblib.dump({"model": model, "codes": codes}, buffer)
        blob = buffer.getvalue()
        digest = hashlib.sha256(blob).hexdigest()

        mv = ModelVersion(
            version=version, status=status, algorithm=algorithm, created_by=actor,
            n_train=len(y_tr), n_test=len(y_te), n_fraud=n_fraud,
            data_from=rows[0]["created_at"], data_to=rows[-1]["created_at"],
            metrics=json.dumps({"model": model_m, "rules": base_m, "label_sources": ds["sources"],
                                "pr_auc_gain": gain, "min_test_fraud": MIN_TEST_FRAUD, "gate": gate,
                                "all_matured": population_m,
                                "evaluated_on": f"{len(conf)} confirmed outcomes of {len(y_te)} held out; "
                                                f"all {len(y_te)} for no loss against the rules",
                                "top_features": importances, "holdout": "newest 25% (out-of-time)",
                                "drift_reference": drift_reference}),
            features=json.dumps(feature_names(codes)), path=None, sha256=digest, notes=note, artifact=blob,
            signature=artifact_signing.sign(version, blob),
        )
        session.add(mv)
        session.commit()
        session.refresh(mv)
        return mv

    @staticmethod
    def _fit(X, y):
        pos = max(1, sum(y))
        neg = max(1, len(y) - pos)
        try:
            from xgboost import XGBClassifier

            model = XGBClassifier(n_estimators=200, max_depth=4, learning_rate=0.08, subsample=0.9,
                                  colsample_bytree=0.9, scale_pos_weight=neg / pos, eval_metric="aucpr",
                                  n_jobs=2, random_state=7)
            model.fit(X, y)
            return model, "xgboost"
        except ImportError:
            from sklearn.ensemble import HistGradientBoostingClassifier

            model = HistGradientBoostingClassifier(max_depth=4, learning_rate=0.08, class_weight="balanced",
                                                   random_state=7)
            model.fit(X, y)
            return model, "sklearn-hgb"

    def promote(self, session: Session, version: str, actor: Optional[str], force: bool = False) -> ModelVersion:
        mv = session.exec(select(ModelVersion).where(ModelVersion.version == version)).first()
        if not mv:
            raise LookupError(f"Model {version} not found")
        # The recorded evaluation decides, whatever the status says now (a rejected model retired later is
        # still a rejected model). Models evaluated before 2.10.3 have no gate on record.
        gate = (json.loads(mv.metrics) if mv.metrics else {}).get("gate") or {}
        if not gate.get("passed") and not force:
            raise PermissionError(f"Model {version} has no passing evaluation on record: {mv.notes}")
        if os.getenv("ENV", "development").lower() == "production":
            # Four eyes: the person who trained a model cannot put it into production.
            if not actor:
                raise PermissionError("Promotion in production needs an identified approver")
            if mv.created_by and actor == mv.created_by:
                raise PermissionError("A model must be promoted by someone other than the person who trained it")
        for other in session.exec(select(ModelVersion).where(ModelVersion.status == "champion")).all():
            if other.version != version:
                other.status = "retired"
                session.add(other)
        mv.status, mv.promoted_at, mv.promoted_by = "champion", datetime.now(timezone.utc).isoformat(), actor
        session.add(mv)
        session.commit()
        session.refresh(mv)
        self.invalidate()
        return mv

    def retire(self, session: Session, version: str) -> ModelVersion:
        mv = session.exec(select(ModelVersion).where(ModelVersion.version == version)).first()
        if not mv:
            raise LookupError(f"Model {version} not found")
        mv.status = "retired"
        session.add(mv)
        session.commit()
        session.refresh(mv)
        self.invalidate()
        return mv

    def champion(self, session: Session) -> Optional[ModelVersion]:
        return session.exec(select(ModelVersion).where(ModelVersion.status == "champion")).first()

    def _load_champion(self, session: Session):
        """The champion model, re-checked every CHAMPION_RECHECK_SECONDS so a promotion or
        rollback made on another replica takes effect everywhere without a restart."""
        if self._checked and time.monotonic() - self._checked_at < CHAMPION_RECHECK_SECONDS:
            return self._champion
        with self._lock:
            if self._checked and time.monotonic() - self._checked_at < CHAMPION_RECHECK_SECONDS:
                return self._champion
            mv = self.champion(session)
            current = self._champion[0] if self._champion else None
            if self._checked and (mv.version if mv else None) == current:
                self._checked_at = time.monotonic()
                return self._champion
            loaded = None
            if mv:
                blob = mv.artifact
                if blob is None and mv.path and Path(mv.path).exists():
                    blob = Path(mv.path).read_bytes()
                if blob is None:
                    logger.error("Champion %s has no stored artifact; scoring without it", mv.version)
                elif hashlib.sha256(blob).hexdigest() != mv.sha256:
                    logger.error("Model %s failed its integrity check; not loading it", mv.version)
                elif (refused := artifact_signing.check(mv.version, blob, mv.signature)) is not None:
                    logger.error("Model %s not loaded: %s", mv.version, refused)
                else:
                    import joblib

                    bundle = joblib.load(io.BytesIO(blob))  # the verified bytes, not a re-read file
                    loaded = (mv.version, bundle["model"], bundle["codes"])
            self._champion, self._checked, self._checked_at = loaded, True, time.monotonic()
            return loaded

    def predict(self, session: Session, amount: float, timestamp: Optional[str], channel: Optional[str],
                reasons: List[Dict[str, Any]]) -> Optional[Tuple[str, float]]:
        """``(version, probability)`` from the champion, or None when there is no champion."""
        champ = self._load_champion(session)
        if not champ:
            return None
        version, model, codes = champ
        x = featurize(amount, timestamp, channel, reasons, codes)
        return version, float(model.predict_proba([x])[0][1])


def as_dict(mv: ModelVersion) -> Dict[str, Any]:
    return {
        "version": mv.version, "status": mv.status, "algorithm": mv.algorithm,
        "created_at": mv.created_at, "created_by": mv.created_by,
        "promoted_at": mv.promoted_at, "promoted_by": mv.promoted_by,
        "n_train": mv.n_train, "n_test": mv.n_test, "n_fraud": mv.n_fraud,
        "data_from": mv.data_from, "data_to": mv.data_to,
        "metrics": {k: v for k, v in json.loads(mv.metrics or "{}").items() if k != "drift_reference"},
        "has_drift_reference": "drift_reference" in (mv.metrics or ""), "notes": mv.notes,
    }


model_registry = ModelRegistry()
