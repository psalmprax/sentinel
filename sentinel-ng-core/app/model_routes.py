"""Model registry API: train on outcomes, compare with the rules, promote or roll back."""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field as PField
from sqlmodel import Session, select

from .audit import AuditAction, audit_logger
from .database import engine, get_session
from .model_registry import ModelVersion, as_dict, model_registry
from .security import current_actor, verify_api_key

router = APIRouter(prefix="/v1/admin/models", tags=["Models"], dependencies=[Depends(verify_api_key)])


class TrainRequest(BaseModel):
    days: int = PField(180, ge=7, le=730)
    include_unreviewed: bool = True
    maturity_days: int = PField(30, ge=0, le=365)


@router.get("")
def list_models(session: Session = Depends(get_session)):
    rows = session.exec(select(ModelVersion).order_by(ModelVersion.id.desc()).limit(50)).all()
    return {"models": [as_dict(m) for m in rows]}


@router.get("/labels")
def label_coverage(stale_days: int = Query(7, ge=1, le=90), session: Session = Depends(get_session)):
    """Where the training labels come from, and the label debt: alerts nobody has concluded on. Models only
    improve as fast as analysts record outcomes."""
    from datetime import datetime, timedelta, timezone

    from .case_management import FraudCase
    from .model_registry import _outcome_labels
    from .models import InvestigationReport

    labels, sources = _outcome_labels(session)
    cutoff = (datetime.now(timezone.utc) - timedelta(days=stale_days)).isoformat()
    open_reports = session.exec(select(InvestigationReport.created_at).where(
        InvestigationReport.status.not_in(["REVERSED_BY_ANALYST", "DISMISSED_BY_ANALYST"]))).all()
    cases = session.exec(select(FraudCase.status, FraudCase.outcome)).all()
    closed = [o for st, o in cases if st in ("resolved", "closed")]
    return {
        "labels": {"total": len(labels), "fraud": sum(labels.values()), "legitimate": len(labels) - sum(labels.values()),
                   "by_source": sources},
        "label_debt": {"open_alerts": len(open_reports),
                       f"open_alerts_older_than_{stale_days}_days": sum(1 for c in open_reports if (c or "") < cutoff)},
        "cases": {"closed": len(closed), "closed_with_outcome": sum(1 for o in closed if o),
                  "by_outcome": {o: closed.count(o) for o in ("fraud_confirmed", "legitimate", "inconclusive")}},
    }


@router.post("/train", status_code=201)
async def train_model(body: TrainRequest, request: Request):
    """Train a candidate on analyst and dispute outcomes and evaluate it against the rules (out-of-time)."""
    actor = current_actor(request, None)

    def _train():
        with Session(engine) as session:
            return as_dict(model_registry.train(session, actor, body.days, body.include_unreviewed, body.maturity_days))

    try:
        result = await run_in_threadpool(_train)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    audit_logger.log(AuditAction.MODEL_TRAIN, actor_id=actor, resource_type="model", resource_id=result["version"],
                     details={"status": result["status"], "n_train": result["n_train"], "n_test": result["n_test"]})
    return result


@router.post("/{version}/promote")
def promote_model(version: str, request: Request, force: bool = Query(False),
                        session: Session = Depends(get_session)):
    """Make this version the champion used for scoring (when ml_enabled is on). Also used to roll back."""
    actor = current_actor(request, None)
    try:
        mv = model_registry.promote(session, version, actor, force=force)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except PermissionError as exc:
        raise HTTPException(409, f"{exc}. Overriding the evaluation (force=true) is recorded as forced in the audit log.")
    audit_logger.log(AuditAction.MODEL_PROMOTE, actor_id=actor, resource_type="model", resource_id=version,
                     details={"forced": force})
    return as_dict(mv)


@router.post("/{version}/retire")
def retire_model(version: str, request: Request, session: Session = Depends(get_session)):
    """Stop using this version. With no champion, scoring falls back to the bundled baseline model."""
    try:
        mv = model_registry.retire(session, version)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    audit_logger.log(AuditAction.MODEL_PROMOTE, actor_id=current_actor(request, None), resource_type="model",
                     resource_id=version, details={"retired": True})
    return as_dict(mv)
