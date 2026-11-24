"""Global operations: exchange rates, sanctions lists and screening, scam typologies."""
from __future__ import annotations

import json
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from .database import get_session
from .security import current_actor, verify_api_key

router = APIRouter(tags=["Global"], dependencies=[Depends(verify_api_key)])

MAX_LIST_BYTES = 200 * 1024 * 1024  # the EU and UN files are tens of MB


# ─────────────────────────────── Exchange rates ───────────────────────────────

class RatesIn(BaseModel):
    base: str = Field(min_length=3, max_length=5, description="Currency the rates are quoted against")
    rates: Dict[str, float] = Field(description="Units of each currency per one unit of base")
    as_of: Optional[str] = Field(default=None, description="When the rates were fixed (ISO 8601)")
    source: str = Field(default="api", max_length=120)


@router.put("/v1/admin/fx/rates")
async def publish_rates(body: RatesIn, request: Request, session: Session = Depends(get_session)):
    """Publish the exchange rates every replica converts with (e.g. daily from treasury)."""
    from .audit import AuditAction, audit_logger
    from .fx import fx_service

    try:
        row = fx_service.publish(session, body.base, body.rates, body.as_of, body.source, current_actor(request))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit_logger.log(AuditAction.RULE_UPDATE, actor_id=current_actor(request), resource_type="fx_rates",
                     resource_id=str(row.id), details={"base": row.base, "currencies": len(body.rates),
                                                       "as_of": row.as_of, "source": row.source})
    return {"id": row.id, "base": row.base, "as_of": row.as_of, "currencies": sorted(json.loads(row.rates))}


@router.get("/v1/admin/fx/rates")
async def current_rates():
    from .fx import fx_service, reporting_currency

    current = fx_service.current()
    if current is None:
        return {"reporting_currency": reporting_currency(), "rates": None,
                "detail": "No rates published: only payments in the reporting currency can be scored on amount."}
    base, rates, as_of = current
    return {"reporting_currency": reporting_currency(), "base": base, "as_of": as_of, "rates": rates,
            "stale": fx_service._is_stale(as_of)}


@router.get("/v1/fx/convert")
async def convert(amount: float, currency: str, to: Optional[str] = None):
    from .fx import fx_service

    result = fx_service.convert(amount, currency, to)
    if result is None:
        raise HTTPException(status_code=404, detail=f"No published rate for {currency.upper()}")
    return {"amount": round(result.amount, 4), "currency": result.currency, "rate": result.rate,
            "as_of": result.as_of, "stale": result.stale}


# ─────────────────────────────── Sanctions ───────────────────────────────

@router.post("/v1/admin/sanctions/lists/{source}")
async def load_sanctions_list(source: str, request: Request, file: UploadFile = File(...),
                              alt_file: Optional[UploadFile] = File(None),
                              add_file: Optional[UploadFile] = File(None),
                              session: Session = Depends(get_session)):
    """Load a publisher's file (UN XML, OFAC sdn.csv [+ alt.csv as alt_file, add.csv as add_file], EU FSF XML,
    UK Sanctions List CSV, or CUSTOM CSV). Replaces that list's previous version atomically. Countries are
    stored as ISO-2 codes; OFAC's come from add.csv, so load it with sdn.csv."""
    from .audit import AuditAction, audit_logger
    from .sanctions import load_list

    async def read(upload: Optional[UploadFile]) -> Optional[str]:
        if upload is None:
            return None
        raw = await upload.read(MAX_LIST_BYTES + 1)
        if len(raw) > MAX_LIST_BYTES:
            raise HTTPException(status_code=413, detail="File is larger than 200 MB")
        return raw.decode("utf-8-sig", errors="replace")

    content, extra, addresses = await read(file), await read(alt_file), await read(add_file)
    try:
        version = await run_in_threadpool(load_list, session, source, content, extra, file.filename,
                                          current_actor(request), addresses)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit_logger.log(AuditAction.RULE_UPDATE, actor_id=current_actor(request), resource_type="sanctions_list",
                     resource_id=version.source, details={"version": version.id, "designations": version.entries,
                                                          "sha256": version.file_sha256})
    return {"source": version.source, "version": version.id, "designations": version.entries,
            "names": version.names, "sha256": version.file_sha256, "loaded_at": version.loaded_at}


@router.get("/v1/admin/sanctions/lists")
async def sanctions_status():
    """Which lists are loaded, against the lists this market requires."""
    from .jurisdictions import get_jurisdiction
    from .sanctions import SOURCES, screener

    await run_in_threadpool(screener.loaded)
    required = list(get_jurisdiction().sanctions_lists)
    return {"required": required, "missing": [s for s in required if s not in screener.sources],
            "loaded": screener.sources, "formats": SOURCES}


class ScreenIn(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    country: Optional[str] = Field(default=None, max_length=2)
    threshold: Optional[float] = Field(default=None, ge=70, le=100)


@router.post("/v1/sanctions/screen")
async def screen_name(body: ScreenIn, session: Session = Depends(get_session)):
    """Screen one name (onboarding, a beneficiary being added, a manual check)."""
    from .rules_engine import rules_provider
    from .sanctions import clearances_for, screener

    threshold = body.threshold or float(rules_provider.get(session).get("sanctions_match_threshold", 88))
    loaded = await run_in_threadpool(screener.loaded)
    if not loaded:
        raise HTTPException(status_code=503, detail="SANCTIONS_LISTS_NOT_LOADED")
    hits = await run_in_threadpool(screener.screen, body.name, body.country, threshold,
                                   clearances_for(session, body.name))
    return {"name": body.name, "threshold": threshold, "potential_matches": [h.as_dict() for h in hits],
            "lists": sorted(screener.sources)}


class ClearanceIn(BaseModel):
    name: str = Field(min_length=2, max_length=200)
    source: str = Field(min_length=2, max_length=16)
    ref: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=10, max_length=1000)


@router.post("/v1/sanctions/clearances", status_code=201)
async def clear_false_positive(body: ClearanceIn, request: Request, session: Session = Depends(get_session)):
    """Record that a name is not a given designation, so it isn't stopped again for it."""
    from .audit import AuditAction, audit_logger
    from .sanctions import clear

    actor = current_actor(request)
    if not actor:
        raise HTTPException(status_code=403, detail="Clearing a sanctions match needs a named analyst")
    try:
        row = clear(session, body.name, body.source, body.ref, body.reason, actor)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    audit_logger.log(AuditAction.HOLD_DECIDED, actor_id=actor, resource_type="sanctions_clearance",
                     resource_id=str(row.id), details={"source": row.source, "ref": row.ref, "name": body.name})
    return {"id": row.id, "name_key": row.name_key, "source": row.source, "ref": row.ref, "cleared_by": actor}


@router.get("/v1/sanctions/clearances")
async def list_clearances(session: Session = Depends(get_session)) -> List[Dict]:
    from .sanctions import SanctionsClearance

    rows = session.exec(select(SanctionsClearance).order_by(SanctionsClearance.id.desc()).limit(500)).all()
    return [r.model_dump() for r in rows]


# ─────────────────────────────── Typologies ───────────────────────────────

@router.get("/v1/typologies")
async def typology_catalogue():
    """Every scam and fraud typology the engine knows, with its signals."""
    from dataclasses import asdict

    from .typologies import LEXICON, catalogue

    return {"typologies": [asdict(t) for t in catalogue()],
            "narration_languages": sorted({lang for langs in LEXICON.values() for lang in langs})}


@router.get("/v1/typologies/coverage")
async def typology_coverage(session: Session = Depends(get_session)):
    """Per typology: signals this deployment raises and the data or integrations it is missing.

    Data fields count as available when recent payments carry them, integrations when configured."""
    import os

    from .decisioning import EXTERNAL_CODES, POLICY_TEXT, REASON_TEXT
    from .models import Transaction
    from .sanctions import screener
    from .telco_signals import configured as sim_swap_configured
    from .typologies import coverage

    implemented = set(REASON_TEXT) | set(POLICY_TEXT) | EXTERNAL_CODES
    recent = session.exec(select(Transaction).order_by(Transaction.timestamp.desc()).limit(500)).all()

    def seen(attr: str) -> bool:
        return any(getattr(t, attr, None) not in (None, "") for t in recent)

    has_session = seen("session_id")
    available = {
        "session SDK": has_session, "session SDK with attestation": has_session,
        "sender_balance": seen("sender_balance"), "description": seen("description"),
        "payee_name_verdict": seen("payee_name_verdict"), "receiver_name": seen("receiver_name"),
        "receiver_country": seen("receiver_country"), "initiation": seen("initiation"),
        "vasp_name or mcc": seen("vasp_name") or seen("mcc"), "crypto_asset": seen("crypto_asset"),
        "device_fingerprint": seen("device_fingerprint"), "terminal_id": seen("terminal_id"),
        "location": seen("location"), "mcc": seen("mcc"), "ussd_imsi": seen("ussd_imsi"),
        "sender_phone + SIM_SWAP_API_URL (CAMARA)": seen("sender_phone") and sim_swap_configured(),
        "sender_name / receiver_name": seen("sender_name") or seen("receiver_name"),
        "payee_check_code / payee_account_type": seen("payee_check_code") or seen("payee_account_type"),
        "payee_risk_score": seen("payee_risk_score"),
        "sanctions lists loaded": await run_in_threadpool(screener.loaded),
        "3-D Secure results": bool(os.getenv("THREEDS_PAN_KEY")),   # the ACS calls /v1/3ds/authentication-risk
        "liveness": os.getenv("LIVENESS_ENABLED", "false").lower() == "true",
    }
    return coverage(implemented, available)
