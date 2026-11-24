"""Pilot kit: run SentinelNG beside a bank's current fraud system and prove, on the bank's own traffic, which
one catches more.

1. **Readiness.** In shadow mode SentinelNG scores live payments but the bank acts only on its incumbent
   system. GET /v1/admin/pilot/readiness lists every setting that would still reach customers or other banks
   (SMS, holds, freezes, consortium sharing) so they can be switched off for the pilot.
2. **History.** POST /v1/admin/pilot/history loads the bank's last 90 days of payments (CSV) so behavioural
   profiles, payee history and mule checks work from the first live payment. History is stored, never scored.
3. **Shadow traffic.** The bank sends each live payment to /v1/score as well as to its incumbent.
4. **Incumbent decisions and outcomes.** The bank exports what its system decided (score or alert flag,
   latency) and, later, the confirmed outcomes (fraud or legitimate, loss, amount recovered) as CSV.
5. **Comparison.** GET /v1/admin/pilot/comparison compares both systems on the same payments, at the same
   alert volume, so neither wins by simply alerting more: fraud caught (count and value), precision, false
   positives per fraud caught, what each caught that the other missed, latency, and recovery. A McNemar test
   on the frauds only one system caught says whether the difference is more than chance.

Unlabelled payments count as legitimate once older than the maturity window (default 30 days); younger
unlabelled payments are left out, because fraud is often reported weeks later.
"""
from __future__ import annotations

import csv
import os
import re
import io
import json
import math
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import PlainTextResponse
from sqlmodel import Field, Session, SQLModel, select

from .database import get_session
from .security import verify_api_key


def _now() -> datetime:
    return datetime.now(timezone.utc)


class IncumbentDecision(SQLModel, table=True):
    __tablename__ = "pilot_incumbent_decision"
    transaction_id: str = Field(primary_key=True, max_length=128)
    score: Optional[float] = None
    alerted: bool = False
    action: Optional[str] = Field(default=None, max_length=32)
    latency_ms: Optional[float] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class PilotOutcome(SQLModel, table=True):
    __tablename__ = "pilot_outcome"
    transaction_id: str = Field(primary_key=True, max_length=128)
    fraud: bool
    loss_amount: Optional[float] = None          # reporting currency; the payment amount when absent
    recovered_amount: Optional[float] = None
    confirmed_at: Optional[str] = Field(default=None, max_length=40)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


TRUE = {"1", "true", "yes", "y", "alert", "alerted", "flagged", "fraud", "block", "blocked", "review", "decline"}
MAX_ROWS = 500_000
MAX_UPLOAD_BYTES = int(os.getenv("PILOT_MAX_UPLOAD_MB", "100")) * 1024 * 1024


def _upload(file: UploadFile) -> bytes:
    """The uploaded file, refused before it is all in memory if it is over the limit."""
    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"File is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB: "
                                                    "split it, or raise PILOT_MAX_UPLOAD_MB")
    return data


def _rows(content: bytes, mapping: Dict[str, str]) -> List[Dict[str, str]]:
    """CSV rows re-keyed to SentinelNG's field names. ``mapping``: our field -> the bank's column."""
    text = content.decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    out = []
    for i, row in enumerate(reader):
        if i >= MAX_ROWS:
            raise ValueError(f"More than {MAX_ROWS:,} rows: split the file")
        out.append({ours: (row.get(theirs) or "").strip() for ours, theirs in mapping.items()})
    return out


def _mapping(raw: Optional[str], defaults: List[str]) -> Dict[str, str]:
    mapping = {f: f for f in defaults}
    if raw:
        try:
            given = json.loads(raw)
        except ValueError:
            raise HTTPException(422, "mapping must be a JSON object: {\"our_field\": \"their column\"}")
        if not isinstance(given, dict):
            raise HTTPException(422, "mapping must be a JSON object")
        mapping.update({str(k): str(v) for k, v in given.items()})
    return mapping


def _float(value: str) -> Optional[float]:
    try:
        return float(value.replace(",", "")) if value else None
    except ValueError:
        return None


# ─────────────────────────────── statistics ───────────────────────────────

def _wilson(k: int, n: int) -> Optional[List[float]]:
    if n == 0:
        return None
    z, p = 1.96, k / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def _mcnemar_p(only_a: int, only_b: int) -> Optional[float]:
    """Exact two-sided McNemar test on the discordant pairs."""
    n = only_a + only_b
    if n == 0:
        return None
    k = min(only_a, only_b)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return round(min(1.0, 2 * tail), 4)


# ─────────────────────────────── comparison ───────────────────────────────

def comparison(session: Session, days: int, maturity_days: int) -> Dict[str, Any]:
    from .model_registry import label_outcomes
    from .models import RiskAssessment, Transaction, amount_in_reporting

    since = (_now() - timedelta(days=days)).isoformat()
    mature_before = (_now() - timedelta(days=maturity_days)).isoformat()
    rows = session.exec(
        select(Transaction, RiskAssessment, IncumbentDecision)
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .join(IncumbentDecision, IncumbentDecision.transaction_id == Transaction.transaction_id)
        .where(RiskAssessment.created_at >= since)).all()
    ids = {t.transaction_id for t, _, _ in rows}
    bank_outcomes = {o.transaction_id: o for o in session.exec(
        select(PilotOutcome).where(PilotOutcome.transaction_id.in_(list(ids) or [""]))).all()}
    internal = label_outcomes(session, ids)

    population = []
    for txn, assessment, incumbent in rows:
        outcome = bank_outcomes.get(txn.transaction_id)
        if outcome is not None:
            fraud = outcome.fraud
        elif txn.transaction_id in internal:
            fraud = bool(internal[txn.transaction_id])
        elif (assessment.created_at or "") < mature_before:
            fraud = False                        # matured without a fraud report
        else:
            continue                             # too recent to know
        amount = (outcome.loss_amount if outcome and outcome.loss_amount is not None
                  else amount_in_reporting(txn))
        population.append({"id": txn.transaction_id, "fraud": fraud, "value": float(amount or 0),
                           "ours": assessment.risk_score, "our_action": str(getattr(assessment.recommended_action, "value",
                                                                                   assessment.recommended_action)),
                           "our_latency": assessment.latency_ms, "inc_alert": incumbent.alerted,
                           "inc_score": incumbent.score, "inc_latency": incumbent.latency_ms,
                           "recovered": float(outcome.recovered_amount or 0) if outcome else 0.0})
    if not population:
        return {"days": days, "compared": 0, "note": "No payments have both a SentinelNG decision and an incumbent "
                                                       "decision with a known outcome yet."}

    n = len(population)
    alerts = sum(1 for p in population if p["inc_alert"])
    # SentinelNG at the same alert volume: its highest-scored payments, as many as the incumbent alerted on
    ranked = sorted(population, key=lambda p: -p["ours"])
    ours_flagged = {p["id"] for p in ranked[:alerts]}
    ours_native = {p["id"] for p in population if p["our_action"] not in ("APPROVE",)}

    def summary(flagged: set) -> Dict[str, Any]:
        frauds = [p for p in population if p["fraud"]]
        caught = [p for p in frauds if p["id"] in flagged]
        false_pos = sum(1 for p in population if p["id"] in flagged and not p["fraud"])
        value_total = sum(p["value"] for p in frauds)
        return {
            "alerts": len(flagged), "alert_rate": round(len(flagged) / n, 4),
            "frauds_caught": len(caught), "fraud_detection_rate": round(len(caught) / len(frauds), 4) if frauds else None,
            "fraud_detection_rate_95ci": _wilson(len(caught), len(frauds)),
            "fraud_value_caught": round(sum(p["value"] for p in caught), 2),
            "fraud_value_detection_rate": round(sum(p["value"] for p in caught) / value_total, 4) if value_total else None,
            "precision": round(len(caught) / len(flagged), 4) if flagged else None,
            "false_positives_per_fraud_caught": round(false_pos / len(caught), 2) if caught else None,
        }

    incumbent_flagged = {p["id"] for p in population if p["inc_alert"]}
    frauds = [p for p in population if p["fraud"]]
    only_ours = [p for p in frauds if p["id"] in ours_flagged and p["id"] not in incumbent_flagged]
    only_theirs = [p for p in frauds if p["id"] in incumbent_flagged and p["id"] not in ours_flagged]

    def latency(key):
        values = sorted(p[key] for p in population if p[key] is not None)
        if not values:
            return None
        return {"p50": round(values[len(values) // 2], 1), "p95": round(values[min(len(values) - 1, int(len(values) * 0.95))], 1)}

    return {
        "days": days, "maturity_days": maturity_days, "compared": n, "frauds": len(frauds),
        "fraud_value": round(sum(p["value"] for p in frauds), 2),
        "incumbent": summary(incumbent_flagged),
        "sentinelng_same_alert_volume": summary(ours_flagged),
        "sentinelng_own_thresholds": summary(ours_native),
        "only_sentinelng_caught": {"count": len(only_ours), "value": round(sum(p["value"] for p in only_ours), 2)},
        "only_incumbent_caught": {"count": len(only_theirs), "value": round(sum(p["value"] for p in only_theirs), 2)},
        "mcnemar_p_value": _mcnemar_p(len(only_ours), len(only_theirs)),
        "latency_ms": {"sentinelng": latency("our_latency"), "incumbent": latency("inc_latency")},
        "recovered_reported_by_bank": round(sum(p["recovered"] for p in population), 2),
        "method": ("Same payments, same alert volume: SentinelNG's highest-scored payments, as many as the "
                   "incumbent alerted on. McNemar compares the frauds only one system caught; under 0.05 means the "
                   "difference is unlikely to be chance."),
    }


def markdown_report(result: Dict[str, Any], bank: str = "the bank") -> str:
    if not result.get("compared"):
        return f"# Pilot comparison\n\n{result.get('note', 'No data yet.')}\n"
    inc, ours = result["incumbent"], result["sentinelng_same_alert_volume"]

    def pct(v):
        return "n/a" if v is None else f"{v:.1%}"

    lines = [
        f"# Pilot comparison: SentinelNG beside {bank}'s current system",
        "",
        f"{result['compared']:,} payments scored by both systems over {result['days']} days; {result['frauds']:,} "
        f"confirmed frauds worth {result['fraud_value']:,.2f}.",
        "",
        "| At the same alert volume | Current system | SentinelNG |",
        "|---|---|---|",
        f"| Alerts | {inc['alerts']:,} | {ours['alerts']:,} |",
        f"| Frauds caught | {inc['frauds_caught']:,} ({pct(inc['fraud_detection_rate'])}) | "
        f"{ours['frauds_caught']:,} ({pct(ours['fraud_detection_rate'])}) |",
        f"| Fraud value caught | {inc['fraud_value_caught']:,.2f} ({pct(inc['fraud_value_detection_rate'])}) | "
        f"{ours['fraud_value_caught']:,.2f} ({pct(ours['fraud_value_detection_rate'])}) |",
        f"| Precision | {pct(inc['precision'])} | {pct(ours['precision'])} |",
        f"| False alerts per fraud caught | {inc['false_positives_per_fraud_caught']} | "
        f"{ours['false_positives_per_fraud_caught']} |",
        "",
        f"Caught only by SentinelNG: {result['only_sentinelng_caught']['count']:,} frauds "
        f"({result['only_sentinelng_caught']['value']:,.2f}). Caught only by the current system: "
        f"{result['only_incumbent_caught']['count']:,} ({result['only_incumbent_caught']['value']:,.2f}). "
        f"McNemar p-value: {result['mcnemar_p_value']}.",
        "",
        f"Latency (ms, p50/p95): SentinelNG {result['latency_ms']['sentinelng']}, current system "
        f"{result['latency_ms']['incumbent']}.",
        "",
        f"Method: {result['method']} Payments without a reported outcome count as legitimate after "
        f"{result['maturity_days']} days; younger ones are left out.",
    ]
    return "\n".join(lines) + "\n"


# ─────────────────────────────── readiness ───────────────────────────────

def readiness(session: Session) -> Dict[str, Any]:
    """Settings that would reach customers or other banks while SentinelNG only shadows the incumbent."""
    from .consortium import consortium
    from .rules_engine import rules_provider

    rules = rules_provider.get(session)
    checks = [
        ("notification_sms_enabled", False, "Customers would get SentinelNG's SMS alerts"),
        ("notification_email_enabled", False, "Customers would get SentinelNG's e-mail alerts"),
        ("auto_freeze_enabled", False, "Accounts would be frozen (and restricted in the core)"),
        ("inbound_restrict_enabled", False, "Receiving accounts would be restricted (debit restriction, e.g. Post-No-Debit)"),
        ("consortium_sharing_enabled", False, "Unreviewed shadow alerts would be shared with other banks"),
    ]
    problems = [{"rule": key, "current": rules.get(key), "set_to": want, "why": why}
                for key, want, why in checks if bool(rules.get(key)) != want]
    advice = []
    if consortium.configured:
        advice.append("Recalls and disputes are sent only on an analyst's action; brief analysts that shadow "
                      "alerts are not the bank's decisions.")
    advice.append("Customer warnings and payment holds are returned in the /v1/score response; in shadow mode the "
                  "bank's channels must not show or act on them.")
    return {"ready_for_shadow": not problems, "change": problems, "advice": advice}


# ─────────────────────────────── routes ───────────────────────────────

router = APIRouter(prefix="/v1/admin/pilot", tags=["Pilot"], dependencies=[Depends(verify_api_key)])


@router.get("/readiness")
def pilot_readiness(session: Session = Depends(get_session)):
    return readiness(session)


@router.post("/history", status_code=201)
def import_history(file: UploadFile = File(...), mapping: Optional[str] = Form(None),
                         default_currency: Optional[str] = Form(None, max_length=3),
                         session: Session = Depends(get_session)):
    """Past payments (CSV) so profiles work from day one. Columns default to SentinelNG's names
    (transaction_id, sender_id, receiver_id, amount, currency, channel, timestamp, direction, description,
    receiver_bank_code, session_id); pass ``mapping`` to rename. Each row's currency comes from its currency
    column, else ``default_currency``; amounts are converted to the reporting currency at the current
    published rate (rows in a currency with no rate are skipped and listed). Stored as history: never scored,
    never alerted on."""
    from .fx import fx_service, normalise_code, reporting_currency
    from .models import Transaction

    fields = ["transaction_id", "sender_id", "receiver_id", "amount", "currency", "channel", "timestamp",
              "direction", "description", "receiver_bank_code", "session_id"]
    try:
        rows = _rows(_upload(file), _mapping(mapping, fields))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(422, str(exc))
    added = skipped = 0
    problems: List[str] = []
    fallback = normalise_code(default_currency)
    reporting = reporting_currency()
    converted: Dict[str, int] = {}
    existing = set(session.exec(select(Transaction.transaction_id).where(
        Transaction.transaction_id.in_([r["transaction_id"] for r in rows if r["transaction_id"]] or [""]))).all())
    for i, r in enumerate(rows, 2):
        amount = _float(r["amount"])
        try:
            when = datetime.fromisoformat(r["timestamp"].replace("Z", "+00:00"))
            when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
        except ValueError:
            when = None
        if not r["transaction_id"] or not r["sender_id"] or not r["receiver_id"] or amount is None or when is None:
            skipped += 1
            if len(problems) < 20:
                problems.append(f"row {i}: needs transaction_id, sender_id, receiver_id, amount and an ISO timestamp")
            continue
        if r["transaction_id"] in existing:
            skipped += 1
            continue
        currency = normalise_code(r["currency"]) or fallback
        if not re.fullmatch(r"[A-Z]{3}", currency or ""):
            skipped += 1
            if len(problems) < 20:
                problems.append(f"row {i}: no ISO currency code (add a currency column or send default_currency)")
            continue
        conversion = fx_service.convert(amount, currency, reporting)
        if conversion is None:
            skipped += 1
            if len(problems) < 20:
                problems.append(f"row {i}: no exchange rate from {currency} to {reporting}")
            continue
        if currency != reporting:
            converted[currency] = converted.get(currency, 0) + 1
        session.add(Transaction(
            transaction_id=r["transaction_id"][:128], sender_id=r["sender_id"][:128], receiver_id=r["receiver_id"][:128],
            amount=amount, base_amount=round(conversion.amount, 2), currency=currency,
            channel=(r["channel"] or "OTHER")[:20], timestamp=when.isoformat(),
            direction=r["direction"] if r["direction"] in ("inflow", "outflow") else "outflow",
            description=r["description"][:500] or None, receiver_bank_code=r["receiver_bank_code"][:35] or None,
            session_id=r["session_id"][:128] or None, scored_at=when.isoformat()))
        existing.add(r["transaction_id"])
        added += 1
        if added % 5000 == 0:
            session.commit()
    session.commit()
    return {"added": added, "skipped": skipped, "problems": problems, "reporting_currency": reporting,
            "converted_rows": converted,
            "note": "Other currencies were converted at the current published rate, not the rate on the day: "
                    "close enough for behaviour profiles, not for accounting." if converted else None}


@router.post("/incumbent", status_code=201)
def import_incumbent(file: UploadFile = File(...), mapping: Optional[str] = Form(None),
                           session: Session = Depends(get_session)):
    """The current system's decisions (CSV): transaction_id, and alerted (yes/no) or action, plus score and
    latency_ms when available."""
    try:
        rows = _rows(_upload(file), _mapping(mapping, ["transaction_id", "alerted", "action", "score", "latency_ms"]))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(422, str(exc))
    saved = 0
    for r in rows:
        if not r["transaction_id"]:
            continue
        flag = (r["alerted"] or r["action"]).lower()
        row = session.get(IncumbentDecision, r["transaction_id"]) or IncumbentDecision(transaction_id=r["transaction_id"][:128])
        row.alerted = flag in TRUE
        row.action = r["action"][:32] or None
        row.score, row.latency_ms = _float(r["score"]), _float(r["latency_ms"])
        session.add(row)
        saved += 1
    session.commit()
    return {"saved": saved}


@router.post("/outcomes", status_code=201)
def import_outcomes(file: UploadFile = File(...), mapping: Optional[str] = Form(None),
                          session: Session = Depends(get_session)):
    """Confirmed outcomes from the bank (CSV): transaction_id, outcome (fraud / legitimate), and loss_amount,
    recovered_amount and confirmed_at when known."""
    try:
        rows = _rows(_upload(file), _mapping(mapping, ["transaction_id", "outcome", "loss_amount",
                                                           "recovered_amount", "confirmed_at"]))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(422, str(exc))
    saved = skipped = 0
    for r in rows:
        verdict = r["outcome"].lower()
        if not r["transaction_id"] or verdict not in TRUE | {"legitimate", "legit", "genuine", "no", "0", "false"}:
            skipped += 1
            continue
        row = session.get(PilotOutcome, r["transaction_id"]) or PilotOutcome(transaction_id=r["transaction_id"][:128], fraud=False)
        row.fraud = verdict in TRUE
        row.loss_amount, row.recovered_amount = _float(r["loss_amount"]), _float(r["recovered_amount"])
        row.confirmed_at = r["confirmed_at"][:40] or None
        session.add(row)
        saved += 1
    session.commit()
    return {"saved": saved, "skipped": skipped}


@router.get("/comparison")
def pilot_comparison(days: int = Query(90, ge=1, le=730), maturity_days: int = Query(30, ge=0, le=180),
                           format: str = Query("json", pattern="^(json|md)$"),
                           bank: str = Query("the bank", max_length=80), session: Session = Depends(get_session)):
    result = comparison(session, days, maturity_days)
    if format == "md":
        return PlainTextResponse(markdown_report(result, bank), media_type="text/markdown")
    return result
