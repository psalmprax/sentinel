"""Data-protection controls: log redaction, retention, and data-subject access.

* **Log redaction** (NDPA 2023 security of processing; PCI DSS 3.3/3.4): card
  numbers, BVNs, Nigerian phone numbers and email addresses are masked in every
  log line before it leaves the process.
* **Retention** (NDPA storage limitation; MLPPA 2022 five-year record keeping):
  scoring records older than ``DATA_RETENTION_DAYS`` (default 1,825 days, five
  years) and session signals older than ``SESSION_SIGNAL_RETENTION_DAYS``
  (default 90) are deleted, except anything under legal hold — confirmed fraud,
  open investigations and open disputes. The audit log is never purged here:
  it is the evidence trail and its hash chain must stay intact.
* **Data-subject access** (NDPA right of access and portability): everything
  SentinelNG holds about one account in a single export, itself audited.
"""
from .tenancy import by_account
import logging
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from sqlmodel import Session, select

logger = logging.getLogger("sentinel.compliance")

# ─────────────────────────────── Log redaction ───────────────────────────────

_PAN = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")
_BVN = re.compile(r"(?i)\b(bvn|nin)([\"'\s:=]+)(\d{11})\b")
_PHONE = re.compile(r"(?<![\d+])(?:\+?234|0)[789][01]\d{8}(?!\d)")
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total, alt = total + d, not alt
    return total % 10 == 0


def _mask_pan(match: "re.Match") -> str:
    raw = match.group(0)
    digits = re.sub(r"\D", "", raw)
    if 13 <= len(digits) <= 19 and _luhn(digits):
        return f"{digits[:6]}{'*' * (len(digits) - 10)}{digits[-4:]}"
    return raw


def redact(text: str) -> str:
    if not text:
        return text
    text = _PAN.sub(_mask_pan, text)
    text = _BVN.sub(lambda m: f"{m.group(1)}{m.group(2)}*******{m.group(3)[-4:]}", text)
    text = _PHONE.sub(lambda m: m.group(0)[:-7] + "***" + m.group(0)[-4:], text)
    text = _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = redact(message)
        if cleaned != message:
            record.msg, record.args = cleaned, None
        return True


_installed = False


def install_log_redaction() -> None:
    """Attach the filter to every handler on the root logger (idempotent)."""
    global _installed
    if _installed or os.getenv("LOG_REDACTION", "true").lower() != "true":
        return
    flt = RedactingFilter()
    root = logging.getLogger()
    for handler in root.handlers:
        handler.addFilter(flt)
    # Loggers created later propagate to these handlers, so one pass is enough.
    root.addFilter(flt)
    _installed = True


# ─────────────────────────────── Retention ───────────────────────────────

def retention_policy() -> Dict[str, Any]:
    return {
        "scoring_records_days": int(os.getenv("DATA_RETENTION_DAYS", "1825")),
        "session_signals_days": int(os.getenv("SESSION_SIGNAL_RETENTION_DAYS", "90")),
        # Login history only needs to cover access_risk's 180-day device and network memory; staff activity
        # covers the insider-risk windows plus time to investigate.
        "access_events_days": int(os.getenv("ACCESS_EVENT_RETENTION_DAYS", "180")),
        "staff_activity_days": int(os.getenv("STAFF_ACTIVITY_RETENTION_DAYS", "730")),
        "media_verification_days": int(os.getenv("MEDIA_VERIFICATION_RETENTION_DAYS", "180")),
        # Identifier links not seen again in this long; this also clears hashes made with a retired pepper
        "entity_links_days": int(os.getenv("ENTITY_LINK_RETENTION_DAYS", "730")),
        "legal_hold": ["confirmed fraud (reversed investigations, approved disputes)",
                       "open investigations", "open disputes"],
        "never_purged": ["audit log (hash-chained evidence)"],
    }


def run_retention(session: Session, dry_run: bool = True, days: int = None, signal_days: int = None) -> Dict[str, Any]:
    from .claims import FraudClaim
    from .models import InvestigationReport, RiskAssessment, Transaction
    from .session_intel import SessionSignal

    policy = retention_policy()
    days = policy["scoring_records_days"] if days is None else days
    signal_days = policy["session_signals_days"] if signal_days is None else signal_days
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=days)).isoformat()
    signal_cutoff = (now - timedelta(days=signal_days)).isoformat()

    held = set(session.exec(select(InvestigationReport.transaction_id).where(
        (InvestigationReport.status == "REVERSED_BY_ANALYST") |
        (InvestigationReport.status == "OPEN") | (InvestigationReport.status == "PENDING_REVIEW"))).all())
    held |= set(session.exec(select(FraudClaim.transaction_id).where(
        FraudClaim.status.in_(["SUBMITTED", "UNDER_REVIEW", "APPROVED", "REFUNDED"]))).all())

    old_ids = set(session.exec(select(RiskAssessment.transaction_id).where(RiskAssessment.created_at < cutoff)).all())
    # A transaction is only purged when *all* its assessments are old.
    recent = set(session.exec(select(RiskAssessment.transaction_id).where(
        RiskAssessment.created_at >= cutoff, RiskAssessment.transaction_id.in_(list(old_ids) or [""]))).all())
    purge = sorted(old_ids - recent - held)
    signals = session.exec(select(SessionSignal).where(SessionSignal.created_at < signal_cutoff)).all()
    from .access_risk import AccessEvent
    from .insider_risk import StaffEvent

    access_cutoff = (now - timedelta(days=policy["access_events_days"])).isoformat()
    staff_cutoff = (now - timedelta(days=policy["staff_activity_days"])).isoformat()
    access = session.exec(select(AccessEvent).where(AccessEvent.created_at < access_cutoff)).all()
    staff = session.exec(select(StaffEvent).where(StaffEvent.occurred_at < staff_cutoff)).all()
    from .media_verification import MediaVerification

    media_cutoff = (now - timedelta(days=policy["media_verification_days"])).isoformat()
    media = session.exec(select(MediaVerification).where(MediaVerification.created_at < media_cutoff)).all()
    from .entity_resolution import EntityLink

    links_cutoff = (now - timedelta(days=policy["entity_links_days"])).isoformat()
    links = session.exec(select(EntityLink).where(EntityLink.last_seen < links_cutoff)).all()

    result = {"dry_run": dry_run, "cutoff": cutoff, "signal_cutoff": signal_cutoff,
              "transactions": len(purge), "on_legal_hold": len(old_ids & held), "session_signals": len(signals),
              "access_events": len(access), "staff_events": len(staff), "media_verifications": len(media),
              "entity_links": len(links)}
    if dry_run:
        return result

    for start in range(0, len(purge), 500):
        chunk = purge[start:start + 500]
        for model, column in ((RiskAssessment, RiskAssessment.transaction_id),
                              (InvestigationReport, InvestigationReport.transaction_id),
                              (FraudClaim, FraudClaim.transaction_id)):
            for row in session.exec(select(model).where(column.in_(chunk))).all():
                session.delete(row)
        session.flush()
        for row in session.exec(select(Transaction).where(Transaction.transaction_id.in_(chunk))).all():
            session.delete(row)
        session.commit()
    for row in [*signals, *access, *staff, *media, *links]:
        session.delete(row)
    session.commit()
    logger.info("Retention purge removed %d transactions and %d session signal batches", len(purge), len(signals))
    return result


# ─────────────────────────────── Data-subject access ───────────────────────────────

def subject_export(session: Session, account_id: str) -> Dict[str, Any]:
    """Everything held about one account: profile, payments, decisions, cases, disputes, lists, devices, signals."""
    from .claims import FraudClaim
    from .decisioning import stored_reasons
    from .lists import ListEntry
    from .models import AccountProfile, InvestigationReport, RiskAssessment, Transaction
    from .payment_controls import DeviceBinding, PaymentPreference
    from .session_intel import SessionSignal

    txns = session.exec(select(Transaction).where(
        (Transaction.sender_id == account_id) | (Transaction.receiver_id == account_id))).all()
    ids = [t.transaction_id for t in txns]
    assessments: Dict[str, List[Any]] = {}
    for a in session.exec(select(RiskAssessment).where(RiskAssessment.transaction_id.in_(ids or [""]))).all():
        assessments.setdefault(a.transaction_id, []).append(a)

    def dump(obj) -> Dict[str, Any]:
        data = obj.model_dump()
        return {k: (v.value if hasattr(v, "value") else v) for k, v in data.items()}

    payments = []
    for t in txns:
        row = dump(t)
        row["role"] = "sender" if t.sender_id == account_id else "receiver"
        row["decisions"] = [{"risk_score": a.risk_score, "risk_level": dump(a)["risk_level"],
                             "action": dump(a)["recommended_action"], "created_at": a.created_at,
                             "reasons": stored_reasons(a), "customer_warning": a.customer_warning,
                             "warning_response": a.warning_response} for a in assessments.get(t.transaction_id, [])]
        payments.append(row)

    profile = by_account(session, AccountProfile, account_id)
    pref = by_account(session, PaymentPreference, account_id)
    return {
        "account_id": account_id,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "purposes": ["fraud prevention and detection", "regulatory reporting (CBN, NFIU, NIBSS)",
                     "anti-money-laundering record keeping"],
        "retention": retention_policy(),
        "profile": dump(profile) if profile else None,
        "payment_settings": dump(pref) if pref else None,
        "payments": payments,
        "investigations": [dump(r) for r in session.exec(select(InvestigationReport).where(
            InvestigationReport.transaction_id.in_(ids or [""]))).all()],
        "disputes": [dump(c) for c in session.exec(select(FraudClaim).where(
            (FraudClaim.claimant_account_id == account_id) | FraudClaim.transaction_id.in_(ids or [""]))).all()],
        "list_entries": [dump(e) for e in session.exec(select(ListEntry).where(
            ListEntry.value == account_id.upper())).all()],
        "devices": [dump(d) for d in session.exec(select(DeviceBinding).where(
            DeviceBinding.account_id == account_id)).all()],
        "session_signals": [dump(s) for s in session.exec(select(SessionSignal).where(
            SessionSignal.account_id == account_id)).all()],
        "counts": {"payments": len(payments)},
    }
