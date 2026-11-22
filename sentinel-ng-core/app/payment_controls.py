"""CBN instant-payment controls (circular of 12 March 2026, in force from 1 July 2026).

The circular sets minimum requirements for every institution offering instant payments:

* **Device binding** — a mobile banking app is active on one device at a time;
  moving to a new device needs re-activation.
* **New-device and new-account cap** — ₦20,000 for the first 24 hours after the
  app is activated on a new device (outflows) or for a newly opened account
  (inflows and outflows). Banks may set lower limits.
* **Opt-out** — customers can switch instant transfers off; then online instant
  transfers are refused.
* **Limits** — instant payment thresholds of ₦25m (individual) and ₦250m
  (corporate), adjustable per customer after enhanced due diligence.
* **Enterprise fraud monitoring of inflows and outflows** — see ``direction`` on
  the transaction and the inflow checks in the decision pipeline.

Unlike risk signals, these are *policy* outcomes: a breach is not a matter of
score. The decision is held for review and ``policy_blocks`` says why, so the
bank's channel can refuse the payment with the right message.
"""
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from .fx import money

from sqlalchemy import func
from sqlmodel import Field, Session, SQLModel, select

INSTANT_CHANNELS = {"MOBILE", "WEB"}


def _now() -> datetime:
    from .clock import now

    return now()


class DeviceBinding(SQLModel, table=True):
    """Devices a customer has used for mobile or internet banking. One active binding per account."""
    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True, max_length=128)
    device_id: str = Field(max_length=256)
    first_seen: str = Field(default_factory=lambda: _now().isoformat())
    bound_at: str = Field(default_factory=lambda: _now().isoformat())
    last_seen: str = Field(default_factory=lambda: _now().isoformat())
    active: bool = True
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class PaymentPreference(SQLModel, table=True):
    """Customer-controlled instant-payment settings and the account's onboarding date."""
    account_id: str = Field(primary_key=True, max_length=128)
    account_type: str = Field(default="individual", max_length=16)  # individual | corporate
    instant_transfers_enabled: bool = True
    daily_limit: Optional[float] = None  # None = the rule default for the account type
    language: Optional[str] = Field(default=None, max_length=16)  # preferred language for warnings, e.g. "yo", "pcm"
    opened_at: Optional[str] = None
    updated_at: str = Field(default_factory=lambda: _now().isoformat())
    updated_by: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


def bind_device(session: Session, account_id: str, device_id: str, commit: bool = True) -> DeviceBinding:
    """Make ``device_id`` the account's active device (re-activation on a new phone).

    Inside the scoring path ``commit=False`` keeps the change in the payment's own database
    transaction, so the per-customer lock taken by the decision pipeline is held until the
    payment is stored.
    """
    now = _now().isoformat()
    current = session.exec(select(DeviceBinding).where(
        DeviceBinding.account_id == account_id, DeviceBinding.device_id == device_id)).first()
    for other in session.exec(select(DeviceBinding).where(
            DeviceBinding.account_id == account_id, DeviceBinding.active == True)).all():  # noqa: E712
        if other.device_id != device_id:
            other.active = False
            session.add(other)
    if current:
        if not current.active:
            current.active, current.bound_at = True, now
        current.last_seen = now
    else:
        current = DeviceBinding(account_id=account_id, device_id=device_id, first_seen=now, bound_at=now,
                                last_seen=now)
    session.add(current)
    if commit:
        session.commit()
        session.refresh(current)
    else:
        session.flush()
    return current


def _outflow_since(session: Session, account_id: str, since: str) -> float:
    from .models import RiskAssessment, Transaction, reporting_amount

    total = session.exec(
        select(func.coalesce(func.sum(reporting_amount()), 0.0))
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.sender_id == account_id, RiskAssessment.created_at >= since,
               Transaction.direction != "inflow")
    ).one()
    return float(total or 0.0)


_EDGE_TABLE: Dict[str, bool] = {}


def _edge_outflow_since(session: Session, account_id: str, since: str) -> float:
    """Outflows the Go edge scored itself (its ``transactions`` table), so limits hold across both paths."""
    bind = session.get_bind()
    key = str(bind.url)
    if key not in _EDGE_TABLE:
        from sqlalchemy import inspect

        try:
            _EDGE_TABLE[key] = inspect(bind).has_table("transactions")
        except Exception:
            _EDGE_TABLE[key] = False
    if not _EDGE_TABLE[key]:
        return 0.0
    from sqlalchemy import text

    since_dt = datetime.fromisoformat(since.replace("Z", "+00:00"))
    total = session.execute(text("SELECT COALESCE(SUM(amount), 0) FROM transactions WHERE sender_id = :a AND timestamp >= :s"),
                            {"a": account_id, "s": since_dt}).scalar()
    return float(total or 0.0)


def _inflow_since(session: Session, account_id: str, since: str) -> float:
    from .models import RiskAssessment, Transaction, reporting_amount

    total = session.exec(
        select(func.coalesce(func.sum(reporting_amount()), 0.0))
        .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id)
        .where(Transaction.receiver_id == account_id, RiskAssessment.created_at >= since)
    ).one()
    return float(total or 0.0)


def _night_limit_block(txn, rules: Dict[str, Any], direction: str, sent_since) -> Optional[Dict[str, Any]]:
    """A cap on what can leave overnight (Brazil's Pix rule: R$1,000 between 20:00 and 06:00 local time
    for individuals by default). Off when ``night_limit_amount`` is 0. Coerced victims are often
    pressed into paying late at night, when they can't reach the bank or family."""
    limit = float(rules.get("night_limit_amount", 0) or 0)
    if not limit or direction == "inflow":
        return None
    from zoneinfo import ZoneInfo

    from .jurisdictions import get_jurisdiction

    try:
        tz = ZoneInfo(get_jurisdiction().timezone or "UTC")
    except Exception:
        tz = ZoneInfo("UTC")
    local = _now().astimezone(tz)
    start, end = int(rules.get("night_start_hour", 20)), int(rules.get("night_end_hour", 6))
    in_night = local.hour >= start or local.hour < end if start > end else start <= local.hour < end
    if not in_night:
        return None
    night_began = local.replace(hour=start, minute=0, second=0, microsecond=0)
    if local.hour < start:
        night_began -= timedelta(days=1)
    sent = sent_since(night_began.astimezone(timezone.utc).isoformat())
    if sent + txn.amount <= limit:
        return None
    return {"code": "NIGHT_LIMIT_EXCEEDED", "message":
            f"Between {start:02d}:00 and {end:02d}:00 transfers are limited to {money(limit)} "
            f"({money(sent)} already sent tonight). The limit protects you if someone is pressing you to pay."}


def evaluate(session: Session, txn, rules: Dict[str, Any], profile: Optional[Dict[str, Any]] = None
             ) -> List[Dict[str, Any]]:
    """Policy blocks for this transaction: ``[{code, message}]`` (empty when the payment may proceed).

    ``profile`` is the sender's behavioural profile from the decision pipeline; when given, outflow
    windows are summed from it instead of querying again.
    """
    def sent_since(since: str) -> float:
        edge = _edge_outflow_since(session, customer, since)
        if profile is not None:
            from .decisioning import outflow_in_window

            window = outflow_in_window(profile, since)
            if window is not None:
                return window[1] + edge
        return _outflow_since(session, customer, since) + edge

    blocks: List[Dict[str, Any]] = []
    direction = getattr(txn, "direction", None) or "outflow"
    customer = txn.receiver_id if direction == "inflow" else txn.sender_id
    night = _night_limit_block(txn, rules, direction, sent_since)
    if night:
        blocks.append(night)
    if not rules.get("cbn_ip_controls_enabled", True):
        return blocks
    channel = (txn.channel or "").upper()
    pref = session.get(PaymentPreference, customer)
    cap = float(rules["new_device_limit_amount"])
    hours = int(rules["new_device_cooldown_hours"])
    window_start = (_now() - timedelta(hours=hours))

    # New account: inflows and outflows capped during the first hours.
    if pref and pref.opened_at and pref.opened_at >= window_start.isoformat():
        moved = _inflow_since(session, customer, pref.opened_at) if direction == "inflow" \
            else sent_since(pref.opened_at)
        if moved + txn.amount > cap:
            verb = "receive" if direction == "inflow" else "send"
            blocks.append({"code": "NEW_ACCOUNT_LIMIT", "message":
                           f"New accounts can {verb} at most {money(cap)} in their first {hours} hours "
                           f"({money(moved)} already, this payment {money(txn.amount)})."})

    if direction == "inflow" or channel not in INSTANT_CHANNELS:
        return blocks

    if pref and not pref.instant_transfers_enabled:
        blocks.append({"code": "INSTANT_TRANSFERS_DISABLED",
                       "message": "The customer has switched off instant transfers. They can pay in a branch "
                                  "or switch transfers back on in the app with multi-factor authentication."})

    device = txn.device_fingerprint or txn.hardware_imei
    if device:
        prior = session.exec(select(DeviceBinding).where(DeviceBinding.account_id == customer)).all()
        existing = next((b for b in prior if b.device_id == device), None)
        if existing and existing.active:
            existing.last_seen = _now().isoformat()
            session.add(existing)
            session.flush()
            binding = existing
        else:
            # New (or previously retired) device: it becomes the bound device, as after app re-activation.
            binding = bind_device(session, customer, device, commit=False)
        device_changed = any(b.device_id != device for b in prior)
        if device_changed and binding.bound_at >= window_start.isoformat():
            sent = sent_since(binding.bound_at)
            if sent + txn.amount > cap:
                blocks.append({"code": "NEW_DEVICE_LIMIT", "message":
                               f"Transfers from a newly activated device are limited to {money(cap)} for "
                               f"{hours} hours ({money(sent)} already sent, this payment {money(txn.amount)})."})

    kind = pref.account_type if pref else "individual"
    limit = pref.daily_limit if pref and pref.daily_limit else float(
        rules["instant_limit_corporate" if kind == "corporate" else "instant_limit_individual"])
    sent_today = sent_since((_now() - timedelta(hours=24)).isoformat())
    if sent_today + txn.amount > limit:
        blocks.append({"code": "INSTANT_LIMIT_EXCEEDED", "message":
                       f"Instant transfers are limited to {money(limit)} per 24 hours for this customer "
                       f"({money(sent_today)} already sent). Higher limits need enhanced due diligence."})
    return blocks


def preference_dict(pref: Optional[PaymentPreference], account_id: str, rules: Dict[str, Any]) -> Dict[str, Any]:
    kind = pref.account_type if pref else "individual"
    default = rules["instant_limit_corporate" if kind == "corporate" else "instant_limit_individual"]
    return {
        "account_id": account_id, "account_type": kind,
        "instant_transfers_enabled": pref.instant_transfers_enabled if pref else True,
        "daily_limit": (pref.daily_limit if pref and pref.daily_limit else default),
        "custom_limit": bool(pref and pref.daily_limit),
        "language": pref.language if pref else None,
        "opened_at": pref.opened_at if pref else None,
        "updated_at": pref.updated_at if pref else None, "updated_by": pref.updated_by if pref else None,
    }
