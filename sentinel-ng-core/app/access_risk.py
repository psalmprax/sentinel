"""Access risk: account takeover at login, and risk-based authentication for sensitive actions.

``session_check`` scores a login or session against what the platform has seen for the account:
devices and networks it used before (payments, earlier logins, step-ups), failed logins in the last
15 minutes, the session SDK's signals (remote-control apps, screen sharing, a call in progress,
emulators, tampered apps), a recent SIM swap and consortium reports. Every check records an event, so
the history builds itself; banks also report ``login_failure`` and ``step_up_passed`` events.

``authorize`` turns that risk into a decision for an action — log in, add a payee, change the phone
number or e-mail, reset credentials, enrol a device, make a high-value payment — with thresholds per
action, and picks only step-up methods the situation hasn't compromised: no SMS OTP after a SIM swap or
while a call, remote control or screen sharing is active (the codes are read out to the scammer), and
no device-bound factor on a device the account has never used. When no safe method remains the answer
is DENY, with a verified call-back as the way forward.
"""
from __future__ import annotations

from .tenancy import by_account
import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Set

from pydantic import BaseModel, Field as PField, field_validator
from sqlmodel import Field, Session, SQLModel, select

from .models import AccountProfile, AccountStatus, Transaction, utc_now_iso

logger = logging.getLogger("sentinel.access_risk")

EVENTS = ("session_check", "login_success", "login_failure", "step_up_passed", "step_up_failed")
TRUSTED_EVENTS = {"login_success", "step_up_passed"}
HISTORY_DAYS = 180

ACTIONS = {
    # action: (step-up from, deny from)
    "login": (40, 80),
    "high_value_payment": (25, 75),
    "add_beneficiary": (20, 70),
    "change_phone": (20, 70),
    "change_email": (20, 70),
    "reset_credentials": (20, 70),
    "enrol_device": (20, 70),
}

POINTS = {
    "NEW_DEVICE_LOGIN": 25,
    "NEW_NETWORK": 10,
    "FAILED_LOGIN_VELOCITY": 35,
    "CREDENTIAL_STUFFING_VELOCITY": 60,
    "REMOTE_ACCESS_TOOL": 45,
    "SCREEN_BEING_SHARED": 35,
    "ACTIVE_CALL_DURING_SESSION": 15,
    "AUTOMATION_OR_EMULATOR": 40,
    "COMPROMISED_DEVICE": 20,
    "TAMPERED_APP_OR_DEVICE": 40,
    "RECENT_SIM_SWAP": 40,
    "CONSORTIUM_REPORTED": 30,
}
STEP_UP_METHODS = ("passkey", "in_app_biometric", "otp_sms", "verified_callback")


class AccessEvent(SQLModel, table=True):
    """A login, session check or step-up outcome for an account (tenant-scoped)."""
    __tablename__ = "access_event"

    id: Optional[int] = Field(default=None, primary_key=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    account_id: str = Field(index=True, max_length=128)
    event: str = Field(max_length=24)
    device_id: Optional[str] = Field(default=None, max_length=128)
    ip_address: Optional[str] = Field(default=None, max_length=45)
    created_at: str = Field(default_factory=utc_now_iso, index=True)
    # The assessment of this access (2.10): what was asked, the decision and why, for the analysts' view
    action: Optional[str] = Field(default=None, max_length=32)
    decision: Optional[str] = Field(default=None, index=True, max_length=16)
    risk_score: Optional[float] = None
    flags: Optional[str] = Field(default=None, max_length=512)


class SessionCheckIn(BaseModel):
    account_id: str = PField(min_length=1, max_length=128)
    event: str = "session_check"
    device_id: Optional[str] = PField(None, max_length=128)
    ip_address: Optional[str] = PField(None, max_length=45)
    session_id: Optional[str] = PField(None, max_length=128)   # links session SDK signals
    phone: Optional[str] = PField(None, max_length=20)         # E.164, for the SIM-swap check

    @field_validator("event")
    @classmethod
    def _event(cls, value: str) -> str:
        value = (value or "session_check").lower()
        if value not in EVENTS:
            raise ValueError(f"event must be one of {', '.join(EVENTS)}")
        return value

    @field_validator("ip_address")
    @classmethod
    def _ip(cls, value: Optional[str]) -> Optional[str]:
        if value in (None, ""):
            return None
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            raise ValueError("ip_address must be an IPv4 or IPv6 address")


class AuthorizeIn(SessionCheckIn):
    action: str = "login"

    @field_validator("action")
    @classmethod
    def _action(cls, value: str) -> str:
        value = (value or "login").lower()
        if value not in ACTIONS:
            raise ValueError(f"action must be one of {', '.join(ACTIONS)}")
        return value


def network_of(ip: Optional[str]) -> Optional[str]:
    """The /24 (IPv4) or /48 (IPv6) network: same ISP line or office, not just the same address."""
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def _since(days: int = HISTORY_DAYS) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def history(session: Session, account_id: str) -> Dict[str, Set[str]]:
    """Devices and networks the account used: payments, trusted logins and step-ups, the profile."""
    devices: Set[str] = set()
    networks: Set[str] = set()
    since = _since()
    for device, imei, ip in session.exec(
            select(Transaction.device_fingerprint, Transaction.hardware_imei, Transaction.ip_address)
            .where(Transaction.sender_id == account_id, Transaction.timestamp >= since)
            .limit(2000)).all():
        devices.update(d for d in (device, imei) if d)
        if network_of(ip):
            networks.add(network_of(ip))
    for device, ip in session.exec(
            select(AccessEvent.device_id, AccessEvent.ip_address)
            .where(AccessEvent.account_id == account_id, AccessEvent.event.in_(TRUSTED_EVENTS),
                   AccessEvent.created_at >= since)
            .limit(2000)).all():
        if device:
            devices.add(device)
        if network_of(ip):
            networks.add(network_of(ip))
    profile = by_account(session, AccountProfile, account_id)
    if profile:
        devices.update(d for d in (profile.last_known_device_id, profile.last_known_imei) if d)
        if network_of(profile.last_known_ip):
            networks.add(network_of(profile.last_known_ip))
    return {"devices": devices, "networks": networks}


def _recent_failures(session: Session, account_id: str, minutes: int = 15) -> int:
    since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    return len(session.exec(select(AccessEvent.id).where(
        AccessEvent.account_id == account_id, AccessEvent.event == "login_failure",
        AccessEvent.created_at >= since)).all())


def _session_flags(signals: Optional[Dict[str, Any]]) -> List[str]:
    if not signals:
        return []
    flags = []
    if signals.get("remote_access") or signals.get("remote_access_apps"):
        flags.append("REMOTE_ACCESS_TOOL")
    if signals.get("screen_sharing"):
        flags.append("SCREEN_BEING_SHARED")
    if signals.get("on_call"):
        flags.append("ACTIVE_CALL_DURING_SESSION")
    if signals.get("automation") or signals.get("emulator"):
        flags.append("AUTOMATION_OR_EMULATOR")
    if signals.get("rooted"):
        flags.append("COMPROMISED_DEVICE")
    integrity = signals.get("integrity") or {}
    if integrity and (integrity.get("app_recognized") is False or integrity.get("device_integrity") is False):
        flags.append("TAMPERED_APP_OR_DEVICE")
    return flags


def _consortium_hits(session: Session, account_id: str) -> int:
    from .multi_tenant import InterBankAlert

    return len(session.exec(select(InterBankAlert.id).where(
        InterBankAlert.account_id == account_id, InterBankAlert.status == "ACTIVE")
        .execution_options(skip_tenant_scope=True)).all())


def assess(session: Session, payload: SessionCheckIn) -> Dict[str, Any]:
    """Risk of this access. Adds its AccessEvent to the session (``result["_event"]``) without committing:
    the caller stores the decision on that same row and commits once."""
    flags: List[str] = []
    seen = history(session, payload.account_id)
    has_history = bool(seen["devices"] or seen["networks"])

    if payload.device_id and has_history and payload.device_id not in seen["devices"]:
        flags.append("NEW_DEVICE_LOGIN")
    net = network_of(payload.ip_address)
    if net and seen["networks"] and net not in seen["networks"]:
        flags.append("NEW_NETWORK")

    failures = _recent_failures(session, payload.account_id) + (1 if payload.event == "login_failure" else 0)
    if failures >= 10:
        flags.append("CREDENTIAL_STUFFING_VELOCITY")
    elif failures >= 3:
        flags.append("FAILED_LOGIN_VELOCITY")

    from . import session_intel, telco_signals

    signals = session_intel.latest(session, payload.session_id, payload.account_id)
    flags += _session_flags(signals)

    sim = telco_signals.recent_sim_swap(payload.phone) if payload.phone else None
    if sim and sim.get("swapped"):
        flags.append("RECENT_SIM_SWAP")
    try:
        if _consortium_hits(session, payload.account_id):
            flags.append("CONSORTIUM_REPORTED")
    except Exception as exc:
        logger.warning("[ACCESS] Consortium lookup failed: %s", exc)

    profile = by_account(session, AccountProfile, payload.account_id)
    frozen = bool(profile and profile.status == AccountStatus.FROZEN)

    score = float(min(sum(POINTS[f] for f in flags), 100))
    event = AccessEvent(account_id=payload.account_id, event=payload.event, device_id=payload.device_id,
                        ip_address=payload.ip_address, risk_score=score)
    session.add(event)
    return {
        "_event": event,
        "account_id": payload.account_id,
        "risk_score": score,
        "flags": flags,
        "account_frozen": frozen,
        "history": {"known_devices": len(seen["devices"]), "known_networks": len(seen["networks"]),
                    "first_access": not has_history},
        "failed_logins_15m": failures,
        "session_signals": signals is not None,
        "sim_swap_checked": bool(sim and sim.get("available")),
    }


def session_check(session: Session, payload: SessionCheckIn) -> Dict[str, Any]:
    result = assess(session, payload)
    step_up, deny = ACTIONS["login"]
    score = result["risk_score"]
    result["recommended_action"] = ("DENY" if result["account_frozen"] or score >= deny else
                                    "STEP_UP" if score >= step_up else "ALLOW")
    reasons = result["flags"] + (["ACCOUNT_FROZEN"] if result["account_frozen"] else [])
    _record_decision(session, result.pop("_event"), "login", result["recommended_action"], reasons)
    return result


def _record_decision(session: Session, event: AccessEvent, action: str, decision: str, reasons: List[str]) -> None:
    """Store the decision and its reasons on this check's own event, with the assessment, in one commit."""
    event.action, event.decision = action, decision
    event.flags = ",".join(dict.fromkeys(reasons))[:512] or None
    session.add(event)
    session.commit()


def recent(session: Session, days: int = 7, decision: Optional[str] = None, account_id: Optional[str] = None,
           limit: int = 200) -> List[Dict[str, Any]]:
    """Recent assessed accesses, newest first (the bank's own: AccessEvent is tenant-scoped)."""
    query = select(AccessEvent).where(AccessEvent.created_at >= _since(days), AccessEvent.decision.is_not(None))
    if decision:
        query = query.where(AccessEvent.decision == decision.upper())
    if account_id:
        query = query.where(AccessEvent.account_id == account_id)
    rows = session.exec(query.order_by(AccessEvent.id.desc()).limit(limit)).all()
    return [{"id": r.id, "account_id": r.account_id, "action": r.action, "decision": r.decision,
             "risk_score": r.risk_score, "flags": [f for f in (r.flags or "").split(",") if f],
             "event": r.event, "device_id": r.device_id, "ip_address": r.ip_address, "created_at": r.created_at}
            for r in rows]


def safe_methods(flags: Iterable[str]) -> List[str]:
    """Step-up methods the current situation has not compromised, strongest first."""
    flags = set(flags)
    methods = list(STEP_UP_METHODS)
    if flags & {"RECENT_SIM_SWAP", "ACTIVE_CALL_DURING_SESSION", "REMOTE_ACCESS_TOOL", "SCREEN_BEING_SHARED"}:
        methods.remove("otp_sms")            # the code reaches, or is read out to, the fraudster
    if flags & {"NEW_DEVICE_LOGIN", "REMOTE_ACCESS_TOOL", "AUTOMATION_OR_EMULATOR", "TAMPERED_APP_OR_DEVICE"}:
        methods.remove("passkey")            # bound to a device the attacker may now control
        methods.remove("in_app_biometric")
    return methods


def authorize(session: Session, payload: AuthorizeIn) -> Dict[str, Any]:
    result = assess(session, payload)
    step_up, deny = ACTIONS[payload.action]
    score = result["risk_score"]
    reasons = list(result["flags"])
    if result["account_frozen"]:
        decision, methods = "DENY", []
        reasons.append("ACCOUNT_FROZEN")
    elif score >= deny:
        decision, methods = "DENY", ["verified_callback"]
    elif score >= step_up:
        methods = [m for m in safe_methods(result["flags"]) if m != "verified_callback"]
        decision = "STEP_UP" if methods else "DENY"
        if not methods:
            reasons.append("NO_SAFE_STEP_UP")
            methods = ["verified_callback"]
    else:
        decision, methods = "ALLOW", []
    _record_decision(session, result.pop("_event"), payload.action, decision, reasons)
    return {**result, "action": payload.action, "decision": decision, "step_up_methods": methods,
            "reasons": reasons, "thresholds": {"step_up": step_up, "deny": deny}}
