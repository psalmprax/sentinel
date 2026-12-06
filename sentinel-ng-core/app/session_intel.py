"""Session intelligence: what was happening on the customer's device during the payment.

Authorised push-payment (APP) scams are invisible in the payment itself: the
customer really is the one paying. What gives them away is the session around
the payment — a phone call in progress, a remote-control app running, account
details pasted from a chat, the customer repeatedly leaving the app to check
messages. The bank's web and mobile apps send these signals (never keystroke
content, never screen content) with the SentinelNG session SDK, and the
decision pipeline turns them into reason codes.

When the decision includes scam signals, the score response also carries a
``customer_warning`` the bank's app can show before the payment is released,
and the customer's answer (cancelled or proceeded) is recorded so the bank can
measure fraud prevented by warnings.
"""
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field as PField, field_validator
from sqlmodel import Field, Session, SQLModel, select

from .models import utc_now_iso

logger = logging.getLogger("sentinel.session")

SIGNAL_TTL_MINUTES = int(os.getenv("SESSION_SIGNAL_TTL_MINUTES", "30"))
PAYMENT_FIELDS = {"beneficiary_account", "beneficiary_name", "amount", "narration"}


class SessionSignal(SQLModel, table=True):
    """One batch of session signals from the bank's app. Latest batch per session wins."""
    id: Optional[int] = Field(default=None, primary_key=True)
    session_id: str = Field(index=True, max_length=128)
    account_id: str = Field(index=True, max_length=128)
    device_id: Optional[str] = Field(default=None, max_length=256)
    platform: str = Field(default="web", max_length=16)
    signals: str = "{}"
    created_at: str = Field(default_factory=utc_now_iso, index=True)
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


# ─────────────────────────────── Request schema ───────────────────────────────

class TypingRhythm(BaseModel):
    keystrokes: int = PField(0, ge=0, le=100_000)
    mean_interval_ms: float = PField(0, ge=0, le=600_000)
    std_interval_ms: float = PField(0, ge=0, le=600_000)


class PointerActivity(BaseModel):
    moves: int = PField(0, ge=0, le=10_000_000)
    clicks: int = PField(0, ge=0, le=100_000)
    clicks_without_movement: int = PField(0, ge=0, le=100_000)


class IntegrityVerdict(BaseModel):
    """Device and app attestation, verified server-side.

    Either the bank's backend verifies Play Integrity / App Attest and reports the verdict here, or
    (Android) it passes ``integrity_token`` and SentinelNG verifies it with Google when
    ``PLAY_INTEGRITY_PACKAGE`` and Google credentials are configured.
    """
    verified: bool = False
    provider: Optional[str] = PField(None, pattern="^(play_integrity|app_attest|other)$")
    app_recognized: Optional[bool] = None
    device_integrity: Optional[bool] = None
    detail: Optional[str] = PField(None, max_length=200)


class SessionEvent(BaseModel):
    """One typed, privacy-minimal interaction event measured from session start.

    Only the event type and monotonic elapsed offset are accepted; no field contents,
    coordinates, absolute timestamps or free-form strings are stored.
    """
    name: str = PField(pattern=(
        "^(PAYMENT_SCREEN_OPENED|BENEFICIARY_ADDED|BENEFICIARY_DETAILS_ENTERED|"
        "AUTHENTICATION_STARTED|AUTHENTICATION_FAILED|AUTHENTICATION_PASSED|"
        "APP_HIDDEN|APP_RESUMED|PAYMENT_SUBMITTED)$"
    ))
    elapsed_ms: int = PField(ge=0, le=86_400_000)


class Signals(BaseModel):
    """Everything is optional: send what your platform can observe."""
    integrity: Optional[IntegrityVerdict] = None
    integrity_token: Optional[str] = PField(None, max_length=8192)
    # Native apps (Android TelephonyManager/AudioManager, iOS CXCallObserver)
    on_call: Optional[bool] = None
    call_duration_seconds: Optional[int] = PField(None, ge=0, le=86_400)
    # Android accessibility services or known remote-control apps (AnyDesk, TeamViewer QuickSupport…)
    remote_access: Optional[bool] = None
    remote_access_apps: List[str] = PField(default_factory=list, max_length=20)
    # iOS UIScreen.isCaptured, Android MediaProjection in use
    screen_sharing: Optional[bool] = None
    rooted: Optional[bool] = None
    emulator: Optional[bool] = None
    # Web: navigator.webdriver, headless markers
    automation: Optional[bool] = None
    # Which payment fields had content pasted in (names only, never the content)
    pasted_fields: List[str] = PField(default_factory=list, max_length=20)
    typing: Optional[TypingRhythm] = None
    pointer: Optional[PointerActivity] = None
    # Time from opening the payment screen to pressing pay
    session_duration_ms: Optional[int] = PField(None, ge=0, le=86_400_000)
    # Times the customer left the app / tab during the payment, and total time away
    focus_changes: Optional[int] = PField(None, ge=0, le=10_000)
    hidden_ms: Optional[int] = PField(None, ge=0, le=86_400_000)
    timezone: Optional[str] = PField(None, max_length=64)
    language: Optional[str] = PField(None, max_length=32)
    # Coaching cues: a victim on the phone pauses to listen and types details as they are read out
    payee_added_this_session: Optional[bool] = None
    longest_pause_ms: Optional[int] = PField(None, ge=0, le=86_400_000)   # longest gap between inputs
    beneficiary_typing: Optional[TypingRhythm] = None                    # rhythm on the account-number field
    event_sequence: List[SessionEvent] = PField(default_factory=list, max_length=64)

    @field_validator("remote_access_apps", "pasted_fields")
    @classmethod
    def _short_strings(cls, values: List[str]) -> List[str]:
        return [str(v)[:64] for v in values]

    @field_validator("event_sequence")
    @classmethod
    def _monotonic_event_sequence(cls, values: List[SessionEvent]) -> List[SessionEvent]:
        if any(values[i].elapsed_ms > values[i + 1].elapsed_ms for i in range(len(values) - 1)):
            raise ValueError("event_sequence elapsed_ms values must be nondecreasing")
        return values



class SessionSignalsIn(BaseModel):
    session_id: str = PField(min_length=8, max_length=128)
    account_id: str = PField(min_length=1, max_length=128)
    device_id: Optional[str] = PField(None, max_length=256)
    platform: str = PField("web", pattern="^(web|android|ios|ussd)$")
    signals: Signals = PField(default_factory=Signals)


def record(session: Session, payload: SessionSignalsIn) -> SessionSignal:
    row = SessionSignal(
        session_id=payload.session_id, account_id=payload.account_id, device_id=payload.device_id,
        platform=payload.platform,
        # The raw attestation token is never stored, only the verdict.
        signals=payload.signals.model_dump_json(exclude_none=True, exclude={"integrity_token"}),
    )
    session.add(row)
    session.commit()
    session.refresh(row)
    return row


def latest(session: Session, session_id: Optional[str], account_id: str) -> Optional[Dict[str, Any]]:
    """Fresh signals for this session, only if they belong to the paying account."""
    if not session_id:
        return None
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=SIGNAL_TTL_MINUTES)).isoformat()
    row = session.exec(
        select(SessionSignal)
        .where(SessionSignal.session_id == session_id, SessionSignal.created_at >= cutoff)
        .order_by(SessionSignal.id.desc())
    ).first()
    if not row or row.account_id != account_id:
        return None
    data = json.loads(row.signals or "{}")
    data["_platform"] = row.platform
    data["_device_id"] = row.device_id
    return data


# ─────────────────────────────── Signals → reasons ───────────────────────────────

SESSION_REASON_TEXT = {
    "REMOTE_ACCESS_TOOL": "A remote-control app was active during the payment",
    "SCREEN_BEING_SHARED": "The screen was being shared or recorded during the payment",
    "ACTIVE_CALL_DURING_PAYMENT": "The customer was on a phone call while making the payment",
    "AUTOMATION_OR_EMULATOR": "The session looks automated or ran on an emulator",
    "COMPROMISED_DEVICE": "The device is rooted or jailbroken",
    "PASTED_PAYMENT_DETAILS": "Payment details were pasted rather than typed",
    "SWITCHING_AWAY_DURING_PAYMENT": "The customer repeatedly left the app during the payment",
    "SCAM_COACHING_PATTERN": "Session signals together with a new or unusual payment match a coached scam",
    "NEW_DEVICE_FOR_CUSTOMER": "The customer has not paid from this device before",
    "TAMPERED_APP_OR_DEVICE": "Attestation says the banking app or the device is not genuine",
    "UNVERIFIED_APP_SESSION": "The app session could not be attested",
    "NO_SESSION_SIGNALS": "No session signals were sent for an app or web payment",
}

COACHING_CONTEXT = {"FIRST_TIME_BENEFICIARY", "AMOUNT_SPIKE_VS_PROFILE", "SOCIAL_ENGINEERING_MARKER",
                    "SCAM_NARRATIVE", "PAYEE_NAME_MISMATCH", "ACCOUNT_DRAIN", "REFUND_REQUEST_PATTERN",
                    "IMPERSONATING_PAYEE_NAME", "AT_LIMIT_PAYMENT", "REFUND_WITHOUT_RECEIPT",
                    "MULE_FAN_IN_PATTERN", "CONSORTIUM_REPORTED"}


def session_reasons(signals: Optional[Dict[str, Any]], context_codes: set, make_reason,
                    rules: Optional[Dict[str, Any]] = None, channel: Optional[str] = None) -> List[Dict[str, Any]]:
    """Turn a session's signals into reasons. ``context_codes`` are reasons already raised.

    Signals come from the customer's device, so they are only as trustworthy as the app. Attestation
    (``integrity``) tells genuine apps from tampered ones; the rules ``session_signals_required`` and
    ``attestation_required`` stop a modified client from simply sending nothing or a clean report.
    """
    rules = rules or {}
    app_channel = (channel or "").upper() in ("MOBILE", "WEB")
    if not signals:
        if app_channel and rules.get("session_signals_required"):
            return [make_reason("NO_SESSION_SIGNALS", 10)]
        return []
    out: List[Dict[str, Any]] = []
    pressure = False

    integrity = signals.get("integrity") or {}
    native = signals.get("_platform") in ("android", "ios")
    if integrity.get("verified") and (integrity.get("app_recognized") is False or integrity.get("device_integrity") is False):
        out.append(make_reason("TAMPERED_APP_OR_DEVICE", 35, detail=SESSION_REASON_TEXT["TAMPERED_APP_OR_DEVICE"]
                               + (f" ({integrity['detail']})" if integrity.get("detail") else "")))
        pressure = True
    elif native and not integrity.get("verified") and rules.get("attestation_required"):
        out.append(make_reason("UNVERIFIED_APP_SESSION", 15))

    if signals.get("remote_access"):
        apps = ", ".join(signals.get("remote_access_apps") or [])
        out.append(make_reason("REMOTE_ACCESS_TOOL", 35, detail=SESSION_REASON_TEXT["REMOTE_ACCESS_TOOL"]
                               + (f" ({apps})" if apps else "")))
        pressure = True
    if signals.get("screen_sharing"):
        out.append(make_reason("SCREEN_BEING_SHARED", 25))
        pressure = True
    if signals.get("on_call"):
        minutes = (signals.get("call_duration_seconds") or 0) // 60
        out.append(make_reason("ACTIVE_CALL_DURING_PAYMENT", 15, detail=SESSION_REASON_TEXT["ACTIVE_CALL_DURING_PAYMENT"]
                               + (f" (call running for {minutes} min)" if minutes else "")))
        pressure = True
    if signals.get("automation") or signals.get("emulator"):
        out.append(make_reason("AUTOMATION_OR_EMULATOR", 25))
    if signals.get("rooted"):
        out.append(make_reason("COMPROMISED_DEVICE", 10))

    pasted = sorted(set(signals.get("pasted_fields") or []) & {"beneficiary_account", "amount"})
    if pasted:
        out.append(make_reason("PASTED_PAYMENT_DETAILS", 8,
                               detail=f"{' and '.join(p.replace('_', ' ') for p in pasted).capitalize()} pasted rather than typed"))
    if (signals.get("focus_changes") or 0) >= 3 and (signals.get("hidden_ms") or 0) >= 60_000:
        out.append(make_reason("SWITCHING_AWAY_DURING_PAYMENT", 5,
                               detail=f"Customer left the app {signals['focus_changes']} times "
                                      f"({signals['hidden_ms'] // 1000} s away) during the payment"))
        pressure = pressure or bool(pasted)

    # Coaching cues (each has innocent explanations: they weigh little alone and mostly add context)
    typing = signals.get("beneficiary_typing") or {}
    dictated = (typing.get("keystrokes") or 0) >= 6 and (typing.get("mean_interval_ms") or 0) >= 900
    if dictated:
        out.append(make_reason("DICTATED_PAYEE_DETAILS", 8, detail=(
            f"Account number typed one character at a time (about {typing['mean_interval_ms'] / 1000:.1f} s per "
            "key), as if read out by someone else")))
    hesitated = (signals.get("longest_pause_ms") or 0) >= 15_000
    if hesitated:
        out.append(make_reason("HESITATION_ON_PAYMENT", 5, detail=(
            f"Paused {signals['longest_pause_ms'] // 1000} s on the payment screen")))
    if signals.get("payee_added_this_session"):
        out.append(make_reason("PAYEE_ADDED_IN_SESSION", 5, detail="The payee was added in this same session"))
    if signals.get("on_call") and (dictated or hesitated):
        pressure = True  # on a call, and behaving like someone being talked through it

    context = context_codes & COACHING_CONTEXT
    if signals.get("payee_added_this_session"):
        context = context | {"PAYEE_ADDED_IN_SESSION"}
    if pressure and context:
        out.append(make_reason("SCAM_COACHING_PATTERN", 15,
                               detail="Pressure signals during the session plus "
                                      + ", ".join(sorted(c.replace("_", " ").lower() for c in context))))
    return out


# ─────────────────────────────── Customer warnings ───────────────────────────────

# Ordered by priority: the first matching template is shown. Banks can override the
# wording (for example to add Hausa, Yoruba, Igbo or Pidgin) with WARNING_TEMPLATES_PATH.
DEFAULT_WARNINGS: List[Dict[str, Any]] = [
    {"code": "REMOTE_ACCESS", "when": ["REMOTE_ACCESS_TOOL", "SCREEN_BEING_SHARED"], "severity": "stop",
     "title": "Someone may be able to see or control your phone",
     "message": "A screen-sharing or remote-control app is running. Your bank will never ask you to install one "
                "or to share your screen. Close it and end any call before you continue.",
     "confirm_label": "I understand, continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: a screen-sharing app is running on your phone. We never ask you to install one. End any call and close it before paying."},
    {"code": "SAFE_ACCOUNT_CALL", "when": ["SCAM_COACHING_PATTERN"], "severity": "stop",
     "title": "Is someone telling you to make this payment?",
     "message": "Fraudsters pretend to be bank staff, the police, a government office or a relative and ask you to move money "
                "urgently or to a 'safe account'. If you are on a call, hang up and phone your bank on the "
                "number on the back of your card.",
     "confirm_label": "Nobody asked me to, continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: is someone on the phone telling you to move money? Hang up. We never ask you to move money to a 'safe account'."},
    {"code": "REPORTED_RECEIVER", "when": ["CONSORTIUM_REPORTED", "WATCHLIST_MATCH"],
     "severity": "stop",
     "title": "This account has been linked to fraud",
     "message": "Other customers or banks have reported problems with this receiving account. Money sent to a "
                "fraudster is very hard to recover. Only continue if you know the person and have checked the "
                "account number with them directly.",
     "confirm_label": "I know this person, continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: the account you are paying was reported for fraud. Only pay if you know the person and checked the number with them."},
    {"code": "COLLECTION_ACCOUNT", "when": ["MULE_FAN_IN_PATTERN"], "severity": "caution",
     "title": "Many people have just paid this account",
     "message": "This account has received money from many different people in the last day, which is how "
                "scam collection accounts behave. Check you know who you are paying before you continue.",
     "confirm_label": "I know who I'm paying", "cancel_label": "Cancel payment",
     "sms": "Bank alert: many people paid this account today, like scam accounts do. Check you know who you are paying."},
    {"code": "SIM_SWAPPED", "when": ["SIM_SWAP_RECENT"], "severity": "stop",
     "title": "Your SIM card was changed recently",
     "message": "If you didn't change your SIM, someone may have taken over your number to get your codes. "
                "Don't continue: call your bank and your mobile operator now.",
     "confirm_label": "I changed my SIM, continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: your SIM was changed recently. If not by you, stop and call us and your network now."},
    {"code": "BANK_DETAILS_CHANGED", "when": ["PAYEE_DETAILS_CHANGED"], "severity": "stop",
     "title": "These bank details are different from last time",
     "message": "You've paid this name before, at a different account. Criminals send 'new bank details' from "
                "hacked e-mail accounts. Call the payee on a number you already have to confirm before paying.",
     "confirm_label": "I've confirmed by phone, continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: this payee's bank details changed. Call them on a number you already have before paying."},
    {"code": "NAME_MISMATCH", "when": ["PAYEE_NAME_MISMATCH"], "severity": "stop",
     "title": "The name doesn't match this account",
     "message": "The account holder's name is not the name you entered. This is how many scams look. Check the "
                "details with the person you're paying, using contact details you already trust.",
     "confirm_label": "I've checked, continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: the account name does not match the name you entered. Check with the person before paying."},
    {"code": "SEND_BACK_REQUEST", "when": ["REFUND_REQUEST_PATTERN"], "severity": "stop",
     "title": "Were you asked to send money back?",
     "message": "If money arrived 'by mistake', ask your bank to return it. Never send it on to a different "
                "account: it may be stolen money, and you could lose your own.",
     "confirm_label": "Nobody asked me to, continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: money sent to you by mistake goes back through your bank. Never send it on to another account."},
    {"code": "APPROVE_TO_PAY", "when": ["REQUEST_TO_PAY_NEW_REQUESTER"], "severity": "stop",
     "title": "Approving this request sends money",
     "message": "You never need to approve a request, enter your PIN or scan a code to receive money.",
     "confirm_label": "I want to pay, continue", "cancel_label": "Decline request",
     "sms": "Bank alert: approving this request SENDS money. You never approve or enter a PIN to receive money."},
    {"code": "URGENT_REQUEST", "when": ["SOCIAL_ENGINEERING_MARKER"], "severity": "caution",
     "title": "Urgent payment requests are a common scam",
     "message": "Messages that pressure you to pay quickly — a prize, a blocked account, a family emergency — "
                "are how many scams start. Take a moment to check with the person another way.",
     "confirm_label": "Continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: pressure to pay fast is a common scam sign. Check with the person another way first."},
    {"code": "UNUSUAL_PAYMENT", "when": ["AMOUNT_SPIKE_VS_PROFILE", "FIRST_TIME_BENEFICIARY"], "all": True,
     "severity": "caution",
     "title": "This payment is unusual for you",
     "message": "It is larger than your usual payments and goes to someone you have not paid before. "
                "Make sure you know and trust the receiver.",
     "confirm_label": "Continue", "cancel_label": "Cancel payment",
     "sms": "Bank alert: this payment is larger than usual and to a new receiver. Make sure you know and trust them."},
]


def _load_json(path: str) -> Optional[List[Dict[str, Any]]]:
    try:
        with open(path, encoding="utf-8") as fh:
            loaded = json.load(fh)
        return loaded if isinstance(loaded, list) and loaded else None
    except (OSError, ValueError) as exc:
        logger.error("Could not load warning templates from %s: %s", path, exc)
        return None


BUNDLED_WARNINGS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "warnings")
USSD_OPTIONS = {"en": ("Cancel", "Continue")}
TEXT_DIRECTION = {"en": "ltr"}


def _language_file(path: str) -> Optional[List[Dict[str, Any]]]:
    """A language file: a list in the shape of DEFAULT_WARNINGS, or {"language", "status", "reviewed_by",
    "ussd_options", "templates": [{"code", "title", "message", ...}]} whose texts are laid over the English
    templates with the same code. Production refuses files not marked reviewed by a native speaker (status
    "reviewed") unless WARNING_ALLOW_DRAFTS=true: a badly translated fraud warning can mislead the customer."""
    try:
        with open(path, encoding="utf-8") as fh:
            loaded = json.load(fh)
    except (OSError, ValueError) as exc:
        logger.error("Could not load warning templates from %s: %s", path, exc)
        return None
    if isinstance(loaded, list):
        return loaded or None
    if not isinstance(loaded, dict) or not isinstance(loaded.get("templates"), list):
        return None
    production = os.getenv("ENV", "development").lower() == "production"
    if loaded.get("status") != "reviewed" and production and os.getenv("WARNING_ALLOW_DRAFTS", "").lower() != "true":
        logger.error("Warning templates %s are not reviewed (status %r): using English", path, loaded.get("status"))
        return None
    language = str(loaded.get("language") or "en")
    texts = {t.get("code"): t for t in loaded["templates"] if isinstance(t, dict)}
    merged = []
    for base in DEFAULT_WARNINGS:
        tpl = dict(base)
        if base["code"] in texts:
            tpl.update({k: v for k, v in texts[base["code"]].items()
                        if k in ("title", "message", "confirm_label", "cancel_label", "sms")})
            tpl["language"] = language
        merged.append(tpl)
    options = loaded.get("ussd_options") or {}
    if options.get("cancel") and options.get("continue"):
        USSD_OPTIONS[language] = (str(options["cancel"]), str(options["continue"]))
    TEXT_DIRECTION[language] = "rtl" if loaded.get("direction") == "rtl" else "ltr"
    return merged


def ussd_text(warning: Dict[str, Any]) -> Optional[str]:
    """The warning as a USSD screen: the SMS text and two numbered choices, within one screen (182 GSM
    characters, or 80 when the text needs UCS-2)."""
    from .sms_text import length, ussd_limit

    text = warning.get("sms")
    if not text:
        return None
    cancel, go_on = USSD_OPTIONS.get(warning.get("language", "en"), USSD_OPTIONS["en"])
    menu = f"\n1 {cancel}\n2 {go_on}"
    limit = ussd_limit(text + menu)
    while text and length(text + menu) > limit:
        text = text[:-1]
    return text.rstrip() + menu


def _templates(language: Optional[str] = None) -> List[Dict[str, Any]]:
    """Templates for the customer's language.

    ``WARNING_TEMPLATES_DIR`` (default: the bundled ``warnings/`` directory) holds one file per language
    (``pcm.json``, ``yo.json``, ``ha.json``, ``ig.json``…). The customer's language comes from their payment
    settings or the session SDK; English is the fallback. ``WARNING_TEMPLATES_PATH`` (a single file) is still
    honoured.
    """
    directory = os.getenv("WARNING_TEMPLATES_DIR") or BUNDLED_WARNINGS_DIR
    if directory and language:
        base = language.lower().split("-")[0]
        for name in (language.lower(), base):
            path = os.path.join(directory, f"{name}.json")
            if os.path.exists(path):
                loaded = _language_file(path)
                if loaded:
                    return loaded
    if directory and os.path.exists(os.path.join(directory, "en.json")):
        loaded = _load_json(os.path.join(directory, "en.json"))
        if loaded:
            return loaded
    path = os.getenv("WARNING_TEMPLATES_PATH")
    if path:
        loaded = _load_json(path)
        if loaded:
            return loaded
    return DEFAULT_WARNINGS


def customer_warning(reasons: List[Dict[str, Any]], action: str, language: Optional[str] = None
                     ) -> Optional[Dict[str, Any]]:
    """The warning the bank's app should show before releasing the payment, if any.

    Frozen payments don't get a warning (the customer is contacted by the bank instead). Routine caution
    prompts are suppressed on approvals, but a specific scam-family narrative can still warn the customer
    even when its points alone are below the review threshold.
    """
    if action in ("FREEZE", "ACCOUNT_FREEZE"):
        return None
    codes = {r["code"] for r in reasons if r["points"] > 0}
    for tpl in _templates(language):
        # Caution warnings only interrupt payments the engine would not simply approve, to avoid
        # warning fatigue; "stop" warnings (remote control, coaching, reported receiver) always show.
        if tpl.get("severity") == "caution" and action == "APPROVE":
            continue
        wanted = set(tpl.get("when", []))
        hit = wanted <= codes if tpl.get("all") else bool(wanted & codes)
        if hit:
            out = {k: tpl[k] for k in ("code", "severity", "title", "message", "confirm_label", "cancel_label", "sms")
                   if k in tpl}
            out["language"] = tpl.get("language", "en")
            out["direction"] = TEXT_DIRECTION.get(out["language"], "ltr")
            if out.get("sms"):
                from .sms_text import encoding

                out["sms_encoding"] = encoding(out["sms"])
                out["ussd"] = ussd_text(out)
            return _with_scam_type(out, reasons)
    # No template fits, but the signals name a scam: warn about that scam specifically. A narrative
    # explicitly classified into a scam family is itself a high-value signal, even when its points alone
    # are below the review threshold. Other typologies need stronger corroboration before an approval is
    # interrupted, preserving the fatigue guard for generic behaviour anomalies.
    from .typologies import infer

    for typ in infer(reasons):
        matched = typ.get("matched", [])
        explicit_narrative = any(code.startswith("SCAM_NARRATIVE:") for code in matched)
        min_confidence = 0.35 if explicit_narrative else (0.55 if action == "APPROVE" else 0.4)
        if typ.get("warning") and typ["confidence"] >= min_confidence:
            return {"code": f"SCAM_TYPE:{typ['code']}", "severity": "caution", "title": f"This may be: {typ['name']}",
                    "message": typ["warning"], "confirm_label": "Continue", "cancel_label": "Cancel payment",
                    "language": "en", "scam_type": typ["code"]}
    return None


def _with_scam_type(warning: Dict[str, Any], reasons: List[Dict[str, Any]]) -> Dict[str, Any]:
    try:
        from .typologies import infer

        top = infer(reasons, limit=1)
    except Exception:
        top = []
    if top:
        warning["scam_type"] = top[0]["code"]
    return warning
