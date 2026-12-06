import re
from pydantic import field_validator, model_validator
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from sqlalchemy import Index
from sqlmodel import Field, SQLModel


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

from .tenancy import account_key_index

class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class Action(str, Enum):
    APPROVE = "APPROVE"
    MFA = "MFA_REQUIRED"
    FREEZE = "ACCOUNT_FREEZE"
    REVIEW = "MANUAL_REVIEW"

class AccountStatus(str, Enum):
    ACTIVE = "ACTIVE"
    FROZEN = "FROZEN"
    UNDER_INVESTIGATION = "UNDER_INVESTIGATION"

class AccountProfile(SQLModel, table=True):
    # Account numbers are unique only within a bank: the key is (bank, account), via a surrogate id.
    __table_args__ = (account_key_index("accountprofile"),)

    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True)
    status: AccountStatus = Field(default=AccountStatus.ACTIVE)
    total_deposit_volume: float = 0.0
    total_withdrawal_volume: float = 0.0
    last_known_imei: Optional[str] = None
    last_known_ip: Optional[str] = None
    last_known_device_id: Optional[str] = None
    last_activity: Optional[str] = None
    home_branch: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

def _reporting_currency() -> str:
    from .fx import reporting_currency

    return reporting_currency()


class TransactionBase(SQLModel):
    """Validated transaction payload (shared by the request schema and the table)."""
    transaction_id: str = Field(min_length=1, max_length=128)
    sender_id: str = Field(min_length=1, max_length=128)
    receiver_id: str = Field(min_length=1, max_length=128)
    amount: float = Field(ge=0)
    # ISO 4217 (or a 4-5 letter digital currency); defaults to the deployment's reporting currency
    currency: str = Field(default_factory=lambda: _reporting_currency(), min_length=3, max_length=8)
    channel: str = Field(min_length=1, max_length=32)  # ATM, POS, WEB, MOBILE, USSD, SWIFT
    terminal_id: Optional[str] = None
    hardware_imei: Optional[str] = None
    ip_address: Optional[str] = None
    device_fingerprint: Optional[str] = None
    location: Optional[str] = None
    branch_id: Optional[str] = None
    branch_city: Optional[str] = None
    description: Optional[str] = None
    # USSD & Voice Metadata
    ussd_imsi: Optional[str] = None
    ussd_lac: Optional[str] = None
    voice_sample_hash: Optional[str] = None
    # Links the payment to device/session signals sent with the session SDK
    session_id: Optional[str] = Field(default=None, max_length=128)
    # "outflow" (our customer is paying) or "inflow" (our customer is being paid)
    direction: str = Field(default="outflow", max_length=8)
    # Parties as named in the payment message (ISO 20022 Dbtr/Cdtr Nm): screened against sanctions lists
    sender_name: Optional[str] = Field(default=None, max_length=200)
    receiver_name: Optional[str] = Field(default=None, max_length=200)
    sender_country: Optional[str] = Field(default=None, max_length=2)    # ISO 3166-1 alpha-2
    receiver_country: Optional[str] = Field(default=None, max_length=2)
    # Each party's bank: a BIC, or the national bank/sort/routing code (ISO 20022 DbtrAgt/CdtrAgt), and its name.
    # Regulatory filings need the counterparty's institution.
    sender_bank_code: Optional[str] = Field(default=None, max_length=35)
    sender_bank_name: Optional[str] = Field(default=None, max_length=140)
    receiver_bank_code: Optional[str] = Field(default=None, max_length=35)
    receiver_bank_name: Optional[str] = Field(default=None, max_length=140)
    # Scam signals the bank can send when it has them (each check is skipped when absent):
    # the payee-name check it ran (UK CoP, EU VoP, NIP name inquiry): MATCH | CLOSE_MATCH | NO_MATCH | UNAVAILABLE
    payee_name_verdict: Optional[str] = Field(default=None, max_length=20)
    # ... or the scheme's own code (VoP MTCH/CMTC/NMTC/NOAP, CoP MBAM/BANM/PANM/ANNM/AC01/...): app.payee_check
    payee_check_code: Optional[str] = Field(default=None, max_length=8)
    payee_account_type: Optional[str] = Field(default=None, max_length=10)   # personal | business
    # Risk score of the receiving account from a network or consortium service (0-100), e.g. a
    # payment network's receiving-account model or a mule-intelligence feed
    payee_risk_score: Optional[float] = Field(default=None, ge=0, le=100)
    sender_balance: Optional[float] = Field(default=None)          # available balance before this payment
    # How the payment started: push | request_to_pay (UPI collect, Pix cobranca, RTP) | qr | standing_order | card
    initiation: Optional[str] = Field(default=None, max_length=20)
    sender_phone: Optional[str] = Field(default=None, max_length=20)  # E.164, for the operator SIM-swap check
    # Channel signal payloads (populated by clients that can supply them;
    # scorers skip the corresponding checks when absent instead of guessing)
    crypto_asset: Optional[str] = Field(default=None, max_length=16)        # BTC, ETH, XMR ...
    vasp_name: Optional[str] = Field(default=None, max_length=128)          # exchange/wallet provider
    vasp_jurisdiction: Optional[str] = Field(default=None, max_length=8)    # ISO country of VASP HQ
    mcc: Optional[str] = Field(default=None, max_length=8)                  # merchant category code (POS)
    terminal_tenure_days: Optional[int] = Field(default=None, ge=0)         # days since terminal registration
    # Cross-border wires (SWIFT MT103/MT202 COV, ISO 20022 pacs.008/pacs.009)
    wire_message_type: Optional[str] = Field(default=None, max_length=24)   # MT103, pacs.008 ...
    uetr: Optional[str] = Field(default=None, max_length=36)                # gpi / CBPR+ end-to-end reference
    intermediary_bics: Optional[str] = Field(default=None, max_length=200)  # comma-separated, in routing order
    correspondent_bic: Optional[str] = Field(default=None, max_length=11)
    video_facial_jitter: Optional[float] = None                             # MOBILE_ONBOARDING signals
    video_texture_entropy: Optional[float] = None
    video_blink_rate_bpm: Optional[float] = None
    video_audio_sync_diff_ms: Optional[float] = None
    timestamp: str


class Transaction(TransactionBase, table=True):
    # Per-account look-back windows (fan-in, velocity, pass-through) read these, so a hub account
    # with millions of payments costs an index range scan rather than its whole history.
    # (sender, receiver, time) answers "has this sender paid this receiver before?" in one index probe; it
    # and the two windows above lead with the account, so single-column account indexes are not needed.
    __table_args__ = (Index("ix_transaction_receiver_scored", "receiver_id", "scored_at"),
                      Index("ix_transaction_sender_scored", "sender_id", "scored_at"),
                      Index("ix_transaction_pair_scored", "sender_id", "receiver_id", "scored_at"),
                      Index("ix_transaction_sender_tenant_scored", "tenant_id", "sender_id", "scored_at"),
                      Index("ix_transaction_device_scored", "tenant_id", "device_fingerprint", "scored_at"),
                      Index("ix_transaction_imei_scored", "tenant_id", "hardware_imei", "scored_at"))

    transaction_id: str = Field(primary_key=True, min_length=1, max_length=128)
    sender_id: str = Field(min_length=1, max_length=128)
    receiver_id: str = Field(min_length=1, max_length=128)
    # Set from the caller's credential, never from the request body
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    # The amount in the deployment's reporting currency (app.fx), used by every rule, profile and
    # sum, so payments in different currencies are compared on one scale. None on rows stored
    # before 2.7, which were all in the reporting currency.
    base_amount: Optional[float] = Field(default=None)
    base_currency: Optional[str] = Field(default=None, max_length=5)
    fx_rate: Optional[float] = Field(default=None)
    # When SentinelNG scored it (server clock, the same instant as its assessment's created_at).
    # Never taken from the request: the caller's ``timestamp`` can be backdated.
    scored_at: Optional[str] = Field(default_factory=utc_now_iso, max_length=40)


def amount_in_reporting(txn) -> float:
    """A stored transaction's amount in the reporting currency (pre-2.7 rows were already in it)."""
    base = getattr(txn, "base_amount", None)
    return float(base if base is not None else txn.amount or 0.0)


# Amount in the reporting currency for queries (falls back to the amount for pre-2.7 rows).
def reporting_amount():
    from sqlalchemy import func

    return func.coalesce(Transaction.base_amount, Transaction.amount)


class TransactionIn(TransactionBase):
    """Request body for /v1/score. Table models skip validation, so requests use this."""

    @field_validator("currency", mode="before")
    @classmethod
    def _currency(cls, value):
        from .fx import CURRENCY_RE, normalise_code, reporting_currency

        if value is not None and not isinstance(value, str):
            raise ValueError("currency must be a string such as EUR, GBP, USD or NGN")
        code = normalise_code(value) or reporting_currency()
        if not CURRENCY_RE.match(code):
            raise ValueError("currency must be an ISO 4217 code such as EUR, GBP, USD or NGN")
        return code

    @field_validator("sender_country", "receiver_country", mode="before")
    @classmethod
    def _country(cls, value):
        if value in (None, ""):
            return None
        code = str(value).strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", code):
            raise ValueError("country must be an ISO 3166-1 alpha-2 code such as DE, GB, US or NG")
        return code

    @field_validator("payee_name_verdict", mode="before")
    @classmethod
    def _verdict(cls, value):
        if value in (None, ""):
            return None
        verdict = str(value).strip().upper().replace(" ", "_")
        aliases = {"FULL_MATCH": "MATCH", "MATCHED": "MATCH", "PARTIAL_MATCH": "CLOSE_MATCH", "CLOSE": "CLOSE_MATCH",
                   "MISMATCH": "NO_MATCH", "NOT_MATCHED": "NO_MATCH", "NOT_CHECKED": "UNAVAILABLE",
                   "NOT_POSSIBLE": "UNAVAILABLE"}
        verdict = aliases.get(verdict, verdict)
        from .payee_check import VERDICTS, interpret

        if verdict not in VERDICTS:
            known = interpret(verdict)  # a scheme code sent in the verdict field
            if known:
                return known[0]
            raise ValueError("payee_name_verdict must be MATCH, CLOSE_MATCH, NO_MATCH, ACCOUNT_NOT_FOUND or "
                             "UNAVAILABLE (or send the scheme's code as payee_check_code)")
        return verdict

    @field_validator("payee_check_code", mode="before")
    @classmethod
    def _check_code(cls, value):
        if value in (None, ""):
            return None
        from .payee_check import interpret

        code = str(value).strip().upper()
        if interpret(code) is None:
            raise ValueError("payee_check_code must be a VoP code (MTCH, CMTC, NMTC, NOAP) or a CoP code "
                             "(MBAM, BANM, PANM, BAMM, PAMM, ANNM, AC01, IVCR, ACNS, OPTO, CASS, SCNS, SCNF)")
        return code

    @field_validator("payee_account_type", mode="before")
    @classmethod
    def _account_type(cls, value):
        if value in (None, ""):
            return None
        kind = str(value).strip().lower()
        if kind not in ("personal", "business"):
            raise ValueError("payee_account_type must be personal or business")
        return kind

    @model_validator(mode="after")
    def _from_scheme_code(self):
        """A scheme code fills in the verdict and, for CoP, the account type."""
        from .payee_check import interpret

        known = interpret(self.payee_check_code)
        if known:
            self.payee_name_verdict = self.payee_name_verdict or known[0]
            self.payee_account_type = self.payee_account_type or known[1]
        return self

    @field_validator("initiation", mode="before")
    @classmethod
    def _initiation(cls, value):
        if value in (None, ""):
            return None
        kind = str(value).strip().lower()
        if kind not in ("push", "request_to_pay", "qr", "standing_order", "card", "direct_debit"):
            raise ValueError("initiation must be push, request_to_pay, qr, standing_order, card or direct_debit")
        return kind

    @field_validator("sender_phone", mode="before")
    @classmethod
    def _phone(cls, value):
        if value in (None, ""):
            return None
        phone = re.sub(r"[\s()-]", "", str(value))
        if not re.fullmatch(r"\+[1-9][0-9]{6,14}", phone):
            raise ValueError("sender_phone must be in E.164 form, e.g. +2348031234567")
        return phone

    @field_validator("intermediary_bics", mode="before")
    @classmethod
    def _intermediaries(cls, value):
        if value in (None, "", []):
            return None
        from .cross_border_adapter import split_bics

        if isinstance(value, (list, tuple)):
            if not all(isinstance(i, str) for i in value):
                raise ValueError("intermediary_bics must be BICs (8 or 11 characters), as a list or comma-separated")
            items = list(value)
        elif isinstance(value, str):
            items = value.replace(";", ",").split(",")
        else:
            raise ValueError("intermediary_bics must be BICs (8 or 11 characters), as a list or comma-separated")
        bics = split_bics(items)
        if len(bics) != len([i for i in items if str(i).strip()]):
            raise ValueError("intermediary_bics must be BICs (8 or 11 characters), as a list or comma-separated")
        return ",".join(bics)

    @field_validator("correspondent_bic", mode="before")
    @classmethod
    def _correspondent(cls, value):
        if value in (None, ""):
            return None
        from .high_risk_jurisdictions import normalise_bic

        bic = normalise_bic(value) if isinstance(value, str) else None
        if not bic:
            raise ValueError("correspondent_bic must be a BIC (8 or 11 characters)")
        return bic

    @field_validator("wire_message_type", mode="before")
    @classmethod
    def _message_type(cls, value):
        if value in (None, ""):
            return None
        from .cross_border_adapter import normalise_message_type

        if not isinstance(value, str):
            raise ValueError("wire_message_type must be a string such as MT103 or pacs.008")
        return normalise_message_type(value)

    @field_validator("uetr", mode="before")
    @classmethod
    def _uetr(cls, value):
        if value in (None, ""):
            return None
        if not isinstance(value, str):
            raise ValueError("uetr must be a string (a UUID)")
        return value.strip().lower() or None

    @field_validator("direction")
    @classmethod
    def _direction(cls, value: str) -> str:
        value = (value or "outflow").lower()
        if value not in ("outflow", "inflow"):
            raise ValueError("direction must be 'outflow' or 'inflow'")
        return value



class VoiceEnrollment(SQLModel, table=True):
    """Enrolled voiceprint hash per account — prerequisite for speaker verification."""
    id: Optional[int] = Field(default=None, primary_key=True)
    account_id: str = Field(index=True, max_length=128)
    voiceprint_hash: str = Field(max_length=128)
    enrolled_at: str = Field(max_length=40)
    active: bool = True
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)


class EventOutbox(SQLModel, table=True):
    """Events NATS could not take yet; the broker's connector delivers them in order when it recovers."""
    __tablename__ = "event_outbox"
    id: Optional[int] = Field(default=None, primary_key=True)
    subject: str = Field(max_length=200, index=True)
    payload: str
    attempts: int = 0
    created_at: str = Field(default_factory=utc_now_iso, max_length=40)
    published_at: Optional[str] = Field(default=None, index=True, max_length=40)


class RiskAssessment(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(foreign_key="transaction.transaction_id", index=True)
    risk_score: float = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    recommended_action: Action
    flags: str  # Comma-separated for portability across SQLite/PostgreSQL
    analysis: str
    created_at: Optional[str] = Field(default_factory=utc_now_iso, index=True)
    # Explainability: JSON list of {code, points, description}
    reasons: Optional[str] = None
    # Probability from the ML model (0-1) when the model is enabled
    ml_score: Optional[float] = None
    # Shadow-mode decision for the candidate rule set (never enforced)
    shadow_score: Optional[float] = None
    shadow_level: Optional[str] = None
    # Scam warning returned to the bank's app, and the customer's answer (cancelled / proceeded)
    customer_warning: Optional[str] = None
    warning_variant: Optional[str] = Field(default=None, max_length=64, index=True)   # "<experiment id>:<variant>"
    latency_ms: Optional[float] = None      # request received to decision, inside SentinelNG
    warning_response: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

class InvestigationReport(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(foreign_key="transaction.transaction_id", index=True)
    narrative: str
    liability_assignment: str
    status: str
    # Workflow: ownership and the CBN response-time SLA
    assigned_to: Optional[str] = None
    created_at: Optional[str] = Field(default_factory=utc_now_iso)
    sla_due_at: Optional[str] = None
    resolved_at: Optional[str] = None
    resolved_by: Optional[str] = None
    resolution_notes: Optional[str] = None
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)
    # SLA clock control: paused while waiting on the customer; escalated once breached
    paused_at: Optional[str] = None
    paused_reason: Optional[str] = None
    escalated_at: Optional[str] = None

class SystemRule(SQLModel, table=True):
    """Dynamic risk engine configuration - adjustable without code deployment."""
    rule_key: str = Field(primary_key=True)
    rule_value: str
    description: Optional[str] = None
    category: str = "scoring"  # scoring, velocity, kyc, notification

# Non-persistent models can remain as SQLModel without table=True (similar to Pydantic)
class MeshQueryResponse(SQLModel):
    receiver_id: str
    mule_cluster_hits: int
    threat_level: str
    peer_nodes_queried: int
    status: str = "NO_FEDERATION_DATA"

class RegistrationRequest(SQLModel):
    # The customer's identity number. id_type says which (see GET /v1/identity/id-types); bvn alone is the
    # Nigerian form and still accepted. id_country is needed only for PASSPORT and NATIONAL_ID_OTHER.
    id_type: Optional[str] = Field(default=None, max_length=32)
    id_number: Optional[str] = Field(default=None, max_length=64)
    id_country: Optional[str] = Field(default=None, max_length=2)
    bvn: Optional[str] = Field(default=None, min_length=11, max_length=11)
    email: str = Field(max_length=254)
    phone: str = Field(max_length=20)
    device_id: str = Field(max_length=256)
    ip_address: str = Field(max_length=64)
    # The new account, once opened: its opening risk then counts when money starts arriving
    account_id: Optional[str] = Field(default=None, max_length=128)

class OnboardingResponse(SQLModel):
    score: float
    flags: List[str]
    recommendation: str
    bvn_verified: bool                      # kept for Nigerian integrations: same as identity_verified
    identity_verified: bool = False
    id_type: str = "NG_BVN"
