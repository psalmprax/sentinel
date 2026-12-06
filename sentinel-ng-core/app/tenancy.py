"""Row-level tenant isolation for shared deployments.

One SentinelNG deployment can serve several banks (tenants). Every
tenant-owned table carries ``tenant_id``, and isolation is enforced centrally,
not endpoint by endpoint:

* **Reads.** When a request is made with a tenant credential, every ORM query
  issued during that request automatically gets ``tenant_id = <tenant>``
  criteria for each tenant-owned table it touches, including joins, counts and
  ``Session.get``. Code that forgets to filter can't leak another bank's rows.
* **Writes.** New rows created during the request are stamped with the tenant.
* **Shared rows.** List entries with ``tenant_id = NULL`` are deployment-wide
  (for example a regulator's list loaded by the platform operator) and are
  visible to every tenant.

Platform credentials (the deployment's own keys and SSO users without a tenant)
see everything; that's the operator's view. Deployment-wide settings — rules,
models, consortium, retention, integrations — can only be changed by platform
credentials (see ``PLATFORM_ONLY_PREFIXES``).

Account identifiers must be unique across the tenants of one shared
deployment (prefix them with the bank code, e.g. ``044-0123456789``). The
single-bank deployment, where every credential has no tenant, is unaffected.
"""
from contextvars import ContextVar
from typing import Optional

from sqlalchemy import event, or_
from sqlalchemy.orm import Session as OrmSession, with_loader_criteria

_current_tenant: ContextVar[Optional[str]] = ContextVar("sentinel_tenant", default=None)

# Changing these needs a platform credential even when the method is not GET.
PLATFORM_ONLY_PREFIXES = (
    "/v1/admin/rules", "/v1/admin/models", "/v1/admin/ml", "/v1/admin/consortium", "/v1/admin/compliance/retention",
    "/v1/admin/integrations", "/v1/tenant",
    "/v1/admin/degraded",  # a drill marks a dependency down for every bank
    "/v1/admin/jurisdictions/fatf",  # lists every bank's wire scoring uses
    "/v1/admin/fx", "/v1/admin/sanctions",
    # Shared by every bank: approved scam phrases feed every bank's scoring, a warning experiment changes the
    # wording every bank's customers see, and models, the score cache and drift monitoring are deployment-wide.
    "/v1/admin/scam-intel/phrases", "/v1/admin/warnings/experiments",
    "/v1/admin/cache", "/v1/admin/drift",
    "/v1/admin/intelligence/federation",  # aggregate cross-bank exchange is operator-controlled
)


def set_current_tenant(tenant_id: Optional[str]):
    # API-key rows use the persisted NO_BANK string; normalize it to the identity sentinel
    # so bankless/platform records remain distinct from an absent request scope.
    if tenant_id == NO_BANK:
        tenant_id = NO_BANK_SCOPE
    return _current_tenant.set(tenant_id)


def reset_current_tenant(token) -> None:
    _current_tenant.reset(token)


async def in_thread(fn, *args):
    """Run blocking work on the default executor with this task's context (the bank in particular):
    run_in_executor alone starts the thread with no context, so its queries would span every bank."""
    import asyncio
    import contextvars

    return await asyncio.get_running_loop().run_in_executor(None, contextvars.copy_context().run, fn, *args)


def current_tenant() -> Optional[str]:
    return _current_tenant.get()


def by_account(session, model, account_id: str):
    """The calling bank's row of a per-account table (account numbers are unique only within a bank:
    two banks can both have 0123456789). Queries on these tables are tenant-scoped, so this never returns
    another bank's row; in the platform context (no bank) it returns the single-bank row."""
    from sqlmodel import select

    return session.exec(select(model).where(model.account_id == account_id)).first()


def account_key_index(table: str):
    """Unique (bank, account) index; COALESCE so a single-bank deployment (no tenant) is unique too."""
    from sqlalchemy import Index, text

    return Index(f"uq_{table}_tenant_account", text("coalesce(tenant_id, '')"), "account_id", unique=True)


def _strict_models():
    from .case_management import FraudCase
    from .claims import FraudClaim
    from .models import AccountProfile, InvestigationReport, RiskAssessment, Transaction
    from .payment_controls import DeviceBinding, PaymentPreference
    from .session_intel import SessionSignal
    from .behavioral_biometrics import BehaviorProfile
    from .bulk_scoring import BulkJob
    from .entity_resolution import EntityLink
    from .geo_intelligence import DeviceTerritoryProfile, GeoTransaction
    from .graph_store import GraphEdge
    from .models import VoiceEnrollment
    from .payment_hold import PaymentHold
    from .shadow_replay import ShadowReplayRun
    from .onboarding_intel import OnboardingRecord
    from .recall import RecallRequest
    from .warning_lab import ScamReport
    from .pilot import IncumbentDecision, PilotOutcome
    from .webhooks import Webhook
    from .funds_tracer import RecoveryHold
    from .customer_profiles import CustomerProfileRecord
    from .chargeback import ChargebackRecord
    from .access_risk import AccessEvent
    from .insider_risk import StaffEvent, StaffProfile
    from .media_verification import MediaVerification
    from .strategic_intelligence import DiscoveryPattern, DiscoveryEvidence, PrivacyRelease, PeerPatternRelease

    return [Transaction, RiskAssessment, InvestigationReport, AccountProfile, FraudClaim, FraudCase,
            DeviceBinding, PaymentPreference, SessionSignal,
            PaymentHold, EntityLink, BehaviorProfile, GraphEdge, BulkJob, VoiceEnrollment,
            GeoTransaction, DeviceTerritoryProfile, ShadowReplayRun, OnboardingRecord, RecallRequest, ScamReport,
            IncumbentDecision, PilotOutcome, Webhook, RecoveryHold, CustomerProfileRecord,
            ChargebackRecord, AccessEvent, StaffEvent, StaffProfile, MediaVerification,
            DiscoveryPattern, DiscoveryEvidence, PrivacyRelease, PeerPatternRelease]


def _shared_models():
    from .lists import ListEntry
    from .sanctions import SanctionsClearance

    return [ListEntry, SanctionsClearance]


# "Only rows that belong to no bank" (single-bank or platform data), distinct from None (no scope at all).
# NO_BANK is the value a platform operator passes as tenant_id; NO_BANK_SCOPE is the internal marker the
# filters recognise by identity, so no API key's bank, whatever its id, can ever select bankless rows.
# Key issuance also refuses NO_BANK as a bank id.
NO_BANK = "__none__"


class _NoBankScope(str):
    pass


NO_BANK_SCOPE = _NoBankScope(NO_BANK)

_installed = False


def install() -> None:
    """Register the session hooks once per process."""
    global _installed
    if _installed:
        return
    strict, shared = _strict_models(), _shared_models()

    @event.listens_for(OrmSession, "do_orm_execute")
    def _scope_queries(state):
        tenant = _current_tenant.get()
        if tenant is None or state.execution_options.get("skip_tenant_scope"):
            return
        if not (state.is_select or state.is_update or state.is_delete):
            return
        if tenant is NO_BANK_SCOPE:
            options = [with_loader_criteria(cls, lambda c: c.tenant_id.is_(None), include_aliases=True)
                       for cls in strict + shared]
        else:
            options = [with_loader_criteria(cls, lambda c: c.tenant_id == tenant, include_aliases=True)
                       for cls in strict]
            options += [with_loader_criteria(cls, lambda c: or_(c.tenant_id == tenant, c.tenant_id.is_(None)),
                                             include_aliases=True) for cls in shared]
        state.statement = state.statement.options(*options)

    tenant_classes = tuple(strict + shared)

    @event.listens_for(OrmSession, "before_flush")
    def _stamp_new_rows(session, flush_context, instances):
        tenant = _current_tenant.get()
        if tenant is None or tenant is NO_BANK_SCOPE:
            return
        for obj in session.new:
            if isinstance(obj, tenant_classes) and getattr(obj, "tenant_id", None) is None:
                obj.tenant_id = tenant

    _installed = True
