"""SLA escalation: breached investigations are escalated once, visibly and to people.

Every minute the API process finds open, unpaused investigations past their
deadline that haven't been escalated, marks them, writes the audit trail,
publishes ``sentinel.sla.breach`` on the bus, pushes a dashboard alert and, when
``SLA_ESCALATION_EMAILS`` is set, emails the duty manager(s).

The CBN expects a fraud response within 30 minutes around the clock, so the
clock does not stop out of hours; it stops only while a case is paused waiting
on someone outside the team.
"""
import asyncio
import logging
import os
from datetime import datetime, timezone
from typing import Any, Dict, List

from sqlmodel import Session, select

from .audit import AuditAction, audit_logger
from .database import engine
from .models import InvestigationReport

logger = logging.getLogger("sentinel.sla")
RESOLVED = ("REVERSED_BY_ANALYST", "DISMISSED_BY_ANALYST")


def find_and_mark_breaches(session: Session, now_iso: str = None) -> List[Dict[str, Any]]:
    now_iso = now_iso or datetime.now(timezone.utc).isoformat()
    rows = session.exec(select(InvestigationReport).where(
        InvestigationReport.status.not_in(RESOLVED), InvestigationReport.sla_due_at.is_not(None),
        InvestigationReport.sla_due_at < now_iso, InvestigationReport.paused_at.is_(None),
        InvestigationReport.escalated_at.is_(None),
    ).execution_options(skip_tenant_scope=True)).all()
    escalated = []
    for rep in rows:
        rep.escalated_at = now_iso
        session.add(rep)
        escalated.append({"investigation_id": rep.id, "transaction_id": rep.transaction_id,
                          "assigned_to": rep.assigned_to, "sla_due_at": rep.sla_due_at, "tenant_id": rep.tenant_id})
    session.commit()
    for item in escalated:
        audit_logger.log(AuditAction.UPDATE, actor_id="sla-monitor", tenant_id=item["tenant_id"],
                         resource_type="investigation", resource_id=str(item["investigation_id"]),
                         details={"sla": "breached", "escalated": True, "due": item["sla_due_at"]})
    return escalated


async def notify(escalated: List[Dict[str, Any]]) -> None:
    if not escalated:
        return
    from .integrations import CircuitOpenError, ProviderError, email_gateway
    from .main import broker  # the API process's broker connection
    from .websockets import notifier

    for item in escalated:
        await broker.publish_event("sentinel.sla.breach", item)
        await notifier.broadcast_to_account("__dashboard__", {"type": "SLA_BREACH", **item})
    recipients = [e.strip() for e in os.getenv("SLA_ESCALATION_EMAILS", "").split(",") if e.strip()]
    if recipients:
        lines = "\n".join(f"- Investigation {i['investigation_id']} (transaction {i['transaction_id']}), "
                          f"owner {i['assigned_to'] or 'unassigned'}, due {i['sla_due_at']}" for i in escalated)
        for to in recipients:
            try:
                await email_gateway.send(to, f"SentinelNG: {len(escalated)} investigation(s) past the response SLA",
                                         f"These investigations are past their response deadline:\n\n{lines}\n")
            except (ProviderError, CircuitOpenError) as exc:
                logger.error("SLA escalation email to %s failed: %s", to, exc)


async def run_loop(interval: int = 60) -> None:
    while True:
        try:
            def _scan():
                with Session(engine) as session:
                    return find_and_mark_breaches(session)

            await notify(await asyncio.to_thread(_scan))
        except Exception as exc:  # the monitor must never die
            logger.error("SLA monitor error: %s", exc)
        await asyncio.sleep(interval)
