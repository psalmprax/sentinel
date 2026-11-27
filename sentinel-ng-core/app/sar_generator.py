"""Suspicious transaction report for one investigation, in goAML (the FIU format of more than 60 countries).

The report is built by app.goaml from what the platform holds: the investigation and its narrative, the
payment, its risk assessment and typology, and the customer profile when one is loaded. The answer says
whether the report is complete and, if not, what is missing, and lists schema errors when the FIU's XSD
is configured (``GOAML_XSD_PATH``). In production a report is refused until the FIU's lookup codes and
reporting-entity settings are configured, since a guessed code is rejected or, worse, misread.

Nothing is filed automatically: an MLRO reviews and submits the report in goAML Web or through the FIU's
upload channel. Period exports (all confirmed cases) are ``GET /v1/regulatory/export?format=goaml``.
"""
from __future__ import annotations

import os
from typing import Any, Dict

from sqlmodel import Session, select

from .models import InvestigationReport, RiskAssessment, Transaction


class SARNotFound(LookupError):
    pass


class SARNotConfigured(RuntimeError):
    def __init__(self, errors):
        super().__init__("goAML is not configured: " + "; ".join(errors))
        self.errors = errors


def _production() -> bool:
    return os.getenv("ENV", "development").lower() == "production"


def sar_for_investigation(session: Session, investigation_id: int) -> Dict[str, Any]:
    from . import customer_profiles, goaml
    from .reporting_formats import _goaml_validator, _reason_codes, _typology

    if _production():
        errors = goaml.required_lookup_errors()
        if errors:
            raise SARNotConfigured(errors)

    report = session.get(InvestigationReport, investigation_id)
    if report is None:
        raise SARNotFound(f"investigation {investigation_id} not found")
    txn = session.get(Transaction, report.transaction_id)
    if txn is None:
        raise SARNotFound(f"transaction {report.transaction_id} of investigation {investigation_id} not found")
    assessment = session.exec(select(RiskAssessment).where(
        RiskAssessment.transaction_id == txn.transaction_id).order_by(RiskAssessment.id)).first()
    own = txn.receiver_id if (txn.direction or "outflow") == "inflow" else txn.sender_id
    profile = customer_profiles.stored(session, own)

    xml, missing = goaml.report(report, txn, assessment, profile, _typology(assessment), _reason_codes(assessment))
    validator = _goaml_validator()
    schema_errors = validator(xml) if validator else None
    return {
        "investigation_id": investigation_id,
        "transaction_id": txn.transaction_id,
        "format": "goAML",
        "complete": not missing and not schema_errors,
        "missing": missing,
        "schema_errors": schema_errors,
        "validated_against": os.getenv("GOAML_XSD_PATH") or None,
        "customer_profile_loaded": profile is not None,
        "xml": xml.decode("utf-8") if isinstance(xml, bytes) else xml,
    }
