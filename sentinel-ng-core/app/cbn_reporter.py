"""
CBN-F-102 Regulatory Report Generator
Generates Anti-Money Laundering (AML) compliance reports for the
Central Bank of Nigeria in the standard CBN-F-102 format.
"""
import csv
import io
import logging
from datetime import datetime, timezone
from sqlmodel import Session, select
from .models import InvestigationReport, Transaction

logger = logging.getLogger("sentinel.cbn_reporter")

# CBN-F-102 Standard Column Headers
CBN_F102_HEADERS = [
    "Report_Reference",
    "Reporting_Entity",
    "Report_Date",
    "Transaction_ID",
    "Transaction_Date",
    "Sender_Account",
    "Receiver_Account",
    "Amount_NGN",
    "Currency",
    "Channel",
    "Location",
    "Fraud_Type",
    "Risk_Level",
    "AI_Narrative_Summary",
    "Investigation_Status",
    "Liability_Assignment",
    "Analyst_Action",
]

REPORTING_ENTITY = "SentinelNG Fraud Detection Platform"


def generate_cbn_f102_csv(session: Session, start_date: str = None, end_date: str = None) -> str:
    """
    Aggregates confirmed fraud investigations and formats them
    into a CBN-F-102 compliant CSV string for regulatory submission.
    """
    # Fetch all completed/reversed investigations
    statement = select(InvestigationReport).where(
        InvestigationReport.status.in_([
            "COMPLETED_ASYNC",
            "REVERSED_BY_ANALYST",
            "DISMISSED_BY_ANALYST"
        ])
    ).order_by(InvestigationReport.id.desc())

    reports = session.exec(statement).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(CBN_F102_HEADERS)

    report_date = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    for idx, rep in enumerate(reports):
        txn = session.get(Transaction, rep.transaction_id)

        # Truncate narrative for the CSV column (first 200 chars)
        narrative_summary = (rep.narrative[:200] + "...") if rep.narrative and len(rep.narrative) > 200 else (rep.narrative or "N/A")
        narrative_summary = narrative_summary.replace("\n", " ").replace(",", ";")

        # Enhanced AML/CFT Fields for CBN Compliance
        fraud_category = rep.fraud_category if hasattr(rep, 'fraud_category') else "IDENTITY_THEFT"
        beneficiary_name = txn.receiver_name if txn and hasattr(txn, 'receiver_name') else "N/A"
        
        writer.writerow([
            f"CBN-F102-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{idx + 1:04d}",
            REPORTING_ENTITY,
            report_date,
            rep.transaction_id,
            txn.timestamp if txn else "Unknown",
            txn.sender_id if txn else "Unknown",
            txn.receiver_id if txn else "Unknown",
            txn.amount if txn else 0.0,
            txn.currency if txn else "NGN",
            txn.channel if txn else "Unknown",
            txn.location if txn else "Unknown",
            fraud_category,
            rep.risk_level or "HIGH",
            narrative_summary,
            rep.status,
            rep.liability_assignment or "BANK_ASSUMED",
            "REVERSED" if rep.status == "REVERSED_BY_ANALYST" else "FLAGGED_FOR_AML",
        ])

    logger.info(f"Generated CBN-F-102 report with {len(reports)} entries.")
    return output.getvalue()
