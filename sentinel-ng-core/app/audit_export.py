"""
Audit Report Export
Generates PDF and CSV audit reports for regulatory compliance,
internal audit committees, and management dashboards.

Report Types:
- Fraud Summary (daily/weekly/monthly)
- Case Resolution Audit Trail
- CBN-F-102 Anti-Money Laundering Report
- Model Performance Report
- Federation Activity Report
"""
import csv
import io
import logging
from typing import List, Dict, Optional
from datetime import datetime, timedelta, timezone

logger = logging.getLogger("sentinel.audit")


class AuditExporter:
    """
    Generates audit reports in CSV and structured text formats.
    
    For PDF: In production, pipe the structured output through
    a PDF library (reportlab, weasyprint, or wkhtmltopdf).
    """

    def __init__(self):
        self.reports_generated = 0

    # ──────────────────── Fraud Summary Report ────────────────────

    def generate_fraud_summary_csv(self, cases: List[dict],
                                    period: str = "daily") -> str:
        """
        Generate a fraud summary CSV report.
        
        Columns: Date, Transaction ID, Sender, Receiver, Amount, Currency,
                 Risk Score, Risk Level, Status, Resolution, Analyst Notes
        """
        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow([
            "Report Type", "Fraud Summary Report"
        ])
        writer.writerow([
            "Period", period.upper()
        ])
        writer.writerow([
            "Generated", datetime.now(timezone.utc).isoformat()
        ])
        writer.writerow([])

        # Column headers
        writer.writerow([
            "Transaction ID", "Sender", "Receiver", "Amount", "Currency",
            "Risk Score", "Risk Level", "Status", "Resolution Notes",
            "Investigation Narrative"
        ])

        # Data rows
        total_amount = 0
        fraud_count = 0
        for case in cases:
            amount = case.get("transaction_amount", 0)
            if isinstance(amount, (int, float)):
                total_amount += amount

            status = case.get("status", "UNKNOWN")
            if "REVERSE" in status.upper():
                fraud_count += 1

            writer.writerow([
                case.get("transaction_id", ""),
                case.get("sender", ""),
                case.get("receiver", ""),
                amount,
                case.get("transaction_currency", "NGN"),
                case.get("risk_score", "N/A"),
                case.get("risk_level", "N/A"),
                status,
                case.get("resolution_notes", ""),
                case.get("narrative", "")[:200] if case.get("narrative") else "",
            ])

        # Summary footer
        writer.writerow([])
        writer.writerow(["SUMMARY"])
        writer.writerow(["Total Cases", len(cases)])
        writer.writerow(["Confirmed Fraud", fraud_count])
        writer.writerow(["False Positives", len(cases) - fraud_count])
        writer.writerow(["Total Amount at Risk (NGN)", f"{total_amount:,.2f}"])
        writer.writerow(["Fraud Rate", f"{fraud_count / max(len(cases), 1):.1%}"])

        self.reports_generated += 1
        return output.getvalue()

    # ──────────────────── Case Audit Trail ────────────────────

    def generate_case_audit_csv(self, case_id: int, events: List[dict]) -> str:
        """
        Generate a detailed audit trail for a specific case.
        Shows every action taken from detection through resolution.
        """
        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow(["Case Audit Trail"])
        writer.writerow(["Case ID", case_id])
        writer.writerow(["Generated", datetime.now(timezone.utc).isoformat()])
        writer.writerow([])

        writer.writerow([
            "Timestamp", "Event Type", "Actor", "Action",
            "Details", "Risk Score Change"
        ])

        for event in events:
            writer.writerow([
                event.get("timestamp", ""),
                event.get("event_type", ""),
                event.get("actor", "SYSTEM"),
                event.get("action", ""),
                event.get("details", ""),
                event.get("risk_score_change", ""),
            ])

        self.reports_generated += 1
        return output.getvalue()

    # ──────────────────── Model Performance Report ────────────────────

    def generate_model_performance_csv(self, metrics: dict) -> str:
        """
        Generate ML model performance report for audit committees.
        """
        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow(["ML Model Performance Report"])
        writer.writerow(["Generated", datetime.now(timezone.utc).isoformat()])
        writer.writerow([])

        writer.writerow(["Metric", "Value"])
        for key, value in metrics.items():
            if isinstance(value, dict):
                for sub_key, sub_val in value.items():
                    writer.writerow([f"{key}.{sub_key}", sub_val])
            else:
                writer.writerow([key, value])

        self.reports_generated += 1
        return output.getvalue()

    # ──────────────────── Federation Activity Report ────────────────────

    def generate_federation_report_csv(self, alerts: List[dict],
                                        referrals: List[dict]) -> str:
        """
        Generate inter-bank federation activity report.
        """
        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow(["Federation Activity Report"])
        writer.writerow(["Generated", datetime.now(timezone.utc).isoformat()])
        writer.writerow([])

        # Alerts section
        writer.writerow(["INTER-BANK ALERTS"])
        writer.writerow([
            "Alert ID", "Type", "Severity", "Account",
            "Source Bank", "Target Banks", "Description", "Created"
        ])
        for alert in alerts:
            writer.writerow([
                alert.get("id", ""),
                alert.get("alert_type", ""),
                alert.get("severity", ""),
                alert.get("account_id", ""),
                alert.get("source_bank", ""),
                alert.get("target_banks", ""),
                alert.get("description", ""),
                alert.get("created_at", ""),
            ])

        writer.writerow([])

        # Referrals section
        writer.writerow(["CASE REFERRALS"])
        writer.writerow([
            "Referral ID", "From Bank", "To Bank", "Account",
            "Case Type", "Status", "Created"
        ])
        for ref in referrals:
            writer.writerow([
                ref.get("id", ""),
                ref.get("referring_bank", ""),
                ref.get("receiving_bank", ""),
                ref.get("account_id", ""),
                ref.get("case_type", ""),
                ref.get("status", ""),
                ref.get("created_at", ""),
            ])

        # Summary
        writer.writerow([])
        writer.writerow(["SUMMARY"])
        writer.writerow(["Total Alerts Shared", len(alerts)])
        writer.writerow(["Total Referrals", len(referrals)])
        high_sev = sum(1 for a in alerts if a.get("severity") in ("HIGH", "CRITICAL"))
        writer.writerow(["High/Critical Alerts", high_sev])

        self.reports_generated += 1
        return output.getvalue()

    # ──────────────────── PDF-Ready Structured Report ────────────────────

    def generate_executive_summary(self, cases: List[dict],
                                    model_metrics: dict,
                                    federation_stats: dict) -> dict:
        """
        Generates a structured executive summary suitable for
        PDF rendering or dashboard display.
        """
        total_cases = len(cases)
        confirmed_fraud = sum(1 for c in cases if "REVERSE" in c.get("status", "").upper())
        total_amount = sum(
            c.get("transaction_amount", 0) for c in cases
            if isinstance(c.get("transaction_amount"), (int, float))
        )

        return {
            "report_type": "Executive Fraud Summary",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "period": "Last 30 Days",
            "fraud_overview": {
                "total_cases_investigated": total_cases,
                "confirmed_fraud_cases": confirmed_fraud,
                "false_positive_rate": round((total_cases - confirmed_fraud) / max(total_cases, 1), 2),
                "total_amount_at_risk_ngn": round(total_amount, 2),
                "average_case_amount_ngn": round(total_amount / max(total_cases, 1), 2),
            },
            "model_performance": {
                "current_f1_score": model_metrics.get("f1_score", "N/A"),
                "current_auc": model_metrics.get("auc", "N/A"),
                "retraining_count": model_metrics.get("retrain_count", 0),
                "active_model": model_metrics.get("best_model", "ensemble"),
            },
            "federation_activity": {
                "alerts_shared": federation_stats.get("alerts_shared", 0),
                "banks_participating": federation_stats.get("banks_count", 0),
                "cross_bank_queries": federation_stats.get("queries", 0),
            },
            "recommendations": [
                "Review high-risk accounts flagged by graph network analysis",
                "Schedule model retraining if F1 score drops below 0.85",
                "Audit federation alert sharing with partner banks",
            ],
        }

    def get_stats(self) -> dict:
        return {"reports_generated": self.reports_generated}


# Singleton
audit_exporter = AuditExporter()
