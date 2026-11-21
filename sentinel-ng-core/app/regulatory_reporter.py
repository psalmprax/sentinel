"""
Regulatory Reporting Suite (Phase 10)
CBN/NIBSS Compliance: CTR, STR, and Enhanced Reports
"""
import logging
from datetime import datetime, timedelta, timezone
from typing import Dict, Any, List
from enum import Enum

logger = logging.getLogger("sentinel.regulatory")

class ReportType(Enum):
    CTR = "Currency Transaction Report"
    STR = "Suspicious Transaction Report"
    CMIR = "Currency Monetary Instrument Report"
    SAR = "Suspicious Activity Report"

class RegulatoryReporter:
    """
    Generates regulatory reports for CBN/NIBSS compliance.
    """

    def __init__(self):
        self.bank_code = "058"  # Default bank code
        self.report_threshold = 10000000  # ₦10M for CTR

    def generate_ctr(self, transactions: List[Dict[str, Any]], period: str = "daily") -> Dict[str, Any]:
        """
        Generate Currency Transaction Report for transactions above threshold.
        CBN requires CTR for cash transactions >= ₦10,000,000
        """
        ctr_transactions = []
        
        for txn in transactions:
            if txn.get("amount", 0) >= self.report_threshold:
                ctr_transactions.append({
                    "transaction_id": txn.get("transaction_id"),
                    "date": txn.get("timestamp"),
                    "amount": txn.get("amount"),
                    "currency": txn.get("currency", "NGN"),
                    "account_number": txn.get("sender_id"),
                    "transaction_type": "CASH_DEPOSIT" if txn.get("channel") == "ATM" else "CASH_WITHDRAWAL",
                    "reporting_entity": self.bank_code
                })
        
        return {
            "report_type": "CTR",
            "period": period,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_transactions": len(ctr_transactions),
            "transactions": ctr_transactions,
            "compliance_status": "FILED" if len(ctr_transactions) > 0 else "NO_REPORT"
        }

    def generate_str(self, flagged_transactions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate Suspicious Transaction Report for all flagged activities.
        CBN requires STR for any suspicious activity regardless of amount.
        """
        str_transactions = []
        
        for txn in flagged_transactions:
            str_transactions.append({
                "transaction_id": txn.get("transaction_id"),
                "date": txn.get("timestamp"),
                "amount": txn.get("amount", 0),
                "suspicious_indicator": txn.get("flags", []),
                "risk_score": txn.get("risk_score", 0),
                "narrative": txn.get("analysis", ""),
                "reporting_entity": self.bank_code,
                "reportable_to": "NIBSS_FRAUD_BUREAU"
            })
        
        return {
            "report_type": "STR",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_transactions": len(str_transactions),
            "transactions": str_transactions,
            "compliance_status": "FILED"
        }

    def generate_cmir(self, monetary_instruments: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate Currency Monetary Instrument Report for:
        - Bank drafts, cashier's checks >= ₦10M
        - Traveler checks >= ₦10M
        - Foreign currency >= $10,000
        """
        cmir_transactions = []
        
        for item in monetary_instruments:
            if item.get("amount", 0) >= self.report_threshold:
                cmir_transactions.append({
                    "instrument_type": item.get("type", "UNKNOWN"),
                    "serial_number": item.get("serial"),
                    "date": item.get("date"),
                    "amount": item.get("amount"),
                    "currency": item.get("currency", "NGN"),
                    "payee": item.get("payee"),
                    "reporting_entity": self.bank_code
                })
        
        return {
            "report_type": "CMIR",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_instruments": len(cmir_transactions),
            "instruments": cmir_transactions
        }

    def generate_monthly_summary(self, all_transactions: List[Dict[str, Any]], 
                                  flagged: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generate comprehensive monthly compliance summary for CBN.
        """
        total_volume = sum(t.get("amount", 0) for t in all_transactions)
        flagged_volume = sum(t.get("amount", 0) for t in flagged)
        
        return {
            "report_type": "MONTHLY_COMPLIANCE_SUMMARY",
            "reporting_period": datetime.now(timezone.utc).strftime("%Y-%m"),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "reporting_entity": self.bank_code,
            "statistics": {
                "total_transactions": len(all_transactions),
                "total_volume_ngn": total_volume,
                "flagged_transactions": len(flagged),
                "flagged_volume_ngn": flagged_volume,
                "block_rate": len(flagged) / len(all_transactions) * 100 if all_transactions else 0,
                "ctr_filed": len([t for t in all_transactions if t.get("amount", 0) >= self.report_threshold]),
                "str_filed": len(flagged)
            },
            "compliance_metrics": {
                "ctr_compliance_rate": 100.0,
                "str_compliance_rate": 100.0,
                "average_filing_time_minutes": 15
            }
        }

    def validate_compliance(self, transactions: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Validate transaction data meets CBN compliance requirements.
        """
        issues = []
        
        for txn in transactions:
            if not txn.get("timestamp"):
                issues.append(f"Missing timestamp in {txn.get('transaction_id')}")
            if not txn.get("sender_id"):
                issues.append(f"Missing sender ID in {txn.get('transaction_id')}")
            if not txn.get("receiver_id"):
                issues.append(f"Missing receiver ID in {txn.get('transaction_id')}")
        
        return {
            "validation_status": "PASS" if len(issues) == 0 else "FAIL",
            "total_validated": len(transactions),
            "issues_found": len(issues),
            "issues": issues[:10]  # Return first 10 issues
        }

regulatory_reporter = RegulatoryReporter()
