"""
SAR (Suspicious Activity Report) XML Generator
Generates regulatory-compliant XML reports for AML/CFT filing.
Follows FinCEN/CBN international reporting standards.
"""
import logging
from datetime import datetime, timezone
import xml.etree.ElementTree as ET
from io import BytesIO

from typing import Dict, Any
logger = logging.getLogger("sentinel.sar_generator")

class SARGenerator:
    """
    Automated SAR filing workflow generator.
    """

    def generate_sar_xml(self, investigation_id: str, case_data: Dict[str, Any]) -> str:
        """
        Generates a standard SAR XML structure.
        """
        root = ET.Element("SuspiciousActivityReport")
        header = ET.SubElement(root, "Header")
        ET.SubElement(header, "ReportID").text = investigation_id
        ET.SubElement(header, "Timestamp").text = datetime.now(timezone.utc).isoformat()
        ET.SubElement(header, "ReportingEntity").text = "SentinelNG Fraud Hub"

        body = ET.SubElement(root, "ReportBody")
        subject = ET.SubElement(body, "Subject")
        ET.SubElement(subject, "AccountID").text = case_data.get("account_id", "Unknown")
        ET.SubElement(subject, "FullName").text = case_data.get("user_name", "Unknown")
        
        detail = ET.SubElement(body, "ActivityDetail")
        ET.SubElement(detail, "TotalAmount").text = str(case_data.get("amount", 0.0))
        ET.SubElement(detail, "Currency").text = case_data.get("currency", "NGN")
        ET.SubElement(detail, "FraudType").text = case_data.get("fraud_type", "SUSPECTED_LAUNDERING")
        
        narrative = ET.SubElement(body, "Narrative")
        narrative.text = case_data.get("ai_summary", "No summary provided.")
        return ET.tostring(root, encoding="unicode")

    def submit_sar_stp(self, investigation_id: str, case_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Straight-Through Processing (STP) for high-confidence fraud.
        Submits to a configured regulatory endpoint. Production never simulates filing.
        """
        import httpx
        import os
        endpoint = os.getenv("REGULATORY_SAR_URL", "").strip()
        api_key = os.getenv("REGULATORY_SAR_API_KEY", "").strip()
        if not endpoint or not api_key:
            raise RuntimeError("Regulatory SAR provider is not configured")
        xml_payload = self.generate_sar_xml(investigation_id, case_data)
        try:
            response = httpx.post(
                endpoint,
                content=xml_payload.encode("utf-8"),
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/xml"},
                timeout=float(os.getenv("REGULATORY_SAR_TIMEOUT_SECONDS", "10")),
            )
            response.raise_for_status()
            data = response.json()
            return {"status": "FILED_SUCCESSFULLY", "submission_time": datetime.now(timezone.utc).isoformat(), **data}
        except Exception as exc:
            logger.error("SAR submission failed: %s", exc)
            raise RuntimeError("Regulatory SAR submission failed") from exc

sar_generator = SARGenerator()
