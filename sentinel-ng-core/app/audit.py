import os
import json
import hashlib
import re
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
import logging
import threading
from sqlmodel import SQLModel, Field, Session, select
from enum import Enum

from .database import engine

_log = logging.getLogger("sentinel.audit")


class AuditAction(str, Enum):
    LOGIN = "login"
    LOGOUT = "logout"
    SCORE = "score"
    INVESTIGATE = "investigate"
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    EXPORT = "export"
    API_KEY_CREATE = "api_key_create"
    API_KEY_REVOKE = "api_key_revoke"
    RULE_UPDATE = "rule_update"
    TENANT_CREATE = "tenant_create"
    ALERT_ACKNOWLEDGE = "alert_acknowledge"
    FREEZE_ACCOUNT = "freeze_account"
    UNFREEZE_ACCOUNT = "unfreeze_account"
    API_KEY_ROTATE = "api_key_rotate"
    OAUTH_CLIENT_CREATE = "oauth_client_create"
    REGULATORY_REPORT_FAILED = "regulatory_report_failed"
    REGULATORY_REPORT_FILED = "regulatory_report_filed"
    DATA_EXPORT = "data_export"
    HOLD_DECIDED = "hold_decided"
    CASE_RESOLVE = "case_resolve"
    CONFIG_CHANGE = "config_change"
    MODEL_TRAIN = "model_train"
    MODEL_PROMOTE = "model_promote"
    DATA_SUBJECT_EXPORT = "data_subject_export"
    DATA_RETENTION_PURGE = "data_retention_purge"


class AuditLog(SQLModel, table=True):
    __tablename__ = "audit_log"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    action: str
    actor_id: Optional[str] = None
    actor_ip: Optional[str] = None
    tenant_id: Optional[str] = None
    resource_type: Optional[str] = None
    resource_id: Optional[str] = None
    details: Optional[str] = None
    outcome: str = "success"
    request_id: Optional[str] = None
    # Tamper evidence: each entry commits to the previous entry's hash
    prev_hash: Optional[str] = None
    entry_hash: Optional[str] = None


GENESIS_HASH = "0" * 64
_HASHED_FIELDS = ("timestamp", "action", "actor_id", "actor_ip", "tenant_id", "resource_type",
                  "resource_id", "details", "outcome", "request_id")


def compute_entry_hash(entry: "AuditLog", prev_hash: str) -> str:
    payload = {f: getattr(entry, f) for f in _HASHED_FIELDS}
    payload["prev_hash"] = prev_hash
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


class DataMasker:
    """PII data masking and tokenization."""
    
    PAN_PATTERN = re.compile(r'\b\d{10,16}\b')
    EMAIL_PATTERN = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
    PHONE_PATTERN = re.compile(r'\b\d{10,15}\b')
    BVN_PATTERN = re.compile(r'\b\d{11}\b')
    
    @staticmethod
    def mask_pan(pan: str) -> str:
        if not pan or len(pan) < 4:
            return "****"
        return f"{pan[:4]}**{pan[-4:]}"
    
    @staticmethod
    def mask_email(email: str) -> str:
        if not email:
            return "***@***.***"
        parts = email.split("@")
        if len(parts) != 2:
            return "***@***.***"
        local = parts[0]
        domain = parts[1]
        masked_local = local[0] + "***" if len(local) > 1 else "***"
        return f"{masked_local}@{domain}"
    
    @staticmethod
    def mask_phone(phone: str) -> str:
        if not phone or len(phone) < 4:
            return "****"
        return f"{phone[:3]}***{phone[-4:]}"
    
    @staticmethod
    def mask_bvn(bvn: str) -> str:
        if not bvn or len(bvn) < 4:
            return "***********"
        return f"***{bvn[-4:]}"
    
    @staticmethod
    def mask_account_number(account: str) -> str:
        if not account or len(account) < 4:
            return "****"
        return f"{account[:2]}***{account[-4:]}"
    
    @classmethod
    def mask_dict(cls, data: Dict[str, Any]) -> Dict[str, Any]:
        if not data:
            return {}
        
        masked = {}
        sensitive_fields = {
            'account_number', 'account_number', 'pan', 'bvn', 'nin',
            'phone', 'phone_number', 'email', 'password', 'token',
            'api_key', 'secret', 'access_token', 'refresh_token'
        }
        
        for key, value in data.items():
            lower_key = key.lower()
            
            if lower_key in sensitive_fields:
                if isinstance(value, str):
                    if lower_key == 'email':
                        masked[key] = cls.mask_email(value)
                    elif lower_key in ('phone', 'phone_number'):
                        masked[key] = cls.mask_phone(value)
                    elif lower_key == 'bvn':
                        masked[key] = cls.mask_bvn(value)
                    elif lower_key in ('account_number', 'account_number', 'pan'):
                        masked[key] = cls.mask_pan(value)
                    else:
                        masked[key] = "***REDACTED***"
                else:
                    masked[key] = "***REDACTED***"
            elif isinstance(value, dict):
                masked[key] = cls.mask_dict(value)
            elif isinstance(value, list):
                masked[key] = [cls.mask_dict(v) if isinstance(v, dict) else v for v in value]
            else:
                masked[key] = value
        
        return masked
    
    @classmethod
    def mask_json_string(cls, json_str: str) -> str:
        try:
            data = json.loads(json_str)
            masked = cls.mask_dict(data)
            return json.dumps(masked)
        except:
            return "***INVALID_JSON***"


_chain_lock = threading.Lock()


class AuditLogger:
    """Centralized audit logging for compliance."""
    
    def log(
        self,
        action: AuditAction,
        actor_id: Optional[str] = None,
        actor_ip: Optional[str] = None,
        tenant_id: Optional[str] = None,
        resource_type: Optional[str] = None,
        resource_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        outcome: str = "success",
        request_id: Optional[str] = None
    ):
        try:
            if tenant_id is None:
                from .tenancy import current_tenant

                tenant_id = current_tenant()
            masked_details = None
            if details:
                masked_details = json.dumps(DataMasker.mask_dict(details))
            
            audit_entry = AuditLog(
                action=action.value,
                actor_id=actor_id,
                actor_ip=actor_ip,
                tenant_id=tenant_id,
                resource_type=resource_type,
                resource_id=resource_id,
                details=masked_details,
                outcome=outcome,
                request_id=request_id
            )
            
            # Serialise writers in-process so the chain stays linear.
            with _chain_lock, Session(engine) as session:
                last = session.exec(
                    select(AuditLog.entry_hash).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.id.desc()).limit(1)
                ).first()
                audit_entry.prev_hash = last or GENESIS_HASH
                audit_entry.entry_hash = compute_entry_hash(audit_entry, audit_entry.prev_hash)
                session.add(audit_entry)
                session.commit()

        except Exception as e:
            _log.error("Audit logging failed: %s", e)

    def verify_chain(self, limit: int = 100_000) -> Dict[str, Any]:
        """Recompute every hash and check each entry links to its predecessor."""
        checked = 0
        expected_prev = GENESIS_HASH
        with Session(engine) as session:
            entries = session.exec(
                select(AuditLog).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.id).limit(limit)
            ).all()
            for entry in entries:
                checked += 1
                if entry.prev_hash != expected_prev:
                    return {"valid": False, "checked": checked, "broken_at_id": entry.id,
                            "reason": "Entry does not link to the previous entry (deleted or reordered)"}
                if compute_entry_hash(entry, entry.prev_hash) != entry.entry_hash:
                    return {"valid": False, "checked": checked, "broken_at_id": entry.id,
                            "reason": "Entry content does not match its hash (edited)"}
                expected_prev = entry.entry_hash
        return {"valid": True, "checked": checked, "head_hash": expected_prev}
    
    def get_logs(
        self,
        tenant_id: Optional[str] = None,
        actor_id: Optional[str] = None,
        action: Optional[AuditAction] = None,
        limit: int = 100
    ) -> List[AuditLog]:
        try:
            with Session(engine) as session:
                query = select(AuditLog)
                
                if tenant_id:
                    query = query.where(AuditLog.tenant_id == tenant_id)
                if actor_id:
                    query = query.where(AuditLog.actor_id == actor_id)
                if action:
                    query = query.where(AuditLog.action == action.value)
                    
                query = query.order_by(AuditLog.id.desc()).limit(limit)
                return list(session.exec(query).all())

        except Exception as e:
            _log.error("Audit retrieval failed: %s", e)
            return []


audit_logger = AuditLogger()
