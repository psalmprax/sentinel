import os
import json
import hashlib
import re
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from sqlmodel import SQLModel, Field
from enum import Enum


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


class AuditLogger:
    """Centralized audit logging for compliance."""
    
    def __init__(self):
        self.db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
    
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
            from sqlmodel import create_engine, Session
            engine = create_engine(self.db_url, echo=False)
            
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
            
            with Session(engine) as session:
                session.add(audit_entry)
                session.commit()
                
        except Exception as e:
            print(f"Audit logging failed: {e}")
    
    def get_logs(
        self,
        tenant_id: Optional[str] = None,
        actor_id: Optional[str] = None,
        action: Optional[AuditAction] = None,
        limit: int = 100
    ) -> List[AuditLog]:
        try:
            from sqlmodel import create_engine, Session, select
            engine = create_engine(self.db_url, echo=False)
            
            with Session(engine) as session:
                query = select(AuditLog)
                
                if tenant_id:
                    query = query.where(AuditLog.tenant_id == tenant_id)
                if actor_id:
                    query = query.where(AuditLog.actor_id == actor_id)
                if action:
                    query = query.where(AuditLog.action == action.value)
                    
                query = query.order_by(AuditLog.timestamp.desc()).limit(limit)
                return session.exec(query).all()
                
        except Exception as e:
            print(f"Audit retrieval failed: {e}")
            return []


audit_logger = AuditLogger()
