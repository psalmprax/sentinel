import os
from typing import Dict, Any, List, Optional
from sqlmodel import SQLModel, Field
from enum import Enum


class AlertSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RoutingChannel(str, Enum):
    EMAIL = "email"
    SMS = "sms"
    WHATSAPP = "whatsapp"
    WEBHOOK = "webhook"
    DASHBOARD = "dashboard"


class AlertRoutingRule(SQLModel, table=True):
    __tablename__ = "alert_routing_rule"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    tenant_id: Optional[str] = None
    
    conditions: str
    
    severity: str
    channels: str
    
    recipient_email: Optional[str] = None
    recipient_phone: Optional[str] = None
    webhook_url: Optional[str] = None
    
    is_active: bool = Field(default=True)
    priority: int = Field(default=100)
    created_at: str


class AlertRoutingService:
    """Alert routing rules engine."""
    
    def __init__(self):
        self.db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
        self._rules_cache: List[AlertRoutingRule] = []
        self._load_rules()
    
    def _load_rules(self):
        try:
            from sqlmodel import Session, select
            from .database import engine     # the shared pool, not a new one per call
            
            with Session(engine) as session:
                rules = session.exec(
                    select(AlertRoutingRule)
                    .where(AlertRoutingRule.is_active == True)
                    .order_by(AlertRoutingRule.priority.desc())
                ).all()
                self._rules_cache = rules
        except Exception as e:
            print(f"Failed to load routing rules: {e}")
    
    async def create_rule(
        self,
        name: str,
        conditions: Dict[str, Any],
        severity: AlertSeverity,
        channels: List[RoutingChannel],
        tenant_id: Optional[str] = None,
        recipient_email: Optional[str] = None,
        recipient_phone: Optional[str] = None,
        webhook_url: Optional[str] = None,
        priority: int = 100
    ) -> int:
        import json
        from sqlmodel import Session
        from datetime import datetime, timezone
        
        from .database import engine     # the shared pool, not a new one per call
        
        rule = AlertRoutingRule(
            name=name,
            tenant_id=tenant_id,
            conditions=json.dumps(conditions),
            severity=severity.value,
            channels=",".join([c.value for c in channels]),
            recipient_email=recipient_email,
            recipient_phone=recipient_phone,
            webhook_url=webhook_url,
            priority=priority,
            created_at=datetime.now(timezone.utc).isoformat()
        )
        
        with Session(engine) as session:
            session.add(rule)
            session.commit()
            rule_id = rule.id
        
        self._load_rules()
        return rule_id
    
    def _match_conditions(self, conditions: Dict, alert: Dict) -> bool:
        for key, expected in conditions.items():
            if key not in alert:
                return False
            
            value = alert[key]
            
            if isinstance(expected, dict):
                if "min" in expected:
                    if value < expected["min"]:
                        return False
                if "max" in expected:
                    if value > expected["max"]:
                        return False
                if "in" in expected:
                    if value not in expected["in"]:
                        return False
            elif value != expected:
                return False
        
        return True
    
    async def route_alert(
        self,
        alert: Dict[str, Any],
        tenant_id: Optional[str] = None
    ) -> List[Dict]:
        import json
        
        matched_rules = []
        
        for rule in self._rules_cache:
            if rule.tenant_id and rule.tenant_id != tenant_id:
                continue
            
            if rule.severity != alert.get("severity"):
                continue
            
            conditions = json.loads(rule.conditions)
            
            if self._match_conditions(conditions, alert):
                matched_rules.append(rule)
        
        notifications = []
        
        for rule in matched_rules:
            channels = rule.channels.split(",")
            
            for channel in channels:
                notification = {
                    "channel": channel,
                    "alert": alert,
                    "rule_id": rule.id
                }
                
                if channel == RoutingChannel.EMAIL.value and rule.recipient_email:
                    notification["recipient"] = rule.recipient_email
                    notifications.append(notification)
                
                elif channel == RoutingChannel.SMS.value and rule.recipient_phone:
                    notification["recipient"] = rule.recipient_phone
                    notifications.append(notification)
                
                elif channel == RoutingChannel.WEBHOOK.value and rule.webhook_url:
                    notification["url"] = rule.webhook_url
                    notifications.append(notification)
                
                elif channel == RoutingChannel.DASHBOARD.value:
                    notifications.append(notification)
        
        return notifications
    
    def list_rules(self, tenant_id: Optional[str] = None) -> List[Dict]:
        import json
        
        rules = self._rules_cache
        if tenant_id:
            rules = [r for r in rules if r.tenant_id == tenant_id or r.tenant_id is None]
        
        return [
            {
                "id": r.id,
                "name": r.name,
                "tenant_id": r.tenant_id,
                "conditions": json.loads(r.conditions),
                "severity": r.severity,
                "channels": r.channels.split(","),
                "priority": r.priority,
                "is_active": r.is_active
            }
            for r in rules
        ]
    
    def delete_rule(self, rule_id: int) -> bool:
        from sqlmodel import Session, select
        from .database import engine     # the shared pool, not a new one per call
        
        with Session(engine) as session:
            rule = session.exec(
                select(AlertRoutingRule).where(AlertRoutingRule.id == rule_id)
            ).first()
            
            if rule:
                rule.is_active = False
                session.commit()
                self._load_rules()
                return True
        
        return False


alert_routing_service = AlertRoutingService()
