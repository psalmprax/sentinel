import os
from typing import Optional, List
from datetime import datetime, timezone
from sqlmodel import SQLModel, Field
from enum import Enum


class CaseStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    PENDING = "pending"
    RESOLVED = "resolved"
    CLOSED = "closed"


class CasePriority(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    URGENT = "urgent"


class FraudCase(SQLModel, table=True):
    __tablename__ = "fraud_case"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    case_id: str = Field(unique=True, index=True)
    tenant_id: Optional[str] = None
    
    title: str
    description: Optional[str] = None
    
    status: str = Field(default=CaseStatus.OPEN.value)
    priority: str = Field(default=CasePriority.MEDIUM.value)
    
    assigned_to: Optional[str] = None
    created_by: Optional[str] = None
    
    related_transaction_id: Optional[str] = None
    related_account_id: Optional[str] = None
    
    resolution: Optional[str] = None
    resolved_by: Optional[str] = None
    resolved_at: Optional[str] = None
    
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CaseComment(SQLModel, table=True):
    __tablename__ = "case_comment"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    case_id: str
    author: str
    content: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CaseAttachment(SQLModel, table=True):
    __tablename__ = "case_attachment"
    
    id: Optional[int] = Field(default=None, primary_key=True)
    case_id: str
    filename: str
    file_url: str
    uploaded_by: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CaseManagementService:
    """Case Management for investigation workflows."""
    
    def __init__(self):
        self.db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
    
    def create_case(
        self,
        title: str,
        description: Optional[str] = None,
        tenant_id: Optional[str] = None,
        priority: CasePriority = CasePriority.MEDIUM,
        related_transaction_id: Optional[str] = None,
        related_account_id: Optional[str] = None,
        created_by: Optional[str] = None
    ) -> str:
        import secrets
        from sqlmodel import create_engine, Session
        engine = create_engine(self.db_url, echo=False)
        
        case_id = f"CASE_{secrets.token_hex(6).upper()}"
        
        case = FraudCase(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            description=description,
            priority=priority.value,
            related_transaction_id=related_transaction_id,
            related_account_id=related_account_id,
            created_by=created_by
        )
        
        with Session(engine) as session:
            session.add(case)
            session.commit()
        
        return case_id
    
    def get_case(self, case_id: str) -> Optional[dict]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            case = session.exec(
                select(FraudCase).where(FraudCase.case_id == case_id)
            ).first()
            
            if not case:
                return None
            
            comments = session.exec(
                select(CaseComment)
                .where(CaseComment.case_id == case_id)
                .order_by(CaseComment.created_at.desc())
            ).all()
            
            return {
                "case_id": case.case_id,
                "title": case.title,
                "description": case.description,
                "status": case.status,
                "priority": case.priority,
                "assigned_to": case.assigned_to,
                "created_by": case.created_by,
                "related_transaction_id": case.related_transaction_id,
                "related_account_id": case.related_account_id,
                "resolution": case.resolution,
                "resolved_by": case.resolved_by,
                "resolved_at": case.resolved_at,
                "created_at": case.created_at,
                "updated_at": case.updated_at,
                "comments": [
                    {"author": c.author, "content": c.content, "created_at": c.created_at}
                    for c in comments
                ]
            }
    
    def list_cases(
        self,
        tenant_id: Optional[str] = None,
        status: Optional[CaseStatus] = None,
        priority: Optional[CasePriority] = None,
        assigned_to: Optional[str] = None,
        limit: int = 50
    ) -> List[dict]:
        from sqlmodel import create_engine, Session, select
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            query = select(FraudCase)
            
            if tenant_id:
                query = query.where(FraudCase.tenant_id == tenant_id)
            if status:
                query = query.where(FraudCase.status == status.value)
            if priority:
                query = query.where(FraudCase.priority == priority.value)
            if assigned_to:
                query = query.where(FraudCase.assigned_to == assigned_to)
            
            query = query.order_by(FraudCase.created_at.desc()).limit(limit)
            
            cases = session.exec(query).all()
            
            return [
                {
                    "case_id": c.case_id,
                    "title": c.title,
                    "status": c.status,
                    "priority": c.priority,
                    "assigned_to": c.assigned_to,
                    "created_at": c.created_at,
                    "updated_at": c.updated_at
                }
                for c in cases
            ]
    
    def update_case(
        self,
        case_id: str,
        status: Optional[CaseStatus] = None,
        priority: Optional[CasePriority] = None,
        assigned_to: Optional[str] = None,
        resolution: Optional[str] = None,
        resolved_by: Optional[str] = None
    ) -> bool:
        from sqlmodel import create_engine, Session, select
        from datetime import datetime, timezone
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            case = session.exec(
                select(FraudCase).where(FraudCase.case_id == case_id)
            ).first()
            
            if not case:
                return False
            
            if status:
                case.status = status.value
            if priority:
                case.priority = priority.value
            if assigned_to:
                case.assigned_to = assigned_to
            if resolution:
                case.resolution = resolution
                case.resolved_by = resolved_by
                case.resolved_at = datetime.now(timezone.utc).isoformat()
                case.status = CaseStatus.RESOLVED.value
            
            case.updated_at = datetime.now(timezone.utc).isoformat()
            session.commit()
        
        return True
    
    def add_comment(self, case_id: str, author: str, content: str) -> bool:
        from sqlmodel import create_engine, Session
        engine = create_engine(self.db_url, echo=False)
        
        comment = CaseComment(
            case_id=case_id,
            author=author,
            content=content
        )
        
        with Session(engine) as session:
            session.add(comment)
            session.commit()
        
        return True
    
    def get_stats(self, tenant_id: Optional[str] = None) -> dict:
        from sqlmodel import create_engine, Session, select, func
        engine = create_engine(self.db_url, echo=False)
        
        with Session(engine) as session:
            query = select(FraudCase)
            if tenant_id:
                query = query.where(FraudCase.tenant_id == tenant_id)
            
            total = session.exec(query).count()
            
            open_cases = session.exec(
                query.where(FraudCase.status == CaseStatus.OPEN.value)
            ).count()
            
            in_progress = session.exec(
                query.where(FraudCase.status == CaseStatus.IN_PROGRESS.value)
            ).count()
            
            resolved = session.exec(
                query.where(FraudCase.status == CaseStatus.RESOLVED.value)
            ).count()
            
            high_priority = session.exec(
                query.where(FraudCase.priority == CasePriority.HIGH.value)
            ).count()
            
            urgent = session.exec(
                query.where(FraudCase.priority == CasePriority.URGENT.value)
            ).count()
            
            return {
                "total": total,
                "open": open_cases,
                "in_progress": in_progress,
                "resolved": resolved,
                "high_priority": high_priority,
                "urgent": urgent
            }


case_service = CaseManagementService()
