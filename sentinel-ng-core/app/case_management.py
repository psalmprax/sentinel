import os
from datetime import datetime, timezone
import secrets
from typing import List, Optional

from sqlalchemy import func
from sqlmodel import Field, Session, SQLModel, select

from .database import engine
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
    case_id: str = Field(index=True)
    filename: str
    file_url: str  # storage key (relative path inside ATTACHMENT_DIR)
    uploaded_by: str
    created_at: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
    content_type: Optional[str] = None
    size_bytes: Optional[int] = None
    sha256: Optional[str] = None


class CaseManagementService:
    """Case management for investigation workflows (shared DB engine)."""

    RESOLVED_STATES = {CaseStatus.RESOLVED.value, CaseStatus.CLOSED.value}

    @staticmethod
    def _now() -> str:
        return datetime.utcnow().isoformat()

    @staticmethod
    def _serialize(case: "FraudCase") -> dict:
        return {
            "case_id": case.case_id,
            "title": case.title,
            "description": case.description,
            "status": case.status,
            "priority": case.priority,
            "tenant_id": case.tenant_id,
            "assigned_to": case.assigned_to,
            "created_by": case.created_by,
            "related_transaction_id": case.related_transaction_id,
            "related_account_id": case.related_account_id,
            "resolution": case.resolution,
            "resolved_by": case.resolved_by,
            "resolved_at": case.resolved_at,
            "created_at": case.created_at,
            "updated_at": case.updated_at,
        }

    def create_case(
        self,
        title: str,
        description: Optional[str] = None,
        tenant_id: Optional[str] = None,
        priority: CasePriority = CasePriority.MEDIUM,
        related_transaction_id: Optional[str] = None,
        related_account_id: Optional[str] = None,
        created_by: Optional[str] = None,
    ) -> str:
        if isinstance(priority, str):
            priority = CasePriority(priority)
        case_id = f"CASE_{secrets.token_hex(6).upper()}"
        case = FraudCase(
            case_id=case_id,
            tenant_id=tenant_id,
            title=title,
            description=description,
            priority=priority.value,
            related_transaction_id=related_transaction_id,
            related_account_id=related_account_id,
            created_by=created_by,
        )
        with Session(engine) as session:
            session.add(case)
            session.commit()
        return case_id

    def get_case(self, case_id: str) -> Optional[dict]:
        with Session(engine) as session:
            case = session.exec(select(FraudCase).where(FraudCase.case_id == case_id)).first()
            if not case:
                return None
            comments = session.exec(
                select(CaseComment)
                .where(CaseComment.case_id == case_id)
                .order_by(CaseComment.created_at.desc())
            ).all()
            data = self._serialize(case)
            data["comments"] = [
                {"author": c.author, "content": c.content, "created_at": c.created_at} for c in comments
            ]
            attachments = session.exec(
                select(CaseAttachment).where(CaseAttachment.case_id == case_id).order_by(CaseAttachment.id.desc())
            ).all()
            data["attachments"] = [
                {"id": a.id, "filename": a.filename, "uploaded_by": a.uploaded_by, "created_at": a.created_at,
                 "content_type": a.content_type, "size_bytes": a.size_bytes, "sha256": a.sha256}
                for a in attachments
            ]
            return data

    def list_cases(
        self,
        tenant_id: Optional[str] = None,
        status: Optional[CaseStatus] = None,
        priority: Optional[CasePriority] = None,
        assigned_to: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[dict]:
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
            query = query.order_by(FraudCase.created_at.desc()).offset(offset).limit(limit)
            return [self._serialize(c) for c in session.exec(query).all()]

    def update_case(
        self,
        case_id: str,
        status: Optional[CaseStatus] = None,
        priority: Optional[CasePriority] = None,
        assigned_to: Optional[str] = None,
        resolution: Optional[str] = None,
        resolved_by: Optional[str] = None,
    ) -> bool:
        with Session(engine) as session:
            case = session.exec(select(FraudCase).where(FraudCase.case_id == case_id)).first()
            if not case:
                return False
            if status:
                case.status = status.value
            if priority:
                case.priority = priority.value
            if assigned_to is not None:
                case.assigned_to = assigned_to or None
            if resolution:
                case.resolution = resolution
                case.resolved_by = resolved_by
                case.resolved_at = self._now()
                if case.status not in self.RESOLVED_STATES:
                    case.status = CaseStatus.RESOLVED.value
            case.updated_at = self._now()
            session.add(case)
            session.commit()
        return True

    def add_comment(self, case_id: str, author: str, content: str) -> bool:
        with Session(engine) as session:
            case = session.exec(select(FraudCase).where(FraudCase.case_id == case_id)).first()
            if not case:
                return False
            session.add(CaseComment(case_id=case_id, author=author, content=content))
            case.updated_at = self._now()
            session.add(case)
            session.commit()
        return True

    def get_stats(self, tenant_id: Optional[str] = None) -> dict:
        def count(*conditions) -> int:
            query = select(func.count()).select_from(FraudCase)
            if tenant_id:
                query = query.where(FraudCase.tenant_id == tenant_id)
            for condition in conditions:
                query = query.where(condition)
            return int(session.exec(query).one())

        with Session(engine) as session:
            return {
                "total": count(),
                "open": count(FraudCase.status == CaseStatus.OPEN.value),
                "in_progress": count(FraudCase.status == CaseStatus.IN_PROGRESS.value),
                "pending": count(FraudCase.status == CaseStatus.PENDING.value),
                "resolved": count(FraudCase.status.in_(list(self.RESOLVED_STATES))),
                "high_priority": count(FraudCase.priority == CasePriority.HIGH.value),
                "urgent": count(FraudCase.priority == CasePriority.URGENT.value),
            }


case_service = CaseManagementService()
