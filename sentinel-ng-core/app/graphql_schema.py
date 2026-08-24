import os
from typing import Dict, List, Optional
try:
    import strawberry
    HAS_STRAWBERRY = True
except ImportError:
    HAS_STRAWBERRY = False

if not HAS_STRAWBERRY:
    class _FallbackStrawberry:
        def type(self, cls=None):
            return cls if cls is not None else (lambda value: value)

        def field(self, fn=None):
            return fn if fn is not None else (lambda value: value)

        def mutation(self, fn=None):
            return fn if fn is not None else (lambda value: value)

        class _Schema:
            def __init__(self, *args, **kwargs):
                self.query = kwargs.get("query")
                self.mutation = kwargs.get("mutation")

        Schema = _Schema

    strawberry = _FallbackStrawberry()

from datetime import datetime, timezone

@strawberry.type
class Transaction:
    transaction_id: str
    sender_id: str
    receiver_id: str
    amount: float
    currency: str
    channel: str
    risk_score: float
    risk_level: str
    recommended_action: str
    timestamp: str

@strawberry.type
class RiskAssessment:
    transaction_id: str
    risk_score: float
    risk_level: str
    recommended_action: str
    flags: str
    analysis: str

@strawberry.type
class FraudCase:
    case_id: str
    title: str
    status: str
    priority: str
    assigned_to: Optional[str]
    created_at: str

@strawberry.type
class Alert:
    alert_id: str
    type: str
    severity: str
    account_id: str
    description: str
    created_at: str

@strawberry.type
class Query:
    @strawberry.field
    def transaction(self, transaction_id: str) -> Optional[Transaction]:
        from sqlmodel import create_engine, Session, select
        from app.models import RiskAssessment, Transaction
        
        db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
        engine = create_engine(db_url, echo=False)
        
        with Session(engine) as session:
            txn = session.exec(
                select(Transaction).where(Transaction.transaction_id == transaction_id)
            ).first()
            
            if not txn:
                return None
            
            assessment = session.exec(
                select(RiskAssessment).where(RiskAssessment.transaction_id == transaction_id)
            ).first()
            
            return Transaction(
                transaction_id=txn.transaction_id,
                sender_id=txn.sender_id,
                receiver_id=txn.receiver_id,
                amount=txn.amount,
                currency=txn.currency,
                channel=txn.channel,
                risk_score=assessment.risk_score if assessment else 0,
                risk_level=assessment.risk_level.value if assessment else "UNKNOWN",
                recommended_action=assessment.recommended_action.value if assessment else "UNKNOWN",
                timestamp=txn.timestamp
            )
    
    @strawberry.field
    def transactions(
        self,
        limit: int = 50,
        offset: int = 0,
        risk_level: Optional[str] = None
    ) -> List[Transaction]:
        from sqlmodel import create_engine, Session, select
        from app.models import RiskAssessment, Transaction
        from app.models import RiskLevel
        
        db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
        engine = create_engine(db_url, echo=False)
        
        with Session(engine) as session:
            query = select(Transaction).offset(offset).limit(limit)
            txns = session.exec(query).all()
            
            results = []
            for txn in txns:
                assessment = session.exec(
                    select(RiskAssessment).where(RiskAssessment.transaction_id == txn.transaction_id)
                ).first()
                
                if risk_level and assessment:
                    if assessment.risk_level.value != risk_level:
                        continue
                
                results.append(Transaction(
                    transaction_id=txn.transaction_id,
                    sender_id=txn.sender_id,
                    receiver_id=txn.receiver_id,
                    amount=txn.amount,
                    currency=txn.currency,
                    channel=txn.channel,
                    risk_score=assessment.risk_score if assessment else 0,
                    risk_level=assessment.risk_level.value if assessment else "UNKNOWN",
                    recommended_action=assessment.recommended_action.value if assessment else "UNKNOWN",
                    timestamp=txn.timestamp
                ))
            
            return results
    
    @strawberry.field
    def cases(self, status: Optional[str] = None, limit: int = 50) -> List[FraudCase]:
        from sqlmodel import create_engine, Session, select
        from app.case_management import FraudCase
        
        db_url = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
        engine = create_engine(db_url, echo=False)
        
        with Session(engine) as session:
            query = select(FraudCase).limit(limit)
            if status:
                query = query.where(FraudCase.status == status)
            
            cases = session.exec(query).all()
            
            return [
                FraudCase(
                    case_id=c.case_id,
                    title=c.title,
                    status=c.status,
                    priority=c.priority,
                    assigned_to=c.assigned_to,
                    created_at=c.created_at
                )
                for c in cases
            ]
    
    @strawberry.field
    def alerts(self, severity: Optional[str] = None, limit: int = 50) -> List[Alert]:
        return []

@strawberry.type
class Mutation:
    @strawberry.mutation
    def create_case(self, title: str, description: str, priority: str = "medium") -> FraudCase:
        from app.case_management import case_service
        import secrets
        
        case_id = case_service.create_case(
            title=title,
            description=description,
            priority=priority
        )
        
        return FraudCase(
            case_id=case_id,
            title=title,
            status="open",
            priority=priority,
            assigned_to=None,
            created_at=datetime.now(timezone.utc).isoformat()
        )
    
    @strawberry.mutation
    def resolve_case(self, case_id: str, resolution: str) -> bool:
        from app.case_management import case_service, CaseStatus
        return case_service.update_case(
            case_id=case_id,
            status=CaseStatus.RESOLVED,
            resolution=resolution,
        )


schema = strawberry.Schema(query=Query, mutation=Mutation)
