"""
Optional GraphQL API for SentinelNG.

Strawberry is an optional dependency. When it is not installed, ``schema`` is
``None`` and nothing is mounted. To enable it::

    pip install strawberry-graphql
    from strawberry.fastapi import GraphQLRouter
    from app.graphql_schema import schema
    app.include_router(GraphQLRouter(schema), prefix="/graphql")
"""
from datetime import datetime
from typing import List, Optional

try:
    import strawberry
    HAS_STRAWBERRY = True
except ImportError:  # pragma: no cover - optional dependency
    strawberry = None
    HAS_STRAWBERRY = False


def _enum_value(value) -> str:
    return getattr(value, "value", value) or "UNKNOWN"


if HAS_STRAWBERRY:
    from sqlmodel import Session, select

    from app.database import engine

    @strawberry.type(name="Transaction")
    class TransactionType:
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

    @strawberry.type(name="FraudCase")
    class FraudCaseType:
        case_id: str
        title: str
        status: str
        priority: str
        assigned_to: Optional[str]
        created_at: str

    @strawberry.type(name="Alert")
    class AlertType:
        alert_id: str
        type: str
        severity: str
        account_id: str
        description: str
        created_at: str

    def _to_transaction_type(txn, assessment) -> TransactionType:
        return TransactionType(
            transaction_id=txn.transaction_id,
            sender_id=txn.sender_id,
            receiver_id=txn.receiver_id,
            amount=txn.amount,
            currency=txn.currency,
            channel=txn.channel,
            risk_score=assessment.risk_score if assessment else 0.0,
            risk_level=_enum_value(assessment.risk_level) if assessment else "UNKNOWN",
            recommended_action=_enum_value(assessment.recommended_action) if assessment else "UNKNOWN",
            timestamp=txn.timestamp,
        )

    @strawberry.type
    class Query:
        @strawberry.field
        def transaction(self, transaction_id: str) -> Optional[TransactionType]:
            from app.models import RiskAssessment, Transaction

            with Session(engine) as session:
                txn = session.get(Transaction, transaction_id)
                if not txn:
                    return None
                assessment = session.exec(
                    select(RiskAssessment).where(RiskAssessment.transaction_id == transaction_id)
                ).first()
                return _to_transaction_type(txn, assessment)

        @strawberry.field
        def transactions(
            self,
            limit: int = 50,
            offset: int = 0,
            risk_level: Optional[str] = None,
        ) -> List[TransactionType]:
            from app.models import RiskAssessment, Transaction

            limit = max(1, min(limit, 500))
            with Session(engine) as session:
                query = (
                    select(Transaction, RiskAssessment)
                    .join(RiskAssessment, RiskAssessment.transaction_id == Transaction.transaction_id, isouter=True)
                    .offset(offset)
                    .limit(limit)
                )
                if risk_level:
                    query = query.where(RiskAssessment.risk_level == risk_level.upper())
                return [_to_transaction_type(txn, a) for txn, a in session.exec(query).all()]

        @strawberry.field
        def cases(self, status: Optional[str] = None, limit: int = 50) -> List[FraudCaseType]:
            from app.case_management import FraudCase

            with Session(engine) as session:
                query = select(FraudCase)
                if status:
                    query = query.where(FraudCase.status == status)
                query = query.order_by(FraudCase.created_at.desc()).limit(max(1, min(limit, 500)))
                return [
                    FraudCaseType(
                        case_id=c.case_id,
                        title=c.title,
                        status=c.status,
                        priority=c.priority,
                        assigned_to=c.assigned_to,
                        created_at=c.created_at,
                    )
                    for c in session.exec(query).all()
                ]

        @strawberry.field
        def alerts(self, severity: Optional[str] = None, limit: int = 50) -> List[AlertType]:
            return []

    @strawberry.type
    class Mutation:
        @strawberry.mutation
        def create_case(self, title: str, description: str, priority: str = "medium") -> FraudCaseType:
            from app.case_management import CasePriority, case_service

            case_id = case_service.create_case(
                title=title,
                description=description,
                priority=CasePriority(priority),
            )
            return FraudCaseType(
                case_id=case_id,
                title=title,
                status="open",
                priority=priority,
                assigned_to=None,
                created_at=datetime.utcnow().isoformat(),
            )

        @strawberry.mutation
        def resolve_case(self, case_id: str, resolution: str, outcome: str) -> bool:
            from app.case_management import CaseStatus, case_service

            return case_service.update_case(
                case_id=case_id,
                status=CaseStatus.RESOLVED,
                resolution=resolution,
                outcome=outcome,
            )

    schema = strawberry.Schema(query=Query, mutation=Mutation)
else:
    schema = None
    Query = None
    Mutation = None
