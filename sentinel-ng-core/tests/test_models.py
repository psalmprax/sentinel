import pytest
from sqlmodel import Session, select, SQLModel
from app.database import engine
from app.models import Transaction, RiskAssessment, RiskLevel, Action

# Initialize database for testing
SQLModel.metadata.create_all(engine)

def test_transaction_persistence():
    with Session(engine) as session:
        txn = Transaction(
            transaction_id="TXN_DB_1",
            amount=100.0,
            currency="USD",
            sender_id="S_1",
            receiver_id="R_1",
            location="Test",
            channel="WEB",
            timestamp="2024-03-20T10:00:00Z"
        )
        session.add(txn)
        session.commit()
        
        statement = select(Transaction).where(Transaction.transaction_id == "TXN_DB_1")
        results = session.exec(statement)
        db_txn = results.one()
        assert db_txn.amount == 100.0

def test_risk_assessment_relation():
    with Session(engine) as session:
        from app.models import Transaction
        session.add(Transaction(transaction_id="TXN_DB_1", sender_id="S", receiver_id="R", amount=1.0,
                                channel="WEB", timestamp="2026-01-01T00:00:00Z"))
        session.commit()
        assessment = RiskAssessment(
            transaction_id="TXN_DB_1",
            risk_score=15.0,
            risk_level=RiskLevel.LOW,
            recommended_action=Action.APPROVE,
            flags="NONE",
            analysis="Test analysis"
        )
        session.add(assessment)
        session.commit()
        
        statement = select(RiskAssessment).where(RiskAssessment.transaction_id == "TXN_DB_1")
        db_assessment = session.exec(statement).one()
        assert db_assessment.risk_score == 15.0
