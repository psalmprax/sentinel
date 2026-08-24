from sqlmodel import SQLModel, create_engine, Session
from sqlalchemy import event
import os

# Production-ready PostgreSQL is preferred; SQLite acts as a local fallback
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")

# Adjust for asyncpg if using PostgreSQL (SQLModel/SQLAlchemy engine needs the sync-compatible driver for metadata, or a specific dialect)
# For standard SQLModel usage with PostgreSQL: postgresql://user:pass@host/db
engine = create_engine(DATABASE_URL, echo=False, connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {})

if DATABASE_URL.startswith("sqlite"):
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _record):
        """
        WAL + busy timeout: concurrent writers (scoring path writes geo and
        merchant analytics per transaction) serialize far better under WAL,
        and busy_timeout turns lock contention into short waits instead of
        immediate 'database is locked' errors.
        """
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()

def init_db():
    SQLModel.metadata.create_all(engine)

def get_session():
    with Session(engine) as session:
        yield session
