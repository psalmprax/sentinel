from sqlmodel import SQLModel, create_engine, Session
import os

# Production-ready PostgreSQL is preferred; SQLite acts as a local fallback
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")

# Adjust for asyncpg if using PostgreSQL (SQLModel/SQLAlchemy engine needs the sync-compatible driver for metadata, or a specific dialect)
# For standard SQLModel usage with PostgreSQL: postgresql://user:pass@host/db
engine = create_engine(DATABASE_URL, echo=False, connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {})

def init_db():
    SQLModel.metadata.create_all(engine)

def get_session():
    with Session(engine) as session:
        yield session
