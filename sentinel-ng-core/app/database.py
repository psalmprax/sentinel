"""Database engine and session management.

A single process-wide engine is shared by every module. Creating an engine per
request (as several services previously did) leaks connection pools and adds
tens of milliseconds to each call.
"""
import os

from sqlmodel import Session, SQLModel, create_engine, text

# PostgreSQL in production; SQLite as a zero-config local fallback.
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
IS_SQLITE = DATABASE_URL.startswith("sqlite")

_engine_kwargs = {"echo": False, "pool_pre_ping": True}
if IS_SQLITE:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    _engine_kwargs.update(
        pool_size=int(os.getenv("DB_POOL_SIZE", "10")),
        max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "20")),
        pool_recycle=1800,
    )

engine = create_engine(DATABASE_URL, **_engine_kwargs)


def init_db() -> None:
    """Create all tables registered on the SQLModel metadata."""
    SQLModel.metadata.create_all(engine)


def get_session():
    """FastAPI dependency yielding a request-scoped session."""
    with Session(engine) as session:
        yield session


def check_db() -> bool:
    """Lightweight liveness probe used by the health endpoint."""
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
