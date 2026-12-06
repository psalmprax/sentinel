"""Database engine and session management.

A single process-wide engine is shared by every module. Creating an engine per
request (as several services previously did) leaks connection pools and adds
tens of milliseconds to each call.
"""
import os
from contextlib import contextmanager

from sqlmodel import Session, SQLModel, create_engine, text

# PostgreSQL in production; SQLite as a zero-config local fallback.
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
IS_SQLITE = DATABASE_URL.startswith("sqlite")


def engine_url(url: str) -> str:
    """The URL with its driver named. A bare postgresql:// (or postgres://) means psycopg2 here: SQLAlchemy 2.1
    changed the default for bare URLs to psycopg 3, whose automatic server-side prepared statements break
    behind PgBouncer in transaction mode. A URL that already names a driver is left alone."""
    for prefix in ("postgresql://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql+psycopg2://" + url[len(prefix):]
    return url


ENGINE_URL = engine_url(DATABASE_URL)

_engine_kwargs = {"echo": False, "pool_pre_ping": True}
if IS_SQLITE:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    _engine_kwargs.update(
        pool_size=int(os.getenv("DB_POOL_SIZE", "10")),
        max_overflow=int(os.getenv("DB_MAX_OVERFLOW", "20")),
        pool_recycle=1800,
    )

engine = create_engine(ENGINE_URL, **_engine_kwargs)

if IS_SQLITE:
    from sqlalchemy import event

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_connection, _record):
        # SQLite ignores foreign keys unless asked; PostgreSQL always enforces them. Enforcing them
        # here too keeps development and tests honest about insert order.
        # WAL + busy_timeout: concurrent writers serialise far better, and lock contention becomes
        # a short wait instead of an immediate "database is locked". (In-memory databases ignore WAL.)
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()


@contextmanager
def schema_lock():
    """Serialise schema creation and seeding across processes (PostgreSQL advisory lock).

    Without it, workers starting together on an empty database race on CREATE TYPE / CREATE TABLE
    and all but one crash at start-up.
    """
    if IS_SQLITE:
        yield
        return
    with engine.connect() as conn:
        conn.execute(text("SELECT pg_advisory_lock(727001)"))
        try:
            yield
        finally:
            conn.execute(text("SELECT pg_advisory_unlock(727001)"))
            conn.commit()


def init_db() -> None:
    """Prepare legacy ledgers, then create all tables registered on SQLModel metadata."""
    # Do this before create_all: otherwise a newly renamed model table could be
    # created beside an older published table and split the DP budget ledger.
    from .migrations import prepare_legacy_tables

    prepare_legacy_tables(engine)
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
