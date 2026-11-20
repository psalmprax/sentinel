"""Idempotent, additive schema migrations.

``SQLModel.metadata.create_all`` creates missing tables but never alters
existing ones, so columns added after a deployment are applied here. Each
migration only adds nullable columns, so re-running is always safe.
"""
import logging

from sqlalchemy import inspect
from sqlmodel import text

from .database import engine

logger = logging.getLogger("sentinel.migrations")

# (table, column, SQL type)
ADDITIVE_COLUMNS = [
    ("transaction", "branch_id", "VARCHAR(20)"),
    ("transaction", "branch_city", "VARCHAR(100)"),
    ("riskassessment", "created_at", "VARCHAR(40)"),
]

# (index name, table, column) - created if missing; speeds up velocity and search.
INDEXES = [
    ("ix_transaction_sender_id", "transaction", "sender_id"),
    ("ix_transaction_receiver_id", "transaction", "receiver_id"),
    ("ix_riskassessment_transaction_id", "riskassessment", "transaction_id"),
    ("ix_riskassessment_created_at", "riskassessment", "created_at"),
]


def run_migrations() -> None:
    """Add any missing columns listed in ``ADDITIVE_COLUMNS``."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())

    with engine.begin() as conn:
        for table, column, sql_type in ADDITIVE_COLUMNS:
            if table not in existing_tables:
                continue
            columns = {c["name"] for c in inspector.get_columns(table)}
            if column in columns:
                continue
            try:
                # "transaction" is a reserved word in several dialects, so quote it.
                conn.execute(text(f'ALTER TABLE "{table}" ADD COLUMN {column} {sql_type}'))
                logger.info("Migration: added %s.%s", table, column)
            except Exception as exc:  # pragma: no cover - dialect specific
                logger.warning("Migration for %s.%s skipped: %s", table, column, exc)

    with engine.begin() as conn:
        for name, table, column in INDEXES:
            if table not in existing_tables:
                continue
            try:
                conn.execute(text(f'CREATE INDEX IF NOT EXISTS {name} ON "{table}" ({column})'))
            except Exception as exc:  # pragma: no cover - dialect specific
                logger.warning("Index %s skipped: %s", name, exc)


if __name__ == "__main__":
    run_migrations()
