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
    ("riskassessment", "reasons", "TEXT"),
    ("riskassessment", "ml_score", "FLOAT"),
    ("riskassessment", "shadow_score", "FLOAT"),
    ("riskassessment", "shadow_level", "VARCHAR(16)"),
    ("investigationreport", "assigned_to", "VARCHAR(128)"),
    ("investigationreport", "created_at", "VARCHAR(40)"),
    ("investigationreport", "sla_due_at", "VARCHAR(40)"),
    ("investigationreport", "resolved_at", "VARCHAR(40)"),
    ("investigationreport", "resolved_by", "VARCHAR(128)"),
    ("investigationreport", "resolution_notes", "TEXT"),
    ("audit_log", "prev_hash", "VARCHAR(64)"),
    ("case_attachment", "content_type", "VARCHAR(100)"),
    ("case_attachment", "size_bytes", "INTEGER"),
    ("case_attachment", "sha256", "VARCHAR(64)"),
    ("audit_log", "entry_hash", "VARCHAR(64)"),
    ("transaction", "session_id", "VARCHAR(128)"),
    ("transaction", "direction", "VARCHAR(8) DEFAULT 'outflow'"),
    ("riskassessment", "customer_warning", "VARCHAR(40)"),
    ("riskassessment", "warning_response", "VARCHAR(16)"),
    ("transaction", "tenant_id", "VARCHAR(64)"),
    ("riskassessment", "tenant_id", "VARCHAR(64)"),
    ("investigationreport", "tenant_id", "VARCHAR(64)"),
    ("accountprofile", "tenant_id", "VARCHAR(64)"),
    ("listentry", "tenant_id", "VARCHAR(64)"),
    ("fraudclaim", "tenant_id", "VARCHAR(64)"),
    ("devicebinding", "tenant_id", "VARCHAR(64)"),
    ("paymentpreference", "tenant_id", "VARCHAR(64)"),
    ("sessionsignal", "tenant_id", "VARCHAR(64)"),
    ("investigationreport", "paused_at", "VARCHAR(40)"),
    ("investigationreport", "paused_reason", "VARCHAR(200)"),
    ("investigationreport", "escalated_at", "VARCHAR(40)"),
    ("fraudclaim", "due_at", "VARCHAR(40)"),
    ("paymentpreference", "language", "VARCHAR(16)"),
]

# (index name, table, column) - created if missing; speeds up velocity and search.
INDEXES = [
    ("ix_transaction_sender_id", "transaction", "sender_id"),
    ("ix_transaction_receiver_id", "transaction", "receiver_id"),
    ("ix_riskassessment_transaction_id", "riskassessment", "transaction_id"),
    ("ix_riskassessment_created_at", "riskassessment", "created_at"),
    ("ix_listentry_value", "listentry", "value"),
    ("ix_transaction_tenant_id", "transaction", "tenant_id"),
    ("ix_riskassessment_tenant_id", "riskassessment", "tenant_id"),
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
