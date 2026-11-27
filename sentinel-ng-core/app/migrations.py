"""Idempotent, additive schema migrations.

``SQLModel.metadata.create_all`` creates missing tables but never alters
existing ones, so columns added after a deployment are applied here. Each
migration only adds nullable columns, so re-running is always safe.
"""
import logging

from sqlalchemy import inspect
from sqlmodel import SQLModel, text

from .database import engine

logger = logging.getLogger("sentinel.migrations")

# (table, column, SQL type)
# Columns renamed between versions (table, old, new): renamed in place so the data is kept.
RENAMED_COLUMNS = [
    ("onboardingrecord", "bvn_hash", "identity_hash"),       # 2.7.4: any national identity, not only BVNs
]

ADDITIVE_COLUMNS = [
    ("transaction", "wire_message_type", "VARCHAR(24)"),     # 2.9.0: cross-border wires
    ("transaction", "uetr", "VARCHAR(36)"),
    ("transaction", "intermediary_bics", "VARCHAR(200)"),
    ("transaction", "correspondent_bic", "VARCHAR(11)"),
    ("modelversion", "signature", "VARCHAR(64)"),
    ("onboardingrecord", "id_type", "VARCHAR(32) NOT NULL DEFAULT 'NG_BVN'"),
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
    # Channel signals (crypto/VASP, POS merchant data, onboarding video liveness)
    ("transaction", "crypto_asset", "VARCHAR(16)"),
    ("transaction", "vasp_name", "VARCHAR(128)"),
    ("transaction", "vasp_jurisdiction", "VARCHAR(8)"),
    ("transaction", "mcc", "VARCHAR(8)"),
    ("transaction", "terminal_tenure_days", "INTEGER"),
    ("transaction", "video_facial_jitter", "FLOAT"),
    ("transaction", "video_texture_entropy", "FLOAT"),
    ("transaction", "video_blink_rate_bpm", "FLOAT"),
    ("transaction", "video_audio_sync_diff_ms", "FLOAT"),
    ("voiceenrollment", "tenant_id", "VARCHAR(64)"),
    ("oauth_access_token", "refresh_expires_at", "VARCHAR(40)"),
    # 2.7: reporting-currency amounts, party names for sanctions screening, scam signals
    ("transaction", "base_amount", "FLOAT"),
    ("transaction", "base_currency", "VARCHAR(5)"),
    ("transaction", "fx_rate", "FLOAT"),
    ("transaction", "sender_name", "VARCHAR(200)"),
    ("transaction", "receiver_name", "VARCHAR(200)"),
    ("transaction", "sender_country", "VARCHAR(2)"),
    ("transaction", "receiver_country", "VARCHAR(2)"),
    ("transaction", "payee_name_verdict", "VARCHAR(16)"),
    ("transaction", "sender_balance", "FLOAT"),
    # 2.7.2: counterparty banks for regulatory filings
    ("transaction", "sender_bank_code", "VARCHAR(35)"),
    ("transaction", "sender_bank_name", "VARCHAR(140)"),
    ("transaction", "receiver_bank_code", "VARCHAR(35)"),
    ("transaction", "receiver_bank_name", "VARCHAR(140)"),
    ("model_record", "deployed_at", "VARCHAR(40)"),
    ("model_record", "deployed_by", "VARCHAR(128)"),
    ("webhook_delivery", "next_attempt_at", "VARCHAR(40)"),
    ("transaction", "initiation", "VARCHAR(20)"),
    ("transaction", "sender_phone", "VARCHAR(20)"),
    ("transaction", "payee_check_code", "VARCHAR(8)"),
    ("transaction", "payee_account_type", "VARCHAR(10)"),
    ("transaction", "payee_risk_score", "FLOAT"),
    ("transaction", "scored_at", "VARCHAR(40)"),
    ("riskassessment", "warning_variant", "VARCHAR(64)"),
    ("riskassessment", "latency_ms", "FLOAT"),
    ("fraud_case", "outcome", "VARCHAR(20)"),
    # Tenant scoping for the platform tables merged from stage
    ("entity_link", "tenant_id", "VARCHAR(64)"),
    ("behavior_profile", "tenant_id", "VARCHAR(64)"),
    ("graph_edge", "tenant_id", "VARCHAR(64)"),
    ("bulk_job", "tenant_id", "VARCHAR(64)"),
    ("geotransaction", "tenant_id", "VARCHAR(64)"),
    ("deviceterritoryprofile", "tenant_id", "VARCHAR(64)"),
    ("payment_hold", "tenant_id", "VARCHAR(64)"),
]

# (index name, table, column) - created if missing; speeds up velocity and search.
INDEXES = [
    ("ix_onboardingrecord_identity_hash", "onboardingrecord", "identity_hash"),
    ("ix_riskassessment_transaction_id", "riskassessment", "transaction_id"),
    ("ix_riskassessment_created_at", "riskassessment", "created_at"),
    ("ix_listentry_value", "listentry", "value"),
    ("ix_transaction_tenant_id", "transaction", "tenant_id"),
    ("ix_riskassessment_tenant_id", "riskassessment", "tenant_id"),
    ("ix_transaction_receiver_scored", "transaction", "receiver_id, scored_at"),
    ("ix_transaction_sender_scored", "transaction", "sender_id, scored_at"),
    ("ix_transaction_pair_scored", "transaction", "sender_id, receiver_id, scored_at"),
]

# Run once, when the column is first added: existing rows take their assessment's time.
BACKFILLS = {
    ("transaction", "scored_at"): 'UPDATE "transaction" SET scored_at = (SELECT MIN(r.created_at) FROM riskassessment r '
                                  'WHERE r.transaction_id = "transaction".transaction_id) WHERE scored_at IS NULL',
}


def run_migrations() -> None:
    """Add any missing columns listed in ``ADDITIVE_COLUMNS``."""
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())

    with engine.begin() as conn:
        for table, old, new in RENAMED_COLUMNS:
            if table not in existing_tables:
                continue
            columns = {c["name"] for c in inspector.get_columns(table)}
            if old in columns and new not in columns:
                try:
                    conn.execute(text(f'ALTER TABLE "{table}" RENAME COLUMN {old} TO {new}'))
                    logger.info("Migration: renamed %s.%s to %s", table, old, new)
                except Exception as exc:  # pragma: no cover - dialect specific
                    logger.warning("Rename of %s.%s skipped: %s", table, old, exc)
    inspector = inspect(engine)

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
                if (table, column) in BACKFILLS:
                    conn.execute(text(BACKFILLS[(table, column)]))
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

    audit_schema_drift()


def audit_schema_drift() -> None:
    """
    Compare SQLModel table definitions with the live database and warn about
    any model column that does not exist in the actual table. Drift usually
    means a model change shipped without a migration entry.
    """
    inspector = inspect(engine)
    for table_name, table in SQLModel.metadata.tables.items():
        if not inspector.has_table(table_name):
            logger.warning("[DRIFT] Model table '%s' does not exist in the database yet", table_name)
            continue
        db_columns = {col["name"] for col in inspector.get_columns(table_name)}
        missing = [col.name for col in table.columns if col.name not in db_columns]
        if missing:
            logger.warning(
                "[DRIFT] Table '%s' is missing columns defined on the model: %s "
                "(add an Alembic revision, or an ADDITIVE_COLUMNS entry for legacy databases)",
                table_name,
                ", ".join(sorted(missing)),
            )


if __name__ == "__main__":
    run_migrations()
