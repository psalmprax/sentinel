"""Idempotent, additive schema migrations.

``SQLModel.metadata.create_all`` creates missing tables but never alters
existing ones, so columns added after a deployment are applied here. Each
migration only adds nullable columns, so re-running is always safe.
"""
import logging

from sqlalchemy import MetaData, Table, insert, inspect, select, update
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

# Published 0017 used these legacy names, while SQLModel metadata uses the
# underscore-separated names. In auto-schema mode init_db() runs create_all first,
# so a pre-create repair is required to avoid creating a second empty ledger.
PRIVACY_TABLE_RENAMES = (
    {
        "old": "privacybudgetaccount",
        "new": "privacy_budget_account",
        "kind": "account",
        "indexes": (
            ("ix_privacybudgetaccount_tenant_id", "ix_privacy_budget_account_tenant_id", "tenant_id"),
            ("ix_privacybudgetaccount_period", "ix_privacy_budget_account_period", "period"),
        ),
    },
    {
        "old": "privacybudgetrelease",
        "new": "privacy_budget_release",
        "kind": "release",
        "indexes": (
            ("ix_privacybudgetrelease_tenant_id", "ix_privacy_budget_release_tenant_id", "tenant_id"),
            ("ix_privacybudgetrelease_release_id", "ix_privacy_budget_release_release_id", "release_id"),
            ("ix_privacybudgetrelease_period", "ix_privacy_budget_release_period", "period"),
        ),
    },
)


def prepare_legacy_tables(bind=None) -> None:
    """Converge legacy DP tables before SQLModel create_all (auto schema mode).

    If only the legacy table exists, rename it in place. If both names already
    exist from an earlier auto-schema startup, merge the ledgers and remove the
    legacy table. Spend is summed on colliding account-period rows so migration
    can never accidentally restore already-consumed privacy budget.
    """
    bind = bind or engine
    with bind.begin() as conn:
        inspector = inspect(conn)
        tables = set(inspector.get_table_names())
        for spec in PRIVACY_TABLE_RENAMES:
            old_name, new_name = spec["old"], spec["new"]
            if old_name not in tables:
                continue
            if new_name not in tables:
                conn.execute(text(f'ALTER TABLE "{old_name}" RENAME TO "{new_name}"'))
                tables.remove(old_name)
                tables.add(new_name)
            else:
                old_table = Table(old_name, MetaData(), autoload_with=conn)
                new_table = Table(new_name, MetaData(), autoload_with=conn)
                key_names = (("tenant_id", "period") if spec["kind"] == "account"
                             else ("tenant_id", "release_id"))
                old_rows = conn.execute(select(old_table)).mappings().all()
                for old_row in old_rows:
                    conditions = [new_table.c[name] == old_row[name] for name in key_names]
                    new_row = conn.execute(select(new_table).where(*conditions)).mappings().first()
                    if new_row is None:
                        values = {
                            column.name: old_row[column.name]
                            for column in new_table.columns
                            if column.name != "id" and column.name in old_row
                        }
                        conn.execute(insert(new_table).values(**values))
                    elif spec["kind"] == "account":
                        # Conservatively combine spend from both ledgers; never reset
                        # a bank's monthly DP consumption during a rolling upgrade.
                        conn.execute(
                            update(new_table).where(*conditions).values(
                                epsilon_spent=(float(new_row["epsilon_spent"] or 0.0)
                                               + float(old_row["epsilon_spent"] or 0.0)),
                                max_epsilon=min(float(new_row["max_epsilon"]),
                                                float(old_row["max_epsilon"])),
                                updated_at=max(str(new_row["updated_at"] or ""),
                                               str(old_row["updated_at"] or "")),
                            )
                        )
                    else:
                        if (abs(float(new_row["epsilon"]) - float(old_row["epsilon"])) > 1e-12
                                or new_row["result_json"] != old_row["result_json"]):
                            raise RuntimeError(
                                f"Conflicting DP release ledger rows for {old_row['tenant_id']}/"
                                f"{old_row['release_id']}; reconcile before schema migration"
                            )
                conn.execute(text(f'DROP TABLE "{old_name}"'))
                tables.remove(old_name)

            # Renaming a table preserves its old index names. Rebuild them using
            # the SQLModel metadata naming convention expected by Alembic check.
            existing_indexes = {item["name"] for item in inspect(conn).get_indexes(new_name)}
            for old_index, new_index, column in spec["indexes"]:
                if old_index in existing_indexes:
                    conn.execute(text(f'DROP INDEX IF EXISTS "{old_index}"'))
                conn.execute(text(
                    f'CREATE INDEX IF NOT EXISTS "{new_index}" ON "{new_name}" ("{column}")'
                ))


# Run once, when the column is first added: existing rows take their assessment's time.
BACKFILLS = {
    ("transaction", "scored_at"): 'UPDATE "transaction" SET scored_at = (SELECT MIN(r.created_at) FROM riskassessment r '
                                  'WHERE r.transaction_id = "transaction".transaction_id) WHERE scored_at IS NULL',
}


def run_migrations() -> None:
    """Add any missing columns listed in ``ADDITIVE_COLUMNS``."""
    prepare_legacy_tables(engine)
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

    # Match the functional tenant+transaction uniqueness and lookup indexes
    # declared by GraphEdge metadata, including databases managed in "auto" mode.
    _ensure_graph_indexes()
    from .strategic_intelligence import install_strategic_evidence_guard
    install_strategic_evidence_guard(engine)
    audit_schema_drift()



def _ensure_graph_indexes() -> None:
    inspector = inspect(engine)
    if not inspector.has_table("graph_edge"):
        return
    indexes = {item["name"]: item for item in inspector.get_indexes("graph_edge")}
    transaction_index = indexes.get("ix_graph_edge_transaction_id")
    with engine.begin() as conn:
        if transaction_index and transaction_index.get("unique"):
            conn.execute(text('DROP INDEX IF EXISTS "ix_graph_edge_transaction_id"'))
            transaction_index = None
        if transaction_index is None:
            conn.execute(text(
                'CREATE INDEX IF NOT EXISTS "ix_graph_edge_transaction_id" '
                'ON "graph_edge" ("transaction_id")'
            ))
        conn.execute(text(
            'CREATE UNIQUE INDEX IF NOT EXISTS "uq_graph_edge_tenant_transaction" '
            'ON "graph_edge" (COALESCE("tenant_id", \'\'), "transaction_id")'
        ))
        conn.execute(text(
            'CREATE INDEX IF NOT EXISTS "ix_graph_edge_tenant_receiver_created" '
            'ON "graph_edge" ("tenant_id", "receiver", "created_at")'
        ))
        conn.execute(text(
            'CREATE INDEX IF NOT EXISTS "ix_graph_edge_tenant_sender_created" '
            'ON "graph_edge" ("tenant_id", "sender", "created_at")'
        ))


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
