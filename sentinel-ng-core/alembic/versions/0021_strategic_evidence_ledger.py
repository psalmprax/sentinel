"""Create an immutable tenant-scoped strategic detector evidence ledger.

Revision ID: 0021_strategic_evidence_ledger
Revises: 0020_strategic_graph_lookup_indexes
Create Date: 2026-12-06
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


revision: str = "0021_strategic_evidence_ledger"
down_revision: Union[str, None] = "0020_strategic_graph_lookup_indexes"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "strategic_evidence_record",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assessment_id", sa.Integer(), nullable=False),
        sa.Column("transaction_id", sqlmodel.sql.sqltypes.AutoString(length=128), nullable=False),
        sa.Column("reason_index", sa.Integer(), nullable=False),
        sa.Column("reason_code", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column("points", sa.Float(), nullable=False, server_default="0"),
        sa.Column("detector_version", sqlmodel.sql.sqltypes.AutoString(length=64),
                  nullable=False, server_default="unknown"),
        sa.Column("evidence_json", sqlmodel.sql.sqltypes.AutoString(), nullable=False,
                  server_default="{}"),
        sa.Column("recorded_at", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
        sa.Column("tenant_id", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=True),
        sa.ForeignKeyConstraint(["assessment_id"], ["riskassessment.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("assessment_id", "reason_index",
                            name="uq_strategic_evidence_assessment_reason"),
    )
    op.create_index("ix_strategic_evidence_record_assessment_id",
                    "strategic_evidence_record", ["assessment_id"])
    op.create_index("ix_strategic_evidence_record_transaction_id",
                    "strategic_evidence_record", ["transaction_id"])
    op.create_index("ix_strategic_evidence_record_reason_code",
                    "strategic_evidence_record", ["reason_code"])
    op.create_index("ix_strategic_evidence_record_tenant_id",
                    "strategic_evidence_record", ["tenant_id"])

    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute("""
            CREATE TRIGGER trg_strategic_evidence_no_update
            BEFORE UPDATE ON strategic_evidence_record
            BEGIN
                SELECT RAISE(ABORT, 'strategic evidence is append-only');
            END
        """)
        op.execute("""
            CREATE TRIGGER trg_strategic_evidence_no_delete
            BEFORE DELETE ON strategic_evidence_record
            BEGIN
                SELECT RAISE(ABORT, 'strategic evidence is append-only');
            END
        """)
    elif dialect == "postgresql":
        op.execute("""
            CREATE OR REPLACE FUNCTION sentinel_reject_strategic_evidence_mutation()
            RETURNS trigger AS $$
            BEGIN
                RAISE EXCEPTION 'strategic evidence is append-only';
            END;
            $$ LANGUAGE plpgsql
        """)
        op.execute("""
            CREATE TRIGGER trg_strategic_evidence_immutable
            BEFORE UPDATE OR DELETE ON strategic_evidence_record
            FOR EACH ROW EXECUTE FUNCTION sentinel_reject_strategic_evidence_mutation()
        """)


def downgrade() -> None:
    dialect = op.get_bind().dialect.name
    if dialect == "sqlite":
        op.execute("DROP TRIGGER IF EXISTS trg_strategic_evidence_no_update")
        op.execute("DROP TRIGGER IF EXISTS trg_strategic_evidence_no_delete")
    elif dialect == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_strategic_evidence_immutable ON strategic_evidence_record")
        op.execute("DROP FUNCTION IF EXISTS sentinel_reject_strategic_evidence_mutation()")
    op.drop_index("ix_strategic_evidence_record_tenant_id", table_name="strategic_evidence_record")
    op.drop_index("ix_strategic_evidence_record_reason_code", table_name="strategic_evidence_record")
    op.drop_index("ix_strategic_evidence_record_transaction_id", table_name="strategic_evidence_record")
    op.drop_index("ix_strategic_evidence_record_assessment_id", table_name="strategic_evidence_record")
    op.drop_table("strategic_evidence_record")
