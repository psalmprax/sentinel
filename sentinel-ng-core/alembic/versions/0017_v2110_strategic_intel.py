"""v2.11.0 strategic fraud intelligence and consortium DP budgets

Revision ID: 0017_v2110_strategic_intel
Revises: 0016_v2100
Create Date: 2026-12-06
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


revision: str = "0017_v2110_strategic_intel"
down_revision: Union[str, None] = "0016_v2100"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "privacy_budget_account",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column("period", sqlmodel.sql.sqltypes.AutoString(length=7), nullable=False),
        sa.Column("epsilon_spent", sa.Float(), nullable=False, server_default="0"),
        sa.Column("max_epsilon", sa.Float(), nullable=False, server_default="2"),
        sa.Column("updated_at", sqlmodel.sql.sqltypes.AutoString(), nullable=False, server_default=""),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "period", name="uq_privacy_budget_tenant_period"),
    )
    op.create_index("ix_privacy_budget_account_tenant_id", "privacy_budget_account", ["tenant_id"])
    op.create_index("ix_privacy_budget_account_period", "privacy_budget_account", ["period"])

    op.create_table(
        "privacy_budget_release",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column("release_id", sqlmodel.sql.sqltypes.AutoString(length=128), nullable=False),
        sa.Column("period", sqlmodel.sql.sqltypes.AutoString(length=7), nullable=False),
        sa.Column("epsilon", sa.Float(), nullable=False),
        sa.Column("result_json", sqlmodel.sql.sqltypes.AutoString(), nullable=False, server_default="{}"),
        sa.Column("created_at", sqlmodel.sql.sqltypes.AutoString(), nullable=False, server_default=""),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "release_id", name="uq_privacy_release_tenant_id"),
    )
    op.create_index("ix_privacy_budget_release_tenant_id", "privacy_budget_release", ["tenant_id"])
    op.create_index("ix_privacy_budget_release_release_id", "privacy_budget_release", ["release_id"])
    op.create_index("ix_privacy_budget_release_period", "privacy_budget_release", ["period"])

    op.create_table(
        "consortiumaggregate",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("reporter", sqlmodel.sql.sqltypes.AutoString(length=32), nullable=False),
        sa.Column("release_id", sqlmodel.sql.sqltypes.AutoString(length=128), nullable=False),
        sa.Column("metric", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column("value", sa.Float(), nullable=False),
        sa.Column("epsilon", sa.Float(), nullable=False),
        sa.Column("received_at", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("reporter", "release_id", "metric", name="uq_consortium_aggregate_release"),
    )
    op.create_index("ix_consortiumaggregate_reporter", "consortiumaggregate", ["reporter"])
    op.create_index("ix_consortiumaggregate_release_id", "consortiumaggregate", ["release_id"])
    op.create_index("ix_consortiumaggregate_metric", "consortiumaggregate", ["metric"])

    # A payment ID is bank-scoped in the core schema. The old global unique index
    # incorrectly prevented two banks from persisting the same local transaction ID.
    op.drop_index("ix_graph_edge_transaction_id", table_name="graph_edge")
    op.create_index("ix_graph_edge_transaction_id", "graph_edge", ["transaction_id"], unique=False)
    op.create_index("uq_graph_edge_tenant_transaction", "graph_edge",
                    [sa.text("coalesce(tenant_id, '')"), "transaction_id"], unique=True)
    op.create_index("ix_graph_edge_tenant_receiver_created", "graph_edge",
                    ["tenant_id", "receiver", "created_at"])
    op.create_index("ix_graph_edge_tenant_sender_created", "graph_edge",
                    ["tenant_id", "sender", "created_at"])


def downgrade() -> None:
    op.drop_index("ix_graph_edge_tenant_receiver_created", table_name="graph_edge")
    op.drop_index("ix_graph_edge_tenant_sender_created", table_name="graph_edge")
    op.drop_index("uq_graph_edge_tenant_transaction", table_name="graph_edge")
    op.drop_index("ix_graph_edge_transaction_id", table_name="graph_edge")
    op.create_index("ix_graph_edge_transaction_id", "graph_edge", ["transaction_id"], unique=True)
    op.drop_table("consortiumaggregate")
    op.drop_table("privacy_budget_release")
    op.drop_table("privacy_budget_account")
