"""Strategic discovery, privacy releases and peer aggregate intelligence.

Revision ID: 0017_strategic_intel
Revises: 0016_v2100
Create Date: 2026-12-06
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0017_strategic_intel"
down_revision: Union[str, None] = "0016_v2100"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Bounded time-window device and graph lookups must not scan the full transaction/edge tables.
    op.create_index("ix_transaction_sender_tenant_scored", "transaction", ["tenant_id", "sender_id", "scored_at"], unique=False)
    op.create_index("ix_transaction_device_scored", "transaction", ["tenant_id", "device_fingerprint", "scored_at"], unique=False)
    op.create_index("ix_transaction_imei_scored", "transaction", ["tenant_id", "hardware_imei", "scored_at"], unique=False)
    op.create_index("ix_sessionsignal_tenant_device_created", "sessionsignal",
                    ["tenant_id", "device_id", "created_at"], unique=False)
    op.create_index("ix_sessionsignal_tenant_account_created", "sessionsignal",
                    ["tenant_id", "account_id", "created_at"], unique=False)
    op.create_index("ix_graph_edge_created_at", "graph_edge", ["created_at"], unique=False)
    op.create_index("ix_graph_edge_tenant_created", "graph_edge", ["tenant_id", "created_at"], unique=False)

    op.create_table(
        "strategic_discovery_pattern",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("pattern_key", sa.String(length=64), nullable=False),
        sa.Column("feature_codes", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("observations", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("distinct_accounts", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("active_days", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("first_seen", sa.String(length=40), nullable=False),
        sa.Column("last_seen", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="OBSERVED"),
        sa.Column("tenant_id", sa.String(length=64), nullable=True),
    )
    op.create_index("ix_strategic_discovery_pattern_pattern_key", "strategic_discovery_pattern",
                    ["pattern_key"], unique=False)
    op.create_index("ix_strategic_discovery_pattern_status", "strategic_discovery_pattern",
                    ["status"], unique=False)
    op.create_index("ix_strategic_discovery_pattern_tenant_id", "strategic_discovery_pattern",
                    ["tenant_id"], unique=False)
    op.create_index("uq_strategic_pattern_tenant_key", "strategic_discovery_pattern",
                    [sa.text("coalesce(tenant_id, '')"), "pattern_key"], unique=True)

    op.create_table(
        "strategic_discovery_evidence",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("pattern_key", sa.String(length=64), nullable=False),
        sa.Column("account_token", sa.String(length=64), nullable=False),
        sa.Column("observed_at", sa.String(length=40), nullable=False),
        sa.Column("observed_day", sa.String(length=10), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=True),
    )
    op.create_index("ix_strategic_discovery_evidence_pattern_key", "strategic_discovery_evidence",
                    ["pattern_key"], unique=False)
    op.create_index("ix_strategic_discovery_evidence_tenant_id", "strategic_discovery_evidence",
                    ["tenant_id"], unique=False)
    op.create_index("ix_strategic_discovery_evidence_observed_at", "strategic_discovery_evidence",
                    ["observed_at"], unique=False)
    op.create_index("ix_strategic_discovery_evidence_observed_day", "strategic_discovery_evidence",
                    ["observed_day"], unique=False)
    op.create_index("ix_strategic_evidence_pattern_seen", "strategic_discovery_evidence",
                    ["pattern_key", "observed_at"], unique=False)
    op.create_index("uq_strategic_evidence_tenant_pattern_account_day", "strategic_discovery_evidence",
                    [sa.text("coalesce(tenant_id, '')"), "pattern_key", "account_token", "observed_day"], unique=True)

    op.create_table(
        "strategic_privacy_release",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("release_key", sa.String(length=64), nullable=False),
        sa.Column("generated_at", sa.String(length=40), nullable=False),
        sa.Column("epsilon", sa.Float(), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("signature", sa.String(length=80), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=True),
    )
    op.create_index("ix_strategic_privacy_release_release_key", "strategic_privacy_release",
                    ["release_key"], unique=False)
    op.create_index("ix_strategic_privacy_release_tenant_id", "strategic_privacy_release",
                    ["tenant_id"], unique=False)
    op.create_index("uq_strategic_release_tenant_day", "strategic_privacy_release",
                    [sa.text("coalesce(tenant_id, '')"), "release_key"], unique=True)

    op.create_table(
        "strategic_peer_pattern_release",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("member_id", sa.String(length=64), nullable=False),
        sa.Column("release_id", sa.String(length=64), nullable=False),
        sa.Column("generated_at", sa.String(length=40), nullable=False),
        sa.Column("expires_at", sa.String(length=40), nullable=False),
        sa.Column("payload", sa.Text(), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=True),
    )
    op.create_index("ix_strategic_peer_pattern_release_member_id", "strategic_peer_pattern_release",
                    ["member_id"], unique=False)
    op.create_index("ix_strategic_peer_pattern_release_expires_at", "strategic_peer_pattern_release",
                    ["expires_at"], unique=False)
    op.create_index("ix_strategic_peer_pattern_release_tenant_id", "strategic_peer_pattern_release",
                    ["tenant_id"], unique=False)
    op.create_index("uq_strategic_peer_release", "strategic_peer_pattern_release",
                    [sa.text("coalesce(tenant_id, '')"), "member_id", "release_id"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_graph_edge_tenant_created", table_name="graph_edge")
    op.drop_index("ix_graph_edge_created_at", table_name="graph_edge")
    op.drop_index("ix_transaction_imei_scored", table_name="transaction")
    op.drop_index("ix_transaction_device_scored", table_name="transaction")
    op.drop_index("ix_sessionsignal_tenant_account_created", table_name="sessionsignal")
    op.drop_index("ix_sessionsignal_tenant_device_created", table_name="sessionsignal")
    op.drop_index("ix_transaction_sender_tenant_scored", table_name="transaction")

    op.drop_index("uq_strategic_peer_release", table_name="strategic_peer_pattern_release")
    op.drop_index("ix_strategic_peer_pattern_release_tenant_id", table_name="strategic_peer_pattern_release")
    op.drop_index("ix_strategic_peer_pattern_release_expires_at", table_name="strategic_peer_pattern_release")
    op.drop_index("ix_strategic_peer_pattern_release_member_id", table_name="strategic_peer_pattern_release")
    op.drop_table("strategic_peer_pattern_release")

    op.drop_index("uq_strategic_release_tenant_day", table_name="strategic_privacy_release")
    op.drop_index("ix_strategic_privacy_release_tenant_id", table_name="strategic_privacy_release")
    op.drop_index("ix_strategic_privacy_release_release_key", table_name="strategic_privacy_release")
    op.drop_table("strategic_privacy_release")

    op.drop_index("uq_strategic_evidence_tenant_pattern_account_day", table_name="strategic_discovery_evidence")
    op.drop_index("ix_strategic_evidence_pattern_seen", table_name="strategic_discovery_evidence")
    op.drop_index("ix_strategic_discovery_evidence_observed_day", table_name="strategic_discovery_evidence")
    op.drop_index("ix_strategic_discovery_evidence_observed_at", table_name="strategic_discovery_evidence")
    op.drop_index("ix_strategic_discovery_evidence_tenant_id", table_name="strategic_discovery_evidence")
    op.drop_index("ix_strategic_discovery_evidence_pattern_key", table_name="strategic_discovery_evidence")
    op.drop_table("strategic_discovery_evidence")

    op.drop_index("uq_strategic_pattern_tenant_key", table_name="strategic_discovery_pattern")
    op.drop_index("ix_strategic_discovery_pattern_tenant_id", table_name="strategic_discovery_pattern")
    op.drop_index("ix_strategic_discovery_pattern_status", table_name="strategic_discovery_pattern")
    op.drop_index("ix_strategic_discovery_pattern_pattern_key", table_name="strategic_discovery_pattern")
    op.drop_table("strategic_discovery_pattern")
