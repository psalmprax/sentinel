"""Index tenant-scoped sender and receiver graph neighbourhood lookups.

Revision ID: 0020_strategic_graph_lookup_indexes
Revises: 0019_privacy_budget_table_names
Create Date: 2026-12-06
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0020_strategic_graph_lookup_indexes"
down_revision: Union[str, None] = "0019_privacy_budget_table_names"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


INDEXES = (
    ("ix_graph_edge_tenant_receiver_created", ["tenant_id", "receiver", "created_at"]),
    ("ix_graph_edge_tenant_sender_created", ["tenant_id", "sender", "created_at"]),
)


def _existing_indexes():
    return {item["name"] for item in sa.inspect(op.get_bind()).get_indexes("graph_edge")}


def upgrade() -> None:
    existing = _existing_indexes()
    for name, columns in INDEXES:
        if name not in existing:
            op.create_index(name, "graph_edge", columns)
            existing.add(name)


def downgrade() -> None:
    existing = _existing_indexes()
    for name, _ in reversed(INDEXES):
        if name in existing:
            op.drop_index(name, table_name="graph_edge")
