"""Persistent replay protection for signed consortium feeds.

Revision ID: 0018_strategic_federation_replay
Revises: 0017_v2110_strategic_intel
Create Date: 2026-12-06
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


revision: str = "0018_strategic_federation_replay"
down_revision: Union[str, None] = "0017_v2110_strategic_intel"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "consortiumfeedreceipt",
        sa.Column("reporter", sqlmodel.sql.sqltypes.AutoString(length=32), nullable=False),
        sa.Column("feed_id", sqlmodel.sql.sqltypes.AutoString(length=128), nullable=False),
        sa.Column("generated_at", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
        sa.Column("body_digest", sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column("received_at", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
        sa.PrimaryKeyConstraint("reporter"),
    )


def downgrade() -> None:
    op.drop_table("consortiumfeedreceipt")
