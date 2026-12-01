"""v2.10.0: access checks keep their decision, score and reasons (for the console's sign-in risk view)

Revision ID: 0015_v2100
Revises: 0014_v2100
Create Date: 2026-12-01 21:19:15.552522
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


revision: str = '0015_v2100'
down_revision: Union[str, None] = '0014_v2100'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('access_event', schema=None) as batch_op:
        batch_op.add_column(sa.Column('action', sqlmodel.sql.sqltypes.AutoString(length=32), nullable=True))
        batch_op.add_column(sa.Column('decision', sqlmodel.sql.sqltypes.AutoString(length=16), nullable=True))
        batch_op.add_column(sa.Column('risk_score', sa.Float(), nullable=True))
        batch_op.add_column(sa.Column('flags', sqlmodel.sql.sqltypes.AutoString(length=512), nullable=True))
        batch_op.create_index(batch_op.f('ix_access_event_decision'), ['decision'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('access_event', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_access_event_decision'))
        batch_op.drop_column('flags')
        batch_op.drop_column('risk_score')
        batch_op.drop_column('decision')
        batch_op.drop_column('action')

