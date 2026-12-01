"""v2.10.0: insider cases restricted to admins; onboarding keeps the previous-key identity hash during a rotation

Revision ID: 0016_v2100
Revises: 0015_v2100
Create Date: 2026-12-01 23:30:01.937620
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


revision: str = '0016_v2100'
down_revision: Union[str, None] = '0015_v2100'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    with op.batch_alter_table('fraud_case', schema=None) as batch_op:
        batch_op.add_column(sa.Column('restricted', sa.Boolean(), server_default='0', nullable=False))
    # Insider cases opened before the flag existed
    op.execute(sa.text("UPDATE fraud_case SET restricted = :yes WHERE title LIKE 'Insider risk: staff %'")
               .bindparams(sa.bindparam("yes", True, type_=sa.Boolean())))

    with op.batch_alter_table('onboardingrecord', schema=None) as batch_op:
        batch_op.add_column(sa.Column('identity_hash_previous', sqlmodel.sql.sqltypes.AutoString(length=64), nullable=True))
        batch_op.create_index(batch_op.f('ix_onboardingrecord_identity_hash_previous'), ['identity_hash_previous'], unique=False)



def downgrade() -> None:
    with op.batch_alter_table('onboardingrecord', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_onboardingrecord_identity_hash_previous'))
        batch_op.drop_column('identity_hash_previous')

    with op.batch_alter_table('fraud_case', schema=None) as batch_op:
        batch_op.drop_column('restricted')

