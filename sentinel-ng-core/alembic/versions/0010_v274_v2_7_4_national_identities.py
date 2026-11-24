"""v2.7.4 national identities

Revision ID: 0010_v274
Revises: 0009_v273
Create Date: 2026-11-24 02:16:24.454945
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


revision: str = '0010_v274'
down_revision: Union[str, None] = '0009_v273'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # Onboarding records hold any national identity, not only BVNs. Rename (keeping the hashes: BVNs are
    # still hashed the same way, so repeat detection carries on across the upgrade) and record the ID type.
    with op.batch_alter_table('onboardingrecord', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_onboardingrecord_bvn_hash'))
        batch_op.alter_column('bvn_hash', new_column_name='identity_hash',
                              existing_type=sa.String(length=64), existing_nullable=False)
        batch_op.add_column(sa.Column('id_type', sqlmodel.sql.sqltypes.AutoString(length=32), nullable=False,
                                      server_default='NG_BVN'))
    with op.batch_alter_table('onboardingrecord', schema=None) as batch_op:      # after the rename (SQLite batch)
        batch_op.create_index(batch_op.f('ix_onboardingrecord_identity_hash'), ['identity_hash'], unique=False)


def downgrade() -> None:
    with op.batch_alter_table('onboardingrecord', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_onboardingrecord_identity_hash'))
        batch_op.drop_column('id_type')
        batch_op.alter_column('identity_hash', new_column_name='bvn_hash',
                              existing_type=sa.String(length=64), existing_nullable=False)
    with op.batch_alter_table('onboardingrecord', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_onboardingrecord_bvn_hash'), ['bvn_hash'], unique=False)
