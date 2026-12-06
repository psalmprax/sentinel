"""Repair legacy names created by the original 0017 migration.

Revision ID: 0019_privacy_budget_table_names
Revises: 0018_strategic_federation_replay
Create Date: 2026-12-06

Migration 0017 was already published on stage with SQLModel-incompatible table names.
Do not rewrite that historical migration: rename its tables and indexes forward so
both databases that have already applied 0017 and fresh installs reach the same schema.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0019_privacy_budget_table_names"
down_revision: Union[str, None] = "0018_strategic_federation_replay"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


TABLES = (
    (
        "privacybudgetaccount",
        "privacy_budget_account",
        (
            ("ix_privacybudgetaccount_tenant_id", "ix_privacy_budget_account_tenant_id", ["tenant_id"]),
            ("ix_privacybudgetaccount_period", "ix_privacy_budget_account_period", ["period"]),
        ),
    ),
    (
        "privacybudgetrelease",
        "privacy_budget_release",
        (
            ("ix_privacybudgetrelease_tenant_id", "ix_privacy_budget_release_tenant_id", ["tenant_id"]),
            ("ix_privacybudgetrelease_release_id", "ix_privacy_budget_release_release_id", ["release_id"]),
            ("ix_privacybudgetrelease_period", "ix_privacy_budget_release_period", ["period"]),
        ),
    ),
)


def _table_names(bind):
    return set(sa.inspect(bind).get_table_names())


def _index_names(bind, table_name):
    return {item["name"] for item in sa.inspect(bind).get_indexes(table_name)}


def _rename_indexes(table_name, pairs, reverse=False):
    bind = op.get_bind()
    for old_name, new_name, columns in pairs:
        source, target = (new_name, old_name) if reverse else (old_name, new_name)
        indexes = _index_names(bind, table_name)
        if source in indexes and target not in indexes:
            op.drop_index(source, table_name=table_name)
            op.create_index(target, table_name, columns)


def upgrade() -> None:
    bind = op.get_bind()
    for old_name, new_name, indexes in TABLES:
        tables = _table_names(bind)
        if old_name in tables and new_name not in tables:
            op.rename_table(old_name, new_name)
        elif old_name in tables and new_name in tables:
            raise RuntimeError(
                f"Both legacy and corrected tables exist: {old_name}, {new_name}; reconcile data before migration"
            )
        elif new_name not in tables:
            raise RuntimeError(f"Neither legacy nor corrected table exists: {old_name}, {new_name}")
        _rename_indexes(new_name, indexes)


def downgrade() -> None:
    bind = op.get_bind()
    for old_name, new_name, indexes in reversed(TABLES):
        tables = _table_names(bind)
        if new_name in tables and old_name not in tables:
            _rename_indexes(new_name, indexes, reverse=True)
            op.rename_table(new_name, old_name)
        elif new_name in tables and old_name in tables:
            raise RuntimeError(
                f"Both corrected and legacy tables exist: {new_name}, {old_name}; reconcile data before downgrade"
            )
