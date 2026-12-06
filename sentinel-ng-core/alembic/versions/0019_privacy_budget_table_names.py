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


def _ensure_indexes(table_name, pairs):
    bind = op.get_bind()
    indexes = _index_names(bind, table_name)
    for old_name, new_name, columns in pairs:
        if old_name in indexes and new_name not in indexes:
            op.drop_index(old_name, table_name=table_name)
            indexes.remove(old_name)
        if new_name not in indexes:
            op.create_index(new_name, table_name, columns)
            indexes.add(new_name)


def _restore_indexes(table_name, pairs):
    bind = op.get_bind()
    indexes = _index_names(bind, table_name)
    for old_name, new_name, columns in pairs:
        if new_name in indexes:
            op.drop_index(new_name, table_name=table_name)
            indexes.remove(new_name)
        if old_name not in indexes:
            op.create_index(old_name, table_name, columns)
            indexes.add(old_name)


def _merge_dual_tables(old_name, new_name, kind):
    """Merge a legacy+corrected dual-table state left by an earlier auto-schema boot."""
    bind = op.get_bind()
    old_table = sa.Table(old_name, sa.MetaData(), autoload_with=bind)
    new_table = sa.Table(new_name, sa.MetaData(), autoload_with=bind)
    keys = ("tenant_id", "period") if kind == "account" else ("tenant_id", "release_id")
    for old_row in bind.execute(sa.select(old_table)).mappings():
        where = [new_table.c[key] == old_row[key] for key in keys]
        new_row = bind.execute(sa.select(new_table).where(*where)).mappings().first()
        if new_row is None:
            values = {
                column.name: old_row[column.name]
                for column in new_table.columns
                if column.name != "id" and column.name in old_row
            }
            bind.execute(sa.insert(new_table).values(**values))
        elif kind == "account":
            bind.execute(sa.update(new_table).where(*where).values(
                epsilon_spent=(float(new_row["epsilon_spent"] or 0.0)
                               + float(old_row["epsilon_spent"] or 0.0)),
                max_epsilon=min(float(new_row["max_epsilon"]), float(old_row["max_epsilon"])),
                updated_at=max(str(new_row["updated_at"] or ""), str(old_row["updated_at"] or "")),
            ))
        else:
            if (abs(float(new_row["epsilon"]) - float(old_row["epsilon"])) > 1e-12
                    or new_row["result_json"] != old_row["result_json"]):
                raise RuntimeError(
                    f"Conflicting DP release ledger rows for {old_row['tenant_id']}/"
                    f"{old_row['release_id']}; reconcile before migration"
                )
    op.drop_table(old_name)


def upgrade() -> None:
    bind = op.get_bind()
    for old_name, new_name, indexes in TABLES:
        tables = _table_names(bind)
        if old_name in tables and new_name not in tables:
            op.rename_table(old_name, new_name)
        elif old_name in tables and new_name in tables:
            kind = "account" if old_name == "privacybudgetaccount" else "release"
            _merge_dual_tables(old_name, new_name, kind)
        elif new_name not in tables:
            raise RuntimeError(f"Neither legacy nor corrected table exists: {old_name}, {new_name}")
        _ensure_indexes(new_name, indexes)


def downgrade() -> None:
    bind = op.get_bind()
    for old_name, new_name, indexes in reversed(TABLES):
        tables = _table_names(bind)
        if new_name in tables and old_name not in tables:
            _restore_indexes(new_name, indexes)
            op.rename_table(new_name, old_name)
        elif new_name in tables and old_name in tables:
            raise RuntimeError(
                f"Both corrected and legacy tables exist: {new_name}, {old_name}; reconcile data before downgrade"
            )
