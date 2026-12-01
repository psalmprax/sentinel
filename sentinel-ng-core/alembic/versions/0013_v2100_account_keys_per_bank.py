"""v2.10.0: account numbers unique per bank, not across banks

Account numbers are unique only within a bank (Nigerian NUBANs, for one), so tables keyed by the account
number alone mixed two banks' customers in a shared deployment. Each gets a surrogate id primary key and a
unique index on (bank, account).

PostgreSQL: changed in place (an identity column fills existing rows). SQLite: each table is rebuilt.

Revision ID: 0013_v2100
Revises: 0012_v290
"""
import sqlalchemy as sa
from alembic import op

revision = "0013_v2100"
down_revision = "0012_v290"
branch_labels = None
depends_on = None

TABLES = ("accountprofile", "paymentpreference", "behavior_profile", "customer_profile")


def _unique(table: str) -> str:
    return f"CREATE UNIQUE INDEX uq_{table}_tenant_account ON {table} (coalesce(tenant_id, ''), account_id)"


def upgrade() -> None:
    bind = op.get_bind()
    for table in TABLES:
        if bind.dialect.name == "postgresql":
            op.add_column(table, sa.Column("id", sa.Integer(), sa.Identity(), nullable=False))
            op.drop_constraint(f"{table}_pkey", table, type_="primary")
            op.create_primary_key(f"{table}_pkey", table, ["id"])
        else:
            columns = [c["name"] for c in sa.inspect(bind).get_columns(table)]
            op.execute(f"ALTER TABLE {table} RENAME TO {table}_v29")
            for index in sa.inspect(bind).get_indexes(f"{table}_v29"):
                op.execute(f'DROP INDEX IF EXISTS "{index["name"]}"')
            kept = []
            for column in sa.Table(f"{table}_v29", sa.MetaData(), autoload_with=bind).columns:
                copy = column.copy()
                copy.primary_key = False          # account_id was the key; id is now
                kept.append(copy)
            created = sa.Table(table, sa.MetaData(), sa.Column("id", sa.Integer(), primary_key=True), *kept)
            created.create(bind)
            names = ", ".join(f'"{c}"' for c in columns)
            op.execute(f"INSERT INTO {table} ({names}) SELECT {names} FROM {table}_v29")
            op.execute(f"DROP TABLE {table}_v29")
            op.create_index(f"ix_{table}_tenant_id", table, ["tenant_id"])
        op.create_index(f"ix_{table}_account_id", table, ["account_id"])
        op.execute(_unique(table))


def downgrade() -> None:
    """Only possible while no account number appears at two banks."""
    bind = op.get_bind()
    for table in TABLES:
        op.execute(f"DROP INDEX IF EXISTS uq_{table}_tenant_account")
        op.drop_index(f"ix_{table}_account_id", table_name=table)
        if bind.dialect.name == "postgresql":
            op.drop_constraint(f"{table}_pkey", table, type_="primary")
            op.drop_column(table, "id")
            op.create_primary_key(f"{table}_pkey", table, ["account_id"])
        else:
            with op.batch_alter_table(table, recreate="always") as batch:
                batch.drop_column("id")
                batch.create_primary_key(f"pk_{table}", ["account_id"])
