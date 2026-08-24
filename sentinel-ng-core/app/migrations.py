"""
Lightweight idempotent schema migrations.

Design notes:
- Reuses the single shared engine from app.database (no duplicate pools).
- Applied migrations are tracked in a schema_migration table so each runs
  exactly once, instead of relying on best-effort ALTERs every boot.
- Failures are logged loudly and re-raised for PostgreSQL (production must
  never boot on an un-migrated schema); SQLite duplicate-column retries are
  recognized explicitly rather than swallowed blindly.
- After migrations, a drift audit compares SQLModel metadata against the live
  database and warns when model columns are missing from the actual table,
  so schema drift cannot hide forever.
"""
import logging

from sqlalchemy import inspect, text
from sqlmodel import SQLModel

from .database import engine
from .config import APP_VERSION

logger = logging.getLogger("sentinel.migrations")

# Ordered, append-only list of migrations. Never edit or remove entries:
# add new migrations to the end with a fresh unique name.
MIGRATIONS = [
    {
        "name": "0001_add_branch_columns_to_transaction",
        "statements": [
            ("postgresql", 'ALTER TABLE "transaction" ADD COLUMN IF NOT EXISTS branch_id VARCHAR(20)'),
            ("postgresql", 'ALTER TABLE "transaction" ADD COLUMN IF NOT EXISTS branch_city VARCHAR(100)'),
            ("sqlite", 'ALTER TABLE "transaction" ADD COLUMN branch_id VARCHAR(20)'),
            ("sqlite", 'ALTER TABLE "transaction" ADD COLUMN branch_city VARCHAR(100)'),
        ],
    },
]


def _ensure_tracking_table(conn) -> None:
    conn.execute(text(
        "CREATE TABLE IF NOT EXISTS schema_migration ("
        " name VARCHAR(255) PRIMARY KEY,"
        " applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,"
        " app_version VARCHAR(32))"
    ))
    conn.commit()


def _applied_migrations(conn) -> set:
    rows = conn.execute(text("SELECT name FROM schema_migration")).fetchall()
    return {row[0] for row in rows}


def _statement_for_dialect(migration: dict, dialect: str) -> list[str]:
    dialect_prefix = "sqlite" if dialect == "sqlite" else "postgresql"
    return [sql for target, sql in migration["statements"] if target == dialect_prefix]


def _is_duplicate_column_error(exc: Exception) -> bool:
    message = str(exc).lower()
    return (
        "duplicate column" in message
        or "already exists" in message
        or "duplicate column name" in message
    )


def _table_exists(conn, table_name: str) -> bool:
    return inspect(conn).has_table(table_name)


def _migration_target_tables(migration: dict) -> set[str]:
    """Extract quoted-or-plain table names from ALTER TABLE statements."""
    import re
    tables = set()
    for _target, sql in migration["statements"]:
        match = re.search(r'ALTER TABLE\s+"?(\w+)"?', sql, re.IGNORECASE)
        if match:
            tables.add(match.group(1))
    return tables


def run_migrations() -> None:
    """Bring the database schema up to date, exactly once per migration."""
    if engine is None:
        return

    try:
        with engine.connect() as conn:
            _ensure_tracking_table(conn)
            already = _applied_migrations(conn)
            dialect = conn.dialect.name

            for migration in MIGRATIONS:
                if migration["name"] in already:
                    continue

                # A missing target table is not an error: init_db/create_all
                # builds it complete with all current columns.
                targets = _migration_target_tables(migration)
                if targets and not all(_table_exists(conn, t) for t in targets):
                    logger.warning(
                        "Migration '%s' skipped: target table(s) %s do not exist yet "
                        "(they will be created complete by schema creation)",
                        migration["name"], ", ".join(sorted(targets)),
                    )
                    continue

                statements = _statement_for_dialect(migration, dialect)
                failed = False
                for statement in statements:
                    try:
                        conn.execute(text(statement))
                        conn.commit()
                        logger.info("Migration '%s': applied [%s]", migration["name"], statement[:60])
                    except Exception as exc:
                        # SQLite has no ADD COLUMN IF NOT EXISTS: a duplicate
                        # column here simply means this piece already ran.
                        if dialect == "sqlite" and _is_duplicate_column_error(exc):
                            logger.debug("Migration '%s' column already present", migration["name"])
                            continue
                        failed = True
                        logger.error("Migration '%s' FAILED: %s", migration["name"], exc)
                        raise

                if not failed:
                    conn.execute(
                        text("INSERT INTO schema_migration (name, app_version) VALUES (:name, :version)"),
                        {"name": migration["name"], "version": APP_VERSION},
                    )
                    conn.commit()
                    logger.info("Migration '%s' recorded", migration["name"])
    except Exception:
        logger.critical("Database migrations did not complete; refusing to continue on a stale schema")
        raise

    audit_schema_drift()


def audit_schema_drift() -> None:
    """
    Compare SQLModel table definitions with the live database and warn about
    any model column that does not exist in the actual table. Drift usually
    means a model change shipped without a migration entry.
    """
    inspector = inspect(engine)
    for table_name, table in SQLModel.metadata.tables.items():
        if not inspector.has_table(table_name):
            logger.warning("[DRIFT] Model table '%s' does not exist in the database yet", table_name)
            continue
        db_columns = {col["name"] for col in inspector.get_columns(table_name)}
        missing = [col.name for col in table.columns if col.name not in db_columns]
        if missing:
            logger.warning(
                "[DRIFT] Table '%s' is missing columns defined on the model: %s "
                "(add a migration to app.migrations.MIGRATIONS)",
                table_name,
                ", ".join(sorted(missing)),
            )


if __name__ == "__main__":
    run_migrations()
