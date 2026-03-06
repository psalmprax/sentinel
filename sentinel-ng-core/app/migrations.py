import logging
import os
from sqlmodel import SQLModel, create_engine, text

logger = logging.getLogger("sentinel.migrations")

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///sentinel.db")
engine = create_engine(DATABASE_URL, echo=False)


def run_migrations():
    """Run schema migrations to ensure database is up-to-date."""
    
    migrations = [
        {
            "name": "add_branch_columns_to_transaction",
            "sql": """
                ALTER TABLE transaction ADD COLUMN IF NOT EXISTS branch_id VARCHAR(20);
                ALTER TABLE transaction ADD COLUMN IF NOT EXISTS branch_city VARCHAR(100);
            """
        },
    ]
    
    with engine.connect() as conn:
        for migration in migrations:
            try:
                if "sqlite" in DATABASE_URL:
                    for col in ["branch_id", "branch_city"]:
                        try:
                            conn.execute(text(f"ALTER TABLE transaction ADD COLUMN {col} VARCHAR(100)"))
                            conn.commit()
                            logger.info(f"Migration '{migration['name']}': Added column {col}")
                        except Exception:
                            pass
                else:
                    conn.execute(text(migration["sql"]))
                    conn.commit()
                    logger.info(f"Migration '{migration['name']}' applied successfully")
            except Exception as e:
                logger.warning(f"Migration '{migration['name']}' skipped: {e}")


if __name__ == "__main__":
    run_migrations()
