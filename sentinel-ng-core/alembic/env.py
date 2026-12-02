"""Alembic environment: targets the full SQLModel metadata of the application."""
import importlib
import pkgutil
from logging.config import fileConfig

from alembic import context
from sqlmodel import SQLModel

import app
from app.database import ENGINE_URL, engine

# Import every module so all table models register on SQLModel.metadata.
for module in pkgutil.iter_modules(app.__path__):
    try:
        importlib.import_module(f"app.{module.name}")
    except Exception:  # optional modules (e.g. agent frameworks) may be absent
        pass

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)
config.set_main_option("sqlalchemy.url", ENGINE_URL.replace("%", "%%"))
target_metadata = SQLModel.metadata

# Kept in the database with no model in the code: approval records of the model files retired in 2.10
# (model-risk inventory). Migrations neither create nor drop them.
RETAINED_TABLES = {"model_record"}


def include_object(obj, name, type_, reflected, compare_to):
    return not (type_ == "table" and name in RETAINED_TABLES)


def run_migrations_offline() -> None:
    context.configure(url=ENGINE_URL, target_metadata=target_metadata, literal_binds=True, include_object=include_object,
                      render_as_batch=ENGINE_URL.startswith("sqlite"))
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=target_metadata,
                          render_as_batch=ENGINE_URL.startswith("sqlite"), compare_type=True,
                          include_object=include_object)
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
