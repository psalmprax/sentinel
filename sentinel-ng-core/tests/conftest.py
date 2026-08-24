import os
import pytest
import warnings

# Disable CrewAI telemetry and tracing globally before any imports
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"
os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["OTEL_PYTHON_DISABLED"] = "true"
os.environ["TELEMETRY_ENABLED"] = "false"
# Tests use an explicit deterministic provider; production never enables this provider.
os.environ.setdefault("ENV", "test")
os.environ.setdefault("SENTINEL_LLM_PROVIDER", "test")
os.environ.setdefault("SENTINEL_API_KEY", "test-only-api-key")
os.environ.setdefault("SUSPICIOUS_STAFF_IDS", "STAFF_ADMIN_MALICIOUS")
# Keep test data out of the development sentinel.db in the repository root.
# Must be set before app.database builds its engine (i.e., before app imports).
os.environ.setdefault("DATABASE_URL", "sqlite:///./test.db")

# Global warning filters for immediate effect
warnings.filterwarnings("ignore", category=UserWarning, message=".*Pydantic serializer warnings.*")
warnings.filterwarnings("ignore", category=RuntimeWarning, message=".*coroutine '.*' was never awaited.*")
warnings.filterwarnings("ignore", category=FutureWarning, module="google.generativeai")

def pytest_configure(config):
    """
    Configure pytest to suppress specific third-party warnings at the runner level.
    """
    # 1. Suppress Pydantic serialization noise from CrewAI
    config.addinivalue_line(
        "filterwarnings", "ignore:Pydantic serializer warnings:UserWarning"
    )
    
    # 2. Suppress coroutine warnings
    config.addinivalue_line(
        "filterwarnings", "ignore:.*coroutine '.*' was never awaited.*:RuntimeWarning"
    )

    # 3. Suppress Google SDK deprecation noise
    config.addinivalue_line(
        "filterwarnings", "ignore::FutureWarning:google.generativeai"
    )
    
    # 4. Suppress CrewAI's stdin/telemetry thread exceptions specifically
    # This is the "PytestUnhandledThreadExceptionWarning" that clutters logs
    config.addinivalue_line(
        "filterwarnings", "ignore::pytest.PytestUnhandledThreadExceptionWarning"
    )
    
    # Also ignore generic thread exceptions if they contain 'get_input'
    config.addinivalue_line(
        "filterwarnings", "ignore:.*get_input.*:pytest.PytestUnhandledThreadExceptionWarning"
    )

@pytest.fixture(autouse=True)
def setup_database():
    """
    Ensure the database is clean and correctly schema-initialized before each test.
    This prevents OperationalErrors when models change during development.
    """
    from app.database import engine, init_db
    from sqlmodel import SQLModel
    
    # Force drop and recreate for clean slate in test env
    SQLModel.metadata.drop_all(engine)
    SQLModel.metadata.create_all(engine)
    yield
