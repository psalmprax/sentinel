import os
import pytest
import warnings

# Hermetic test configuration (set before the app is imported).
os.environ.setdefault("SENTINEL_API_KEY", "test-only-api-key")
os.environ.setdefault("NATS_URL", "nats://127.0.0.1:4299")
# The suite scores hundreds of transactions; production keeps its own limit.
os.environ.setdefault("SCORING_RATE_LIMIT", "100000/minute")
# The legacy suites exercise the simulated modules and the old example mule/location data.
os.environ.setdefault("SENTINEL_EXPERIMENTAL", "true")
os.environ.setdefault("SCORER_MULE_ACCOUNTS", "ACC001,ACC999")
os.environ.setdefault("SCORER_BLACKLISTED_LOCATIONS", "LAGOS_OFFSHORE_IP,PROXIED_VPN_01")
os.environ.setdefault("REDIS_URL", "redis://127.0.0.1:6399/0")

# Disable CrewAI telemetry and tracing globally before any imports
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"
os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["OTEL_PYTHON_DISABLED"] = "true"
os.environ["TELEMETRY_ENABLED"] = "false"
# Tests use an explicit deterministic provider; production never enables this provider.
os.environ.setdefault("ENV", "test")
os.environ.setdefault("SENTINEL_LLM_PROVIDER", "test")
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
    from app.rules_engine import rules_provider

    SQLModel.metadata.drop_all(engine)
    SQLModel.metadata.create_all(engine)
    from app.consortium import consortium
    from app.lists import list_service

    rules_provider.invalidate()
    list_service.invalidate()
    consortium.invalidate()
    from app.model_registry import model_registry

    model_registry.invalidate()
    yield


# The API fuzzer writes random keys, rules and settings, so it runs on its own (CI job api-fuzz), never mixed
# into the main suite: set FUZZ_EXAMPLES to collect it.
if not os.getenv("FUZZ_EXAMPLES"):
    collect_ignore = ["fuzz"]
