import os
import pytest
import warnings

# Disable CrewAI telemetry and tracing globally before any imports
# These help avoid stdin capture errors and background network requests
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"
os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["OTEL_PYTHON_DISABLED"] = "true"
os.environ["TELEMETRY_ENABLED"] = "false"

def pytest_configure(config):
    """
    Configure pytest to suppress specific third-party warnings.
    Doing this here is more robust than inside a fixture.
    """
    # Suppress Pydantic serialization warnings from crewai internals
    # crewai often passes UUIDs where str is expected in its internal Pydantic models
    config.addinivalue_line(
        "filterwarnings", "ignore:.*PydanticSerializationUnexpectedValue.*:UserWarning"
    )
    
    # Suppress FastAPI/coroutine warnings
    config.addinivalue_line(
        "filterwarnings", "ignore:.*coroutine '.*' was never awaited.*:RuntimeWarning"
    )

    # Suppress the FutureWarnings from deprecated google packages
    config.addinivalue_line(
        "filterwarnings", "ignore::FutureWarning:google.generativeai"
    )
    
    # Suppress thread exception warnings from crewai's telemetry/input attempts
    config.addinivalue_line(
        "filterwarnings", "ignore:.*PytestUnhandledThreadExceptionWarning.*"
    )
