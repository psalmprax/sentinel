import os
import pytest
import warnings

# Disable CrewAI telemetry and tracing during tests
# These help avoid stdin capture errors and background network requests
os.environ["CREWAI_DISABLE_TELEMETRY"] = "true"
os.environ["OTEL_SDK_DISABLED"] = "true"
os.environ["OTEL_PYTHON_DISABLED"] = "true"

@pytest.fixture(autouse=True)
def suppress_nasty_warnings():
    """Suppress specific third-party warnings that clutter CI/CD output."""
    # Suppress Pydantic serialization warnings from crewai internals
    # crewai often passes UUIDs where str is expected in its internal Pydantic models
    warnings.filterwarnings(
        "ignore", 
        message=".*PydanticSerializationUnexpectedValue.*", 
        category=UserWarning
    )
    
    # Suppress FastAPI/coroutine warnings that we've already addressed 
    # but might still pop up in some edge cases
    warnings.filterwarnings(
        "ignore",
        message=".*coroutine '.*' was never awaited.*",
        category=RuntimeWarning
    )

    # Suppress the FutureWarnings from deprecated google packages 
    # (though we've migrated most of them)
    warnings.filterwarnings(
        "ignore",
        category=FutureWarning,
        module="google.generativeai"
    )
