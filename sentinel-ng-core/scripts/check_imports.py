#!/usr/bin/env python3
"""Import every module in app/ with only the default install present.

Catches dependencies that only arrive transitively through an optional extra (aiohttp and the OpenTelemetry
SDK once came only with CrewAI): the test suite can pass while such a module would crash in production.
Modules for the optional agents extra are skipped when it is not installed.
"""
import importlib
import importlib.util
import os
import pkgutil
import sys

os.environ.setdefault("ENV", "test")
os.environ.setdefault("SENTINEL_LLM_PROVIDER", "test")
os.environ.setdefault("SENTINEL_API_KEY", "import-check-key")
os.environ.setdefault("DATABASE_URL", "sqlite:///./import_check.db")
os.environ.setdefault("NATS_URL", "nats://127.0.0.1:4299")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app  # noqa: E402

failed = []
for module in pkgutil.walk_packages(app.__path__, "app."):
    try:
        importlib.import_module(module.name)
    except ModuleNotFoundError as exc:
        if exc.name and exc.name.split(".")[0] in ("crewai", "litellm") and importlib.util.find_spec("crewai") is None:
            continue                       # optional agents extra (requirements-agents.txt)
        failed.append(f"{module.name}: {exc}")
    except Exception as exc:  # noqa: BLE001 - any import-time crash is a failure
        failed.append(f"{module.name}: {type(exc).__name__}: {exc}")
if os.path.exists("import_check.db"):
    os.remove("import_check.db")
print("\n".join(failed) or "every module imports")
sys.exit(1 if failed else 0)
