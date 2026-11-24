"""``BaseTool`` for the investigation agents, with or without crewai installed.

crewai (the multi-agent council) is an optional extra (``requirements-agents.txt``): it pulls in
litellm and chromadb, which carried dozens of published vulnerabilities, some without fixes. The
default image leaves it out; the tools still work as plain callables, and the worker falls back to
the built-in investigator when the council isn't available.
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel

try:  # pragma: no cover - exercised when the agents extra is installed
    from crewai.tools import BaseTool  # noqa: F401
    CREWAI_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised in the default image
    CREWAI_AVAILABLE = False

    class BaseTool(BaseModel):  # type: ignore[no-redef]
        """Minimal stand-in with crewai's calling convention (``run`` -> ``_run``)."""
        name: str = ""
        description: str = ""

        model_config = {"arbitrary_types_allowed": True}

        def _run(self, *args: Any, **kwargs: Any) -> Any:
            raise NotImplementedError

        def run(self, *args: Any, **kwargs: Any) -> Any:
            return self._run(*args, **kwargs)
