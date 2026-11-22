"""The decision clock.

Every look-back window (velocity, pass-through, 90-day profiles, new-device cool-down) is
measured from "now". Replaying months of labelled history for a benchmark in minutes would
put every past payment inside the last hour, so a benchmark run sets the clock to each
payment's own timestamp instead.

Only possible with ``SENTINEL_BENCHMARK_MODE=true`` outside production: a caller able to move
the clock in production could step around velocity limits.
"""
from __future__ import annotations

import contextvars
import os
from datetime import datetime, timezone
from typing import Optional

_replay_time: contextvars.ContextVar[Optional[datetime]] = contextvars.ContextVar("replay_time", default=None)


def replay_allowed() -> bool:
    return (os.getenv("SENTINEL_BENCHMARK_MODE", "false").lower() == "true"
            and os.getenv("ENV", "development").lower() != "production")


def set_replay_time(value: Optional[str]):
    """Set the clock for this request from an ISO timestamp (ignored unless replay is allowed)."""
    if not value or not replay_allowed():
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return _replay_time.set(when if when.tzinfo else when.replace(tzinfo=timezone.utc))


def now() -> datetime:
    return _replay_time.get() or datetime.now(timezone.utc)


def now_iso() -> str:
    return now().isoformat()
