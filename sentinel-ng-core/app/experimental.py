"""Experimental features, off unless explicitly enabled.

Until 2.9 this gated a set of demonstration modules. Each was rebuilt on real data and moved to production
(wire, crypto and merchant scoring; login takeover and risk-based authentication; staff-activity insider risk;
consortium mesh queries; goAML SARs; degraded mode in place of chaos injection; per-bank graph analytics) or
removed (the synthetic-data ML endpoints, superseded by the governed registry at /v1/admin/models, and the
in-memory mobile registry, superseded by device binding and session signals).

Still experimental: the contribution of client-supplied voice and video signals to /v1/score (app.scorers).
The vendor-backed /v1/voice and /v1/identity checks are production features, and since 2.10 their recorded
verdicts on an account or session (app.media_verification) count in scoring without this switch.

With ``SENTINEL_EXPERIMENTAL`` unset or false the scorer skips those contributions, and any path listed in
EXPERIMENTAL_PREFIXES (none at present; the mechanism stays for future work) answers 404 with an explanation.
"""
import os

EXPERIMENTAL_PREFIXES: tuple = ()


def experimental_enabled() -> bool:
    return os.getenv("SENTINEL_EXPERIMENTAL", "false").lower() in ("1", "true", "yes", "on")


# Real features that live under an experimental prefix.
VALIDATED_PATHS: tuple = ()


def is_experimental_path(path: str) -> bool:
    return bool(EXPERIMENTAL_PREFIXES) and path.startswith(EXPERIMENTAL_PREFIXES) and \
        not path.startswith(VALIDATED_PATHS)
