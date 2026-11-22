"""Experimental and simulated features, off unless explicitly enabled.

Several modules were built as demonstrations: they score from fixed or random
values rather than real data (voice biometrics, deepfake video, crypto/VASP
screening, merchant terminal tenure, cross-border heuristics, chaos-mode score
adjustment, the in-memory graph, the legacy synthetic ML endpoints, A/B
harness, ATO/insider/mesh demos and the identity onboarding demo). Left on,
they would add points to real customers' scores for reasons that are not true.

With ``SENTINEL_EXPERIMENTAL`` unset or false:
  * their endpoints answer 404 with an explanation;
  * the scorer does not call them, so they contribute nothing to live scores.

See docs/MODULES.md for the status of every module.
"""
import os

EXPERIMENTAL_PREFIXES = (
    "/v1/mesh-query", "/v1/insider-score", "/v1/authorize", "/v1/identity/onboard", "/v1/identity/liveness",
    "/v1/identity/video", "/v1/voice", "/v1/cross-border", "/v1/crypto", "/v1/auth/session-check",
    "/v1/admin/merchant", "/v1/admin/chaos", "/v1/admin/graph", "/v1/admin/ml/", "/v1/admin/ab",
    "/v1/admin/mobile", "/v1/admin/investigation/",
)


def experimental_enabled() -> bool:
    return os.getenv("SENTINEL_EXPERIMENTAL", "false").lower() in ("1", "true", "yes", "on")


# Real features that happen to live under an experimental prefix.
VALIDATED_PATHS = (
    "/v1/admin/ml/shadow-replay",  # replays stored history against a candidate model (model_governance)
)


def is_experimental_path(path: str) -> bool:
    return path.startswith(EXPERIMENTAL_PREFIXES) and not path.startswith(VALIDATED_PATHS)
