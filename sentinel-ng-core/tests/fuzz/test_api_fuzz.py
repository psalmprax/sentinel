"""Property-based API fuzzing (Schemathesis): no generated request may produce a server error.

Every operation in the OpenAPI document gets generated bodies, query and path parameters, sent with a valid
admin key, so validation, routing and handlers all see hostile and edge-case input. Run separately:

    FUZZ_EXAMPLES=25 pytest tests/fuzz -p no:cacheprovider

A failure prints the exact request, reproducible with the curl command Schemathesis shows.
"""
import os

import pytest

schemathesis = pytest.importorskip("schemathesis")
from hypothesis import HealthCheck, settings  # noqa: E402
from schemathesis.checks import not_a_server_error  # noqa: E402

from app.main import app  # noqa: E402

EXAMPLES = int(os.getenv("FUZZ_EXAMPLES", "10"))
KEY = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}
# Operations that start long-running work (training, replays, red-team runs, bulk jobs), which fuzzing would
# only slow down. Their size parameters are bounded; tests/test_route_security.py checks that for every route.
SKIP = r"train|h2o|paysim|red-team|backtest|bulk|shadow-replay|^/ws|sanctions/lists/"

schema = schemathesis.openapi.from_asgi("/openapi.json", app)


@pytest.fixture(scope="module", autouse=True)
def _started():
    from fastapi.testclient import TestClient

    with TestClient(app):          # run start-up once: tables, rules
        yield


@schema.exclude(path_regex=SKIP).parametrize()
@settings(max_examples=EXAMPLES, deadline=None, derandomize=True,
          suppress_health_check=list(HealthCheck))
def test_no_server_errors(case):
    trace = os.getenv("FUZZ_TRACE")
    if trace:                       # the last line names the request if the process dies mid-call
        with open(trace, "a") as handle:
            handle.write(f"{case.method} {case.formatted_path} query={case.query} body={str(case.body)[:300]}\n")
    response = case.call(headers=KEY)
    if response.status_code == 503:
        # Deliberate: an unconfigured provider (NIBSS, consortium, deepfake vendor, unloaded sanctions lists)
        # answers 503 instead of inventing a result. It must say so; anything else unavailable is a failure.
        detail = str(response.json().get("detail", "")).upper()
        assert any(w in detail for w in ("CONFIGURED", "UNAVAILABLE", "NOT_LOADED", "REJECTED")), response.text
        return
    case.validate_response(response, checks=[not_a_server_error])
