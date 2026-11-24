"""Security properties checked across every route, so a new endpoint is covered without anyone remembering to.

* Only a reviewed list of routes answers without credentials.
* Every numeric size, count or time-window parameter has an upper bound (one unbounded ``n_samples`` let a
  single request exhaust the API's memory; found by fuzzing).
* A score-only key cannot use admin writes; a tenant's admin key cannot change platform-wide settings.
* No read endpoint returns another tenant's data, even when handed that tenant's identifiers.
"""
import os
import re
import uuid

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from app.main import app
from app.tenancy import PLATFORM_ONLY_PREFIXES

MASTER = {"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]}

# Reviewed: liveness/readiness for orchestrators, the public SSO settings the console needs before sign-in,
# the OAuth endpoints (they authenticate by client credentials in the body) and Prometheus metrics (reachable
# only from the monitoring namespace under infra/k8s/networkpolicy.yaml).
PUBLIC = {("GET", "/"), ("GET", "/health"), ("GET", "/v1/health"), ("GET", "/v1/ready"), ("GET", "/metrics"),
          ("GET", "/v1/auth/config"), ("POST", "/v1/oauth/token"), ("POST", "/v1/oauth/revoke")}
SIZE_NAME = re.compile(r"(limit|days|hours|minutes|months|weeks|n_|^n$|size|count|samples|top|max|window|depth|"
                       r"iterations|runs|rounds|batch|per_page|page|steps|epochs|trials|^k$|hops|horizon|lookback|"
                       r"seconds|secs)", re.I)


def all_routes(routes=None, prefix=""):
    """(path, route) for every API route, including routers FastAPI wraps on include."""
    for r in app.routes if routes is None else routes:
        if isinstance(r, APIRoute):
            yield prefix + r.path, r
        elif type(r).__name__ == "_IncludedRouter":
            yield from all_routes(r.original_router.routes, prefix + r.include_context.prefix)


def _query_params(dependant, acc=None):
    acc = [] if acc is None else acc
    acc += dependant.query_params
    for sub in dependant.dependencies:
        _query_params(sub, acc)
    return acc


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _key(client, scopes, tenant=None):
    params = {"name": f"sec-{uuid.uuid4().hex[:6]}", "scopes": scopes}
    if tenant:
        params["tenant_id"] = tenant
    r = client.post("/v1/admin/api-keys/", params=params, headers=MASTER)
    assert r.status_code == 201, r.text
    return {"X-Sentinel-Key": r.json()["key"]}


def _url(path, fill=None):
    fill = fill or {}
    return re.sub(r"\{([^}:]+)(:[^}]*)?\}", lambda m: fill.get(m.group(1), "x"), path)


def test_enough_routes_are_seen():
    assert sum(1 for _ in all_routes()) > 150          # guards the walker against FastAPI internals changing


def test_only_reviewed_routes_are_public(client):
    open_routes = set()
    for path, route in all_routes():
        for method in route.methods - {"HEAD", "OPTIONS"}:
            if client.request(method, _url(path)).status_code not in (401, 403):
                open_routes.add((method, path))
    assert open_routes == PUBLIC, f"Answered without credentials: {sorted(open_routes - PUBLIC)}"


def test_every_size_parameter_is_bounded():
    unbounded = []
    for path, route in all_routes():
        for param in _query_params(route.dependant):
            kind = str(param.field_info.annotation)
            if ("int" in kind or "float" in kind) and SIZE_NAME.search(param.name):
                bounded = any(getattr(m, "le", None) is not None or getattr(m, "lt", None) is not None
                              for m in param.field_info.metadata)
                if not bounded:
                    unbounded.append(f"{path}?{param.name}")
    assert not unbounded, f"Add an upper bound (Query(..., le=...)): {unbounded}"


def _refused(response) -> bool:
    """403, or the 404 of a route switched off because it is experimental (as in production)."""
    return response.status_code == 403 or (response.status_code == 404 and "experimental" in response.text)


def test_score_only_key_cannot_use_admin_writes(client):
    scorer = _key(client, "score")
    allowed = []
    for path, route in all_routes():
        if not path.startswith("/v1/admin"):
            continue
        for method in route.methods - {"GET", "HEAD", "OPTIONS"}:
            if not _refused(client.request(method, _url(path), headers=scorer)):
                allowed.append(f"{method} {path}")
    assert not allowed, allowed


def test_tenant_admin_cannot_change_platform_settings(client):
    tenant_admin = _key(client, "admin,score,read,write", tenant=f"BANK_{uuid.uuid4().hex[:4]}")
    allowed = []
    for path, route in all_routes():
        if not path.startswith(PLATFORM_ONLY_PREFIXES):
            continue
        for method in route.methods - {"GET", "HEAD", "OPTIONS"}:
            if not _refused(client.request(method, _url(path), headers=tenant_admin)):
                allowed.append(f"{method} {path}")
    assert not allowed, allowed


def test_no_read_route_returns_another_tenants_data(client):
    tag = uuid.uuid4().hex[:8].upper()
    bank_a = _key(client, "admin,score,read,write", tenant=f"BANK_A{tag}")
    bank_b = _key(client, "admin,score,read,write", tenant=f"BANK_B{tag}")
    sender, receiver, txn = f"A{tag}SENDER", f"A{tag}PAYEE", f"A{tag}TXN"
    # Markers bank B never sends, so they can only appear in a response if bank A's rows leaked
    secrets = [f"Quillon{tag} Vexmoor", f"Ravelstone{tag} Holdings", f"invoice{tag}ref"]
    r = client.post("/v1/score", headers=bank_a, json={
        "transaction_id": txn, "sender_id": sender, "receiver_id": receiver, "amount": 4_900_000.0,
        "currency": "NGN", "channel": "MOBILE", "timestamp": "2026-11-23T10:00:00Z",
        "sender_name": secrets[0], "receiver_name": secrets[1],
        "description": f"urgent {secrets[2]} guaranteed return investment"})
    assert r.status_code == 200, r.text
    assessment = r.json()
    case_id = str(assessment.get("investigation_id") or "x")
    fill = {"transaction_id": txn, "txn_id": txn, "account_id": sender, "customer_id": sender, "sender_id": sender,
            "receiver_id": receiver, "account": sender, "case_id": case_id, "investigation_id": case_id,
            "report_id": case_id, "entity_id": sender}
    leaks, seen_by_owner = [], []
    for path, route in all_routes():
        if "GET" not in route.methods or not path.startswith("/v1") or path.startswith("/v1/tenant"):
            continue
        url = _url(path, fill)
        # Bank A's identifiers count too, unless bank B put them in the URL (an error may echo those back)
        markers = [m.lower() for m in secrets + [sender, receiver, txn] if m.lower() not in url.lower()]
        response = client.get(url, headers=bank_b)
        if any(m in response.text.lower() for m in markers):
            leaks.append(f"GET {path} -> {response.status_code}")
        if any(m in client.get(url, headers=bank_a).text.lower() for m in markers):
            seen_by_owner.append(path)
    assert not leaks, f"Bank B saw bank A's data: {leaks}"
    # The markers are visible somewhere to their owner, so the check above is not vacuous
    assert len(seen_by_owner) >= 3, seen_by_owner


def test_input_found_by_fuzzing_is_rejected_not_crashed(client):
    """Each of these returned 500 before (tests/fuzz): out-of-range IDs and offsets, a list as the currency,
    a negative amount into a logarithm, an impossible 3DS purchase date."""
    huge = "9223372036854775808"

    def rejected(response):          # a client error (404 or 422 depending on the database), never a 5xx
        return 400 <= response.status_code < 500

    assert rejected(client.get(f"/v1/claims/{huge}", headers=MASTER))
    assert rejected(client.get("/v1/admin/transactions", params={"offset": huge}, headers=MASTER))
    assert rejected(client.delete(f"/v1/admin/lists/{huge}", headers=MASTER))
    body = {"transaction_id": f"F{uuid.uuid4().hex[:8]}", "sender_id": "A", "receiver_id": "B", "amount": 1.0,
            "currency": ["USD"], "channel": "WEB", "timestamp": "2026-11-23T10:00:00Z"}
    assert rejected(client.post("/v1/score", json=body, headers=MASTER))
    assert rejected(client.post("/v1/admin/ml/ensemble/score", params={"amount": -5}, headers=MASTER))
    areq = {"threeDSServerTransID": str(uuid.uuid4()), "deviceChannel": "02", "acctNumber": "4111111111111111",
            "purchaseDate": "20261399999999"}
    assert rejected(client.post("/v1/3ds/authentication-risk", json=areq, headers=MASTER))
    assert rejected(client.post("/v1/admin/ml/train", params={"n_samples": huge}, headers=MASTER))
    nul = {**body, "transaction_id": f"N{uuid.uuid4().hex[:8]}", "currency": "USD", "description": "pay\u0000me"}
    # SQLite stores NUL; PostgreSQL cannot, and that must be a 422, not a crash
    assert client.post("/v1/score", json=nul, headers=MASTER).status_code < 500
