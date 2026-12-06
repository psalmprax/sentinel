"""Use SentinelNG the way people do, over HTTP against a running core, and record what happened.

Each step is one thing a bank integrator, an analyst or an administrator does, with what they would check.
docs/FEATURE_MAP.yaml cites these steps (by id) as proof that a feature works in use; tests/test_feature_map.py
checks that every cited step exists here. CI runs this against a freshly started core.

Run:  python scripts/feature_walkthrough.py --url http://127.0.0.1:8000 --key "$SENTINEL_API_KEY" \
          --report walkthrough.json
Exit status 1 if any step fails; the report lists every step with what was checked and seen.
"""
import argparse
import json
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone

import httpx

STEPS = []


def step(step_id, who, what):
    def register(fn):
        STEPS.append((step_id, who, what, fn))
        return fn
    return register


def uid(prefix):
    return f"{prefix}_{uuid.uuid4().hex[:8].upper()}"


def payment(**overrides):
    body = {"transaction_id": uid("WALK"), "sender_id": uid("CUST"), "receiver_id": uid("SHOP"),
            "amount": 15_000.0, "currency": "NGN", "channel": "MOBILE", "location": "Lagos",
            "timestamp": datetime.now(timezone.utc).isoformat()}
    body.update(overrides)
    return body


class Walk:
    def __init__(self, url, key):
        self.http = httpx.Client(base_url=url, timeout=30)
        self.admin = {"X-Sentinel-Key": key}
        self.state = {}

    def call(self, method, path, headers=None, expect=(200, 201, 202), **kw):
        r = self.http.request(method, path, headers=headers or self.admin, **kw)
        if r.status_code not in expect:
            raise AssertionError(f"{method} {path}: HTTP {r.status_code} {r.text[:300]}")
        return r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text

    def score(self, headers=None, **overrides):
        r = self.call("POST", "/v1/score", headers=headers or self.state.get("integrator"), json=payment(**overrides))
        self.state["scored"] = self.state.get("scored", 0) + 1
        return r


STOPPED = ("ACCOUNT_FREEZE", "BLOCK", "DECLINE")   # a payment that does not go through, even after step-up


def codes(result):
    return {r["code"] for r in result.get("reason_codes", [])}


def check(condition, message):
    if not condition:
        raise AssertionError(message)


# ── Operations ────────────────────────────────────────────────────────────

@step("health", "operator", "The core is up, its database answers, and readiness says what is missing")
def _health(w):
    check(w.call("GET", "/v1/health").get("status") in ("ok", "healthy"), "health is not ok")
    ready = w.call("GET", "/v1/ready", expect=(200, 503))
    checks = ready.get("checks", {})
    check(checks.get("database") is True, f"the database does not answer: {ready}")
    # Without Redis and NATS (as in CI) the core must say it is degraded, not ready
    if not (checks.get("redis") and checks.get("nats")):
        check(ready.get("status") != "ok", f"ready reports ok although dependencies are down: {ready}")
    return {"ready": ready}


@step("issue_integrator_key", "administrator", "Issue a key that may only score payments, for the bank's payment system")
def _key(w):
    issued = w.call("POST", "/v1/admin/api-keys/", params={"name": uid("pay-gw"), "scopes": "score"})
    w.state["integrator"] = {"X-Sentinel-Key": issued["key"]}
    denied = w.http.get("/v1/admin/cases", headers=w.state["integrator"])
    check(denied.status_code == 403, f"a score-only key could read cases: HTTP {denied.status_code}")
    return {"scopes": issued.get("scopes"), "admin_refused": denied.status_code}


# ── Decisions ─────────────────────────────────────────────────────────────

@step("score_everyday_payment", "integrator", "An ordinary small payment is approved, with reasons")
def _everyday(w):
    r = w.score(amount=8_000.0)
    check(r["recommended_action"] == "APPROVE", f"expected APPROVE, got {r['recommended_action']}")
    check("risk_score" in r and "reason_codes" in r, "no score or reasons in the answer")
    return {"action": r["recommended_action"], "score": r["risk_score"]}


@step("retry_is_idempotent", "integrator", "Sending the same payment again returns the same decision")
def _retry(w):
    body = payment()
    first = w.call("POST", "/v1/score", headers=w.state["integrator"], json=body)
    again = w.call("POST", "/v1/score", headers=w.state["integrator"], json=body)
    check(first["recommended_action"] == again["recommended_action"] and first["risk_score"] == again["risk_score"],
          f"a retry was decided differently: {first['recommended_action']} vs {again['recommended_action']}")
    changed = dict(body, amount=body["amount"] * 3)
    conflict = w.http.post("/v1/score", headers=w.state["integrator"], json=changed)
    check(conflict.status_code == 409, f"a different payment reusing the ID was accepted: HTTP {conflict.status_code}")
    return {"action": first["recommended_action"]}


@step("block_list_stops_payment", "analyst", "A payee put on the block list is stopped on the next payment")
def _block(w):
    payee = uid("MULE")
    w.call("POST", "/v1/admin/lists/", json={"list_type": "block", "entity_type": "account", "value": payee,
                                            "reason": "walkthrough: confirmed mule"})
    r = w.score(receiver_id=payee)
    check(r["recommended_action"] in STOPPED, f"a payment to a blocked payee was not stopped: {r['recommended_action']}")
    check("BLOCKLIST_MATCH" in codes(r), f"stopped, but not for the block list: {sorted(codes(r))}")
    return {"action": r["recommended_action"], "reasons": sorted(codes(r))}


@step("scam_narrative_is_flagged", "integrator", "A payment described like an investment scam carries a scam reason")
def _scam(w):
    r = w.score(amount=450_000.0, description="guaranteed return investment, double your money in 7 days",
                receiver_id=uid("PAYEE"))
    found = [c for c in codes(r) if "SCAM" in c or "INVESTMENT" in c]
    check(found, f"no scam reason among {sorted(codes(r))}")
    check(r.get("customer_warning") and r["customer_warning"].get("scam_type") == "INVESTMENT",
          "a specific guaranteed-return investment narrative must warn the customer even when the score is approved")
    return {"action": r["recommended_action"], "scam_reasons": found, "customer_warning": r.get("customer_warning")}


@step("freeze_blocks_sender", "analyst", "Freezing an account stops its next payment")
def _freeze(w):
    sender = uid("CUST")
    w.call("POST", f"/v1/account/{sender}/freeze")
    r = w.score(sender_id=sender)
    check(r["recommended_action"] in STOPPED, f"a frozen account's payment was not stopped: {r['recommended_action']}")
    check("ACCOUNT_LOCKED" in codes(r), f"stopped, but not because the account is frozen: {sorted(codes(r))}")
    w.call("POST", f"/v1/account/{sender}/unfreeze")
    after = w.score(sender_id=sender, amount=8_000.0)
    check(after["recommended_action"] == "APPROVE", f"still stopped after unfreezing: {after['recommended_action']}")
    return {"action": r["recommended_action"], "after_unfreeze": after["recommended_action"]}


# ── Investigation ─────────────────────────────────────────────────────────

@step("held_payment_reaches_the_queue", "analyst", "A held payment appears in the investigation queue")
def _queue(w):
    payee = uid("MULE")
    w.call("POST", "/v1/admin/lists/", json={"list_type": "watch", "entity_type": "account", "value": payee,
                                            "reason": "walkthrough: suspected mule"})
    held = None
    for amount in (900_000.0, 2_500_000.0, 4_900_000.0):
        r = w.score(receiver_id=payee, amount=amount, description="urgent transfer", channel="WEB")
        if r.get("investigation_id"):
            held = r
            break
    check(held, "no payment was held for investigation")
    cases = w.call("GET", "/v1/admin/cases", params={"status": "pending"})["cases"]
    check(any(str(c.get("investigation_id")) == str(held["investigation_id"]) for c in cases),
          "the held payment is not in the pending queue")
    w.state["held"] = held
    return {"investigation_id": held["investigation_id"], "action": held["recommended_action"]}


@step("investigate_explains", "analyst", "Opening a held payment shows why it was held")
def _investigate(w):
    held = w.state["held"]
    r = w.call("GET", f"/v1/investigate/{held['transaction_id']}")
    narrative = (r.get("narrative") or "").strip()
    # About this payment, with the score it was given and why it was held
    check(held["transaction_id"] in narrative, f"the explanation is not about this payment: {narrative[:200]!r}")
    check(f"{int(held['risk_score'])}/100" in narrative, f"the explanation doesn't give the score: {narrative[:200]!r}")
    check("flagged" in narrative.lower() or "held" in narrative.lower(), f"no reason given: {narrative[:200]!r}")
    return {"narrative": narrative[:160]}


@step("resolve_becomes_a_label", "analyst", "Confirming fraud closes the case and gives the model a confirmed label")
def _resolve(w):
    before = w.call("GET", "/v1/admin/models/labels")
    w.call("POST", f"/v1/admin/cases/{w.state['held']['investigation_id']}/resolve", params={"action": "REVERSE"})
    after = w.call("GET", "/v1/admin/models/labels")
    fraud = lambda body: body["labels"]["by_source"]["analyst_fraud"]
    check(fraud(after) == fraud(before) + 1, f"confirmed fraud labels {fraud(before)} -> {fraud(after)}")
    return {"analyst_fraud": fraud(after)}


@step("customer_dispute", "analyst", "A customer's dispute is recorded with a due date")
def _dispute(w):
    r = w.score(amount=20_000.0)
    w.call("POST", "/v1/claims/", params={"transaction_id": r["transaction_id"], "claimant_account_id": "WALK_CUSTOMER",
                                          "claim_type": "UNAUTHORIZED_TXN", "description": "I did not make this",
                                          "amount_disputed": 20_000})
    claims = w.call("GET", "/v1/claims/")["claims"]
    mine = [c for c in claims if c.get("transaction_id") == r["transaction_id"]]
    check(mine and mine[0].get("due_at"), "the dispute is missing or has no due date")
    return {"claim_status": mine[0].get("status")}


# ── Rules and models ──────────────────────────────────────────────────────

@step("simulate_a_rule_change", "administrator", "A rule change is simulated on past decisions before it goes live")
def _simulate(w):
    r = w.call("POST", "/v1/admin/rules/simulate", json={"overrides": {"review_threshold_score": 15}, "days": 7})
    current, proposed = r["current"], r["proposed"]
    check(current["transactions"] > 0 and proposed["transactions"] == current["transactions"],
          f"not simulated on the same past decisions: {current['transactions']} vs {proposed['transactions']}")
    # A lower review threshold can only raise levels: fewer LOW decisions, and examples of what changed
    check(proposed["by_level"]["LOW"] <= current["by_level"]["LOW"], f"lowering the threshold lowered levels: {r}")
    check(r["changed_examples"] and all(e["proposed"]["level"] != e["current"]["level"] for e in r["changed_examples"]),
          "no example of a decision the change would alter")
    return {"low_before": current["by_level"]["LOW"], "low_after": proposed["by_level"]["LOW"],
            "changed": len(r["changed_examples"])}


@step("model_needs_evidence", "administrator", "Training without enough confirmed outcomes is refused, with the reason")
def _model(w):
    r = w.http.post("/v1/admin/models/train", headers=w.admin, json={"days": 30})
    if r.status_code == 422:
        check("labelled outcomes" in r.text, f"unexpected refusal: {r.text[:200]}")
        return {"refused": True}
    body = r.json()
    check(body.get("metrics", {}).get("pr_auc_gain") is not None or body.get("status") == "rejected",
          "a model was trained without a recorded evidence gate")
    return {"status": body.get("status")}


# ── Insider risk ──────────────────────────────────────────────────────────

@step("insider_activity", "administrator", "Ordinary staff activity scores clean; a bulk export of customer data is flagged")
def _insider(w):
    now = datetime.now(timezone.utc)
    quiet, exporter = uid("STAFF"), uid("STAFF")
    events = [{"staff_id": quiet, "event_type": "customer_lookup", "account_id": uid("C"),
               "occurred_at": (now - timedelta(hours=i)).isoformat()} for i in range(1, 4)]
    events.append({"staff_id": exporter, "event_type": "export", "record_count": 5000,
                   "occurred_at": (now - timedelta(hours=1)).isoformat()})
    r = w.call("POST", "/v1/staff-activity", json={"events": events})
    check(r.get("accepted") == 4, f"expected 4 accepted, got {r}")
    clean = w.call("GET", f"/v1/insider-score/{quiet}")
    flagged = w.call("GET", f"/v1/insider-score/{exporter}")
    check(clean.get("events") == 3, f"the activity was not counted for the staff member: {clean}")
    check(flagged["risk_score"] > clean["risk_score"] and flagged.get("findings"),
          f"a 5,000-record export was not flagged: {flagged}")
    return {"clean": clean["risk_score"], "bulk_export": flagged["risk_score"],
            "findings": [f.get("code") for f in flagged["findings"]]}


# ── Isolation between banks ───────────────────────────────────────────────

@step("banks_are_isolated", "administrator", "One bank can't read another bank's payment")
def _isolation(w):
    bank_a, bank_b = uid("BANKA"), uid("BANKB")
    key = lambda bank: {"X-Sentinel-Key": w.call("POST", "/v1/admin/api-keys/", params={
        "name": uid("adm"), "scopes": "admin,score,read,write", "tenant_id": bank})["key"]}
    a, b = key(bank_a), key(bank_b)
    r = w.score(headers=a)
    own = w.http.get(f"/v1/investigate/{r['transaction_id']}", headers=a)
    other = w.http.get(f"/v1/investigate/{r['transaction_id']}", headers=b)
    check(own.status_code == 200, f"bank A can't read its own payment: HTTP {own.status_code}")
    check(other.status_code in (403, 404), f"bank B read bank A's payment: HTTP {other.status_code}")
    return {"own": own.status_code, "other_bank": other.status_code}


@step("metrics_exported", "operator", "Decisions are counted in the Prometheus metrics the alert rules use")
def _metrics(w):
    text = w.http.get("/metrics").text
    samples = [float(line.rsplit(" ", 1)[1]) for line in text.splitlines()
               if line.startswith("sentinel_decisions_total{")]
    # Every payment this walk scored was counted (the HELP line alone would not prove it)
    check(sum(samples) >= w.state.get("scored", 0) > 0,
          f"decisions counted {sum(samples)}, payments scored in this walk {w.state.get('scored')}")
    return {"decisions_counted": sum(samples), "scored_in_walk": w.state["scored"]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--key", required=True)
    parser.add_argument("--report", default="walkthrough.json")
    args = parser.parse_args()
    w = Walk(args.url, args.key)
    results, failed = [], 0
    for step_id, who, what, fn in STEPS:
        started = time.monotonic()
        try:
            seen, ok, error = fn(w), True, None
        except Exception as exc:  # noqa: BLE001 - record and carry on, like a tester would
            seen, ok, error = None, False, f"{type(exc).__name__}: {exc}"
            failed += 1
        results.append({"step": step_id, "who": who, "what": what, "ok": ok, "seen": seen, "error": error,
                        "ms": round((time.monotonic() - started) * 1000)})
        print(f"{'PASS' if ok else 'FAIL'}  {step_id:34} {what}" + (f"\n      {error}" if error else ""))
    with open(args.report, "w") as fh:
        json.dump({"url": args.url, "at": datetime.now(timezone.utc).isoformat(), "steps": results}, fh, indent=2,
                  default=str)
    print(f"\n{len(results) - failed}/{len(results)} steps passed; report: {args.report}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
