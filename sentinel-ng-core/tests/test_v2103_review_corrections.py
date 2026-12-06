"""2.10.3: each correction from the external reviews, kept as a check so it can't come back."""
import re
from pathlib import Path

import pytest

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _current_docs():
    """Docs that describe the system as it is: not historical documents, not the changelog's history."""
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), *sorted((ROOT / "sdk").glob("*/README.md"))]:
        text = path.read_text(encoding="utf-8")
        if path.name == "CHANGELOG.md" or "**Historical document.**" in text[:600]:
            continue
        yield path, text


# Claims that need independent evidence. A line may make one only to deny it, with the denial just before
# the claim ("not PCI DSS Level 1 certified"); a "no" elsewhere in the line ("certified with no extra work")
# doesn't count.
UNPROVEN = [
    r"PCI[ -]DSS Level 1",
    r"\b(PCI|CBN|NDPR|NDPA|GDPR|SOC ?2|ISO ?27001|DORA)\b[^.|\n]{0,25}\b(compliant|certified)\b",
    r"millions? of transactions",
    r"\bguarantee[sd]? (to |that it )?(detect|catch|stop|prevent)|\b100% (detection|accuracy)\b|\bzero false positives\b",
    r"\bproduction[- ](ready|proven|grade)\b|\bbattle[- ]tested\b|\benterprise[- ]grade\b",
    r"\b(detects|catches|stops|prevents|blocks)\s+(over\s+|up to\s+)?\d{2,3}(\.\d+)?\s?%",
]
DENIED_BEFORE = re.compile(r"\b(not|never|no|isn't|aren't|without|nor)\b[^.|\n]{0,40}$", re.I)
# Throughput: the measured figure is about 35 TPS (docs/PERFORMANCE.md). A higher figure must say it is a
# target, goal or projection.
MEASURED_TPS = 60
TPS = re.compile(r"\b(\d+(?:[.,]\d+)*)\s?(k|thousand|million|m)?\s?TPS\b", re.I)
# The word must come shortly before the figure ("the target is 5,000 TPS"), not anywhere in the line
PROJECTION = re.compile(r"\b(target|goal|would|projected|needs about|not measured|unmeasured)\b[^.|\n]{0,40}$", re.I)


def _overclaims(line: str, measurements: bool = False):
    for pattern in UNPROVEN:
        for m in re.finditer(pattern, line, re.I):
            if not DENIED_BEFORE.search(line[:m.start()]):
                yield m.group(0)
    for m in ([] if measurements else TPS.finditer(line)):
        value = float(m.group(1).replace(",", ""))
        value *= {"k": 1e3, "thousand": 1e3, "m": 1e6, "million": 1e6}.get((m.group(2) or "").lower(), 1)
        if value > MEASURED_TPS and not PROJECTION.search(line[:m.start()]):
            yield m.group(0)


def test_current_docs_make_no_unproven_certification_or_capacity_claims():
    found = []
    for path, text in _current_docs():
        for n, line in enumerate(text.splitlines(), 1):
            # PERFORMANCE.md is where throughput is measured: its figures are the evidence, not claims
            for claim in _overclaims(line, measurements=path.name == "PERFORMANCE.md"):
                found.append(f"{path.relative_to(ROOT)}:{n}: {claim!r} in {line.strip()[:120]}")
    assert not found, "Unproven claims (say what is measured or assessed, or that it isn't):\n" + "\n".join(found)


@pytest.mark.parametrize("line", [
    "SentinelNG is PCI DSS Level 1 certified with no extra work.",
    "Handles 50,000 TPS on commodity hardware, as banks require.",
    "Scales to 10k TPS.",
    "An enterprise-grade platform.",
    "It is guaranteed to catch every scam.",
    "Handles 10,000 TPS in production, beating our target.",
    "A production-grade engine.",
    "Detects 99.9% of fraud.",
])
def test_the_overclaim_check_is_not_fooled_by_a_stray_no(line):
    assert list(_overclaims(line))


@pytest.mark.parametrize("line", [
    "SentinelNG is not PCI DSS Level 1 certified.",
    "The target is 5,000 TPS; about 35 TPS is measured.",
])
def test_the_overclaim_check_lets_denials_and_targets_through(line):
    assert not list(_overclaims(line))


def test_the_documented_go_version_is_the_one_the_module_needs():
    module = re.search(r"^go (\d+\.\d+)", (ROOT / "sentinel-ng-go/go.mod").read_text(), re.M).group(1)
    stated = {}
    for path, text in _current_docs():
        for version in re.findall(r"\bGo (\d+\.\d+)\+", text):
            stated.setdefault(version, []).append(str(path.relative_to(ROOT)))
    assert stated, "no doc states the Go version"
    wrong = {v: p for v, p in stated.items() if v != module}
    assert not wrong, f"go.mod needs Go {module}; docs say {wrong}"


def test_every_python_dependency_set_is_audited_in_ci():
    ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
    audited = " ".join(step.get("run", "") for job in ci["jobs"].values() for step in job.get("steps", [])
                       if "pip-audit" in step.get("run", ""))
    for req in sorted((ROOT / "sentinel-ng-core").glob("requirements*.txt")):
        assert f"sentinel-ng-core/{req.name}" in audited, f"{req.name} is installed somewhere but not audited"


def test_every_edge_with_a_core_has_a_fallback_decision():
    go = [d for d in yaml.safe_load_all((ROOT / "infra/k8s/go-service.yaml").read_text())
          if d and d.get("kind") == "Deployment"][0]
    env = {e["name"]: e.get("value") for e in go["spec"]["template"]["spec"]["containers"][0]["env"]}
    assert "CORE_SCORE_URL" in env and env.get("EDGE_FALLBACK_REVIEW_AMOUNT")
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]["sentinel-go"]["environment"]
    assert "EDGE_FALLBACK_REVIEW_AMOUNT" in compose
    values = yaml.safe_load((ROOT / "infra/helm/sentinel-ng/values.yaml").read_text())
    assert values["edge"]["fallbackReviewAmount"]


# ── Model promotion needs evidence ──────────────────────────────────────────


def test_a_better_point_estimate_on_a_handful_of_cases_is_not_enough():
    import random

    from app.model_registry import pr_auc_gain_interval

    # 6 fraud in 200, model and rules independent noise with a faint signal: where the model happens to come
    # out ahead, that lead is luck, and the interval must say so by including zero
    y = [1] * 6 + [0] * 194
    for seed in range(50):
        rng = random.Random(seed)
        rules = [rng.random() + (0.1 if label else 0) for label in y]
        model = [rng.random() + (0.1 if label else 0) for label in y]
        weak = pr_auc_gain_interval(y, model, rules)
        if weak["gain"] > 0:
            break
    assert weak["gain"] > 0 and weak["low"] <= 0, weak
    rng = random.Random(3)
    # A real, large difference on enough cases clears it
    y = [1] * 60 + [0] * 540
    rules = [rng.random() for _ in y]
    model = [(0.6 if label else 0) + 0.4 * rng.random() for label in y]
    strong = pr_auc_gain_interval(y, model, rules)
    assert strong["low"] > 0


def test_unreviewed_payments_never_count_as_confirmed_outcomes():
    from fastapi.testclient import TestClient

    from app.main import app
    from tests.test_platform_v24 import MASTER, _seed_outcomes

    _seed_outcomes()   # about 60% of non-fraud payments are never reviewed
    client = TestClient(app)
    m = client.post("/v1/admin/models/train", json={"days": 90, "maturity_days": 0}, headers=MASTER).json()
    evaluated, held_out = map(int, re.match(r"(\d+) confirmed outcomes of (\d+) held out",
                                            m["metrics"]["evaluated_on"]).groups())
    assert 0 < evaluated < held_out, m["metrics"]["evaluated_on"]
    assert m["metrics"]["label_sources"]["unreviewed_legit"] > 0
    assert m["metrics"]["model"]["n"] == evaluated


def test_the_promotion_minimum_is_not_a_handful():
    source = (ROOT / "sentinel-ng-core/app/model_registry.py").read_text()
    default = int(re.search(r'os\.getenv\("MODEL_MIN_TEST_FRAUD", "(\d+)"\)', source).group(1))
    assert default >= 30


# ── Found by the walkthrough: no verdict without evidence ───────────────────


def test_an_invisible_or_unknown_payment_gets_no_invented_verdict():
    import uuid

    from fastapi.testclient import TestClient

    from app.main import app
    from tests.test_platform_v24 import MASTER, txn

    client = TestClient(app)

    def bank_key(bank):
        return {"X-Sentinel-Key": client.post("/v1/admin/api-keys/", headers=MASTER, params={
            "name": f"adm-{bank}", "scopes": "admin,score,read,write", "tenant_id": bank}).json()["key"]}

    a, b = bank_key(f"BKA-{uuid.uuid4().hex[:6]}"), bank_key(f"BKB-{uuid.uuid4().hex[:6]}")
    body = txn()
    assert client.post("/v1/score", json=body, headers=a).status_code == 200
    assert client.get(f"/v1/investigate/{body['transaction_id']}", headers=a).status_code == 200
    other = client.get(f"/v1/investigate/{body['transaction_id']}", headers=b)
    assert other.status_code == 404, other.text          # not "no anomalies, fits the baseline"
    assert client.get("/v1/investigate/NEVER_SEEN_1", headers=MASTER).status_code == 404
    adhoc = client.get("/v1/investigate/NEVER_SEEN_2?score=70&flags=MULE_ACCOUNT", headers=MASTER)
    assert adhoc.status_code == 200 and adhoc.json()["narrative"].startswith("No stored record")


# ── From the independent review of these corrections ─────────────────────────

def _rules_picked_world(seed=3, n=60_000, prevalence=0.005, false_alert_rate=0.024):
    """Rules alert on half the fraud (at about 10% precision by default); analysts review the alerts and 60% of
    missed fraud is disputed. So confirmed outcomes are the rules' alerts plus disputed misses."""
    import numpy as np

    rng = np.random.default_rng(seed)
    y = (rng.random(n) < prevalence).astype(int)
    alerted = np.where(y == 1, rng.random(n) < 0.5, rng.random(n) < false_alert_rate)
    rules = np.where(alerted, 60 + 40 * rng.random(n), 40 * rng.random(n))
    confirmed = alerted | ((y == 1) & (rng.random(n) < 0.6))
    return y, rules, confirmed


def _split(y, model, rules, mask):
    ids = list(range(len(y)))
    pick = lambda a: [a[i] for i in ids if mask[i]]
    return {"y": pick(list(y)), "model": pick(list(model)), "rules": pick(list(rules)), "clusters": pick(ids)}


@pytest.mark.parametrize("world", [
    {},                                                                   # 0.5% fraud, rules ~10% precise
    {"n": 300_000, "prevalence": 0.001, "false_alert_rate": 0.05},        # 0.1% fraud, rules ~1% precise
], ids=["common-fraud", "rare-fraud"])
def test_a_model_ranking_against_the_rules_is_not_promoted(world):
    import numpy as np
    from app.model_registry import promotion_gate

    y, rules, confirmed = _rules_picked_world(**world)
    inverted = -rules + np.random.default_rng(1).random(len(y))
    everyone = np.ones(len(y), dtype=bool)
    gate = promotion_gate(_split(y, inverted, rules, confirmed), _split(y, inverted, rules, everyone), rounds=150)
    # On confirmed outcomes alone it looks better (this is the bias): the population check stops it
    assert gate["confirmed"]["low"] > 0
    assert not gate["passed"] and "all matured payments" in gate["reason"]


def test_a_model_better_everywhere_passes_both_checks():
    import numpy as np
    from app.model_registry import promotion_gate

    y, rules, confirmed = _rules_picked_world()
    better = rules + 80 * y * (np.random.default_rng(2).random(len(y)) < 0.8)
    everyone = np.ones(len(y), dtype=bool)
    gate = promotion_gate(_split(y, better, rules, confirmed), _split(y, better, rules, everyone), rounds=150)
    assert gate["passed"], gate["reason"]


def test_the_fast_bootstrap_computes_sklearns_average_precision():
    import numpy as np
    from sklearn.metrics import average_precision_score
    from app.model_registry import _ranking, _weighted_ap

    rng = np.random.default_rng(1)
    for _ in range(5):
        y = (rng.random(3000) < 0.05).astype(float)
        scores = np.round(rng.random(3000) * 20) / 20 + 0.1 * y          # with ties
        weights = rng.integers(0, 4, 3000).astype(float)
        assert abs(_weighted_ap(y, _ranking(scores), weights) - average_precision_score(y, scores, sample_weight=weights)) < 1e-9


def test_a_bank_sized_hold_out_is_judged_in_seconds():
    import time
    import numpy as np
    from app.model_registry import pr_auc_gain_interval

    rng = np.random.default_rng(0)
    n = 200_000
    y = (rng.random(n) < 0.003).astype(int)
    started = time.monotonic()
    pr_auc_gain_interval(list(y), list(rng.random(n) + 0.3 * y), list(rng.random(n) + 0.2 * y), rounds=100,
                         clusters=list(rng.integers(0, 80_000, n)))
    assert time.monotonic() - started < 15, "training answers in the request: the gate must stay fast"


def test_clustered_fraud_widens_the_interval():
    import numpy as np
    from app.model_registry import pr_auc_gain_interval

    rng = np.random.default_rng(5)
    # 12 mule receivers with 20 fraudulent payments each; the model catches some rings and misses others
    ring_quality = rng.random(12) < 0.5
    y, model, rules, receivers = [], [], [], []
    for r in range(12):
        for _ in range(20):
            y.append(1)
            model.append(rng.random() + (1.5 if ring_quality[r] else 0.0))
            rules.append(rng.random() + 0.5)
            receivers.append(f"MULE{r}")
    for i in range(3000):
        y.append(0)
        model.append(rng.random())
        rules.append(rng.random())
        receivers.append(f"SHOP{i}")
    rows = pr_auc_gain_interval(y, model, rules, rounds=300)
    by_receiver = pr_auc_gain_interval(y, model, rules, rounds=300, clusters=receivers)
    assert by_receiver["high"] - by_receiver["low"] > 1.5 * (rows["high"] - rows["low"])


def test_a_rejected_model_cant_be_promoted_by_retiring_it_first():
    import json
    import uuid
    from sqlmodel import Session
    from app.database import engine, init_db
    from app.model_registry import ModelVersion, model_registry

    init_db()
    with Session(engine) as session:
        mv = ModelVersion(version=f"m-rej-{uuid.uuid4().hex[:6]}", status="rejected", algorithm="test",
                          metrics=json.dumps({"gate": {"passed": False}}), notes="not better")
        session.add(mv)
        session.commit()
        model_registry.retire(session, mv.version)
        with pytest.raises(PermissionError):
            model_registry.promote(session, mv.version, "bob")
        # A model from before the gate was recorded needs an explicit, audited override too
        old = ModelVersion(version=f"m-old-{uuid.uuid4().hex[:6]}", status="candidate", algorithm="test")
        session.add(old)
        session.commit()
        with pytest.raises(PermissionError):
            model_registry.promote(session, old.version, "bob")


def test_the_chart_gives_rules_only_edges_their_fallback_amount_too():
    # Production edges need it in both modes (config.go); a rules-only chart without it crash-loops
    chart = (ROOT / "infra/helm/sentinel-ng/templates/edge.yaml").read_text()
    branch = chart.index("{{- if .Values.edge.rulesOnly }}")
    end = chart.index("{{- end }}", branch)
    assert "EDGE_FALLBACK_REVIEW_AMOUNT" in chart and "EDGE_FALLBACK_REVIEW_AMOUNT" not in chart[branch:end]
