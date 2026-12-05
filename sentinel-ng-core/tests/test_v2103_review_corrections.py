"""2.10.3: each correction from the external reviews, kept as a check so it can't come back."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]


def _current_docs():
    """Docs that describe the system as it is: not historical documents, not the changelog's history."""
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), *sorted((ROOT / "sdk").glob("*/README.md"))]:
        text = path.read_text(encoding="utf-8")
        if path.name == "CHANGELOG.md" or "**Historical document.**" in text[:600]:
            continue
        yield path, text


# Claims that need independent evidence. A line may mention them only to say they are not (yet) true.
UNPROVEN = [
    r"PCI[ -]DSS Level 1",
    r"\b(PCI|CBN|NDPR|NDPA|GDPR|SOC ?2|ISO ?27001|DORA)\b[^.|\n]{0,25}\b(compliant|certified)\b",
    r"millions? of transactions",
    r"\b\d{1,3}(,\d{3})+ ?TPS\b",
    r"\b(guarantee[sd]?|100% (detection|accuracy)|zero false positives)\b",
]
NEGATIONS = re.compile(r"\bnot\b|\bno\b|n't\b|\bnever\b|\bneeds?\b|\bwithout\b|\btarget|\bgoal|\brequire", re.I)


def test_current_docs_make_no_unproven_certification_or_capacity_claims():
    found = []
    for path, text in _current_docs():
        for n, line in enumerate(text.splitlines(), 1):
            for pattern in UNPROVEN:
                if re.search(pattern, line, re.I) and not NEGATIONS.search(line):
                    found.append(f"{path.relative_to(ROOT)}:{n}: {line.strip()[:120]}")
    assert not found, "Unproven claims (say what is measured or assessed, or that it isn't):\n" + "\n".join(found)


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


def test_unreviewed_payments_train_but_never_judge_a_model():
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
