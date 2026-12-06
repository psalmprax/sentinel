"""docs/FEATURE_MAP.yaml claims no more than its evidence: every cited file, test and walkthrough step exists,
and a feature's maturity is no higher than its suites' recorded runs allow."""
from pathlib import Path
import re

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
MAP = yaml.safe_load((ROOT / "docs" / "FEATURE_MAP.yaml").read_text())
SUITES = MAP["suites"]
FEATURES = MAP["features"]
LEVELS = ["implemented", "tested", "walkthrough_verified", "production_verified"]
WALK_STEPS = set(re.findall(r'^@step\("([a-z0-9_]+)"', (ROOT / "scripts" / "feature_walkthrough.py").read_text(), re.M))


def _ran(suite: str) -> bool:
    return bool(SUITES[suite].get("last_run"))


def _cite(entry):
    """(suite, ref, config) of one cited test: {suite: ref} plus an optional config: true."""
    (suite, ref), = ((k, v) for k, v in entry.items() if k != "config")
    return suite, ref, bool(entry.get("config"))


def _evidence_level(feature) -> str:
    level = "implemented"
    # Only a test of the behaviour, in a suite that has run, counts; a configuration check proves no behaviour
    if any(_ran(suite) and not config for suite, _, config in map(_cite, feature.get("tests") or [])):
        level = "tested"
        if feature.get("walkthrough") and _ran("walkthrough"):
            level = "walkthrough_verified"
            if feature.get("production_evidence"):
                level = "production_verified"
    return level


def test_feature_ids_are_unique_and_levels_known():
    ids = [f["id"] for f in FEATURES]
    assert len(ids) == len(set(ids))
    for f in FEATURES:
        assert f["maturity"] in LEVELS, f["id"]


def test_a_suite_without_a_run_says_why():
    for name, suite in SUITES.items():
        assert suite.get("last_run") or suite.get("why_not_run"), name


@pytest.mark.parametrize("feature", FEATURES, ids=lambda f: f["id"])
def test_cited_code_exists(feature):
    assert feature["code"], "a feature cites the code that does it"
    for path in feature["code"]:
        assert (ROOT / path).exists(), path


@pytest.mark.parametrize("feature", FEATURES, ids=lambda f: f["id"])
def test_cited_tests_exist(feature):
    for cite in feature.get("tests") or []:
        suite, ref, _ = _cite(cite)
        assert suite in SUITES, suite
        path, name = ref.split("::")
        source = (ROOT / path).read_text()
        pattern = rf"^func {name}\(" if path.endswith(".go") else rf"^\s*(async\s+)?def {name}\("
        assert re.search(pattern, source, re.M), ref


@pytest.mark.parametrize("feature", FEATURES, ids=lambda f: f["id"])
def test_cited_walkthrough_steps_exist(feature):
    for step in feature.get("walkthrough") or []:
        assert step in WALK_STEPS, step


@pytest.mark.parametrize("feature", FEATURES, ids=lambda f: f["id"])
def test_maturity_is_not_above_the_evidence(feature):
    claimed, proven = LEVELS.index(feature["maturity"]), LEVELS.index(_evidence_level(feature))
    assert claimed <= proven, f"{feature['id']} claims {feature['maturity']}, evidence supports {_evidence_level(feature)}"


def test_every_walkthrough_step_proves_some_feature():
    cited = {s for f in FEATURES for s in f.get("walkthrough") or []}
    assert WALK_STEPS - cited == set(), "a walkthrough step that no feature cites proves nothing on the map"


def test_nothing_claims_production_without_evidence():
    for f in FEATURES:
        if f["maturity"] == "production_verified":
            assert f.get("production_evidence"), f["id"]


def test_a_configuration_check_proves_no_behaviour():
    configured = {"tests": [{"core_python": "sentinel-ng-core/tests/test_feature_map.py::test_feature_ids_are_unique_and_levels_known",
                             "config": True}]}
    assert _evidence_level(configured) == "implemented"


def test_suite_runs_name_their_commit():
    for name, suite in SUITES.items():
        if suite.get("last_run"):
            assert re.fullmatch(r"[0-9a-f]{7,40}", str(suite["last_run"].get("commit", ""))), name


def test_the_checker_catches_an_overclaim():
    unrun = {"id": "x", "maturity": "tested", "code": ["README.md"],
             "tests": [{"go_edge": "sentinel-ng-go/core_test.go::TestCoreDecisionIsReturned"}]}
    if not _ran("go_edge"):
        assert _evidence_level(unrun) == "implemented"
    assert _evidence_level({"tests": [], "walkthrough": ["health"]}) == "implemented"


def test_ci_re_proves_the_walkthrough_and_the_suites():
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())["jobs"]
    runs = lambda job: "\n".join(str(s.get("run", "")) for s in jobs[job]["steps"])
    assert "scripts/feature_walkthrough.py" in runs("walkthrough")
    assert "go test" in runs("go-service")
    assert "pytest" in runs("python-tests")
