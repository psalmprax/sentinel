"""Model artifacts: draft -> pending -> approved (four eyes in production) -> deployed atomically -> reloaded."""
import pickle

import pytest

from app import ml_pipeline, model_governance as mg


def _artifact(path, weight):
    model = {"fraud_means": [0.0], "legit_means": [0.0], "weights": [weight] * len(ml_pipeline.FEATURE_NAMES)}
    path.write_bytes(pickle.dumps({"model": model, "type": "statistical_fallback", "data_source": "test"}))
    return path


@pytest.fixture
def serving(tmp_path, monkeypatch):
    target = tmp_path / "fraud_classifier_v1.pkl"
    monkeypatch.setattr(ml_pipeline, "MODEL_PATH", target)
    monkeypatch.setenv("MODEL_RELOAD_SECONDS", "0")
    return target


def _approved(tmp_path, name, weight, creator="trainer", approver="reviewer"):
    record = mg.model_governance.register(name="ml_classifier", artifact_path=_artifact(tmp_path / name, weight),
                                          created_by=creator)
    if record["status"] != "APPROVED":
        mg.model_governance.transition(record["id"], mg.ModelStatus.PENDING_APPROVAL, creator)
        record = mg.model_governance.transition(record["id"], mg.ModelStatus.APPROVED, approver)
    return record


def test_four_eyes_in_production(tmp_path, monkeypatch):
    monkeypatch.setenv("ENV", "production")
    record = mg.model_governance.register(name="ml_classifier", artifact_path=_artifact(tmp_path / "c.pkl", 1.0),
                                          created_by="alice")
    assert record["status"] == "DRAFT"
    mg.model_governance.transition(record["id"], mg.ModelStatus.PENDING_APPROVAL, "alice")
    with pytest.raises(ValueError, match="four-eyes"):
        mg.model_governance.transition(record["id"], mg.ModelStatus.APPROVED, "alice")
    assert mg.model_governance.transition(record["id"], mg.ModelStatus.APPROVED, "bob")["approved_by"] == "bob"


def test_deploy_replaces_serving_file_retires_previous_and_workers_reload(tmp_path, serving):
    first = _approved(tmp_path, "v1.pkl", 1.0)
    mg.model_governance.deploy(first["id"], "ops")
    trainer = ml_pipeline.FraudModelTrainer()
    high = [1.0] * len(ml_pipeline.FEATURE_NAMES)
    assert trainer.predict_proba(high) > 0.99                       # v1 serving

    second = _approved(tmp_path, "v2.pkl", -1.0)
    # Approving v2 must not make v1's file fail verification before v2 is deployed
    assert mg.load_verified_artifact(serving, "ml_classifier")["model"]["weights"][0] == 1.0
    deployed = mg.model_governance.deploy(second["id"], "ops")
    assert deployed["deployed_by"] == "ops" and deployed["deployed_at"]
    assert serving.read_bytes() == (tmp_path / "v2.pkl").read_bytes()
    assert {r["id"]: r["status"] for r in mg.model_governance.list_records("ml_classifier")}[first["id"]] == "RETIRED"
    import os
    os.utime(serving, ns=(serving.stat().st_atime_ns, serving.stat().st_mtime_ns + 1_000_000))
    assert trainer.predict_proba(high) < 0.01                      # the same worker now serves v2


def test_deploy_refuses_unapproved_or_tampered(tmp_path, serving, monkeypatch):
    monkeypatch.setenv("ENV", "production")
    draft = mg.model_governance.register(name="ml_classifier", artifact_path=_artifact(tmp_path / "d.pkl", 1.0),
                                         created_by="alice")
    with pytest.raises(ValueError, match="only APPROVED"):
        mg.model_governance.deploy(draft["id"], "ops")
    monkeypatch.setenv("ENV", "development")
    record = _approved(tmp_path, "t.pkl", 1.0)
    (tmp_path / "t.pkl").write_bytes(b"tampered")
    with pytest.raises(ValueError, match="no longer matches"):
        mg.model_governance.deploy(record["id"], "ops")


def test_production_refuses_a_retired_or_unknown_file(tmp_path, serving, monkeypatch):
    old = _approved(tmp_path, "old.pkl", 1.0)
    mg.model_governance.deploy(old["id"], "ops")
    new = _approved(tmp_path, "new.pkl", -1.0)
    mg.model_governance.deploy(new["id"], "ops")
    serving.write_bytes((tmp_path / "old.pkl").read_bytes())          # someone copies the retired file back
    monkeypatch.setenv("ENV", "production")
    with pytest.raises(mg.UnverifiedArtifactError):
        mg.load_verified_artifact(serving, "ml_classifier")


def test_deploy_route_uses_the_authenticated_identity(tmp_path, serving):
    import os

    from fastapi.testclient import TestClient

    from app.main import app
    record = _approved(tmp_path, "r.pkl", 1.0)
    client = TestClient(app)
    r = client.post(f"/v1/admin/model-artifacts/{record['id']}/deploy",
                    headers={"X-Sentinel-Key": os.environ["SENTINEL_API_KEY"]})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "DEPLOYED" and r.json()["model"]["deployed_by"]
