"""2.10.3: the edge's schema is migrated by its own step, before the edge rolls out, on every deployment path.

Corrections from the independent review of the edge migration, each kept as a check:
- the edge must not change its schema at start-up in production (replicas, PgBouncer, old edges still serving);
- the migration connects directly, not through PgBouncer;
- it runs after the core's migration and before the edge, in Kubernetes, Helm, Compose and the kind smoke.
"""
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[2]
GO = ROOT / "sentinel-ng-go"


def _read(rel: str) -> str:
    return (ROOT / rel).read_text()


def test_production_start_up_only_checks_the_schema():
    src = (GO / "database.go").read_text()
    init = src[src.index("func InitDB()"):src.index("func openDB(")]
    production = init[init.index("if isProduction() {\n\t\tif err := prepareEdgeTables"):init.index("} else if")]
    assert "prepareEdgeTables(DB" in production
    assert "migrateEdgeTables" not in production
    assert "sentinel-go migrate" in production, "the refusal must say what to run"


def test_the_migrate_command_runs_before_any_serving_config_is_required():
    main = (GO / "main.go").read_text()
    body = main[main.index("func main()"):]
    assert body.index('os.Args[1] == "migrate"') < body.index("validateRuntimeConfig()")


def test_the_migration_is_one_transaction_with_a_transaction_scoped_lock():
    src = (GO / "migrate.go").read_text()
    assert "pg_advisory_xact_lock" in src
    assert "pg_advisory_lock(" not in src, "a session lock is unsafe through PgBouncer in transaction mode"
    assert "IN ACCESS EXCLUSIVE MODE" in src and "lock_timeout" in src
    # No default bank: a pre-2.10.3 edge still running must fail its writes, not write rows of no bank
    assert "SET DEFAULT" not in src and "DROP DEFAULT" in src
    prepare = src[src.index("func prepareEdgeTables("):src.index("func lockMigration(")]
    assert "lockMigration(" not in prepare and "applyDecision(" not in prepare, "start-up must change nothing"
    body = src[src.index("func migrateEdgeTables("):src.index("func prepareEdgeTables(")]
    # The decision is taken before the first schema change
    assert body.index("chooseDecision(") < body.index("migrateTable(") < body.index("AutoMigrate(")


def test_kubernetes_job_uses_the_direct_connection():
    job = yaml.safe_load(_read("infra/k8s/edge-migrate-job.yaml"))
    container = job["spec"]["template"]["spec"]["containers"][0]
    assert container["command"] == ["sentinel-go", "migrate"]
    env = {e["name"]: e for e in container["env"]}
    assert env["DATABASE_URL"]["valueFrom"]["secretKeyRef"]["key"] == "database-direct-url"
    assert {"EDGE_TENANT_ID", "EDGE_LEGACY_ROWS"} <= set(env)
    edge = next(d for d in yaml.safe_load_all(_read("infra/k8s/go-service.yaml")) if d and d.get("kind") == "Deployment")
    edge_container = edge["spec"]["template"]["spec"]["containers"][0]
    assert container["image"] == edge_container["image"], "the Job must migrate with the edge's own version"
    edge_bank = next(e for e in edge_container["env"] if e["name"] == "EDGE_TENANT_ID")["value"]
    assert env["EDGE_TENANT_ID"]["value"] == edge_bank, "the Job must migrate for the edge's own bank"
    header = _read("infra/k8s/edge-migrate-job.yaml")
    assert header.index("--replicas=0") < header.index("kubectl apply -f infra/k8s/edge-migrate-job.yaml")


def test_helm_stops_an_older_edge_before_the_migrations():
    hook = _read("infra/helm/sentinel-ng/templates/edge-stop-hook.yaml")
    core = _read("infra/helm/sentinel-ng/templates/migrate-job.yaml")
    weights = [int(w) for w in re.findall(r'helm.sh/hook-weight: "(-?\d+)"', hook)]
    core_weight = int(re.search(r'helm.sh/hook-weight: "(-?\d+)"', core).group(1))
    assert weights and max(weights) < core_weight
    assert "helm.sh/hook: pre-upgrade" in hook and "pre-install" not in hook
    assert '"--replicas=0"' in hook and '"--for=delete"' in hook
    assert "/bin/sh" not in hook, "kubectl images are often distroless"
    assert 'semverCompare "<2.10.3-0"' in hook
    values = yaml.safe_load(_read("infra/helm/sentinel-ng/values.yaml"))
    assert values["edge"]["stopBeforeMigration"] == "auto" and values["migrations"]["kubectlImage"]


def test_helm_runs_the_edge_migration_after_the_core_and_before_the_edge():
    core = _read("infra/helm/sentinel-ng/templates/migrate-job.yaml")
    edge = _read("infra/helm/sentinel-ng/templates/edge-migrate-job.yaml")
    weight = lambda t: int(re.search(r'helm.sh/hook-weight: "(-?\d+)"', t).group(1))
    assert "pre-upgrade" in edge and weight(edge) > weight(core)
    assert '"database-direct-url"' in edge and 'command: ["sentinel-go", "migrate"]' in edge
    assert ".Values.edge.legacyRows" in edge
    assert "legacyRows:" in _read("infra/helm/sentinel-ng/values.yaml")


def test_compose_starts_the_edge_only_after_its_migration():
    services = yaml.safe_load(_read("docker-compose.yml"))["services"]
    migrate = services["edge-migrate"]
    assert migrate["command"] == ["sentinel-go", "migrate"]
    assert migrate["depends_on"]["backend"]["condition"] == "service_healthy"
    assert services["sentinel-go"]["depends_on"]["edge-migrate"]["condition"] == "service_completed_successfully"


def test_the_kind_smoke_migrates_the_edge_before_rolling_it_out():
    smoke = _read("infra/ci/kind-smoke.sh")
    assert smoke.index("job/sentinel-migrate --timeout") < smoke.index("job/sentinel-edge-migrate --timeout") \
        < smoke.index('"$K8S/go-service.yaml"')
