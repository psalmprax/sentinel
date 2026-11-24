"""The distributed load-test tools: per-pod histograms merge into accurate percentiles."""
import importlib.util
import json
import random
from pathlib import Path

LOADTEST = Path(__file__).resolve().parents[2] / "loadtest"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, LOADTEST / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_merged_percentiles_match_the_exact_ones():
    bench, aggregate = _load("bench_score"), _load("aggregate")
    rng = random.Random(7)
    pods = [[rng.lognormvariate(4.5 + 0.2 * pod, 0.6) for _ in range(5000)] for pod in range(4)]
    text = "noise from kubectl\n" + "\n".join(json.dumps({
        "concurrency": 8, "duration_s": 60.0, "requests_ok": len(lat), "errors": 0, "status_codes": {"200": len(lat)},
        "throughput_tps": len(lat) / 60, "latency_ms": {"max": max(lat)},
        "histogram_ms": {"base": bench.HISTOGRAM_BASE, "counts": bench.histogram(lat)}}) for lat in pods)
    merged = aggregate.merge(aggregate.reports(text))
    exact = sorted(x for lat in pods for x in lat)
    assert merged["generators"] == 4 and merged["requests_ok"] == 20000 and merged["concurrency"] == 32
    for p, key in ((0.50, "p50"), (0.95, "p95"), (0.99, "p99")):
        true = exact[int(len(exact) * p)]
        assert abs(merged["latency_ms"][key] - true) / true < 0.03, (key, merged["latency_ms"][key], true)
