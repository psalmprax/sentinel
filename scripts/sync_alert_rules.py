#!/usr/bin/env python3
"""Write infra/k8s/alerts.yaml (PrometheusRule) and the Helm chart's copy from infra/prometheus/alerts.yml.

--check exits 1 when either copy is out of date (CI).
"""
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "infra/prometheus/alerts.yml"
HEADER = ("# Generated from infra/prometheus/alerts.yml by scripts/sync_alert_rules.py; edit that file, not this one.\n"
          "# Needs the Prometheus Operator (kube-prometheus-stack); the release label must match its ruleSelector.\n")
TARGETS = {
    ROOT / "infra/k8s/alerts.yaml": None,
    ROOT / "infra/helm/sentinel-ng/files/alerts.yml": "raw",
}


def render(kind):
    rules = yaml.safe_load(SOURCE.read_text())
    if kind == "raw":
        return HEADER.splitlines()[0] + "\n" + yaml.safe_dump(rules, sort_keys=False, width=120)
    doc = {"apiVersion": "monitoring.coreos.com/v1", "kind": "PrometheusRule",
           "metadata": {"name": "sentinel-alerts", "labels": {"app": "sentinel", "release": "prometheus"}},
           "spec": rules}
    return HEADER + yaml.safe_dump(doc, sort_keys=False, width=120)


def main(argv):
    stale = []
    for path, kind in TARGETS.items():
        text = render(kind)
        if "--check" in argv:
            if not path.exists() or path.read_text() != text:
                stale.append(str(path.relative_to(ROOT)))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    if stale:
        print("out of date (run scripts/sync_alert_rules.py):", ", ".join(stale))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
