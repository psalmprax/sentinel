#!/usr/bin/env python3
"""
Offline structural validation of infra/k8s manifests.

Checks per document:
- Parses as YAML; has apiVersion, kind, metadata.name
- Deployment/StatefulSet: selector.matchLabels matches template labels;
  containers declare probes referencing declared ports; images are pinned
  (no :latest); application images carry the release version (APP_VERSION); every container
  has resource limits
- Helm values/Chart and the Go edge's version match APP_VERSION
- Service: selector matches at least one workload's labels in the same file
Exits non-zero on any failure so CI can gate on it.
"""
import re
import sys
from pathlib import Path

import yaml

# The release the manifests must deploy: the core's APP_VERSION. Every application image carries it.
APP_VERSION = re.search(r'APP_VERSION = "([^"]+)"', (Path(__file__).resolve().parent.parent
                                                      / "sentinel-ng-core/app/config.py").read_text()).group(1)
APP_IMAGES = {"backend", "worker", "gateway", "frontend", "go-ingestion"}


class _NoDuplicateKeys(yaml.SafeLoader):
    """YAML keeps the last of two equal keys without a word; in a manifest that silently drops settings."""


def _mapping(loader, node, deep=False):
    keys = [loader.construct_object(k, deep=deep) for k, _ in node.value]
    dupes = sorted({str(k) for k in keys if keys.count(k) > 1})
    if dupes:
        raise yaml.constructor.ConstructorError(None, None, f"duplicate keys {dupes}", node.start_mark)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_NoDuplicateKeys.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def fail(msg: str, errors: list):
    errors.append(msg)


def validate_file(path: Path) -> list:
    errors = []
    workloads = []  # (name, labels)
    service_selectors = []  # (service_name, selector)

    try:
        docs = [d for d in yaml.load_all(path.read_text(), Loader=_NoDuplicateKeys) if d]
    except yaml.YAMLError as exc:
        return [f"{path.name}: invalid YAML: {exc}"]

    for i, doc in enumerate(docs, start=1):
        ref = f"{path.name}#doc{i}"
        kind = doc.get("kind")
        name = doc.get("metadata", {}).get("name")
        if not kind or not name:
            fail(f"{ref}: missing kind/metadata.name", errors)
            continue
        if doc.get("apiVersion") is None:
            fail(f"{ref}: missing apiVersion", errors)

        if kind in ("Deployment", "StatefulSet"):
            spec = doc.get("spec", {})
            selector = spec.get("selector", {}).get("matchLabels", {})
            labels = spec.get("template", {}).get("metadata", {}).get("labels", {})
            if not selector or not all(labels.get(k) == v for k, v in selector.items()):
                fail(f"{ref}: Deployment {name}: selector not satisfied by template labels", errors)
            pod_spec = spec.get("template", {}).get("spec", {})
            ports = set()
            for c in pod_spec.get("containers", []):
                image = c.get("image", "")
                if image.endswith(":latest") or ":" not in image.split("/")[-1]:
                    fail(f"{ref}: container '{c.get('name')}' image not pinned: {image}", errors)
                repo, _, tag = image.rpartition(":")
                if repo.split("/")[-1] in APP_IMAGES and tag != APP_VERSION:
                    fail(f"{ref}: {image} is not the release being shipped ({APP_VERSION})", errors)
                if not (c.get("resources") or {}).get("limits"):
                    fail(f"{ref}: container '{c.get('name')}' has no resource limits", errors)
                for p in c.get("ports", []) or []:
                    ports.add(p.get("containerPort"))
                for probe_key in ("livenessProbe", "readinessProbe"):
                    probe = c.get(probe_key)
                    if not probe:
                        continue
                    http_port = probe.get("httpGet", {}).get("port")
                    if http_port is not None and http_port not in ports:
                        fail(
                            f"{ref}: container '{c.get('name')}' {probe_key} targets "
                            f"undeclared port {http_port}",
                            errors,
                        )
            workloads.append((labels, name))

        elif kind == "Service":
            selector = doc.get("spec", {}).get("selector", {})
            if selector:
                service_selectors.append((selector, name))

    # Cross-check service selectors against workloads defined in this file.
    for selector, svc_name in service_selectors:
        matched = any(
            all(wl_labels.get(k) == v for k, v in selector.items())
            for wl_labels, _ in workloads
        )
        if not matched:
            fail(
                f"{path.name}: Service '{svc_name}' selects no workload in the same file",
                errors,
            )

    return errors


def release_errors() -> list:
    """Helm and the Go edge must describe the same release as the core."""
    errors = []
    root = Path(__file__).resolve().parent.parent
    values = yaml.safe_load((root / "infra/helm/sentinel-ng/values.yaml").read_text())
    chart = yaml.safe_load((root / "infra/helm/sentinel-ng/Chart.yaml").read_text())
    if str(values.get("image", {}).get("tag")) != APP_VERSION:
        errors.append(f"helm values image.tag {values.get('image', {}).get('tag')} != {APP_VERSION}")
    if str(chart.get("appVersion")) != APP_VERSION:
        errors.append(f"helm Chart appVersion {chart.get('appVersion')} != {APP_VERSION}")
    go = re.search(r'serviceVersion = "([^"]+)"', (root / "sentinel-ng-go/main.go").read_text())
    if not go or go.group(1) != APP_VERSION:
        errors.append(f"Go edge serviceVersion {go.group(1) if go else '?'} != {APP_VERSION}")
    return errors


def main() -> int:
    base = Path(__file__).parent / "k8s"
    all_errors = release_errors()
    files = sorted(base.glob("*.yaml")) if base.exists() else []
    if not files:
        print("No manifests found under infra/k8s")
        return 1

    for path in files:
        errs = validate_file(path)
        status = "OK  " if not errs else "FAIL"
        print(f"{status} {path.name}")
        all_errors.extend(errs)

    for err in all_errors:
        print(f"  - {err}")

    print(f"\n{len(files)} manifests, {len(all_errors)} problems")
    return 1 if all_errors else 0


if __name__ == "__main__":
    sys.exit(main())
