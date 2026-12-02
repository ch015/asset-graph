"""Read-only Kubernetes collection through `kubectl get` (DESIGN.md §18.4).

Safety rules, enforced here and by tests:
- the only kubectl verbs used are `get` and `version`; the argument list is fixed and run
  without a shell;
- Secrets are never requested (`RESOURCES` has no secrets; a test checks this). Workloads'
  Secret *references* come from the Pod specs;
- the kubeconfig context is used as given; nothing is written to the cluster.

Validated against a local kind cluster only (README "실사용 검증"); not run against a
remote or production cluster by the authors.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

from asset_graph.triage import InputError

RESOURCES = (
    "namespaces", "pods", "deployments.apps", "statefulsets.apps", "daemonsets.apps",
    "replicasets.apps", "jobs.batch", "cronjobs.batch", "services", "ingresses.networking.k8s.io",
    "networkpolicies.networking.k8s.io", "serviceaccounts", "roles.rbac.authorization.k8s.io",
    "rolebindings.rbac.authorization.k8s.io", "clusterroles.rbac.authorization.k8s.io",
    "clusterrolebindings.rbac.authorization.k8s.io",
)
OPTIONAL = ("httproutes.gateway.networking.k8s.io",)
ALLOWED_VERBS = frozenset({"get", "version"})


def _kubectl_base(kubectl: str, kubeconfig: str | None, context: str | None) -> list[str]:
    exe = shutil.which(kubectl)
    if exe is None:
        raise InputError(f"{kubectl}: not found on PATH")
    base = [exe]
    if kubeconfig:
        base += ["--kubeconfig", kubeconfig]
    if context:
        base += ["--context", context]
    return base


def _run(argv: list[str], verb: str, timeout: float) -> subprocess.CompletedProcess:
    if verb not in ALLOWED_VERBS:
        raise ValueError(f"refusing kubectl verb {verb!r}")
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def collect(out: Path, kubeconfig: str | None = None, context: str | None = None,
            kubectl: str = "kubectl", timeout: float = 120.0, log=print) -> dict:
    base = _kubectl_base(kubectl, kubeconfig, context)
    items: list[dict] = []
    report: dict = {"collected_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
                    "context": context, "resources": {}}
    ver = _run(base + ["version", "-o", "json"], "version", timeout)
    if ver.returncode == 0:
        try:
            v = json.loads(ver.stdout)
            report["server_version"] = (v.get("serverVersion") or {}).get("gitVersion")
            report["client_version"] = (v.get("clientVersion") or {}).get("gitVersion")
        except ValueError:
            pass
    for res in RESOURCES + OPTIONAL:
        argv = base + ["get", res, "--all-namespaces", "-o", "json",
                       f"--request-timeout={int(timeout)}s"]
        p = _run(argv, "get", timeout + 10)
        if p.returncode != 0:
            msg = p.stderr.strip().splitlines()[-1] if p.stderr.strip() else "error"
            if res in OPTIONAL and ("doesn't have a resource type" in p.stderr
                                    or "the server doesn't have" in p.stderr):
                report["resources"][res] = "not installed"
                continue
            if "forbidden" in p.stderr.lower():
                report["resources"][res] = "forbidden"
                log(f"warning: no permission to list {res}; continuing without it")
                continue
            raise InputError(f"kubectl get {res} failed: {msg}")
        doc = json.loads(p.stdout)
        got = doc.get("items") or []
        kind = None
        for o in got:
            if o.get("kind") == "Secret":  # never expected; defence in depth
                o.pop("data", None)
                o.pop("stringData", None)
            kind = kind or o.get("kind")
        items += got
        report["resources"][res] = len(got)
        log(f"{res}: {len(got)}")
    doc = {"apiVersion": "v1", "kind": "List", "items": items,
           "metadata": {"annotations": {"asset-graph/collect": json.dumps(report,
                                                                          sort_keys=True)}}}
    Path(out).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return report
