"""Read-only Kubernetes collection through `kubectl get` (DESIGN.md §18.4).

Safety rules, enforced here and by tests:
- the only kubectl verbs used are `get` and `version`; the argument list is fixed and run
  without a shell;
- Secrets are never requested (`RESOURCES` has no secrets; a test checks this). Workloads'
  Secret *references* come from the Pod specs;
- the kubeconfig context is used as given; nothing is written to the cluster;
- the guard checks the command line itself (verb and no `--raw`), not a label;
- the output drops what may hold plain-text credentials and is not used: `env[].value`
  (replaced by a marker; `valueFrom` references are kept), the
  `kubectl.kubernetes.io/last-applied-configuration` annotation and `managedFields`
  (review v0.3 m-07). Treat the file as sensitive anyway: it lists your workloads.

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
REDACTED = "(removed by asset-graph collect-k8s)"
_DROP_ANNOTATIONS = ("kubectl.kubernetes.io/last-applied-configuration",)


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


def _verb_of(argv: list[str]) -> str | None:
    """The kubectl subcommand: the first argument after the global flags we pass."""
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in ("--kubeconfig", "--context"):
            i += 2
            continue
        if a.startswith("-"):
            return None  # a flag before the verb is never something we pass
        return a
    return None


def _run(argv: list[str], verb: str, timeout: float) -> subprocess.CompletedProcess:
    actual = _verb_of(argv)
    if verb not in ALLOWED_VERBS or actual != verb or any(a.startswith("--raw") for a in argv):
        raise ValueError(f"refusing kubectl command line {argv[1:]!r} (allowed verbs: "
                         f"{sorted(ALLOWED_VERBS)})")
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def _scrub(o):
    """Remove plain-text values that are never used (see module docstring)."""
    if isinstance(o, list):
        for x in o:
            _scrub(x)
    elif isinstance(o, dict):
        md = o.get("metadata")
        if isinstance(md, dict):
            md.pop("managedFields", None)
            ann = md.get("annotations")
            if isinstance(ann, dict):
                for k in _DROP_ANNOTATIONS:
                    ann.pop(k, None)
        env = o.get("env")
        if isinstance(env, list):
            for e in env:
                if isinstance(e, dict) and "value" in e:
                    e["value"] = REDACTED
        for k, v in o.items():
            if k != "env":
                _scrub(v)
    return o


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
        got = _scrub(doc.get("items") or [])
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
