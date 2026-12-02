"""Throughput of `asset-graph triage` on large generated inputs (README "처리량").

    uv run python scripts/bench_triage.py --workloads 2000 --images 400 --findings 300 --out DIR

Writes a Kubernetes List (Deployments with Services, NetworkPolicies, RBAC), one Grype-format
JSON per image and a context file, then runs triage offline (no feeds; scanner values only)
and prints per-stage timings. The inputs are generated: they measure speed, not accuracy.
CVE IDs are drawn from the CVE-2099 range so they can never be mistaken for real records.
"""

from __future__ import annotations

import argparse
import json
import resource
import sys
import time
from pathlib import Path

import numpy as np

VECTORS = ["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
           "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
           "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N"]


def generate(out: Path, n_wl: int, n_img: int, n_find: int, seed: int) -> dict:
    rng = np.random.default_rng(seed)
    out.mkdir(parents=True, exist_ok=True)
    scans = []
    cve_pool = [f"CVE-2099-{10000 + i}" for i in range(max(1000, n_find * 5))]
    for i in range(n_img):
        matches = []
        for j in rng.choice(len(cve_pool), n_find, replace=False):
            vec = VECTORS[int(rng.integers(len(VECTORS)))]
            matches.append({"vulnerability": {
                "id": cve_pool[int(j)], "severity": "High",
                "cvss": [{"source": "nvd@nist.gov", "version": "3.1", "vector": vec,
                          "metrics": {"baseScore": round(float(rng.uniform(4, 10)), 1)}}],
                "fix": {"versions": ["9.9.9"]},
                "epss": [{"epss": float(rng.beta(0.3, 8))}],
                "knownExploited": [{}] if rng.random() < 0.01 else []},
                "relatedVulnerabilities": [],
                "artifact": {"name": f"pkg{int(rng.integers(200))}", "version": "1.0",
                             "type": "deb"}})
        doc = {"matches": matches, "descriptor": {"name": "grype", "version": "bench"},
               "source": {"type": "image", "target": {"userInput": f"registry.example/img{i}:1"}}}
        p = out / f"img{i}.grype.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        scans.append(p)
    items = []
    n_ns = max(1, n_wl // 50)
    for ns in range(n_ns):
        items.append({"kind": "Namespace", "metadata": {"name": f"ns{ns}"}})
        items.append({"kind": "NetworkPolicy", "metadata": {"name": "p", "namespace": f"ns{ns}"},
                      "spec": {"podSelector": {"matchLabels": {"tier": "db"}},
                               "policyTypes": ["Ingress"],
                               "ingress": [{"from": [{"podSelector": {
                                   "matchLabels": {"tier": "api"}}}]}]}})
    for w in range(n_wl):
        ns = f"ns{w % n_ns}"
        tier = ["web", "api", "db"][w % 3]
        items.append({"kind": "Deployment", "metadata": {"name": f"w{w}", "namespace": ns},
                      "spec": {"template": {"metadata": {"labels": {"app": f"w{w}",
                                                                    "tier": tier}},
                               "spec": {"serviceAccountName": f"sa{w}", "containers": [
                                   {"name": "c",
                                    "image": f"registry.example/img{w % n_img}:1"}]}}}})
        items.append({"kind": "ServiceAccount", "metadata": {"name": f"sa{w}", "namespace": ns}})
        if tier == "web" and w % 9 == 0:
            items.append({"kind": "Service", "metadata": {"name": f"s{w}", "namespace": ns},
                          "spec": {"type": "LoadBalancer", "selector": {"app": f"w{w}"}}})
    (out / "cluster.json").write_text(json.dumps({"kind": "List", "items": items}),
                                      encoding="utf-8")
    (out / "context.yaml").write_text(
        "version: 1\ncrown_jewels:\n  - id: db\n    value: 10\n"
        "    hosts: [\"*/Deployment/w2\", \"*/Deployment/w5\", \"*/Deployment/w8\"]\n",
        encoding="utf-8")
    return {"scans": scans, "k8s": out / "cluster.json", "context": out / "context.yaml"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--workloads", type=int, default=2000)
    ap.add_argument("--images", type=int, default=400)
    ap.add_argument("--findings", type=int, default=300, help="findings per image")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--out", required=True)
    ap.add_argument("--method", default="G-exposure-hop")
    a = ap.parse_args()
    from asset_graph.triage import build, output

    t = time.perf_counter()
    f = generate(Path(a.out) / "inputs", a.workloads, a.images, a.findings, a.seed)
    t_gen = time.perf_counter() - t
    size = sum(p.stat().st_size for p in f["scans"]) + f["k8s"].stat().st_size
    inp = build.Inputs(scans=f["scans"], k8s=[f["k8s"]], context=f["context"])
    t = time.perf_counter()
    r = build.run_triage(inp, Path(a.out) / "no-feeds", offline=True, method=a.method,
                         log=lambda *x: None)
    t_run = time.perf_counter() - t
    t = time.perf_counter()
    output.write_all(r, Path(a.out) / "report", {"md", "html", "json", "csv", "graphml"})
    t_out = time.perf_counter() - t
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    rss_mb = rss / (1024 * 1024) if sys.platform == "darwin" else rss / 1024
    c = r["counts"]
    print(json.dumps({
        "workloads": c["workloads"], "images": c["images"], "instances": c["findings_cve"],
        "graph_facts": c["facts"], "graph_edges": c["actions"],
        "input_mb": round(size / 1e6, 1), "generate_s": round(t_gen, 1),
        "triage_s": r["timing_s"], "write_outputs_s": round(t_out, 1),
        "total_s": round(t_run + t_out, 1),
        "instances_per_s": round(c["findings_cve"] / (t_run + t_out)),
        "max_rss_mb": round(rss_mb), "method": a.method}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
