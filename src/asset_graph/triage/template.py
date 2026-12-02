"""Starter context YAML from the user's own inputs (`asset-graph context-template`)."""

from __future__ import annotations

from pathlib import Path

from asset_graph.triage import k8s, scans


def template(scan_paths: list[Path], k8s_paths: list[Path]) -> str:
    lines = ["# asset-graph context file (version 1). Edit, then pass with --context.",
             "# Every key is optional; see README \"context file\" for all keys.", "version: 1",
             ""]
    wl_ids: list[str] = []
    if k8s_paths:
        objs, _ = k8s.load_objects(k8s_paths)
        inv = k8s.build_inventory(objs)
        lines.append("# Kubernetes workloads found (internet exposure detected from Services, "
                     "Ingress, HTTPRoute):")
        for w in inv.workloads:
            mark = f"  exposed by: {'; '.join(w.exposed_by)}" if w.exposed_by else ""
            lines.append(f"#   {w.id}{mark}")
            wl_ids.append(w.id)
        secrets = sorted({s for w in inv.workloads for s in w.secrets})
        if secrets:
            lines.append("# Secrets referenced by workloads (candidates for crown jewels or "
                         "credentials):")
            lines += [f"#   {s}" for s in secrets]
        lines.append("")
    if scan_paths:
        lines.append("# Scanned images:")
        for p in scan_paths:
            a = scans.load(p)
            lines.append(f"#   {a.keys.label}  ({a.fmt}, {len(a.findings)} findings)")
        lines.append("")
    lines += [
        "crown_jewels:",
        "  - id: example-data            # rename: what an attacker must not reach",
        "    value: 10                   # relative importance",
        "    hosts: []                   # fill in: workloads holding it, e.g. "
        "[\"data/StatefulSet/db\"] (globs allowed)",
        "    # k8s_secrets: [\"namespace/secret-name\"]",
        "    # aws_arns: [\"arn:aws:s3:::bucket-name\"]   # needs --aws-iam",
        "",
        "# exposure:",
        "#   internet_facing: [\"namespace/Deployment/name\"]",
        "#   not_internet_facing: []",
        "",
        "# entry_points:",
        "#   internet: 1.0",
        "",
    ]
    return "\n".join(lines)
