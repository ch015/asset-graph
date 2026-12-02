# Changelog

All notable changes. Versions follow [Semantic Versioning](https://semver.org/) while the
project is pre-1.0: a minor version may change file formats and command-line options.

## 0.3.0 — 2026-12-02

Triage mode: use asset-graph on your own environment.

### Added
- `asset-graph triage`: ranks the vulnerabilities in your scans by the attack paths your
  inventory allows and writes `report.md`, a self-contained `report.html`,
  `patch-list.json`, `patch-list.csv` and `graph.graphml`. Every item carries its reasons
  (path to a crown jewel, KEV, EPSS, CVSS, distance from an entry point) and fix versions;
  a "fix first" table groups instances by image and package.
- Inputs: Grype JSON, Trivy JSON, CycloneDX JSON (with or without vulnerabilities), SPDX
  2.x JSON, `kubectl get -o json` (Deployments, StatefulSets, DaemonSets, Jobs, CronJobs,
  Pods, Services, Ingress, HTTPRoute, NetworkPolicy, ServiceAccounts, RBAC), a context
  YAML (crown jewels, exposure, zones, credentials, entry points) and optionally an AWS
  IAM `get-account-authorization-details` export.
- `asset-graph feeds update|show`: downloads current CISA KEV, EPSS and CVE JSON 5 records
  (per record at a pinned cvelistV5 commit, or `--cve-bulk`) and records URL, date,
  sha256 and size in `feeds.lock.json`; triage re-verifies every checksum.
- `asset-graph collect-k8s`: read-only `kubectl get` of the objects triage uses; never
  requests Secrets.
- `asset-graph context-template`: a starter context file listing your workloads.
- Exit codes for CI: `--fail-on {any,on-path,kev,kev-on-path,cut-set}` exits 1 on a match
  and nothing else does; 2 is an input or usage error (including unreadable inputs and an
  unwritable `--out`), 3 a data feed error, 4 an internal error.
- `scripts/kind-lab.sh`: end-to-end validation on a local kind cluster with pinned public
  images, Syft, Grype and Trivy. `scripts/bench_triage.py`: throughput benchmark.
- Research: `asset-graph run --resume` continues an interrupted experiment from
  per-environment checkpoints (results identical to an uninterrupted run);
  `experiments/large-n30.yaml` runs `multi-account-large` at the design's N = 30
  (run once: 4.2 hours, 1.35 GB; exploratory results in README).
- SECURITY.md (private vulnerability reporting) and this changelog.

### Changed
- `triage` and `context-template` take several files after one `--scan` or `--k8s`
  (so `--scan *.json` works, as the README shows); repeating the flag still works.
- `prioritize.graph.mincut_instances` is split out of `g_mincut` (same rankings).
- Package description and README lead with the triage use; the research benchmark
  follows.

### Fixed (independent implementation review of 0.3.0, before release)
- An internet-facing KEV whose impact type gives no graph step (for example a path
  traversal on a workload without stored credentials, or a DoS) no longer sorts after
  every on-path finding: it gets a dead-end edge and is ordered by its distance from an
  entry point.
- CVSS v2 vectors no longer classify a CVE as remote code execution; findings that the
  distribution rates negligible move after the others; "no fixed version" is a reason.
- Kubernetes: cluster admin and namespace takeovers reach code execution in their
  workloads (crown jewels given only by `hosts` are reachable); `resourceNames`, API
  groups, `pods/exec`/`attach`, workload updates, namespaced binding creation and
  escalate/bind, `system:authenticated` and service-account users are read.
- AWS IAM: escalation actions count on any resource; the documentation no longer claims
  that no real path is hidden (actions outside the list are not modelled).
- Grype and Trivy findings for the same package URL are merged; a tag-only image match
  with a different digest is warned about; offline runs name the cached feeds they used;
  the context template no longer marks a workload as a crown jewel, and a crown jewel that
  nothing reaches is warned about.
- Strict ASCII CVE ids; a cvelistV5 pin younger than a day is reused and old record
  caches are removed.
- Markdown report escapes HTML and backticks from inputs.
- `collect-k8s` drops `env[].value`, the last-applied annotation and `managedFields`, and
  its read-only guard checks the command line itself.
- `scripts/kind-lab.sh` writes the cluster's kubeconfig to the output directory unless
  `KUBECONFIG` is set.

## 0.2.0 — 2026-11-30

Graph-based prioritization methods (G-reach, G-exposure-hop, G-privesc, G-centrality,
G-mincut, G-greedy, G-factor), oracles, observation noise and rule mismatch, statistics
and the pre-registration draft. See DESIGN.md §15.

## 0.1.0 — 2026-11-29

Schema, point-in-time KEV/EPSS/CVE snapshots with leakage checks, synthetic environment
generator and score baselines.
