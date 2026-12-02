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
- Exit codes for CI: `--fail-on {any,on-path,kev,kev-on-path,cut-set}` exits 1 on a match;
  2 is an input error, 3 a data feed error.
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

## 0.2.0 — 2026-11-30

Graph-based prioritization methods (G-reach, G-exposure-hop, G-privesc, G-centrality,
G-mincut, G-greedy, G-factor), oracles, observation noise and rule mismatch, statistics
and the pre-registration draft. See DESIGN.md §15.

## 0.1.0 — 2026-11-29

Schema, point-in-time KEV/EPSS/CVE snapshots with leakage checks, synthetic environment
generator and score baselines.
