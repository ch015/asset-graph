# Security policy

## Reporting a vulnerability

Please report security problems in asset-graph **privately** through GitHub's private
vulnerability reporting: open the repository's **Security** tab and choose
**Report a vulnerability** (<https://github.com/ch015/asset-graph/security/advisories/new>).
Do not open a public issue for a vulnerability.

Include what you ran (command, input format, version from `asset-graph --version`), what
happened, and what you expected. Redact your own environment's data; a minimal input
that reproduces the problem is best.

This is a one-maintainer project. Expect an acknowledgement within 7 days. Fixes are
released as a new version with a CHANGELOG entry, and the advisory is published after
the fix.

## Supported versions

Only the latest release receives fixes.

## Scope

In scope: the asset-graph code in this repository, for example
- parsing untrusted scanner, SBOM, Kubernetes or IAM files (crashes, resource exhaustion,
  path traversal);
- injection into the reports it writes (HTML, CSV, GraphML);
- the read-only guarantees of `asset-graph collect-k8s` (it must only run `kubectl get`
  and `kubectl version`, and must never request Secrets);
- the integrity checks of downloaded data (KEV, EPSS, CVE records).

Out of scope: vulnerabilities in the scanned images themselves, in third-party data
(KEV, EPSS, CVE records), and in tools asset-graph reads the output of (Syft, Grype,
Trivy, kubectl). Report those to their projects.

## What asset-graph does not do

asset-graph contains no exploit code and never sends traffic to the systems it models.
Its attack paths are a model of the inputs you give it; they are not proof that an
attack works or that one is impossible.
