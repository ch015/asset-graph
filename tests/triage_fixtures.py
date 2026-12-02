"""Small hand-written triage inputs in the real tools' formats (Grype, Trivy, CycloneDX,
SPDX, kubectl, IAM). IDs and versions are realistic; nothing here was produced by a tool."""

from __future__ import annotations

import json
from pathlib import Path

HTTPD = "sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc"
REDIS = "sha256:800f2587bf3376cb01e6307afe599ddce9439deafbd4fb8562829da96085c9c5"
PG = "sha256:d96835c9032988c8a899cb8a3c54467dae81daaa99485de70e8c9bddd5432d92"
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
LOCAL = "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"


def grype(target: str, matches: list[tuple]) -> dict:
    """matches: (id, package, version, vector, fixed, related_ids)."""
    out = []
    for vid, pkg, ver, vec, fixed, related in matches:
        out.append({
            "vulnerability": {
                "id": vid, "severity": "High",
                "cvss": ([{"source": "nvd@nist.gov", "type": "Primary", "version": "3.1",
                           "vector": vec, "metrics": {"baseScore": 9.8}}] if vec else []),
                "fix": {"versions": [fixed] if fixed else [], "state": "fixed"},
                "epss": [{"cve": vid, "epss": 0.5, "percentile": 0.99, "date": "2026-12-01"}],
                "knownExploited": [{"cve": vid}] if vid == "CVE-2021-41773" else []},
            "relatedVulnerabilities": [{"id": r} for r in related],
            "artifact": {"name": pkg, "version": ver, "type": "deb",
                         "purl": f"pkg:deb/debian/{pkg}@{ver}"}})
    return {"matches": out, "source": {"type": "image", "target": {
        "userInput": target, "repoDigests": [target.split(":")[0] + "@" + HTTPD]
        if "httpd" in target else []}},
        "descriptor": {"name": "grype", "version": "0.122.1"}}


def trivy(name: str, vulns: list[tuple]) -> dict:
    return {"SchemaVersion": 2, "ArtifactName": name, "ArtifactType": "container_image",
            "Metadata": {"RepoDigests": [f"redis@{REDIS}"], "RepoTags": ["redis:6.0.5"]},
            "Results": [{"Target": "redis (debian 10.4)", "Class": "os-pkgs", "Type": "debian",
                         "Vulnerabilities": [
                             {"VulnerabilityID": vid, "PkgName": pkg, "InstalledVersion": ver,
                              "FixedVersion": fixed, "Severity": "HIGH", "CweIDs": ["CWE-787"],
                              "PkgIdentifier": {"PURL": f"pkg:deb/debian/{pkg}@{ver}"},
                              "CVSS": {"nvd": {"V3Vector": vec, "V3Score": 7.8}}}
                             for vid, pkg, ver, vec, fixed in vulns]}]}


def cyclonedx_with_vulns() -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {"component": {"type": "container", "name": "postgres",
                                       "version": PG},
                         "tools": {"components": [{"name": "grype", "version": "0.122.1"}]}},
            "components": [{"bom-ref": "pkg-1", "type": "library", "name": "libpq5",
                            "version": "12.2-2", "purl": "pkg:deb/debian/libpq5@12.2-2"}],
            "vulnerabilities": [{"id": "CVE-2021-23214", "ratings": [
                {"score": 8.1, "severity": "high", "method": "CVSSv31",
                 "vector": "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                "cwes": [295], "affects": [{"ref": "pkg-1"}]}]}


def spdx_only() -> dict:
    return {"spdxVersion": "SPDX-2.3", "name": "nginx:1.18.0",
            "creationInfo": {"creators": ["Tool: syft-1.57.2"]},
            "packages": [{"SPDXID": "SPDXRef-a", "name": "openssl", "versionInfo": "1.1.1d",
                          "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER",
                                            "referenceType": "purl",
                                            "referenceLocator": "pkg:deb/debian/openssl@1.1.1d"}]}]}


def deployment(ns, name, image, labels, sa="default", automount=None, env_secret=None):
    spec = {"serviceAccountName": sa, "containers": [{"name": "c", "image": image}]}
    if automount is not None:
        spec["automountServiceAccountToken"] = automount
    if env_secret:
        spec["containers"][0]["envFrom"] = [{"secretRef": {"name": env_secret}}]
    return {"apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": name, "namespace": ns, "uid": f"uid-{ns}-{name}"},
            "spec": {"selector": {"matchLabels": labels},
                     "template": {"metadata": {"labels": labels}, "spec": spec}}}


def cluster() -> dict:
    items = [
        {"kind": "Namespace", "metadata": {"name": n, "labels": {
            "kubernetes.io/metadata.name": n}}} for n in ("web", "app", "data")]
    items += [
        deployment("web", "frontend", "httpd:2.4.49", {"app": "frontend"}, sa="frontend"),
        deployment("app", "api", "registry.example/api:1.0", {"app": "api"}, sa="api",
                   env_secret="db-credentials"),
        deployment("app", "cache", "redis:6.0.5", {"app": "cache"}, automount=False),
        {"apiVersion": "apps/v1", "kind": "StatefulSet",
         "metadata": {"name": "db", "namespace": "data", "uid": "uid-db"},
         "spec": {"selector": {"matchLabels": {"app": "db"}}, "template": {
             "metadata": {"labels": {"app": "db"}},
             "spec": {"containers": [{"name": "pg", "image": f"postgres:12.2@{PG}"}]}}}},
        {"kind": "Pod", "metadata": {"name": "frontend-abc", "namespace": "web",
                                     "labels": {"app": "frontend"},
                                     "ownerReferences": [{"uid": "uid-rs", "controller": True}]},
         "spec": {"containers": [{"name": "c", "image": "httpd:2.4.49"}]},
         "status": {"containerStatuses": [
             {"name": "c", "imageID": f"docker.io/library/httpd@{HTTPD}"}]}},
        {"kind": "ReplicaSet", "metadata": {"name": "frontend-rs", "namespace": "web",
                                            "uid": "uid-rs", "ownerReferences": [
                                                {"uid": "uid-web-frontend", "controller": True}]},
         "spec": {"template": {"metadata": {"labels": {"app": "frontend"}},
                               "spec": {"containers": [{"name": "c", "image": "httpd:2.4.49"}]}}}},
        {"kind": "Service", "metadata": {"name": "frontend", "namespace": "web"},
         "spec": {"type": "NodePort", "selector": {"app": "frontend"}}},
        {"kind": "Service", "metadata": {"name": "api", "namespace": "app"},
         "spec": {"selector": {"app": "api"}}},
        {"kind": "Ingress", "metadata": {"name": "api", "namespace": "app"},
         "spec": {"rules": [{"http": {"paths": [
             {"path": "/", "backend": {"service": {"name": "api"}}}]}}]}},
        {"kind": "NetworkPolicy", "metadata": {"name": "db", "namespace": "data"},
         "spec": {"podSelector": {"matchLabels": {"app": "db"}}, "policyTypes": ["Ingress"],
                  "ingress": [{"from": [{"namespaceSelector": {"matchLabels": {
                      "kubernetes.io/metadata.name": "app"}},
                      "podSelector": {"matchLabels": {"app": "api"}}}]}]}},
        {"kind": "ServiceAccount", "metadata": {"name": "frontend", "namespace": "web"}},
        {"kind": "ServiceAccount", "metadata": {"name": "api", "namespace": "app", "annotations": {
            "eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/report-exporter"}}},
        {"kind": "ClusterRole", "metadata": {"name": "pod-launcher"},
         "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]},
        {"kind": "ClusterRoleBinding", "metadata": {"name": "frontend-launch"},
         "roleRef": {"kind": "ClusterRole", "name": "pod-launcher"},
         "subjects": [{"kind": "ServiceAccount", "name": "frontend", "namespace": "web"}]},
        {"kind": "Role", "metadata": {"name": "reader", "namespace": "data"},
         "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"],
                    "resourceNames": ["db-credentials"]}]},
        {"kind": "RoleBinding", "metadata": {"name": "api-reader", "namespace": "data"},
         "roleRef": {"kind": "Role", "name": "reader"},
         "subjects": [{"kind": "ServiceAccount", "name": "api", "namespace": "app"}]},
        {"kind": "Secret", "metadata": {"name": "db-credentials", "namespace": "data"},
         "data": {"password": "c2VjcmV0"}},
    ]
    return {"apiVersion": "v1", "kind": "List", "items": items}


def iam_export() -> dict:
    return {
        "UserDetailList": [{"UserName": "alice", "Arn": "arn:aws:iam::111122223333:user/alice",
                            "GroupList": ["dev"], "AttachedManagedPolicies": [],
                            "UserPolicyList": []}],
        "GroupDetailList": [{"GroupName": "dev", "GroupPolicyList": [{"PolicyName": "p",
                             "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": [
                                 "iam:PassRole", "ec2:RunInstances"], "Resource": "*"}]}}],
                             "AttachedManagedPolicies": []}],
        "RoleDetailList": [
            {"RoleName": "report-exporter",
             "Arn": "arn:aws:iam::111122223333:role/report-exporter",
             "AssumeRolePolicyDocument": "%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22"
             "%2C%22Principal%22%3A%7B%22Federated%22%3A%22arn%3Aaws%3Aiam%3A%3A111122223333%3A"
             "oidc-provider%2Fexample%22%7D%2C%22Action%22%3A%22sts%3AAssumeRoleWithWebIdentity"
             "%22%2C%22Condition%22%3A%7B%22StringEquals%22%3A%7B%22example%3Asub%22%3A%22system"
             "%3Aserviceaccount%3Aapp%3Aapi%22%7D%7D%7D%5D%7D",
             "RolePolicyList": [{"PolicyName": "r", "PolicyDocument": {"Statement": [
                 {"Effect": "Allow", "Action": "s3:GetObject",
                  "Resource": "arn:aws:s3:::example-report-archive/*"}]}}],
             "AttachedManagedPolicies": []},
            {"RoleName": "ops", "Arn": "arn:aws:iam::111122223333:role/ops",
             "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": {
                 "AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole"}]},
             "RolePolicyList": [], "AttachedManagedPolicies": [
                 {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]},
        ],
        "Policies": [{"PolicyName": "AdministratorAccess",
                      "Arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                      "PolicyVersionList": [{"IsDefaultVersion": True, "Document": {
                          "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}],
    }


CONTEXT = """version: 1
crown_jewels:
  - id: customer-db
    value: 10
    hosts: ["data/StatefulSet/db"]
    k8s_secrets: ["data/db-credentials"]
  - id: reports
    value: 5
    aws_arns: ["arn:aws:s3:::example-report-archive"]
"""


def write_all(d: Path) -> dict[str, Path]:
    d.mkdir(parents=True, exist_ok=True)
    files = {
        "httpd": grype("httpd:2.4.49", [
            ("CVE-2021-41773", "httpd", "2.4.49", V31, "2.4.50", []),
            ("CVE-2021-3711", "openssl", "1.1.1d", V31, "1.1.1l", []),
            ("GHSA-9999-aaaa-bbbb", "left-pad", "1.0.0", None, None, ["CVE-2020-0001"]),
            ("GHSA-1111-2222-3333", "no-cve-pkg", "0.1", None, None, []),
            ("CVE-2019-5188", "e2fsprogs", "1.44.5", LOCAL, "1.44.5-1+deb10u3", [])]),
        "redis": trivy("redis:6.0.5", [
            ("CVE-2021-32675", "redis", "6.0.5", V31, "6.0.14"),
            ("CVE-2019-5188", "e2fsprogs", "1.44.5", LOCAL, "")]),
        "pg": cyclonedx_with_vulns(),
        "nginx_sbom": spdx_only(),
        "cluster": cluster(),
        "iam": iam_export(),
    }
    out = {}
    for k, v in files.items():
        p = d / f"{k}.json"
        p.write_text(json.dumps(v), encoding="utf-8")
        out[k] = p
    out["context"] = d / "context.yaml"
    out["context"].write_text(CONTEXT, encoding="utf-8")
    return out


def feeds_dir(d: Path, records: dict[str, dict] | None = None, commit: str = "c0ffee") -> Path:
    """A feeds directory as `feeds update` writes it, with hand-written contents."""
    import gzip
    import hashlib

    d.mkdir(parents=True, exist_ok=True)
    kev = {"catalogVersion": "2026.12.01", "dateReleased": "2026-12-01T15:00:00.000Z",
           "vulnerabilities": [{"cveID": "CVE-2021-41773", "dateAdded": "2021-11-03",
                                "dueDate": "2021-11-17",
                                "knownRansomwareCampaignUse": "Known"}]}
    (d / "kev.json").write_text(json.dumps(kev), encoding="utf-8")
    csv = ("#model_version:v2026.06.15,score_date:2026-12-01T13:00:00Z\ncve,epss,percentile\n"
           "CVE-2021-41773,0.94,0.999\nCVE-2021-3711,0.02,0.80\nCVE-2021-32675,0.01,0.70\n")
    (d / "epss_scores-current.csv.gz").write_bytes(gzip.compress(csv.encode()))

    def sha(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()

    lock = {"schema": 1, "updated_at": "2026-12-01T16:00:00+00:00",
            "kev": {"url": "https://example.invalid/kev.json", "path": "kev.json",
                    "retrieved_at": "2026-12-01T16:00:00+00:00", "sha256": sha(d / "kev.json"),
                    "bytes": 1, "taken_at": kev["dateReleased"],
                    "source": {"catalogVersion": "2026.12.01", "count": 1}},
            "epss": {"url": "https://example.invalid/epss.csv.gz",
                     "path": "epss_scores-current.csv.gz",
                     "retrieved_at": "2026-12-01T16:00:00+00:00",
                     "sha256": sha(d / "epss_scores-current.csv.gz"), "bytes": 1,
                     "taken_at": "2026-12-01T13:00:00Z", "source": {"model_version": "x"}},
            "cve5": {"mode": "records", "repo": "CVEProject/cvelistV5", "commit": commit,
                     "commit_date": "2026-12-01T12:00:00Z", "pinned": True}}
    (d / "feeds.lock.json").write_text(json.dumps(lock), encoding="utf-8")
    if records is not None:
        rdir = d / "cve5-records" / commit
        rdir.mkdir(parents=True, exist_ok=True)
        rlock = {}
        for cve, rec in records.items():
            p = rdir / f"{cve}.json"
            p.write_text(json.dumps(rec), encoding="utf-8")
            rlock[cve] = {"status": "ok", "sha256": sha(p), "url": "https://example.invalid"}
        (rdir / "lock.json").write_text(json.dumps(rlock), encoding="utf-8")
    return d


def cve_record(cve: str, vector: str, score: float, cwe: str | None = None) -> dict:
    cna = {"metrics": [{"cvssV3_1": {"baseScore": score, "vectorString": vector}}]}
    if cwe:
        cna["problemTypes"] = [{"descriptions": [{"cweId": cwe}]}]
    return {"cveMetadata": {"cveId": cve, "state": "PUBLISHED",
                            "datePublished": "2021-10-05T00:00:00.000Z",
                            "dateUpdated": "2025-01-01T00:00:00.000Z"},
            "containers": {"cna": cna}}
