"""Triage input readers: image refs, scanners/SBOMs, Kubernetes, IAM, context (v0.3)."""

from __future__ import annotations

import json

import pytest

import triage_fixtures as fx
from asset_graph.triage import InputError, context, iam, k8s, scans
from asset_graph.triage.images import ImageKeys, match_score, parse_image


def test_parse_image_normalizes_docker_hub():
    a = parse_image("httpd:2.4.49")
    b = parse_image("docker.io/library/httpd:2.4.49")
    c = parse_image(f"index.docker.io/library/httpd@{fx.HTTPD}")
    assert a.repo == b.repo == c.repo == "docker.io/library/httpd"
    assert a.tag == "2.4.49" and c.digest == fx.HTTPD
    assert parse_image("ghcr.io/org/app:1").repo == "ghcr.io/org/app"
    assert parse_image("localhost:5000/app").repo == "localhost:5000/app"
    assert parse_image("localhost:5000/app").tag is None


def test_match_prefers_digest_then_tag():
    spec, running = ImageKeys(), ImageKeys()
    spec.add("httpd:2.4.49")
    running.add(f"docker.io/library/httpd@{fx.HTTPD}")
    scan = ImageKeys()
    scan.add(f"httpd@{fx.HTTPD}")
    assert match_score(running, scan) == 2
    assert match_score(spec, scan) == 0
    scan.add("httpd:2.4.49")
    assert match_score(spec, scan) == 1


def test_grype_maps_ghsa_to_single_cve_and_keeps_non_cve(tmp_path):
    f = fx.write_all(tmp_path)
    a = scans.load(f["httpd"])
    assert a.fmt == "grype" and a.tool == "grype 0.122.1"
    ids = {x.scanner_id: x.vuln_id for x in a.findings}
    assert ids["GHSA-9999-aaaa-bbbb"] == "CVE-2020-0001"
    assert ids["GHSA-1111-2222-3333"] == "GHSA-1111-2222-3333"
    httpd = next(x for x in a.findings if x.package == "httpd")
    assert httpd.fixed_versions == ("2.4.50",) and httpd.cvss[0].version == "3.1"
    assert httpd.scanner_kev is True and httpd.scanner_epss == 0.5


def test_trivy_cyclonedx_spdx(tmp_path):
    f = fx.write_all(tmp_path)
    t = scans.load(f["redis"])
    assert t.fmt == "trivy" and len(t.findings) == 2
    assert t.findings[0].fixed_versions == ("6.0.14",) and t.findings[0].cwes == ("CWE-787",)
    c = scans.load(f["pg"])
    assert c.fmt == "cyclonedx" and c.has_vulnerability_data
    assert c.findings[0].package == "libpq5" and c.findings[0].cvss[0].vector.startswith("CVSS:3.1/")
    assert c.findings[0].cwes == ("CWE-295",) and fx.PG in c.keys.digests
    s = scans.load(f["nginx_sbom"])
    assert s.fmt == "spdx" and not s.has_vulnerability_data and s.packages == 1


@pytest.mark.parametrize("body,msg", [
    ("not json", "not valid JSON"),
    ("[1, 2]", "JSON object"),
    ('{"foo": 1}', "unrecognised format"),
    ('{"@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld"}', "SPDX 3"),
    ('{"matches": [{"vulnerability": {}}], "source": {}}', "malformed grype"),
])
def test_scan_input_errors(tmp_path, body, msg):
    p = tmp_path / "x.json"
    p.write_text(body, encoding="utf-8")
    with pytest.raises(InputError, match=msg):
        scans.load(p)


def test_missing_file_is_input_error(tmp_path):
    with pytest.raises(InputError, match="not found"):
        scans.load(tmp_path / "nope.json")


def _inv(tmp_path):
    f = fx.write_all(tmp_path)
    objs, dropped = k8s.load_objects([f["cluster"]])
    return k8s.build_inventory(objs), dropped, objs


def test_k8s_workloads_exposure_and_owners(tmp_path):
    inv, dropped, objs = _inv(tmp_path)
    assert dropped == 1  # the Secret's data was dropped on load
    assert all("data" not in o for o in objs if o["kind"] == "Secret")
    ids = {w.id for w in inv.workloads}
    assert ids == {"web/Deployment/frontend", "app/Deployment/api", "app/Deployment/cache",
                   "data/StatefulSet/db"}  # the Pod and ReplicaSet roll up to the Deployment
    w = {x.id: x for x in inv.workloads}
    assert w["web/Deployment/frontend"].exposed_by == ["Service web/frontend type NodePort"]
    assert w["app/Deployment/api"].exposed_by == ["Ingress app/api"]
    assert not w["data/StatefulSet/db"].exposed_by
    assert fx.HTTPD in w["web/Deployment/frontend"].image_keys[0].digests  # from Pod status
    assert not w["app/Deployment/cache"].token_mounted
    assert w["app/Deployment/api"].secrets == ["app/db-credentials"]


def test_k8s_network_policy_restricts_sources(tmp_path):
    inv, _, _ = _inv(tmp_path)
    assert inv.allowed_sources["web/Deployment/frontend"] is None  # no policy: open
    assert inv.allowed_sources["data/StatefulSet/db"] == frozenset({"app/Deployment/api"})


def test_k8s_rbac_escalation_and_secret_readers(tmp_path):
    inv, _, _ = _inv(tmp_path)
    assert "create workloads cluster-wide" in inv.escalates["k8s:sa:web/frontend"]
    assert "k8s:sa:app/api" not in inv.escalates
    assert k8s.secret_readers(inv, "data/db-credentials") == {"k8s:sa:app/api"}
    assert k8s.secret_readers(inv, "data/other") == set()
    assert inv.service_accounts["k8s:sa:app/api"]["irsa_role_arn"].endswith("report-exporter")


def test_k8s_namespace_takeover_lets_sa_assume_namespace_sas():
    objs = [
        {"kind": "ServiceAccount", "metadata": {"name": "a", "namespace": "n"}},
        {"kind": "ServiceAccount", "metadata": {"name": "b", "namespace": "n"}},
        {"kind": "ServiceAccount", "metadata": {"name": "c", "namespace": "other"}},
        {"kind": "Role", "metadata": {"name": "r", "namespace": "n"},
         "rules": [{"resources": ["deployments"], "verbs": ["create"]}]},
        {"kind": "RoleBinding", "metadata": {"name": "rb", "namespace": "n"},
         "roleRef": {"kind": "Role", "name": "r"},
         "subjects": [{"kind": "ServiceAccount", "name": "a"}]},
    ]
    inv = k8s.build_inventory(objs)
    assert inv.assume["k8s:sa:n/a"] == {"k8s:sa:n/b"}
    assert "k8s:sa:n/a" not in inv.escalates


def test_k8s_input_errors(tmp_path):
    p = tmp_path / "k.json"
    p.write_text('{"items": []}', encoding="utf-8")
    with pytest.raises(InputError, match="no Kubernetes objects"):
        k8s.load_objects([p])


def test_iam_privesc_assume_and_readers(tmp_path):
    f = fx.write_all(tmp_path)
    inv = iam.load(f["iam"])
    assert inv.account == "111122223333"
    assert inv.escalates["aws:user/alice"] == "allowed iam:PassRole and ec2:RunInstances"
    assert inv.escalates["aws:role/ops"] == "allowed every action"
    assert "aws:role/report-exporter" not in inv.escalates
    # URL-encoded OIDC trust -> Kubernetes ServiceAccount (IRSA)
    assert inv.assume["k8s:sa:app/api"] == {"aws:role/report-exporter"}
    # account-root trust needs the caller's sts:AssumeRole permission: ops itself has "*"
    assert "aws:role/ops" not in inv.assume.get("aws:user/alice", set())
    assert iam.readers(inv, "arn:aws:s3:::example-report-archive") == {
        "aws:role/report-exporter", "aws:role/ops"}
    with pytest.raises(InputError, match="give `actions`"):
        iam.readers(inv, "arn:aws:lambda:us-east-1:111122223333:function:f")


def test_iam_rejects_other_json(tmp_path):
    p = tmp_path / "i.json"
    p.write_text(json.dumps({"Roles": []}), encoding="utf-8")
    with pytest.raises(InputError, match="get-account-authorization-details"):
        iam.load(p)


@pytest.mark.parametrize("doc,msg", [
    ({"crown_jewel": []}, "unknown keys"),
    ({"crown_jewels": [{"id": "a", "value": 0}]}, "must be > 0"),
    ({"crown_jewels": [{"id": "a"}, {"id": "a"}]}, "duplicate id"),
    ({"crown_jewels": [{"id": "a", "k8s_secrets": ["nons"]}]}, "<namespace>/<name>"),
    ({"crown_jewels": [{"id": "a", "aws_arns": ["bucket"]}]}, "not an ARN"),
    ({"crown_jewels": [{"id": "a", "colour": "red"}]}, "unknown keys"),
    ({"version": 2}, "not supported"),
    ({"zones": {"flows": [["a"]]}}, "from_zone, to_zone"),
    ({"credentials": [{"identity": "x"}]}, "exactly one of"),
    ({"entry_points": {"phish": {"u": -1}}}, ">= 0"),
])
def test_context_validation(doc, msg):
    with pytest.raises(InputError, match=msg):
        context.parse(doc)


def test_context_load_reports_path(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("crown_jewels: [{id: a, value: x}]\n", encoding="utf-8")
    with pytest.raises(InputError, match=r"c\.yaml: crown_jewels\[0\]\.value"):
        context.load(p)
