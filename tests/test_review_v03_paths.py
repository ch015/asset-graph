"""Triage ranking on real-shaped data (v0.3 implementation review M-01, M-02, M-04)."""

from __future__ import annotations

import copy
import json

import triage_fixtures as fx
from asset_graph.triage import build

# CVE-2021-41773 as its real CVE record scores it (path traversal: C:H/I:N/A:N), not as RCE
REAL_41773 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
QUIET = {"log": lambda *a: None}


def _records(**over):
    recs = {"CVE-2021-41773": fx.cve_record("CVE-2021-41773", REAL_41773, 7.5, "CWE-22"),
            "CVE-2021-32675": fx.cve_record(
                "CVE-2021-32675", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5)}
    recs.update(over)
    return recs


def _run(tmp_path, files=None, context=None, cluster=None, scans=("httpd", "redis", "pg")):
    f = fx.write_all(tmp_path / "in")
    if context is not None:
        f["context"].write_text(context, encoding="utf-8")
    if cluster is not None:
        f["cluster"].write_text(json.dumps(cluster), encoding="utf-8")
    for k, v in (files or {}).items():
        p = tmp_path / "in" / f"{k}.json"
        p.write_text(json.dumps(v), encoding="utf-8")
        f[k] = p
    fd = fx.feeds_dir(tmp_path / "feeds", _records())
    inp = build.Inputs(scans=[f[s] for s in scans], k8s=[f["cluster"]], context=f["context"])
    return build.run_triage(inp, fd, offline=True, **QUIET)


def _item(r, cve, wl):
    return next(i for i in r["items"] if i["cve"] == cve and i["workload"] == wl)


# ----------------------------------------------------------------------------- M-01

def test_exposed_kev_without_an_attack_edge_is_not_ranked_last(tmp_path):
    # frontend stores no credentials, so a C:H/I:N/A:N disclosure (cred_disclosure) has no
    # R1c edge. Before the fix it got hops = None and sorted after every on-path instance.
    r = _run(tmp_path)
    it = _item(r, "CVE-2021-41773", "web/Deployment/frontend")
    assert it["impact"] == "cred_disclosure" and it["kev"]
    assert it["hops"] == 1
    assert it["rank"] == 1
    assert any("no modeled attack step" in x for x in it["reasons"])


def test_dos_only_instance_gets_its_network_distance(tmp_path):
    r = _run(tmp_path)
    it = _item(r, "CVE-2021-32675", "app/Deployment/cache")
    assert it["impact"] == "dos_only"
    assert it["hops"] is not None  # cache is reachable from the exposed workloads
    assert not it["on_path"]  # a dead-end step never creates a path to a crown jewel


# ----------------------------------------------------------------------------- M-02

def _grype_v2_negligible() -> dict:
    doc = fx.grype("httpd:2.4.49", [
        ("CVE-2005-2541", "tar", "1.30", None, None, []),
        ("CVE-2021-3711", "openssl", "1.1.1d", fx.V31, "1.1.1l", [])])
    m = doc["matches"][0]["vulnerability"]
    m["severity"] = "Negligible"
    m["fix"] = {"versions": [], "state": "not-fixed"}
    m["cvss"] = [{"source": "nvd@nist.gov", "type": "Primary", "version": "2.0",
                  "vector": "AV:N/AC:L/Au:N/C:C/I:C/A:C", "metrics": {"baseScore": 10.0}}]
    m["epss"] = [{"cve": "CVE-2005-2541", "epss": 0.04, "percentile": 0.88}]
    doc["matches"][1]["vulnerability"]["epss"] = [
        {"cve": "CVE-2021-3711", "epss": 0.02, "percentile": 0.80}]
    return doc


def test_cvss_v2_vector_alone_does_not_make_an_rce(tmp_path):
    r = _run(tmp_path, files={"old": _grype_v2_negligible()}, scans=("old",))
    it = _item(r, "CVE-2005-2541", "web/Deployment/frontend")
    assert it["cvss_version"] == "2.0"
    assert it["impact"] != "remote_code_exec"
    assert not it["on_path"]


def test_distribution_negligible_findings_rank_after_the_others(tmp_path):
    r = _run(tmp_path, files={"old": _grype_v2_negligible()}, scans=("old",))
    tar = _item(r, "CVE-2005-2541", "web/Deployment/frontend")
    ossl = _item(r, "CVE-2021-3711", "web/Deployment/frontend")
    assert tar["rank"] > ossl["rank"]
    assert any("negligible" in x for x in tar["reasons"])
    assert any("no fixed version" in x for x in tar["reasons"])


# ----------------------------------------------------------------------------- M-04

HOSTS_ONLY = """version: 1
crown_jewels:
  - id: customer-db
    value: 10
    hosts: ["data/StatefulSet/db"]
"""


def test_cluster_admin_reaches_a_hosts_only_crown_jewel(tmp_path):
    # frontend's ServiceAccount may create Pods cluster-wide -> cluster admin, who can run
    # code in any workload (exec, or a Pod with that workload's ServiceAccount)
    r = _run(tmp_path, context=HOSTS_ONLY)
    assert r["counts"]["on_path_instances"] > 0
    it = _item(r, "CVE-2021-3711", "web/Deployment/frontend")
    assert it["on_path"] and it["reaches_jewels"] == ["customer-db"]
    assert any("code execution on data/StatefulSet/db" in p for p in it["path"])


def test_namespace_takeover_reaches_workloads_in_that_namespace(tmp_path):
    c = fx.cluster()
    c["items"] = [o for o in c["items"] if o["metadata"]["name"] not in
                  ("pod-launcher", "frontend-launch")]
    c["items"] += [
        {"kind": "Role", "metadata": {"name": "launcher", "namespace": "data"},
         "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]},
        {"kind": "RoleBinding", "metadata": {"name": "frontend-data", "namespace": "data"},
         "roleRef": {"kind": "Role", "name": "launcher"},
         "subjects": [{"kind": "ServiceAccount", "name": "frontend", "namespace": "web"}]}]
    r = _run(tmp_path, context=HOSTS_ONLY, cluster=c)
    it = _item(r, "CVE-2021-3711", "web/Deployment/frontend")
    assert it["on_path"]
    assert any("code execution on data/StatefulSet/db" in p for p in it["path"])
    # without the namespace grant nothing reaches the db host
    c2 = copy.deepcopy(c)
    c2["items"] = [o for o in c2["items"] if o["metadata"]["name"] != "frontend-data"]
    r2 = _run(tmp_path / "b", context=HOSTS_ONLY, cluster=c2)
    assert not _item(r2, "CVE-2021-3711", "web/Deployment/frontend")["on_path"]
