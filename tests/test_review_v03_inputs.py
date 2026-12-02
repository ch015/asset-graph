"""Triage input handling (v0.3 implementation review m-01, m-02, m-04, m-06)."""

from __future__ import annotations

import json

import yaml

import triage_fixtures as fx
from asset_graph.cli import main
from asset_graph.triage import build
from asset_graph.triage.images import ImageKeys

QUIET = {"log": lambda *a: None}


def _write(tmp_path, name, doc):
    p = tmp_path / name
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p

# ----------------------------------------------------------------------------- m-01

def test_same_package_from_two_scanners_is_one_instance(tmp_path):
    purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
    g = fx.grype("solr:8.11.0", [("CVE-2021-44228", "log4j-core", "2.14.1", fx.V31, "2.15.0",
                                  [])])
    g["matches"][0]["artifact"].update(type="java-archive", purl=purl)
    t = fx.trivy("solr:8.11.0", [("CVE-2021-44228", "org.apache.logging.log4j:log4j-core",
                                  "2.14.1", fx.V31, "2.15.0")])
    t["Results"][0]["Vulnerabilities"][0]["PkgIdentifier"]["PURL"] = purl
    t["Metadata"] = {"RepoTags": ["solr:8.11.0"], "RepoDigests": []}
    r = build.run_triage(build.Inputs(scans=[_write(tmp_path, "g.json", g),
                                             _write(tmp_path, "t.json", t)]),
                         tmp_path / "nofeeds", offline=True, **QUIET)
    assert [i["cve"] for i in r["items"]] == ["CVE-2021-44228"]


# ----------------------------------------------------------------------------- m-02

def test_offline_with_cached_feeds_says_so(tmp_path):
    f = fx.write_all(tmp_path / "in")
    fd = fx.feeds_dir(tmp_path / "feeds")
    r = build.run_triage(build.Inputs(scans=[f["httpd"]]), fd, offline=True, **QUIET)
    assert not any("scanner output only" in w for w in r["warnings"])
    assert any("cached feeds" in w for w in r["warnings"])
    r2 = build.run_triage(build.Inputs(scans=[f["httpd"]]), tmp_path / "none", offline=True,
                          **QUIET)
    assert any("scanner output only" in w for w in r2["warnings"])


# ----------------------------------------------------------------------------- m-04

def test_context_template_does_not_mark_a_workload_as_crown_jewel(tmp_path, capsys):
    f = fx.write_all(tmp_path / "in")
    assert main(["context-template", "--k8s", str(f["cluster"]), "--scan", str(f["httpd"])]) == 0
    doc = yaml.safe_load(capsys.readouterr().out)
    assert doc["crown_jewels"][0]["hosts"] == []


def test_crown_jewel_with_nothing_reaching_it_is_warned(tmp_path):
    f = fx.write_all(tmp_path / "in")
    f["context"].write_text("version: 1\ncrown_jewels:\n  - {id: x, value: 1, hosts: []}\n",
                            encoding="utf-8")
    r = build.run_triage(build.Inputs(scans=[f["httpd"]], k8s=[f["cluster"]],
                                      context=f["context"]), tmp_path / "nf", offline=True,
                         **QUIET)
    assert any("crown jewel x: nothing" in w for w in r["warnings"])


# ----------------------------------------------------------------------------- m-06

def test_tag_match_with_different_digests_is_warned(tmp_path):
    f = fx.write_all(tmp_path / "in")
    g = json.loads(f["httpd"].read_text())
    g["source"]["target"]["repoDigests"] = ["httpd@sha256:" + "1" * 64]
    p = _write(tmp_path, "old.json", g)
    r = build.run_triage(build.Inputs(scans=[p], k8s=[f["cluster"]]), tmp_path / "nf",
                         offline=True, **QUIET)
    assert any("different digest" in w for w in r["warnings"])


def test_tag_match_without_digest_conflict_is_not_warned(tmp_path):
    f = fx.write_all(tmp_path / "in")
    r = build.run_triage(build.Inputs(scans=[f["httpd"]], k8s=[f["cluster"]]),
                         tmp_path / "nf", offline=True, **QUIET)
    assert not any("different digest" in w for w in r["warnings"])
    k = ImageKeys()
    k.add("httpd:2.4.49")
    assert k.label  # unchanged helper still works

