"""Triage end to end on hand-written inputs: graph, ranking, explanations, outputs, CLI."""

from __future__ import annotations

import csv
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

import triage_fixtures as fx
from asset_graph.cli import main
from asset_graph.triage import FeedError, build, collect, feeds, output
from asset_graph.triage.graph import RULE_P
from conftest import ROOT


def _inputs(f, **kw):
    return build.Inputs(scans=[f["httpd"], f["redis"], f["pg"], f["nginx_sbom"]],
                        k8s=[f["cluster"]], context=f["context"], aws_iam=f["iam"], **kw)


def _records():
    return {"CVE-2021-41773": fx.cve_record("CVE-2021-41773", fx.V31, 9.8, "CWE-22"),
            "CVE-2021-32675": fx.cve_record(
                "CVE-2021-32675", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5)}


@pytest.fixture
def result(tmp_path):
    f = fx.write_all(tmp_path / "in")
    fd = fx.feeds_dir(tmp_path / "feeds", _records())
    return build.run_triage(_inputs(f), fd, offline=True, log=lambda *a: None)


def test_rule_probabilities_match_rules_file():
    rules = yaml.safe_load((ROOT / "rules" / "attack-rules-v0.yaml").read_text())["rules"]
    for r, v in rules.items():
        if v["p"] != "vuln":
            assert RULE_P[r] == float(v["p"]), r
    assert set(RULE_P) - set(rules) == {"FLOW", "HOST", "EXEC", "NOSTEP"}


def test_graph_paths_and_ranking(result):
    items = {(i["cve"], i["workload"]): i for i in result["items"]}
    top = result["items"][0]
    # the KEV httpd RCE on the internet-facing frontend leads to both crown jewels:
    # frontend SA can create pods cluster-wide -> cluster admin -> reads the DB Secret
    assert top["cve"] == "CVE-2021-41773" and top["workload"] == "web/Deployment/frontend"
    assert top["kev"] and top["on_path"] and top["hops"] == 1 and top["in_cut_set"]
    assert top["path"][0] == "start: internet"
    assert top["path"][-1].startswith("crown jewel ")
    assert any("CVE-2021-41773 in httpd@2.4.49" in p for p in top["path"])
    # both jewels: the DB Secret via cluster admin, and the S3 archive because cluster admin
    # can run a pod as app/api, whose IRSA role reads it
    assert top["reaches_jewels"] == ["customer-db", "reports"]
    assert top["signal_sources"] == {"cvss": "cve5", "epss": "feed", "kev": "feed",
                                     "record": "found"}
    assert top["epss"] == 0.94 and top["cvss"] == 9.8
    assert top["kev_date_added"] == "2021-11-03" and top["kev_ransomware"] == "Known"
    assert any("since 2021-11-03; known ransomware use" in r for r in top["reasons"])
    # redis is behind no exposure and its CVE is DoS-only per the CVE record: not on a path
    redis = items[("CVE-2021-32675", "app/Deployment/cache")]
    assert not redis["on_path"] and redis["impact"] == "dos_only"
    # e2fsprogs local privesc on two images, ranked separately per workload
    assert ("CVE-2019-5188", "web/Deployment/frontend") in items
    assert ("CVE-2019-5188", "app/Deployment/cache") in items
    # the GHSA without a CVE is reported, not ranked
    assert [x["id"] for x in result["not_ranked"]] == ["GHSA-1111-2222-3333"]
    # cut set: instances whose removal breaks paths; all on a path
    assert result["cut_set"] and all(items_by(result)[i]["on_path"] for i in result["cut_set"])


def items_by(result):
    return {i["instance"]: i for i in result["items"]}


def test_coverage_and_warnings(result):
    cov = result["coverage"]
    # the api image has no scan; the nginx SPDX SBOM matches no workload and has no vulns
    assert {"workload": "app/Deployment/api", "image": "registry.example/api:1.0"} in \
        cov["images_without_scan"]
    assert "nginx:1.18.0" in cov["images_with_sbom_only"][0]
    assert any("Secret" in w for w in result["warnings"])
    assert cov["cve_records"]["status"] == {"ok": 2, "not_fetched": 4}


def test_fix_groups_merge_cves_per_package(result):
    g = result["fix_groups"][0]
    assert g["package"] == "httpd" and g["fixed_versions"] == ["2.4.50"] and g["kev"]
    assert [x["best_rank"] for x in result["fix_groups"]] == sorted(
        x["best_rank"] for x in result["fix_groups"])


def test_every_method_runs(tmp_path):
    f = fx.write_all(tmp_path / "in")
    fd = fx.feeds_dir(tmp_path / "feeds", _records())
    for m in sorted(build.METHODS):
        r = build.run_triage(_inputs(f), fd, offline=True, method=m, log=lambda *a: None)
        assert len(r["items"]) == r["counts"]["findings_cve"], m


def test_outputs_escape_untrusted_text(result, tmp_path):
    evil = "<script>alert(1)</script>"
    result["items"][0]["package"] = evil
    result["items"][1]["package"] = "=HYPERLINK(\"x\")"
    result["fix_groups"][0]["package"] = evil
    out = output.write_all(result, tmp_path / "o", {"md", "html", "json", "csv", "graphml"})
    html = (tmp_path / "o" / "report.html").read_text()
    assert evil not in html and "&lt;script&gt;" in html
    assert "<script" not in html.lower()
    rows = list(csv.reader(open(tmp_path / "o" / "patch-list.csv", encoding="utf-8")))
    assert rows[2][2].startswith("'=")
    ET.parse(tmp_path / "o" / "graph.graphml")  # well-formed XML
    data = json.loads((tmp_path / "o" / "patch-list.json").read_text())
    assert "_model" not in data and data["items"][0]["rank"] == 1
    assert len(out) == 5


def test_feeds_sha_mismatch_and_missing_lock(tmp_path):
    fd = fx.feeds_dir(tmp_path / "feeds")
    (fd / "kev.json").write_text("{}", encoding="utf-8")
    with pytest.raises(FeedError, match="sha256 differs"):
        feeds.read_lock(fd)
    with pytest.raises(FeedError, match="feeds update"):
        feeds.read_lock(tmp_path / "empty")
    data, lock = feeds.load_feeds(tmp_path / "empty", offline=True)
    assert lock is None and data.offline


def test_record_path_matches_cvelistv5_layout():
    assert feeds.record_path("CVE-2021-41773") == "cves/2021/41xxx/CVE-2021-41773.json"
    assert feeds.record_path("CVE-2024-0001") == "cves/2024/0xxx/CVE-2024-0001.json"
    assert feeds.record_path("CVE-2023-123456") == "cves/2023/123xxx/CVE-2023-123456.json"


def test_fetch_records_records_sha_and_never_refetches(tmp_path, monkeypatch):
    fd = fx.feeds_dir(tmp_path / "feeds")
    lock = feeds.read_lock(fd)
    calls = []

    class Resp:
        def __init__(self, body):
            self.body = body

        def read(self):
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_get(url, timeout=0):
        calls.append(url)
        if "CVE-2021-41773" in url:
            return Resp(json.dumps(_records()["CVE-2021-41773"]).encode())
        import urllib.error
        raise urllib.error.HTTPError(url, 404, "nf", {}, None)

    monkeypatch.setattr(feeds, "_get", fake_get)
    recs, st = feeds.fetch_records(fd, lock, ["CVE-2021-41773", "CVE-2099-0001"], False,
                                   log=lambda *a: None)
    assert set(recs) == {"CVE-2021-41773"} and st["status"] == {"ok": 1, "not_found": 1}
    assert all("/c0ffee/cves/" in u for u in calls)
    recs2, _ = feeds.fetch_records(fd, lock, ["CVE-2021-41773", "CVE-2099-0001"], False,
                                   log=lambda *a: None)
    assert len(calls) == 2 and set(recs2) == {"CVE-2021-41773"}
    # a modified cached record is detected
    p = fd / "cve5-records" / "c0ffee" / "CVE-2021-41773.json"
    p.write_text("{}", encoding="utf-8")
    with pytest.raises(FeedError, match="sha256 differs"):
        feeds.fetch_records(fd, lock, ["CVE-2021-41773"], True, log=lambda *a: None)


def test_cli_exit_codes(tmp_path, capsys):
    f = fx.write_all(tmp_path / "in")
    fd = fx.feeds_dir(tmp_path / "feeds", _records())
    base = ["triage", "--scan", str(f["httpd"]), "--k8s", str(f["cluster"]), "--context",
            str(f["context"]), "--feeds-dir", str(fd), "--offline", "--quiet"]
    assert main(base + ["--out", str(tmp_path / "a")]) == 0
    assert (tmp_path / "a" / "feeds.lock.json").exists()
    assert main(base + ["--out", str(tmp_path / "b"), "--fail-on", "kev-on-path"]) == 1
    assert main(base + ["--out", str(tmp_path / "c"), "--fail-on", "none"]) == 0
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main(["triage", "--scan", str(bad), "--offline", "--feeds-dir", str(fd)]) == 2
    assert "input error" in capsys.readouterr().err
    assert main(["triage", "--scan", str(f["httpd"]), "--feeds-dir",
                 str(tmp_path / "nofeeds"), "--out", str(tmp_path / "d")]) == 3
    assert main(base + ["--out", str(tmp_path / "e"), "--method", "nope"]) == 2


def test_scan_and_k8s_take_several_files_after_one_flag(tmp_path):
    # README: `asset-graph triage --scan *.json` (a shell glob expands to several files)
    f = fx.write_all(tmp_path / "in")
    fd = fx.feeds_dir(tmp_path / "feeds", _records())
    common = ["--k8s", str(f["cluster"]), "--context", str(f["context"]), "--feeds-dir",
              str(fd), "--offline", "--quiet", "--format", "json"]
    assert main(["triage", "--scan", str(f["httpd"]), str(f["redis"]), *common,
                 "--out", str(tmp_path / "a")]) == 0
    assert main(["triage", "--scan", str(f["httpd"]), "--scan", str(f["redis"]), *common,
                 "--out", str(tmp_path / "b")]) == 0
    a = json.loads((tmp_path / "a" / "patch-list.json").read_text(encoding="utf-8"))
    b = json.loads((tmp_path / "b" / "patch-list.json").read_text(encoding="utf-8"))
    assert {i["image"] for i in a["items"]} == {i["image"] for i in b["items"]}
    assert len({i["image"] for i in a["items"]}) == 2


def test_cli_help_for_every_command(capsys):
    for cmd in ["triage", "feeds", "collect-k8s", "context-template", "run", "fetch", "sweep",
                "report", "synth", "label-sample", "label-score"]:
        with pytest.raises(SystemExit) as e:
            main([cmd, "--help"])
        assert e.value.code == 0
        assert "usage:" in capsys.readouterr().out


def test_context_template_lists_workloads(tmp_path, capsys):
    f = fx.write_all(tmp_path / "in")
    assert main(["context-template", "--k8s", str(f["cluster"]), "--scan", str(f["httpd"])]) == 0
    out = capsys.readouterr().out
    assert "web/Deployment/frontend  exposed by: Service web/frontend type NodePort" in out
    assert "app/db-credentials" in out
    assert yaml.safe_load(out)["crown_jewels"][0]["id"] == "example-data"


def test_collector_is_read_only_and_never_asks_for_secrets(tmp_path, monkeypatch):
    assert not any("secret" in r for r in collect.RESOURCES + collect.OPTIONAL)
    seen = []

    class P:
        def __init__(self, out="", rc=0, err=""):
            self.stdout, self.returncode, self.stderr = out, rc, err

    def fake_run(argv, capture_output, text, timeout, check):
        seen.append(argv)
        if argv[1:3] == ["version", "-o"] or "version" in argv:
            return P(json.dumps({"serverVersion": {"gitVersion": "v1.37.0"}}))
        res = argv[argv.index("get") + 1]
        if res.startswith("httproutes"):
            return P(rc=1, err="error: the server doesn't have a resource type \"httproutes\"")
        kind = {"pods": "Pod", "namespaces": "Namespace"}.get(res.split(".")[0], "X")
        return P(json.dumps({"items": [{"kind": kind, "metadata": {"name": "a"}}]}))

    monkeypatch.setattr(collect.subprocess, "run", fake_run)
    monkeypatch.setattr(collect.shutil, "which", lambda x: "/usr/bin/kubectl")
    rep = collect.collect(tmp_path / "c.json", context="kind-x", log=lambda *a: None)
    verbs = {a[3] for a in seen}  # kubectl --context X <verb>
    assert verbs <= {"get", "version"}
    assert rep["resources"]["httproutes.gateway.networking.k8s.io"] == "not installed"
    doc = json.loads((tmp_path / "c.json").read_text())
    assert doc["kind"] == "List" and len(doc["items"]) == len(collect.RESOURCES)
    with pytest.raises(ValueError, match="refusing"):
        collect._run(["kubectl", "delete", "pod"], "delete", 1)


def test_scan_only_mode_falls_back_to_score_order(tmp_path):
    f = fx.write_all(tmp_path / "in")
    r = build.run_triage(build.Inputs(scans=[f["httpd"]]), Path(tmp_path / "none"),
                         offline=True, log=lambda *a: None)
    assert r["counts"]["on_path_instances"] == 0
    assert any("no Kubernetes objects and no context" in w for w in r["warnings"])
    # offline without feeds: KEV and EPSS from the scanner output
    top = r["items"][0]
    assert top["cve"] == "CVE-2021-41773" and top["kev"]
    assert top["signal_sources"]["kev"] == "scanner"


def test_github_head_uses_default_branch(monkeypatch):
    seen = []

    class Resp:
        def read(self):
            return json.dumps({"sha": "abc", "commit": {"committer": {"date": "d"}}}).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(feeds, "_get", lambda url, timeout=0: seen.append(url) or Resp())
    assert feeds._github_head("cisagov/kev-data") == ("abc", "d")
    # kev-data's default branch is `develop`; asking for `main` returned HTTP 422
    assert seen == ["https://api.github.com/repos/cisagov/kev-data/commits/HEAD"]
