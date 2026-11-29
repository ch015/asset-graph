"""Sample run, determinism of results hash, CLI, and fixture reproducibility."""

from __future__ import annotations

import gzip
import json
import subprocess
import sys
import zipfile

import yaml

from asset_graph.cli import main
from asset_graph.eval.runner import run
from conftest import FIXTURE, ROOT


def _small_experiment(tmp_path):
    cfg = yaml.safe_load((ROOT / "experiments" / "sample-fixture.yaml").read_text())
    cfg["seeds"] = [0, 3]
    cfg["mc"] = {"M_eval": 256}
    cfg["data"] = {"manifest": str(FIXTURE / "manifest.yaml"), "data_dir": str(FIXTURE)}
    cfg["profile"] = str(ROOT / "profiles" / "small-startup.yaml")
    cfg["rules"] = str(ROOT / "rules" / "attack-rules-v0.yaml")
    cfg["variants"] = str(ROOT / "rules" / "variants" / "variants-v0.yaml")
    p = tmp_path / "exp.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return p


def test_run_twice_same_hash(tmp_path):
    exp = _small_experiment(tmp_path)
    a = run(exp, tmp_path / "a", log=lambda *_: None)
    b = run(exp, tmp_path / "b", log=lambda *_: None)
    ha = json.loads((a / "run_manifest.json").read_text())["results_sha256"]
    hb = json.loads((b / "run_manifest.json").read_text())["results_sha256"]
    assert ha == hb
    assert (a / "results.json").read_bytes() == (b / "results.json").read_bytes()
    res = json.loads((a / "results.json").read_text())
    methods = {r["method"] for r in res["summary"]}
    cfg = yaml.safe_load(exp.read_text())
    assert methods == set(cfg["methods"]) | {"O-greedy"}
    assert {"G-reach", "G-greedy", "G-mincut", "B-cvss-na-random"} <= methods
    for env in res["environments"]:
        for m in [*env.get("methods", {}).values(), env.get("oracles", {}).get("O-greedy")]:
            if m is None:
                continue
            curve = m["rr_curve"]
            assert len(curve) == 50
            assert all(-1e-9 <= x <= 1 + 1e-9 for x in curve)
            assert all(y >= x - 1e-9 for x, y in zip(curve, curve[1:], strict=False))
    man = json.loads((a / "run_manifest.json").read_text())
    assert {s["id"] for s in man["data_snapshots"]} == {
        "kev@2025-03-31", "kev@2025-09-25", "epss@2025-03-31", "cve5@2025-04-01"}


def test_cli_run_report_synth(tmp_path, capsys):
    exp = _small_experiment(tmp_path)
    assert main(["run", str(exp), "--out", str(tmp_path / "runs")]) == 0
    out = capsys.readouterr().out
    assert "합성 진리 그래프 기준" in out and "B-combo" in out
    run_dir = tmp_path / "runs" / "sample-fixture"
    assert main(["report", str(run_dir)]) == 0
    assert main(["synth", "--experiment", str(exp), "--seed", "1", "--out",
                 str(tmp_path / "envs")]) == 0
    assert (tmp_path / "envs" / "small-startup-seed1.world.json").exists()


def _payload(path):
    """Logical content of a fixture file, independent of the zlib build."""
    data = path.read_bytes()
    if path.name.endswith(".gz"):
        return gzip.decompress(data)
    if path.name.endswith(".zip"):
        out = {}
        with zipfile.ZipFile(path) as z:
            for n in sorted(z.namelist()):
                inner = z.read(n)
                if n.endswith(".zip"):
                    with zipfile.ZipFile(__import__("io").BytesIO(inner)) as zi:
                        out[n] = {m: zi.read(m) for m in sorted(zi.namelist())}
                else:
                    out[n] = inner
        return out
    return data


def test_fixture_is_reproducible(tmp_path):
    subprocess.run([sys.executable, str(ROOT / "scripts" / "make_fixture.py"), str(tmp_path)],
                   check=True, capture_output=True)
    man = yaml.safe_load((FIXTURE / "manifest.yaml").read_text())
    for s in man["snapshots"]:
        assert _payload(tmp_path / s["path"]) == _payload(FIXTURE / s["path"]), s["path"]


def _flatten(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from _flatten(v)
    else:
        yield obj


def real_id_hits(root):
    """Files under root whose content (decompressed, nested zips included) has "CVE-"."""
    hits = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and any(b"CVE-" in chunk for chunk in _flatten(_payload(p))):
            hits.append(p.relative_to(root).as_posix())
    return hits


def test_fixture_has_no_real_identifiers():
    """Review m-02: compressed fixtures are scanned too, not only *.json."""
    assert real_id_hits(FIXTURE) == []


def test_real_id_scan_sees_inside_compressed_files(tmp_path):
    import io

    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("cves/CVE-2021-44228.json", b'{"cveId": "CVE-2021-44228"}')
    with zipfile.ZipFile(tmp_path / "a.zip.zip", "w") as z:
        z.writestr("cves.zip", inner.getvalue())
    (tmp_path / "b.csv.gz").write_bytes(gzip.compress(b"cve,epss\nCVE-2020-0001,0.1\n"))
    (tmp_path / "c.json").write_text('{"id": "SYN-2020-0001"}')
    assert real_id_hits(tmp_path) == ["a.zip.zip", "b.csv.gz"]


def test_git_commit_is_none_without_git(monkeypatch):
    """Review m-01: replaces an always-true assertion."""
    import asset_graph.eval.runner as runner

    def no_git(*a, **k):
        raise FileNotFoundError("git")

    monkeypatch.setattr(runner.subprocess, "run", no_git)
    assert runner._git_commit(ROOT) == {"commit": None, "dirty": None}
