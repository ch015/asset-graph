"""`asset-graph sweep` (DESIGN.md §7.5): paired over the grid and deterministic."""

import json

import yaml

from asset_graph.eval.runner import sweep
from conftest import ROOT


def _exp(tmp_path):
    cfg = {
        "name": "sweep-test",
        "data": {"manifest": str(ROOT / "examples/fixture/manifest.yaml"),
                 "data_dir": str(ROOT / "examples/fixture")},
        "t0": "2025-04-01T00:00:00Z", "delta_days": 180,
        "profile": str(ROOT / "profiles/small-startup.yaml"),
        "rules": str(ROOT / "rules/attack-rules-v0.yaml"),
        "variants": str(ROOT / "rules/variants/variants-v0.yaml"),
        "noise": {"eta_hidden": 0.1, "eta_false": 0.1},
        "seeds": [0, 5], "methods": ["B-combo"], "budget_K": 10, "mc": {"M_eval": 128},
        "method_params": {"G-greedy": {"m_sel": 64, "k_greedy": 3}},
        "sweep": {"param": "rho_miss", "values": [0.0, 0.5], "n_boot": 50},
    }
    p = tmp_path / "sweep.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return p


def test_sweep_is_paired_and_deterministic(tmp_path):
    exp = _exp(tmp_path)
    a = sweep(exp, tmp_path / "a", log=lambda *_: None)
    b = sweep(exp, tmp_path / "b", log=lambda *_: None)
    ta, tb = (a / "sweep.json").read_text(), (b / "sweep.json").read_text()
    assert ta == tb
    res = json.loads(ta)
    assert res["values"] == [0.0, 0.5] and len(res["aurrc"]["0.0"]) == 5
    # B-combo ignores the graph, so its AURRC is the same at every rho (paired environments)
    for i in range(5):
        if res["aurrc"]["0.0"][i] is not None:
            assert res["aurrc"]["0.0"][i][1] == res["aurrc"]["0.5"][i][1]
    assert len(res["h4"]["D"]) == 2


def test_confirmatory_runs_need_the_prereg_tag(tmp_path):
    import subprocess

    import pytest

    from asset_graph.eval.runner import load_experiment, require_prereg

    p = _exp(tmp_path)
    cfg = yaml.safe_load(p.read_text())
    cfg["stats"] = {"label": "confirmatory"}
    p.write_text(yaml.safe_dump(cfg))
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    with pytest.raises(RuntimeError, match="prereg-v1"):
        require_prereg(load_experiment(p), repo)
    cfg["stats"] = {"label": "pilot"}
    p.write_text(yaml.safe_dump(cfg))
    assert require_prereg(load_experiment(p), repo) is None
