"""Run metadata and boundary behaviour (review m-07, m-08, m-11)."""

from __future__ import annotations

import gzip
import json
import os
import subprocess
from datetime import date
from pathlib import Path

import numpy as np
import pytest
import yaml

from asset_graph.attack.rules import load_rules
from asset_graph.eval.runner import _git_commit, run
from asset_graph.ingest.epss import load_epss
from asset_graph.model.graph import AttackGraph
from asset_graph.signals import build
from asset_graph.sim.bitset import Propagator, sample_worlds
from asset_graph.synth.env import make_environment
from asset_graph.synth.outcome import outcomes
from asset_graph.synth.pool import build_pool, sample_cves
from conftest import FIXTURE, ROOT, T0


def _profile():
    return yaml.safe_load((ROOT / "profiles" / "small-startup.yaml").read_text(encoding="utf-8"))


def _exp(tmp_path, seeds=(0, 2), m=128):
    cfg = yaml.safe_load((ROOT / "experiments" / "sample-fixture.yaml").read_text())
    cfg.update(seeds=list(seeds), mc={"M_eval": m},
               data={"manifest": str(FIXTURE / "manifest.yaml"), "data_dir": str(FIXTURE)},
               profile=str(ROOT / "profiles" / "small-startup.yaml"),
               rules=str(ROOT / "rules" / "attack-rules-v0.yaml"),
               variants=str(ROOT / "rules" / "variants" / "variants-v0.yaml"))
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return p


# m-07 ----------------------------------------------------------------------

def test_pool_probabilities_are_named_per_draw_and_inclusion_is_recorded(tmp_path):
    res = json.loads((run(_exp(tmp_path), tmp_path, log=lambda *_: None) / "results.json")
                     .read_text())
    assert "per_draw_prob" in res["pool"] and "draw_prob" not in res["pool"]
    meta = res["environments"][0]["meta"]
    assert meta["pool_draws"] > 0
    assert set(meta["approx_inclusion_prob"]) == {"L1", "L2", "L3"}
    assert set(meta["cves_by_stratum"]) == {"L1", "L2", "L3"}


def test_approx_inclusion_matches_simulation(store):
    sig = build(store, T0)
    pool = build_pool(sig, outcomes(store, T0, 180), 0.03, 0.02, 2025)
    n, reps = 100, 600
    approx = pool.approx_inclusion(n)
    hits = {"L1": 0, "L2": 0, "L3": 0}
    rng = np.random.default_rng(0)
    for _ in range(reps):
        for c in sample_cves(pool, n, rng):
            hits[pool.stratum_of[c][:2]] += 1
    for g in ("L1", "L2"):
        size = len(pool.strata[g])
        empirical = hits[g] / (reps * size)
        assert abs(empirical - approx[g]) < 0.15 * approx[g], (g, empirical, approx[g])


# m-08 ----------------------------------------------------------------------

def _parallel_graph():
    g = AttackGraph()
    e = g.fact("entry:internet", "entry")
    g.entries["internet"] = e
    net, ex, data = g.fact("net:h", "net"), g.fact("exec_low:h", "exec_low"), g.fact("data:d", "data")
    g.targets[data] = 1.0
    g.add_action("EXPOSE", [e], net)
    g.add_action("R1", [net], ex, "v1")
    g.add_action("R1", [net], ex, "v2")
    g.add_action("R7", [ex], data)
    return g


def test_rr_standard_error_matches_replication():
    from asset_graph.eval.metrics import rr_curve_detail

    g = _parallel_graph()
    p = np.array([1.0, 0.5, 0.5, 1.0])
    est, ses = [], []
    for s in range(300):
        prop = Propagator(g, sample_worlds(p, {"internet": 1.0}, 256, np.random.default_rng(s)))
        d = rr_curve_detail(prop, ["v1", "v2"], 2, {"v1", "v2"})
        est.append(d["curve"][0])
        ses.append(d["se"][0])
    # RR@1 = 1 - 0.5 / 0.75 = 1/3; the delta-method SE should match the spread across replicates
    assert abs(np.mean(est) - 1 / 3) < 0.01
    assert abs(np.mean(ses) / np.std(est, ddof=1) - 1.0) < 0.2


def test_run_records_rr_se_and_leakage_evidence(tmp_path):
    out = run(_exp(tmp_path), tmp_path, log=lambda *_: None)
    res = json.loads((out / "results.json").read_text())
    m = res["environments"][0]["methods"]["B-cvss"]
    assert set(m["rr_se"]) == {"5", "10", "20"} and m["aurrc_se"] >= 0
    man = json.loads((out / "run_manifest.json").read_text())
    lk = man["leakage_checks"]
    assert lk["status"] == "passed"
    assert lk["records_checked"] > 500 and lk["adp_dates_checked"] >= 0
    assert lk["records_read"] == (lk["records_checked"] + lk["records_skipped_not_published"]
                                  + lk["records_skipped_not_yet_published"])
    assert lk["records_checked"] == sum(res["pool"]["sizes"].values())  # every pool CVE checked


def test_dirty_flag_includes_untracked_files(tmp_path):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "", "GIT_CONFIG_GLOBAL": os.devnull}
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, env=env)
    (tmp_path / "a.py").write_text("x = 1\n")
    subprocess.run(["git", "add", "a.py"], cwd=tmp_path, check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True, env=env)
    assert _git_commit(tmp_path)["dirty"] is False
    (tmp_path / "new_module.py").write_text("y = 2\n")  # untracked code changes the run
    assert _git_commit(tmp_path)["dirty"] is True


# m-11 ----------------------------------------------------------------------

def test_epss_comment_without_score_date_has_clear_error(tmp_path):
    f = tmp_path / "e.csv.gz"
    f.write_bytes(gzip.compress(b"#model_version:v2025.03.14\ncve,epss,percentile\n"))
    with pytest.raises(ValueError, match="no score_date"):
        load_epss(f, date(2025, 3, 31))


def test_forced_internet_exposure_is_recorded(store):
    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    pool = build_pool(sig, out, 0.03, 0.02, 2025)
    rules = load_rules(Path(ROOT / "rules" / "attack-rules-v0.yaml"))
    prof = _profile()
    normal = make_environment(prof, rules, sig, out, pool, seed=1).meta
    assert normal["forced_internet_facing"] is False
    prof["p_internet_facing"] = 0.0
    meta = make_environment(prof, rules, sig, out, pool, seed=1).meta
    assert meta["forced_internet_facing"] is True
    assert meta["internet_facing_workloads"] == 1
