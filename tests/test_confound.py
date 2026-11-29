"""Review M-03: CVSS missingness overlaps with being off-path.

Missing CVSS -> mostly `other` impact -> no attack edge, so "missing CVSS
last" in B-cvss acts as a path filter. These tests pin the reporting and the
sensitivity conditions that expose this effect.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import yaml

from asset_graph.attack.rules import load_rules
from asset_graph.eval.report import render
from asset_graph.eval.runner import run
from asset_graph.model.graph import AttackGraph
from asset_graph.model.observed import ObservedGraph
from asset_graph.model.vuln import ObservedVuln, Signal
from asset_graph.prioritize.baselines import METHODS, NEEDS_RNG
from asset_graph.signals import build
from asset_graph.synth.env import make_environment
from asset_graph.synth.outcome import outcomes
from asset_graph.synth.pool import build_pool
from conftest import FIXTURE, ROOT, T0


def _env(store, seed=3, **pool_kw):
    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    prof = yaml.safe_load((ROOT / "profiles" / "small-startup.yaml").read_text(encoding="utf-8"))
    pool = build_pool(sig, out, 0.03, 0.02, 2025, **pool_kw)
    rules = load_rules(Path(ROOT / "rules" / "attack-rules-v0.yaml"))
    return make_environment(prof, rules, sig, out, pool, seed), sig, pool


def test_meta_reports_on_path_rate_by_cvss_presence(store):
    env, sig, _ = _env(store)
    meta = env.meta
    rate = meta["on_path_rate"]
    present = [i for i, c, _, _ in env.world.instances if sig[c].cvss_score is not None]
    missing = [i for i, c, _, _ in env.world.instances if sig[c].cvss_score is None]
    assert rate["cvss_present"] == sum(i in env.on_path for i in present) / len(present)
    assert rate["cvss_missing"] == sum(i in env.on_path for i in missing) / len(missing)
    assert rate["n_present"] == len(present) and rate["n_missing"] == len(missing)
    assert sum(meta["impact_counts"].values()) == len(env.world.instances)


def test_pool_reports_impact_types_of_kev_and_positive_strata(store):
    _, sig, pool = _env(store)
    by = pool.impact_by_stratum()
    assert set(by) == {"L1", "L2", "L3"}
    assert sum(by["L1"].values()) == len(pool.strata["L1"])
    assert by["L1"] == dict(sorted(
        {t: sum(sig[c].impact == t for c in pool.strata["L1"])
         for t in {sig[c].impact for c in pool.strata["L1"]}}.items()))


def test_cvss_present_pool_condition(store):
    _, sig, pool = _env(store, require_cvss=True)
    members = [c for v in pool.strata.values() for c in v]
    assert members and all(sig[c].cvss_score is not None for c in members)
    env, _, _ = _env(store, require_cvss=True)
    assert env.meta["cvss_missing_share"] == 0.0


def _sig(cve, cvss=None):
    return Signal(cve, "2024-01-01", cvss, "3.1" if cvss is not None else None, None, None, (),
                  None, None, False, "other")


def _obs(sigs):
    vulns = tuple(ObservedVuln(f"{s.cve_id}@c@w", s.cve_id, "c", "w", s) for s in sigs)
    return ObservedGraph(AttackGraph(), vulns, frozenset())


def test_cvss_missing_sensitivity_variants():
    sigs = [_sig("SYN-2020-0001", 9.0), _sig("SYN-2020-0002", None), _sig("SYN-2020-0003", 3.0),
            _sig("SYN-2020-0004", 6.0), _sig("SYN-2020-0005", None)]
    o = _obs(sigs)
    ids = [s.cve_id + "@c@w" for s in sigs]
    # median of present scores (9, 3, 6) is 6.0: missing ties with 0004, broken by id order
    assert METHODS["B-cvss-na-median"](o) == [ids[0], ids[1], ids[3], ids[4], ids[2]]
    assert "B-cvss-na-random" in NEEDS_RNG
    r = METHODS["B-cvss-na-random"](o, np.random.default_rng(1))
    present_order = [x for x in r if x in (ids[0], ids[2], ids[3])]
    assert present_order == [ids[0], ids[3], ids[2]]  # present keep B-cvss order
    assert sorted(r) == sorted(ids)
    positions = set()
    for s in range(40):
        rr = METHODS["B-cvss-na-random"](o, np.random.default_rng(s))
        positions.add(rr.index(ids[1]))
    assert len(positions) >= 4  # missing ones land at varying positions


def test_report_prints_confound_lines(tmp_path):
    cfg = yaml.safe_load((ROOT / "experiments" / "sample-fixture.yaml").read_text())
    cfg.update(seeds=[0, 2], mc={"M_eval": 128},
               data={"manifest": str(FIXTURE / "manifest.yaml"), "data_dir": str(FIXTURE)},
               profile=str(ROOT / "profiles" / "small-startup.yaml"),
               rules=str(ROOT / "rules" / "attack-rules-v0.yaml"),
               variants=str(ROOT / "rules" / "variants" / "variants-v0.yaml"))
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    text = render(run(p, tmp_path, log=lambda *_: None))
    assert "on-path rate: CVSS present" in text
    assert "impact types L1 (KEV):" in text
    assert "B-cvss-na-random" in text and "B-cvss-na-median" in text


def test_runner_applies_cvss_present_condition(tmp_path):
    cfg = yaml.safe_load((ROOT / "experiments" / "e1-small-cvss-only.yaml").read_text())
    assert cfg["pool"] == {"require_cvss": True}
    cfg.update(seeds=[0, 1], mc={"M_eval": 64},
               data={"manifest": str(FIXTURE / "manifest.yaml"), "data_dir": str(FIXTURE)},
               profile=str(ROOT / "profiles" / "small-startup.yaml"),
               rules=str(ROOT / "rules" / "attack-rules-v0.yaml"),
               variants=str(ROOT / "rules" / "variants" / "variants-v0.yaml"))
    p = tmp_path / "e.yaml"
    p.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    import json
    res = json.loads((run(p, tmp_path, log=lambda *_: None) / "results.json").read_text())
    assert res["config"]["pool_condition"] == "cvss_present_only"
    assert all(e["meta"]["cvss_missing_share"] == 0.0 for e in res["environments"])


def test_uniform_pool_draws_every_cve_with_the_same_probability(store):
    """DESIGN.md §6.3 sensitivity: uniform sampling uses the natural base rates."""
    from asset_graph.signals import build
    from asset_graph.synth.outcome import outcomes
    from asset_graph.synth.pool import build_pool
    from conftest import T0

    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    pool = build_pool(sig, out, 0.03, 0.02, 2025, uniform=True)
    n = len(pool.stratum_of)
    assert pool.uniform
    assert all(abs(p - 1 / n) < 1e-12 for p in pool.per_draw_prob.values())
    strat = build_pool(sig, out, 0.03, 0.02, 2025)
    # the stratified pool fixes the L1 share at 3% instead of the natural share
    assert abs(strat.per_draw_prob["L1"] * len(strat.strata["L1"]) - 0.03) < 1e-12
    assert abs(pool.per_draw_prob["L1"] * len(pool.strata["L1"]) - 0.03) > 1e-3
