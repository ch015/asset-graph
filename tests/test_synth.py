from __future__ import annotations

from pathlib import Path

import numpy as np
import yaml

from asset_graph.attack.rules import load_rules
from asset_graph.model.graph import on_path_instances
from asset_graph.seeds import stream
from asset_graph.signals import build
from asset_graph.synth.env import make_environment
from asset_graph.synth.outcome import outcomes
from asset_graph.synth.pool import build_pool, sample_cves
from conftest import ROOT, T0


def _profile():
    return yaml.safe_load((ROOT / "profiles" / "small-startup.yaml").read_text(encoding="utf-8"))


def test_outcome_and_deletion(store):
    out = outcomes(store, T0, 180)
    assert out.kev_t0_snapshot == "kev@2025-03-31" and out.kev_t1_snapshot == "kev@2025-09-25"
    assert len(out.deleted) == 1  # fixture deletes one KEV(t0) entry
    assert len(out.positives) == 23  # 15 + 3 observable at t0, 5 published after t0
    assert not (out.positives & store.kev(T0).cve_ids)


def test_pool_strata_and_eligibility(store):
    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    pool = build_pool(sig, out, 0.03, 0.02, 2025)
    assert len(pool.strata["L1"]) == 30
    assert len(pool.strata["L2"]) == 18  # the 5 post-t0 positives are not eligible
    assert set(pool.strata["L2"]) <= out.positives
    assert abs(pool.per_draw_prob["L1"] * 30 - 0.03) < 1e-12
    l3_total = sum(len(v) * pool.per_draw_prob[k] for k, v in pool.strata.items() if k.startswith("L3"))
    assert abs(l3_total - 0.95) < 1e-9
    draws = sample_cves(pool, 300, np.random.default_rng(1))
    assert len(set(draws)) == 300
    share_l1 = sum(pool.stratum_of[c] == "L1" for c in draws) / 300
    assert 0.0 < share_l1 < 0.1


def test_environment_is_deterministic_and_separated(store):
    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    prof = _profile()
    pool = build_pool(sig, out, 0.03, 0.02, 2025)
    rules = load_rules(Path(ROOT / "rules" / "attack-rules-v0.yaml"))
    e1 = make_environment(prof, rules, sig, out, pool, seed=3)
    e2 = make_environment(prof, rules, sig, out, pool, seed=3)
    assert e1.meta == e2.meta
    assert np.array_equal(e1.true.p, e2.true.p)
    assert e1.meta != make_environment(prof, rules, sig, out, pool, seed=4).meta
    # the observed view carries no truth-side fields
    assert not hasattr(e1.observed, "p") and not hasattr(e1.observed, "y")
    assert {v.instance_id for v in e1.observed.vulns} == {i[0] for i in e1.world.instances}
    assert e1.on_path == frozenset(on_path_instances(e1.true.graph))
    assert 0.0 <= e1.meta["f_on"] <= 1.0
    assert ((e1.true.p > 0) & (e1.true.p <= 1)).all()


def test_truth_noise_does_not_depend_on_generator_consumption(store, monkeypatch):
    """Review m-03: eps_e must come from its own stream, not the generator's.

    If the generator draws more random numbers (e.g. a new optional step) but
    builds the same world, the truth probabilities must not move.
    """
    import asset_graph.synth.env as env_mod

    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    prof = _profile()
    pool = build_pool(sig, out, 0.03, 0.02, 2025)
    rules = load_rules(Path(ROOT / "rules" / "attack-rules-v0.yaml"))
    base = make_environment(prof, rules, sig, out, pool, seed=5)
    orig = env_mod.generate

    def generate_then_draw_more(profile, pool_, rng):
        world = orig(profile, pool_, rng)
        rng.random(1000)
        return world

    monkeypatch.setattr(env_mod, "generate", generate_then_draw_more)
    again = make_environment(prof, rules, sig, out, pool, seed=5)
    assert again.world.instances == base.world.instances
    assert np.array_equal(again.true.p, base.true.p)


def test_streams_are_independent():
    a = stream(7, "eval").random(5)
    s = stream(7, "synth")
    s.random(1000)  # consuming one stream must not move another
    assert np.array_equal(a, stream(7, "eval").random(5))
    assert not np.array_equal(a, stream(7, "truth").random(5))


def test_observed_graph_is_a_separate_copy(store):
    """Review m-04: a method that mutates Ĝ must not change the evaluation graph G*."""
    sig = build(store, T0)
    out = outcomes(store, T0, 180)
    pool = build_pool(sig, out, 0.03, 0.02, 2025)
    rules = load_rules(Path(ROOT / "rules" / "attack-rules-v0.yaml"))
    env = make_environment(_profile(), rules, sig, out, pool, seed=2)
    assert env.observed.graph is not env.true.graph
    n = len(env.true.graph.actions)
    env.observed.graph.actions.clear()
    env.observed.graph.targets.clear()
    assert len(env.true.graph.actions) == n and env.true.graph.targets
