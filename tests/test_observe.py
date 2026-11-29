"""Observation noise, rule mismatch, truth models T-B/T-C and the multi-account generator."""

from pathlib import Path

import numpy as np
import pytest
import yaml

from asset_graph.eval.runner import load_experiment, prepare
from asset_graph.synth.env import make_environment
from asset_graph.synth.observe import (
    EDGE_TYPES,
    Noise,
    action_key,
    load_variants,
    observe,
    structural_edges,
)
from asset_graph.synth.world import generate_multi

ROOT = Path(__file__).resolve().parents[1]
VARIANTS = load_variants(ROOT / "rules" / "variants" / "variants-v0.yaml")


@pytest.fixture(scope="module")
def prep():
    return prepare(load_experiment(ROOT / "experiments" / "sample-fixture.yaml"))


def profile(name):
    prof = yaml.safe_load((ROOT / "profiles" / f"{name}.yaml").read_text(encoding="utf-8"))
    if name != "small-startup":  # the synthetic fixture pool has 550 CVEs
        prof["catalog_size"] = 100
        prof["cves_per_component_mean"] = 2.0
    return prof


def env(prep, seed, noise=None, prof="small-startup", truth_model=None):
    return make_environment(profile(prof), prep.rules, prep.signals, prep.outcomes, prep.pool,
                            seed, noise, VARIANTS, truth_model)


def keys(g):
    return sorted(action_key(g, ai) for ai in range(len(g.actions)))


def test_zero_noise_observed_equals_truth_structure(prep):
    e = env(prep, 3)
    assert keys(e.observed.graph) == keys(e.true.graph)
    assert e.observed.graph is not e.true.graph


def test_structural_noise_rates(prep):
    missed = total = spur = 0
    for seed in range(20):
        e = env(prep, seed)
        obs, stats = observe(e.world, Noise(rho_miss=0.3, rho_spur=0.1), np.random.default_rng(seed))
        true_edges = structural_edges(e.world)
        obs_edges = structural_edges(obs)
        for t in EDGE_TYPES:
            s = stats[t]
            missed += s["missed"]
            total += s["true"]
            spur += s["spurious"]
            assert s["spurious"] <= round(s["true"] * 0.1)
            added = set(obs_edges[t]) - set(true_edges[t])
            assert len(added) == s["spurious"]  # spurious edges never duplicate a true edge
            assert len(set(true_edges[t]) - set(obs_edges[t])) == s["missed"]
    assert abs(missed / total - 0.3) < 0.03
    assert spur > 0


def test_structural_noise_leaves_truth_and_inventory_alone(prep):
    clean = env(prep, 5)
    noisy = env(prep, 5, Noise(rho_miss=0.4, rho_spur=0.2))
    assert keys(noisy.true.graph) == keys(clean.true.graph)
    assert np.array_equal(noisy.true.p, clean.true.p)
    assert noisy.observed.vulns == clean.observed.vulns  # same instance list for every method
    assert keys(noisy.observed.graph) != keys(clean.observed.graph)


def test_rule_mismatch_rates_and_direction(prep):
    e = env(prep, 7, Noise(eta_hidden=0.1, eta_false=0.1), prof="mid-enterprise")
    info = e.meta["rule_mismatch"]
    assert info["hidden_edges"] < info["hidden_candidates"]
    assert abs(info["eta_hidden_realized"] - 0.1) < 0.01
    assert abs(info["eta_false_realized"] - 0.1) < 0.01
    t, o = set(keys(e.true.graph)), set(keys(e.observed.graph))
    hidden = {k for k in t - o}
    false = {k for k in o - t}
    assert hidden and all(k[0] in VARIANTS["hidden"] for k in hidden)
    assert len(false) == info["false_edges_in_observed"]
    assert all(k[0] in VARIANTS["false_rules"] for k in false)
    # hidden edges get the variant probability family (non-vulnerability edges)
    hidden_idx = [ai for ai, a in enumerate(e.true.graph.actions) if a.rule in VARIANTS["hidden"]]
    assert all(0 < e.true.p[ai] < 1 for ai in hidden_idx)


def test_truth_models_use_their_own_formula(prep):
    a = env(prep, 11, truth_model="T-A")
    b = env(prep, 11, truth_model="T-B")
    c = env(prep, 11, truth_model="T-C")
    g = a.true.graph
    vuln = [ai for ai, x in enumerate(g.actions) if x.vuln_instance]
    other = [ai for ai, x in enumerate(g.actions) if not x.vuln_instance]
    assert np.array_equal(a.true.p[other], b.true.p[other])
    assert np.array_equal(a.true.p[other], c.true.p[other])
    sig = {v.instance_id: v.signal for v in a.observed.vulns}
    cve = {v.instance_id: v.cve_id for v in a.observed.vulns}
    prof = profile("small-startup")["truth"]
    logit = lambda p: np.log(p / (1 - p))  # noqa: E731
    for ai in vuln:
        inst = g.actions[ai].vuln_instance
        y = a.true.y[cve[inst]]
        eps_b = logit(b.true.p[ai]) - prof["beta0"] - prof["beta_type"].get(sig[inst].impact, 0)
        eps_c = logit(c.true.p[ai]) - prof["beta0"] - prof["beta_y"] * y
        # T-C uses the same normal draw scaled by tau_c / tau
        assert eps_c == pytest.approx(eps_b * prof["tau_c"] / prof["tau"], abs=1e-9)


def test_multi_account_generator(prep):
    prof = profile("mid-enterprise")
    w1 = generate_multi(prof, prep.pool, np.random.default_rng(1))
    w2 = generate_multi(prof, prep.pool, np.random.default_rng(1))
    assert w1.to_json() == w2.to_json()
    admins = [i for i in w1.identities if i.kind == "admin"]
    assert len(admins) == prof["accounts"]
    for i in w1.identities:
        if i.kind == "role":
            wl = i.id.removeprefix("role-")
            acc = next(w.subnet for w in w1.workloads if w.id == wl).split("-")[0]
            assert i.admin == f"role-admin-{acc}"
    assert len(w1.targets) == prof["accounts"] * prof["targets_per_account"]


def test_unknown_noise_key_is_rejected():
    with pytest.raises(ValueError, match="rho_stale"):
        Noise.from_cfg({"rho_stale": 0.1})


def test_hidden_edges_are_capped_by_candidates(prep):
    info = env(prep, 7, Noise(eta_hidden=0.6), prof="mid-enterprise").meta["rule_mismatch"]
    assert info["hidden_edges"] == info["hidden_candidates"]
    assert info["eta_hidden_realized"] < 0.6  # reported, not silently assumed


def test_truth_does_not_depend_on_structural_noise(prep):
    """A rho sweep must be paired: G* and p* are the same at every rho (DESIGN.md §7.5)."""
    a = env(prep, 9, Noise(rho_miss=0.0, eta_hidden=0.1, eta_false=0.1))
    b = env(prep, 9, Noise(rho_miss=0.6, rho_spur=0.2, eta_hidden=0.1, eta_false=0.1))
    assert keys(a.true.graph) == keys(b.true.graph)
    assert np.array_equal(a.true.p, b.true.p)
